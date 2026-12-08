package datamask

import (
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// VaultBackingStore persists already-encrypted vault entries by opaque scope hash.
// Implementations never receive plaintext originals or unhashed token identifiers.
type VaultBackingStore interface {
	SaveScopeEntries(scopeHash string, entries map[string][]byte, ttl time.Duration)
	LoadScopeEntries(scopeHash string) (map[string][]byte, bool)
}

const (
	vaultCipherVersionV1     byte  = 1
	vaultCipherVersion       byte  = 2
	vaultL2RetryBackoffNs    int64 = int64(5 * time.Second)
	vaultL2RefreshCooldownNs int64 = int64(15 * time.Second)
	vaultMaxCategoryLength         = 64
)

const (
	defaultVaultMaxEntries   = 65536
	defaultVaultMaxPerScope  = 2048
	defaultVaultMaxScopes    = 1024
	defaultVaultMaxValueSize = 64 << 10 // 64 KiB per single stored value
	defaultVaultMaxScopeByte = 2 << 20  // 2 MiB per token scope
	defaultVaultMaxTotalByte = 64 << 20 // 64 MiB hard ceiling across all scopes
	defaultVaultTTL          = 24 * time.Hour

	maxPlaceholderLen         = 19 // len("[BANKCARD_12345678]")
	maxEmbeddedToolJSONUnmask = 8
)

var placeholderOpenPrefixes = [...]string{
	"[" + PlaceholderSecret + "_",
	"[" + PlaceholderPhone + "_",
	"[" + PlaceholderIDCard + "_",
	"[" + PlaceholderBankCard + "_",
	"[" + PlaceholderEmail + "_",
	"[" + PlaceholderUSCC + "_",
	"[" + PlaceholderHost + "_",
	"[" + PlaceholderEntity + "_",
}

type vaultEntry struct {
	original   string
	category   string
	expiresAt  int64
	seq        uint64
	l2SyncedAt int64
	legacyV1   bool
}

type vaultScopeBucket struct {
	entries             map[string]vaultEntry
	bytesUsed           int
	lastAccessSeq       atomic.Uint64
	secretMatcher       *KnownSecretsMatcher
	secretsDirty        bool
	secretsVersion      uint64
	matcherMinExpiresAt int64
	hydratedFromL2      bool
	l2RetryAfterNano    int64
}

// PlaceholderVault keeps bounded, short-lived, in-memory placeholder -> original
// mappings partitioned by token scope so multi-turn Coding Agent sessions
// (including Responses WebSocket and previous_response_id continuations) can
// restore placeholders emitted by upstream models and re-mask known secrets on
// subsequent turns without persisting plaintext secrets or allowing one noisy
// token to evict another token's active mappings. When a VaultBackingStore is
// attached, entries are encrypted with AES-256-GCM before leaving this package.
type PlaceholderVault struct {
	mu            sync.RWMutex
	scopes        map[string]*vaultScopeBucket
	totalEntries  int
	totalBytes    int
	seq           atomic.Uint64
	maxEntries    int
	maxPerScope   int
	maxScopes     int
	maxValueBytes int
	maxScopeBytes int
	maxTotalBytes int
	ttl           time.Duration

	backingMu   sync.RWMutex
	backing     VaultBackingStore
	keyProvider func() []byte
}

// DefaultVault is the process-wide reversible placeholder vault (L1 memory + optional encrypted L2).
var DefaultVault = NewPlaceholderVault(defaultVaultMaxEntries, defaultVaultTTL)

func NewPlaceholderVault(maxEntries int, ttl time.Duration) *PlaceholderVault {
	if maxEntries <= 0 {
		maxEntries = defaultVaultMaxEntries
	}
	if ttl <= 0 {
		ttl = defaultVaultTTL
	}
	perScope := min(maxEntries, defaultVaultMaxPerScope)
	return &PlaceholderVault{
		scopes:        make(map[string]*vaultScopeBucket),
		maxEntries:    maxEntries,
		maxPerScope:   perScope,
		maxScopes:     defaultVaultMaxScopes,
		maxValueBytes: defaultVaultMaxValueSize,
		maxScopeBytes: defaultVaultMaxScopeByte,
		maxTotalBytes: defaultVaultMaxTotalByte,
		ttl:           ttl,
	}
}

// SetBackingStore attaches or detaches an optional encrypted-at-rest L2 backing
// store (such as Redis). keyProvider supplies the deployment HMAC secret used to
// derive separate AES-256-GCM encryption and scope-hashing subkeys.
func (v *PlaceholderVault) SetBackingStore(store VaultBackingStore, keyProvider func() []byte) {
	if v == nil {
		return
	}
	v.backingMu.Lock()
	v.backing = store
	v.keyProvider = keyProvider
	v.backingMu.Unlock()
}

func (v *PlaceholderVault) activeBacking() (VaultBackingStore, []byte) {
	v.backingMu.RLock()
	store := v.backing
	kp := v.keyProvider
	v.backingMu.RUnlock()
	if store == nil || kp == nil {
		return nil, nil
	}
	key := kp()
	if len(key) == 0 {
		return nil, nil
	}
	return store, key
}

func deriveVaultKeys(hmacKey []byte) (gcm cipher.AEAD, scopeKey [32]byte, ok bool) {
	encMac := hmac.New(sha256.New, hmacKey)
	encMac.Write([]byte("datamask:vault:aes256gcm:v1"))
	var encKey [32]byte
	encMac.Sum(encKey[:0])

	scMac := hmac.New(sha256.New, hmacKey)
	scMac.Write([]byte("datamask:vault:scope:v1"))
	scMac.Sum(scopeKey[:0])

	block, err := aes.NewCipher(encKey[:])
	if err != nil {
		return nil, scopeKey, false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, scopeKey, false
	}
	return aead, scopeKey, true
}

func hashVaultScope(scopeKey [32]byte, scope string) string {
	mac := hmac.New(sha256.New, scopeKey[:])
	mac.Write([]byte(scope))
	var sum [32]byte
	mac.Sum(sum[:0])
	return hex.EncodeToString(sum[:16])
}

func encryptVaultRecord(gcm cipher.AEAD, scope, placeholder, original, category string, expiresAt int64) ([]byte, bool) {
	if len(category) > vaultMaxCategoryLength {
		category = category[:vaultMaxCategoryLength]
	}
	plainLen := 1 + 8 + 1 + len(category) + len(original)
	plain := make([]byte, plainLen)
	plain[0] = vaultCipherVersion
	binary.BigEndian.PutUint64(plain[1:9], uint64(expiresAt))
	plain[9] = byte(len(category))
	copy(plain[10:10+len(category)], category)
	copy(plain[10+len(category):], original)

	nonce := make([]byte, gcm.NonceSize(), gcm.NonceSize()+plainLen+gcm.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, false
	}
	aad := []byte(scope + "\x00" + placeholder)
	return gcm.Seal(nonce, nonce, plain, aad), true
}

func decryptVaultRecord(gcm cipher.AEAD, scope, placeholder string, blob []byte, maxValBytes int) (original, category string, expiresAt int64, legacyV1, ok bool) {
	ns := gcm.NonceSize()
	if len(blob) < ns+gcm.Overhead()+10 {
		return "", "", 0, false, false
	}
	aad := []byte(scope + "\x00" + placeholder)
	plain, err := gcm.Open(nil, blob[:ns], blob[ns:], aad)
	if err != nil || len(plain) < 10 || (plain[0] != vaultCipherVersion && plain[0] != vaultCipherVersionV1) {
		return "", "", 0, false, false
	}
	legacyV1 = plain[0] == vaultCipherVersionV1
	expiresAt = int64(binary.BigEndian.Uint64(plain[1:9]))
	catLen := int(plain[9])
	if 10+catLen > len(plain) {
		return "", "", 0, false, false
	}
	category = string(plain[10 : 10+catLen])
	origBytes := plain[10+catLen:]
	if len(origBytes) == 0 || len(origBytes) > maxValBytes {
		return "", "", 0, false, false
	}
	return string(origBytes), category, expiresAt, legacyV1, true
}

func entryByteCost(placeholder, original string) int {
	return len(placeholder) + len(original)
}

func isSecretPlaceholder(placeholder string) bool {
	return strings.HasPrefix(placeholder, "["+PlaceholderSecret+"_")
}

func isEligibleVaultKnownSecret(s string) bool {
	if len(s) < 8 || !hasVisibleSecretContent(s) || isSingleCharRepeat(s) || hasRepeatedCharTail(s) ||
		isPureAlphaOrSeparatorWords(s) || isBraceTemplatePlaceholder(s) || isCodeCallExpression(s) ||
		isCodeConcatExpr(s) || isSedTerminatedScreamingSnake(s) ||
		isExplicitPathPrefix(s) || isDirectoryPathFragment(s) || isPowerShellCmdlet(s) ||
		hasAssignmentPrefix(s) || containsPrintfPlaceholder(s) || isColonNamespaceKey(s) ||
		isCamelColonFilterPair(s) || hasURISchemePrefix(s) || isCryptoAlgorithmName(s) {
		return false
	}
	if s[0] == ':' || s[0] == '=' || s[0] == '?' || s[0] == '+' || s[0] == '{' || s[0] == '*' || s[0] == '$' || s[0] == '<' ||
		s[len(s)-1] == '\\' || s[len(s)-1] == '{' || s[len(s)-1] == '[' || s[len(s)-1] == '(' ||
		strings.IndexByte(s, '_') >= 0 && isPureLettersAndUnderscore(s) ||
		strings.HasPrefix(s, ".*") || strings.Contains(s, "${") || strings.Contains(s, "$(") ||
		strings.Contains(s, "??") || strings.Contains(s, "?.") || strings.Contains(s, "->") ||
		strings.IndexByte(s, '|') >= 0 || grepLinePrefixColon(s) > 0 {
		return false
	}
	lower := strings.ToLower(s)
	if isRepeatingOrSequentialHex(lower) || isNumberedTestSecret(lower) {
		return false
	}
	if strings.HasPrefix(lower, "test-") || strings.HasPrefix(lower, "test_") ||
		strings.HasPrefix(lower, "fixture-") || strings.HasPrefix(lower, "fixture_") ||
		strings.HasPrefix(lower, "stub-") || strings.HasPrefix(lower, "stub_") ||
		lower == "sensitivesecret" || lower == "sensitive_secret" || lower == "sensitive-secret" ||
		strings.Contains(lower, "check-only") || strings.Contains(lower, "report-check-") ||
		strings.Contains(lower, "read-only-") || strings.Contains(lower, "never-") ||
		strings.Contains(lower, "should-not-") || strings.Contains(lower, "must-be-") {
		return false
	}
	if strings.IndexByte(s, '-') >= 0 && isPureKebabIdentifier(s) && isPlaceholderOrSymbolKebab(lower) {
		return false
	}
	return true
}

type pendingVaultItem struct {
	placeholder string
	original    string
	category    string
	cost        int
}

func (v *PlaceholderVault) Store(scope string, mappings map[string]string) {
	v.StoreWithCategories(scope, mappings, nil)
}

func (v *PlaceholderVault) StoreWithCategories(scope string, mappings map[string]string, categories map[string]string) {
	_, _ = v.RecordMappingsWithNovelty(scope, mappings, categories)
}

// RecordMappingsWithNovelty stores placeholder -> original mappings under scope
// (hydrating from L2 once if needed) and returns how many unique placeholders
// and severe-category placeholders were not already active in this token's vault.
func (v *PlaceholderVault) RecordMappingsWithNovelty(scope string, mappings map[string]string, categories map[string]string) (novelTotal, novelSevere int) {
	if v == nil || len(mappings) == 0 {
		return 0, 0
	}
	if scope == "" {
		scope = "anon"
	}

	batch := make([]pendingVaultItem, 0, min(len(mappings), v.maxPerScope))
	batchBytes := 0
	for placeholder, original := range mappings {
		if original == "" || len(original) > v.maxValueBytes || !isMaskPlaceholder(placeholder) {
			continue
		}
		cost := entryByteCost(placeholder, original)
		if cost > v.maxScopeBytes || cost > v.maxTotalBytes {
			continue
		}
		if len(batch) >= v.maxPerScope || batchBytes+cost > v.maxScopeBytes {
			break
		}
		cat := ""
		if categories != nil {
			cat = categories[placeholder]
		}
		if cat == "" && isSecretPlaceholder(placeholder) {
			cat = CategorySecretKeyword
		}
		batch = append(batch, pendingVaultItem{
			placeholder: placeholder,
			original:    original,
			category:    cat,
			cost:        cost,
		})
		batchBytes += cost
	}
	if len(batch) == 0 {
		return 0, 0
	}

	now := time.Now()
	nowNano := now.UnixNano()
	exp := now.Add(v.ttl).UnixNano()
	syncThreshold := int64(v.ttl / 2)
	store, hmacKey := v.activeBacking()
	hasBacking := store != nil

	if hasBacking {
		v.mu.RLock()
		bHydrate := v.scopes[scope]
		needHydrate := bHydrate == nil || (!bHydrate.hydratedFromL2 && nowNano >= bHydrate.l2RetryAfterNano)
		v.mu.RUnlock()
		if needHydrate {
			v.hydrateScopeFromL2(scope, nowNano, false)
		}
	}

	type l2SyncItem struct {
		placeholder string
		original    string
		category    string
		expiresAt   int64
	}
	var toSync []l2SyncItem

	v.mu.Lock()
	bucket := v.scopes[scope]
	if bucket == nil {
		if len(v.scopes) >= v.maxScopes {
			v.evictScopesLocked(nowNano, 1)
		}
		bucket = &vaultScopeBucket{
			entries: make(map[string]vaultEntry, min(len(batch), v.maxPerScope)),
		}
		v.scopes[scope] = bucket
	}
	bucket.lastAccessSeq.Store(v.seq.Add(1))

	// Opportunistically purge expired items in this bucket first.
	v.purgeExpiredInBucketLocked(scope, bucket, nowNano)

	needEntries := 0
	needBytes := 0
	var protected map[string]struct{}
	for _, it := range batch {
		if prev, exists := bucket.entries[it.placeholder]; exists {
			if protected == nil {
				protected = make(map[string]struct{}, len(batch))
			}
			protected[it.placeholder] = struct{}{}
			if delta := it.cost - entryByteCost(it.placeholder, prev.original); delta > 0 {
				needBytes += delta
			}
		} else {
			needEntries++
			needBytes += it.cost
		}
	}
	if needEntries > 0 || needBytes > 0 {
		v.ensureBucketSpaceLocked(scope, bucket, protected, needEntries, needBytes, nowNano)
		v.ensureGlobalSpaceLocked(scope, protected, needEntries, needBytes, nowNano)
	}

	for _, it := range batch {
		if prev, exists := bucket.entries[it.placeholder]; exists {
			prevCost := entryByteCost(it.placeholder, prev.original)
			delta := it.cost - prevCost
			if delta > 0 && (bucket.bytesUsed+delta > v.maxScopeBytes || v.totalBytes+delta > v.maxTotalBytes) {
				continue
			}
			seq := v.seq.Add(1)
			clonedOrig := prev.original
			cat := prev.category
			if cat == "" {
				cat = it.category
			}
			changed := false
			if prev.original != it.original {
				clonedOrig = strings.Clone(it.original)
				cat = it.category
				changed = true
				if isSecretPlaceholder(it.placeholder) {
					bucket.secretsDirty = true
					bucket.secretsVersion++
				}
			}
			syncedAt := prev.l2SyncedAt
			if hasBacking && (changed || syncedAt == 0 || nowNano-syncedAt >= syncThreshold) {
				syncedAt = nowNano
				toSync = append(toSync, l2SyncItem{
					placeholder: it.placeholder,
					original:    clonedOrig,
					category:    cat,
					expiresAt:   exp,
				})
			}
			bucket.entries[it.placeholder] = vaultEntry{
				original:   clonedOrig,
				category:   cat,
				expiresAt:  exp,
				seq:        seq,
				l2SyncedAt: syncedAt,
			}
			bucket.bytesUsed = max(0, bucket.bytesUsed+delta)
			v.totalBytes = max(0, v.totalBytes+delta)
			continue
		}

		novelTotal++
		if IsSevereCategory(it.category) {
			novelSevere++
		}

		if len(bucket.entries) >= v.maxPerScope || v.totalEntries >= v.maxEntries ||
			bucket.bytesUsed+it.cost > v.maxScopeBytes || v.totalBytes+it.cost > v.maxTotalBytes {
			continue
		}

		pClone := strings.Clone(it.placeholder)
		oClone := strings.Clone(it.original)
		seq := v.seq.Add(1)
		syncedAt := int64(0)
		if hasBacking {
			syncedAt = nowNano
			toSync = append(toSync, l2SyncItem{
				placeholder: pClone,
				original:    oClone,
				category:    it.category,
				expiresAt:   exp,
			})
		}
		bucket.entries[pClone] = vaultEntry{
			original:   oClone,
			category:   it.category,
			expiresAt:  exp,
			seq:        seq,
			l2SyncedAt: syncedAt,
		}
		bucket.bytesUsed += it.cost
		v.totalEntries++
		v.totalBytes += it.cost
		if isSecretPlaceholder(pClone) && len(oClone) >= 8 {
			bucket.secretsDirty = true
			bucket.secretsVersion++
		}
	}
	v.mu.Unlock()

	if hasBacking && len(toSync) > 0 {
		if gcm, scopeKey, ok := deriveVaultKeys(hmacKey); ok {
			encMap := make(map[string][]byte, len(toSync))
			for _, item := range toSync {
				if blob, encOK := encryptVaultRecord(gcm, scope, item.placeholder, item.original, item.category, item.expiresAt); encOK {
					encMap[item.placeholder] = blob
				}
			}
			if len(encMap) > 0 {
				store.SaveScopeEntries(hashVaultScope(scopeKey, scope), encMap, v.ttl)
			}
		}
	}
	return novelTotal, novelSevere
}

func (v *PlaceholderVault) purgeExpiredInBucketLocked(scope string, bucket *vaultScopeBucket, nowNano int64) {
	if bucket == nil {
		return
	}
	for k, entry := range bucket.entries {
		if entry.expiresAt <= nowNano {
			v.deleteBucketEntryLocked(bucket, k, entry)
		}
	}
	if len(bucket.entries) == 0 && scope != "" {
		bucket.secretMatcher = nil
		bucket.secretsDirty = false
		bucket.matcherMinExpiresAt = 0
		bucket.secretsVersion++
	}
}

func (v *PlaceholderVault) deleteBucketEntryLocked(bucket *vaultScopeBucket, key string, entry vaultEntry) {
	cost := entryByteCost(key, entry.original)
	delete(bucket.entries, key)
	bucket.bytesUsed = max(0, bucket.bytesUsed-cost)
	v.totalEntries = max(0, v.totalEntries-1)
	v.totalBytes = max(0, v.totalBytes-cost)
	if isSecretPlaceholder(key) {
		bucket.secretsDirty = true
		bucket.secretsVersion++
	}
}

type bucketSeqEntry struct {
	key   string
	entry vaultEntry
}

type globalSeqEntry struct {
	scope    string
	bucket   *vaultScopeBucket
	key      string
	entry    vaultEntry
	isActive bool
}

func (v *PlaceholderVault) ensureBucketSpaceLocked(scope string, bucket *vaultScopeBucket, protected map[string]struct{}, needEntries, needBytes int, nowNano int64) {
	if len(bucket.entries)+needEntries <= v.maxPerScope && bucket.bytesUsed+needBytes <= v.maxScopeBytes {
		return
	}
	v.purgeExpiredInBucketLocked(scope, bucket, nowNano)
	if len(bucket.entries)+needEntries <= v.maxPerScope && bucket.bytesUsed+needBytes <= v.maxScopeBytes {
		return
	}
	cands := make([]bucketSeqEntry, 0, len(bucket.entries))
	for k, entry := range bucket.entries {
		if protected != nil {
			if _, ok := protected[k]; ok {
				continue
			}
		}
		cands = append(cands, bucketSeqEntry{key: k, entry: entry})
	}
	slices.SortFunc(cands, func(a, b bucketSeqEntry) int {
		return cmp.Compare(a.entry.seq, b.entry.seq)
	})
	for _, c := range cands {
		if len(bucket.entries)+needEntries <= v.maxPerScope && bucket.bytesUsed+needBytes <= v.maxScopeBytes {
			break
		}
		v.deleteBucketEntryLocked(bucket, c.key, c.entry)
	}
}

func (v *PlaceholderVault) ensureGlobalSpaceLocked(activeScope string, activeProtected map[string]struct{}, needEntries, needBytes int, nowNano int64) {
	if v.totalEntries+needEntries <= v.maxEntries && v.totalBytes+needBytes <= v.maxTotalBytes {
		return
	}
	for sc, b := range v.scopes {
		v.purgeExpiredInBucketLocked(sc, b, nowNano)
		if sc != activeScope && len(b.entries) == 0 {
			delete(v.scopes, sc)
		}
	}
	if v.totalEntries+needEntries <= v.maxEntries && v.totalBytes+needBytes <= v.maxTotalBytes {
		return
	}
	cands := make([]globalSeqEntry, 0, v.totalEntries)
	for sc, b := range v.scopes {
		isActive := sc == activeScope
		for k, entry := range b.entries {
			if isActive && activeProtected != nil {
				if _, ok := activeProtected[k]; ok {
					continue
				}
			}
			cands = append(cands, globalSeqEntry{
				scope:    sc,
				bucket:   b,
				key:      k,
				entry:    entry,
				isActive: isActive,
			})
		}
	}
	// Evict idle scopes before activeScope, oldest entry sequence first.
	slices.SortFunc(cands, func(a, b globalSeqEntry) int {
		if a.isActive != b.isActive {
			if !a.isActive {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.entry.seq, b.entry.seq)
	})
	for _, c := range cands {
		if v.totalEntries+needEntries <= v.maxEntries && v.totalBytes+needBytes <= v.maxTotalBytes {
			break
		}
		v.deleteBucketEntryLocked(c.bucket, c.key, c.entry)
		if !c.isActive && len(c.bucket.entries) == 0 {
			delete(v.scopes, c.scope)
		}
	}
}

func (v *PlaceholderVault) evictScopesLocked(nowNano int64, count int) {
	for sc, b := range v.scopes {
		v.purgeExpiredInBucketLocked(sc, b, nowNano)
		if len(b.entries) == 0 {
			delete(v.scopes, sc)
		}
	}
	for range count {
		if len(v.scopes) < v.maxScopes {
			return
		}
		lruScope := ""
		var lruSeq uint64
		for sc, b := range v.scopes {
			seq := b.lastAccessSeq.Load()
			if lruScope == "" || seq < lruSeq {
				lruScope = sc
				lruSeq = seq
			}
		}
		if lruScope == "" {
			return
		}
		if b := v.scopes[lruScope]; b != nil {
			for k, entry := range b.entries {
				v.deleteBucketEntryLocked(b, k, entry)
			}
		}
		delete(v.scopes, lruScope)
	}
}

func (v *PlaceholderVault) hydrateScopeFromL2(scope string, nowNano int64, forceRefresh bool) {
	store, hmacKey := v.activeBacking()
	if store == nil {
		return
	}
	v.mu.RLock()
	b := v.scopes[scope]
	if b != nil {
		if nowNano < b.l2RetryAfterNano || (!forceRefresh && b.hydratedFromL2) {
			v.mu.RUnlock()
			return
		}
	}
	v.mu.RUnlock()

	gcm, scopeKey, ok := deriveVaultKeys(hmacKey)
	if !ok {
		return
	}
	rawEntries, loadOK := store.LoadScopeEntries(hashVaultScope(scopeKey, scope))

	type decryptedItem struct {
		placeholder string
		original    string
		category    string
		expiresAt   int64
		cost        int
		legacyV1    bool
	}
	var loaded []decryptedItem
	if loadOK {
		for ph, blob := range rawEntries {
			if !isMaskPlaceholder(ph) {
				continue
			}
			orig, cat, exp, isLegacyV1, decOK := decryptVaultRecord(gcm, scope, ph, blob, v.maxValueBytes)
			if !decOK || exp <= nowNano {
				continue
			}
			cost := entryByteCost(ph, orig)
			if cost > v.maxScopeBytes || cost > v.maxTotalBytes {
				continue
			}
			if cat == "" && isSecretPlaceholder(ph) {
				cat = CategorySecretKeyword
			}
			loaded = append(loaded, decryptedItem{
				placeholder: ph,
				original:    orig,
				category:    cat,
				expiresAt:   exp,
				cost:        cost,
				legacyV1:    isLegacyV1,
			})
		}
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	bucket := v.scopes[scope]
	if bucket == nil {
		if len(v.scopes) >= v.maxScopes {
			v.evictScopesLocked(nowNano, 1)
		}
		bucket = &vaultScopeBucket{
			entries: make(map[string]vaultEntry, min(len(loaded), v.maxPerScope)),
		}
		v.scopes[scope] = bucket
	}
	bucket.lastAccessSeq.Store(v.seq.Add(1))
	if !loadOK {
		bucket.l2RetryAfterNano = nowNano + vaultL2RetryBackoffNs
		return
	}
	bucket.l2RetryAfterNano = nowNano + vaultL2RefreshCooldownNs
	bucket.hydratedFromL2 = true
	if len(loaded) == 0 {
		return
	}

	v.purgeExpiredInBucketLocked(scope, bucket, nowNano)
	needEntries := 0
	needBytes := 0
	for _, it := range loaded {
		if prev, exists := bucket.entries[it.placeholder]; exists {
			if prev.expiresAt >= it.expiresAt {
				continue
			}
			if delta := it.cost - entryByteCost(it.placeholder, prev.original); delta > 0 {
				needBytes += delta
			}
		} else {
			needEntries++
			needBytes += it.cost
		}
	}
	if needEntries > 0 || needBytes > 0 {
		v.ensureBucketSpaceLocked(scope, bucket, nil, needEntries, needBytes, nowNano)
		v.ensureGlobalSpaceLocked(scope, nil, needEntries, needBytes, nowNano)
	}

	for _, it := range loaded {
		if prev, exists := bucket.entries[it.placeholder]; exists {
			if prev.expiresAt >= it.expiresAt {
				continue
			}
			delta := it.cost - entryByteCost(it.placeholder, prev.original)
			if delta > 0 && (bucket.bytesUsed+delta > v.maxScopeBytes || v.totalBytes+delta > v.maxTotalBytes) {
				continue
			}
			bucket.entries[it.placeholder] = vaultEntry{
				original:   strings.Clone(it.original),
				category:   it.category,
				expiresAt:  it.expiresAt,
				seq:        v.seq.Add(1),
				l2SyncedAt: nowNano,
				legacyV1:   it.legacyV1,
			}
			bucket.bytesUsed = max(0, bucket.bytesUsed+delta)
			v.totalBytes = max(0, v.totalBytes+delta)
			if isSecretPlaceholder(it.placeholder) && len(it.original) >= 8 {
				bucket.secretsDirty = true
				bucket.secretsVersion++
			}
			continue
		}
		if len(bucket.entries) >= v.maxPerScope || v.totalEntries >= v.maxEntries ||
			bucket.bytesUsed+it.cost > v.maxScopeBytes || v.totalBytes+it.cost > v.maxTotalBytes {
			continue
		}
		pClone := strings.Clone(it.placeholder)
		oClone := strings.Clone(it.original)
		bucket.entries[pClone] = vaultEntry{
			original:   oClone,
			category:   it.category,
			expiresAt:  it.expiresAt,
			seq:        v.seq.Add(1),
			l2SyncedAt: nowNano,
			legacyV1:   it.legacyV1,
		}
		bucket.bytesUsed += it.cost
		v.totalEntries++
		v.totalBytes += it.cost
		if isSecretPlaceholder(pClone) && len(oClone) >= 8 {
			bucket.secretsDirty = true
			bucket.secretsVersion++
		}
	}
}

func (v *PlaceholderVault) Lookup(scope, placeholder string) (string, bool) {
	if v == nil || !isMaskPlaceholder(placeholder) {
		return "", false
	}
	if scope == "" {
		scope = "anon"
	}
	nowNano := time.Now().UnixNano()
	v.mu.RLock()
	bucket := v.scopes[scope]
	var entry vaultEntry
	var ok bool
	canHydrate := false
	forceRefresh := false
	if bucket == nil {
		canHydrate = true
	} else {
		entry, ok = bucket.entries[placeholder]
		if ok && entry.expiresAt > nowNano {
			bucket.lastAccessSeq.Store(v.seq.Add(1))
		} else if !bucket.hydratedFromL2 {
			canHydrate = nowNano >= bucket.l2RetryAfterNano
		} else if nowNano >= bucket.l2RetryAfterNano {
			canHydrate = true
			forceRefresh = true
		}
	}
	v.mu.RUnlock()
	if ok && entry.expiresAt > nowNano {
		return entry.original, true
	}
	if !canHydrate {
		return "", false
	}
	v.hydrateScopeFromL2(scope, nowNano, forceRefresh)
	v.mu.RLock()
	bucket = v.scopes[scope]
	if bucket == nil {
		v.mu.RUnlock()
		return "", false
	}
	entry, ok = bucket.entries[placeholder]
	if ok && entry.expiresAt > nowNano {
		bucket.lastAccessSeq.Store(v.seq.Add(1))
	}
	v.mu.RUnlock()
	if !ok || entry.expiresAt <= nowNano {
		return "", false
	}
	return entry.original, true
}

// KnownSecretsMatcher returns a cached, case-sensitive literal matcher for
// non-expired "[SECRET_...]" originals (>= 8 bytes) previously recorded under
// scope so secrets unmasked into CLI flags or headers are re-masked on turn 2+.
// Matcher compilation runs outside v.mu so concurrent requests do not stall.
func (v *PlaceholderVault) KnownSecretsMatcher(scope string) *KnownSecretsMatcher {
	if v == nil {
		return nil
	}
	if scope == "" {
		scope = "anon"
	}
	nowNano := time.Now().UnixNano()

	v.mu.RLock()
	bucket := v.scopes[scope]
	needHydrate := bucket == nil || (!bucket.hydratedFromL2 && nowNano >= bucket.l2RetryAfterNano)
	if !needHydrate {
		if bucket == nil || len(bucket.entries) == 0 {
			v.mu.RUnlock()
			return nil
		}
		bucket.lastAccessSeq.Store(v.seq.Add(1))
		if !bucket.secretsDirty && (bucket.matcherMinExpiresAt == 0 || nowNano < bucket.matcherMinExpiresAt) {
			m := bucket.secretMatcher
			v.mu.RUnlock()
			return m
		}
	}
	v.mu.RUnlock()

	if needHydrate {
		v.hydrateScopeFromL2(scope, nowNano, false)
	}

	v.mu.Lock()
	bucket = v.scopes[scope]
	if bucket == nil || len(bucket.entries) == 0 {
		v.mu.Unlock()
		return nil
	}
	v.purgeExpiredInBucketLocked(scope, bucket, nowNano)
	if len(bucket.entries) == 0 {
		v.mu.Unlock()
		return nil
	}
	bucket.lastAccessSeq.Store(v.seq.Add(1))
	if !bucket.secretsDirty && (bucket.matcherMinExpiresAt == 0 || nowNano < bucket.matcherMinExpiresAt) {
		m := bucket.secretMatcher
		v.mu.Unlock()
		return m
	}
	var snapshot []KnownSecret
	var minExp int64
	for k, entry := range bucket.entries {
		if entry.expiresAt <= nowNano || !isSecretPlaceholder(k) || !isEligibleVaultKnownSecret(entry.original) {
			continue
		}
		if minExp == 0 || entry.expiresAt < minExp {
			minExp = entry.expiresAt
		}
		cat := entry.category
		if cat == "" {
			cat = CategorySecretKeyword
		}
		// Pre-v2 L2 entries stored password and intranet-DSN matches under
		// secret_keyword / connection_string; keep them for response Unmask
		// without re-masking them via KnownSecrets.
		if entry.legacyV1 && (cat == CategorySecretKeyword || cat == CategoryConnectionString) {
			continue
		}
		snapshot = append(snapshot, KnownSecret{
			Value:    entry.original,
			Category: cat,
		})
	}
	ver := bucket.secretsVersion
	v.mu.Unlock()

	compiled := CompileKnownSecretsMatcher(snapshot)

	v.mu.Lock()
	if b := v.scopes[scope]; b != nil && b.secretsVersion == ver {
		b.secretMatcher = compiled
		b.secretsDirty = false
		b.matcherMinExpiresAt = minExp
	}
	v.mu.Unlock()
	return compiled
}

const maxBufferedToolStringBytes = 1 << 20
const maxResponseWalkDepth = 512

// jsonArgStreamState buffers each JSON string literal inside streamed tool
// arguments up to maxBufferedToolStringBytes so complete string values match
// .done / non-streaming unmasking byte-for-byte, falling back to 1-layer
// streaming unmasking only if a single string exceeds the buffer cap or is
// truncated before its closing quote.
type jsonArgStreamState struct {
	inStr     bool
	esc       bool
	overflow  bool
	strBuf    strings.Builder
	phPending string
	escTail   [6]byte
	escLen    int
}

func (t *jsonArgStreamState) hasBuffered() bool {
	return t.strBuf.Len() > 0 || t.escLen > 0 || t.phPending != ""
}

func (t *jsonArgStreamState) advanceChunk(s *ResponseUnmaskSession, chunk string) string {
	if chunk == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(chunk))
	for i := 0; i < len(chunk); {
		if !t.inStr {
			pos := strings.IndexByte(chunk[i:], '"')
			if pos < 0 {
				out.WriteString(chunk[i:])
				break
			}
			out.WriteString(chunk[i : i+pos+1])
			t.inStr = true
			t.esc = false
			t.overflow = false
			t.escLen = 0
			t.phPending = ""
			t.strBuf.Reset()
			i += pos + 1
			continue
		}

		if t.overflow {
			i += t.advanceOverflow(&out, s, chunk[i:])
			continue
		}

		if t.esc {
			t.strBuf.WriteByte(chunk[i])
			t.esc = false
			i++
		} else {
			rel := strings.IndexAny(chunk[i:], `\"`)
			if rel < 0 {
				t.strBuf.WriteString(chunk[i:])
				i = len(chunk)
			} else if chunk[i+rel] == '\\' {
				t.strBuf.WriteString(chunk[i : i+rel+1])
				t.esc = true
				i += rel + 1
			} else {
				t.strBuf.WriteString(chunk[i : i+rel])
				out.WriteString(s.unmaskOuterJSONStringInner(t.strBuf.String()))
				out.WriteByte('"')
				t.strBuf.Reset()
				t.inStr = false
				i += rel + 1
				continue
			}
		}

		if !t.esc && t.strBuf.Len() > maxBufferedToolStringBytes {
			t.switchToOverflow(&out, s)
		}
	}
	return out.String()
}

func (t *jsonArgStreamState) flush(s *ResponseUnmaskSession) string {
	if !t.inStr && t.strBuf.Len() == 0 && t.escLen == 0 && t.phPending == "" {
		return ""
	}
	var out strings.Builder
	if t.overflow {
		if t.phPending != "" {
			out.WriteString(t.phPending)
			t.phPending = ""
		}
		if t.escLen > 0 {
			out.Write(t.escTail[:t.escLen])
			t.escLen = 0
		}
		t.inStr = false
		t.overflow = false
		return out.String()
	}
	if t.strBuf.Len() > 0 {
		rawInner := t.strBuf.String()
		t.strBuf.Reset()
		prefix, escTail := splitRawEscapeTail(rawInner)
		out.WriteString(s.unmaskPartialJSONStringInner(prefix, nil))
		out.WriteString(escTail)
	}
	t.inStr = false
	t.esc = false
	return out.String()
}

func (t *jsonArgStreamState) switchToOverflow(out *strings.Builder, s *ResponseUnmaskSession) {
	rawInner := t.strBuf.String()
	t.strBuf.Reset()
	t.overflow = true
	prefix, escTail := splitRawEscapeTail(rawInner)
	if escTail != "" {
		t.escLen = copy(t.escTail[:], escTail)
	}
	out.WriteString(s.unmaskPartialJSONStringInner(prefix, &t.phPending))
}

func (t *jsonArgStreamState) advanceOverflow(out *strings.Builder, s *ResponseUnmaskSession, rest string) int {
	for i := 0; i < len(rest); i++ {
		b := rest[i]
		if t.escLen > 0 {
			t.escTail[t.escLen] = b
			t.escLen++
			if t.escLen == 2 {
				if b == 'u' {
					continue
				}
				unit := string(t.escTail[:2])
				t.escLen = 0
				t.feedOverflowUnit(out, s, unit)
				continue
			}
			if !isHexByte(b) {
				rawEsc := string(t.escTail[:t.escLen])
				t.escLen = 0
				if t.phPending != "" {
					out.WriteString(t.phPending)
					t.phPending = ""
				}
				out.WriteString(rawEsc)
				continue
			}
			if t.escLen == 6 {
				unit := string(t.escTail[:6])
				t.escLen = 0
				t.feedOverflowUnit(out, s, unit)
			}
			continue
		}
		if b == '\\' {
			t.escTail[0] = '\\'
			t.escLen = 1
			continue
		}
		if b == '"' {
			if t.phPending != "" {
				out.WriteString(t.phPending)
				t.phPending = ""
			}
			out.WriteByte('"')
			t.inStr = false
			t.overflow = false
			return i + 1
		}
		if t.phPending == "" && b != '[' {
			out.WriteByte(b)
			continue
		}
		t.feedOverflowUnit(out, s, rest[i:i+1])
	}
	return len(rest)
}

func (t *jsonArgStreamState) feedOverflowUnit(out *strings.Builder, s *ResponseUnmaskSession, unit string) {
	if strings.EqualFold(unit, `\u005b`) {
		unit = "["
	}
	if t.phPending != "" {
		if len(unit) != 1 {
			out.WriteString(t.phPending)
			t.phPending = ""
			out.WriteString(unit)
			return
		}
		if unit[0] == '[' {
			out.WriteString(t.phPending)
			t.phPending = "["
			return
		}
		cand := t.phPending + unit
		if len(cand) >= 12 && unit[0] == ']' && isMaskPlaceholder(cand) {
			t.phPending = ""
			if orig, ok := s.lookupAndTrack(cand); ok {
				out.Write(appendJSONStringInner(nil, orig))
			} else {
				out.WriteString(cand)
			}
			return
		}
		if isPossiblePlaceholderPrefix(cand) {
			t.phPending = cand
			return
		}
		out.WriteString(t.phPending)
		t.phPending = ""
		out.WriteString(unit)
		return
	}
	if unit == "[" {
		t.phPending = "["
		return
	}
	out.WriteString(unit)
}

func splitRawEscapeTail(s string) (prefix, tail string) {
	n := len(s)
	if n == 0 {
		return "", ""
	}
	countBackslashes := func(end int) int {
		bs := 0
		for end-bs > 0 && s[end-bs-1] == '\\' {
			bs++
		}
		return bs
	}
	if s[n-1] == '\\' {
		if countBackslashes(n)%2 == 1 {
			return s[:n-1], s[n-1:]
		}
		return s, ""
	}
	for k := 2; k <= 5 && k <= n; k++ {
		idx := n - k
		if s[idx] == '\\' && s[idx+1] == 'u' {
			allHex := true
			for j := idx + 2; j < n; j++ {
				if !isHexByte(s[j]) {
					allHex = false
					break
				}
			}
			if allHex && countBackslashes(idx+1)%2 == 1 {
				return s[:idx], s[idx:]
			}
		}
	}
	return s, ""
}

func (s *ResponseUnmaskSession) unmaskOuterJSONStringInner(rawInner string) string {
	if rawInner == "" || !mayContainPlaceholderBytes([]byte(rawInner)) {
		return rawInner
	}
	lit := make([]byte, 0, len(rawInner)+2)
	lit = append(lit, '"')
	lit = append(lit, rawInner...)
	lit = append(lit, '"')
	decoded, ok := decodeJSONString(lit)
	if !ok || decoded == "" {
		return rawInner
	}
	if nestedPatched, nestedOK, nestedChanged := s.tryUnmaskStructuredJSONDoc(decoded, 1); nestedOK {
		if !nestedChanged {
			return rawInner
		}
		return string(appendJSONStringInner(nil, nestedPatched))
	}
	if unmasked, changed := UnmaskText(decoded, s.lookupAndTrack, false); changed {
		return string(appendJSONStringInner(nil, unmasked))
	}
	return rawInner
}

func (s *ResponseUnmaskSession) unmaskPartialJSONStringInner(prefix string, holdPending *string) string {
	if prefix == "" {
		return ""
	}
	lit := make([]byte, 0, len(prefix)+2)
	lit = append(lit, '"')
	lit = append(lit, prefix...)
	lit = append(lit, '"')
	decoded, ok := decodeJSONString(lit)
	if !ok {
		unmasked, _ := UnmaskText(prefix, s.lookupAndTrack, true)
		return unmasked
	}
	ready := decoded
	if holdPending != nil {
		searchStart := max(0, len(decoded)-(maxPlaceholderLen-1))
		for idx := searchStart; idx < len(decoded); idx++ {
			if decoded[idx] == '[' && isPossiblePlaceholderPrefix(decoded[idx:]) {
				*holdPending = decoded[idx:]
				ready = decoded[:idx]
				break
			}
		}
	}
	unmasked, changed := UnmaskText(ready, s.lookupAndTrack, false)
	if !changed && (holdPending == nil || *holdPending == "") {
		return prefix
	}
	return string(appendJSONStringInner(nil, unmasked))
}

type streamSlot struct {
	pending    string
	isJSONArgs bool
	argState   jsonArgStreamState
	// Metadata for synthesizing terminal delta events if a stream ends early.
	streamID string
	itemID   string
	outIdx   string
	cntIdx   string
	sumIdx   string
}

// ResponseUnmaskSession restores "[PREFIX_8hex]" placeholders in upstream model
// responses (HTTP JSON, SSE streams, and WebSocket events) back to original
// client values while leaving signed reasoning/thinking blocks and protocol IDs
// untouched.
type ResponseUnmaskSession struct {
	scopeKey       string
	local          map[string]string
	localCats      map[string]string
	vault          *PlaceholderVault
	novelTotal     int
	novelSevere    int
	unresolvedMu   sync.Mutex
	unresolvedSeen map[string]struct{}
	unresolved     atomic.Int64

	mu         sync.Mutex
	slots      map[string]*streamSlot
	pendingCnt int
}

// OutboundVerification captures wire-level verification of the serialized
// upstream request payload immediately before transmission.
type OutboundVerification struct {
	Verified      bool
	Bytes         int
	SHA256        string
	ResidualCount int
}

func NewResponseUnmaskSession(scopeKey string, mappings map[string]string, vault *PlaceholderVault) *ResponseUnmaskSession {
	return NewResponseUnmaskSessionWithCategories(scopeKey, mappings, nil, vault)
}

func NewResponseUnmaskSessionWithCategories(scopeKey string, mappings map[string]string, categories map[string]string, vault *PlaceholderVault) *ResponseUnmaskSession {
	if vault == nil {
		vault = DefaultVault
	}
	localCopy := make(map[string]string, min(len(mappings), vault.maxPerScope))
	var localCats map[string]string
	if len(categories) > 0 {
		localCats = make(map[string]string, min(len(mappings), vault.maxPerScope))
	}
	localBytes := 0
	for k, val := range mappings {
		if val == "" || len(val) > vault.maxValueBytes || !isMaskPlaceholder(k) {
			continue
		}
		cost := entryByteCost(k, val)
		if len(localCopy) >= vault.maxPerScope || localBytes+cost > vault.maxScopeBytes {
			continue
		}
		clonedK := strings.Clone(k)
		localCopy[clonedK] = strings.Clone(val)
		if localCats != nil {
			if cat := categories[k]; cat != "" {
				localCats[clonedK] = strings.Clone(cat)
			}
		}
		localBytes += cost
	}
	novelTotal, novelSevere := 0, 0
	if len(mappings) > 0 {
		novelTotal, novelSevere = vault.RecordMappingsWithNovelty(scopeKey, mappings, categories)
	}
	return &ResponseUnmaskSession{
		scopeKey:    scopeKey,
		local:       localCopy,
		localCats:   localCats,
		vault:       vault,
		novelTotal:  novelTotal,
		novelSevere: novelSevere,
	}
}

func (s *ResponseUnmaskSession) NovelSevereCount() int {
	if s == nil {
		return 0
	}
	return s.novelSevere
}

func (s *ResponseUnmaskSession) NovelTotalCount() int {
	if s == nil {
		return 0
	}
	return s.novelTotal
}

// HasMappings reports whether this session holds at least one placeholder-to-original
// mapping that must be checked for residual originals in outbound payloads.
func (s *ResponseUnmaskSession) HasMappings() bool {
	return s != nil && len(s.local) > 0
}

// VerifyOutboundPayload computes the SHA-256 digest of the final serialized
// upstream request body and checks that none of the sensitive originals mapped
// in this request appear on the wire in raw UTF-8, JSON-escaped, or \uXXXX form.
func (s *ResponseUnmaskSession) VerifyOutboundPayload(body []byte) OutboundVerification {
	if s == nil || len(s.local) == 0 || len(body) == 0 {
		return OutboundVerification{}
	}
	sum := sha256.Sum256(body)
	shaHex := hex.EncodeToString(sum[:])
	residual := 0
	checked := make(map[string]struct{}, len(s.local))
	for ph, orig := range s.local {
		if orig == "" {
			continue
		}
		// Contextual-slot secrets (short or plain-word passwords in DSNs or
		// key=value assignments) are intentionally masked only at their
		// credential slot and excluded from global KnownSecrets replacement.
		// Skip unanchored substring checks for those values; structural
		// InspectFinalOutboundJSON still catches any unmasked credential slot.
		if isSecretPlaceholder(ph) && !strings.HasPrefix(orig, "-----BEGIN ") &&
			!reSecretPrefix.MatchString(orig) && !reJWT.MatchString(orig) {
			cat := s.localCats[ph]
			isContextualSlot := cat == "" || cat == CategoryPassword || cat == CategoryConnectionString || cat == CategorySecretKeyword
			if isContextualSlot && !isEligibleVaultKnownSecret(orig) {
				continue
			}
		}
		if _, seen := checked[orig]; seen {
			continue
		}
		checked[orig] = struct{}{}
		accept := outboundResidualBoundaryAccept(ph, s.localCats[ph], orig)
		rawNeedle := []byte(orig)
		if containsWithBoundary(body, rawNeedle, accept) {
			residual++
			continue
		}
		if esc := appendJSONStringInner(nil, orig); !bytes.Equal(esc, rawNeedle) && containsWithBoundary(body, esc, accept) {
			residual++
			continue
		}
		if uLower, uUpper, hasNonASCII := appendASCIIUnicodeEscapes(orig); hasNonASCII {
			if bytes.Contains(body, uLower) || (!bytes.Equal(uUpper, uLower) && bytes.Contains(body, uUpper)) {
				residual++
			}
		}
	}
	return OutboundVerification{
		Verified:      residual == 0,
		Bytes:         len(body),
		SHA256:        shaHex,
		ResidualCount: residual,
	}
}

func containsWithBoundary(body, needle []byte, accept func(body []byte, start, end int) bool) bool {
	if len(needle) == 0 || len(needle) > len(body) {
		return false
	}
	if accept == nil {
		return bytes.Contains(body, needle)
	}
	offset := 0
	for offset <= len(body)-len(needle) {
		idx := bytes.Index(body[offset:], needle)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(needle)
		if accept(body, start, end) {
			return true
		}
		offset = start + 1
	}
	return false
}

func decodedJSONPrevByte(body []byte, start int) (byte, bool) {
	if start <= 0 {
		return 0, false
	}
	b := body[start-1]
	bs := 0
	for j := start - 2; j >= 0 && body[j] == '\\'; j-- {
		bs++
	}
	if bs%2 == 1 {
		switch b {
		case 'n':
			return '\n', true
		case 'r':
			return '\r', true
		case 't':
			return '\t', true
		case 'b':
			return '\b', true
		case 'f':
			return '\f', true
		case '"', '/', '\\':
			return b, true
		}
	}
	return b, true
}

func decodedJSONNextByte(body []byte, end int) (byte, bool) {
	if end >= len(body) {
		return 0, false
	}
	b := body[end]
	if b == '\\' && end+1 < len(body) {
		switch body[end+1] {
		case 'n':
			return '\n', true
		case 'r':
			return '\r', true
		case 't':
			return '\t', true
		case 'b':
			return '\b', true
		case 'f':
			return '\f', true
		case '"', '/', '\\':
			return body[end+1], true
		}
	}
	return b, true
}

func outboundResidualBoundaryAccept(ph, cat, orig string) func(body []byte, start, end int) bool {
	switch {
	case strings.HasPrefix(ph, "["+PlaceholderHost+"_") || cat == CategoryPrivateIP:
		return func(body []byte, start, end int) bool {
			if prev, ok := decodedJSONPrevByte(body, start); ok {
				if isASCIIDigit(prev) || (prev == '.' && start >= 2 && isASCIIDigit(body[start-2])) {
					return false
				}
			}
			if next, ok := decodedJSONNextByte(body, end); ok {
				if isASCIIDigit(next) || (next == '.' && end+1 < len(body) && isASCIIDigit(body[end+1])) {
					return false
				}
			}
			return true
		}
	case strings.HasPrefix(ph, "["+PlaceholderEntity+"_") || cat == CategoryDictionary:
		if !isAllASCII(orig) {
			return nil
		}
		hasSeparator := strings.ContainsAny(orig, "./\\-")
		return func(body []byte, start, end int) bool {
			if prev, ok := decodedJSONPrevByte(body, start); ok && isIdentifierOrPathNeighbor(prev, !hasSeparator) {
				return false
			}
			if next, ok := decodedJSONNextByte(body, end); ok && isIdentifierOrPathNeighbor(next, !hasSeparator) {
				return false
			}
			return true
		}
	case strings.HasPrefix(ph, "["+PlaceholderPhone+"_") || strings.HasPrefix(ph, "["+PlaceholderBankCard+"_") ||
		cat == CategoryPhone || cat == CategoryBankCard:
		return func(body []byte, start, end int) bool {
			if prev, ok := decodedJSONPrevByte(body, start); ok {
				if isASCIIDigit(prev) || (prev == '.' && start >= 2 && isASCIIDigit(body[start-2])) {
					return false
				}
			}
			if next, ok := decodedJSONNextByte(body, end); ok && isASCIIDigit(next) {
				return false
			}
			return true
		}
	case strings.HasPrefix(ph, "["+PlaceholderIDCard+"_") || strings.HasPrefix(ph, "["+PlaceholderUSCC+"_") ||
		cat == CategoryIDCard || cat == CategoryUSCC:
		return func(body []byte, start, end int) bool {
			if prev, ok := decodedJSONPrevByte(body, start); ok {
				if isASCIIAlnum(prev) || (prev == '.' && start >= 2 && isASCIIDigit(body[start-2])) {
					return false
				}
			}
			if next, ok := decodedJSONNextByte(body, end); ok && isASCIIAlnum(next) {
				return false
			}
			return true
		}
	case isSecretPlaceholder(ph) && len(orig) < 16 && isAllASCIIAlnum(orig):
		return func(body []byte, start, end int) bool {
			if next, ok := decodedJSONNextByte(body, end); ok && isASCIIWord(next) {
				return false
			}
			if prev, ok := decodedJSONPrevByte(body, start); ok {
				if isASCIIWord(prev) {
					cliPasswordFlag := (start == 2 && string(body[:2]) == "-p") ||
						(start >= 3 && string(body[start-2:start]) == "-p" && isRegexSpace(body[start-3]))
					if !cliPasswordFlag {
						return false
					}
				}
				if prev == '/' {
					if next, ok := decodedJSONNextByte(body, end); ok && (next == '/' || next == '.') {
						return false
					}
				}
			}
			return true
		}
	default:
		return nil
	}
}

func appendASCIIUnicodeEscapes(s string) (lower, upper []byte, hasNonASCII bool) {
	for i := range len(s) {
		if s[i] >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return nil, nil, false
	}
	const upperHex = "0123456789ABCDEF"
	lower = make([]byte, 0, len(s)*2)
	upper = make([]byte, 0, len(s)*2)
	writeU16 := func(v uint16) {
		lower = append(lower, '\\', 'u', hexDigits[(v>>12)&0xf], hexDigits[(v>>8)&0xf], hexDigits[(v>>4)&0xf], hexDigits[v&0xf])
		upper = append(upper, '\\', 'u', upperHex[(v>>12)&0xf], upperHex[(v>>8)&0xf], upperHex[(v>>4)&0xf], upperHex[v&0xf])
	}
	for _, r := range s {
		if r < 0x80 {
			lower = appendJSONStringInner(lower, string(r))
			upper = appendJSONStringInner(upper, string(r))
			continue
		}
		if r <= 0xffff {
			writeU16(uint16(r))
			continue
		}
		// UTF-16 surrogate pair for supplementary planes.
		r -= 0x10000
		writeU16(0xd800 + uint16((r>>10)&0x3ff))
		writeU16(0xdc00 + uint16(r&0x3ff))
	}
	return lower, upper, true
}

func (s *ResponseUnmaskSession) Lookup(placeholder string) (string, bool) {
	if s == nil || !isMaskPlaceholder(placeholder) {
		return "", false
	}
	if val, ok := s.local[placeholder]; ok {
		return val, true
	}
	if s.vault != nil {
		return s.vault.Lookup(s.scopeKey, placeholder)
	}
	return "", false
}

func (s *ResponseUnmaskSession) lookupAndTrack(placeholder string) (string, bool) {
	if s == nil || !isMaskPlaceholder(placeholder) {
		return "", false
	}
	if val, ok := s.local[placeholder]; ok {
		return val, true
	}
	s.unresolvedMu.Lock()
	if s.unresolvedSeen != nil {
		if _, seen := s.unresolvedSeen[placeholder]; seen {
			s.unresolvedMu.Unlock()
			return "", false
		}
	}
	s.unresolvedMu.Unlock()

	if s.vault != nil {
		if val, ok := s.vault.Lookup(s.scopeKey, placeholder); ok {
			return val, true
		}
	}

	s.unresolvedMu.Lock()
	if s.unresolvedSeen == nil {
		s.unresolvedSeen = make(map[string]struct{}, 4)
	}
	if _, exists := s.unresolvedSeen[placeholder]; !exists {
		s.unresolvedSeen[placeholder] = struct{}{}
		s.unresolved.Add(1)
	}
	s.unresolvedMu.Unlock()
	return "", false
}

// TakeUnresolvedCount atomically returns and resets the count of unique
// syntactically valid "[PREFIX_8hex]" placeholders encountered in responses that
// had no matching entry in the session or vault (e.g. after restart or TTL expiry).
func (s *ResponseUnmaskSession) TakeUnresolvedCount() int {
	if s == nil {
		return 0
	}
	s.unresolvedMu.Lock()
	s.unresolvedSeen = nil
	cnt := int(s.unresolved.Swap(0))
	s.unresolvedMu.Unlock()
	return cnt
}

func (s *ResponseUnmaskSession) HasPending() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pendingCnt > 0 {
		return true
	}
	for _, slot := range s.slots {
		if slot != nil && (slot.pending != "" || (slot.isJSONArgs && slot.argState.hasBuffered())) {
			return true
		}
	}
	return false
}

func mayContainPlaceholderBytes(b []byte) bool {
	return bytes.IndexByte(b, '[') >= 0 ||
		bytes.Contains(b, []byte(`\u005b`)) ||
		bytes.Contains(b, []byte(`\u005B`))
}

func escapeForJSONDepth(s string, depth int) string {
	switch {
	case depth <= 0:
		return s
	case depth == 1:
		return string(appendJSONStringInner(nil, s))
	default:
		cur := appendJSONStringInner(nil, s)
		for i := 1; i < depth; i++ {
			cur = appendJSONStringInner(nil, string(cur))
		}
		return string(cur)
	}
}

// UnmaskText replaces complete "[PREFIX_8hex]" placeholders in text using
// lookup. When innerJSONEscape is true, restored values are escaped once for
// inclusion inside an already-encoded JSON string.
func UnmaskText(text string, lookup func(string) (string, bool), innerJSONEscape bool) (string, bool) {
	if lookup == nil || strings.IndexByte(text, '[') < 0 {
		return text, false
	}
	depth := 0
	if innerJSONEscape {
		depth = 1
	}
	var out strings.Builder
	changed := false
	cursor := 0
	for i := 0; i < len(text); i++ {
		if text[i] != '[' {
			continue
		}
		endRel := strings.IndexByte(text[i:min(len(text), i+maxPlaceholderLen+1)], ']')
		if endRel < 11 {
			continue
		}
		candEnd := i + endRel + 1
		cand := text[i:candEnd]
		if !isMaskPlaceholder(cand) {
			continue
		}
		orig, ok := lookup(cand)
		if !ok {
			continue
		}
		if !changed {
			out.Grow(len(text) + 16)
			changed = true
		}
		out.WriteString(text[cursor:i])
		out.WriteString(escapeForJSONDepth(orig, depth))
		cursor = candEnd
		i = candEnd - 1
	}
	if !changed {
		return text, false
	}
	out.WriteString(text[cursor:])
	return out.String(), true
}

func isPossiblePlaceholderPrefix(s string) bool {
	if len(s) == 0 || len(s) > maxPlaceholderLen || s[0] != '[' {
		return false
	}
	if len(s) == 1 {
		return true
	}
	for _, pat := range placeholderOpenPrefixes {
		if len(s) <= len(pat) {
			if pat[:len(s)] == s {
				return true
			}
			continue
		}
		if s[:len(pat)] != pat {
			continue
		}
		hexCount := len(s) - len(pat)
		if hexCount > 8 {
			continue
		}
		validHex := true
		for i := len(pat); i < len(s); i++ {
			b := s[i]
			if !isASCIIDigit(b) && (b < 'a' || b > 'f') {
				validHex = false
				break
			}
		}
		if validHex {
			return true
		}
	}
	return false
}

func (s *ResponseUnmaskSession) getOrCreateSlotLocked(slotKey string, isJSONArgs bool) *streamSlot {
	if s.slots == nil {
		s.slots = make(map[string]*streamSlot, 4)
	}
	slot := s.slots[slotKey]
	if slot == nil {
		slot = &streamSlot{isJSONArgs: isJSONArgs}
		s.slots[slotKey] = slot
	} else if isJSONArgs {
		slot.isJSONArgs = true
	}
	return slot
}

func (slot *streamSlot) mergeMeta(meta streamSlot) {
	if meta.streamID != "" {
		slot.streamID = meta.streamID
	}
	if meta.itemID != "" {
		slot.itemID = meta.itemID
	}
	if meta.outIdx != "" {
		slot.outIdx = meta.outIdx
	}
	if meta.cntIdx != "" {
		slot.cntIdx = meta.cntIdx
	}
	if meta.sumIdx != "" {
		slot.sumIdx = meta.sumIdx
	}
}

func (s *ResponseUnmaskSession) feedSlot(slotKey, delta string, isJSONArgs bool, meta streamSlot) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if isJSONArgs {
		slot := s.getOrCreateSlotLocked(slotKey, true)
		slot.mergeMeta(meta)
		out := slot.argState.advanceChunk(s, delta)
		return out, out != delta
	}

	var slot *streamSlot
	if s.slots != nil {
		slot = s.slots[slotKey]
	}
	hadPending := slot != nil && slot.pending != ""

	if !hadPending && strings.IndexByte(delta, '[') < 0 {
		return delta, false
	}

	if strings.IndexByte(delta, '[') >= 0 || hadPending {
		slot = s.getOrCreateSlotLocked(slotKey, false)
		slot.mergeMeta(meta)
	}

	combined := delta
	if hadPending {
		combined = slot.pending + delta
		slot.pending = ""
		s.pendingCnt--
	}

	holdStart := -1
	searchStart := max(0, len(combined)-(maxPlaceholderLen-1))
	for idx := searchStart; idx < len(combined); idx++ {
		if combined[idx] == '[' && isPossiblePlaceholderPrefix(combined[idx:]) {
			holdStart = idx
			break
		}
	}

	ready := combined
	if holdStart >= 0 {
		ready = combined[:holdStart]
		slot.pending = strings.Clone(combined[holdStart:])
		s.pendingCnt++
	}

	unmasked, _ := UnmaskText(ready, s.lookupAndTrack, false)
	return unmasked, unmasked != delta
}

func (s *ResponseUnmaskSession) flushSlot(slotKey string, isJSONArgs bool) (string, streamSlot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.slots == nil {
		return "", streamSlot{}
	}
	slot, ok := s.slots[slotKey]
	if !ok || slot == nil {
		delete(s.slots, slotKey)
		return "", streamSlot{}
	}
	meta := *slot
	delete(s.slots, slotKey)
	if isJSONArgs || slot.isJSONArgs {
		return slot.argState.flush(s), meta
	}
	rem := slot.pending
	slot.pending = ""
	if rem == "" {
		return "", meta
	}
	s.pendingCnt = max(0, s.pendingCnt-1)
	unmasked, _ := UnmaskText(rem, s.lookupAndTrack, false)
	return unmasked, meta
}

func (s *ResponseUnmaskSession) clearAllSlots() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.slots = nil
	s.pendingCnt = 0
}

// UnmaskResponseJSON restores "[PREFIX_8hex]" placeholders across non-streaming
// JSON responses (OpenAI Chat, OpenAI Responses, Claude Messages) while leaving
// signed reasoning/thinking blocks and protocol-level structural IDs untouched.
func (s *ResponseUnmaskSession) UnmaskResponseJSON(raw []byte) []byte {
	if s == nil || len(raw) == 0 || !mayContainPlaceholderBytes(raw) {
		return raw
	}
	pos := skipWS(raw, 0)
	if pos >= len(raw) || raw[pos] != '{' {
		return raw
	}
	var patches []bytePatch
	if _, ok := s.walkProtocolValue(raw, pos, len(raw), 0, &patches); !ok || len(patches) == 0 {
		return raw
	}
	patched, _ := applyBytePatches(raw, patches)
	return patched
}

// isProtectedProtocolKey lists protocol envelope identifiers and signature
// fields that must never be rewritten on response envelopes or output items.
// Tool business payloads (arguments / tool_use.input) use walkToolPayloadValue
// and do NOT apply this filter so tool arguments named "id", "type", "model",
// or "role" unmask identically across streaming deltas and completed payloads.
func isProtectedProtocolKey(key string) bool {
	switch key {
	case "encrypted_content", "signature", "id", "call_id", "item_id",
		"response_id", "previous_response_id", "tool_use_id", "tool_call_id",
		"container_id", "conversation_id", "stream_id",
		"model", "object", "type", "role", "finish_reason", "stop_reason", "status":
		return true
	default:
		return false
	}
}

func isFunctionEnvelopeObject(data []byte, fields []jsonField, objType string) bool {
	if objType == "function_call" || objType == "mcp_call" || objType == "mcp_approval_request" {
		return true
	}
	if objType != "" && objType != "function" {
		return false
	}
	_, hasName := findField(fields, "name")
	_, hasArgs := findField(fields, "arguments")
	return hasName && hasArgs
}

func (s *ResponseUnmaskSession) walkProtocolValue(data []byte, pos, limit, depth int, patches *[]bytePatch) (int, bool) {
	if pos >= limit || depth > maxResponseWalkDepth {
		return 0, false
	}
	switch data[pos] {
	case '"':
		strEnd, ok := scanStringEnd(data, pos)
		if !ok || strEnd > limit {
			return 0, false
		}
		if mayContainPlaceholderBytes(data[pos:strEnd]) {
			if decoded, decOK := decodeJSONString(data[pos:strEnd]); decOK && len(decoded) > 0 {
				if unmasked, changed := UnmaskText(decoded, s.lookupAndTrack, false); changed {
					*patches = append(*patches, bytePatch{
						start:       pos,
						end:         strEnd,
						replacement: encodeJSONString(unmasked),
					})
				}
			}
		}
		return strEnd, true

	case '{':
		fields, objEnd, ok := indexObjectFields(data, pos)
		if !ok || objEnd > limit {
			return 0, false
		}
		objType := getFieldString(data, fields, "type")
		switch objType {
		case "thinking", "redacted_thinking":
			// Signed Claude thinking blocks must remain byte-identical.
			return objEnd, true
		case "reasoning":
			// Preserve encrypted_content and id byte-for-byte while allowing
			// unsigned human-readable reasoning summary text to unmask.
			for _, f := range fields {
				if f.key == "summary" {
					_, _ = s.walkProtocolValue(data, f.valStart, f.valEnd, depth+1, patches)
				}
			}
			return objEnd, true
		}

		isFnEnv := isFunctionEnvelopeObject(data, fields, objType)
		isToolUse := objType == "tool_use" || objType == "server_tool_use" || objType == "mcp_tool_use"
		isCustomTool := objType == "custom_tool_call"

		for _, f := range fields {
			if isProtectedProtocolKey(f.key) {
				continue
			}
			if isFnEnv && f.key == "arguments" && data[f.valStart] == '"' {
				if mayContainPlaceholderBytes(data[f.valStart:f.valEnd]) {
					if decoded, decOK := decodeJSONString(data[f.valStart:f.valEnd]); decOK && len(decoded) > 0 {
						if patchedArgs, changed := s.unmaskToolArgumentsString(decoded, 0); changed {
							*patches = append(*patches, bytePatch{
								start:       f.valStart,
								end:         f.valEnd,
								replacement: encodeJSONString(patchedArgs),
							})
						}
					}
				}
				continue
			}
			if (isToolUse || isCustomTool) && f.key == "input" {
				_, _ = s.walkToolPayloadValue(data, f.valStart, f.valEnd, 0, 0, patches)
				continue
			}
			// Also handle Responses *.done event fields such as {"type":"response.function_call_arguments.done","arguments":"..."}.
			if f.key == "arguments" && (objType == "response.function_call_arguments.done" || objType == "response.mcp_call_arguments.done") && data[f.valStart] == '"' {
				if mayContainPlaceholderBytes(data[f.valStart:f.valEnd]) {
					if decoded, decOK := decodeJSONString(data[f.valStart:f.valEnd]); decOK && len(decoded) > 0 {
						if patchedArgs, changed := s.unmaskToolArgumentsString(decoded, 0); changed {
							*patches = append(*patches, bytePatch{
								start:       f.valStart,
								end:         f.valEnd,
								replacement: encodeJSONString(patchedArgs),
							})
						}
					}
				}
				continue
			}
			if objType != "" && (f.key == "action" || f.key == "operation" || f.key == "results") && (data[f.valStart] == '{' || data[f.valStart] == '[') {
				_, _ = s.walkToolPayloadValue(data, f.valStart, f.valEnd, depth+1, 0, patches)
				continue
			}
			if _, ok := s.walkProtocolValue(data, f.valStart, f.valEnd, depth+1, patches); !ok {
				return objEnd, true
			}
		}
		return objEnd, true

	case '[':
		for _, sp := range collectArrayElementSpans(data, pos, limit) {
			_, _ = s.walkProtocolValue(data, sp.start, sp.end, depth+1, patches)
		}
		end, ok := skipJSONValue(data, pos)
		if !ok || end > limit {
			return 0, false
		}
		return end, true

	default:
		end, ok := skipJSONValue(data, pos)
		if !ok || end > limit {
			return 0, false
		}
		return end, true
	}
}

// walkToolPayloadValue unmasks every string and object key inside a tool's own
// business payload (including fields named "id", "type", "model", "role", or
// "arguments", as well as string fields containing serialized JSON documents).
func (s *ResponseUnmaskSession) walkToolPayloadValue(data []byte, pos, limit, depth, embedDepth int, patches *[]bytePatch) (int, bool) {
	if pos >= limit || depth > maxResponseWalkDepth {
		return 0, false
	}
	switch data[pos] {
	case '"':
		strEnd, ok := scanStringEnd(data, pos)
		if !ok || strEnd > limit {
			return 0, false
		}
		if mayContainPlaceholderBytes(data[pos:strEnd]) {
			if decoded, decOK := decodeJSONString(data[pos:strEnd]); decOK && len(decoded) > 0 {
				if embedDepth < maxEmbeddedToolJSONUnmask {
					if nestedPatched, nestedOK, nestedChanged := s.tryUnmaskStructuredJSONDoc(decoded, embedDepth+1); nestedOK {
						if nestedChanged {
							*patches = append(*patches, bytePatch{
								start:       pos,
								end:         strEnd,
								replacement: encodeJSONString(nestedPatched),
							})
						}
						return strEnd, true
					}
				}
				if unmasked, changed := UnmaskText(decoded, s.lookupAndTrack, false); changed {
					*patches = append(*patches, bytePatch{
						start:       pos,
						end:         strEnd,
						replacement: encodeJSONString(unmasked),
					})
				}
			}
		}
		return strEnd, true

	case '{':
		cur := skipWS(data, pos+1)
		if cur < limit && data[cur] == '}' {
			return cur + 1, true
		}
		for cur < limit {
			if data[cur] != '"' {
				return 0, false
			}
			keyStart := cur
			keyEnd, ok := scanStringEnd(data, keyStart)
			if !ok || keyEnd > limit {
				return 0, false
			}
			if mayContainPlaceholderBytes(data[keyStart:keyEnd]) {
				if keyDecoded, decOK := decodeJSONString(data[keyStart:keyEnd]); decOK && len(keyDecoded) > 0 {
					if keyUnmasked, changed := UnmaskText(keyDecoded, s.lookupAndTrack, false); changed {
						*patches = append(*patches, bytePatch{
							start:       keyStart,
							end:         keyEnd,
							replacement: encodeJSONString(keyUnmasked),
						})
					}
				}
			}
			cur = skipWS(data, keyEnd)
			if cur >= limit || data[cur] != ':' {
				return 0, false
			}
			valStart := skipWS(data, cur+1)
			valEnd, valOK := s.walkToolPayloadValue(data, valStart, limit, depth+1, embedDepth, patches)
			if !valOK {
				return 0, false
			}
			cur = skipWS(data, valEnd)
			if cur < limit && data[cur] == ',' {
				cur = skipWS(data, cur+1)
				continue
			}
			if cur < limit && data[cur] == '}' {
				return cur + 1, true
			}
			return 0, false
		}
		return 0, false

	case '[':
		for _, sp := range collectArrayElementSpans(data, pos, limit) {
			_, _ = s.walkToolPayloadValue(data, sp.start, sp.end, depth+1, embedDepth, patches)
		}
		end, ok := skipJSONValue(data, pos)
		if !ok || end > limit {
			return 0, false
		}
		return end, true

	default:
		end, ok := skipJSONValue(data, pos)
		if !ok || end > limit {
			return 0, false
		}
		return end, true
	}
}

func (s *ResponseUnmaskSession) tryUnmaskStructuredJSONDoc(decoded string, embedDepth int) (patchedDoc string, validJSON bool, changed bool) {
	trimmed := strings.TrimSpace(decoded)
	if len(trimmed) < 2 || !((trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}') || (trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']')) {
		return "", false, false
	}
	rawInner := []byte(decoded)
	subPos := skipWS(rawInner, 0)
	var innerPatches []bytePatch
	innerEnd, ok := s.walkToolPayloadValue(rawInner, subPos, len(rawInner), 0, embedDepth, &innerPatches)
	if !ok || skipWS(rawInner, innerEnd) != len(rawInner) {
		return "", false, false
	}
	if len(innerPatches) == 0 {
		return decoded, true, false
	}
	patched, _ := applyBytePatches(rawInner, innerPatches)
	return string(patched), true, true
}

func (s *ResponseUnmaskSession) unmaskToolArgumentsString(decoded string, embedDepth int) (string, bool) {
	if patchedDoc, validJSON, changed := s.tryUnmaskStructuredJSONDoc(decoded, embedDepth); validJSON {
		return patchedDoc, changed
	}
	var st jsonArgStreamState
	out := st.advanceChunk(s, decoded) + st.flush(s)
	return out, out != decoded
}

// UnmaskStreamEventJSON processes one JSON event payload from an SSE stream or
// Responses WebSocket connection, restoring split "[PREFIX_8hex]" placeholders
// across delta chunks and full done/completed payloads.
// When a terminal event arrives while an unclosed '[' is still buffered,
// preEventType and preEventData carry synthetic delta event(s) (newline-separated
// when multiple slots flush simultaneously) to emit right before patched.
func (s *ResponseUnmaskSession) UnmaskStreamEventJSON(raw []byte) (patched []byte, preEventType string, preEventData string) {
	if s == nil || len(raw) == 0 {
		return raw, "", ""
	}
	pos := skipWS(raw, 0)
	if pos >= len(raw) || raw[pos] != '{' {
		return raw, "", ""
	}
	// JSON-argument delta streams also advance jsonArgStreamState even on
	// chunks without '[', so only skip early when there are no active slots, no
	// placeholder markers, and the payload is not an argument delta chunk.
	if !s.HasPending() && !mayContainPlaceholderBytes(raw) && !s.hasAnyTrackedSlots() &&
		!bytes.Contains(raw, []byte(`_arguments.delta`)) &&
		!bytes.Contains(raw, []byte(`input_json_delta`)) &&
		!bytes.Contains(raw, []byte(`"tool_calls"`)) &&
		!bytes.Contains(raw, []byte(`"function_call"`)) {
		return raw, "", ""
	}
	fields, end, ok := indexObjectFields(raw, pos)
	if !ok || skipWS(raw, end) != len(raw) {
		return raw, "", ""
	}

	eventType := getFieldString(raw, fields, "type")
	switch {
	case strings.HasPrefix(eventType, "response."):
		return s.unmaskResponsesStreamEvent(raw, fields, eventType)
	case eventType == "content_block_delta" || eventType == "content_block_stop" ||
		eventType == "content_block_start" || eventType == "message_delta" || eventType == "message_stop":
		patched, synth := s.unmaskClaudeStreamEvent(raw, fields, eventType)
		if synth != "" {
			return patched, "content_block_delta", synth
		}
		return patched, "", ""
	default:
		if choicesField, hasChoices := findField(fields, "choices"); hasChoices && raw[choicesField.valStart] == '[' {
			patchedChunk, preChunks := s.unmaskChatStreamChunk(raw, choicesField)
			if len(preChunks) > 0 {
				return patchedChunk, "chat.completion.chunk", strings.Join(preChunks, "\n")
			}
			return patchedChunk, "", ""
		}
		return s.UnmaskResponseJSON(raw), "", ""
	}
}

func (s *ResponseUnmaskSession) hasAnyTrackedSlots() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.slots) > 0
}

// FlushPendingChatChunks drains any unclosed '[' tails remaining in OpenAI Chat
// stream slots when "[DONE]" arrives without an earlier finish_reason chunk.
func (s *ResponseUnmaskSession) FlushPendingChatChunks() []string {
	if s == nil || !s.HasPending() {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.drainChatSlotsLocked("")
}

func (s *ResponseUnmaskSession) drainChatSlotsLocked(choiceFilter string) []string {
	if len(s.slots) == 0 {
		return nil
	}
	var keys []string
	for k, slot := range s.slots {
		if slot == nil {
			continue
		}
		hasData := slot.pending != "" || (slot.isJSONArgs && slot.argState.hasBuffered())
		if !hasData {
			continue
		}
		if strings.HasPrefix(k, "chat_content:") || strings.HasPrefix(k, "chat_tc:") || strings.HasPrefix(k, "chat_fc:") {
			if choiceFilter != "" {
				if after, ok := strings.CutPrefix(k, "chat_content:"); ok && after != choiceFilter {
					continue
				}
				if after, ok := strings.CutPrefix(k, "chat_fc:"); ok && after != choiceFilter {
					continue
				}
				if after, ok := strings.CutPrefix(k, "chat_tc:"); ok {
					cStr, _, _ := strings.Cut(after, ":")
					if cStr != choiceFilter {
						continue
					}
				}
			}
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	slices.Sort(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		slot := s.slots[k]
		delete(s.slots, k)
		if after, ok := strings.CutPrefix(k, "chat_content:"); ok {
			rem := slot.pending
			slot.pending = ""
			s.pendingCnt = max(0, s.pendingCnt-1)
			idxNum, err := strconv.Atoi(after)
			if err != nil {
				idxNum = 0
			}
			unmasked, _ := UnmaskText(rem, s.lookupAndTrack, false)
			out = append(out, `{"object":"chat.completion.chunk","choices":[{"index":`+strconv.Itoa(idxNum)+`,"delta":{"content":`+string(encodeJSONString(unmasked))+`}}]}`)
		} else if after, ok := strings.CutPrefix(k, "chat_fc:"); ok {
			idxNum, err := strconv.Atoi(after)
			if err != nil {
				idxNum = 0
			}
			unmasked := slot.argState.flush(s)
			out = append(out, `{"object":"chat.completion.chunk","choices":[{"index":`+strconv.Itoa(idxNum)+`,"delta":{"function_call":{"arguments":`+string(encodeJSONString(unmasked))+`}}}]}`)
		} else if after, ok := strings.CutPrefix(k, "chat_tc:"); ok {
			cStr, tcStr, _ := strings.Cut(after, ":")
			cIdx, err1 := strconv.Atoi(cStr)
			if err1 != nil {
				cIdx = 0
			}
			tcIdx, err2 := strconv.Atoi(tcStr)
			if err2 != nil {
				tcIdx = 0
			}
			unmasked := slot.argState.flush(s)
			out = append(out, `{"object":"chat.completion.chunk","choices":[{"index":`+strconv.Itoa(cIdx)+`,"delta":{"tool_calls":[{"index":`+strconv.Itoa(tcIdx)+`,"function":{"arguments":`+string(encodeJSONString(unmasked))+`}}]}}]}`)
		}
	}
	return out
}

func getFieldRawToken(data []byte, fields []jsonField, name string) string {
	f, ok := findField(fields, name)
	if !ok {
		return ""
	}
	if data[f.valStart] == '"' {
		s, _ := decodeJSONString(data[f.valStart:f.valEnd])
		return s
	}
	return string(data[f.valStart:f.valEnd])
}

func buildResponsesSyntheticDelta(deltaType string, meta streamSlot, delta string) string {
	var b strings.Builder
	b.WriteString(`{"type":`)
	b.Write(encodeJSONString(deltaType))
	if meta.streamID != "" {
		b.WriteString(`,"stream_id":`)
		b.Write(encodeJSONString(meta.streamID))
	}
	if meta.itemID != "" {
		b.WriteString(`,"item_id":`)
		b.Write(encodeJSONString(meta.itemID))
	}
	if meta.outIdx != "" {
		b.WriteString(`,"output_index":`)
		b.WriteString(meta.outIdx)
	}
	if meta.cntIdx != "" {
		b.WriteString(`,"content_index":`)
		b.WriteString(meta.cntIdx)
	}
	if meta.sumIdx != "" {
		b.WriteString(`,"summary_index":`)
		b.WriteString(meta.sumIdx)
	}
	b.WriteString(`,"delta":`)
	b.Write(encodeJSONString(delta))
	b.WriteByte('}')
	return b.String()
}

func (s *ResponseUnmaskSession) drainPendingResponsesSlots(fallbackStreamID string) (firstType string, joinedData string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.slots) == 0 {
		s.slots = nil
		s.pendingCnt = 0
		return "", ""
	}
	var keys []string
	for k, slot := range s.slots {
		if slot == nil || !strings.HasPrefix(k, "response.") {
			continue
		}
		if slot.pending != "" || (slot.isJSONArgs && slot.argState.hasBuffered()) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		s.slots = nil
		s.pendingCnt = 0
		return "", ""
	}
	slices.Sort(keys)
	var events []string
	for _, k := range keys {
		slot := s.slots[k]
		deltaType, _, _ := strings.Cut(k, ":")
		var unmasked string
		if slot.isJSONArgs {
			unmasked = slot.argState.flush(s)
		} else {
			unmasked, _ = UnmaskText(slot.pending, s.lookupAndTrack, false)
		}
		meta := *slot
		if meta.streamID == "" {
			meta.streamID = fallbackStreamID
		}
		if firstType == "" {
			firstType = deltaType
		}
		events = append(events, buildResponsesSyntheticDelta(deltaType, meta, unmasked))
	}
	s.slots = nil
	s.pendingCnt = 0
	return firstType, strings.Join(events, "\n")
}

func (s *ResponseUnmaskSession) unmaskResponsesStreamEvent(raw []byte, fields []jsonField, eventType string) ([]byte, string, string) {
	var isJSONArgs bool
	isDelta := false
	switch eventType {
	case "response.output_text.delta", "response.custom_tool_call_input.delta",
		"response.apply_patch_call_operation_diff.delta",
		"response.refusal.delta", "response.code_interpreter_call_code.delta",
		"response.reasoning_summary_text.delta":
		isDelta = true
		isJSONArgs = false
	case "response.function_call_arguments.delta", "response.mcp_call_arguments.delta":
		isDelta = true
		isJSONArgs = true
	case "response.output_text.done", "response.custom_tool_call_input.done",
		"response.apply_patch_call_operation_diff.done",
		"response.refusal.done", "response.code_interpreter_call_code.done",
		"response.reasoning_summary_text.done",
		"response.function_call_arguments.done", "response.mcp_call_arguments.done":
		deltaType := strings.TrimSuffix(eventType, ".done") + ".delta"
		meta := streamSlot{
			streamID: getFieldRawToken(raw, fields, "stream_id"),
			itemID:   getFieldRawToken(raw, fields, "item_id"),
			outIdx:   getFieldRawToken(raw, fields, "output_index"),
			cntIdx:   getFieldRawToken(raw, fields, "content_index"),
			sumIdx:   getFieldRawToken(raw, fields, "summary_index"),
		}
		slotKey := deltaType + ":" + meta.streamID + ":" + meta.itemID + ":" + meta.outIdx + ":" + meta.cntIdx + ":" + meta.sumIdx
		flushed, slotMeta := s.flushSlot(slotKey, strings.Contains(eventType, "_arguments."))
		if meta.streamID != "" {
			slotMeta.streamID = meta.streamID
		}
		if slotMeta.itemID == "" {
			slotMeta.itemID = meta.itemID
		}
		if slotMeta.outIdx == "" {
			slotMeta.outIdx = meta.outIdx
		}
		if slotMeta.cntIdx == "" {
			slotMeta.cntIdx = meta.cntIdx
		}
		if slotMeta.sumIdx == "" {
			slotMeta.sumIdx = meta.sumIdx
		}
		if flushed != "" {
			synth := buildResponsesSyntheticDelta(deltaType, slotMeta, flushed)
			return s.UnmaskResponseJSON(raw), deltaType, synth
		}
		return s.UnmaskResponseJSON(raw), "", ""
	case "response.content_part.added", "response.content_part.done",
		"response.output_item.added", "response.output_item.done",
		"response.reasoning_summary_part.added", "response.reasoning_summary_part.done":
		return s.UnmaskResponseJSON(raw), "", ""
	case "response.completed", "response.done", "response.incomplete",
		"response.failed", "response.cancelled", "response.canceled":
		preType, preData := s.drainPendingResponsesSlots(getFieldRawToken(raw, fields, "stream_id"))
		return s.UnmaskResponseJSON(raw), preType, preData
	default:
		return raw, "", ""
	}

	if !isDelta {
		return raw, "", ""
	}
	deltaField, found := findField(fields, "delta")
	if !found || raw[deltaField.valStart] != '"' {
		return raw, "", ""
	}
	decoded, ok := decodeJSONString(raw[deltaField.valStart:deltaField.valEnd])
	if !ok {
		return raw, "", ""
	}
	meta := streamSlot{
		streamID: getFieldRawToken(raw, fields, "stream_id"),
		itemID:   getFieldRawToken(raw, fields, "item_id"),
		outIdx:   getFieldRawToken(raw, fields, "output_index"),
		cntIdx:   getFieldRawToken(raw, fields, "content_index"),
		sumIdx:   getFieldRawToken(raw, fields, "summary_index"),
	}
	slotKey := eventType + ":" + meta.streamID + ":" + meta.itemID + ":" + meta.outIdx + ":" + meta.cntIdx + ":" + meta.sumIdx
	nextDelta, changed := s.feedSlot(slotKey, decoded, isJSONArgs, meta)
	if !changed {
		return raw, "", ""
	}
	patched, _ := applyBytePatches(raw, []bytePatch{{
		start:       deltaField.valStart,
		end:         deltaField.valEnd,
		replacement: encodeJSONString(nextDelta),
	}})
	return patched, "", ""
}

func (s *ResponseUnmaskSession) drainPendingClaudeSlots() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.slots) == 0 {
		s.slots = nil
		s.pendingCnt = 0
		return ""
	}
	var keys []string
	for k, slot := range s.slots {
		if slot == nil || (!strings.HasPrefix(k, "claude_text:") && !strings.HasPrefix(k, "claude_json:")) {
			continue
		}
		if slot.pending != "" || (slot.isJSONArgs && slot.argState.hasBuffered()) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		s.slots = nil
		s.pendingCnt = 0
		return ""
	}
	slices.Sort(keys)
	var events []string
	for _, k := range keys {
		slot := s.slots[k]
		if after, ok := strings.CutPrefix(k, "claude_text:"); ok {
			idxNum, err := strconv.Atoi(after)
			if err != nil {
				idxNum = 0
			}
			unmasked, _ := UnmaskText(slot.pending, s.lookupAndTrack, false)
			events = append(events, `{"type":"content_block_delta","index":`+strconv.Itoa(idxNum)+`,"delta":{"type":"text_delta","text":`+string(encodeJSONString(unmasked))+`}}`)
		} else if after, ok := strings.CutPrefix(k, "claude_json:"); ok {
			idxNum, err := strconv.Atoi(after)
			if err != nil {
				idxNum = 0
			}
			unmasked := slot.argState.flush(s)
			events = append(events, `{"type":"content_block_delta","index":`+strconv.Itoa(idxNum)+`,"delta":{"type":"input_json_delta","partial_json":`+string(encodeJSONString(unmasked))+`}}`)
		}
	}
	s.slots = nil
	s.pendingCnt = 0
	return strings.Join(events, "\n")
}

func (s *ResponseUnmaskSession) unmaskClaudeStreamEvent(raw []byte, fields []jsonField, eventType string) ([]byte, string) {
	switch eventType {
	case "content_block_start":
		return s.UnmaskResponseJSON(raw), ""
	case "content_block_delta":
		idxToken := getFieldRawToken(raw, fields, "index")
		deltaField, found := findField(fields, "delta")
		if !found || raw[deltaField.valStart] != '{' {
			return raw, ""
		}
		dFields, _, ok := indexObjectFields(raw, deltaField.valStart)
		if !ok {
			return raw, ""
		}
		dType := getFieldString(raw, dFields, "type")
		switch dType {
		case "text_delta":
			tf, ok := findField(dFields, "text")
			if !ok || raw[tf.valStart] != '"' {
				return raw, ""
			}
			decoded, decOK := decodeJSONString(raw[tf.valStart:tf.valEnd])
			if !decOK {
				return raw, ""
			}
			next, changed := s.feedSlot("claude_text:"+idxToken, decoded, false, streamSlot{})
			if !changed {
				return raw, ""
			}
			patched, _ := applyBytePatches(raw, []bytePatch{{
				start:       tf.valStart,
				end:         tf.valEnd,
				replacement: encodeJSONString(next),
			}})
			return patched, ""

		case "input_json_delta":
			pf, ok := findField(dFields, "partial_json")
			if !ok || raw[pf.valStart] != '"' {
				return raw, ""
			}
			decoded, decOK := decodeJSONString(raw[pf.valStart:pf.valEnd])
			if !decOK {
				return raw, ""
			}
			next, changed := s.feedSlot("claude_json:"+idxToken, decoded, true, streamSlot{})
			if !changed {
				return raw, ""
			}
			patched, _ := applyBytePatches(raw, []bytePatch{{
				start:       pf.valStart,
				end:         pf.valEnd,
				replacement: encodeJSONString(next),
			}})
			return patched, ""
		}
		return raw, ""

	case "content_block_stop":
		idxToken := getFieldRawToken(raw, fields, "index")
		idxNum, err := strconv.Atoi(idxToken)
		if err != nil {
			idxNum = 0
		}
		if flushed, _ := s.flushSlot("claude_text:"+idxToken, false); flushed != "" {
			synth := `{"type":"content_block_delta","index":` + strconv.Itoa(idxNum) + `,"delta":{"type":"text_delta","text":` + string(encodeJSONString(flushed)) + `}}`
			return raw, synth
		}
		if flushed, _ := s.flushSlot("claude_json:"+idxToken, true); flushed != "" {
			synth := `{"type":"content_block_delta","index":` + strconv.Itoa(idxNum) + `,"delta":{"type":"input_json_delta","partial_json":` + string(encodeJSONString(flushed)) + `}}`
			return raw, synth
		}
		return raw, ""

	case "message_delta":
		return raw, ""

	case "message_stop":
		synth := s.drainPendingClaudeSlots()
		return raw, synth
	}
	return raw, ""
}

func (s *ResponseUnmaskSession) unmaskChatStreamChunk(raw []byte, choicesField jsonField) ([]byte, []string) {
	var patches []bytePatch
	var preChunks []string
	for choiceOrd, sp := range collectArrayElementSpans(raw, choicesField.valStart, choicesField.valEnd) {
		cFields, _, ok := indexObjectFields(raw, sp.start)
		if !ok {
			continue
		}
		choiceKey := getFieldRawToken(raw, cFields, "index")
		if choiceKey == "" {
			choiceKey = strconv.Itoa(choiceOrd)
		}
		finishTok := getFieldRawToken(raw, cFields, "finish_reason")
		isFinished := finishTok != "" && finishTok != "null"

		deltaField, hasDelta := findField(cFields, "delta")
		if hasDelta && raw[deltaField.valStart] == '{' {
			dFields, _, dOK := indexObjectFields(raw, deltaField.valStart)
			if dOK {
				if cf, hasContent := findField(dFields, "content"); hasContent && raw[cf.valStart] == '"' {
					if decoded, decOK := decodeJSONString(raw[cf.valStart:cf.valEnd]); decOK {
						next, changed := s.feedSlot("chat_content:"+choiceKey, decoded, false, streamSlot{})
						if isFinished {
							if tail, _ := s.flushSlot("chat_content:"+choiceKey, false); tail != "" {
								next += tail
								changed = true
							}
						}
						if changed {
							patches = append(patches, bytePatch{
								start:       cf.valStart,
								end:         cf.valEnd,
								replacement: encodeJSONString(next),
							})
						}
					}
				} else if isFinished {
					if tail, _ := s.flushSlot("chat_content:"+choiceKey, false); tail != "" {
						if hasContent {
							patches = append(patches, bytePatch{
								start:       cf.valStart,
								end:         cf.valEnd,
								replacement: encodeJSONString(tail),
							})
						} else {
							insertPos := deltaField.valEnd - 1
							prefix := `"content":`
							if len(dFields) > 0 {
								prefix = `,"content":`
							}
							patches = append(patches, bytePatch{
								start:       insertPos,
								end:         deltaField.valEnd,
								replacement: append(append([]byte(prefix), encodeJSONString(tail)...), '}'),
							})
						}
					}
				}

				// Legacy Chat function_call.arguments delta.
				if fcField, hasFC := findField(dFields, "function_call"); hasFC && raw[fcField.valStart] == '{' {
					if fcFields, _, fcOK := indexObjectFields(raw, fcField.valStart); fcOK {
						if argField, hasArgs := findField(fcFields, "arguments"); hasArgs && raw[argField.valStart] == '"' {
							if decoded, decOK := decodeJSONString(raw[argField.valStart:argField.valEnd]); decOK {
								slotKey := "chat_fc:" + choiceKey
								next, changed := s.feedSlot(slotKey, decoded, true, streamSlot{})
								if isFinished {
									if tail, _ := s.flushSlot(slotKey, true); tail != "" {
										next += tail
										changed = true
									}
								}
								if changed {
									patches = append(patches, bytePatch{
										start:       argField.valStart,
										end:         argField.valEnd,
										replacement: encodeJSONString(next),
									})
								}
							}
						}
					}
				}

				if tcField, hasTC := findField(dFields, "tool_calls"); hasTC && raw[tcField.valStart] == '[' {
					for tcOrd, tcSpan := range collectArrayElementSpans(raw, tcField.valStart, tcField.valEnd) {
						tcFields, _, tcOK := indexObjectFields(raw, tcSpan.start)
						if !tcOK {
							continue
						}
						tcIdx := getFieldRawToken(raw, tcFields, "index")
						if tcIdx == "" {
							tcIdx = strconv.Itoa(tcOrd)
						}
						fnField, hasFn := findField(tcFields, "function")
						if !hasFn || raw[fnField.valStart] != '{' {
							continue
						}
						fnFields, _, fnOK := indexObjectFields(raw, fnField.valStart)
						if !fnOK {
							continue
						}
						argField, hasArgs := findField(fnFields, "arguments")
						if !hasArgs || raw[argField.valStart] != '"' {
							continue
						}
						if decoded, decOK := decodeJSONString(raw[argField.valStart:argField.valEnd]); decOK {
							slotKey := "chat_tc:" + choiceKey + ":" + tcIdx
							next, changed := s.feedSlot(slotKey, decoded, true, streamSlot{})
							if isFinished {
								if tail, _ := s.flushSlot(slotKey, true); tail != "" {
									next += tail
									changed = true
								}
							}
							if changed {
								patches = append(patches, bytePatch{
									start:       argField.valStart,
									end:         argField.valEnd,
									replacement: encodeJSONString(next),
								})
							}
						}
					}
				}
			}
		}

		// Drain any remaining content/tool_calls/function_call pending tails for
		// this choice BEFORE delivering the finish_reason chunk (covers delta:null,
		// missing delta, and tool_calls chunks followed by an empty finish chunk).
		if isFinished {
			s.mu.Lock()
			drained := s.drainChatSlotsLocked(choiceKey)
			s.mu.Unlock()
			preChunks = append(preChunks, drained...)
		}
	}
	if len(patches) == 0 {
		return raw, preChunks
	}
	patched, _ := applyBytePatches(raw, patches)
	return patched, preChunks
}
