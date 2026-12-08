package datamask

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

type acMatch struct {
	wordLen     int32
	replacement string
}

type acNode struct {
	next       [256]int32
	fail       int32
	matchCount int32
	matches    []acMatch
}

// Dictionary is a reusable Aho-Corasick matcher over UTF-8 bytes supporting
// both zero-allocation counting and boundary-aware replacement.
type Dictionary struct {
	nodes          []acNode
	needsLowerUTF8 bool
	exactCase      bool
}

// ParseDictionaryEntry splits an optional "source => replacement" (or
// "source -> replacement") mapping. Plain entries return hasMapping == false
// and fall back to deterministic "[ENTITY_<8hex>]" placeholders.
func ParseDictionaryEntry(raw string) (source string, replacement string, hasMapping bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", "", false
	}
	if left, right, ok := strings.Cut(trimmed, "=>"); ok {
		return strings.TrimSpace(left), strings.TrimSpace(right), true
	}
	if left, right, ok := strings.Cut(trimmed, "->"); ok {
		return strings.TrimSpace(left), strings.TrimSpace(right), true
	}
	return trimmed, "", false
}

// ValidateDictionaryEntries rejects incomplete mappings ("=> target", "source =>"),
// conflicting duplicate sources, self-containing replacements ("星辰 => 星辰集团"),
// and cross-entry chains or cycles ("A => B" with "B => C" or "B => A") on API
// writes so multi-turn histories remain idempotent.
func ValidateDictionaryEntries(entries []string) error {
	type parsedEntry struct {
		raw       string
		srcLower  string
		replLower string
		mapped    bool
	}
	var parsed []parsedEntry
	seenTarget := make(map[string]string, len(entries))

	for _, raw := range entries {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		src, repl, mapped := ParseDictionaryEntry(trimmed)
		if mapped && (src == "" || repl == "") {
			return fmt.Errorf("invalid dictionary mapping %q: source and replacement must both be non-empty", raw)
		}
		if src == "" {
			continue
		}
		srcLower := strings.ToLower(src)
		replLower := strings.ToLower(repl)
		if mapped && strings.Contains(replLower, srcLower) {
			return fmt.Errorf("invalid dictionary mapping %q: replacement must not contain source term", raw)
		}
		canonicalTarget := ""
		if mapped {
			canonicalTarget = repl
		}
		if prevTarget, exists := seenTarget[srcLower]; exists && prevTarget != canonicalTarget {
			return fmt.Errorf("duplicate dictionary term %q has conflicting replacements", src)
		}
		seenTarget[srcLower] = canonicalTarget
		parsed = append(parsed, parsedEntry{
			raw:       raw,
			srcLower:  srcLower,
			replLower: replLower,
			mapped:    mapped,
		})
	}

	for _, item := range parsed {
		if !item.mapped {
			continue
		}
		for _, other := range parsed {
			if strings.Contains(item.replLower, other.srcLower) {
				return fmt.Errorf("invalid dictionary mapping %q: replacement contains dictionary term %q", item.raw, other.srcLower)
			}
		}
	}
	return nil
}

// CompileDictionary builds a reusable count-only closure. Empty entries are
// ignored, duplicate normalised words are deduplicated, and nil is returned
// when no words remain.
func CompileDictionary(words []string) func(string) int {
	matcher := CompileDictionaryMatcher(words)
	if matcher == nil {
		return nil
	}
	return matcher.Count
}

// CompileDictionaryMatcher builds a reusable Dictionary for both counting and
// replacement span extraction.
func CompileDictionaryMatcher(words []string) *Dictionary {
	if len(words) == 0 {
		return nil
	}
	machine := &Dictionary{nodes: make([]acNode, 1)}
	seen := make(map[string]struct{}, len(words))
	for _, raw := range words {
		src, repl, mapped := ParseDictionaryEntry(raw)
		word := strings.ToLower(src)
		if word == "" {
			continue
		}
		if _, exists := seen[word]; exists {
			continue
		}
		seen[word] = struct{}{}
		if hasNonASCIICase(src) || hasNonASCIICase(word) {
			machine.needsLowerUTF8 = true
		}
		customRepl := ""
		if mapped && repl != "" && !strings.Contains(strings.ToLower(repl), word) {
			customRepl = repl
		}
		cur := int32(0)
		for i := range len(word) {
			b := word[i]
			next := machine.nodes[cur].next[b]
			if next == 0 {
				next = int32(len(machine.nodes))
				machine.nodes = append(machine.nodes, acNode{})
				machine.nodes[cur].next[b] = next
			}
			cur = next
		}
		machine.nodes[cur].matchCount++
		machine.nodes[cur].matches = append(machine.nodes[cur].matches, acMatch{
			wordLen:     int32(len(word)),
			replacement: customRepl,
		})
	}
	if len(seen) == 0 {
		return nil
	}

	queue := make([]int32, 0, len(machine.nodes))
	for b := range 256 {
		if next := machine.nodes[0].next[b]; next != 0 {
			queue = append(queue, next)
		}
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		fail := machine.nodes[u].fail
		machine.nodes[u].matchCount += machine.nodes[fail].matchCount
		if len(machine.nodes[fail].matches) > 0 {
			combined := make([]acMatch, 0, len(machine.nodes[u].matches)+len(machine.nodes[fail].matches))
			combined = append(combined, machine.nodes[u].matches...)
			combined = append(combined, machine.nodes[fail].matches...)
			machine.nodes[u].matches = combined
		}
		for b := range 256 {
			v := machine.nodes[u].next[b]
			if v != 0 {
				machine.nodes[v].fail = machine.nodes[fail].next[b]
				queue = append(queue, v)
			} else {
				machine.nodes[u].next[b] = machine.nodes[fail].next[b]
			}
		}
	}
	return machine
}

const (
	maxKnownSecretMatcherLen   = 4096
	maxKnownSecretMatcherBytes = 256 << 10
)

// KnownSecret pairs a discovered credential with the rule category that
// identified it so follow-up exact matches respect per-category detect vs
// replace configuration without crossing category boundaries.
type KnownSecret struct {
	Value    string
	Category string
}

type knownSecretEntry struct {
	value     string
	category  string
	lastByte  byte
	midByte   byte
	weakAlnum bool
}

type knownSecretSpan struct {
	start    int
	end      int
	category string
}

// KnownSecretsMatcher matches previously discovered credentials (>= 8 bytes)
// using bounded heap memory (storing values once with a 2-byte prefix index
// instead of per-byte automaton nodes) and longest-match-first priority.
type KnownSecretsMatcher struct {
	firstByte [4]uint64
	buckets   map[uint16][]int
	entries   []knownSecretEntry
}

// CompileExactSecretsMatcher builds a compact case-sensitive KnownSecretsMatcher
// treating all supplied secrets as CategorySecretKeyword.
func CompileExactSecretsMatcher(secrets []string) *KnownSecretsMatcher {
	if len(secrets) == 0 {
		return nil
	}
	items := make([]KnownSecret, 0, len(secrets))
	for _, s := range secrets {
		items = append(items, KnownSecret{Value: s, Category: CategorySecretKeyword})
	}
	return CompileKnownSecretsMatcher(items)
}

// CompileKnownSecretsMatcher builds a compact, bounded literal matcher for
// discovered secret values sorted longest-first at each 2-byte prefix bucket.
func CompileKnownSecretsMatcher(items []KnownSecret) *KnownSecretsMatcher {
	if len(items) == 0 {
		return nil
	}
	dedup := make(map[string]KnownSecret, len(items))
	ordered := make([]KnownSecret, 0, len(items))
	totalBytes := 0
	for _, it := range items {
		v := it.Value
		if len(v) < 8 || len(v) > maxKnownSecretMatcherLen || isMaskPlaceholder(v) || strings.HasPrefix(v, "-----BEGIN ") || !isEligibleVaultKnownSecret(v) {
			continue
		}
		cat := it.Category
		if cat == "" {
			cat = CategorySecretKeyword
		}
		if _, exists := dedup[v]; exists {
			continue
		}
		if totalBytes+len(v) > maxKnownSecretMatcherBytes {
			continue
		}
		totalBytes += len(v)
		entry := KnownSecret{Value: strings.Clone(v), Category: cat}
		dedup[v] = entry
		ordered = append(ordered, entry)
	}
	if len(ordered) == 0 {
		return nil
	}
	// Longest secret wins at any matching offset (e.g. "roompass8XYZ" over "roompass8").
	for i := 1; i < len(ordered); i++ {
		cur := ordered[i]
		j := i - 1
		for j >= 0 && (len(ordered[j].Value) < len(cur.Value) || (len(ordered[j].Value) == len(cur.Value) && ordered[j].Value > cur.Value)) {
			ordered[j+1] = ordered[j]
			j--
		}
		ordered[j+1] = cur
	}
	m := &KnownSecretsMatcher{
		buckets: make(map[uint16][]int, len(ordered)),
		entries: make([]knownSecretEntry, len(ordered)),
	}
	for idx, it := range ordered {
		v := it.Value
		m.entries[idx] = knownSecretEntry{
			value:     v,
			category:  it.Category,
			lastByte:  v[len(v)-1],
			midByte:   v[len(v)/2],
			weakAlnum: len(v) < 16 && isAllASCIIAlnum(v),
		}
		b0 := v[0]
		m.firstByte[b0>>6] |= 1 << (b0 & 63)
		pfx := uint16(b0)<<8 | uint16(v[1])
		m.buckets[pfx] = append(m.buckets[pfx], idx)
	}
	return m
}

// MergeKnownSecrets combines a base matcher with newly discovered secrets from
// the current request without mutating base.
func MergeKnownSecrets(base *KnownSecretsMatcher, extra []KnownSecret) *KnownSecretsMatcher {
	if len(extra) == 0 {
		return base
	}
	if base == nil || len(base.entries) == 0 {
		return CompileKnownSecretsMatcher(extra)
	}
	combined := make([]KnownSecret, 0, len(base.entries)+len(extra))
	existing := make(map[string]struct{}, len(base.entries))
	for _, ent := range base.entries {
		existing[ent.value] = struct{}{}
		combined = append(combined, KnownSecret{Value: ent.value, Category: ent.category})
	}
	added := false
	for _, it := range extra {
		if len(it.Value) < 8 || len(it.Value) > maxKnownSecretMatcherLen || isMaskPlaceholder(it.Value) || strings.HasPrefix(it.Value, "-----BEGIN ") || !isEligibleVaultKnownSecret(it.Value) {
			continue
		}
		if _, ok := existing[it.Value]; ok {
			continue
		}
		existing[it.Value] = struct{}{}
		combined = append(combined, it)
		added = true
	}
	if !added {
		return base
	}
	return CompileKnownSecretsMatcher(combined)
}

func (m *KnownSecretsMatcher) ContainsValue(val string) bool {
	if m == nil || len(val) < 8 {
		return false
	}
	pfx := uint16(val[0])<<8 | uint16(val[1])
	for _, idx := range m.buckets[pfx] {
		if m.entries[idx].value == val {
			return true
		}
	}
	return false
}

// MatchSpans scans text for non-overlapping exact occurrences of known secrets.
func (m *KnownSecretsMatcher) MatchSpans(text string) []knownSecretSpan {
	if m == nil || len(m.entries) == 0 || len(text) < 8 {
		return nil
	}
	var out []knownSecretSpan
	n := len(text)
	for i := 0; i <= n-8; {
		b0 := text[i]
		if m.firstByte[b0>>6]&(1<<(b0&63)) == 0 {
			i++
			continue
		}
		pfx := uint16(b0)<<8 | uint16(text[i+1])
		idxs := m.buckets[pfx]
		if len(idxs) == 0 {
			i++
			continue
		}
		matchedLen := 0
		matchedCat := ""
		for _, idx := range idxs {
			ent := m.entries[idx]
			L := len(ent.value)
			if i+L > n {
				continue
			}
			if text[i+L-1] != ent.lastByte || text[i+L/2] != ent.midByte {
				continue
			}
			if text[i:i+L] != ent.value {
				continue
			}
			// Only skip brackets when the enclosing bracket span itself is a real mask placeholder.
			if i > 0 && i+L < n && text[i-1] == '[' && text[i+L] == ']' && isMaskPlaceholder(text[i-1:i+L+1]) {
				continue
			}
			if ent.weakAlnum {
				if i+L < n && isASCIIWord(text[i+L]) {
					continue
				}
				if i > 0 && isASCIIWord(text[i-1]) {
					cliPasswordFlag := (i == 2 && text[:2] == "-p") ||
						(i >= 3 && text[i-2:i] == "-p" && isRegexSpace(text[i-3]))
					if !cliPasswordFlag {
						continue
					}
				}
				if i > 0 && text[i-1] == '/' && i+L < n && (text[i+L] == '/' || text[i+L] == '.') {
					continue
				}
			}
			matchedLen = L
			matchedCat = ent.category
			break
		}
		if matchedLen > 0 {
			out = append(out, knownSecretSpan{start: i, end: i + matchedLen, category: matchedCat})
			i += matchedLen
			continue
		}
		i++
	}
	return out
}

func isAllASCIIAlnum(s string) bool {
	for i := range len(s) {
		if !isASCIIAlnum(s[i]) {
			return false
		}
	}
	return len(s) > 0
}

// Count returns total Aho-Corasick occurrences in text (including overlaps).
func (d *Dictionary) Count(text string) int {
	if d == nil || len(text) == 0 {
		return 0
	}
	scanText := text
	if !d.exactCase && d.needsLowerUTF8 && hasNonASCIICasedInput(text) {
		scanText = strings.ToLower(text)
	}
	nodes := d.nodes
	state := int32(0)
	total := 0
	for i := range len(scanText) {
		b := scanText[i]
		if !d.exactCase && b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		state = nodes[state].next[b]
		total += int(nodes[state].matchCount)
	}
	return total
}

// Spans returns matches for inspection and replacement. ASCII-only terms
// embedded inside file paths, URLs, or code identifiers carry replaceStart = -1
// so they can be reported as skipped_code without triggering false-positive hits
// or breaking tool paths.
func (d *Dictionary) Spans(text string) []valueSpan {
	if d == nil || len(text) == 0 {
		return nil
	}
	scanText := text
	var origStartAt []int
	var origEndAt []int
	if !d.exactCase && d.needsLowerUTF8 && hasNonASCIICasedInput(text) {
		if hasLengthChangingFold(text) {
			var lowerBuf strings.Builder
			lowerBuf.Grow(len(text))
			origStartAt = make([]int, 0, len(text)+1)
			origEndAt = make([]int, 0, len(text)+1)
			origEndAt = append(origEndAt, 0)
			for pos := 0; pos < len(text); {
				b := text[pos]
				if b < 0x80 {
					origStartAt = append(origStartAt, pos)
					if b >= 'A' && b <= 'Z' {
						lowerBuf.WriteByte(b + ('a' - 'A'))
					} else {
						lowerBuf.WriteByte(b)
					}
					pos++
					origEndAt = append(origEndAt, pos)
					continue
				}
				r, width := utf8.DecodeRuneInString(text[pos:])
				if r == utf8.RuneError && width == 1 {
					origStartAt = append(origStartAt, pos)
					lowerBuf.WriteByte(b)
					pos++
					origEndAt = append(origEndAt, pos)
					continue
				}
				folded := strings.ToLower(text[pos : pos+width])
				for k := range len(folded) {
					if k == 0 {
						origStartAt = append(origStartAt, pos)
					} else {
						origStartAt = append(origStartAt, -1)
					}
					if k == len(folded)-1 {
						origEndAt = append(origEndAt, pos+width)
					} else {
						origEndAt = append(origEndAt, -1)
					}
				}
				lowerBuf.WriteString(folded)
				pos += width
			}
			scanText = lowerBuf.String()
		} else {
			scanText = strings.ToLower(text)
		}
	}

	nodes := d.nodes
	state := int32(0)
	var spans []valueSpan
	prefix := PlaceholderEntity
	if d.exactCase {
		prefix = PlaceholderSecret
	}
	for i := range len(scanText) {
		b := scanText[i]
		if !d.exactCase && b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		state = nodes[state].next[b]
		matches := nodes[state].matches
		if len(matches) == 0 {
			continue
		}
		end := i + 1
		for _, m := range matches {
			start := end - int(m.wordLen)
			if start < 0 {
				continue
			}
			origStart, origEnd := start, end
			if origStartAt != nil {
				if start >= len(origStartAt) || end >= len(origEndAt) {
					continue
				}
				origStart = origStartAt[start]
				origEnd = origEndAt[end]
				if origStart < 0 || origEnd <= origStart || origEnd > len(text) {
					continue
				}
			}
			if !d.exactCase && shouldSkipDictionaryReplace(text, origStart, origEnd) {
				spans = append(spans, valueSpan{
					replaceStart: -1,
					rawStart:     origStart,
					rawEnd:       origEnd,
				})
				continue
			}
			spans = append(spans, valueSpan{
				replaceStart:      origStart,
				replaceEnd:        origEnd,
				prefix:            prefix,
				customReplacement: m.replacement,
			})
		}
	}
	return spans
}

// shouldSkipDictionaryReplace protects file paths, package names, and code
// identifiers when an ASCII dictionary term (e.g. "acme", "contoso") appears
// inside "/project/acme-risk" or "com.contoso.api", and prevents re-masking
// an existing placeholder.
func shouldSkipDictionaryReplace(text string, start, end int) bool {
	matched := text[start:end]
	if !isAllASCII(matched) {
		return false
	}
	// Explicit domain-like entries containing dots still require identifier
	// boundaries at their outer edges, whereas plain ASCII words also skip
	// adjacent path/domain separators ('.', '/', '\', '-', '_').
	hasSeparator := strings.ContainsAny(matched, "./\\-")
	if start > 0 && isIdentifierOrPathNeighbor(text[start-1], !hasSeparator) {
		return true
	}
	if end < len(text) && isIdentifierOrPathNeighbor(text[end], !hasSeparator) {
		return true
	}
	return false
}

func isAllASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func isIdentifierOrPathNeighbor(b byte, includePathPunct bool) bool {
	if isASCIIAlnum(b) || b == '_' {
		return true
	}
	if includePathPunct {
		return b == '.' || b == '/' || b == '\\' || b == '-'
	}
	return b == '-'
}

func hasNonASCIICase(s string) bool {
	for _, r := range s {
		if r >= 0x80 && (unicode.SimpleFold(r) != r || strings.ToLower(string(r)) != string(r)) {
			return true
		}
	}
	return false
}

func hasNonASCIICasedInput(s string) bool {
	for i := 0; i < len(s); {
		if s[i] < 0x80 {
			i++
			continue
		}
		r, width := utf8.DecodeRuneInString(s[i:])
		if r != utf8.RuneError && unicode.ToLower(r) != r {
			return true
		}
		i += width
	}
	return false
}

func hasLengthChangingFold(s string) bool {
	for i := 0; i < len(s); {
		if s[i] < 0x80 {
			i++
			continue
		}
		r, width := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && width == 1 {
			return true
		}
		if r != utf8.RuneError {
			lr := unicode.ToLower(r)
			if lr != r && utf8.RuneLen(lr) != width {
				return true
			}
		}
		i += width
	}
	return false
}
