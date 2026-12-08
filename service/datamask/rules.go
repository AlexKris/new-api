// Package datamask detects and optionally replaces secrets and personal data in
// relay request text. It never returns or logs raw matched values. The package
// depends only on the standard library so settings, model, and relay code can
// all import it.
package datamask

import (
	"encoding/base64"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"
)

var ambiguousEmailBlockedTotal atomic.Int64

// AmbiguousEmailBlockedTotal returns the cumulative count of requests rejected
// due to high-confidence ambiguous glued email patterns (zero-plaintext metric).
func AmbiguousEmailBlockedTotal() int64 {
	return ambiguousEmailBlockedTotal.Load()
}

// RecordAmbiguousEmailBlocked increments the zero-plaintext ambiguous-email block metric.
func RecordAmbiguousEmailBlocked(n int64) {
	if n > 0 {
		ambiguousEmailBlockedTotal.Add(n)
	}
}

// Category keys, in reporting order. Settings validation and the admin UI
// reuse this list through Categories().
const (
	CategorySecretPrefix     = "secret_prefix"
	CategorySecretKeyword    = "secret_keyword"
	CategoryPassword         = "password"
	CategoryPrivateKey       = "private_key"
	CategoryJWT              = "jwt"
	CategoryConnectionString = "connection_string"
	CategoryPhone            = "phone"
	CategoryIDCard           = "id_card"
	CategoryBankCard         = "bank_card"
	CategoryEmail            = "email"
	CategoryUSCC             = "uscc"
	CategoryPrivateIP        = "private_ip"
	CategoryDictionary       = "dictionary"
)

// Placeholder type prefixes for deterministic "[<PREFIX>_<8hex>]" tokens.
const (
	PlaceholderSecret   = "SECRET"
	PlaceholderPhone    = "PHONE"
	PlaceholderIDCard   = "IDCARD"
	PlaceholderBankCard = "BANKCARD"
	PlaceholderEmail    = "EMAIL"
	PlaceholderUSCC     = "USCC"
	PlaceholderHost     = "HOST"
	PlaceholderEntity   = "ENTITY"
)

// DefaultMaxBodyBytes bounds the scanned text in detect-only mode when unset.
const DefaultMaxBodyBytes = 2 << 20

type valueSpan struct {
	replaceStart      int
	replaceEnd        int
	rawStart          int
	rawEnd            int
	guardEnd          int
	prefix            string
	customReplacement string
}

type rule struct {
	key   string
	count func(text string) int
	spans func(text string) []valueSpan
}

var (
	reSecretPrefix = regexp.MustCompile(
		`^(?:` +
			`(?:sk-ant-|sk-|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|glpat-|AKIA|ASIA|LTAI|AIza|nap_|hf_)[A-Za-z0-9_-]{16,}` +
			`|ark-[A-Za-z0-9][A-Za-z0-9_-]{15,}` +
			`|xox[abposr]-[0-9A-Za-z-]{10,}` +
			`|(?:sk|rk)_live_[0-9A-Za-z]{20,}` +
			`|(?:gsk_|xai-)[A-Za-z0-9]{40,}` +
			`|npm_[A-Za-z0-9]{36}` +
			`|pypi-[A-Za-z0-9_-]{50,}` +
			`|dop_v1_[a-f0-9]{64}` +
			`|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}` +
			`|cf(?:ut|at|k|oat)_[A-Za-z0-9_-]{40,}` +
			`|v1\.0-[A-Za-z0-9]{16,}-[A-Za-z0-9]{40,}` +
			`|eyJhIjoi[A-Za-z0-9+/_-]{40,}={0,2}` +
			`)`,
	)
	rePrivateKey = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	reJWT        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	reEmail      = regexp.MustCompile(`[A-Za-z0-9_][A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	rePrivateIP  = regexp.MustCompile(`(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})`)

	// Coding-agent disambiguation patterns adapted from github.com/yetone/magpie (MIT License).
	reVersionRange = regexp.MustCompile(
		`^(?:[~^]|[<>=!~]=?|==)?[vV]?\d+(?:\.\d+)+` +
			`(?:[-+._]?(?:(?i:alpha|beta|rc|pre|preview|post|dev|canary|next|nightly|snapshot|release|final|ga|stable|build|incubating)\d*|[abcmABCM]\d+|\d+))*$`,
	)
	reRFC3339Stamp      = regexp.MustCompile(`^\d{4}-\d{1,2}-\d{1,2}[Tt]\d{1,2}(?::\d{1,2}){0,2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})?$`)
	reExplicitLineRange = regexp.MustCompile(`^L\d{1,6}(?:[-:]L?\d{1,6})+[.,;:]?$`)
	reNumericLineRange  = regexp.MustCompile(`^\d{1,6}[-:]L?\d{1,6}(?:[-:]L?\d{1,6})*[.,;:]?$`)
)

var (
	secretPrefixMatcher = newAnchorRule(
		[]string{
			"sk-", "ark-",
			"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-",
			"AKIA", "ASIA", "LTAI",
			"xoxb-", "xoxp-", "xoxa-", "xoxo-", "xoxr-", "xoxs-",
			"sk_live_", "rk_live_",
			"AIza", "nap_", "hf_", "gsk_", "xai-", "npm_", "pypi-", "dop_v1_", "SG.",
			"cfut_", "cfat_", "cfk_", "cfoat_", "v1.0-", "eyJhIjoi",
		},
		true, 15,
		func(b byte) bool {
			return isASCIIAlnum(b) || b == '_' || b == '-' || b == '.' || b == '+' || b == '/' || b == '='
		},
		reSecretPrefix, secretPrefixAccepted, PlaceholderSecret,
	)
	jwtMatcher = newAnchorRule(
		[]string{"eyJ"},
		true, 28,
		func(b byte) bool { return isASCIIAlnum(b) || b == '_' || b == '-' || b == '.' },
		reJWT, nil, PlaceholderSecret,
	)
	privateIPMatcher = newAnchorRule(
		[]string{"10.", "172.", "192.168."},
		false, 7,
		func(b byte) bool { return isASCIIDigit(b) || b == '.' },
		rePrivateIP, privateIPAccepted, PlaceholderHost,
	)
)

var rules = []rule{
	{CategorySecretPrefix, secretPrefixMatcher.count, secretPrefixMatcher.spans},
	{CategorySecretKeyword, countSecretKeyword, spansSecretKeyword},
	{CategoryPassword, countPassword, spansPassword},
	{CategoryPrivateKey, countPrivateKey, spansPrivateKey},
	{CategoryJWT, jwtMatcher.count, jwtMatcher.spans},
	{CategoryConnectionString, countConnectionString, spansConnectionString},
	{CategoryPhone, countPhone, spansPhone},
	{CategoryIDCard, countIDCard, spansIDCard},
	{CategoryBankCard, countBankCard, spansBankCard},
	{CategoryEmail, countEmail, spansEmail},
	{CategoryUSCC, countUSCC, spansUSCC},
	{CategoryPrivateIP, privateIPMatcher.count, privateIPMatcher.spans},
	{CategoryDictionary, nil, nil},
}

type anchorRule struct {
	anchors      []string
	wordBoundary bool
	minSpan      int
	spanByte     func(byte) bool
	pattern      *regexp.Regexp
	accept       func(text string, start, end int) bool
	prefix       string
}

func newAnchorRule(
	anchors []string,
	wordBoundary bool,
	minSpan int,
	spanByte func(byte) bool,
	pattern *regexp.Regexp,
	accept func(text string, start, end int) bool,
	prefix string,
) anchorRule {
	if len(anchors) > 48 {
		panic("datamask: anchorRule exceeds 48 anchors")
	}
	return anchorRule{
		anchors:      anchors,
		wordBoundary: wordBoundary,
		minSpan:      minSpan,
		spanByte:     spanByte,
		pattern:      pattern,
		accept:       accept,
		prefix:       prefix,
	}
}

func (ar anchorRule) scan(text string, emit func(start, end int)) int {
	if len(text) < ar.minSpan {
		return 0
	}
	var nextPos [48]int
	active := 0
	for i, anchor := range ar.anchors {
		idx := strings.Index(text, anchor)
		nextPos[i] = idx
		if idx >= 0 {
			active++
		}
	}
	if active == 0 {
		return 0
	}
	count := 0
	searchFrom := 0
	for {
		pos := -1
		for i := range ar.anchors {
			p := nextPos[i]
			if p >= 0 && p < searchFrom {
				if rel := strings.Index(text[searchFrom:], ar.anchors[i]); rel >= 0 {
					p = searchFrom + rel
				} else {
					p = -1
				}
				nextPos[i] = p
			}
			if p >= 0 && (pos < 0 || p < pos) {
				pos = p
			}
		}
		if pos < 0 {
			break
		}
		if ar.wordBoundary && pos > 0 && isASCIIWord(text[pos-1]) {
			searchFrom = pos + 1
			continue
		}
		winEnd := pos
		for winEnd < len(text) && ar.spanByte(text[winEnd]) {
			winEnd++
		}
		if winEnd-pos < ar.minSpan {
			searchFrom = pos + 1
			continue
		}
		mEnd := -1
		if ar.pattern == nil {
			mEnd = winEnd
		} else if loc := ar.pattern.FindStringIndex(text[pos:winEnd]); loc != nil && loc[0] == 0 {
			mEnd = pos + loc[1]
		}
		if mEnd > pos {
			if ar.accept == nil || ar.accept(text, pos, mEnd) {
				count++
				if emit != nil {
					emit(pos, mEnd)
				}
			}
			searchFrom = mEnd
		} else {
			searchFrom = pos + 1
		}
	}
	return count
}

func (ar anchorRule) count(text string) int {
	return ar.scan(text, nil)
}

func (ar anchorRule) spans(text string) []valueSpan {
	var out []valueSpan
	ar.scan(text, func(start, end int) {
		out = append(out, valueSpan{
			replaceStart: start,
			replaceEnd:   end,
			prefix:       ar.prefix,
		})
	})
	return out
}

// Private keys: count each BEGIN header once when followed by real armored
// base64 key material (rejecting bare header literals in grep/regexes and
// documentation '...' skeletons), and in replace mode extend through the
// matching END footer (within 64 KiB) or contiguous armored key lines.
var privateKeyHeaderRule = newAnchorRule(
	[]string{"-----BEGIN "},
	false, 26,
	func(b byte) bool { return (b >= 'A' && b <= 'Z') || isASCIIDigit(b) || b == ' ' || b == '-' },
	rePrivateKey, nil, PlaceholderSecret,
)

var barePrivateKeyAnchorRule = newAnchorRule(
	[]string{"MII", "MIH", "MIG", "b3BlbnNzaC1rZXktdjEA"},
	true, 96,
	func(b byte) bool { return isASCIIAlnum(b) || b == '+' || b == '/' || b == '=' },
	nil,
	func(text string, start, end int) bool {
		if end < len(text) && (isASCIIWord(text[end]) || text[end] == '+' || text[end] == '/' || text[end] == '=') {
			return false
		}
		return IsBarePrivateKeyValue(text[start:end])
	},
	PlaceholderSecret,
)

func scanPrivateKey(text string, emit func(start, end int)) int {
	count := 0
	const maxPEMBytes = 64 << 10
	var searchedUntil map[string]int
	var pemSpans [][2]int
	privateKeyHeaderRule.scan(text, func(start, headerEnd int) {
		replaceEnd := headerEnd
		footer := "-----END " + text[start+len("-----BEGIN "):headerEnd]
		limit := min(len(text), headerEnd+maxPEMBytes)
		prevMissEnd := searchedUntil[footer]
		foundFooter := false
		var body string
		if limit > prevMissEnd {
			searchStart := headerEnd
			if prevMissEnd > headerEnd {
				searchStart = max(headerEnd, prevMissEnd-len(footer)+1)
			}
			if idx := strings.Index(text[searchStart:limit], footer); idx >= 0 {
				footerPos := searchStart + idx
				body = text[headerEnd:footerPos]
				replaceEnd = footerPos + len(footer)
				foundFooter = true
			} else {
				if searchedUntil == nil {
					searchedUntil = make(map[string]int, 4)
				}
				searchedUntil[footer] = limit
				replaceEnd = scanTruncatedPEMBodyEnd(text, headerEnd, limit)
				body = text[headerEnd:replaceEnd]
			}
		} else {
			replaceEnd = scanTruncatedPEMBodyEnd(text, headerEnd, limit)
			body = text[headerEnd:replaceEnd]
		}
		if (!foundFooter && replaceEnd <= headerEnd) || !hasRealPEMKeyBody(body) {
			return
		}
		pemSpans = append(pemSpans, [2]int{start, replaceEnd})
		count++
		if emit != nil {
			emit(start, replaceEnd)
		}
	})
	barePrivateKeyAnchorRule.scan(text, func(start, end int) {
		for _, sp := range pemSpans {
			if start < sp[1] && end > sp[0] {
				return
			}
		}
		count++
		if emit != nil {
			emit(start, end)
		}
	})
	return count
}

// IsBarePrivateKeyValue reports whether s is a single-line unarmored Base64
// PKCS#1 RSAPrivateKey, PKCS#8 PrivateKeyInfo, SEC1 ECPrivateKey, or OpenSSH
// v1 private key (distinguishing ASN.1 private-key version headers from
// SubjectPublicKeyInfo public keys and X.509 certificates).
func IsBarePrivateKeyValue(s string) bool {
	if len(s) < 96 || hasInteriorEquals(s) {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if !isASCIIAlnum(b) && b != '+' && b != '/' && b != '=' {
			return false
		}
	}
	if strings.HasPrefix(s, "b3BlbnNzaC1rZXktdjEA") {
		return len(s) >= 120
	}
	if len(s) < 120 {
		return false
	}
	hdr, err := base64.StdEncoding.DecodeString(s[:24])
	if err != nil || len(hdr) < 12 || hdr[0] != 0x30 {
		return false
	}
	var pos, totalBytes int
	switch hdr[1] {
	case 0x82:
		pos = 4
		totalBytes = 4 + (int(hdr[2])<<8 | int(hdr[3]))
	case 0x81:
		pos = 3
		totalBytes = 3 + int(hdr[2])
	default:
		return false
	}
	expectedB64Len := ((totalBytes + 2) / 3) * 4
	if len(s) != expectedB64Len && (len(s) < 160 || len(s) > expectedB64Len) {
		return false
	}
	// Version INTEGER 0 or 1 immediately inside outer SEQUENCE:
	if hdr[pos] != 0x02 || hdr[pos+1] != 0x01 || (hdr[pos+2] != 0x00 && hdr[pos+2] != 0x01) {
		return false
	}
	switch hdr[pos+3] {
	case 0x02:
		// PKCS#1 RSAPrivateKey: multi-byte modulus INTEGER follows version.
		return hdr[pos+4] == 0x81 || hdr[pos+4] == 0x82
	case 0x30:
		// PKCS#8 PrivateKeyInfo: AlgorithmIdentifier SEQUENCE { OID (0x06) ... } follows version.
		return hdr[pos+5] == 0x06
	case 0x04:
		// SEC1 ECPrivateKey: 32/48/66-byte privateKey OCTET STRING follows version=1.
		return hdr[pos+2] == 0x01 && (hdr[pos+4] == 0x20 || hdr[pos+4] == 0x30 || hdr[pos+4] == 0x42)
	default:
		return false
	}
}

func countPrivateKey(text string) int {
	return scanPrivateKey(text, nil)
}

func spansPrivateKey(text string) []valueSpan {
	var out []valueSpan
	scanPrivateKey(text, func(start, replaceEnd int) {
		out = append(out, valueSpan{
			replaceStart: start,
			replaceEnd:   replaceEnd,
			rawStart:     start,
			rawEnd:       replaceEnd,
			prefix:       PlaceholderSecret,
		})
	})
	return out
}

func stepPEMLineBreak(text string, pos, limit int) (int, bool) {
	if pos >= limit {
		return pos, false
	}
	if text[pos] == '\r' {
		pos++
		if pos < limit && text[pos] == '\n' {
			pos++
		}
		return pos, true
	}
	if text[pos] == '\n' {
		return pos + 1, true
	}
	if pos+1 < limit && text[pos] == '\\' && (text[pos+1] == 'n' || text[pos+1] == 'r') {
		pos += 2
		if pos+1 < limit && text[pos] == '\\' && text[pos+1] == 'n' {
			pos += 2
		}
		return pos, true
	}
	return pos, false
}

func findNextPEMLineEnd(text string, pos, limit int) (lineEnd, nextPos int) {
	i := pos
	for i < limit {
		if text[i] == '\r' || text[i] == '\n' {
			next, _ := stepPEMLineBreak(text, i, limit)
			return i, next
		}
		if i+1 < limit && text[i] == '\\' && (text[i+1] == 'n' || text[i+1] == 'r') {
			next, _ := stepPEMLineBreak(text, i, limit)
			return i, next
		}
		i++
	}
	return limit, limit
}

func scanTruncatedPEMBodyEnd(text string, headerEnd, limit int) int {
	pos, ok := stepPEMLineBreak(text, headerEnd, limit)
	if !ok {
		return headerEnd
	}
	lastBodyEnd := headerEnd
	inHeaders := true
	for pos < limit {
		lineEnd, nextPos := findNextPEMLineEnd(text, pos, limit)
		line := strings.TrimRight(text[pos:lineEnd], "\r \t")
		if line == "" {
			if inHeaders {
				inHeaders = false
				pos = nextPos
				continue
			}
			break
		}
		if inHeaders && strings.Contains(line, ": ") {
			lastBodyEnd = lineEnd
			pos = nextPos
			continue
		}
		inHeaders = false
		if !isPEMBase64Line(line) {
			break
		}
		lastBodyEnd = lineEnd
		pos = nextPos
	}
	return lastBodyEnd
}

func hasRealPEMKeyBody(body string) bool {
	pos, ok := stepPEMLineBreak(body, 0, len(body))
	if !ok {
		return false
	}
	inHeaders := true
	b64Chars := 0
	for pos < len(body) {
		lineEnd, nextPos := findNextPEMLineEnd(body, pos, len(body))
		line := strings.TrimSpace(body[pos:lineEnd])
		pos = nextPos
		if line == "" {
			if inHeaders {
				inHeaders = false
			}
			continue
		}
		if inHeaders && strings.Contains(line, ": ") {
			continue
		}
		inHeaders = false
		if line == "..." || strings.Contains(line, "...") || strings.Contains(line, "***") ||
			(strings.HasPrefix(line, "<") && strings.HasSuffix(line, ">")) {
			return false
		}
		if !isPEMBase64Line(line) {
			return false
		}
		b64Chars += len(line)
	}
	return b64Chars >= 16
}

func isPEMBase64Line(line string) bool {
	if len(line) < 4 {
		return false
	}
	for i := range len(line) {
		b := line[i]
		if !isASCIIAlnum(b) && b != '+' && b != '/' && b != '=' && b != '-' && b != '_' {
			return false
		}
	}
	return true
}

func secretPrefixAccepted(text string, start, end int) bool {
	if end < len(text) && isASCIIWord(text[end]) {
		return false
	}
	if hasEllipsisContinuation(text, end) {
		return false
	}
	raw := text[start:end]
	if isSingleCharRepeat(raw) || hasRepeatedCharTail(raw) {
		return false
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "replace-me") ||
		strings.Contains(lower, "replace_me") ||
		strings.Contains(lower, "your-key") ||
		strings.Contains(lower, "your_key") {
		return false
	}
	// Reject OpenSSH FIDO2 key type identifiers ("sk-ssh-ed25519...", "sk-ecdsa-sha2-...")
	// and multi-word lowercase kebab slugs ("sk-hynix-hbm-2026-dram-samsung") while keeping
	// real keys (mixed-case, >=16-char random segment, sk-ant-*, or sk-<tag>-<uuid/hex>).
	if strings.HasPrefix(raw, "sk-") {
		if strings.HasPrefix(lower, "sk-ssh-") || strings.HasPrefix(lower, "sk-ecdsa-") {
			return false
		}
		if !strings.HasPrefix(raw, "sk-ant-") && !isLikelySKKeySuffix(raw[3:]) {
			return false
		}
	}
	if strings.HasPrefix(raw, "ark-") {
		rest := raw[4:]
		if isKebabArticleSlug(rest, 2) {
			return false
		}
		hasLetter, hasDigit := false, false
		for i := range len(rest) {
			if isASCIIDigit(rest[i]) {
				hasDigit = true
			} else if (rest[i] >= 'a' && rest[i] <= 'z') || (rest[i] >= 'A' && rest[i] <= 'Z') {
				hasLetter = true
			}
		}
		if !hasLetter || !hasDigit {
			return false
		}
	}
	return true
}

func isLikelySKKeySuffix(rest string) bool {
	for i := range len(rest) {
		if rest[i] >= 'A' && rest[i] <= 'Z' {
			return true
		}
	}
	isPureHexSep := func(s string) bool {
		hexDigits := 0
		for i := range len(s) {
			b := s[i]
			if b == '-' || b == '_' {
				continue
			}
			if isASCIIDigit(b) || (b >= 'a' && b <= 'f') {
				hexDigits++
				continue
			}
			return false
		}
		return hexDigits >= 16
	}
	if isPureHexSep(rest) {
		return true
	}
	if tag, tail, ok := strings.Cut(rest, "-"); ok && len(tag) >= 1 && len(tag) <= 8 && isPureHexSep(tail) {
		return true
	}
	segLen := 0
	for i := range len(rest) {
		if rest[i] == '-' || rest[i] == '_' {
			if segLen >= 16 {
				return true
			}
			segLen = 0
			continue
		}
		segLen++
	}
	return segLen >= 16
}

func isKebabArticleSlug(rest string, minWordSegs int) bool {
	if strings.IndexByte(rest, '-') < 0 || strings.IndexByte(rest, '_') >= 0 {
		return false
	}
	wordSegs := 0
	yearSegs := 0
	for seg := range strings.SplitSeq(rest, "-") {
		if len(seg) == 0 || len(seg) >= 16 {
			return false
		}
		allLower := true
		for i := range len(seg) {
			if seg[i] < 'a' || seg[i] > 'z' {
				allLower = false
				break
			}
		}
		if allLower {
			wordSegs++
			continue
		}
		if len(seg) == 4 && allASCIIDigits(seg) && (seg[:2] == "19" || seg[:2] == "20") {
			yearSegs++
			if yearSegs <= 1 {
				continue
			}
		}
		return false
	}
	return wordSegs >= minWordSegs
}

var secretKeywordsLower = []string{
	"encoding_aes_key",
	"encoding-aes-key",
	"encodingaeskey",
	"encryption_key",
	"encryption-key",
	"encryptionkey",
	"authorization",
	"rediscli_auth",
	"client_secret",
	"client-secret",
	"clientsecret",
	"refresh_token",
	"refresh-token",
	"refreshtoken",
	"access_token",
	"access-token",
	"accesstoken",
	"private_key",
	"private-key",
	"privatekey",
	"encrypt_key",
	"encrypt-key",
	"encryptkey",
	"signing_key",
	"signing-key",
	"signingkey",
	"passphrase",
	"secret_key",
	"secret-key",
	"secretkey",
	"access_key",
	"access-key",
	"accesskey",
	"app_secret",
	"app-secret",
	"appsecret",
	"auth_token",
	"auth-token",
	"authtoken",
	"sign_key",
	"sign-key",
	"signkey",
	"api_key",
	"api-key",
	"apikey",
	"aes_key",
	"aes-key",
	"aeskey",
	"password",
	"secret",
	"bearer",
	"passwd",
	"token",
	"_pwd",
	"-pwd",
}

func matchKeywordEndingAt(text string, end, floor int) (int, string) {
	for _, kw := range secretKeywordsLower {
		klen := len(kw)
		start := end - klen
		if start < floor {
			continue
		}
		matched := true
		for i := range klen {
			if toLowerASCII(text[start+i]) != kw[i] {
				matched = false
				break
			}
		}
		if matched {
			return start, kw
		}
	}
	return -1, ""
}

func isPasswordLikeKeyword(kw string) bool {
	switch kw {
	case "password", "passwd", "_pwd", "-pwd", "passphrase", "rediscli_auth":
		return true
	default:
		return false
	}
}

func isWeakTokenKeyword(kw string) bool {
	switch kw {
	case "token", "access_token", "access-token", "accesstoken",
		"refresh_token", "refresh-token", "refreshtoken",
		"auth_token", "auth-token", "authtoken":
		return true
	default:
		return false
	}
}

func isHorizSpace(b byte) bool {
	return b == ' ' || b == '\t'
}

func scanKeywordByKind(text string, wantPassword bool, emit func(valStart, valEnd int)) int {
	count := 0
	consumed := 0
	colonRejectEnd := 0
	n := len(text)
	for i := 0; i < n; i++ {
		sep := text[i]
		if (sep != ':' && sep != '=') || i < consumed || i < colonRejectEnd {
			continue
		}
		if sep == '=' {
			if i+1 < n && (text[i+1] == '=' || text[i+1] == '>' || text[i+1] == '~') {
				for i+1 < n && (text[i+1] == '=' || text[i+1] == '>' || text[i+1] == '~') {
					i++
				}
				continue
			}
			if i > 0 && (text[i-1] == '!' || text[i-1] == '<' || text[i-1] == '>' || text[i-1] == '=') {
				continue
			}
		}
		if sep == ':' {
			if (i+1 < n && text[i+1] == ':') || (i > 0 && text[i-1] == ':') {
				continue
			}
		}
		isWalrus := sep == ':' && i+1 < n && text[i+1] == '='
		p := i
		for p > consumed && isHorizSpace(text[p-1]) {
			p--
		}
		kwStart := -1
		kwLower := ""
		kwQuoted := false
		if p >= consumed+2 && text[p-2] == '\\' && (text[p-1] == '"' || text[p-1] == '\'') {
			kwStart, kwLower = matchKeywordEndingAt(text, p-2, consumed)
			kwQuoted = kwStart >= 0
		}
		if kwStart < 0 && p > consumed && (text[p-1] == '"' || text[p-1] == '\'') {
			kwStart, kwLower = matchKeywordEndingAt(text, p-1, consumed)
			kwQuoted = kwStart >= 0
		}
		if kwStart < 0 {
			kwStart, kwLower = matchKeywordEndingAt(text, p, consumed)
		}
		if kwStart < 0 || hasNonSecretKeywordPrefix(text, kwStart, kwLower) {
			continue
		}
		if sep == ':' && !isWalrus {
			if isPathPrefixedKeyword(text, kwStart) {
				continue
			}
			// Prefix-colon bindings/symbols after whitespace (e.g. Vue ":required=", ":placeholder=")
			// attach ':' to the right-hand identifier rather than separating a key-value pair.
			if p < i && i+1 < n && (isASCIIAlpha(text[i+1]) || text[i+1] == '_') {
				continue
			}
			if kwQuoted && isQuotedValueBeforeColon(text, kwStart, p) {
				continue
			}
		}
		r := i + 1
		effSep := sep
		if isWalrus {
			r = i + 2
			effSep = '='
		}
		for r < n {
			if isHorizSpace(text[r]) {
				r++
				continue
			}
			if r+1 < n && text[r] == '\\' && text[r+1] == 't' {
				r += 2
				continue
			}
			break
		}
		// '=' assignments (.env, INI, shell, Go :=) never put values on the next line; ':'
		// (YAML/JSON) may continue onto the next line only when indented or quoted.
		if effSep == '=' && r+1 < n && text[r] == '\\' && (text[r+1] == 'r' || text[r+1] == 'n') {
			continue
		}
		crossedNewline := false
		indentAfterNewline := 0
		if effSep == ':' && r < n {
			if text[r] == '\r' || text[r] == '\n' {
				crossedNewline = true
				if text[r] == '\r' {
					r++
				}
				if r < n && text[r] == '\n' {
					r++
				}
			} else if r+1 < n && text[r] == '\\' && (text[r+1] == 'r' || text[r+1] == 'n') {
				crossedNewline = true
				if text[r+1] == 'r' {
					r += 2
				}
				if r+1 < n && text[r] == '\\' && text[r+1] == 'n' {
					r += 2
				}
			}
			if crossedNewline {
				for r < n {
					if isHorizSpace(text[r]) {
						r++
						indentAfterNewline++
						continue
					}
					if r+1 < n && text[r] == '\\' && text[r+1] == 't' {
						r += 2
						indentAfterNewline++
						continue
					}
					break
				}
			}
		}
		quoteChar, escapedQuote, quoteRejected := byte(0), false, false
		if r+1 < n && text[r] == '\\' && (text[r+1] == '"' || text[r+1] == '\'') {
			if !isPairedOpeningASCIIQuoteOnLine(text, r, text[r+1], true) {
				quoteRejected = true
			} else {
				quoteChar = text[r+1]
				escapedQuote = true
				r += 2
			}
		} else if r < n && (text[r] == '"' || text[r] == '\'' || (isWalrus && text[r] == '`')) {
			if !isPairedOpeningASCIIQuoteOnLine(text, r, text[r], false) {
				quoteRejected = true
			} else {
				quoteChar = text[r]
				r++
			}
		}
		if quoteRejected {
			continue
		}
		if crossedNewline && ((quoteChar == 0 && indentAfterNewline == 0) || !isConfigKeyAtLineStart(text, kwStart)) {
			continue
		}
		hasAuthScheme := false
		if r+6 < n && (strings.EqualFold(text[r:r+6], "bearer") || strings.EqualFold(text[r:r+6], "basic ")) {
			if strings.EqualFold(text[r:r+6], "bearer") && isHorizSpace(text[r+6]) {
				hasAuthScheme = true
				r += 6
			} else if strings.EqualFold(text[r:r+5], "basic") && isHorizSpace(text[r+5]) {
				hasAuthScheme = true
				r += 5
			}
			if hasAuthScheme {
				for r < n && isHorizSpace(text[r]) {
					r++
				}
			}
		} else if r+5 < n && strings.EqualFold(text[r:r+5], "basic") && isHorizSpace(text[r+5]) {
			hasAuthScheme = true
			r += 5
			for r < n && isHorizSpace(text[r]) {
				r++
			}
		}
		valStart := r
		for r < n && !isRegexSpace(text[r]) {
			if escapedQuote && r+1 < n && text[r] == '\\' && text[r+1] == quoteChar {
				break
			}
			if text[r] == '"' || text[r] == '\'' || (quoteChar == '`' && text[r] == '`') {
				break
			}
			if quoteChar == 0 {
				if text[r] == ';' || text[r] == '&' || text[r] == ',' {
					break
				}
				if text[r] == '}' && !strings.Contains(text[valStart:r], "{") {
					break
				}
				if text[r] == ']' && !strings.Contains(text[valStart:r], "[") {
					break
				}
			}
			if quoteChar == 0 && text[r] == '\\' {
				break
			}
			r++
		}
		if r-valStart < 8 {
			continue
		}
		if quoteChar == 0 && text[r-1] == ':' {
			colonRejectEnd = r
			continue
		}
		properlyQuoted := false
		if escapedQuote {
			properlyQuoted = r+1 < n && text[r] == '\\' && text[r+1] == quoteChar
		} else if quoteChar != 0 {
			properlyQuoted = r < n && text[r] == quoteChar
		}
		if quoteChar != 0 && !properlyQuoted {
			continue
		}
		val := text[valStart:r]
		if sep == ':' && !isWalrus && !properlyQuoted && !hasAuthScheme && p == i && valStart == i+1 {
			if lineColon := grepLinePrefixColon(val); lineColon > 0 {
				nextI := valStart + lineColon
				if nextI > i {
					i = nextI
				}
				continue
			}
		}
		if sep == ':' && !isWalrus && quoteChar == 0 && !hasAuthScheme && p == i && valStart == i+1 && isSkillColonPair(text, i, val) {
			consumed = r
			if r-1 > i {
				i = r - 1
			}
			continue
		}
		if validKeywordBoundary(text, kwStart) && !properlyQuoted && !hasAuthScheme && hasAssignmentPrefix(val) {
			// Advance to the inner '=' instead of swallowing nested assignments such as
			// "secret:\n  DB_PASSWORD=S3cretValue99" or "token: spring.datasource.password=...".
			if eqRel := strings.IndexByte(val, '='); eqRel >= 0 {
				nextI := valStart + eqRel - 1
				if nextI > i {
					i = nextI
				}
			}
			continue
		}
		if !properlyQuoted && !hasAuthScheme && isASCIIIdentOrDotted(val) {
			// Reject Go unquoted walrus RHS (e.g. "secretKey := rawsecret") and unquoted
			// function calls with whitespace before '(' (e.g. "secret = getSecret (ctx)").
			look := r
			for look < n && isHorizSpace(text[look]) {
				look++
			}
			if isWalrus || (look < n && text[look] == '(') {
				consumed = r
				if r-1 > i {
					i = r - 1
				}
				continue
			}
		}
		consumed = r
		if !hasEllipsisContinuation(text, r) && validKeywordBoundary(text, kwStart) &&
			isPasswordLikeKeyword(kwLower) == wantPassword &&
			isLikelySecretValueForKey(kwLower, val, properlyQuoted, hasAuthScheme, effSep) {
			count++
			if emit != nil {
				emit(valStart, r)
			}
		}
		if r-1 > i {
			i = r - 1
		}
	}
	return count
}

func countKeywordKind(text string, wantPassword bool) int {
	var asciiSpans [][2]int
	count := scanKeywordByKind(text, wantPassword, func(s, e int) {
		asciiSpans = append(asciiSpans, [2]int{s, e})
	})
	scanCJKSecretPhrasesByKind(text, wantPassword, func(s, e int) {
		for _, ex := range asciiSpans {
			if s < ex[1] && e > ex[0] {
				return
			}
		}
		count++
	})
	return count
}

func spansKeywordKind(text string, wantPassword bool) []valueSpan {
	var out []valueSpan
	scanKeywordByKind(text, wantPassword, func(valStart, valEnd int) {
		out = append(out, valueSpan{
			replaceStart: valStart,
			replaceEnd:   valEnd,
			prefix:       PlaceholderSecret,
		})
	})
	scanCJKSecretPhrasesByKind(text, wantPassword, func(valStart, valEnd int) {
		for _, ex := range out {
			if valStart < ex.replaceEnd && valEnd > ex.replaceStart {
				return
			}
		}
		out = append(out, valueSpan{
			replaceStart: valStart,
			replaceEnd:   valEnd,
			prefix:       PlaceholderSecret,
		})
	})
	return out
}

func countSecretKeyword(text string) int         { return countKeywordKind(text, false) }
func spansSecretKeyword(text string) []valueSpan { return spansKeywordKind(text, false) }
func countPassword(text string) int              { return countKeywordKind(text, true) }
func spansPassword(text string) []valueSpan      { return spansKeywordKind(text, true) }

// isLikelySecretValueForKey rejects variable references, redaction placeholders,
// non-ASCII prose, file paths, public weak-token UUIDs/dates, versions, timestamps,
// line-range references, and code/test symbols while retaining real credentials.
func isLikelySecretValueForKey(kw, value string, quoted, hasAuthScheme bool, sep byte) bool {
	passwordLike := isPasswordLikeKeyword(kw)
	minLen := 12
	if passwordLike {
		minLen = 8
	}
	if len(value) < minLen || isMaskPlaceholder(value) {
		return false
	}
	for i := range len(value) {
		if value[i] >= 0x80 {
			return false
		}
	}
	if !hasVisibleSecretContent(value) || isSingleCharRepeat(value) || hasRepeatedCharTail(value) {
		return false
	}
	if value[0] == '$' || value[0] == '<' || value[0] == '{' || value[0] == '*' ||
		strings.HasPrefix(value, "{{") || strings.Contains(value, "${") || strings.Contains(value, "$(") ||
		isBraceTemplatePlaceholder(value) || hasURISchemePrefix(value) {
		return false
	}
	if value[0] == '%' && value[len(value)-1] == '%' {
		return false
	}
	if strings.Contains(value, "***") || (strings.IndexByte(value, '<') >= 0 && strings.HasSuffix(value, ">")) {
		return false
	}
	weakToken := isWeakTokenKeyword(kw)
	if isCodeCallExpression(value) || isCodeConcatExpr(value) || isCryptoAlgorithmName(value) || isSedTerminatedScreamingSnake(value) {
		return false
	}
	if !passwordLike {
		if strings.Contains(value, "...") || strings.ContainsAny(value, ":()[]{};,<>|`\"'\\?") ||
			strings.Contains(value, "??") || strings.Contains(value, "?.") || strings.Contains(value, "->") ||
			strings.HasPrefix(value, "==") || strings.HasPrefix(value, "!=") || strings.HasPrefix(value, "++") ||
			value[0] == '=' || value[0] == '&' || hasInteriorEquals(value) ||
			hasAssignmentPrefix(value) || containsPrintfPlaceholder(value) || isJVMTypeDescriptor(value) {
			return false
		}
		if trimmedTick := strings.Trim(value, "`"); isCodeConcatExpr(trimmedTick) {
			return false
		}
	}
	if isExplicitPathPrefix(value) || isDirectoryPathFragment(value) || (!passwordLike && isSimpleScriptOrConfigFile(value)) {
		return false
	}
	if isLineRangeRef(value, passwordLike) || isVersionRangeValue(value) || isRFC3339TimestampValue(value) {
		return false
	}
	if !hasAuthScheme && weakToken && (isStandardUUID(value) || isYYYYMMDDDate(value) || isPureLowerAlphaWord(value)) {
		return false
	}
	if strings.HasPrefix(value, ".*") || strings.Contains(value, ".*/") || strings.Contains(value, ".*#") {
		return false
	}
	lower := strings.ToLower(value)
	if isRepeatingOrSequentialHex(lower) {
		return false
	}
	for _, marker := range []string{
		"redacted", "replace-me", "replace_me", "replace-with-", "replace_with_",
		"changeme", "change_me", "change-me", "change-this", "change_this",
		"not-used", "not_used", "test-only", "test_only", "for-tests", "for_tests",
		"not-for-prod", "not_for_prod",
		"check-only", "check_only_", "report-check-", "report_check_", "smoke-check-", "health-check-",
		"read-only-", "read_only_", "never-log", "never-write", "should-not-", "must-be-at-least",
		"must-not-be-", "must_not_be_", "must-never-", "must_never_",
		"at-least-12-", "at_least_12_", "at-least-16-", "at_least_16_", "at-least-32-", "at_least_32_",
		"-of-32-bytes", "_of_32_bytes", "dead-holder-", "fixture-only", "virtualonlypass",
		"your_api_key", "your-api-key", "your_secret", "your-secret", "your_token", "your-token",
		"your_password", "your-password",
		"process.env.", "os.environ", "os.getenv", "system.getenv", "import.meta.env",
	} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	for _, pfx := range []string{
		"test_", "test-",
		"your_", "your-", "dummy_", "dummy-", "mock_", "mock-",
		"fake_", "fake-", "example_", "example-", "sample_", "sample-",
		"synthetic_", "synthetic-", "fixture_", "fixture-", "stub_", "stub-",
		"acceptance-viewer-", "never-", "controlled-audit-",
	} {
		if strings.HasPrefix(lower, pfx) {
			return false
		}
	}
	switch lower {
	case "undefined", "placeholder", "anonymous", "password", "secretkey", "null", "none",
		"username", "usernames", "authorization", "authenticated", "unauthenticated",
		"required", "optional", "disabled", "urlencoded", "synthetic",
		"sensitivesecret", "sensitive_secret", "sensitive-secret":
		return false
	}
	if value[0] == '-' {
		if flagBody := strings.TrimPrefix(strings.TrimPrefix(value, "-"), "-"); len(flagBody) > 0 && flagBody[0] != '-' && isPureKebabIdentifier(flagBody) {
			return false
		}
	}
	if isNumberedTestSecret(lower) {
		return false
	}
	// Snake_case enum/identifier symbols without digits (e.g. "max_tokens_exceeded",
	// "sync_secret") are code symbols, whereas arbitrary multi-word kebab strings
	// can be real passphrases or API keys unless they match known symbol patterns.
	if strings.IndexByte(value, '_') >= 0 && isPureLettersAndUnderscore(value) {
		return false
	}
	if !hasAuthScheme && (isMixedCaseAlphaCodeSymbol(value, lower) || namesASecretSymbol(value) || isPowerShellCmdlet(value) || isColonNamespaceKey(value)) {
		return false
	}
	if !hasAuthScheme && isDottedCodeIdentifier(value) && (!quoted || !containsASCIIDigit(value)) {
		return false
	}
	if strings.IndexByte(value, '-') >= 0 && isPureKebabIdentifier(value) {
		if (!hasAuthScheme && (!passwordLike || isShortLowerKebabSlug(value))) || (!quoted && !hasAuthScheme && weakToken) || isPlaceholderOrSymbolKebab(lower) {
			return false
		}
	}
	if !passwordLike && !hasAuthScheme && !hasDigitOrNonWordSymbol(value) && len(value) < 16 {
		return false
	}
	if quoted || hasAuthScheme {
		return true
	}
	if value[0] == ':' || value[0] == '=' || value[0] == '?' || value[0] == '+' || value[0] == '&' || value[0] == '|' {
		return false
	}
	if strings.ContainsAny(value, "()[]{};,<>|`\\") || strings.Contains(value, "??") || strings.Contains(value, "?.") || strings.Contains(value, "->") {
		return false
	}
	if hasAssignmentPrefix(value) || containsPrintfPlaceholder(value) || isCamelColonFilterPair(value) {
		return false
	}
	if isBareCodeIdentifier(value, sep) {
		return false
	}
	return true
}

// isJVMTypeDescriptor matches JVM internal class descriptors in bytecode/JNI
// output such as "Ljava/lang/String" or "[Ljava/lang/Object".
func isJVMTypeDescriptor(s string) bool {
	i := 0
	for i < len(s) && s[i] == '[' {
		i++
	}
	s = strings.TrimSuffix(s[i:], ";")
	if len(s) < 6 || s[0] != 'L' || strings.IndexByte(s, '/') < 0 {
		return false
	}
	rest := s[1:]
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return false
	}
	switch rest[:slash] {
	case "java", "javax", "jakarta", "jdk", "sun", "kotlin", "scala", "groovy",
		"org", "com", "net", "io", "cn", "de", "fr", "uk", "edu", "gov", "android":
	default:
		return false
	}
	lastSeg := ""
	for seg := range strings.SplitSeq(rest, "/") {
		if len(seg) == 0 || (!isASCIIAlpha(seg[0]) && seg[0] != '_' && seg[0] != '$') {
			return false
		}
		for k := 1; k < len(seg); k++ {
			b := seg[k]
			if !isASCIIAlnum(b) && b != '_' && b != '$' {
				return false
			}
		}
		lastSeg = seg
	}
	return len(lastSeg) > 0 && lastSeg[0] >= 'A' && lastSeg[0] <= 'Z'
}

func isVersionRangeValue(v string) bool {
	return reVersionRange.MatchString(v)
}

func isRFC3339TimestampValue(v string) bool {
	return len(v) >= 13 && (v[4] == '-') && reRFC3339Stamp.MatchString(v)
}

func isLineRangeRef(v string, passwordLike bool) bool {
	if len(v) == 0 {
		return false
	}
	if v[0] == 'L' {
		return reExplicitLineRange.MatchString(v)
	}
	if passwordLike || !isASCIIDigit(v[0]) {
		return false
	}
	return reNumericLineRange.MatchString(v)
}

func isPathPrefixedKeyword(text string, kwStart int) bool {
	q := kwStart
	for q > 0 && (isASCIIAlnum(text[q-1]) || text[q-1] == '_' || text[q-1] == '.' || text[q-1] == '-') {
		q--
	}
	if q == 0 || (text[q-1] != '/' && text[q-1] != '\\') {
		return false
	}
	if text[q-1] == '/' && q >= 2 && text[q-2] == '/' {
		return false // "//" comment or "://" scheme
	}
	for q >= 2 && text[q-1] == '\\' && text[q-2] == '\\' {
		q--
	}
	return q >= 2 && (isASCIIAlnum(text[q-2]) || text[q-2] == '.' || text[q-2] == '_' || text[q-2] == '-' || text[q-2] == '~')
}

func grepLinePrefixColon(val string) int {
	colon := strings.IndexByte(val, ':')
	if colon < 1 || colon > 6 || colon >= len(val)-1 {
		return -1
	}
	if !allASCIIDigits(val[:colon]) {
		return -1
	}
	return colon
}

func hasEllipsisContinuation(text string, end int) bool {
	return strings.HasPrefix(text[end:], "…") || strings.HasPrefix(text[end:], "...")
}

func isSkillColonPair(text string, colonIdx int, right string) bool {
	if !isSkillHyphenSlug(right) {
		return false
	}
	lStart := colonIdx
	for lStart > 0 {
		b := text[lStart-1]
		if (b >= 'a' && b <= 'z') || isASCIIDigit(b) || b == '-' {
			lStart--
			continue
		}
		break
	}
	if lStart >= colonIdx || (lStart > 0 && (isASCIIWord(text[lStart-1]) || text[lStart-1] == '.')) {
		return false
	}
	return isSkillHyphenSlug(text[lStart:colonIdx])
}

func isSkillHyphenSlug(s string) bool {
	if len(s) < 3 || s[0] == '-' || s[len(s)-1] == '-' || strings.IndexByte(s, '-') < 0 {
		return false
	}
	hasAlphaWord := false
	for seg := range strings.SplitSeq(s, "-") {
		if len(seg) == 0 || len(seg) >= 16 {
			return false
		}
		pureLower := true
		for i := range len(seg) {
			b := seg[i]
			if b >= 'a' && b <= 'z' {
				continue
			}
			pureLower = false
			if !isASCIIDigit(b) {
				return false
			}
		}
		if pureLower && len(seg) >= 3 {
			hasAlphaWord = true
		}
	}
	return hasAlphaWord
}

func isASCIIIdentOrDotted(s string) bool {
	if len(s) == 0 {
		return false
	}
	for seg := range strings.SplitSeq(s, ".") {
		if len(seg) == 0 || !isASCIIWord(seg[0]) || isASCIIDigit(seg[0]) {
			return false
		}
		for i := 1; i < len(seg); i++ {
			if !isASCIIWord(seg[i]) {
				return false
			}
		}
	}
	return true
}

// namesASecretSymbol reports whether v is a multi-word code symbol naming a secret
// (e.g. get_access_token_v2, refreshToken2, countTokens4o, env.SECRET_V2) rather than
// a credential value itself (Passw0rd123, SuperSecret2024). Adapted from magpie (MIT).
func namesASecretSymbol(v string) bool {
	if !isASCIIIdentOrDotted(v) {
		return false
	}
	if (v[0] < 'a' || v[0] > 'z') && strings.IndexByte(v, '_') < 0 && strings.IndexByte(v, '.') < 0 {
		return false
	}
	words := 0
	named := false
	for seg := range strings.SplitSeq(v, ".") {
		for part := range strings.SplitSeq(seg, "_") {
			if len(part) == 0 {
				continue
			}
			wStart := 0
			for i := 1; i <= len(part); i++ {
				if i < len(part) && !(part[i] >= 'A' && part[i] <= 'Z' && part[i-1] >= 'a' && part[i-1] <= 'z') {
					continue
				}
				w := part[wStart:i]
				wStart = i
				hasAlpha := false
				firstDigit := -1
				for j := range len(w) {
					b := w[j]
					if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') {
						hasAlpha = true
					} else if isASCIIDigit(b) && firstDigit < 0 {
						firstDigit = j
					}
				}
				if !hasAlpha {
					continue
				}
				words++
				stem := w
				if firstDigit >= 0 {
					stem = w[:firstDigit]
				}
				switch strings.ToLower(stem) {
				case "token", "tokens", "secret", "secrets", "password", "passwords",
					"passwd", "pwd", "key", "keys", "apikey", "credential", "credentials":
					named = true
				}
			}
		}
	}
	return words >= 2 && named
}

type cjkCueDef struct {
	cue           string
	isPasswordCue bool
}

var cjkCueDefs = [...]cjkCueDef{
	{"密码", true},
	{"密碼", true},
	{"口令", true},
	{"安全码", true},
	{"安全碼", true},
	{"授权码", false},
	{"授權碼", false},
	{"密钥", false},
	{"密鑰", false},
	{"秘钥", false},
	{"秘鑰", false},
	{"私钥", false},
	{"私鑰", false},
	{"金钥", false},
	{"金鑰", false},
	{"令牌", false},
}

var cjkQuantityUnits = [...]string{
	"毫秒", "分钟", "分鐘", "小时", "小時", "比特", "字节", "字節",
	"位", "个", "個", "次", "秒", "天", "年",
	"byte", "bit", "sec", "min", "ms",
}

func scanCJKSecretPhrasesByKind(text string, wantPassword bool, emit func(valStart, valEnd int)) int {
	n := len(text)
	if n < 7 {
		return 0
	}
	hasHighByte := false
	for i := range n {
		if text[i] >= 0x80 {
			hasHighByte = true
			break
		}
	}
	if !hasHighByte {
		return 0
	}

	count := 0
	consumed := 0
	for i := 0; i < n; i++ {
		if i < consumed {
			continue
		}
		b := text[i]
		cueEnd := -1
		isPasswordCue := false
		matchedEnglishBeforeCopula := false

		switch b {
		case 'P', 'p':
			if i+5 <= n && strings.EqualFold(text[i:i+3], "pin") && (i == 0 || !isASCIIWord(text[i-1])) {
				k := i + 3
				if k < n && text[k] == ' ' {
					k++
				}
				if strings.HasPrefix(text[k:], "码") || strings.HasPrefix(text[k:], "碼") {
					cueEnd = k + 3
					isPasswordCue = true
				}
			}
		case 0xe4, 0xe5, 0xe6, 0xe7, 0xe9, 0xef:
			for _, def := range cjkCueDefs {
				if strings.HasPrefix(text[i:], def.cue) {
					cueEnd = i + len(def.cue)
					isPasswordCue = def.isPasswordCue
					break
				}
			}
			if cueEnd < 0 {
				copLen := 0
				if strings.HasPrefix(text[i:], "为") || strings.HasPrefix(text[i:], "為") ||
					strings.HasPrefix(text[i:], "是") || strings.HasPrefix(text[i:], "：") {
					copLen = 3
				}
				if copLen > 0 {
					if matched, engPwd := matchEnglishSecretBeforeCJK(text, i, consumed); matched {
						cueEnd = i + copLen
						matchedEnglishBeforeCopula = true
						isPasswordCue = engPwd
					}
				}
			}
		default:
			continue
		}
		if cueEnd < 0 {
			continue
		}

		r := cueEnd
		hadSpace := false
		for r < n && isHorizSpace(text[r]) {
			r++
			hadSpace = true
		}

		hasExplicitSep := matchedEnglishBeforeCopula
		if matchedEnglishBeforeCopula {
			if r < n && text[r] == ':' {
				if r+1 < n && text[r+1] == ':' {
					continue
				}
				r++
			} else if strings.HasPrefix(text[r:], "：") {
				r += 3
			}
		} else {
			if r < n && (text[r] == ':' || text[r] == '=') {
				if text[r] == ':' && r+1 < n && text[r+1] == ':' {
					continue
				}
				hasExplicitSep = true
				r++
				if r < n && text[r-1] == ':' && text[r] == '=' {
					r++
				}
			} else if strings.HasPrefix(text[r:], "：") {
				hasExplicitSep = true
				r += 3
			} else if strings.HasPrefix(text[r:], "为") || strings.HasPrefix(text[r:], "為") || strings.HasPrefix(text[r:], "是") {
				hasExplicitSep = true
				r += 3
				for r < n && isHorizSpace(text[r]) {
					r++
				}
				if r < n && text[r] == ':' {
					r++
				} else if strings.HasPrefix(text[r:], "：") {
					r += 3
				}
			}
		}

		for r < n && isHorizSpace(text[r]) {
			r++
			hadSpace = true
		}

		hasQuote := false
		closeQuote := ""
		quoteRejected := false
		if r+1 < n && text[r] == '\\' && (text[r+1] == '"' || text[r+1] == '\'') {
			if !isPairedOpeningASCIIQuoteOnLine(text, r, text[r+1], true) {
				quoteRejected = true
			} else {
				hasQuote = true
				closeQuote = text[r : r+2]
				r += 2
			}
		} else if r < n && (text[r] == '"' || text[r] == '\'') {
			if !isPairedOpeningASCIIQuoteOnLine(text, r, text[r], false) {
				quoteRejected = true
			} else {
				hasQuote = true
				closeQuote = text[r : r+1]
				r++
			}
		} else if strings.HasPrefix(text[r:], "“") {
			if !hasClosingMarkerOnLine(text, r+3, "”") {
				quoteRejected = true
			} else {
				hasQuote = true
				closeQuote = "”"
				r += 3
			}
		} else if strings.HasPrefix(text[r:], "「") {
			if !hasClosingMarkerOnLine(text, r+3, "」") {
				quoteRejected = true
			} else {
				hasQuote = true
				closeQuote = "」"
				r += 3
			}
		} else if strings.HasPrefix(text[r:], "”") || strings.HasPrefix(text[r:], "」") {
			quoteRejected = true
		}
		if quoteRejected {
			continue
		}

		if !hasExplicitSep && !hasQuote {
			if (!hadSpace && !isPasswordCue) || r >= n || !isASCIIAlnum(text[r]) {
				continue
			}
		}

		valStart := r
		if hasQuote {
			for r < n && !strings.HasPrefix(text[r:], closeQuote) && isCJKUnquotedSecretByte(text, r) {
				r++
			}
			if !strings.HasPrefix(text[r:], closeQuote) {
				continue
			}
		} else {
			for r < n && isCJKUnquotedSecretByte(text, r) {
				r++
			}
			if r < n && text[r] == ':' {
				continue
			}
		}
		valEnd := r
		if !hasQuote {
			for valEnd > valStart {
				last := text[valEnd-1]
				if last == '.' || last == '(' || last == '[' || last == '{' ||
					(last == ')' && !strings.Contains(text[valStart:valEnd-1], "(")) ||
					(last == ']' && !strings.Contains(text[valStart:valEnd-1], "[")) ||
					(last == '}' && !strings.Contains(text[valStart:valEnd-1], "{")) {
					valEnd--
					continue
				}
				break
			}
		}
		if valEnd-valStart < 4 || valEnd-valStart > 128 {
			continue
		}
		val := text[valStart:valEnd]
		if !hasQuote && isASCIIIdentOrDotted(val) {
			look := r
			for look < n && isHorizSpace(text[look]) {
				look++
			}
			if look < n && text[look] == '(' {
				continue
			}
		}
		if !acceptCJKSecretValue(text, val, valEnd, isPasswordCue, hasExplicitSep, hasQuote) {
			continue
		}
		consumed = valEnd
		if isPasswordCue == wantPassword {
			count++
			if emit != nil {
				emit(valStart, valEnd)
			}
		}
		if valEnd-1 > i {
			i = valEnd - 1
		}
	}
	return count
}

func matchEnglishSecretBeforeCJK(text string, copulaIdx, floor int) (matched, isPassword bool) {
	p := copulaIdx
	for p > floor && isHorizSpace(text[p-1]) {
		p--
	}
	if p >= floor+2 && text[p-2] == '\\' && (text[p-1] == '"' || text[p-1] == '\'') {
		p -= 2
	} else if p > floor && (text[p-1] == '"' || text[p-1] == '\'') {
		p--
	}
	if p <= floor || text[p-1] >= 0x80 {
		return false, false
	}
	if kwStart, kwLower := matchKeywordEndingAt(text, p, floor); kwStart >= 0 && validKeywordBoundary(text, kwStart) {
		return true, isPasswordLikeKeyword(kwLower)
	}
	for _, phrase := range [...]string{"api key", "access key", "secret key", "pin code", "key", "pwd", "pin"} {
		start := p - len(phrase)
		if start < floor {
			continue
		}
		if strings.EqualFold(text[start:p], phrase) && (start == 0 || !isASCIIWord(text[start-1])) {
			isPwd := phrase == "pin code" || phrase == "pwd" || phrase == "pin"
			return true, isPwd
		}
	}
	return false, false
}

func isCJKUnquotedSecretByte(text string, idx int) bool {
	b := text[idx]
	if b <= 0x20 || b >= 0x7f {
		return false
	}
	switch b {
	case '"', '\'', '`', ',', ';', ':', '\\', '|':
		return false
	default:
		return true
	}
}

func acceptCJKSecretValue(text, val string, valEnd int, isPasswordCue, hasExplicitSep, hasQuote bool) bool {
	if isMaskPlaceholder(val) || !hasVisibleSecretContent(val) || isSingleCharRepeat(val) || hasRepeatedCharTail(val) ||
		isCodeConcatExpr(val) || isSedTerminatedScreamingSnake(val) {
		return false
	}
	switch val[0] {
	case '$', '%', '{', '<', '[', '*':
		return false
	}
	if strings.Contains(val, "${") || strings.Contains(val, "$(") || strings.Contains(val, "{{") ||
		isBraceTemplatePlaceholder(val) || hasURISchemePrefix(val) || isCodeCallExpression(val) || isCryptoAlgorithmName(val) {
		return false
	}
	if strings.Trim(val, "*xX.") == "" || strings.Contains(val, "***") || strings.Contains(val, "...") || hasEllipsisContinuation(text, valEnd) {
		return false
	}
	if isExplicitPathPrefix(val) || isDirectoryPathFragment(val) ||
		(!hasQuote && valEnd < len(text) && text[valEnd] >= 0x80 && (val[len(val)-1] == '/' || val[len(val)-1] == '\\')) ||
		isSimpleScriptOrConfigFile(val) || isVersionRangeValue(val) || isRFC3339TimestampValue(val) || isLineRangeRef(val, isPasswordCue) {
		return false
	}
	if !hasQuote && (hasAssignmentPrefix(val) || containsPrintfPlaceholder(val) || strings.Contains(val, "??") || strings.Contains(val, "->")) {
		return false
	}
	lower := strings.ToLower(val)
	if isRepeatingOrSequentialHex(lower) {
		return false
	}
	switch lower {
	case "null", "none", "true", "false", "undefined", "password", "secret", "token",
		"key", "value", "expired", "invalid", "required", "optional", "disabled", "username",
		"string", "number", "boolean", "integer", "bigint", "varchar", "text", "binary", "object",
		"default", "example", "sample", "unknown", "pending", "enabled", "missing", "hidden",
		"base64", "base64url", "base32", "base58", "hex", "utf8", "utf-8", "ascii",
		"bcrypt", "scrypt", "argon2", "argon2i", "argon2d", "argon2id", "pbkdf2",
		"sha1", "sha224", "sha256", "sha384", "sha512", "md5", "hmac",
		"aes128", "aes192", "aes256", "rsa2048", "rsa4096", "ed25519", "x25519", "secp256k1",
		"p256", "p384", "hs256", "hs384", "hs512", "rs256", "rs384", "rs512", "es256", "es384", "es512", "ps256",
		"jwt", "oauth", "oauth2", "bearer", "cookie", "header", "session",
		"sensitivesecret", "sensitive_secret", "sensitive-secret":
		return false
	}
	if strings.HasPrefix(lower, "process.env") || strings.HasPrefix(lower, "os.") ||
		strings.HasPrefix(lower, "test-") || strings.HasPrefix(lower, "test_") ||
		strings.HasPrefix(lower, "never-") || strings.Contains(lower, "should-not-") ||
		isNumberedTestSecret(lower) || namesASecretSymbol(val) || isMixedCaseAlphaCodeSymbol(val, lower) ||
		isPowerShellCmdlet(val) || isColonNamespaceKey(val) || (isDottedCodeIdentifier(val) && (!hasQuote || !containsASCIIDigit(val))) {
		return false
	}
	if strings.IndexByte(val, '_') >= 0 && isPureLettersAndUnderscore(val) {
		return false
	}
	if strings.IndexByte(val, '-') >= 0 && isPureKebabIdentifier(val) && (isShortLowerKebabSlug(val) || isPlaceholderOrSymbolKebab(lower)) {
		return false
	}

	hasLetter := false
	hasDigit := false
	hasSym := false
	for i := range len(val) {
		b := val[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') {
			hasLetter = true
		} else if isASCIIDigit(b) {
			hasDigit = true
		} else {
			hasSym = true
		}
	}

	if hasDigit && !hasLetter && !hasSym && hasQuantityUnitAfter(text, valEnd) {
		return false
	}

	if isPasswordCue {
		if hasQuote {
			if !hasDigit && !hasSym {
				return len(val) >= 6 && !strings.Contains(val, "_")
			}
			return len(val) >= 4
		}
		if hasExplicitSep {
			return len(val) >= 4 && (hasDigit || hasSym)
		}
		return len(val) >= 6 && (hasDigit || hasSym)
	}

	if len(val) < 12 || isJVMTypeDescriptor(val) {
		return false
	}
	if hasDigit && !hasLetter && !hasSym {
		return hasExplicitSep && len(val) >= 12
	}
	if hasLetter && (hasDigit || hasSym) {
		return len(val) >= 12
	}
	return hasLetter && len(val) >= 16 && !isPureLettersAndUnderscore(val)
}

func hasQuantityUnitAfter(text string, pos int) bool {
	p := pos
	for p < len(text) && isHorizSpace(text[p]) {
		p++
	}
	if p >= len(text) {
		return false
	}
	rest := text[p:]
	for _, u := range cjkQuantityUnits {
		if len(u) > len(rest) {
			continue
		}
		if u[0] >= 0x80 {
			if strings.HasPrefix(rest, u) {
				return true
			}
		} else if strings.EqualFold(rest[:len(u)], u) {
			after := p + len(u)
			if after == len(text) || !isASCIIAlpha(text[after]) {
				return true
			}
		}
	}
	return false
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isExplicitPathPrefix(s string) bool {
	if strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, "~/") {
		return true
	}
	// Hidden directory relative paths such as ".local/admin-password" or ".ssh/id_ed25519".
	if len(s) >= 4 && s[0] == '.' && (isASCIIAlnum(s[1]) || s[1] == '_' || s[1] == '-') &&
		!strings.ContainsAny(s, "+=") && strings.IndexByte(s[2:], '/') >= 0 {
		return true
	}
	if len(s) >= 3 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return true
	}
	if s[0] == '/' {
		if strings.IndexByte(s[1:], '/') >= 0 {
			return true
		}
		for _, root := range []string{"/etc", "/var", "/usr", "/opt", "/tmp", "/dev", "/app", "/bin", "/home", "/root", "/data", "/work"} {
			if strings.HasPrefix(s, root) {
				return true
			}
		}
	}
	return false
}

func isPlaceholderOrSymbolKebab(lower string) bool {
	for _, marker := range []string{
		"test", "mock", "dummy", "fake", "sample", "example", "fixture", "stub",
		"placeholder", "change-this", "not-for-", "-only", "check-only", "smoke-check", "health-check",
		"-password-", "-passwd-", "-secret-", "-token-", "-credential-",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	for _, suffix := range []string{
		"-secret", "-password", "-passwd", "-token", "-key", "-auth", "-credential",
		"-loading", "-disabled", "-enabled", "-visible", "-hidden",
		"-wrapper", "-container", "-button", "-input", "-dialog", "-modal",
	} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

func hasNonSecretKeywordPrefix(text string, kwStart int, kwLower string) bool {
	if kwLower != "token" || kwStart <= 0 {
		return false
	}
	end := kwStart
	if text[end-1] == '_' || text[end-1] == '-' {
		end--
	}
	start := end
	for start > 0 && isASCIIAlnum(text[start-1]) {
		start--
	}
	if start >= end {
		return false
	}
	switch strings.ToLower(text[start:end]) {
	case "csrf", "xsrf", "antiforgery",
		"chunk", "page", "nextpage", "prevpage", "continuation", "cursor", "query", "scroll", "search",
		"sync", "cancel", "cancellation", "resume",
		"trace", "span", "design", "color", "theme", "syntax", "lexer", "ast",
		"view", "reveal", "render":
		return true
	default:
		return false
	}
}

func isBraceTemplatePlaceholder(s string) bool {
	if len(s) < 3 || s[0] != '{' || s[len(s)-1] != '}' {
		return false
	}
	inner := s[1 : len(s)-1]
	if !isASCIIAlpha(inner[0]) && inner[0] != '_' {
		return false
	}
	for i := 1; i < len(inner); i++ {
		b := inner[i]
		if !isASCIIAlnum(b) && b != '_' && b != '-' && b != '.' && b != ':' {
			return false
		}
	}
	return true
}

func isCodeCallExpression(s string) bool {
	openIdx := strings.IndexByte(s, '(')
	if openIdx <= 0 || s[len(s)-1] != ')' {
		return false
	}
	callee := s[:openIdx]
	if !isASCIIAlpha(callee[0]) && callee[0] != '_' && callee[0] != '$' {
		return false
	}
	for i := 1; i < len(callee); i++ {
		b := callee[i]
		if b == '.' {
			if callee[i-1] == '.' || i == len(callee)-1 {
				return false
			}
			continue
		}
		if !isASCIIAlnum(b) && b != '_' && b != '$' {
			return false
		}
	}
	return true
}

func isRepeatingOrSequentialHex(lower string) bool {
	if isRepeatingOrSeqHexSegment(lower) {
		return true
	}
	if sep := strings.LastIndexAny(lower, "-_"); sep > 0 && len(lower)-(sep+1) >= 16 {
		return isRepeatingOrSeqHexSegment(lower[sep+1:])
	}
	return false
}

func isRepeatingOrSeqHexSegment(lower string) bool {
	if len(lower) < 16 {
		return false
	}
	for i := range len(lower) {
		b := lower[i]
		if !isASCIIDigit(b) && (b < 'a' || b > 'f') {
			return false
		}
	}
	if strings.Contains(lower, "0123456789abcdef") || strings.Contains(lower, "fedcba9876543210") {
		return true
	}
	for _, period := range [...]int{1, 2, 4, 8, 16} {
		if len(lower) <= period || len(lower)%period != 0 {
			continue
		}
		unit := lower[:period]
		allMatch := true
		for off := period; off < len(lower); off += period {
			if lower[off:off+period] != unit {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

func isSimpleScriptOrConfigFile(s string) bool {
	dot := strings.LastIndexByte(s, '.')
	if dot <= 0 || dot >= len(s)-1 {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if (b >= 'a' && b <= 'z') || isASCIIDigit(b) || b == '_' || b == '-' || b == '.' || b == '/' {
			continue
		}
		return false
	}
	switch s[dot+1:] {
	case "sh", "py", "js", "ts", "cjs", "mjs", "go", "java",
		"json", "yaml", "yml", "toml", "ini", "conf", "cfg",
		"pem", "key", "crt", "sql", "md", "txt", "xml":
		return true
	}
	return false
}

func isStandardUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := range 36 {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		b := s[i]
		if !isASCIIDigit(b) && (b < 'a' || b > 'f') && (b < 'A' || b > 'F') {
			return false
		}
	}
	return true
}

func isYYYYMMDDDate(s string) bool {
	if len(s) != 8 || (s[0:2] != "19" && s[0:2] != "20") || !allASCIIDigits(s) {
		return false
	}
	_, err := time.Parse("20060102", s)
	return err == nil
}

func isPureKebabIdentifier(s string) bool {
	if s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	hasLower := false
	hasUpper := false
	prevHyphen := false
	for i := range len(s) {
		b := s[i]
		if b == '-' {
			if prevHyphen {
				return false
			}
			prevHyphen = true
			continue
		}
		prevHyphen = false
		if b >= 'a' && b <= 'z' {
			hasLower = true
		} else if b >= 'A' && b <= 'Z' {
			hasUpper = true
		} else {
			return false
		}
	}
	return hasLower != hasUpper
}

func isPureLowerAlphaWord(s string) bool {
	if len(s) == 0 || len(s) > 24 {
		return false
	}
	for i := range len(s) {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}

// isShortLowerKebabSlug matches 2-segment pure lowercase slugs (e.g. "ssc-reviewer",
// "lost-process") while leaving 3+ word passphrases ("correct-horse-battery-staple") intact.
func isShortLowerKebabSlug(s string) bool {
	if len(s) == 0 || len(s) > 24 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	hyphens := 0
	for i := range len(s) {
		b := s[i]
		if b == '-' {
			hyphens++
			if hyphens > 1 || (i > 0 && s[i-1] == '-') {
				return false
			}
			continue
		}
		if b < 'a' || b > 'z' {
			return false
		}
	}
	return hyphens == 1
}

func isNumberedTestSecret(lower string) bool {
	switch lower {
	case "token-abc123", "secret-abc123", "password-abc123", "key-abc123",
		"token_abc123", "secret_abc123", "password_abc123", "key_abc123":
		return true
	}
	end := len(lower)
	for end > 0 && isASCIIDigit(lower[end-1]) {
		end--
	}
	digits := len(lower) - end
	if digits == 0 || digits > 12 {
		return false
	}
	prefix := lower[:end]
	if prefix == "secret-" || prefix == "secret_" || prefix == "token-" || prefix == "token_" || prefix == "password-" || prefix == "password_" {
		return true
	}
	if (strings.HasSuffix(prefix, "-password-") || strings.HasSuffix(prefix, "_password_") ||
		strings.HasSuffix(prefix, "-secret-") || strings.HasSuffix(prefix, "_secret_") ||
		strings.HasSuffix(prefix, "-token-") || strings.HasSuffix(prefix, "_token_")) &&
		isPureLowerWordSep(prefix) {
		return true
	}
	switch prefix {
	case "test-", "test_",
		"test-secret-", "test_secret_", "test-token-", "test_token_",
		"test-password-", "test_password_", "dummy-", "dummy_", "mock-", "mock_",
		"fake-", "fake_", "synthetic-", "synthetic_":
		return true
	}
	return false
}

func isPureLowerWordSep(s string) bool {
	if len(s) == 0 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		b := s[i]
		if (b < 'a' || b > 'z') && b != '-' && b != '_' {
			return false
		}
	}
	return true
}

func logicalLineBounds(text string, pos int) (lineStart, lineEnd int) {
	lineStart = pos
	for lineStart > 0 && text[lineStart-1] != '\n' && text[lineStart-1] != '\r' {
		if lineStart >= 2 && text[lineStart-2] == '\\' && (text[lineStart-1] == 'n' || text[lineStart-1] == 'r') {
			break
		}
		lineStart--
	}
	lineEnd = pos
	for lineEnd < len(text) && text[lineEnd] != '\n' && text[lineEnd] != '\r' {
		if lineEnd+1 < len(text) && text[lineEnd] == '\\' && (text[lineEnd+1] == 'n' || text[lineEnd+1] == 'r') {
			break
		}
		lineEnd++
	}
	return lineStart, lineEnd
}

func countPrecedingBackslashes(text string, idx int) int {
	cnt := 0
	for idx > 0 && text[idx-1] == '\\' {
		cnt++
		idx--
	}
	return cnt
}

func physicalLineStart(text string, pos int) int {
	for pos > 0 && text[pos-1] != '\n' && text[pos-1] != '\r' {
		pos--
	}
	return pos
}

// isPairedOpeningASCIIQuoteOnLine ensures that a quote after a secret keyword or CJK
// cue actually opens a quoted value on the same line rather than closing an already
// open string literal around the keyword (e.g. getpass('再次输入 {} 登录密码：'.format(u)),
// print("...密码"))\nprint("..."), or "\r\na=ice-pwd:"+e.password+"\r\n").
func isPairedOpeningASCIIQuoteOnLine(text string, pos int, q byte, escaped bool) bool {
	physStart := physicalLineStart(text, pos)
	_, lineEnd := logicalLineBounds(text, pos)
	if escaped {
		leftCnt := 0
		for k := physStart; k+1 < pos; k++ {
			if text[k] == '\\' && text[k+1] == q && countPrecedingBackslashes(text, k)%2 == 0 {
				leftCnt++
				k++
			}
		}
		if leftCnt%2 == 1 {
			return false
		}
		for k := pos + 2; k+1 < lineEnd; k++ {
			if text[k] == '\\' && text[k+1] == q && countPrecedingBackslashes(text, k)%2 == 0 {
				return true
			}
		}
		return false
	}

	leftCnt := 0
	for k := physStart; k < pos; k++ {
		if text[k] != q || countPrecedingBackslashes(text, k)%2 == 1 {
			continue
		}
		// Ignore English contractions/possessives such as "user's" or "don't".
		if q == '\'' && k > physStart && k+1 < pos && isASCIIAlpha(text[k-1]) && isASCIIAlpha(text[k+1]) {
			continue
		}
		leftCnt++
	}
	if leftCnt%2 == 1 {
		return false
	}
	for k := pos + 1; k < lineEnd; k++ {
		if text[k] == q && countPrecedingBackslashes(text, k)%2 == 0 {
			return true
		}
	}
	return false
}

func hasClosingMarkerOnLine(text string, from int, marker string) bool {
	_, lineEnd := logicalLineBounds(text, from)
	return from < lineEnd && strings.Contains(text[from:lineEnd], marker)
}

// isQuotedValueBeforeColon reports whether a quoted keyword before ':' sits inside an
// attribute assignment or ternary condition (e.g. label="Access Token" :required=...,
// type="password" :placeholder=..., or isSecret ? "password" : "username") rather than
// acting as a JSON/YAML/dict key.
func isQuotedValueBeforeColon(text string, kwStart, p int) bool {
	if p <= kwStart {
		return false
	}
	q := text[p-1]
	escaped := p >= 2 && text[p-2] == '\\' && countPrecedingBackslashes(text, p-2)%2 == 0
	lineStart, _ := logicalLineBounds(text, kwStart)
	openIdx := -1
	if escaped {
		for k := kwStart - 2; k >= lineStart; k-- {
			if text[k] == '\\' && text[k+1] == q && countPrecedingBackslashes(text, k)%2 == 0 {
				openIdx = k
				break
			}
		}
	} else {
		for k := kwStart - 1; k >= lineStart; k-- {
			if text[k] != q || countPrecedingBackslashes(text, k)%2 == 1 {
				continue
			}
			if q == '\'' && k > lineStart && k+1 < len(text) && isASCIIAlpha(text[k-1]) && isASCIIAlpha(text[k+1]) {
				continue
			}
			openIdx = k
			break
		}
	}
	if openIdx < 0 {
		return false
	}
	j := openIdx
	for j > lineStart && isHorizSpace(text[j-1]) {
		j--
	}
	return j > lineStart && (text[j-1] == '=' || text[j-1] == '?')
}

func hasURISchemePrefix(s string) bool {
	sep := strings.Index(s, "://")
	if sep < 2 || sep > 16 || !isASCIIAlpha(s[0]) {
		return false
	}
	for i := 1; i < sep; i++ {
		b := s[i]
		if !isASCIIAlnum(b) && b != '+' && b != '.' && b != '-' {
			return false
		}
	}
	return true
}

func isCodeConcatExpr(s string) bool {
	if len(s) < 4 || s[0] != '+' || s[len(s)-1] != '+' {
		return false
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if len(inner) < 2 {
		return false
	}
	if isCodeCallExpression(inner) {
		return true
	}
	if !isASCIIIdentOrDotted(inner) {
		return false
	}
	return strings.IndexByte(inner, '.') >= 0 ||
		(strings.IndexByte(inner, '_') >= 0 && isPureLettersAndUnderscore(inner)) ||
		namesASecretSymbol(inner) ||
		isMixedCaseAlphaCodeSymbol(inner, strings.ToLower(inner)) ||
		isPureLowerAlphaWord(inner)
}

// isSedTerminatedScreamingSnake matches SCREAMING_SNAKE_CASE placeholders followed by
// a sed substitution delimiter/flag (e.g. "SIT_PASSWORD_FROM_RUNTIME/g", "DB_PASSWORD#").
// Standard Base64 never contains '_' and Base64URL never contains '/' or '#', so an
// all-uppercase underscore identifier before '/' or '#' cannot be an encoded secret.
func isSedTerminatedScreamingSnake(s string) bool {
	sep := strings.LastIndexAny(s, "/#")
	if sep < 4 {
		return false
	}
	lhs := s[:sep]
	rhs := s[sep+1:]
	if len(rhs) > 4 || lhs[0] < 'A' || lhs[0] > 'Z' || lhs[len(lhs)-1] < 'A' || lhs[len(lhs)-1] > 'Z' {
		return false
	}
	hasUnderscore := false
	for i := range len(lhs) {
		b := lhs[i]
		if b == '_' {
			hasUnderscore = true
			continue
		}
		if b < 'A' || b > 'Z' {
			return false
		}
	}
	if !hasUnderscore {
		return false
	}
	for i := range len(rhs) {
		switch rhs[i] {
		case 'g', 'i', 'm', 's', 'I':
		default:
			return false
		}
	}
	return true
}

func isCryptoAlgorithmName(s string) bool {
	if strings.IndexByte(s, '-') < 0 && strings.IndexByte(s, '_') < 0 {
		return false
	}
	segs := 0
	for rawSeg := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == '-' || r == '_' }) {
		if rawSeg == "" {
			return false
		}
		segs++
		switch strings.ToLower(rawSeg) {
		case "aws4", "hmac", "sha1", "sha2", "sha224", "sha256", "sha384", "sha512", "sha3",
			"md5", "rsa", "ecdsa", "ed25519", "x25519", "nistp256", "nistp384", "nistp521",
			"p256", "p384", "p521", "secp256k1", "aes", "128", "192", "256",
			"gcm", "cbc", "ctr", "ecb", "cfb", "ofb", "pkcs1", "pss", "oaep",
			"chacha20", "poly1305", "hkdf", "pbkdf2":
		default:
			return false
		}
	}
	return segs >= 2
}

func isColonNamespaceKey(s string) bool {
	if strings.IndexByte(s, ':') <= 0 {
		return false
	}
	segs := 0
	hasDigit := false
	for seg := range strings.SplitSeq(s, ":") {
		if len(seg) < 2 || len(seg) >= 32 || !isASCIIAlpha(seg[0]) {
			return false
		}
		for i := 1; i < len(seg); i++ {
			b := seg[i]
			if isASCIIDigit(b) {
				hasDigit = true
				continue
			}
			if !isASCIIAlpha(b) && b != '_' && b != '-' {
				return false
			}
		}
		segs++
	}
	if hasDigit {
		return segs >= 3
	}
	return segs >= 2
}

func containsASCIIDigit(s string) bool {
	for i := range len(s) {
		if isASCIIDigit(s[i]) {
			return true
		}
	}
	return false
}

func hasDigitOrNonWordSymbol(s string) bool {
	for i := range len(s) {
		b := s[i]
		if isASCIIDigit(b) {
			return true
		}
		if !isASCIIAlpha(b) && b != '_' && b != '-' {
			return true
		}
	}
	return false
}

// isPureAlphaOrSeparatorWords rejects plain words, identifiers, dotted config keys,
// and pure-letter kebab/snake terms from entering KnownSecrets without affecting
// mixed-case >=24-char Base64URL tokens or any secret containing digits/symbols.
func isPureAlphaOrSeparatorWords(s string) bool {
	hasLower := false
	hasUpper := false
	hasSep := false
	for i := range len(s) {
		b := s[i]
		if b >= 'a' && b <= 'z' {
			hasLower = true
		} else if b >= 'A' && b <= 'Z' {
			hasUpper = true
		} else if b == '-' || b == '_' || b == '.' || b == ':' || b == '/' {
			hasSep = true
		} else {
			return false
		}
	}
	if !hasLower || !hasUpper {
		return true
	}
	return len(s) < 24 || hasSep
}

func hasAssignmentPrefix(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq < 2 {
		return false
	}
	lhs := s[:eq]
	rhs := s[eq+1:]
	// Trailing "==" / "===" can be standard Base64 padding; never treat as assignment.
	if rhs != "" && rhs[0] == '=' {
		return false
	}
	if isDottedCodeIdentifier(lhs) {
		return true
	}
	if !isASCIIAlpha(lhs[0]) || lhs[len(lhs)-1] == '-' || lhs[len(lhs)-1] == '_' {
		return false
	}
	hasLower := false
	hasUpper := false
	hasSep := false
	for i := range len(lhs) {
		b := lhs[i]
		if b >= 'a' && b <= 'z' {
			hasLower = true
		} else if b >= 'A' && b <= 'Z' {
			hasUpper = true
		} else if b == '_' || b == '-' {
			hasSep = true
		} else if !isASCIIDigit(b) {
			return false
		}
	}
	if hasLower && hasUpper {
		return false
	}
	return hasSep || isPureLowerAlphaWord(lhs)
}

func containsPrintfPlaceholder(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		switch s[i+1] {
		case 's', 'v', 'q', 'd', 'f':
			if i+2 == len(s) || !isASCIIAlnum(s[i+2]) {
				return true
			}
		}
	}
	return false
}

func hasVisibleSecretContent(s string) bool {
	alnum := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'r', 'n', 't', '\\', '"', '\'':
				i++
				continue
			}
		}
		if isASCIIAlnum(s[i]) {
			alnum++
			if alnum >= 2 {
				return true
			}
		}
	}
	return false
}

func isSingleCharRepeat(s string) bool {
	if len(s) < 8 {
		return false
	}
	first := s[0]
	for i := 1; i < len(s); i++ {
		if s[i] != first {
			return false
		}
	}
	return true
}

func hasRepeatedCharTail(s string) bool {
	sep := strings.LastIndexAny(s, "-_")
	return sep > 0 && isSingleCharRepeat(s[sep+1:])
}

func isDirectoryPathFragment(s string) bool {
	if len(s) < 2 || (s[len(s)-1] != '/' && s[len(s)-1] != '\\') {
		return false
	}
	body := s[:len(s)-1]
	if len(body) == 0 || body[0] == '/' || body[0] == '\\' {
		return false
	}
	hasUpper := false
	hasDigit := false
	for i := range len(body) {
		b := body[i]
		if (b >= 'a' && b <= 'z') || b == '_' || b == '-' || b == '.' || b == '/' || b == '\\' {
			continue
		}
		if b >= 'A' && b <= 'Z' {
			hasUpper = true
			continue
		}
		if isASCIIDigit(b) {
			hasDigit = true
			continue
		}
		return false
	}
	return !(len(s) >= 20 && hasUpper && hasDigit)
}

func isPowerShellCmdlet(s string) bool {
	verb, noun, ok := strings.Cut(s, "-")
	if !ok || len(noun) < 2 || noun[0] < 'A' || noun[0] > 'Z' || strings.IndexByte(noun, '-') >= 0 {
		return false
	}
	for i := range len(noun) {
		if !isASCIIAlpha(noun[i]) {
			return false
		}
	}
	switch verb {
	case "Get", "Set", "New", "Remove", "Add", "Clear", "Read", "Write",
		"Invoke", "Start", "Stop", "Restart", "Test", "Find", "Select",
		"ConvertTo", "ConvertFrom", "Export", "Import", "Protect", "Unprotect",
		"Update", "Reset", "Resolve", "Register", "Unregister", "Enable", "Disable",
		"Grant", "Revoke", "Format", "Out", "Join", "Split", "Copy", "Move", "Rename",
		"Enter", "Exit", "Connect", "Disconnect", "Wait", "Use":
		return true
	}
	return false
}

// isConfigKeyAtLineStart verifies that a keyword followed by ':' and a newline
// is an actual YAML/JSON mapping key at the start of its line (allowing leading
// indentation, YAML '-' list markers, or JSON '{' / ',' delimiters), rejecting
// English prose sentences ending with e.g. "match a single token:\n  spanName:ChatCompletion".
func isConfigKeyAtLineStart(text string, kwStart int) bool {
	p := kwStart
	if p >= 2 && text[p-2] == '\\' && (text[p-1] == '"' || text[p-1] == '\'') {
		p -= 2
	} else if p > 0 && (text[p-1] == '"' || text[p-1] == '\'') {
		p--
	}
	for p > 0 {
		if isHorizSpace(text[p-1]) {
			p--
			continue
		}
		if p >= 2 && text[p-2] == '\\' && text[p-1] == 't' {
			p -= 2
			continue
		}
		break
	}
	if p > 0 && (text[p-1] == '-' || text[p-1] == '{' || text[p-1] == ',') {
		p--
		for p > 0 {
			if isHorizSpace(text[p-1]) {
				p--
				continue
			}
			if p >= 2 && text[p-2] == '\\' && text[p-1] == 't' {
				p -= 2
				continue
			}
			break
		}
	}
	if p == 0 || text[p-1] == '\n' || text[p-1] == '\r' || text[p-1] == '{' {
		return true
	}
	return p >= 2 && text[p-2] == '\\' && (text[p-1] == 'n' || text[p-1] == 'r')
}

// isCamelColonFilterPair matches pure-letter query filter tokens such as
// "spanName:ChatCompletion" while preserving colon-containing passwords with digits/symbols
// such as "KQb7:mNprT2z".
func isCamelColonFilterPair(s string) bool {
	lhs, rhs, ok := strings.Cut(s, ":")
	if !ok || len(lhs) < 2 || len(rhs) < 2 || strings.IndexByte(rhs, ':') >= 0 {
		return false
	}
	hasMixed := false
	checkSide := func(part string) bool {
		hasLower := false
		hasUpper := false
		for i := range len(part) {
			b := part[i]
			if b >= 'a' && b <= 'z' {
				hasLower = true
			} else if b >= 'A' && b <= 'Z' {
				hasUpper = true
			} else {
				return false
			}
		}
		if hasLower && hasUpper {
			hasMixed = true
		}
		return true
	}
	return checkSide(lhs) && checkSide(rhs) && hasMixed
}

func isLowerHexIdentifier(s string, minLen int) bool {
	if len(s) < minLen {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if !isASCIIDigit(b) && (b < 'a' || b > 'f') {
			return false
		}
	}
	return true
}

func isPureLettersAndUnderscore(s string) bool {
	for i := range len(s) {
		b := s[i]
		if b == '_' {
			continue
		}
		if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') {
			return false
		}
	}
	return true
}

func isDottedCodeIdentifier(s string) bool {
	if strings.IndexByte(s, '.') < 0 {
		return false
	}
	for seg := range strings.SplitSeq(s, ".") {
		if len(seg) == 0 || (!isASCIIWord(seg[0]) || isASCIIDigit(seg[0])) {
			return false
		}
		for i := 1; i < len(seg); i++ {
			if !isASCIIWord(seg[i]) {
				return false
			}
		}
	}
	return true
}

func isBareCodeIdentifier(s string, sep byte) bool {
	hasUnderscore := false
	hasUpper := false
	hasLower := false
	for i := range len(s) {
		b := s[i]
		if b == '_' {
			hasUnderscore = true
			continue
		}
		if b >= 'A' && b <= 'Z' {
			hasUpper = true
			continue
		}
		if b >= 'a' && b <= 'z' {
			hasLower = true
			continue
		}
		return false
	}
	// Pure letter/underscore identifiers without digits: snake_case identifiers
	// (e.g. csrf_token), camelCase/PascalCase symbols (e.g. hashedPassword,
	// CancellationToken), and unquoted ':' property/type values are code symbols.
	return hasUnderscore || sep == ':' || (hasUpper && hasLower)
}

func isMixedCaseAlphaCodeSymbol(s, lower string) bool {
	hasUpper := false
	hasLower := false
	for i := range len(s) {
		b := s[i]
		if b >= 'A' && b <= 'Z' {
			hasUpper = true
		} else if b >= 'a' && b <= 'z' {
			hasLower = true
		} else {
			return false
		}
	}
	if !hasUpper || !hasLower {
		return false
	}
	for _, suf := range []string{
		"token", "secret", "password", "passwd", "key", "auth",
		"header", "field", "param", "value", "config", "setting",
		"name", "type", "mode", "status", "id", "url", "uri", "path",
	} {
		idx := len(s) - len(suf)
		if idx > 0 && s[idx] >= 'A' && s[idx] <= 'Z' && lower[idx:] == suf {
			return true
		}
	}
	return false
}

func scanConnectionString(text string, emit func(pwdStart, pwdEnd, guardEnd, uriStart, uriEnd int)) int {
	if !strings.Contains(text, "://") {
		return 0
	}
	count := 0
	consumed := 0
	searchFrom := 0
	for searchFrom < len(text) {
		rel := strings.Index(text[searchFrom:], "://")
		if rel < 0 {
			break
		}
		sep := searchFrom + rel
		if sep <= consumed {
			searchFrom = sep + 3
			continue
		}
		winStart := sep
		for winStart > consumed {
			b := text[winStart-1]
			if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || isASCIIDigit(b) || b == '+' || b == '.' || b == '-' {
				winStart--
			} else {
				break
			}
		}
		for winStart < sep {
			b := text[winStart]
			if ((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')) && (winStart == 0 || !isASCIIWord(text[winStart-1])) {
				break
			}
			winStart++
		}
		if winStart == sep {
			searchFrom = sep + 3
			continue
		}
		afterScheme := sep + 3
		authEnd := afterScheme
		for authEnd < len(text) && !isRegexSpace(text[authEnd]) {
			b := text[authEnd]
			if b == '/' || b == '?' || b == '#' || b == '"' || b == '\'' || b == '`' {
				break
			}
			authEnd++
		}
		lastAtRel := strings.LastIndexByte(text[afterScheme:authEnd], '@')
		if lastAtRel < 0 {
			searchFrom = sep + 3
			continue
		}
		atPos := afterScheme + lastAtRel
		userinfo := text[afterScheme:atPos]
		colonRel := strings.IndexByte(userinfo, ':')
		if colonRel < 0 {
			searchFrom = sep + 3
			continue
		}
		mEnd := atPos + 1
		consumed = mEnd
		if mEnd < authEnd && (isASCIIAlnum(text[mEnd]) || text[mEnd] == '[') {
			user := userinfo[:colonRel]
			pwdStart := afterScheme + colonRel + 1
			pwdEnd := atPos
			pwd := text[pwdStart:pwdEnd]
			if (len(user) == 0 || isValidURIUserInfo(user, false, false)) &&
				isValidURIUserInfo(pwd, true, true) &&
				!isPlaceholderDSN(pwd) &&
				isPublicConnectionAuthority(text[mEnd:authEnd]) {
				uriEnd := authEnd
				for uriEnd < len(text) && !isRegexSpace(text[uriEnd]) {
					b := text[uriEnd]
					if b == '"' || b == '\'' || b == '`' || b == ')' || b == ']' || b == '}' || b == '>' || b == ',' || b == ';' {
						break
					}
					uriEnd++
				}
				count++
				if emit != nil {
					// Guard only up to '@' (mEnd): email candidates start before '@',
					// while hostnames after '@' remain untouched.
					emit(pwdStart, pwdEnd, mEnd, winStart, uriEnd)
				}
			}
		}
		searchFrom = max(sep+3, consumed)
	}
	return count
}

func countConnectionString(text string) int { return scanConnectionString(text, nil) }

func spansConnectionString(text string) []valueSpan {
	var out []valueSpan
	scanConnectionString(text, func(pwdStart, pwdEnd, guardEnd, uriStart, uriEnd int) {
		out = append(out, valueSpan{
			replaceStart: pwdStart,
			replaceEnd:   pwdEnd,
			rawStart:     uriStart,
			rawEnd:       uriEnd,
			guardEnd:     guardEnd,
			prefix:       PlaceholderSecret,
		})
	})
	return out
}

// isPublicConnectionAuthority returns true only when at least one host in the
// URI authority after '@' is a routable public IP or multi-label public domain
// (skipping loopback, RFC1918/CGNAT/link-local IPs, single-label container
// service names like 'postgres'/'redis'/'db', and reserved local/intranet suffixes).
func isPublicConnectionAuthority(authority string) bool {
	authority = strings.TrimRight(authority, "),;}")
	if authority == "" {
		return false
	}
	for seg := range strings.SplitSeq(authority, ",") {
		if isPublicConnectionHost(strings.TrimSpace(seg)) {
			return true
		}
	}
	return false
}

func isPublicConnectionHost(hostPort string) bool {
	if hostPort == "" || hostPort[0] == '$' || hostPort[0] == '{' || hostPort[0] == '<' {
		return false
	}
	var host string
	if hostPort[0] == '[' {
		endBracket := strings.IndexByte(hostPort, ']')
		if endBracket <= 1 {
			return false
		}
		host = hostPort[1:endBracket]
		if zoneIdx := strings.IndexByte(host, '%'); zoneIdx >= 0 {
			host = host[:zoneIdx]
		}
	} else {
		host, _, _ = strings.Cut(hostPort, ":")
		host = strings.TrimRight(host, "])")
	}
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" || strings.ContainsAny(host, "${}<>*") {
		return false
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() ||
			addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
			addr.IsMulticast() || addr.IsUnspecified() {
			return false
		}
		if addr.Is4() {
			b := addr.As4()
			// RFC 6598 CGNAT (100.64.0.0/10) and RFC 5737 / RFC 2544 test nets.
			if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) ||
				(b[0] == 192 && b[1] == 0 && b[2] == 2) ||
				(b[0] == 198 && b[1] == 51 && b[2] == 100) ||
				(b[0] == 203 && b[1] == 0 && b[2] == 113) ||
				(b[0] == 198 && (b[1] == 18 || b[1] == 19)) {
				return false
			}
		}
		return true
	}

	lower := strings.ToLower(host)
	// Single-label hostnames (localhost, db, postgres, redis, mysql) are local/container-internal.
	if strings.IndexByte(lower, '.') < 0 {
		return false
	}
	for _, internalSuffix := range []string{
		".localhost", ".local", ".localdomain", ".internal", ".intranet",
		".lan", ".home.arpa", ".svc", ".cluster.local", ".docker.internal",
		".invalid", ".test", ".example",
	} {
		if strings.HasSuffix(lower, internalSuffix) {
			return false
		}
	}
	if lower == "example.com" || lower == "example.org" || lower == "example.net" ||
		strings.HasSuffix(lower, ".example.com") || strings.HasSuffix(lower, ".example.org") || strings.HasSuffix(lower, ".example.net") {
		return false
	}
	return hasASCIILetter(lower)
}

// controlledCamelSplitTLDs are the 6 high-frequency lowercase email suffixes
// eligible for controlled CamelCase boundary splitting when full TLD is invalid.
var controlledCamelSplitTLDs = []string{"com", "cn", "net", "org", "edu", "gov"}

// highConfidenceEmailDomains lists well-known personal/enterprise mail
// domain stems used for Form A ambiguous glued-email detection.
var highConfidenceEmailDomains = map[string]struct{}{
	"qq": {}, "163": {}, "126": {}, "139": {}, "189": {},
	"gmail": {}, "outlook": {}, "hotmail": {}, "live": {}, "icloud": {},
	"yahoo": {}, "foxmail": {}, "sina": {}, "sohu": {}, "yeah": {},
	"aliyun": {}, "feishu": {}, "dingtalk": {},
}

// highConfidenceAmbiguousTLDs are non-top-6 common email TLDs used for Form B
// CamelCase glued detection when followed by an uppercase-initial English word.
var highConfidenceAmbiguousTLDs = []string{"ai", "io", "cc", "hk", "uk", "co", "me", "gg", "de", "jp", "sg", "tw"}

// nonEmailEngineeringSuffixes prevents Form A/B false positives on common
// engineering/code/system words that happen to start with a TLD prefix.
var nonEmailEngineeringSuffixes = map[string]struct{}{
	"journal": {}, "da": {}, "wechat": {},
	"config": {}, "command": {}, "common": {}, "component": {}, "compile": {},
	"compute": {}, "commit": {}, "connect": {}, "container": {}, "content": {},
	"context": {}, "control": {}, "comment": {}, "compare": {}, "complete": {},
	"company": {}, "network": {}, "origin": {}, "organic": {}, "education": {},
	"government": {}, "combine": {}, "compact": {}, "compose": {}, "compress": {},
	"console": {}, "constant": {}, "construct": {}, "consume": {}, "contact": {},
	"convert": {}, "cookie": {}, "copy": {}, "core": {}, "count": {},
	"counter": {}, "create": {}, "crypto": {}, "current": {}, "custom": {},
	"tostring": {}, "isvalid": {}, "inmemory": {},
}

func scanEmail(text string, emit func(start, end int)) int {
	count, _ := scanEmailDetailed(text, emit)
	return count
}

// CountAmbiguousEmails returns the count of high-confidence ambiguous glued
// email candidates in text without storing or returning any raw substring.
func CountAmbiguousEmails(text string) int {
	_, ambiguous := scanEmailDetailed(text, nil)
	return ambiguous
}

func scanEmailDetailed(text string, emit func(start, end int)) (int, int) {
	count := 0
	ambiguous := 0
	consumed := 0
	searchFrom := 0
	for searchFrom < len(text) {
		rel := strings.IndexByte(text[searchFrom:], '@')
		if rel < 0 {
			break
		}
		at := searchFrom + rel
		if at <= consumed {
			searchFrom = at + 1
			continue
		}
		winStart := at
		for winStart > consumed && isEmailLocal(text[winStart-1]) {
			winStart--
		}
		if winStart >= 2 && text[winStart-1] == '*' && text[winStart-2] == '*' {
			starsStart := winStart - 2
			for starsStart > 0 && text[starsStart-1] == '*' {
				starsStart--
			}
			// Reject masked local-parts such as "li***x@corp.com" or "***x@corp.com",
			// while keeping Markdown bold "**alice@corp.com**" intact.
			if (starsStart > 0 && isASCIIAlnum(text[starsStart-1])) || winStart-starsStart >= 3 {
				searchFrom = at + 1
				continue
			}
		}
		// Strip literal escape sequences such as '\n@pytest.mark.parametrize' or '\nalice@corp.com'.
		if winStart > 0 && winStart < at && text[winStart-1] == '\\' {
			switch text[winStart] {
			case 'n', 'r', 't', 'b', 'f':
				winStart++
			}
		}
		for winStart < at && !isASCIIWord(text[winStart]) {
			winStart++
		}
		if winStart == at {
			searchFrom = at + 1
			continue
		}
		winEnd := at + 1
		for winEnd < len(text) && isEmailDomain(text[winEnd]) {
			winEnd++
		}
		if winEnd-at < 5 {
			searchFrom = at + 1
			continue
		}
		if loc := reEmail.FindStringIndex(text[winStart:winEnd]); loc != nil {
			mStart := winStart + loc[0]
			mEnd := winStart + loc[1]

			// Check for digits glued directly onto the TLD (e.g. "carol@qq.com123").
			gluedDigitEnd := mEnd
			for gluedDigitEnd < len(text) && isASCIIDigit(text[gluedDigitEnd]) {
				gluedDigitEnd++
			}
			if gluedDigitEnd > mEnd {
				consumed = gluedDigitEnd
				searchFrom = gluedDigitEnd
				if isHighConfidenceAmbiguousEmail(text, mStart, mEnd, gluedDigitEnd) {
					ambiguous++
				}
				continue
			}

			// 1. Complete valid ICANN email takes priority (never truncate valid gTLDs or .COM).
			if emailAccepted(text, mStart, mEnd) {
				consumed = mEnd
				searchFrom = mEnd
				count++
				if emit != nil {
					emit(mStart, mEnd)
				}
				continue
			}

			// 2. Controlled CamelCase split only for the 6 high-frequency lowercase suffixes.
			if splitEnd, ok := tryControlledCamelEmailSplit(text, mStart, mEnd); ok {
				consumed = splitEnd
				searchFrom = splitEnd
				count++
				if emit != nil {
					emit(mStart, splitEnd)
				}
				continue
			}

			// 3. High-confidence ambiguous glued email check (zero plaintext returned).
			consumed = mEnd
			searchFrom = mEnd
			if isHighConfidenceAmbiguousEmail(text, mStart, mEnd, mEnd) {
				ambiguous++
			}
		} else {
			searchFrom = at + 1
		}
	}
	return count, ambiguous
}

func tryControlledCamelEmailSplit(text string, mStart, mEnd int) (int, bool) {
	// Reject function calls on the full glued token (e.g. x@obj.comFoo()).
	if mEnd < len(text) && text[mEnd] == '(' {
		return 0, false
	}
	candidate := text[mStart:mEnd]
	atRel := strings.IndexByte(candidate, '@')
	if atRel <= 0 {
		return 0, false
	}
	dotRel := strings.LastIndexByte(candidate[atRel+1:], '.')
	if dotRel <= 0 {
		return 0, false
	}
	rawTLDOffset := mStart + atRel + 1 + dotRel + 1
	rawTLD := text[rawTLDOffset:mEnd]
	for _, prefix := range controlledCamelSplitTLDs {
		if len(rawTLD) > len(prefix) && strings.HasPrefix(rawTLD, prefix) {
			nextCh := rawTLD[len(prefix)]
			if nextCh >= 'A' && nextCh <= 'Z' {
				splitEnd := rawTLDOffset + len(prefix)
				if emailAccepted(text, mStart, splitEnd) {
					return splitEnd, true
				}
			}
		}
	}
	return 0, false
}

func isHighConfidenceAmbiguousEmail(text string, mStart, alphaEnd, fullEnd int) bool {
	if fullEnd < len(text) && text[fullEnd] == '(' {
		return false
	}
	if !emailContextEligible(text, mStart, fullEnd) {
		return false
	}
	candidate := text[mStart:fullEnd]
	local, rawDomain, ok := strings.Cut(candidate, "@")
	if !ok || local == "" || rawDomain == "" {
		return false
	}
	dot := strings.LastIndexByte(rawDomain, '.')
	if dot <= 0 || dot >= len(rawDomain)-1 {
		return false
	}
	stemRaw := rawDomain[:dot]
	rawSuffix := rawDomain[dot+1:]
	suffixLower := strings.ToLower(rawSuffix)
	if _, excluded := nonEmailEngineeringSuffixes[suffixLower]; excluded {
		return false
	}
	if isBlacklistedEmailSuffix(suffixLower) {
		return false
	}
	stemLower := strings.ToLower(stemRaw)
	if !emailDomainStemEligible(stemLower) {
		return false
	}

	// Extract the primary domain label immediately before the last dot (e.g. mail.qq -> qq).
	primaryLabel := stemLower
	if prevDot := strings.LastIndexByte(stemLower, '.'); prevDot >= 0 {
		primaryLabel = stemLower[prevDot+1:]
	}

	// Form A: Well-known or internal mail domain + valid TLD prefix + glued alnum tail.
	if _, known := highConfidenceEmailDomains[primaryLabel]; known {
		for _, tldPrefix := range []string{"com", "cn", "net", "org", "edu", "gov", "ai"} {
			if len(suffixLower) > len(tldPrefix) && strings.HasPrefix(suffixLower, tldPrefix) {
				tail := rawSuffix[len(tldPrefix):]
				if len(tail) > 0 && isAllASCIIAlnum(tail) {
					// If it's a pure lowercase/digit glued tail or CamelCase glued tail
					// not already handled by controlled split (e.g. qq.comhometown, studio.aiPhone, qq.com123).
					return true
				}
			}
		}
	}

	// Form B: Non-blacklisted domain stem + common non-top-6 email TLD + CamelCase word (len >= 2)
	// in non-code prose context (e.g. bob@team.ioPhone, alice@studio.aiAddress).
	if alphaEnd == fullEnd && !looksLikeCodeMemberContext(text, mStart) {
		for _, tldPrefix := range highConfidenceAmbiguousTLDs {
			if len(rawSuffix) >= len(tldPrefix)+2 && strings.HasPrefix(rawSuffix, tldPrefix) {
				tail := rawSuffix[len(tldPrefix):]
				if tail[0] >= 'A' && tail[0] <= 'Z' && isMostlyLowerAfterFirst(tail) {
					return true
				}
			}
		}
	}
	return false
}

func isMostlyLowerAfterFirst(s string) bool {
	if len(s) < 2 {
		return false
	}
	hasLower := false
	for i := 1; i < len(s); i++ {
		if s[i] >= 'a' && s[i] <= 'z' {
			hasLower = true
		} else if !isASCIIAlpha(s[i]) {
			return false
		}
	}
	return hasLower
}

func looksLikeCodeMemberContext(text string, start int) bool {
	// Code decorators or explicit symbol expressions like "@obj.ioType" or "x@obj.ioType".
	if start > 0 && (text[start-1] == '.' || text[start-1] == '$' || text[start-1] == ':') {
		return true
	}
	return false
}

func countEmail(text string) int { return scanEmail(text, nil) }

func spansEmail(text string) []valueSpan {
	var out []valueSpan
	scanEmail(text, func(start, end int) {
		out = append(out, valueSpan{
			replaceStart: start,
			replaceEnd:   end,
			prefix:       PlaceholderEmail,
		})
	})
	return out
}

func scanPhone(text string, emit func(start, end int)) int {
	count := 0
	n := len(text)
	for i := 0; i < n; {
		if !isASCIIAlnum(text[i]) {
			i++
			continue
		}
		start := i
		for i < n && isASCIIAlnum(text[i]) {
			i++
		}
		// Skip fractional parts of decimal numbers such as 0.13812345678.
		if start >= 2 && text[start-1] == '.' && isASCIIDigit(text[start-2]) {
			continue
		}
		segLen := i - start
		if segLen == 11 && validCNMobilePrefix(text[start:start+3]) && allASCIIDigits(text[start+3:i]) {
			if isSyntheticTestMobile(text[start:i]) {
				continue
			}
			mStart := start
			hasCC := false
			if start >= 4 && (text[start-4:start] == "+86-" || text[start-4:start] == "+86 ") {
				mStart = start - 4
				hasCC = true
			}
			if !hasCC && isOSMetricNumberContext(text, start, i) {
				continue
			}
			count++
			if emit != nil {
				emit(mStart, i)
			}
			continue
		}
		if segLen == 13 && start > 0 && text[start-1] == '+' &&
			text[start] == '8' && text[start+1] == '6' &&
			validCNMobilePrefix(text[start+2:start+5]) &&
			allASCIIDigits(text[start+5:i]) {
			if isSyntheticTestMobile(text[start+2 : i]) {
				continue
			}
			count++
			if emit != nil {
				emit(start-1, i)
			}
			continue
		}
		// Hyphenated 3-4-4 mobile number: 138-1234-5678 (optionally preceded by +86-).
		if segLen == 3 && validCNMobilePrefix(text[start:start+3]) &&
			start+13 <= n && text[start+3] == '-' && text[start+8] == '-' &&
			allASCIIDigits(text[start+4:start+8]) && allASCIIDigits(text[start+9:start+13]) &&
			(start == 0 || (text[start-1] != '-' && text[start-1] != '.') || (start >= 4 && text[start-4:start] == "+86-")) &&
			(start+13 == n || (!isASCIIAlnum(text[start+13]) && text[start+13] != '-' && text[start+13] != '.')) {
			if isSyntheticTestMobile(text[start:start+3] + text[start+4:start+8] + text[start+9:start+13]) {
				i = start + 13
				continue
			}
			mStart := start
			if start >= 4 && text[start-4:start] == "+86-" {
				mStart = start - 4
			}
			i = start + 13
			count++
			if emit != nil {
				emit(mStart, i)
			}
		}
	}
	return count
}

func validCNMobilePrefix(p3 string) bool {
	if len(p3) != 3 || p3[0] != '1' || !isASCIIDigit(p3[2]) {
		return false
	}
	switch p3[1] {
	case '3', '8':
		return true
	case '4':
		return p3[2] == '5' || p3[2] == '7' || p3[2] == '9'
	case '5', '9':
		return p3[2] != '4'
	case '6':
		return p3[2] == '2' || p3[2] == '5' || p3[2] == '6' || p3[2] == '7'
	case '7':
		return p3[2] <= '8'
	}
	return false
}

// isSyntheticTestMobile rejects MIIT-unallocated 0000 HLR prefixes (1xx0000xxxx),
// 6+-zero test fixtures (13800000000, 19900000127), and China Mobile's public
// documentation placeholder number 13800138000, while keeping real VIP numbers
// such as 13912348888 intact.
func isSyntheticTestMobile(digits11 string) bool {
	if len(digits11) != 11 {
		return false
	}
	if digits11 == "13800138000" || digits11 == "17179869184" {
		return true
	}
	tail8 := digits11[3:]
	return strings.HasPrefix(tail8, "0000") || strings.Contains(tail8, "000000")
}

func isOSMetricNumberContext(text string, start, end int) bool {
	if hasMetricTrailingUnit(text, end) {
		return true
	}
	p := start
	quoted := p > 0 && (text[p-1] == '"' || text[p-1] == '\'')
	if quoted {
		p--
	}
	hadLeadingHorizSpace := !quoted && p > 0 && isHorizSpace(text[p-1])
	for p > 0 && isHorizSpace(text[p-1]) {
		p--
	}
	hasSep := p > 0 && (text[p-1] == ':' || text[p-1] == '=')
	if hasSep {
		p--
		for p > 0 && isHorizSpace(text[p-1]) {
			p--
		}
		if p > 0 && (text[p-1] == '"' || text[p-1] == '\'') {
			p--
		}
		lblEnd := p
		for p > 0 && (isASCIIAlnum(text[p-1]) || text[p-1] == '_' || text[p-1] == '-') {
			p--
		}
		if p < lblEnd {
			switch strings.ToLower(text[p:lblEnd]) {
			case "memory", "memtotal", "memfree", "memavailable",
				"workingset", "workingset64", "workingsetsize", "virtualmemorysize64",
				"privatebytes", "virtualbytes", "bytes", "size",
				"filesize", "byte_size", "bytesize", "content_length", "content-length",
				"timestamp", "ts", "mtime", "ctime", "atime",
				"unix", "unix_ms", "unix_ns", "ws", "vm", "pm", "rss", "vms":
				return true
			}
		}
		return false
	}
	// Match Prometheus metric lines (e.g. "node_memory_MemTotal_bytes 16624467968")
	// where the single adjacent label immediately before whitespace ends with an
	// explicit byte/memory metric suffix, or file size listings next to a storage/temp
	// path token (e.g. "duckdb_temp_199_0_storage_DEFAULT-5.tmp 19239522304").
	if hadLeadingHorizSpace && p > 0 {
		lblEnd := p
		for p > 0 && (isASCIIAlnum(text[p-1]) || text[p-1] == '_' || text[p-1] == '-') {
			p--
		}
		if p < lblEnd && (p == 0 || text[p-1] == '\n' || text[p-1] == '\r') {
			lbl := strings.ToLower(text[p:lblEnd])
			if strings.HasSuffix(lbl, "_bytes") || strings.HasSuffix(lbl, "_bytes_total") ||
				lbl == "virtualmemorysize64" || lbl == "workingset64" {
				return true
			}
		}
		tokStart := lblEnd
		for tokStart > 0 && isStoragePathTokenByte(text[tokStart-1]) {
			tokStart--
		}
		if tokStart < lblEnd && hasStorageFileExtension(text[tokStart:lblEnd]) {
			return true
		}
	}
	// Also cover "du -b" / "wc -c" output ("19239522304\tduckdb_temp.tmp").
	if !quoted && end < len(text) && isHorizSpace(text[end]) {
		r := end
		for r < len(text) && isHorizSpace(text[r]) {
			r++
		}
		tokEnd := r
		for tokEnd < len(text) && isStoragePathTokenByte(text[tokEnd]) {
			tokEnd++
		}
		if tokEnd > r && hasStorageFileExtension(text[r:tokEnd]) {
			return true
		}
	}
	// Bare unquoted 4 KiB-aligned 11-digit integers (e.g. 14740987904, 14732165120)
	// in multi-column tabular CLI output alongside another >=8-digit 4 KiB-aligned
	// non-date integer on the same line are OS page/block counters rather than phones.
	if hadLeadingHorizSpace {
		if v, err := strconv.ParseUint(text[start:end], 10, 64); err == nil && v%4096 == 0 {
			lineStart := start
			for lineStart > 0 && text[lineStart-1] != '\n' && text[lineStart-1] != '\r' {
				lineStart--
			}
			lineEnd := end
			for lineEnd < len(text) && text[lineEnd] != '\n' && text[lineEnd] != '\r' {
				lineEnd++
			}
			line := text[lineStart:lineEnd]
			relStart := start - lineStart
			relEnd := end - lineStart
			for j := 0; j < len(line); {
				if !isASCIIDigit(line[j]) {
					j++
					continue
				}
				numStart := j
				for j < len(line) && isASCIIDigit(line[j]) {
					j++
				}
				if numStart == relStart && j == relEnd {
					continue
				}
				if j-numStart >= 8 && !isYYYYMMDDDate(line[numStart:j]) {
					if other, errOther := strconv.ParseUint(line[numStart:j], 10, 64); errOther == nil && other > 0 && other%4096 == 0 {
						return true
					}
				}
			}
		}
	}
	return false
}

func hasMetricTrailingUnit(text string, end int) bool {
	r := end
	for r < len(text) && isHorizSpace(text[r]) {
		r++
	}
	if r >= len(text) {
		return false
	}
	if text[r] >= 0x80 {
		for _, u := range [...]string{"字节", "字節", "毫秒", "微秒", "纳秒", "納秒", "比特"} {
			if strings.HasPrefix(text[r:], u) {
				return true
			}
		}
		return false
	}
	uEnd := r
	for uEnd < len(text) && (isASCIIAlpha(text[uEnd]) || text[uEnd] == '/') {
		uEnd++
	}
	if uEnd == r || (uEnd < len(text) && (isASCIIAlnum(text[uEnd]) || text[uEnd] == '_')) {
		return false
	}
	switch strings.ToLower(text[r:uEnd]) {
	case "byte", "bytes", "kb", "kib", "mb", "mib", "gb", "gib", "tb", "tib",
		"bit", "bits", "bps", "kbps", "mbps", "gbps",
		"ns", "us", "ms", "sec", "secs", "second", "seconds", "hr", "hrs",
		"row", "rows", "token", "tokens", "ops", "b/op", "ns/op", "allocs/op":
		return true
	}
	return false
}

func isStoragePathTokenByte(b byte) bool {
	return isASCIIAlnum(b) || b == '_' || b == '-' || b == '.' || b == '/' || b == '\\'
}

func hasStorageFileExtension(tok string) bool {
	dot := strings.LastIndexByte(tok, '.')
	if dot <= 0 || dot >= len(tok)-1 {
		return false
	}
	hasAlpha := false
	for i := range dot {
		if isASCIIAlpha(tok[i]) {
			hasAlpha = true
			break
		}
	}
	if !hasAlpha {
		return false
	}
	switch strings.ToLower(tok[dot+1:]) {
	case "tmp", "temp", "db", "duckdb", "sqlite", "sqlite3", "wal", "shm",
		"sst", "ldb", "ibd", "parquet", "orc", "arrow", "ipc", "avro", "feather",
		"bin", "dat", "idx", "pack", "bak", "dump", "log", "sql", "csv", "tsv", "jsonl",
		"tar", "gz", "tgz", "zst", "xz", "bz2", "lz4", "zip", "7z", "rar",
		"h5", "hdf5", "pt", "pth", "safetensors", "onnx", "gguf",
		"img", "iso", "qcow2", "vmdk", "so", "dylib", "dll", "exe", "whl", "bottle":
		return true
	}
	return false
}

func allASCIIDigits(s string) bool {
	for i := range len(s) {
		if !isASCIIDigit(s[i]) {
			return false
		}
	}
	return true
}

func countPhone(text string) int { return scanPhone(text, nil) }

func spansPhone(text string) []valueSpan {
	var out []valueSpan
	scanPhone(text, func(start, end int) {
		out = append(out, valueSpan{
			replaceStart: start,
			replaceEnd:   end,
			prefix:       PlaceholderPhone,
		})
	})
	return out
}

func scanIDCard(text string, emit func(start, end int)) int {
	count := 0
	n := len(text)
	for i := 0; i < n; {
		if !isASCIIAlnum(text[i]) {
			i++
			continue
		}
		start := i
		for i < n && isASCIIAlnum(text[i]) {
			i++
		}
		if start >= 2 && text[start-1] == '.' && isASCIIDigit(text[start-2]) {
			continue
		}
		if i-start == 18 && idCardValid(text[start:i]) {
			count++
			if emit != nil {
				emit(start, i)
			}
		}
	}
	return count
}

func countIDCard(text string) int { return scanIDCard(text, nil) }

func spansIDCard(text string) []valueSpan {
	var out []valueSpan
	scanIDCard(text, func(start, end int) {
		out = append(out, valueSpan{
			replaceStart: start,
			replaceEnd:   end,
			prefix:       PlaceholderIDCard,
		})
	})
	return out
}

func isPlaceholderDSN(pwd string) bool {
	if len(pwd) < 3 {
		return true
	}
	pwdLower := strings.ToLower(pwd)
	switch pwdLower {
	case "password", "passwd", "pass", "secret", "pwd", "token",
		"root", "admin", "postgres", "mysql", "redis", "123456", "12345678",
		"sensitivesecret", "sensitive_secret", "sensitive-secret",
		"changeme", "change_me", "change-me", "test", "example", "dummy", "mock",
		"your_password", "your-password", "db_password", "mysql_password",
		"postgres_password", "redis_password", "url_encoded_password",
		"private-password", "private_password", "secret-token", "secret_token":
		return true
	}
	if strings.Contains(pwdLower, "change_me") || strings.Contains(pwdLower, "changeme") ||
		strings.HasPrefix(pwdLower, "test_") || strings.HasPrefix(pwdLower, "test-") {
		return true
	}
	allMask := true
	for i := range len(pwdLower) {
		if pwdLower[i] != 'x' && pwdLower[i] != '*' {
			allMask = false
			break
		}
	}
	return allMask
}

func isValidURIUserInfo(s string, allowColon, allowAt bool) bool {
	if len(s) == 0 || s[0] == '$' || s[0] == '<' || isMaskPlaceholder(s) || strings.Contains(s, "***") {
		return false
	}
	if strings.Contains(strings.ToLower(s), "redacted") {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if isASCIIAlnum(b) {
			continue
		}
		if allowColon && b == ':' {
			continue
		}
		if allowAt && b == '@' {
			continue
		}
		switch b {
		case '.', '_', '~', '%', '!', '$', '&', '*', '+', ',', ';', '=', '-':
		default:
			return false
		}
	}
	return true
}

func scanBankCard(text string, emit func(start, end int)) int {
	count := 0
	n := len(text)
	for i := 0; i < n; {
		if !isASCIIAlnum(text[i]) {
			i++
			continue
		}
		start := i
		for i < n && isASCIIAlnum(text[i]) {
			i++
		}
		if start >= 2 && text[start-1] == '.' && isASCIIDigit(text[start-2]) {
			continue
		}
		if i+1 < n && text[i] == '.' && isASCIIDigit(text[i+1]) {
			continue
		}
		// Reject negative signed integers (e.g. -6554702306177337195) and hyphen-glued IDs.
		if start > 0 && text[start-1] == '-' {
			continue
		}
		length := i - start
		// Grouped 4-digit card format: 6222 0212 3456 7890 or 4111-1111-1111-1111 (with optional 1-3 digit 5th UnionPay group).
		if length == 4 && allASCIIDigits(text[start:i]) && i < n && (text[i] == ' ' || text[i] == '-') {
			if endGrp, grpDigits, ok := matchGroupedBankCard(text, start, text[i]); ok {
				if bankCardBINValid(grpDigits) && luhnValid(grpDigits) && !(len(grpDigits) == 18 && idCardValid(grpDigits)) {
					count++
					if emit != nil {
						emit(start, endGrp)
					}
					i = endGrp
					continue
				}
			}
		}
		if length >= 15 && length <= 19 {
			digits := text[start:i]
			// An 18-digit ID card number that happens to pass Luhn is counted once, as an ID card.
			if allASCIIDigits(digits) && bankCardBINValid(digits) && luhnValid(digits) &&
				!(length == 18 && idCardValid(digits)) &&
				!isURLOrBareNumericBankCardContext(text, start, i) {
				count++
				if emit != nil {
					emit(start, i)
				}
			}
		}
	}
	return count
}

func matchGroupedBankCard(text string, start int, sep byte) (int, string, bool) {
	n := len(text)
	var b strings.Builder
	b.Grow(19)
	b.WriteString(text[start : start+4])
	pos := start + 4
	for range 2 {
		if pos+5 > n || text[pos] != sep || !allASCIIDigits(text[pos+1:pos+5]) {
			return 0, "", false
		}
		b.WriteString(text[pos+1 : pos+5])
		pos += 5
	}
	if pos+5 > n || text[pos] != sep || !allASCIIDigits(text[pos+1:pos+5]) {
		return 0, "", false
	}
	b.WriteString(text[pos+1 : pos+5])
	pos += 5
	// Optional 5th group of 1..3 digits for 17..19-digit UnionPay cards.
	if pos+2 <= n && text[pos] == sep && isASCIIDigit(text[pos+1]) {
		gEnd := pos + 1
		for gEnd < n && gEnd-(pos+1) < 4 && isASCIIDigit(text[gEnd]) {
			gEnd++
		}
		if gEnd-(pos+1) <= 3 && (gEnd == n || (!isASCIIAlnum(text[gEnd]) && text[gEnd] != sep && text[gEnd] != '.')) {
			b.WriteString(text[pos+1 : gEnd])
			pos = gEnd
		}
	}
	if pos < n && (isASCIIAlnum(text[pos]) || text[pos] == '.' || (sep == '-' && text[pos] == '-') || (sep == ' ' && text[pos] == ' ' && pos+1 < n && isASCIIDigit(text[pos+1]))) {
		return 0, "", false
	}
	return pos, b.String(), true
}

// isURLOrBareNumericBankCardContext rejects URL path IDs (e.g. ".../videos/slug/2675905746213586/")
// and bare unquoted integer literals in SQL/Python tuples ("(6219271151561193700, 'record_0001')")
// or non-card JSON/key numeric fields ("\"id\": 6219271151561193700"), while keeping quoted strings
// and natural-language bank card numbers intact.
func isURLOrBareNumericBankCardContext(text string, start, end int) bool {
	// URL or filesystem path segment: ".../2675905746213586" or "2675905746213586/...".
	if (start > 0 && text[start-1] == '/') || (end < len(text) && text[end] == '/') {
		return true
	}
	// Quoted strings ('621700...' or "621700..." or escaped \"621700...\") are string values, not integer IDs.
	if start > 0 && (text[start-1] == '"' || text[start-1] == '\'') {
		return false
	}
	if hasBankCardCueBefore(text, start) {
		return false
	}
	l := start
	for l > 0 && isHorizSpace(text[l-1]) {
		l--
	}
	r := end
	for r < len(text) && isHorizSpace(text[r]) {
		r++
	}
	// Bare unquoted integer inside a tuple/array literal: (6219..., 'foo') or [6219..., 1] or ..., 6219..., ...
	leftTuple := l > 0 && (text[l-1] == '(' || text[l-1] == '[' || text[l-1] == ',')
	rightTuple := r < len(text) && (text[r] == ',' || text[r] == ')' || text[r] == ']')
	if leftTuple && rightTuple && !(l > 0 && text[l-1] == ',' && r < len(text) && text[r] == ',' && !hasTupleStructOnLine(text, start, end)) {
		return true
	}
	// Bare unquoted numeric RHS after ':' or '=' on a non-card identifier/JSON key (e.g. "id": 6219..., pk=6219...).
	if l > 0 && (text[l-1] == ':' || text[l-1] == '=') {
		k := l - 1
		for k > 0 && isHorizSpace(text[k-1]) {
			k--
		}
		if k >= 2 && text[k-2] == '\\' && (text[k-1] == '"' || text[k-1] == '\'') {
			k -= 2
		} else if k > 0 && (text[k-1] == '"' || text[k-1] == '\'') {
			k--
		}
		kEnd := k
		for k > 0 && (isASCIIAlnum(text[k-1]) || text[k-1] == '_' || text[k-1] == '-') {
			k--
		}
		if k < kEnd {
			return true
		}
	}
	return false
}

func hasTupleStructOnLine(text string, start, end int) bool {
	lineStart := start
	for lineStart > 0 && text[lineStart-1] != '\n' && text[lineStart-1] != '\r' {
		lineStart--
	}
	lineEnd := end
	for lineEnd < len(text) && text[lineEnd] != '\n' && text[lineEnd] != '\r' {
		lineEnd++
	}
	line := text[lineStart:lineEnd]
	return strings.ContainsAny(line, "()[]'\"<>") || strings.Contains(line, "None") || strings.Contains(line, "null") || strings.Contains(line, "datetime")
}

func hasBankCardCueBefore(text string, start int) bool {
	winStart := max(0, start-40)
	window := strings.ToLower(text[winStart:start])
	for _, cue := range [...]string{"card", "acct", "bank", "pan", "iban", "卡号", "银行卡", "借记卡", "信用卡", "储蓄卡", "结算卡", "收款卡"} {
		if strings.Contains(window, cue) {
			return true
		}
	}
	return false
}

// bankCardBINValid restricts Luhn candidates to standard payment card network
// IIN/BIN ranges and exact network card lengths (UnionPay 16-19, Amex 15,
// Visa/Mastercard/Discover/JCB 16) so 19-digit int64 IDs do not collide at 1-in-10.
func bankCardBINValid(digits string) bool {
	n := len(digits)
	allSame := true
	for i := 1; i < n; i++ {
		if digits[i] != digits[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return false
	}
	if strings.HasPrefix(digits, "62") {
		return n >= 16 && n <= 19
	}
	if digits[0] == '4' {
		return n == 16
	}
	p2 := int(digits[0]-'0')*10 + int(digits[1]-'0')
	if p2 == 34 || p2 == 37 {
		return n == 15
	}
	if p2 >= 51 && p2 <= 55 {
		return n == 16
	}
	p3 := p2*10 + int(digits[2]-'0')
	if p2 == 65 || strings.HasPrefix(digits, "6011") || (p3 >= 644 && p3 <= 649) {
		return n == 16
	}
	p4 := p3*10 + int(digits[3]-'0')
	if p4 >= 2221 && p4 <= 2720 {
		return n == 16
	}
	if p4 >= 3528 && p4 <= 3589 {
		return n == 16
	}
	return false
}

func countBankCard(text string) int { return scanBankCard(text, nil) }

func spansBankCard(text string) []valueSpan {
	var out []valueSpan
	scanBankCard(text, func(start, end int) {
		out = append(out, valueSpan{
			replaceStart: start,
			replaceEnd:   end,
			prefix:       PlaceholderBankCard,
		})
	})
	return out
}

func scanUSCC(text string, emit func(start, end int)) int {
	count := 0
	n := len(text)
	for i := 0; i < n; {
		if !isASCIIAlnum(text[i]) {
			i++
			continue
		}
		start := i
		for i < n && isASCIIAlnum(text[i]) {
			i++
		}
		if i-start != 18 {
			continue
		}
		s := text[start:i]
		if strings.Contains(s[8:], "XXXX") {
			continue
		}
		c0, c1 := s[0], s[1]
		if (c0 != '1' && c0 != '5' && c0 != '9' && c0 != 'Y') ||
			(c1 != '1' && c1 != '2' && c1 != '3' && c1 != '9') {
			continue
		}
		validPrefix := true
		for k := 2; k < 8; k++ {
			if !isASCIIDigit(s[k]) {
				validPrefix = false
				break
			}
		}
		if !validPrefix || !usccDivisionValid(s[2:6]) {
			continue
		}
		validTail := true
		for k := 8; k < 18; k++ {
			ch := s[k]
			if ch == 'I' || ch == 'O' || ch == 'S' || ch == 'V' || ch == 'Z' || (ch >= 'a' && ch <= 'z') {
				validTail = false
				break
			}
		}
		if validTail && usccValid(s) {
			count++
			if emit != nil {
				emit(start, i)
			}
		}
	}
	return count
}

func countUSCC(text string) int { return scanUSCC(text, nil) }

// usccDivisionValid checks the 4-digit province + prefecture prefix of GB 32100
// Unified Social Credit Codes (GB/T 2260 plus 1000 central-level registration),
// filtering out 18-digit Snowflake / article IDs that collide at 1-in-31 checksum odds.
func usccDivisionValid(p4 string) bool {
	if len(p4) != 4 {
		return false
	}
	prov := int(p4[0]-'0')*10 + int(p4[1]-'0')
	pref := int(p4[2]-'0')*10 + int(p4[3]-'0')
	switch prov {
	case 10:
		return pref == 0
	case 11, 12, 31, 50:
		return pref <= 2
	case 13, 14, 15, 21, 22, 23, 32, 33, 34, 35, 36, 37,
		41, 42, 43, 44, 45, 46, 51, 52, 53, 54, 61, 62, 63, 64, 65,
		71, 81, 82, 83:
		return pref <= 29 || (pref >= 51 && pref <= 59) || pref == 70 || pref == 90
	default:
		return false
	}
}

func spansUSCC(text string) []valueSpan {
	var out []valueSpan
	scanUSCC(text, func(start, end int) {
		out = append(out, valueSpan{
			replaceStart: start,
			replaceEnd:   end,
			prefix:       PlaceholderUSCC,
		})
	})
	return out
}

// isMaskPlaceholder reports whether s is already a deterministic "[TYPE_8hex]"
// placeholder, keeping multi-turn histories idempotent across turns.
func isMaskPlaceholder(s string) bool {
	if len(s) < 12 || s[0] != '[' || s[len(s)-1] != ']' {
		return false
	}
	underscore := strings.LastIndexByte(s, '_')
	if underscore <= 1 || len(s)-1-(underscore+1) != 8 {
		return false
	}
	switch s[1:underscore] {
	case PlaceholderSecret, PlaceholderPhone, PlaceholderIDCard, PlaceholderBankCard,
		PlaceholderEmail, PlaceholderUSCC, PlaceholderHost, PlaceholderEntity:
	default:
		return false
	}
	for i := underscore + 1; i < len(s)-1; i++ {
		b := s[i]
		if !isASCIIDigit(b) && (b < 'a' || b > 'f') {
			return false
		}
	}
	return true
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

// isASCIIAlnum is false for UTF-8 continuation bytes, so CJK neighbours never
// suppress a match.
func isASCIIAlnum(b byte) bool {
	return isASCIIDigit(b) || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIWord(b byte) bool {
	return isASCIIAlnum(b) || b == '_'
}

// isRegexSpace matches RE2's \s class: [\t\n\f\r ].
func isRegexSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
}

func toLowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func isEmailLocal(b byte) bool {
	return isASCIIAlnum(b) || b == '.' || b == '_' || b == '%' || b == '+' || b == '-'
}

func isEmailDomain(b byte) bool {
	return isASCIIAlnum(b) || b == '.' || b == '-'
}

func validKeywordBoundary(text string, start int) bool {
	if start < len(text) && (text[start] == '_' || text[start] == '-') {
		return start > 0 && isASCIIAlnum(text[start-1])
	}
	if start <= 0 || !isASCIIAlnum(text[start-1]) {
		return true
	}
	if start >= len(text) || text[start] < 'A' || text[start] > 'Z' {
		return false
	}
	// Accept camelCase boundaries (accessToken, clientSecret) and ALL-CAPS env
	// prefixes (PGPASSWORD, DBPASSWORD) while rejecting lowercase compounds (mysecret).
	if text[start-1] >= 'a' && text[start-1] <= 'z' {
		return true
	}
	p := start - 1
	for p >= 0 && isASCIIWord(text[p]) {
		b := text[p]
		if (b < 'A' || b > 'Z') && !isASCIIDigit(b) && b != '_' {
			return false
		}
		p--
	}
	return true
}

func notAfterAlnum(text string, start, _ int) bool {
	return start == 0 || !isASCIIAlnum(text[start-1])
}

func luhnValid(digits string) bool {
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// idCardValid implements GB 11643-1999: an official GB/T 2260 province code,
// a valid birth date in positions 7-14 (19xx/20xx), and a MOD 11-2 check digit.
func idCardValid(id string) bool {
	if len(id) != 18 {
		return false
	}
	switch id[:2] {
	case "11", "12", "13", "14", "15",
		"21", "22", "23",
		"31", "32", "33", "34", "35", "36", "37",
		"41", "42", "43", "44", "45", "46",
		"50", "51", "52", "53", "54",
		"61", "62", "63", "64", "65",
		"71", "81", "82", "83":
	default:
		return false
	}
	if id[6:8] != "19" && id[6:8] != "20" {
		return false
	}
	if _, err := time.Parse("20060102", id[6:14]); err != nil {
		return false
	}
	weights := [17]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	sum := 0
	for i, w := range weights {
		if !isASCIIDigit(id[i]) {
			return false
		}
		sum += int(id[i]-'0') * w
	}
	check := "10X98765432"[sum%11]
	last := id[17]
	if last == 'x' {
		last = 'X'
	}
	return last == check
}

const usccAlphabet = "0123456789ABCDEFGHJKLMNPQRTUWXY"

// usccValid implements GB 32100-2015: a MOD 31-3 check character over the
// first 17 characters of the unified social credit code.
func usccValid(code string) bool {
	if len(code) != 18 {
		return false
	}
	weights := [17]int{1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28}
	sum := 0
	for i, w := range weights {
		value := strings.IndexByte(usccAlphabet, code[i])
		if value < 0 {
			return false
		}
		sum += value * w
	}
	return usccAlphabet[(31-sum%31)%31] == code[17]
}

// emailAccepted drops documentation/reserved domains, local-only hostnames,
// Linux systemd parameterized unit instances, code decorators/calls, SCP/SSH
// targets, asset filenames, invalid domain syntax, and public non-PII addresses.
func emailContextEligible(text string, start, end int) bool {
	// Reject function calls / matrix-multiply expressions such as x@np.linalg.inv(a).
	if end < len(text) && text[end] == '(' {
		return false
	}
	// Reject SSH/SCP/SFTP host targets (including flags like "ssh -tt -p 3000 user@host"
	// and JumpServer multi-@ chains).
	if isSSHCommandTarget(text, start) {
		return false
	}
	if start >= 6 && strings.EqualFold(text[start-6:start], "ssh://") {
		return false
	}
	// Reject SCP-style Git/remote targets ("git@github.com:org/repo.git").
	if end+1 < len(text) && text[end] == ':' && !isASCIIDigit(text[end+1]) && !isRegexSpace(text[end+1]) {
		return false
	}
	// Reject password@host segments inside scheme://user:password@host URIs (e.g. skipped intranet/placeholder DSNs).
	if start >= 5 {
		u := start
		floor := max(0, u-160)
		sawColon := false
		for u > floor {
			prev := text[u-1]
			if isRegexSpace(prev) || prev == '"' || prev == '\'' || prev == '`' || prev == '(' || prev == '<' {
				break
			}
			if prev == ':' {
				if u >= 3 && text[u-2] != '/' {
					sawColon = true
				}
			}
			if prev == '/' && u >= 3 && text[u-3:u] == "://" && sawColon && isASCIIAlnum(text[u-4]) {
				return false
			}
			u--
		}
	}
	local, domain, _ := strings.Cut(text[start:end], "@")
	// Reject IPv4 / pure numeric-dotted local parts (e.g. "10.0.1.15@jumpserver.example.net").
	if strings.IndexByte(local, '.') >= 0 && !hasASCIILetter(local) {
		return false
	}
	if isPackageRegistryMetadataEmail(text, start, end) {
		return false
	}
	localLower := strings.ToLower(local)
	domain = strings.ToLower(domain)
	if strings.HasSuffix(domain, ".noreply.github.com") || strings.HasPrefix(domain, "jumpserver.") {
		return false
	}
	if strings.Contains(domain, "sentry") && isLowerHexIdentifier(localLower, 16) {
		return false
	}
	if (localLower == "git" || localLower == "gitlab") && (domain == "github.com" || domain == "gitlab.com" || domain == "gitee.com" ||
		domain == "bitbucket.org" || domain == "codeup.aliyun.com" ||
		strings.HasPrefix(domain, "gitlab.") || strings.HasPrefix(domain, "git.") ||
		strings.HasPrefix(domain, "gitea.") || strings.HasPrefix(domain, "codeup.")) {
		return false
	}
	if localLower == "noreply" || localLower == "no-reply" ||
		strings.HasSuffix(localLower, "-noreply") || strings.HasSuffix(localLower, "-no-reply") ||
		strings.HasSuffix(localLower, "_noreply") || strings.HasSuffix(localLower, "_no-reply") ||
		strings.HasSuffix(localLower, "+bot") || strings.HasSuffix(localLower, "[bot]") ||
		(localLower == "bot" && (domain == "github.com" || domain == "pulumi.com")) {
		return false
	}
	if strings.HasPrefix(domain, "1x.") || strings.HasPrefix(domain, "2x.") || strings.HasPrefix(domain, "3x.") || strings.HasPrefix(domain, "4x.") || strings.HasPrefix(domain, "latest.") {
		return false
	}
	for _, pyMod := range []string{"typing.", "dataclasses.", "functools.", "pytest.", "unittest.", "pydantic.", "fastapi.", "flask.", "celery."} {
		if strings.HasPrefix(domain, pyMod) {
			return false
		}
	}
	for _, blocked := range []string{
		"test.com", "localhost", "openssh.com", "libssh.org", "apache.org", "python.org",
		"golang.org", "nodejs.org", "npmjs.com", "rust-lang.org", "gnu.org", "kernel.org", "mozilla.org",
		"openai.com", "anthropic.com", "izs.me", "techaro.lol", "iocoder.cn",
		"devops.aliyuncs.com", "codeup.aliyun.com", "gws.aliyun",
	} {
		if domain == blocked || strings.HasSuffix(domain, "."+blocked) {
			return false
		}
	}
	return true
}

func emailDomainStemEligible(stem string) bool {
	if stem == "" {
		return false
	}
	for label := range strings.SplitSeq(stem, ".") {
		if len(label) == 0 || label[0] == '-' || label[len(label)-1] == '-' || label == "example" {
			return false
		}
	}
	if strings.ContainsAny(stem, ".-") && !hasASCIILetter(stem) {
		return false
	}
	if len(stem) >= 4 && stem[0] == 'v' && isASCIIDigit(stem[1]) && strings.ContainsAny(stem[1:], ".-") && !hasASCIILetter(stem[1:]) {
		return false
	}
	return true
}

func isBlacklistedEmailSuffix(tld string) bool {
	switch tld {
	case "invalid", "example", "test", "localhost", "local", "localdomain", "internal", "intranet", "lan", "aliyun", "mcp",
		"service", "socket", "target", "timer", "mount", "automount", "slice", "scope", "path", "device", "swap",
		"parametrize", "abstractmethod", "contextmanager", "property", "staticmethod", "classmethod",
		"final", "overload", "override", "dataclass", "lru_cache", "cached_property", "field_validator", "model_validator",
		"get", "post", "put", "delete", "patch", "head", "options", "trace", "route", "websocket", "middleware", "exception_handler", "fixture", "tool", "resource", "prompt",
		"png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "avif", "bmp", "tiff",
		"css", "scss", "less", "js", "mjs", "cjs", "ts", "tsx", "jsx", "vue", "svelte",
		"json", "map", "lock", "yaml", "yml", "toml", "ini", "conf", "cfg", "log", "txt", "md",
		"sh", "py", "go", "java", "rs", "rb", "php", "sql", "xml", "csv", "bak", "tmp", "swp",
		"woff", "woff2", "ttf", "eot", "otf", "mp3", "mp4", "webm", "pdf",
		"gz", "tgz", "tar", "bz2", "xz", "zst", "7z", "rar", "bottle", "whl",
		"jar", "war", "apk", "ipa", "deb", "rpm", "dmg", "exe", "msi", "iso", "bin", "wasm":
		return true
	default:
		return false
	}
}

func emailAccepted(text string, start, end int) bool {
	if !emailContextEligible(text, start, end) {
		return false
	}
	_, domain, ok := strings.Cut(text[start:end], "@")
	if !ok {
		return false
	}
	domain = strings.ToLower(domain)
	dot := strings.LastIndexByte(domain, '.')
	if dot <= 0 || dot >= len(domain)-1 {
		return false
	}
	stem := domain[:dot]
	tld := domain[dot+1:]
	if !emailDomainStemEligible(stem) {
		return false
	}
	if isBlacklistedEmailSuffix(tld) {
		return false
	}
	// Validate TLD against ICANN root registry (allows PSL private subdomains
	// such as github.io / workers.dev while rejecting non-ICANN suffixes).
	if _, icann := publicsuffix.PublicSuffix("a." + tld); !icann {
		return false
	}
	// Reject bare public suffixes without a registrable domain (e.g. user@com.cn).
	if suffix, isICANN := publicsuffix.PublicSuffix(domain); isICANN && suffix == domain {
		return false
	}
	return true
}

func isSSHCommandTarget(text string, start int) bool {
	if start >= 4 && strings.EqualFold(text[start-4:start], "ssh ") {
		return true
	}
	// Walk back to the start of the contiguous target token (handles user@role@ip@jumpserver).
	tokStart := start
	for tokStart > 0 && !isRegexSpace(text[tokStart-1]) &&
		text[tokStart-1] != '"' && text[tokStart-1] != '\'' && text[tokStart-1] != '`' &&
		text[tokStart-1] != ';' && text[tokStart-1] != '|' && text[tokStart-1] != '&' {
		tokStart--
	}
	// Find command segment boundary on the current line.
	segStart := tokStart
	for segStart > 0 && text[segStart-1] != '\n' && text[segStart-1] != '\r' &&
		text[segStart-1] != ';' && text[segStart-1] != '|' && text[segStart-1] != '&' &&
		text[segStart-1] != '`' && text[segStart-1] != '(' {
		segStart--
	}
	prefix := strings.TrimSpace(text[segStart:tokStart])
	if prefix == "" {
		return false
	}
	cmd, rest, _ := strings.Cut(prefix, " ")
	switch strings.ToLower(cmd) {
	case "ssh", "scp", "sftp", "ssh-copy-id":
		// Reject only when intermediate tokens look like CLI flags/port/identity arguments, not prose.
		return rest == "" || strings.HasPrefix(strings.TrimSpace(rest), "-")
	default:
		return false
	}
}

func isPackageRegistryMetadataEmail(text string, start, end int) bool {
	winStart := max(0, start-240)
	winEnd := min(len(text), end+80)
	window := strings.ToLower(text[winStart:winEnd])
	return strings.Contains(window, `"_npmuser"`) ||
		strings.Contains(window, `"maintainers"`) ||
		strings.Contains(window, `"contributors"`) ||
		strings.Contains(window, "\nmaintainers:\n") ||
		strings.Contains(window, `\nmaintainers:\n`)
}

func hasASCIILetter(s string) bool {
	for i := range len(s) {
		if isASCIIAlpha(s[i]) {
			return true
		}
	}
	return false
}

// privateIPAccepted requires valid octets and rejects longer dotted numbers
// such as version strings or addresses with extra segments.
func privateIPAccepted(text string, start, end int) bool {
	if start > 0 && (isASCIIDigit(text[start-1]) || (text[start-1] == '.' && start >= 2 && isASCIIDigit(text[start-2]))) {
		return false
	}
	if end < len(text) && (isASCIIDigit(text[end]) || (text[end] == '.' && end+1 < len(text) && isASCIIDigit(text[end+1]))) {
		return false
	}
	for octet := range strings.SplitSeq(text[start:end], ".") {
		if value, err := strconv.Atoi(octet); err != nil || value > 255 {
			return false
		}
	}
	return true
}

// IsValidIndexedMatchItem validates a recorded MatchItem preview against the
// tightened rule set so historical dashboard backfills purge legacy passwords,
// intranet/placeholder DSNs, 64-bit integer primary keys misclassified as bank
// cards, JumpServer/machine/OSS emails, bare private-key headers, and synthetic
// 0000-HLR phone fixtures while preserving genuine credentials and PII.
func IsValidIndexedMatchItem(category, preview string, isHistorical bool) bool {
	preview = strings.TrimSpace(preview)
	if preview == "" {
		return false
	}
	if isHistorical && strings.Contains(preview, "**") {
		return false
	}
	switch category {
	case CategorySecretKeyword:
		if strings.Contains(preview, "**") {
			return isValidMaskedSecretKeywordPreview(preview)
		}
		if !isLikelySecretValueForKey("secret", preview, true, false, ':') {
			return false
		}
		if isHistorical && isLegacyHumanPasswordInSecretKeyword(preview) {
			return false
		}
		return true

	case CategoryConnectionString:
		if strings.Contains(preview, "://") {
			return countConnectionString(preview) > 0
		}
		decoded := unescapeSimplePercent(preview)
		if isPlaceholderDSN(preview) || isPlaceholderDSN(decoded) {
			return false
		}
		if isHistorical {
			if len(decoded) < 12 || isLegacyHumanPasswordInSecretKeyword(decoded) {
				return false
			}
		}
		return true

	case CategorySecretPrefix:
		return secretPrefixAccepted(preview, 0, len(preview))

	case CategoryPrivateKey:
		return countPrivateKey(preview) > 0

	case CategoryBankCard:
		digits := strings.ReplaceAll(strings.ReplaceAll(preview, " ", ""), "-", "")
		if !allASCIIDigits(digits) || !bankCardBINValid(digits) || !luhnValid(digits) || (len(digits) == 18 && idCardValid(digits)) {
			return false
		}
		return true

	case CategoryEmail:
		if scanEmail(preview, nil) != 1 || !emailAccepted(preview, 0, len(preview)) {
			return false
		}
		return !isDashboardDenoisedEmail(preview)

	case CategoryPhone:
		trimmed := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(preview, "+86-"), "+86 "), "+86")
		trimmed = strings.ReplaceAll(trimmed, "-", "")
		if len(trimmed) != 11 || !validCNMobilePrefix(trimmed[:3]) || !allASCIIDigits(trimmed[3:]) || isSyntheticTestMobile(trimmed) {
			return false
		}
		if isHistorical {
			if v, err := strconv.ParseUint(trimmed, 10, 64); err == nil && v%4096 == 0 {
				return false
			}
		}
		return true

	case CategoryIDCard:
		return idCardValid(preview)

	default:
		return true
	}
}

// isDashboardDenoisedEmail filters exact shortcode noise and confirmed machine
// addresses from dashboard indexing ONLY without weakening outbound masking.
func isDashboardDenoisedEmail(preview string) bool {
	local, domain, ok := strings.Cut(preview, "@")
	if !ok {
		return false
	}
	localLower := strings.ToLower(local)
	domainLower := strings.ToLower(domain)
	if dot := strings.LastIndexByte(domainLower, '.'); dot > 0 && dot < len(domainLower)-1 {
		stem := domainLower[:dot]
		tld := domainLower[dot+1:]
		if len(localLower) == 1 && len(stem) == 1 && len(tld) == 2 {
			return true
		}
	}
	if domainLower == "im.bot" {
		return true
	}
	if domainLower == "noreply.gitee.com" || strings.HasSuffix(domainLower, ".noreply.gitee.com") {
		return true
	}
	if localLower == "cursoragent" && domainLower == "cursor.com" {
		return true
	}
	return false
}

func hasInteriorEquals(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq < 0 {
		return false
	}
	for i := eq; i < len(s); i++ {
		if s[i] != '=' {
			return true
		}
	}
	return len(s)-eq > 2
}

func isValidMaskedSecretKeywordPreview(preview string) bool {
	for i := range len(preview) {
		if preview[i] <= 0x20 || preview[i] >= 0x7f {
			return false
		}
	}
	if strings.Contains(preview, "******") || strings.Contains(preview, "...") ||
		strings.ContainsAny(preview, `|\:;?()[]{}<>'"`) || hasInteriorEquals(preview) {
		return false
	}
	// Legacy previews of <12-char values used 2+4+2 = 8 chars ("ab****12"),
	// whereas >=12-char secrets used 3+4+3 = 10 chars ("abc****xyz").
	if len(preview) < 10 {
		return false
	}
	lower := strings.ToLower(preview)
	for _, pfx := range []string{
		"aft****", "tes****", "not****", "syn****", "pri****", "iso****",
		"rep****", "mod****", "rem****", "the****", "dep****", "cha****",
		"nev****", "sec****",
	} {
		if strings.HasPrefix(lower, pfx) {
			return false
		}
	}
	if strings.HasSuffix(lower, "-me") || strings.HasSuffix(lower, "ord") || strings.HasSuffix(lower, "123") || strings.HasSuffix(lower, "ken") {
		return false
	}
	return true
}

func isLegacyHumanPasswordInSecretKeyword(val string) bool {
	lower := strings.ToLower(val)
	if val == "U3RhZ2UwTmFjb3NBdXRoVG9rZW5NdXN0QmVMb25nRW5vdWdoISE=" || lower == "550e8400e29b41d4a716446655440000" {
		return true
	}
	if len(val) <= 28 && (strings.Contains(lower, "pass") || strings.Contains(lower, "_test") || strings.Contains(lower, "_ins_")) {
		return true
	}
	// Human account@digits or user/user@digits passwords (e.g. "devuser@123", "monitor_svc@123", "demo/demo@123").
	if at := strings.IndexByte(val, '@'); at >= 2 && at < len(val)-2 && len(val) <= 28 {
		lhs, rhs := val[:at], val[at+1:]
		lhsWord := true
		for i := range len(lhs) {
			b := lhs[i]
			if !isASCIIAlpha(b) && b != '_' && b != '-' && b != '.' && b != '/' {
				lhsWord = false
				break
			}
		}
		rhsDigitsSym := true
		for i := range len(rhs) {
			b := rhs[i]
			if !isASCIIDigit(b) && b != '!' && b != '@' && b != '#' && b != '.' && b != '_' {
				rhsDigitsSym = false
				break
			}
		}
		if lhsWord && rhsDigitsSym {
			return true
		}
	}
	// Digits + Capitalized name (e.g. "123456789Demo") where 6+ leading chars are pure digits followed by a short word.
	d := 0
	for d < len(val) && isASCIIDigit(val[d]) {
		d++
	}
	if d >= 6 && len(val)-d >= 2 && len(val)-d <= 8 && val[d] >= 'A' && val[d] <= 'Z' {
		restLower := true
		for k := d + 1; k < len(val); k++ {
			if val[k] < 'a' || val[k] > 'z' {
				restLower = false
				break
			}
		}
		if restLower {
			return true
		}
	}
	return false
}

func unescapeSimplePercent(s string) string {
	if strings.IndexByte(s, '%') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := fromHexByte(s[i+1])
			lo, ok2 := fromHexByte(s[i+2])
			if ok1 && ok2 {
				b.WriteByte((hi << 4) | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func fromHexByte(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}
