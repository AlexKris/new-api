package datamask

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Options configures inspection and optional deterministic replacement.
type Options struct {
	// Categories is the explicit list of category keys to count. An empty list
	// scans nothing; the settings default lists every category.
	Categories []string
	// ReplaceCategories is the subset of Categories whose matches are replaced
	// with deterministic placeholders when Mode == "replace".
	ReplaceCategories []string
	// MaxBodyBytes bounds the scanned text in detect-only Inspect calls; values
	// <= 0 use DefaultMaxBodyBytes.
	MaxBodyBytes int
	// HMACKey derives deterministic 8-hex placeholder suffixes.
	HMACKey []byte
	// Dictionary counts occurrences of the configured word list when
	// CompiledDictionary is not supplied. nil disables custom counter injection.
	Dictionary func(text string) int
	// CompiledDictionary provides both fast counting and boundary-aware span
	// extraction for replacement mode.
	CompiledDictionary *Dictionary
	// KnownSecrets matches exact token-scoped secret values discovered in earlier
	// turns or earlier leaves of the current request so credentials unmasked into
	// CLI flags or headers are deterministically re-masked.
	KnownSecrets *KnownSecretsMatcher
}

const (
	MatchActionReplaced    = "replaced"
	MatchActionDetected    = "detected"
	MatchActionSkippedCode = "skipped_code"

	maxReportItems = 50
)

// InspectionStatus records the explicit state-machine outcome of a data-masking
// inspection so protected-mode gates never conflate CompleteClean with Incomplete.
type InspectionStatus string

const (
	InspectionStatusCompleteClean       InspectionStatus = "complete_clean"
	InspectionStatusCompleteReplaced    InspectionStatus = "complete_replaced"
	InspectionStatusIncomplete          InspectionStatus = "incomplete"
	InspectionStatusRejectedAmbiguous   InspectionStatus = "rejected_ambiguous"
	InspectionStatusRejectedUnsupported InspectionStatus = "rejected_unsupported"
	InspectionStatusInternalError       InspectionStatus = "internal_error"
)

// MatchItem summarizes a unique matched sensitive value or dictionary term for
// administrator inspection in the internal usage log details view.
type MatchItem struct {
	Category    string `json:"category"`
	Preview     string `json:"preview"`
	Placeholder string `json:"placeholder,omitempty"`
	Action      string `json:"action"`
	Count       int    `json:"count"`
}

// Report is the result stored under other.admin_info.data_masking.
type Report struct {
	Mode                string            `json:"mode"`
	InspectionStatus    InspectionStatus  `json:"inspection_status,omitempty"`
	Hits                map[string]int    `json:"hits,omitempty"`
	SevereHits          int               `json:"severe_hits,omitempty"`
	NovelSevereHits     int               `json:"novel_severe_hits,omitempty"`
	Replaced            int               `json:"replaced,omitempty"`
	AmbiguousEmailCount int               `json:"ambiguous_email_count,omitempty"`
	Items               []MatchItem       `json:"items,omitempty"`
	ItemsTruncated      bool              `json:"items_truncated,omitempty"`
	Errors              map[string]int    `json:"errors,omitempty"`
	ElapsedMS           int64             `json:"elapsed_ms"`
	Truncated           bool              `json:"truncated"`
	Partial             bool              `json:"partial,omitempty"`
	HasUnscannedImage   bool              `json:"has_unscanned_image,omitempty"`
	OutboundVerified    bool              `json:"outbound_verified,omitempty"`
	OutboundBytes       int               `json:"outbound_bytes,omitempty"`
	OutboundSHA256      string            `json:"outbound_sha256,omitempty"`
	OutboundResidual    int               `json:"outbound_residual,omitempty"`
	ExternalImageURLs   []string          `json:"-"`
	Mappings            map[string]string `json:"-"`
	MappingCategories   map[string]string `json:"-"`
	DiscoveredSecrets   []KnownSecret     `json:"-"`
}

// ComputeInspectionStatus derives the explicit InspectionStatus from report fields.
func (r Report) ComputeInspectionStatus() InspectionStatus {
	if len(r.Errors) > 0 {
		return InspectionStatusInternalError
	}
	if r.AmbiguousEmailCount > 0 {
		return InspectionStatusRejectedAmbiguous
	}
	if r.Truncated || r.Partial {
		return InspectionStatusIncomplete
	}
	if r.Replaced > 0 {
		return InspectionStatusCompleteReplaced
	}
	return InspectionStatusCompleteClean
}

// IsSevereCategory reports whether category represents a high-severity
// credential or personal/financial identifier eligible for first-seen alerting.
func IsSevereCategory(category string) bool {
	switch category {
	case CategoryPrivateKey, CategorySecretPrefix, CategoryConnectionString,
		CategoryJWT, CategorySecretKeyword, CategoryPassword, CategoryIDCard, CategoryBankCard:
		return true
	default:
		return false
	}
}

// CountSevereHits sums Hits across high-severity leak categories.
func (r Report) CountSevereHits() int {
	total := 0
	for cat, count := range r.Hits {
		if count > 0 && IsSevereCategory(cat) {
			total += count
		}
	}
	return total
}

// RecordMapping records a reversible placeholder -> original value pair for
// response-side restoration without persisting it in JSON reports.
func (r *Report) RecordMapping(placeholder, original string) {
	r.RecordMappingWithCategory(placeholder, original, "")
}

func (r *Report) RecordMappingWithCategory(placeholder, original, category string) bool {
	if r == nil || original == "" || !isMaskPlaceholder(placeholder) {
		return false
	}
	if r.Mappings == nil {
		r.Mappings = make(map[string]string, 4)
	}
	if prev, exists := r.Mappings[placeholder]; exists {
		if prev != original {
			if r.Errors == nil {
				r.Errors = map[string]int{}
			}
			r.Errors["placeholder_collision"]++
			return false
		}
		return true
	}
	r.Mappings[placeholder] = original
	if category != "" {
		if r.MappingCategories == nil {
			r.MappingCategories = make(map[string]string, 4)
		}
		r.MappingCategories[placeholder] = category
	}
	return true
}

// Categories returns every category key in reporting order.
func Categories() []string {
	keys := make([]string, 0, len(rules))
	for _, r := range rules {
		keys = append(keys, r.key)
	}
	return keys
}

// DefaultReplaceCategories returns categories enabled by default. Private IPs,
// plain passwords, and generic secret-keyword guesses stay off unless
// explicitly opted in by administrators.
func DefaultReplaceCategories() []string {
	keys := make([]string, 0, len(rules)-3)
	for _, r := range rules {
		if r.key == CategoryPrivateIP || r.key == CategoryPassword || r.key == CategorySecretKeyword {
			continue
		}
		keys = append(keys, r.key)
	}
	return keys
}

// FormatPlaceholder returns "[<PREFIX>_<8hex>]" using domain-separated
// HMAC-SHA256 (or SHA-256 fallback when hmacKey is empty).
func FormatPlaceholder(prefix string, hmacKey []byte, normalized string) string {
	var sum [32]byte
	if len(hmacKey) > 0 {
		mac := hmac.New(sha256.New, hmacKey)
		mac.Write([]byte(prefix))
		mac.Write([]byte{0})
		mac.Write([]byte(normalized))
		mac.Sum(sum[:0])
	} else {
		h := sha256.New()
		h.Write([]byte(prefix))
		h.Write([]byte{0})
		h.Write([]byte(normalized))
		h.Sum(sum[:0])
	}
	return "[" + prefix + "_" + hex.EncodeToString(sum[:4]) + "]"
}

func isSecretRuleCategory(key string) bool {
	switch key {
	case CategorySecretPrefix, CategorySecretKeyword, CategoryPassword, CategoryPrivateKey, CategoryJWT, CategoryConnectionString:
		return true
	default:
		return false
	}
}

// Inspect scans text with the enabled categories and returns match counts. It
// never panics and never modifies or returns the text; unknown category keys
// are ignored and a failing rule is recorded in Errors while the others run.
func Inspect(text string, opts Options) Report {
	started := time.Now()
	var report Report
	limit := opts.MaxBodyBytes
	if limit <= 0 {
		limit = DefaultMaxBodyBytes
	}
	if len(text) > limit {
		for limit > 0 && !utf8.RuneStart(text[limit]) {
			limit--
		}
		text = text[:limit]
		report.Truncated = true
	}
	enabled := makeSet(opts.Categories)
	replaceSet := makeSet(opts.ReplaceCategories)
	dictCount := opts.Dictionary
	var secretRuleSpans []indexedSpan
	var discovered []KnownSecret
	for _, r := range rules {
		if _, ok := enabled[r.key]; !ok {
			continue
		}
		count := r.count
		spans := r.spans
		if r.key == CategoryDictionary {
			count = dictCount
			if opts.CompiledDictionary != nil {
				spans = opts.CompiledDictionary.Spans
				if count == nil {
					count = opts.CompiledDictionary.Count
				}
			}
		}
		if spans == nil && count == nil {
			continue
		}
		_, previewReplace := replaceSet[r.key]
		if isSecretRuleCategory(r.key) && spans != nil {
			matched := report.runDetectRuleCollect(text, r.key, count, spans, previewReplace, opts.HMACKey)
			for _, sp := range matched {
				secretRuleSpans = append(secretRuleSpans, indexedSpan{valueSpan: sp, category: r.key})
				if r.key != CategoryPrivateKey && sp.replaceEnd-sp.replaceStart >= 8 {
					discovered = append(discovered, KnownSecret{
						Value:    text[sp.replaceStart:sp.replaceEnd],
						Category: r.key,
					})
				}
			}
		} else {
			_ = report.runDetectRuleCollect(text, r.key, count, spans, previewReplace, opts.HMACKey)
		}
		if r.key == CategoryEmail {
			if amb := CountAmbiguousEmails(text); amb > 0 {
				report.AmbiguousEmailCount += amb
			}
		}
	}
	effectiveKnown := MergeKnownSecrets(opts.KnownSecrets, discovered)
	if effectiveKnown != nil {
		report.runKnownSecretsDetect(text, effectiveKnown, enabled, replaceSet, opts.HMACKey, secretRuleSpans)
	}
	report.SevereHits = report.CountSevereHits()
	report.InspectionStatus = report.ComputeInspectionStatus()
	report.DiscoveredSecrets = discovered
	report.ElapsedMS = time.Since(started).Milliseconds()
	return report
}

// MaskText inspects text for enabled Categories and replaces non-overlapping
// matches belonging to ReplaceCategories with deterministic placeholders.
func MaskText(text string, opts Options) (string, Report) {
	return maskTextWithSeen(text, opts, nil)
}

func maskTextWithSeen(text string, opts Options, seenMappings map[string]string) (string, Report) {
	started := time.Now()
	var report Report
	if len(text) == 0 || len(opts.Categories) == 0 {
		return text, report
	}
	enabled := makeSet(opts.Categories)
	replaceSet := makeSet(opts.ReplaceCategories)

	var candidates []indexedSpan
	var secretRuleSpans []indexedSpan
	var discovered []KnownSecret
	dictCount := opts.Dictionary

	for order, r := range rules {
		if _, ok := enabled[r.key]; !ok {
			continue
		}
		_, wantReplace := replaceSet[r.key]
		if r.key == CategoryDictionary {
			if wantReplace && opts.CompiledDictionary != nil {
				report.runSpans(text, r.key, order, opts.CompiledDictionary.Spans, true, &candidates)
			} else if opts.CompiledDictionary != nil || dictCount != nil {
				var dictSpans func(string) []valueSpan
				if opts.CompiledDictionary != nil {
					dictSpans = opts.CompiledDictionary.Spans
				}
				_ = report.runDetectRuleCollect(text, r.key, dictCount, dictSpans, false, nil)
			}
			continue
		}
		if wantReplace && r.spans != nil {
			beforeLen := len(candidates)
			report.runSpans(text, r.key, order, r.spans, true, &candidates)
			if isSecretRuleCategory(r.key) {
				for _, cand := range candidates[beforeLen:] {
					secretRuleSpans = append(secretRuleSpans, cand)
					if r.key != CategoryPrivateKey && cand.replaceEnd-cand.replaceStart >= 8 {
						discovered = append(discovered, KnownSecret{
							Value:    text[cand.replaceStart:cand.replaceEnd],
							Category: r.key,
						})
					}
				}
			}
		} else if r.spans != nil || r.count != nil {
			matched := report.runDetectRuleCollect(text, r.key, r.count, r.spans, false, nil)
			if isSecretRuleCategory(r.key) {
				for _, sp := range matched {
					secretRuleSpans = append(secretRuleSpans, indexedSpan{valueSpan: sp, category: r.key})
					if r.key != CategoryPrivateKey && sp.replaceEnd-sp.replaceStart >= 8 {
						discovered = append(discovered, KnownSecret{
							Value:    text[sp.replaceStart:sp.replaceEnd],
							Category: r.key,
						})
					}
				}
			}
		}
		if r.key == CategoryEmail {
			if amb := CountAmbiguousEmails(text); amb > 0 {
				report.AmbiguousEmailCount += amb
			}
		}
	}
	effectiveKnown := MergeKnownSecrets(opts.KnownSecrets, discovered)
	if effectiveKnown != nil {
		report.runKnownSecretsInMask(text, effectiveKnown, enabled, replaceSet, secretRuleSpans, &candidates)
	}

	masked := text
	if len(candidates) > 0 {
		var replaced int
		masked, replaced = applyReplacements(text, candidates, opts.HMACKey, &report, seenMappings)
		report.Replaced = replaced
	}
	report.SevereHits = report.CountSevereHits()
	report.InspectionStatus = report.ComputeInspectionStatus()
	report.DiscoveredSecrets = discovered
	report.ElapsedMS = time.Since(started).Milliseconds()
	return masked, report
}

type indexedSpan struct {
	valueSpan
	order    int
	category string
}

func (r *Report) runDetectRuleCollect(text, key string, count func(string) int, find func(string) []valueSpan, previewReplace bool, hmacKey []byte) []valueSpan {
	defer r.recoverRule(key)
	if find == nil {
		if count == nil {
			return nil
		}
		if n := count(text); n > 0 {
			if r.Hits == nil {
				r.Hits = map[string]int{}
			}
			r.Hits[key] += n
		}
		return nil
	}
	spans := find(text)
	if len(spans) == 0 {
		return nil
	}
	var actionableSpans []valueSpan
	actionable := 0
	for _, sp := range spans {
		raw := spanRawText(text, sp)
		if raw == "" {
			continue
		}
		if sp.replaceStart >= 0 && sp.replaceStart < sp.replaceEnd && sp.replaceEnd <= len(text) {
			actionable++
			actionableSpans = append(actionableSpans, sp)
			placeholder := ""
			if previewReplace {
				placeholder = spanPlaceholder(text, sp, hmacKey)
			}
			r.addMatchItem(MatchItem{
				Category:    key,
				Preview:     formatMatchPreview(key, raw),
				Placeholder: placeholder,
				Action:      MatchActionDetected,
				Count:       1,
			})
		} else {
			r.addMatchItem(MatchItem{
				Category: key,
				Preview:  formatMatchPreview(key, raw),
				Action:   MatchActionSkippedCode,
				Count:    1,
			})
		}
	}
	if actionable > 0 {
		if r.Hits == nil {
			r.Hits = map[string]int{}
		}
		r.Hits[key] += actionable
	}
	return actionableSpans
}

func (r *Report) runSpans(text, key string, order int, find func(string) []valueSpan, collect bool, dst *[]indexedSpan) {
	defer r.recoverRule(key)
	spans := find(text)
	if len(spans) == 0 {
		return
	}
	actionable := 0
	for _, sp := range spans {
		if sp.replaceStart >= 0 && sp.replaceStart < sp.replaceEnd && sp.replaceEnd <= len(text) {
			actionable++
			if collect {
				*dst = append(*dst, indexedSpan{valueSpan: sp, order: order, category: key})
			}
		} else if collect {
			if raw := spanRawText(text, sp); raw != "" {
				r.addMatchItem(MatchItem{
					Category: key,
					Preview:  formatMatchPreview(key, raw),
					Action:   MatchActionSkippedCode,
					Count:    1,
				})
			}
		}
	}
	if actionable > 0 {
		if r.Hits == nil {
			r.Hits = map[string]int{}
		}
		r.Hits[key] += actionable
	}
}

func (r *Report) recoverRule(key string) {
	if recovered := recover(); recovered != nil {
		if r.Errors == nil {
			r.Errors = map[string]int{}
		}
		r.Errors[key]++
	}
}

func (r *Report) addMatchItem(item MatchItem) {
	addMatchItemToList(&r.Items, &r.ItemsTruncated, item)
}

func (r *Report) runKnownSecretsDetect(text string, matcher *KnownSecretsMatcher, enabled, replaceSet map[string]struct{}, hmacKey []byte, existing []indexedSpan) {
	defer r.recoverRule(CategorySecretKeyword)
	spans := filterKnownSecretSpans(text, matcher.MatchSpans(text), existing)
	for _, sp := range spans {
		if _, ok := enabled[sp.category]; !ok {
			continue
		}
		raw := text[sp.start:sp.end]
		placeholder := ""
		if _, previewReplace := replaceSet[sp.category]; previewReplace {
			placeholder = FormatPlaceholder(PlaceholderSecret, hmacKey, raw)
		}
		r.addMatchItem(MatchItem{
			Category:    sp.category,
			Preview:     formatMatchPreview(sp.category, raw),
			Placeholder: placeholder,
			Action:      MatchActionDetected,
			Count:       1,
		})
		if r.Hits == nil {
			r.Hits = map[string]int{}
		}
		r.Hits[sp.category]++
	}
}

func (r *Report) runKnownSecretsInMask(text string, matcher *KnownSecretsMatcher, enabled, replaceSet map[string]struct{}, existing []indexedSpan, dst *[]indexedSpan) {
	defer r.recoverRule(CategorySecretKeyword)
	spans := filterKnownSecretSpans(text, matcher.MatchSpans(text), existing)
	for _, sp := range spans {
		if _, ok := enabled[sp.category]; !ok {
			continue
		}
		if _, wantReplace := replaceSet[sp.category]; wantReplace {
			*dst = append(*dst, indexedSpan{
				valueSpan: valueSpan{
					replaceStart: sp.start,
					replaceEnd:   sp.end,
					prefix:       PlaceholderSecret,
				},
				order:    1,
				category: sp.category,
			})
		} else {
			raw := text[sp.start:sp.end]
			r.addMatchItem(MatchItem{
				Category: sp.category,
				Preview:  formatMatchPreview(sp.category, raw),
				Action:   MatchActionDetected,
				Count:    1,
			})
		}
		if r.Hits == nil {
			r.Hits = map[string]int{}
		}
		r.Hits[sp.category]++
	}
}

func filterKnownSecretSpans(text string, spans []knownSecretSpan, existing []indexedSpan) []knownSecretSpan {
	if len(spans) == 0 {
		return nil
	}
	var out []knownSecretSpan
	lastEnd := 0
	for _, sp := range spans {
		if sp.start < lastEnd || sp.start >= sp.end || sp.end > len(text) {
			continue
		}
		overlaps := false
		for _, ex := range existing {
			if sp.start < ex.replaceEnd && ex.replaceStart < sp.end {
				overlaps = true
				break
			}
		}
		if overlaps {
			continue
		}
		out = append(out, sp)
		lastEnd = sp.end
	}
	return out
}

func categoryPriority(category string) int {
	switch category {
	case CategorySecretPrefix, CategorySecretKeyword, CategoryPassword, CategoryPrivateKey, CategoryJWT, CategoryConnectionString:
		return 3
	case CategoryPrivateIP, CategoryEmail:
		return 1
	default:
		return 2
	}
}

func addMatchItemToList(items *[]MatchItem, truncated *bool, item MatchItem) {
	if item.Preview == "" || item.Count <= 0 {
		return
	}
	for i := range *items {
		existing := &(*items)[i]
		if existing.Category == item.Category &&
			existing.Preview == item.Preview &&
			existing.Placeholder == item.Placeholder &&
			existing.Action == item.Action {
			existing.Count += item.Count
			return
		}
	}
	if len(*items) >= maxReportItems {
		*truncated = true
		itemPrio := categoryPriority(item.Category)
		if itemPrio > 1 {
			evictIdx := -1
			lowestPrio := itemPrio
			for i := len(*items) - 1; i >= 0; i-- {
				p := categoryPriority((*items)[i].Category)
				if p < lowestPrio {
					lowestPrio = p
					evictIdx = i
					if p == 1 {
						break
					}
				}
			}
			if evictIdx >= 0 {
				*items = slices.Delete(*items, evictIdx, evictIdx+1)
				*items = append(*items, item)
			}
		}
		return
	}
	*items = append(*items, item)
}

func spanRawText(text string, sp valueSpan) string {
	if sp.rawStart >= 0 && sp.rawEnd > sp.rawStart && sp.rawEnd <= len(text) {
		return text[sp.rawStart:sp.rawEnd]
	}
	if sp.replaceStart >= 0 && sp.replaceEnd > sp.replaceStart && sp.replaceEnd <= len(text) {
		return text[sp.replaceStart:sp.replaceEnd]
	}
	return ""
}

func spanPlaceholder(text string, sp valueSpan, hmacKey []byte) string {
	if sp.customReplacement != "" {
		return sp.customReplacement
	}
	return FormatPlaceholder(sp.prefix, hmacKey, text[sp.replaceStart:sp.replaceEnd])
}

func applyReplacements(text string, candidates []indexedSpan, hmacKey []byte, report *Report, seenMappings map[string]string) (string, int) {
	slices.SortFunc(candidates, func(a, b indexedSpan) int {
		if a.replaceStart != b.replaceStart {
			return a.replaceStart - b.replaceStart
		}
		// Within the same rule (e.g. overlapping dictionary words), prefer the
		// longest match; across distinct rules at the same start (e.g. connection
		// string password vs email), respect rule priority order.
		if a.order != b.order {
			return a.order - b.order
		}
		return b.replaceEnd - a.replaceEnd
	})

	var out strings.Builder
	cursor := 0
	replaced := 0
	for _, item := range candidates {
		if item.replaceStart < cursor {
			continue
		}
		origVal := text[item.replaceStart:item.replaceEnd]
		placeholder := spanPlaceholder(text, item.valueSpan, hmacKey)
		if item.customReplacement == "" && report != nil {
			if prev, exists := seenMappings[placeholder]; exists && prev != origVal {
				if report.Errors == nil {
					report.Errors = map[string]int{}
				}
				report.Errors["placeholder_collision"]++
				continue
			}
			if !report.RecordMappingWithCategory(placeholder, origVal, item.category) {
				continue
			}
		}
		if replaced == 0 {
			out.Grow(len(text) + 32)
		}
		out.WriteString(text[cursor:item.replaceStart])
		out.WriteString(placeholder)
		if report != nil {
			if raw := spanRawText(text, item.valueSpan); raw != "" {
				report.addMatchItem(MatchItem{
					Category:    item.category,
					Preview:     formatMatchPreview(item.category, raw),
					Placeholder: placeholder,
					Action:      MatchActionReplaced,
					Count:       1,
				})
			}
		}
		cursor = item.replaceEnd
		if item.guardEnd > cursor && item.guardEnd <= len(text) {
			out.WriteString(text[cursor:item.guardEnd])
			cursor = item.guardEnd
		}
		replaced++
	}
	if replaced == 0 {
		return text, 0
	}
	out.WriteString(text[cursor:])
	return out.String(), replaced
}

func formatMatchPreview(_ string, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	return truncateRunes(raw, 512)
}

func truncateRunes(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes]) + "…"
}

func makeSet(items []string) map[string]struct{} {
	set := make(map[string]struct{}, len(items))
	for _, key := range items {
		set[key] = struct{}{}
	}
	return set
}
