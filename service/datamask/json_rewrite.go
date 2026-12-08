package datamask

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// ProtocolFormat identifies the incoming JSON request schema for structural
// text rewriting.
type ProtocolFormat string

const (
	ProtocolOpenAIChat      ProtocolFormat = "openai_chat"
	ProtocolOpenAIResponses ProtocolFormat = "openai_responses"
	ProtocolClaudeMessages  ProtocolFormat = "claude_messages"

	// DefaultMaxReplaceBodyBytes bounds total decoded text scanned/rewritten in
	// replace mode when callers explicitly leave Options.MaxBodyBytes == 0.
	DefaultMaxReplaceBodyBytes = 16 << 20

	// DefaultMaxInlineImageBodyBytes bounds the total serialized request body
	// when external http(s) image URLs are downloaded and materialized inline as
	// base64 raster payloads (accommodating real multi-screenshot Codex sessions
	// up to 32-40+ MiB while bounding memory allocation).
	DefaultMaxInlineImageBodyBytes = 64 << 20

	// UnlimitedBodyBytes disables artificial text-scan truncation in replace and
	// final-verify paths when the HTTP gateway has already bounded and buffered
	// the request body in memory (matching magpie's single-pass full scan).
	UnlimitedBodyBytes = -1

	// Match Go encoding/json's maxNestingDepth (10000) so valid JSON containers
	// in metadata or tool schemas cannot bypass structured scanning via depth>256.
	maxOuterJSONDepth    = 10000
	maxEmbeddedJSONDepth = 64
)

type bytePatch struct {
	start       int
	end         int
	replacement []byte
}

type jsonSpan struct {
	start int
	end   int
}

type jsonField struct {
	key      string
	valStart int
	valEnd   int
}

type VerifiedInlineImage struct {
	MIME   string
	Base64 string
}

type jsonRewriter struct {
	data                 []byte
	opts                 Options
	detectOnly           bool
	inlineVerifiedImages map[string]VerifiedInlineImage
	inlineEstimatedSize  int
	inlineBudgetExceeded bool
	maxBytes             int
	scannedBytes         int
	truncated            bool
	partial              bool
	hasUnscannedImage    bool
	ambiguousEmailCount  int
	externalImageURLs    []string
	patches              []bytePatch
	hits                 map[string]int
	errors               map[string]int
	items                []MatchItem
	itemsTruncated       bool
	mappings             map[string]string
	mappingCats          map[string]string
	seenMappings         map[string]string
	discovered           []KnownSecret
	discoveredSet        map[string]struct{}
	repCnt               int
}

// InlineVerifiedExternalImages rewrites protocol-whitelisted external http(s)
// image URLs in raw request JSON into verified inline base64 raster payloads
// (data:<mime>;base64,<b64> for OpenAI Chat/Responses, source.type=base64 for
// Claude Messages) so upstream providers receive the exact bytes already
// verified by this request and never re-fetch a mutable external URL.
func InlineVerifiedExternalImages(raw []byte, protocol ProtocolFormat, verified map[string]VerifiedInlineImage, maxBytes int) ([]byte, bool, bool) {
	if len(raw) == 0 || len(verified) == 0 {
		return raw, false, false
	}
	pos := skipWS(raw, 0)
	if pos >= len(raw) || raw[pos] != '{' {
		return raw, false, false
	}
	fields, end, ok := indexObjectFields(raw, pos)
	if !ok || skipWS(raw, end) != len(raw) {
		return raw, false, false
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxInlineImageBodyBytes
	}
	rw := &jsonRewriter{
		data:                 raw,
		detectOnly:           true,
		inlineVerifiedImages: verified,
		inlineEstimatedSize:  len(raw),
		maxBytes:             maxBytes,
	}
	if !rw.dispatchProtocol(protocol, fields) {
		return raw, false, false
	}
	if rw.inlineBudgetExceeded {
		return raw, false, true
	}
	if len(rw.patches) == 0 {
		return raw, false, false
	}
	out, dropped := applyBytePatches(raw, rw.patches)
	if dropped > 0 {
		return raw, false, false
	}
	if len(out) > maxBytes {
		return raw, false, true
	}
	return out, true, false
}

// InspectRequestJSON scans protocol-designated text fields in raw request JSON
// without modifying the payload, honouring opts.MaxBodyBytes across decoded
// text leaves (prioritizing the newest messages/items at the tail) and
// computing preview placeholders for opts.ReplaceCategories.
func InspectRequestJSON(raw []byte, protocol ProtocolFormat, opts Options) (Report, bool) {
	started := time.Now()
	if len(raw) == 0 {
		return Report{}, false
	}
	if len(opts.Categories) == 0 {
		return Report{}, true
	}
	pos := skipWS(raw, 0)
	if pos >= len(raw) || raw[pos] != '{' {
		return Report{}, false
	}
	fields, end, ok := indexObjectFields(raw, pos)
	if !ok || skipWS(raw, end) != len(raw) {
		return Report{}, false
	}
	limit := opts.MaxBodyBytes
	if limit <= 0 {
		limit = DefaultMaxBodyBytes
	}
	rw := &jsonRewriter{
		data:       raw,
		opts:       opts,
		detectOnly: true,
		maxBytes:   limit,
	}
	if !rw.dispatchProtocol(protocol, fields) {
		return Report{}, false
	}
	if !rw.truncated && len(rw.discovered) > 0 {
		opts2 := opts
		opts2.KnownSecrets = MergeKnownSecrets(opts.KnownSecrets, rw.discovered)
		rw2 := &jsonRewriter{
			data:       raw,
			opts:       opts2,
			detectOnly: true,
			maxBytes:   limit,
		}
		if rw2.dispatchProtocol(protocol, fields) {
			rw = rw2
		}
	}
	rep := Report{
		Hits:                rw.hits,
		Items:               rw.items,
		ItemsTruncated:      rw.itemsTruncated,
		Errors:              rw.errors,
		AmbiguousEmailCount: rw.ambiguousEmailCount,
		ElapsedMS:           time.Since(started).Milliseconds(),
		Truncated:           rw.truncated,
		Partial:             rw.partial,
		HasUnscannedImage:   rw.hasUnscannedImage,
		ExternalImageURLs:   rw.externalImageURLs,
	}
	rep.SevereHits = rep.CountSevereHits()
	rep.InspectionStatus = rep.ComputeInspectionStatus()
	return rep, true
}

// ResolveReplaceMaxBodyBytes returns the effective text-scan byte cap for
// replace mode and final outbound verification. When no explicit override is
// configured (<= 0 or the legacy detect-mode default of 2 MiB), replace mode
// scans the entire already-buffered request body without artificial 16 MiB
// truncation, relying on the HTTP gateway's request body limit.
func ResolveReplaceMaxBodyBytes(configured int) int {
	if configured <= 0 || configured == DefaultMaxBodyBytes {
		return UnlimitedBodyBytes
	}
	return configured
}

// RewriteRequestJSON scans protocol-designated text fields in raw request JSON,
// counts matches across opts.Categories, and replaces matches in
// opts.ReplaceCategories with deterministic placeholders while preserving
// byte-for-byte layout, key ordering, numeric types, and signed blocks
// (such as Claude thinking blocks and Responses reasoning items).
//
// If raw is not a valid JSON object, RewriteRequestJSON fails open and returns
// raw unchanged with an "invalid_json" error marker.
func RewriteRequestJSON(raw []byte, protocol ProtocolFormat, opts Options) ([]byte, Report) {
	started := time.Now()
	if len(raw) == 0 || len(opts.Categories) == 0 {
		return raw, Report{}
	}
	pos := skipWS(raw, 0)
	if pos >= len(raw) || raw[pos] != '{' {
		rep := Report{Errors: map[string]int{"invalid_json": 1}}
		rep.InspectionStatus = InspectionStatusInternalError
		return raw, rep
	}
	fields, end, ok := indexObjectFields(raw, pos)
	if !ok || skipWS(raw, end) != len(raw) {
		rep := Report{Errors: map[string]int{"invalid_json": 1}}
		rep.InspectionStatus = InspectionStatusInternalError
		return raw, rep
	}

	limit := opts.MaxBodyBytes
	if limit == 0 {
		limit = DefaultMaxReplaceBodyBytes
	} else if limit < 0 {
		limit = 0
	}
	rw := &jsonRewriter{
		data:     raw,
		opts:     opts,
		maxBytes: limit,
	}
	if !rw.dispatchProtocol(protocol, fields) {
		return raw, Report{}
	}
	if !rw.truncated && len(rw.discovered) > 0 {
		opts2 := opts
		opts2.KnownSecrets = MergeKnownSecrets(opts.KnownSecrets, rw.discovered)
		rw2 := &jsonRewriter{
			data:     raw,
			opts:     opts2,
			maxBytes: limit,
		}
		if rw2.dispatchProtocol(protocol, fields) {
			rw = rw2
		}
	}

	out := raw
	if len(rw.patches) > 0 {
		var dropped int
		out, dropped = applyBytePatches(raw, rw.patches)
		if dropped > 0 {
			rw.recordError("patch_conflict", dropped)
			if rw.repCnt >= dropped {
				rw.repCnt -= dropped
			}
		}
	}
	report := Report{
		Hits:                rw.hits,
		Replaced:            rw.repCnt,
		AmbiguousEmailCount: rw.ambiguousEmailCount,
		Items:               rw.items,
		ItemsTruncated:      rw.itemsTruncated,
		Errors:              rw.errors,
		ElapsedMS:           time.Since(started).Milliseconds(),
		Truncated:           rw.truncated,
		Partial:             rw.partial,
		HasUnscannedImage:   rw.hasUnscannedImage,
		ExternalImageURLs:   rw.externalImageURLs,
		Mappings:            rw.mappings,
		MappingCategories:   rw.mappingCats,
	}
	report.SevereHits = report.CountSevereHits()
	report.InspectionStatus = report.ComputeInspectionStatus()
	return out, report
}

func (rw *jsonRewriter) dispatchProtocol(protocol ProtocolFormat, fields []jsonField) bool {
	switch protocol {
	case ProtocolOpenAIChat:
		rw.walkOpenAIChatRoot(fields)
		return true
	case ProtocolOpenAIResponses:
		rw.walkOpenAIResponsesRoot(fields)
		return true
	case ProtocolClaudeMessages:
		rw.walkClaudeMessagesRoot(fields)
		return true
	default:
		return false
	}
}

func (rw *jsonRewriter) recordError(key string, n int) {
	if n <= 0 {
		return
	}
	if rw.errors == nil {
		rw.errors = map[string]int{}
	}
	rw.errors[key] += n
}

func (rw *jsonRewriter) noteDiscoveredSecret(val, category string) {
	if len(val) < 8 || !isSecretRuleCategory(category) || category == CategoryPrivateKey {
		return
	}
	if rw.discoveredSet == nil {
		rw.discoveredSet = make(map[string]struct{}, 4)
	}
	if _, exists := rw.discoveredSet[val]; exists {
		return
	}
	rw.discoveredSet[val] = struct{}{}
	item := KnownSecret{Value: strings.Clone(val), Category: category}
	rw.discovered = append(rw.discovered, item)
	rw.opts.KnownSecrets = MergeKnownSecrets(rw.opts.KnownSecrets, []KnownSecret{item})
}

func (rw *jsonRewriter) recordMappingWithCategory(placeholder, original, category string) bool {
	if original == "" || !isMaskPlaceholder(placeholder) {
		return false
	}
	if prev, exists := rw.seenMappings[placeholder]; exists && prev != original {
		rw.recordError("placeholder_collision", 1)
		return false
	}
	if rw.mappings == nil {
		rw.mappings = make(map[string]string, 4)
	}
	if prev, exists := rw.mappings[placeholder]; exists {
		if prev != original {
			rw.recordError("placeholder_collision", 1)
			return false
		}
		if category != "" {
			if rw.mappingCats == nil {
				rw.mappingCats = make(map[string]string, 4)
			}
			if _, has := rw.mappingCats[placeholder]; !has {
				rw.mappingCats[placeholder] = category
			}
		}
		return true
	}
	rw.mappings[placeholder] = original
	if category != "" {
		if rw.mappingCats == nil {
			rw.mappingCats = make(map[string]string, 4)
		}
		rw.mappingCats[placeholder] = category
	}
	rw.noteDiscoveredSecret(original, category)
	return true
}

func (rw *jsonRewriter) effectiveSeenMappings() map[string]string {
	if len(rw.seenMappings) == 0 {
		return rw.mappings
	}
	if len(rw.mappings) == 0 {
		return rw.seenMappings
	}
	merged := make(map[string]string, len(rw.seenMappings)+len(rw.mappings))
	for k, v := range rw.seenMappings {
		merged[k] = v
	}
	for k, v := range rw.mappings {
		merged[k] = v
	}
	return merged
}

func (rw *jsonRewriter) walkOpenAIChatRoot(fields []jsonField) {
	// Walk newest conversation messages first so MaxBodyBytes always covers the
	// latest user turn and tool outputs before older history.
	for i := len(fields) - 1; i >= 0; i-- {
		f := fields[i]
		if f.key == "messages" {
			rw.walkArrayElementsTailFirst(f.valStart, f.valEnd, rw.walkOpenAIChatMessage)
		}
	}
	for _, f := range fields {
		switch f.key {
		case "prompt", "instruction", "prefix", "suffix", "input":
			rw.walkStringOrStringArray(f.valStart, f.valEnd, false)
		case "function_call":
			rw.walkObjectCallArgs(f.valStart, f.valEnd)
		case "tools":
			rw.walkArrayElements(f.valStart, f.valEnd, rw.walkOpenAIToolDef)
		case "metadata", "client_metadata", "user":
			if rw.data[f.valStart] == '{' || rw.data[f.valStart] == '[' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			} else if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, false)
			}
		}
	}
}

func (rw *jsonRewriter) walkOpenAIChatMessage(start, end int) {
	fields, _, ok := indexObjectFields(rw.data, start)
	if !ok {
		return
	}
	role := getFieldString(rw.data, fields, "role")
	isToolOutput := role == "tool" || role == "function"
	for _, f := range fields {
		switch f.key {
		case "role", "name", "tool_call_id", "id", "type", "status", "index":
			continue
		case "content":
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, isToolOutput)
			} else if rw.data[f.valStart] == '[' {
				rw.walkArrayElements(f.valStart, f.valEnd, rw.walkOpenAIChatContentPart)
			} else if rw.data[f.valStart] == '{' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		case "reasoning", "reasoning_content", "refusal":
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, isToolOutput)
			} else if rw.data[f.valStart] == '{' || rw.data[f.valStart] == '[' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		case "tool_calls":
			rw.walkArrayElements(f.valStart, f.valEnd, func(s, e int) {
				tcFields, _, tcOK := indexObjectFields(rw.data, s)
				if !tcOK {
					return
				}
				for _, tf := range tcFields {
					switch tf.key {
					case "id", "type", "index", "name":
						continue
					case "function":
						rw.walkObjectCallArgs(tf.valStart, tf.valEnd)
					default:
						if rw.data[tf.valStart] == '"' {
							rw.inspectStringToken(tf.valStart, tf.valEnd, true)
						} else if rw.data[tf.valStart] == '{' || rw.data[tf.valStart] == '[' {
							rw.walkGenericSubtree(tf.valStart, tf.valEnd)
						}
					}
				}
			})
		case "function_call":
			rw.walkObjectCallArgs(f.valStart, f.valEnd)
		default:
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, true)
			} else if rw.data[f.valStart] == '{' || rw.data[f.valStart] == '[' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		}
	}
}

func (rw *jsonRewriter) walkOpenAIChatContentPart(start, end int) {
	if rw.data[start] == '"' {
		rw.inspectStringToken(start, end, false)
		return
	}
	fields, _, ok := indexObjectFields(rw.data, start)
	if !ok {
		rw.partial = true
		return
	}
	partType := getFieldString(rw.data, fields, "type")
	switch partType {
	case "thinking":
		// Only leave cryptographically signed thinking blocks untouched;
		// unsigned thinking blocks (missing or empty signature) are scanned so
		// Pass 1 matches final outbound verification.
		if getFieldString(rw.data, fields, "signature") != "" {
			return
		}
		for _, f := range fields {
			if f.key == "type" || f.key == "signature" {
				continue
			}
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, false)
			} else if rw.data[f.valStart] == '{' || rw.data[f.valStart] == '[' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		}
		return
	case "redacted_thinking":
		// Signed thinking blocks must remain byte-for-byte untouched.
		return
	case "image_url":
		rw.walkOpenAIChatImagePart(fields)
		return
	case "input_image", "image":
		if _, hasSource := findField(fields, "source"); hasSource {
			rw.walkClaudeImageBlock(fields)
		} else {
			rw.walkOpenAIResponsesImageObject(fields)
		}
		return
	case "input_audio", "audio", "audio_url", "input_file", "file", "video_url", "input_video":
		rw.partial = true
		return
	case "text", "refusal", "input_text", "output_text":
		for _, f := range fields {
			if f.key == "type" {
				continue
			}
			if (f.key == "text" || f.key == "refusal") && rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, false)
			} else if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, true)
			} else if rw.data[f.valStart] == '{' || rw.data[f.valStart] == '[' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		}
	default:
		for _, f := range fields {
			if f.key == "type" {
				continue
			}
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, true)
			} else if rw.data[f.valStart] == '{' || rw.data[f.valStart] == '[' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		}
	}
}

func isHTTPURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

func isSafeImageDetail(s string) bool {
	switch s {
	case "auto", "low", "high", "original":
		return true
	default:
		return false
	}
}

func (rw *jsonRewriter) inspectImageURLValue(valStart, valEnd int) bool {
	if rw.data[valStart] != '"' {
		rw.partial = true
		return false
	}
	decoded, ok := decodeJSONString(rw.data[valStart:valEnd])
	if !ok || len(decoded) == 0 {
		rw.partial = true
		return false
	}
	if _, verified := VerifyRasterDataURL(decoded); verified {
		rw.hasUnscannedImage = true
		return true
	}
	if isHTTPURL(decoded) {
		if rw.inlineVerifiedImages != nil {
			if rw.inlineBudgetExceeded {
				return true
			}
			if img, ok := rw.inlineVerifiedImages[decoded]; ok && img.MIME != "" && img.Base64 != "" {
				// Enforce the byte budget BEFORE allocating the replacement string/bytes.
				estReplLen := 2 + len("data:") + len(img.MIME) + len(";base64,") + len(img.Base64)
				nextEst := rw.inlineEstimatedSize + estReplLen - (valEnd - valStart)
				if nextEst > rw.maxBytes {
					rw.inlineBudgetExceeded = true
					return true
				}
				dataURL := "data:" + img.MIME + ";base64," + img.Base64
				encoded := encodeJSONString(dataURL)
				actualNext := rw.inlineEstimatedSize + len(encoded) - (valEnd - valStart)
				if actualNext > rw.maxBytes {
					rw.inlineBudgetExceeded = true
					return true
				}
				rw.inlineEstimatedSize = actualNext
				rw.patches = append(rw.patches, bytePatch{
					start:       valStart,
					end:         valEnd,
					replacement: encoded,
				})
				rw.hasUnscannedImage = true
				return true
			}
		}
		rw.externalImageURLs = append(rw.externalImageURLs, decoded)
		rw.inspectStringToken(valStart, valEnd, false)
		return true
	}
	// Fake/spoofed image data URL, SVG, non-raster bytes, or non-URL string.
	rw.partial = true
	return false
}

func (rw *jsonRewriter) walkOpenAIChatImagePart(fields []jsonField) {
	foundURL := false
	for _, f := range fields {
		switch f.key {
		case "type":
			continue
		case "image_url":
			if rw.data[f.valStart] == '"' {
				foundURL = true
				rw.inspectImageURLValue(f.valStart, f.valEnd)
			} else if rw.data[f.valStart] == '{' {
				imgFields, _, ok := indexObjectFields(rw.data, f.valStart)
				if !ok || hasDuplicateObjectKey(imgFields) {
					rw.partial = true
					continue
				}
				for _, inf := range imgFields {
					switch inf.key {
					case "url":
						foundURL = true
						rw.inspectImageURLValue(inf.valStart, inf.valEnd)
					case "detail":
						if rw.data[inf.valStart] == '"' {
							if v, ok := decodeJSONString(rw.data[inf.valStart:inf.valEnd]); ok && isSafeImageDetail(v) {
								continue
							}
						}
						rw.walkGenericSubtree(inf.valStart, inf.valEnd)
					default:
						rw.walkGenericSubtree(inf.valStart, inf.valEnd)
					}
				}
			} else {
				rw.partial = true
			}
		default:
			// Inspect any unexpected extra fields inside an image_url object.
			rw.walkGenericSubtree(f.valStart, f.valEnd)
		}
	}
	if !foundURL {
		rw.partial = true
	}
}

func (rw *jsonRewriter) walkOpenAIResponsesImageObject(fields []jsonField) {
	foundURL := false
	for _, f := range fields {
		switch f.key {
		case "type", "status", "role":
			if rw.data[f.valStart] == '"' {
				if v, ok := decodeJSONString(rw.data[f.valStart:f.valEnd]); ok && isAllowedProtocolEnumField(finalScopeInputItemObject, f.key, v) {
					continue
				}
			}
			rw.walkGenericSubtree(f.valStart, f.valEnd)
		case "detail":
			if rw.data[f.valStart] == '"' {
				if v, ok := decodeJSONString(rw.data[f.valStart:f.valEnd]); ok && isSafeImageDetail(v) {
					continue
				}
			}
			rw.walkGenericSubtree(f.valStart, f.valEnd)
		case "image_url":
			foundURL = true
			rw.inspectImageURLValue(f.valStart, f.valEnd)
		case "file_id":
			// Opaque file references cannot be locally proven to be raster images.
			rw.partial = true
		default:
			rw.walkGenericSubtree(f.valStart, f.valEnd)
		}
	}
	if !foundURL {
		rw.partial = true
	}
}

func (rw *jsonRewriter) walkClaudeImageBlock(fields []jsonField) {
	foundSource := false
	for _, f := range fields {
		switch f.key {
		case "type":
			continue
		case "cache_control":
			if rw.data[f.valStart] == '{' {
				ccFields, _, ok := indexObjectFields(rw.data, f.valStart)
				if !ok {
					rw.partial = true
					continue
				}
				for _, ccf := range ccFields {
					if ccf.key == "type" && rw.data[ccf.valStart] == '"' {
						if v, ok := decodeJSONString(rw.data[ccf.valStart:ccf.valEnd]); ok && v == "ephemeral" {
							continue
						}
					}
					rw.walkGenericSubtree(ccf.valStart, ccf.valEnd)
				}
			} else {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		case "source":
			foundSource = true
			if rw.data[f.valStart] != '{' {
				rw.partial = true
				continue
			}
			srcFields, _, ok := indexObjectFields(rw.data, f.valStart)
			if !ok || hasDuplicateObjectKey(srcFields) {
				rw.partial = true
				continue
			}
			srcType := getFieldString(rw.data, srcFields, "type")
			switch srcType {
			case "base64":
				mediaType := getFieldString(rw.data, srcFields, "media_type")
				dataField, hasData := findField(srcFields, "data")
				if !hasData || rw.data[dataField.valStart] != '"' {
					rw.partial = true
				} else if decoded, decOK := decodeJSONString(rw.data[dataField.valStart:dataField.valEnd]); decOK {
					if _, verified := VerifyRasterBase64(mediaType, decoded); verified {
						rw.hasUnscannedImage = true
					} else {
						rw.partial = true
					}
				} else {
					rw.partial = true
				}
				for _, sf := range srcFields {
					switch sf.key {
					case "type", "media_type", "data":
						continue
					default:
						rw.walkGenericSubtree(sf.valStart, sf.valEnd)
					}
				}
			case "url":
				urlField, hasURL := findField(srcFields, "url")
				if !hasURL || rw.data[urlField.valStart] != '"' {
					rw.partial = true
				} else if decoded, decOK := decodeJSONString(rw.data[urlField.valStart:urlField.valEnd]); decOK && isHTTPURL(decoded) {
					if rw.inlineVerifiedImages != nil {
						if rw.inlineBudgetExceeded {
							continue
						}
						if img, ok := rw.inlineVerifiedImages[decoded]; ok && img.MIME != "" && img.Base64 != "" {
							// Enforce the byte budget BEFORE allocating the base64 source object.
							estReplLen := len(`{"type":"base64","media_type":"`) + len(img.MIME) + len(`","data":"`) + len(img.Base64) + len(`"}`)
							nextEst := rw.inlineEstimatedSize + estReplLen - (f.valEnd - f.valStart)
							if nextEst > rw.maxBytes {
								rw.inlineBudgetExceeded = true
								continue
							}
							var b bytes.Buffer
							b.Grow(estReplLen)
							b.WriteString(`{"type":"base64","media_type":`)
							b.Write(encodeJSONString(img.MIME))
							b.WriteString(`,"data":`)
							b.Write(encodeJSONString(img.Base64))
							b.WriteByte('}')
							repl := b.Bytes()
							actualNext := rw.inlineEstimatedSize + len(repl) - (f.valEnd - f.valStart)
							if actualNext > rw.maxBytes {
								rw.inlineBudgetExceeded = true
								continue
							}
							rw.inlineEstimatedSize = actualNext
							rw.patches = append(rw.patches, bytePatch{
								start:       f.valStart,
								end:         f.valEnd,
								replacement: repl,
							})
							rw.hasUnscannedImage = true
							continue
						}
					}
					rw.externalImageURLs = append(rw.externalImageURLs, decoded)
					rw.inspectStringToken(urlField.valStart, urlField.valEnd, false)
				} else {
					rw.partial = true
				}
				for _, sf := range srcFields {
					switch sf.key {
					case "type", "url":
						continue
					default:
						rw.walkGenericSubtree(sf.valStart, sf.valEnd)
					}
				}
			default:
				rw.partial = true
			}
		default:
			rw.walkGenericSubtree(f.valStart, f.valEnd)
		}
	}
	if !foundSource {
		rw.partial = true
	}
}

func (rw *jsonRewriter) walkObjectCallArgs(start, end int) {
	fields, _, ok := indexObjectFields(rw.data, start)
	if !ok {
		return
	}
	for _, f := range fields {
		switch f.key {
		case "name", "type", "id":
			continue
		case "arguments":
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, true)
			} else if rw.data[f.valStart] == '{' || rw.data[f.valStart] == '[' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		default:
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, true)
			} else if rw.data[f.valStart] == '{' || rw.data[f.valStart] == '[' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		}
	}
}

func (rw *jsonRewriter) walkOpenAIToolDef(start, end int) {
	fields, _, ok := indexObjectFields(rw.data, start)
	if !ok {
		return
	}
	for _, f := range fields {
		switch f.key {
		case "description":
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, false)
			}
		case "parameters":
			rw.walkToolJSONSchema(f.valStart, f.valEnd, 0)
		case "function":
			fnFields, _, fnOK := indexObjectFields(rw.data, f.valStart)
			if !fnOK {
				continue
			}
			for _, fnField := range fnFields {
				switch fnField.key {
				case "description":
					if rw.data[fnField.valStart] == '"' {
						rw.inspectStringToken(fnField.valStart, fnField.valEnd, false)
					}
				case "parameters":
					rw.walkToolJSONSchema(fnField.valStart, fnField.valEnd, 0)
				}
			}
		}
	}
}

func (rw *jsonRewriter) walkToolJSONSchema(start, end, depth int) {
	if depth > maxEmbeddedJSONDepth || start >= end || rw.data[start] != '{' {
		return
	}
	fields, _, ok := indexObjectFields(rw.data, start)
	if !ok {
		return
	}
	for _, f := range fields {
		switch f.key {
		case "description":
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, false)
			}
		case "default", "examples", "example", "enum", "const":
			rw.walkGenericSubtree(f.valStart, f.valEnd)
		case "properties", "$defs", "definitions", "patternProperties":
			if rw.data[f.valStart] == '{' {
				propFields, _, pOK := indexObjectFields(rw.data, f.valStart)
				if pOK {
					for _, pf := range propFields {
						rw.walkToolJSONSchema(pf.valStart, pf.valEnd, depth+1)
					}
				}
			}
		case "items", "additionalProperties":
			if rw.data[f.valStart] == '{' {
				rw.walkToolJSONSchema(f.valStart, f.valEnd, depth+1)
			}
		case "anyOf", "oneOf", "allOf", "prefixItems":
			if rw.data[f.valStart] == '[' {
				rw.walkArrayElements(f.valStart, f.valEnd, func(s, e int) {
					rw.walkToolJSONSchema(s, e, depth+1)
				})
			}
		}
	}
}

func (rw *jsonRewriter) walkOpenAIResponsesRoot(fields []jsonField) {
	for i := len(fields) - 1; i >= 0; i-- {
		f := fields[i]
		if f.key == "input" {
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, false)
			} else if rw.data[f.valStart] == '[' {
				rw.walkArrayElementsTailFirst(f.valStart, f.valEnd, rw.walkOpenAIResponsesItem)
			}
		}
	}
	for _, f := range fields {
		switch f.key {
		case "instructions":
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, false)
			} else if rw.data[f.valStart] == '[' {
				rw.walkArrayElements(f.valStart, f.valEnd, rw.walkOpenAIResponsesItem)
			}
		case "tools":
			rw.walkArrayElements(f.valStart, f.valEnd, rw.walkOpenAIToolDef)
		case "metadata", "client_metadata", "prompt":
			if rw.data[f.valStart] == '{' || rw.data[f.valStart] == '[' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			} else if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, false)
			}
		}
	}
}

func (rw *jsonRewriter) walkOpenAIResponsesItem(start, end int) {
	if rw.data[start] == '"' {
		rw.inspectStringToken(start, end, false)
		return
	}
	fields, _, ok := indexObjectFields(rw.data, start)
	if !ok {
		return
	}
	itemType := getFieldString(rw.data, fields, "type")
	switch itemType {
	case "reasoning", "compaction":
		// Signed/encrypted reasoning or compaction blocks must remain byte-for-byte
		// untouched; unsealed items (empty/missing encrypted_content) are scanned.
		if getFieldString(rw.data, fields, "encrypted_content") != "" {
			return
		}
	case "input_image", "image":
		rw.walkOpenAIResponsesImageObject(fields)
		return
	case "input_file", "input_audio", "file", "audio":
		rw.partial = true
		return
	}

	// Whitelist-skip signed/media items above and inspect structured tool/shell/
	// patch/MCP/message/search fields across standard, newer, and unknown item types.
	for _, f := range fields {
		switch f.key {
		case "id", "call_id", "item_id", "type", "role", "status", "name", "encrypted_content":
			continue
		case "text", "refusal":
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, false)
			}
		case "content":
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, false)
			} else if rw.data[f.valStart] == '[' {
				rw.walkArrayElements(f.valStart, f.valEnd, rw.walkOpenAIResponsesContentPart)
			} else if rw.data[f.valStart] == '{' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		case "output":
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, true)
			} else if rw.data[f.valStart] == '[' {
				rw.walkArrayElements(f.valStart, f.valEnd, rw.walkOpenAIResponsesContentPart)
			} else if rw.data[f.valStart] == '{' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		default:
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, true)
			} else if rw.data[f.valStart] == '{' || rw.data[f.valStart] == '[' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		}
	}
}

func (rw *jsonRewriter) walkOpenAIResponsesContentPart(start, end int) {
	if rw.data[start] == '"' {
		rw.inspectStringToken(start, end, true)
		return
	}
	fields, _, ok := indexObjectFields(rw.data, start)
	if !ok {
		return
	}
	switch getFieldString(rw.data, fields, "type") {
	case "input_image", "image":
		rw.walkOpenAIResponsesImageObject(fields)
	case "image_url":
		rw.walkOpenAIChatImagePart(fields)
	case "input_file", "input_audio", "file", "audio":
		rw.partial = true
	case "input_text", "output_text", "text", "refusal", "reasoning_text", "summary_text":
		for _, f := range fields {
			if f.key == "type" {
				continue
			}
			if (f.key == "text" || f.key == "refusal") && rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, false)
			} else if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, true)
			} else if rw.data[f.valStart] == '{' || rw.data[f.valStart] == '[' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		}
	default:
		for _, f := range fields {
			if f.key == "type" {
				continue
			}
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, true)
			} else if rw.data[f.valStart] == '{' || rw.data[f.valStart] == '[' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		}
	}
}

func (rw *jsonRewriter) walkClaudeMessagesRoot(fields []jsonField) {
	for i := len(fields) - 1; i >= 0; i-- {
		f := fields[i]
		if f.key == "messages" {
			rw.walkArrayElementsTailFirst(f.valStart, f.valEnd, rw.walkClaudeMessage)
		}
	}
	for _, f := range fields {
		switch f.key {
		case "system":
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, false)
			} else if rw.data[f.valStart] == '[' {
				rw.walkArrayElements(f.valStart, f.valEnd, rw.walkClaudeContentBlock)
			}
		case "tools":
			rw.walkArrayElements(f.valStart, f.valEnd, func(s, e int) {
				tf, _, ok := indexObjectFields(rw.data, s)
				if !ok {
					return
				}
				for _, field := range tf {
					switch field.key {
					case "description":
						if rw.data[field.valStart] == '"' {
							rw.inspectStringToken(field.valStart, field.valEnd, false)
						}
					case "input_schema":
						rw.walkToolJSONSchema(field.valStart, field.valEnd, 0)
					}
				}
			})
		case "metadata":
			if rw.data[f.valStart] == '{' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		}
	}
}

func (rw *jsonRewriter) walkClaudeMessage(start, end int) {
	fields, _, ok := indexObjectFields(rw.data, start)
	if !ok {
		return
	}
	for _, cf := range fields {
		switch cf.key {
		case "role", "id", "type", "name", "status":
			continue
		case "content":
			if rw.data[cf.valStart] == '"' {
				rw.inspectStringToken(cf.valStart, cf.valEnd, false)
			} else if rw.data[cf.valStart] == '[' {
				rw.walkArrayElements(cf.valStart, cf.valEnd, rw.walkClaudeContentBlock)
			} else if rw.data[cf.valStart] == '{' {
				rw.walkGenericSubtree(cf.valStart, cf.valEnd)
			}
		default:
			if rw.data[cf.valStart] == '"' {
				rw.inspectStringToken(cf.valStart, cf.valEnd, true)
			} else if rw.data[cf.valStart] == '{' || rw.data[cf.valStart] == '[' {
				rw.walkGenericSubtree(cf.valStart, cf.valEnd)
			}
		}
	}
}

func (rw *jsonRewriter) walkClaudeContentBlock(start, end int) {
	fields, _, ok := indexObjectFields(rw.data, start)
	if !ok {
		return
	}
	switch getFieldString(rw.data, fields, "type") {
	case "thinking":
		// Only leave cryptographically signed thinking blocks untouched;
		// unsigned thinking blocks (missing or empty signature, e.g. non-Anthropic
		// thinking models) are scanned so Pass 1 matches final outbound verification.
		if getFieldString(rw.data, fields, "signature") != "" {
			return
		}
		for _, f := range fields {
			if f.key == "type" || f.key == "signature" {
				continue
			}
			if rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, false)
			} else if rw.data[f.valStart] == '{' || rw.data[f.valStart] == '[' {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		}
		return
	case "redacted_thinking":
		// Signed thinking blocks must never be modified.
		return
	case "image":
		rw.walkClaudeImageBlock(fields)
		return
	case "document":
		srcField, found := findField(fields, "source")
		if !found || rw.data[srcField.valStart] != '{' {
			rw.partial = true
			return
		}
		srcFields, _, srcOK := indexObjectFields(rw.data, srcField.valStart)
		if !srcOK || getFieldString(rw.data, srcFields, "type") != "text" {
			rw.partial = true
			return
		}
		for _, sf := range srcFields {
			if sf.key == "data" && rw.data[sf.valStart] == '"' {
				rw.inspectStringToken(sf.valStart, sf.valEnd, false)
			}
		}
	case "text":
		for _, f := range fields {
			if f.key == "text" && rw.data[f.valStart] == '"' {
				rw.inspectStringToken(f.valStart, f.valEnd, false)
			}
		}
	case "tool_use", "server_tool_use", "mcp_tool_use":
		for _, f := range fields {
			if f.key == "input" {
				rw.walkGenericSubtree(f.valStart, f.valEnd)
			}
		}
	case "tool_result", "mcp_tool_result", "web_search_tool_result":
		for _, cf := range fields {
			if cf.key != "content" {
				continue
			}
			if rw.data[cf.valStart] == '"' {
				rw.inspectStringToken(cf.valStart, cf.valEnd, true)
			} else if rw.data[cf.valStart] == '[' {
				rw.walkArrayElements(cf.valStart, cf.valEnd, rw.walkClaudeContentBlock)
			} else if rw.data[cf.valStart] == '{' {
				rw.walkGenericSubtree(cf.valStart, cf.valEnd)
			}
		}
	default:
		// Inspect non-structural fields on newer content blocks such as search_result.
		for _, f := range fields {
			switch f.key {
			case "id", "tool_use_id", "type", "name", "signature":
				continue
			default:
				if rw.data[f.valStart] == '"' {
					rw.inspectStringToken(f.valStart, f.valEnd, true)
				} else if rw.data[f.valStart] == '{' || rw.data[f.valStart] == '[' {
					rw.walkGenericSubtree(f.valStart, f.valEnd)
				}
			}
		}
	}
}

func (rw *jsonRewriter) walkStringOrStringArray(start, end int, parseNestedJSON bool) {
	if rw.data[start] == '"' {
		rw.inspectStringToken(start, end, parseNestedJSON)
	} else if rw.data[start] == '[' {
		rw.walkArrayElements(start, end, func(s, e int) {
			if rw.data[s] == '"' {
				rw.inspectStringToken(s, e, parseNestedJSON)
			}
		})
	}
}

func (rw *jsonRewriter) walkGenericSubtree(start, end int) {
	if _, ok := rw.parseAndWalkGeneric(start, end, 0); !ok {
		rw.partial = true
	}
}

// walkValidatedDeepJSONValues scans string and 11-19 digit numeric values
// linearly across a pre-validated RFC 8259 JSON span without recursion when
// container nesting exceeds maxEmbeddedJSONDepth.
func (rw *jsonRewriter) walkValidatedDeepJSONValues(start, end int) {
	lastKey := ""
	for i := start; i < end; {
		b := rw.data[i]
		if b == '"' {
			strEnd, ok := scanStringEnd(rw.data, i)
			if !ok || strEnd > end {
				return
			}
			after := skipWS(rw.data, strEnd)
			if after < end && rw.data[after] == ':' {
				if k, decOK := decodeJSONString(rw.data[i:strEnd]); decOK {
					lastKey = k
				} else {
					lastKey = ""
				}
				i = after + 1
				continue
			}
			if lastKey != "" && hasSecretKeywordSuffix(lastKey) {
				if !rw.inspectKeyedSecretString(lastKey, i, strEnd) {
					rw.inspectStringToken(i, strEnd, false)
				}
			} else {
				rw.inspectStringToken(i, strEnd, false)
			}
			lastKey = ""
			i = strEnd
			continue
		}
		if b == ',' || b == '{' || b == '[' || b == '}' || b == ']' {
			lastKey = ""
			i++
			continue
		}
		if b == '-' || isASCIIDigit(b) {
			numEnd, ok := scanNumberEnd(rw.data, i)
			if !ok || numEnd > end {
				return
			}
			length := numEnd - i
			if length >= 11 && length <= 19 && allASCIIDigitsBytes(rw.data[i:numEnd]) {
				rawNum := string(rw.data[i:numEnd])
				if slice, within := rw.consumeBudgetSlice(rawNum); within && len(slice) == length {
					subOpts := rw.opts
					subOpts.MaxBodyBytes = len(slice) + 1
					rw.mergeReport(Inspect(slice, subOpts))
				}
			}
			lastKey = ""
			i = numEnd
			continue
		}
		i++
	}
}

// parseAndWalkGeneric traverses a JSON subtree in a SINGLE O(N) forward pass
// with bounded depth (maxEmbeddedJSONDepth), avoiding repeated skipJSONValue
// rescans and stack-overflow recursion on adversarial nested payloads.
func (rw *jsonRewriter) parseAndWalkGeneric(pos, limit, depth int) (int, bool) {
	if pos >= limit {
		return 0, false
	}
	if depth > maxEmbeddedJSONDepth {
		valEnd, ok := skipJSONValue(rw.data[:limit], pos)
		if !ok {
			rw.partial = true
			return 0, false
		}
		rw.walkValidatedDeepJSONValues(pos, valEnd)
		return valEnd, true
	}
	switch rw.data[pos] {
	case '"':
		strEnd, ok := scanStringEnd(rw.data, pos)
		if !ok || strEnd > limit {
			return 0, false
		}
		rw.inspectStringToken(pos, strEnd, false)
		return strEnd, true

	case '{':
		cur := skipWS(rw.data, pos+1)
		if cur < limit && rw.data[cur] == '}' {
			return cur + 1, true
		}
		for cur < limit {
			if rw.data[cur] != '"' {
				return 0, false
			}
			keyEnd, ok := scanStringEnd(rw.data, cur)
			if !ok || keyEnd > limit {
				return 0, false
			}
			keyName, ok := decodeJSONString(rw.data[cur:keyEnd])
			if !ok {
				return 0, false
			}
			cur = skipWS(rw.data, keyEnd)
			if cur >= limit || rw.data[cur] != ':' {
				return 0, false
			}
			valStart := skipWS(rw.data, cur+1)
			if valStart >= limit {
				return 0, false
			}
			if rw.data[valStart] == '"' && hasSecretKeywordSuffix(keyName) {
				strEnd, strOK := scanStringEnd(rw.data, valStart)
				if !strOK || strEnd > limit {
					return 0, false
				}
				if !rw.inspectKeyedSecretString(keyName, valStart, strEnd) {
					rw.inspectStringToken(valStart, strEnd, false)
				}
				cur = skipWS(rw.data, strEnd)
			} else {
				valEnd, valOK := rw.parseAndWalkGeneric(valStart, limit, depth+1)
				if !valOK {
					return 0, false
				}
				cur = skipWS(rw.data, valEnd)
			}
			if cur < limit && rw.data[cur] == ',' {
				cur = skipWS(rw.data, cur+1)
				continue
			}
			if cur < limit && rw.data[cur] == '}' {
				return cur + 1, true
			}
			return 0, false
		}
		return 0, false

	case '[':
		cur := skipWS(rw.data, pos+1)
		if cur < limit && rw.data[cur] == ']' {
			return cur + 1, true
		}
		for cur < limit {
			valEnd, ok := rw.parseAndWalkGeneric(cur, limit, depth+1)
			if !ok {
				return 0, false
			}
			cur = skipWS(rw.data, valEnd)
			if cur < limit && rw.data[cur] == ',' {
				cur = skipWS(rw.data, cur+1)
				continue
			}
			if cur < limit && rw.data[cur] == ']' {
				return cur + 1, true
			}
			return 0, false
		}
		return 0, false

	case 't':
		if pos+4 <= limit && string(rw.data[pos:pos+4]) == "true" {
			return pos + 4, true
		}
		return 0, false
	case 'f':
		if pos+5 <= limit && string(rw.data[pos:pos+5]) == "false" {
			return pos + 5, true
		}
		return 0, false
	case 'n':
		if pos+4 <= limit && string(rw.data[pos:pos+4]) == "null" {
			return pos + 4, true
		}
		return 0, false
	default:
		numEnd, ok := scanNumberEnd(rw.data, pos)
		if !ok || numEnd > limit {
			return 0, false
		}
		// Inspect bare 11-19 digit positive integers in detect-only fashion so
		// numeric IDs/phones are reported without mutating JSON number types into
		// strings (which would violate strict integer tool schemas) and without
		// matching fractional decimals such as 0.13812345678.
		length := numEnd - pos
		if length >= 11 && length <= 19 && allASCIIDigitsBytes(rw.data[pos:numEnd]) {
			rawNum := string(rw.data[pos:numEnd])
			slice, within := rw.consumeBudgetSlice(rawNum)
			if within && len(slice) == length {
				subOpts := rw.opts
				subOpts.MaxBodyBytes = len(slice) + 1
				rw.mergeReport(Inspect(slice, subOpts))
			}
		}
		return numEnd, true
	}
}

func allASCIIDigitsBytes(b []byte) bool {
	for i := range b {
		if !isASCIIDigit(b[i]) {
			return false
		}
	}
	return len(b) > 0
}

func (rw *jsonRewriter) consumeBudgetSlice(s string) (string, bool) {
	if rw.maxBytes <= 0 {
		return s, true
	}
	remaining := rw.maxBytes - rw.scannedBytes
	if remaining <= 0 {
		rw.truncated = true
		return "", false
	}
	if len(s) > remaining {
		cut := remaining
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		rw.scannedBytes = rw.maxBytes
		rw.truncated = true
		if cut == 0 {
			return "", false
		}
		return s[:cut], true
	}
	rw.scannedBytes += len(s)
	return s, true
}

func (rw *jsonRewriter) inspectStringToken(start, end int, allowEmbeddedJSON bool) {
	if rw.maxBytes > 0 && rw.scannedBytes >= rw.maxBytes {
		rw.truncated = true
		return
	}
	decoded, ok := decodeJSONString(rw.data[start:end])
	if !ok {
		rw.partial = true
		return
	}
	if len(decoded) == 0 {
		return
	}
	if isMediaDataURL(decoded) {
		rw.partial = true
		return
	}
	if allowEmbeddedJSON && (rw.maxBytes <= 0 || len(decoded) <= rw.maxBytes-rw.scannedBytes) {
		if trimmed := strings.TrimSpace(decoded); len(trimmed) >= 2 &&
			((trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}') ||
				(trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']')) {
			rawInner := []byte(decoded)
			subPos := skipWS(rawInner, 0)
			sub := &jsonRewriter{
				data:         rawInner,
				opts:         rw.opts,
				detectOnly:   rw.detectOnly,
				maxBytes:     rw.maxBytes,
				scannedBytes: rw.scannedBytes,
				seenMappings: rw.effectiveSeenMappings(),
			}
			if innerEnd, valid := sub.parseAndWalkGeneric(subPos, len(rawInner), 0); valid && skipWS(rawInner, innerEnd) == len(rawInner) {
				rw.scannedBytes = sub.scannedBytes
				if sub.truncated {
					rw.truncated = true
				}
				if sub.partial {
					rw.partial = true
				}
				if sub.hasUnscannedImage {
					rw.hasUnscannedImage = true
				}
				rw.ambiguousEmailCount += sub.ambiguousEmailCount
				if len(sub.externalImageURLs) > 0 {
					rw.externalImageURLs = append(rw.externalImageURLs, sub.externalImageURLs...)
				}
				if !rw.detectOnly && len(sub.patches) > 0 {
					patchedInner, dropped := applyBytePatches(sub.data, sub.patches)
					if dropped > 0 {
						sub.recordError("patch_conflict", dropped)
						if sub.repCnt >= dropped {
							sub.repCnt -= dropped
						}
					}
					rw.patches = append(rw.patches, bytePatch{
						start:       start,
						end:         end,
						replacement: encodeJSONString(string(patchedInner)),
					})
				}
				rw.mergeSubRewriter(sub)
				return
			}
		}
	}

	if rw.detectOnly {
		slice, withinLimit := rw.consumeBudgetSlice(decoded)
		if !withinLimit {
			return
		}
		subOpts := rw.opts
		subOpts.MaxBodyBytes = len(slice) + 1
		rw.mergeReport(Inspect(slice, subOpts))
		return
	}

	// In replace mode, never rewrite a partially truncated string leaf (which could
	// slice mid-token); if the leaf exceeds remaining budget, mark truncated and
	// inspect the prefix without mutating the leaf.
	if rw.maxBytes > 0 && len(decoded) > rw.maxBytes-rw.scannedBytes {
		slice, withinLimit := rw.consumeBudgetSlice(decoded)
		if withinLimit {
			subOpts := rw.opts
			subOpts.MaxBodyBytes = len(slice) + 1
			rw.mergeReport(Inspect(slice, subOpts))
		}
		return
	}
	rw.scannedBytes += len(decoded)

	masked, rep := maskTextWithSeen(decoded, rw.opts, rw.effectiveSeenMappings())
	rw.mergeReport(rep)
	if masked != decoded {
		rw.patches = append(rw.patches, bytePatch{
			start:       start,
			end:         end,
			replacement: encodeJSONString(masked),
		})
	}
}

func (rw *jsonRewriter) mergeReport(rep Report) {
	for k, v := range rep.Hits {
		if rw.hits == nil {
			rw.hits = map[string]int{}
		}
		rw.hits[k] += v
	}
	for k, v := range rep.Errors {
		if rw.errors == nil {
			rw.errors = map[string]int{}
		}
		rw.errors[k] += v
	}
	for _, item := range rep.Items {
		addMatchItemToList(&rw.items, &rw.itemsTruncated, item)
	}
	for k, v := range rep.Mappings {
		rw.recordMappingWithCategory(k, v, rep.MappingCategories[k])
	}
	for _, ds := range rep.DiscoveredSecrets {
		rw.noteDiscoveredSecret(ds.Value, ds.Category)
	}
	if rep.ItemsTruncated {
		rw.itemsTruncated = true
	}
	if rep.HasUnscannedImage {
		rw.hasUnscannedImage = true
	}
	rw.ambiguousEmailCount += rep.AmbiguousEmailCount
	rw.repCnt += rep.Replaced
}

func (rw *jsonRewriter) mergeSubRewriter(sub *jsonRewriter) {
	for k, v := range sub.hits {
		if rw.hits == nil {
			rw.hits = map[string]int{}
		}
		rw.hits[k] += v
	}
	for k, v := range sub.errors {
		if rw.errors == nil {
			rw.errors = map[string]int{}
		}
		rw.errors[k] += v
	}
	for _, item := range sub.items {
		addMatchItemToList(&rw.items, &rw.itemsTruncated, item)
	}
	for k, v := range sub.mappings {
		rw.recordMappingWithCategory(k, v, sub.mappingCats[k])
	}
	for _, ds := range sub.discovered {
		rw.noteDiscoveredSecret(ds.Value, ds.Category)
	}
	if sub.itemsTruncated {
		rw.itemsTruncated = true
	}
	rw.repCnt += sub.repCnt
}

func collectArrayElementSpans(data []byte, start, end int) []jsonSpan {
	pos := skipWS(data, start+1)
	if pos < end && data[pos] == ']' {
		return nil
	}
	var spans []jsonSpan
	for pos < end {
		valStart := pos
		valEnd, ok := skipJSONValue(data, valStart)
		if !ok {
			return spans
		}
		spans = append(spans, jsonSpan{start: valStart, end: valEnd})
		pos = skipWS(data, valEnd)
		if pos < end && data[pos] == ',' {
			pos = skipWS(data, pos+1)
			continue
		}
		return spans
	}
	return spans
}

func (rw *jsonRewriter) walkArrayElements(start, end int, fn func(elemStart, elemEnd int)) {
	for _, sp := range collectArrayElementSpans(rw.data, start, end) {
		fn(sp.start, sp.end)
	}
}

func (rw *jsonRewriter) walkArrayElementsTailFirst(start, end int, fn func(elemStart, elemEnd int)) {
	spans := collectArrayElementSpans(rw.data, start, end)
	for i := len(spans) - 1; i >= 0; i-- {
		fn(spans[i].start, spans[i].end)
	}
}

func isMediaDataURL(s string) bool {
	if !strings.HasPrefix(s, "data:") {
		return false
	}
	headerWindow := min(len(s), 128)
	idx := strings.Index(s[:headerWindow], ";base64,")
	if idx < 5 {
		return false
	}
	for i := 5; i < idx; i++ {
		b := s[i]
		if b <= 0x20 || b >= 0x7f || b == '"' || b == '\'' {
			return false
		}
	}
	payload := s[idx+len(";base64,"):]
	if len(payload) == 0 {
		return false
	}
	for i := range len(payload) {
		b := payload[i]
		if isASCIIAlnum(b) || b == '+' || b == '/' || b == '=' || b == '-' || b == '_' || b == '\r' || b == '\n' {
			continue
		}
		return false
	}
	return true
}

func hasSecretKeywordSuffix(key string) bool {
	_, ok := extractSecretKeywordSuffix(key)
	return ok
}

func extractSecretKeywordSuffix(key string) (string, bool) {
	if strings.ContainsAny(key, "/\\") {
		return "", false
	}
	kwStart, kwLower := matchKeywordEndingAt(key, len(key), 0)
	if kwStart < 0 || !validKeywordBoundary(key, kwStart) || hasNonSecretKeywordPrefix(key, kwStart, kwLower) {
		return "", false
	}
	return kwLower, true
}

func isExplicitPasswordFieldKey(key string) bool {
	lower := strings.ToLower(key)
	return lower == "password" || lower == "passwd" || lower == "passphrase" ||
		strings.HasSuffix(lower, "_password") || strings.HasSuffix(lower, "-password") ||
		strings.HasSuffix(lower, "_passwd") || strings.HasSuffix(lower, "-passwd") ||
		strings.HasSuffix(lower, "_pwd") || strings.HasSuffix(lower, "-pwd")
}

func isValidUnicodePasswordValue(val string) bool {
	if len(val) < 6 || utf8.RuneCountInString(val) < 4 || isMaskPlaceholder(val) {
		return false
	}
	if val[0] == '$' || val[0] == '<' || val[0] == '{' || val[0] == '*' || strings.Contains(val, "{{") || strings.Contains(val, "${") || strings.Contains(val, "$(") || isBraceTemplatePlaceholder(val) || isCodeCallExpression(val) || strings.Contains(val, "***") || hasURISchemePrefix(val) {
		return false
	}
	if val[0] == '%' && val[len(val)-1] == '%' {
		return false
	}
	if strings.HasPrefix(val, ".*") || strings.Contains(val, ".*/") || strings.Contains(val, ".*#") {
		return false
	}
	lower := strings.ToLower(val)
	for _, marker := range []string{
		"redacted", "replace-me", "replace_me", "replace-with-", "replace_with_",
		"changeme", "change_me", "change-me", "change-this", "change_this",
		"not-used", "not_used", "test-only", "test_only", "for-tests", "for_tests",
		"not-for-prod", "not_for_prod", "your_api_key", "your-api-key", "your_secret", "your-secret",
		"your_token", "your-token", "your_password", "your-password",
	} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	for _, pfx := range []string{"your_", "your-", "dummy_", "dummy-", "mock_", "mock-", "fake_", "fake-", "example_", "example-", "sample_", "sample-", "test_", "test-", "synthetic_", "synthetic-", "fixture_", "fixture-", "stub_", "stub-"} {
		if strings.HasPrefix(lower, pfx) {
			return false
		}
	}
	switch lower {
	case "undefined", "placeholder", "anonymous", "password", "secretkey", "null", "none",
		"username", "usernames", "authorization", "authenticated", "unauthenticated",
		"required", "optional", "disabled", "urlencoded", "synthetic":
		return false
	}
	if val[0] == '-' {
		if flagBody := strings.TrimPrefix(strings.TrimPrefix(val, "-"), "-"); len(flagBody) > 0 && flagBody[0] != '-' && isPureKebabIdentifier(flagBody) {
			return false
		}
	}
	if isNumberedTestSecret(lower) || isExplicitPathPrefix(val) || isLineRangeRef(val, true) ||
		isVersionRangeValue(val) || isRFC3339TimestampValue(val) || namesASecretSymbol(val) {
		return false
	}
	hasDigitOrSym := false
	hasNonASCII := false
	spaceCnt := 0
	for i := range len(val) {
		b := val[i]
		if b == '\r' || b == '\n' || b == '\t' {
			return false
		}
		if b == ' ' {
			spaceCnt++
			continue
		}
		if b >= 0x80 {
			hasNonASCII = true
		} else if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')) {
			hasDigitOrSym = true
		}
	}
	if spaceCnt > 4 {
		return false
	}
	return (hasNonASCII || (spaceCnt >= 1 && (hasDigitOrSym || len(val) >= 12)))
}

// inspectKeyedSecretString handles structured JSON fields like
// {"password":"!supersecret99"} or {"Authorization":"Bearer abcdefgh"} where
// the secret keyword lives in the JSON object key rather than inside the value.
func (rw *jsonRewriter) inspectKeyedSecretString(keyName string, start, end int) bool {
	explicitPwd := isExplicitPasswordFieldKey(keyName)
	kwLower, hasKW := extractSecretKeywordSuffix(keyName)
	if !hasKW {
		return false
	}
	targetCat := CategorySecretKeyword
	if explicitPwd || isPasswordLikeKeyword(kwLower) {
		targetCat = CategoryPassword
	}
	if !slices.Contains(rw.opts.Categories, targetCat) {
		return false
	}
	decoded, ok := decodeJSONString(rw.data[start:end])
	if !ok || len(decoded) == 0 || isMediaDataURL(decoded) {
		return false
	}
	prefix := ""
	val := decoded
	if len(val) >= 7 && strings.EqualFold(val[:6], "bearer") && isRegexSpace(val[6]) {
		i := 6
		for i < len(val) && isRegexSpace(val[i]) {
			i++
		}
		prefix = val[:i]
		val = val[i:]
	} else if len(val) >= 6 && strings.EqualFold(val[:5], "basic") && isRegexSpace(val[5]) {
		i := 5
		for i < len(val) && isRegexSpace(val[i]) {
			i++
		}
		prefix = val[:i]
		val = val[i:]
	}
	if !isLikelySecretValueForKey(kwLower, val, true, prefix != "", ':') {
		if !(explicitPwd && isValidUnicodePasswordValue(val)) {
			return false
		}
	}
	spaceCnt := 0
	hasDigitOrSymOrUnicode := false
	for i := range len(val) {
		b := val[i]
		if b == '\r' || b == '\n' || b == '\t' {
			return false
		}
		if isRegexSpace(b) {
			spaceCnt++
		} else if b >= 0x80 || !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')) {
			hasDigitOrSymOrUnicode = true
		}
	}
	if spaceCnt > 0 {
		if explicitPwd || isPasswordLikeKeyword(kwLower) {
			if spaceCnt > 4 || (!hasDigitOrSymOrUnicode && len(val) < 12) {
				return false
			}
		} else {
			return false
		}
	}
	if rw.detectOnly {
		if _, withinLimit := rw.consumeBudgetSlice(decoded); !withinLimit {
			return true
		}
		rw.noteDiscoveredSecret(val, targetCat)
		if rw.hits == nil {
			rw.hits = map[string]int{}
		}
		rw.hits[targetCat]++
		placeholder := ""
		if slices.Contains(rw.opts.ReplaceCategories, targetCat) {
			placeholder = FormatPlaceholder(PlaceholderSecret, rw.opts.HMACKey, val)
		}
		addMatchItemToList(&rw.items, &rw.itemsTruncated, MatchItem{
			Category:    targetCat,
			Preview:     formatMatchPreview(targetCat, val),
			Placeholder: placeholder,
			Action:      MatchActionDetected,
			Count:       1,
		})
		return true
	}
	if rw.maxBytes > 0 && len(decoded) > rw.maxBytes-rw.scannedBytes {
		rw.truncated = true
		return true
	}

	if !slices.Contains(rw.opts.ReplaceCategories, targetCat) {
		// When targetCat is detect-only, still let other replacement categories
		// (such as secret_prefix or jwt) inspect and replace the value without
		// deducting decoded's byte budget twice.
		rw.noteDiscoveredSecret(val, targetCat)
		if rw.hits == nil {
			rw.hits = map[string]int{}
		}
		rw.hits[targetCat]++
		addMatchItemToList(&rw.items, &rw.itemsTruncated, MatchItem{
			Category: targetCat,
			Preview:  formatMatchPreview(targetCat, val),
			Action:   MatchActionDetected,
			Count:    1,
		})
		return false
	}

	rw.scannedBytes += len(decoded)

	if rw.hits == nil {
		rw.hits = map[string]int{}
	}
	rw.hits[targetCat]++
	placeholder := FormatPlaceholder(PlaceholderSecret, rw.opts.HMACKey, val)
	if !rw.recordMappingWithCategory(placeholder, val, targetCat) {
		return true
	}
	masked := prefix + placeholder
	rw.patches = append(rw.patches, bytePatch{
		start:       start,
		end:         end,
		replacement: encodeJSONString(masked),
	})
	rw.repCnt++
	addMatchItemToList(&rw.items, &rw.itemsTruncated, MatchItem{
		Category:    targetCat,
		Preview:     formatMatchPreview(targetCat, val),
		Placeholder: placeholder,
		Action:      MatchActionReplaced,
		Count:       1,
	})
	return true
}

func applyBytePatches(raw []byte, patches []bytePatch) ([]byte, int) {
	sorted := slices.Clone(patches)
	slices.SortFunc(sorted, func(a, b bytePatch) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return a.end - b.end
	})
	var buf bytes.Buffer
	buf.Grow(len(raw) + len(sorted)*16)
	cursor := 0
	dropped := 0
	for _, p := range sorted {
		if p.start < cursor || p.end > len(raw) || p.start >= p.end {
			dropped++
			continue
		}
		buf.Write(raw[cursor:p.start])
		buf.Write(p.replacement)
		cursor = p.end
	}
	buf.Write(raw[cursor:])
	return buf.Bytes(), dropped
}

func indexObjectFields(data []byte, objStart int) ([]jsonField, int, bool) {
	if objStart >= len(data) || data[objStart] != '{' {
		return nil, 0, false
	}
	pos := skipWS(data, objStart+1)
	if pos < len(data) && data[pos] == '}' {
		return nil, pos + 1, true
	}
	var fields []jsonField
	for pos < len(data) {
		if data[pos] != '"' {
			return nil, 0, false
		}
		keyEnd, ok := scanStringEnd(data, pos)
		if !ok {
			return nil, 0, false
		}
		keyName, ok := decodeJSONString(data[pos:keyEnd])
		if !ok {
			return nil, 0, false
		}
		pos = skipWS(data, keyEnd)
		if pos >= len(data) || data[pos] != ':' {
			return nil, 0, false
		}
		valStart := skipWS(data, pos+1)
		valEnd, ok := skipJSONValue(data, valStart)
		if !ok {
			return nil, 0, false
		}
		fields = append(fields, jsonField{key: keyName, valStart: valStart, valEnd: valEnd})
		pos = skipWS(data, valEnd)
		if pos < len(data) && data[pos] == ',' {
			pos = skipWS(data, pos+1)
			continue
		}
		if pos < len(data) && data[pos] == '}' {
			return fields, pos + 1, true
		}
		return nil, 0, false
	}
	return nil, 0, false
}

// findField returns the last occurrence of name so duplicate keys match
// encoding/json and upstream JSON unmarshallers ("last key wins").
func findField(fields []jsonField, name string) (jsonField, bool) {
	for i := len(fields) - 1; i >= 0; i-- {
		if fields[i].key == name {
			return fields[i], true
		}
	}
	return jsonField{}, false
}

func getFieldString(data []byte, fields []jsonField, name string) string {
	f, ok := findField(fields, name)
	if !ok || data[f.valStart] != '"' {
		return ""
	}
	s, _ := decodeJSONString(data[f.valStart:f.valEnd])
	return s
}

func skipWS(data []byte, pos int) int {
	for pos < len(data) {
		switch data[pos] {
		case ' ', '\t', '\r', '\n':
			pos++
		default:
			return pos
		}
	}
	return pos
}

func scanStringEnd(data []byte, start int) (int, bool) {
	if start >= len(data) || data[start] != '"' {
		return 0, false
	}
	for i := start + 1; i < len(data); i++ {
		b := data[i]
		if b < 0x20 {
			return 0, false
		}
		switch b {
		case '\\':
			i++
			if i >= len(data) {
				return 0, false
			}
			if data[i] == 'u' {
				if i+4 >= len(data) {
					return 0, false
				}
				for k := 1; k <= 4; k++ {
					if !isHexByte(data[i+k]) {
						return 0, false
					}
				}
				i += 4
			}
		case '"':
			return i + 1, true
		}
	}
	return 0, false
}

// skipJSONValue advances past one complete RFC 8259 JSON value iteratively with
// an explicit container stack bounded to maxOuterJSONDepth so deeply nested
// inputs never grow the Go call stack.
func skipJSONValue(data []byte, start int) (int, bool) {
	const (
		stateValue = iota
		stateAfterValue
		stateObjKey
	)
	var inlineStack [128]byte
	stack := inlineStack[:0]
	state := stateValue
	pos := start

	for {
		pos = skipWS(data, pos)
		if pos >= len(data) {
			return 0, false
		}
		switch state {
		case stateObjKey:
			if data[pos] != '"' {
				return 0, false
			}
			keyEnd, ok := scanStringEnd(data, pos)
			if !ok {
				return 0, false
			}
			pos = skipWS(data, keyEnd)
			if pos >= len(data) || data[pos] != ':' {
				return 0, false
			}
			pos++
			state = stateValue

		case stateValue:
			switch data[pos] {
			case '"':
				end, ok := scanStringEnd(data, pos)
				if !ok {
					return 0, false
				}
				pos = end
			case '{':
				if len(stack) >= maxOuterJSONDepth {
					return 0, false
				}
				pos = skipWS(data, pos+1)
				if pos < len(data) && data[pos] == '}' {
					pos++
				} else {
					stack = append(stack, '{')
					state = stateObjKey
					continue
				}
			case '[':
				if len(stack) >= maxOuterJSONDepth {
					return 0, false
				}
				pos = skipWS(data, pos+1)
				if pos < len(data) && data[pos] == ']' {
					pos++
				} else {
					stack = append(stack, '[')
					state = stateValue
					continue
				}
			case 't':
				if pos+4 > len(data) || string(data[pos:pos+4]) != "true" {
					return 0, false
				}
				pos += 4
			case 'f':
				if pos+5 > len(data) || string(data[pos:pos+5]) != "false" {
					return 0, false
				}
				pos += 5
			case 'n':
				if pos+4 > len(data) || string(data[pos:pos+4]) != "null" {
					return 0, false
				}
				pos += 4
			default:
				end, ok := scanNumberEnd(data, pos)
				if !ok {
					return 0, false
				}
				pos = end
			}
			if len(stack) == 0 {
				return pos, true
			}
			state = stateAfterValue

		case stateAfterValue:
			top := stack[len(stack)-1]
			if data[pos] == ',' {
				pos++
				if top == '{' {
					state = stateObjKey
				} else {
					state = stateValue
				}
				continue
			}
			if (top == '{' && data[pos] == '}') || (top == '[' && data[pos] == ']') {
				pos++
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					return pos, true
				}
				continue
			}
			return 0, false
		}
	}
}

func scanNumberEnd(data []byte, start int) (int, bool) {
	i := start
	if i < len(data) && data[i] == '-' {
		i++
	}
	if i >= len(data) || !isASCIIDigit(data[i]) {
		return 0, false
	}
	if data[i] == '0' {
		i++
	} else {
		for i < len(data) && isASCIIDigit(data[i]) {
			i++
		}
	}
	if i < len(data) && data[i] == '.' {
		i++
		if i >= len(data) || !isASCIIDigit(data[i]) {
			return 0, false
		}
		for i < len(data) && isASCIIDigit(data[i]) {
			i++
		}
	}
	if i < len(data) && (data[i] == 'e' || data[i] == 'E') {
		i++
		if i < len(data) && (data[i] == '+' || data[i] == '-') {
			i++
		}
		if i >= len(data) || !isASCIIDigit(data[i]) {
			return 0, false
		}
		for i < len(data) && isASCIIDigit(data[i]) {
			i++
		}
	}
	return i, true
}

func decodeJSONString(rawLiteral []byte) (string, bool) {
	if len(rawLiteral) < 2 || rawLiteral[0] != '"' || rawLiteral[len(rawLiteral)-1] != '"' {
		return "", false
	}
	inner := rawLiteral[1 : len(rawLiteral)-1]
	if bytes.IndexByte(inner, '\\') < 0 {
		for i := range len(inner) {
			if inner[i] < 0x20 {
				return "", false
			}
		}
		return string(inner), true
	}

	out := make([]byte, 0, len(inner))
	for i := 0; i < len(inner); i++ {
		b := inner[i]
		if b < 0x20 {
			return "", false
		}
		if b != '\\' {
			out = append(out, b)
			continue
		}
		i++
		if i >= len(inner) {
			return "", false
		}
		switch inner[i] {
		case '"', '\\', '/':
			out = append(out, inner[i])
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			if i+4 >= len(inner) {
				return "", false
			}
			r1, err := strconv.ParseUint(string(inner[i+1:i+5]), 16, 16)
			if err != nil {
				return "", false
			}
			i += 4
			r := rune(r1)
			if utf16.IsSurrogate(r) && i+6 < len(inner) && inner[i+1] == '\\' && inner[i+2] == 'u' {
				if r2, err2 := strconv.ParseUint(string(inner[i+3:i+7]), 16, 16); err2 == nil {
					if combined := utf16.DecodeRune(r, rune(r2)); combined != utf8.RuneError {
						r = combined
						i += 6
					}
				}
			}
			out = utf8.AppendRune(out, r)
		default:
			return "", false
		}
	}
	return string(out), true
}

const hexDigits = "0123456789abcdef"

// encodeJSONString serialises s as a valid RFC 8259 JSON string without
// escaping '<', '>', or '&' so code snippets and HTML retain exact characters.
func encodeJSONString(s string) []byte {
	out := make([]byte, 0, len(s)+2)
	out = append(out, '"')
	out = appendJSONStringInner(out, s)
	out = append(out, '"')
	return out
}

func appendJSONStringInner(out []byte, s string) []byte {
	for i := range len(s) {
		b := s[i]
		switch b {
		case '"':
			out = append(out, '\\', '"')
		case '\\':
			out = append(out, '\\', '\\')
		case '\b':
			out = append(out, '\\', 'b')
		case '\f':
			out = append(out, '\\', 'f')
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		case '\t':
			out = append(out, '\\', 't')
		default:
			if b < 0x20 {
				out = append(out, '\\', 'u', '0', '0', hexDigits[b>>4], hexDigits[b&0x0f])
			} else {
				out = append(out, b)
			}
		}
	}
	return out
}

func isHexByte(b byte) bool {
	return isASCIIDigit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}
