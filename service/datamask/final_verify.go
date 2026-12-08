package datamask

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"time"
	"unicode"
	"unicode/utf8"
)

// FinalOutboundFailureReason classifies why final outbound verification blocked
// a protected request before sending bytes upstream.
type FinalOutboundFailureReason string

const (
	FinalFailureNone                 FinalOutboundFailureReason = ""
	FinalFailureMissingEmailCategory FinalOutboundFailureReason = "missing_email_category"
	FinalFailureInvalidJSON          FinalOutboundFailureReason = "invalid_json"
	FinalFailureTruncated            FinalOutboundFailureReason = "truncated"
	FinalFailureIncomplete           FinalOutboundFailureReason = "incomplete"
	FinalFailureAmbiguousEmail       FinalOutboundFailureReason = "ambiguous_email"
	FinalFailureSessionResidual      FinalOutboundFailureReason = "session_residual"
	FinalFailureUnhandledMatch       FinalOutboundFailureReason = "unhandled_match"
	FinalFailureInternalError        FinalOutboundFailureReason = "internal_error"
)

// FinalOutboundVerifyResult summarizes mandatory final pre-send inspection of
// post-conversion serialized bytes in replace protection mode.
type FinalOutboundVerifyResult struct {
	Verified       bool
	Bytes          int
	SHA256         string
	ResidualCount  int
	UnhandledCount int
	FailureReason  FinalOutboundFailureReason
	Report         Report
}

// HasMandatoryEmailProtection reports whether opts enables email detection AND
// replacement, which is mandatory whenever replace protection mode is active.
func HasMandatoryEmailProtection(opts Options) bool {
	return slices.Contains(opts.Categories, CategoryEmail) &&
		slices.Contains(opts.ReplaceCategories, CategoryEmail)
}

// VerifyFinalOutboundPayload unconditionally inspects the final serialized
// upstream JSON bytes (even when pre-routing Replaced == 0), enforcing:
//   - mandatory email category coverage;
//   - zero known vault mapping residuals (when session != nil);
//   - complete JSON structural inspection covering protocol-converted and
//     injected fields (skipping only verified raster images in protocol-whitelisted
//     image fields and signed reasoning/thinking blocks);
//   - zero truncation, zero incompleteness, zero ambiguous glued emails, and
//     zero remaining actionable hits across ReplaceCategories.
func VerifyFinalOutboundPayload(payload []byte, opts Options, session *ResponseUnmaskSession) FinalOutboundVerifyResult {
	sum := sha256.Sum256(payload)
	res := FinalOutboundVerifyResult{
		Bytes:  len(payload),
		SHA256: hex.EncodeToString(sum[:]),
	}
	if !HasMandatoryEmailProtection(opts) {
		res.FailureReason = FinalFailureMissingEmailCategory
		return res
	}
	if len(payload) == 0 {
		res.FailureReason = FinalFailureIncomplete
		return res
	}

	if session != nil && session.HasMappings() {
		ver := session.VerifyOutboundPayload(payload)
		res.ResidualCount = ver.ResidualCount
		if !ver.Verified || ver.ResidualCount > 0 {
			res.FailureReason = FinalFailureSessionResidual
			return res
		}
	}

	rep, ok := InspectFinalOutboundJSON(payload, opts)
	res.Report = rep
	if !ok {
		res.FailureReason = FinalFailureInvalidJSON
		return res
	}
	if len(rep.Errors) > 0 {
		res.FailureReason = FinalFailureInternalError
		return res
	}
	if rep.Truncated {
		res.FailureReason = FinalFailureTruncated
		return res
	}
	if rep.Partial {
		res.FailureReason = FinalFailureIncomplete
		return res
	}
	if rep.AmbiguousEmailCount > 0 {
		res.FailureReason = FinalFailureAmbiguousEmail
		return res
	}

	replaceSet := makeSet(opts.ReplaceCategories)
	unhandled := 0
	for cat, count := range rep.Hits {
		if count <= 0 {
			continue
		}
		if _, required := replaceSet[cat]; required {
			unhandled += count
		}
	}
	if unhandled > 0 {
		res.UnhandledCount = unhandled
		res.ResidualCount += unhandled
		res.FailureReason = FinalFailureUnhandledMatch
		return res
	}

	res.Verified = true
	return res
}

// InspectFinalOutboundJSON walks every field of an arbitrary serialized JSON
// upstream request payload (after protocol conversion and param overrides) in
// detect-only mode, skipping only verified raster image payloads in whitelisted
// image blocks and signed reasoning/thinking blocks.
func InspectFinalOutboundJSON(raw []byte, opts Options) (Report, bool) {
	started := time.Now()
	if len(raw) == 0 {
		return Report{}, false
	}
	pos := skipWS(raw, 0)
	if pos >= len(raw) || raw[pos] != '{' {
		return Report{}, false
	}
	_, end, ok := indexObjectFields(raw, pos)
	if !ok || skipWS(raw, end) != len(raw) {
		return Report{}, false
	}
	limit := opts.MaxBodyBytes
	if limit == 0 {
		limit = DefaultMaxReplaceBodyBytes
	} else if limit < 0 {
		limit = 0
	}
	rw := &jsonRewriter{
		data:       raw,
		opts:       opts,
		detectOnly: true,
		maxBytes:   limit,
	}
	if !rw.walkFinalOutboundValue(pos, end, 0, finalScopeRoot) {
		rw.partial = true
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

type finalProtocolScope uint8

const (
	finalScopeGeneric finalProtocolScope = iota
	finalScopeRoot
	finalScopeMessagesArray
	finalScopeMessageObject
	finalScopeMessageContentArray
	finalScopeSystemArray
	finalScopeInputArray
	finalScopeInputItemObject
	finalScopeInputContentArray
	finalScopeContentsArray
	finalScopeContentObject
	finalScopePartsArray
)

func decodeOpaqueBase64Blob(s string) ([]byte, bool) {
	if len(s) < 16 || len(s) > DefaultMaxInlineImageBodyBytes {
		return nil, false
	}
	for i := range len(s) {
		b := s[i]
		isAlphaNum := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
		if !isAlphaNum && b != '+' && b != '/' && b != '=' && b != '-' && b != '_' {
			return nil, false
		}
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if decoded, err := enc.DecodeString(s); err == nil && len(decoded) >= 12 {
			return decoded, true
		}
	}
	return nil, false
}

const minBinaryReadableRunBytes = 24

func isReadableUTF8Blob(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	for _, c := range b {
		if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7f {
			return false
		}
	}
	return true
}

func hasActionableOpaqueHit(text string, opts Options, replaceSet map[string]struct{}) bool {
	decOpts := opts
	decOpts.MaxBodyBytes = len(text) + 1
	decRep := Inspect(text, decOpts)
	if decRep.AmbiguousEmailCount > 0 {
		return true
	}
	for cat, count := range decRep.Hits {
		if count <= 0 {
			continue
		}
		if _, required := replaceSet[cat]; required {
			return true
		}
	}
	return false
}

func isVerifiedOpaqueProviderBlob(s string, opts Options) bool {
	decoded, ok := decodeOpaqueBase64Blob(s)
	if !ok {
		return false
	}
	replaceSet := makeSet(opts.ReplaceCategories)
	// Reject base64-smuggled readable sensitive plaintext inside opaque fields.
	if isReadableUTF8Blob(decoded) {
		return !hasActionableOpaqueHit(string(decoded), opts, replaceSet)
	}
	// For genuine binary ciphertext / protobuf signatures (e.g. OpenAI Fernet
	// reasoning.encrypted_content, where random AES bytes have ~38% printable
	// ASCII and can randomly spell 6-byte "a@b.io" collisions), only inspect
	// contiguous printable UTF-8 runs >= 24 bytes so binary-padded plaintext
	// smuggling is still caught while random ciphertext does not false-positive.
	for i := 0; i < len(decoded); {
		runStart := i
		for i < len(decoded) {
			b := decoded[i]
			if b < 0x80 {
				if (b >= 0x20 && b <= 0x7e) || b == '\t' || b == '\n' || b == '\r' {
					i++
					continue
				}
				break
			}
			r, size := utf8.DecodeRune(decoded[i:])
			if r == utf8.RuneError && size == 1 {
				break
			}
			if !unicode.IsPrint(r) {
				break
			}
			i += size
		}
		if i-runStart >= minBinaryReadableRunBytes {
			if hasActionableOpaqueHit(string(decoded[runStart:i]), opts, replaceSet) {
				return false
			}
		}
		if i == runStart {
			i++
		}
	}
	return true
}

func isSafeProtocolToken(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		b := s[i]
		isAlpha := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
		if !isAlpha && b != '_' && b != '-' && b != '.' {
			return false
		}
	}
	return true
}

func childScopeForField(parentScope finalProtocolScope, key string) finalProtocolScope {
	switch parentScope {
	case finalScopeRoot:
		switch key {
		case "messages":
			return finalScopeMessagesArray
		case "system":
			return finalScopeSystemArray
		case "input":
			return finalScopeInputArray
		case "contents":
			return finalScopeContentsArray
		}
	case finalScopeMessageObject:
		if key == "content" {
			return finalScopeMessageContentArray
		}
	case finalScopeInputItemObject:
		if key == "content" || key == "output" {
			return finalScopeInputContentArray
		}
	case finalScopeContentObject:
		if key == "parts" {
			return finalScopePartsArray
		}
	}
	return finalScopeGeneric
}

func arrayElementScope(parentScope finalProtocolScope) finalProtocolScope {
	switch parentScope {
	case finalScopeMessagesArray:
		return finalScopeMessageObject
	case finalScopeMessageContentArray:
		return finalScopeMessageContentArray
	case finalScopeSystemArray:
		return finalScopeSystemArray
	case finalScopeInputArray:
		return finalScopeInputItemObject
	case finalScopeInputContentArray:
		return finalScopeInputContentArray
	case finalScopeContentsArray:
		return finalScopeContentObject
	case finalScopePartsArray:
		return finalScopePartsArray
	default:
		return finalScopeGeneric
	}
}

func hasDuplicateObjectKey(fields []jsonField) bool {
	if len(fields) <= 1 {
		return false
	}
	seen := make(map[string]struct{}, len(fields))
	for _, f := range fields {
		if _, dup := seen[f.key]; dup {
			return true
		}
		seen[f.key] = struct{}{}
	}
	return false
}

func isAllowedProtocolEnumField(parentScope finalProtocolScope, key, val string) bool {
	switch key {
	case "role":
		switch parentScope {
		case finalScopeMessageObject, finalScopeInputItemObject, finalScopeContentObject:
			switch val {
			case "system", "developer", "user", "assistant", "tool", "function", "model":
				return true
			}
		}
	case "status":
		if parentScope == finalScopeInputItemObject {
			switch val {
			case "in_progress", "completed", "incomplete", "failed", "cancelled", "canceled", "queued":
				return true
			}
		}
	case "type":
		switch parentScope {
		case finalScopeMessageContentArray, finalScopeInputItemObject, finalScopeInputContentArray, finalScopeSystemArray:
			switch val {
			case "text", "input_text", "output_text", "refusal",
				"thinking", "redacted_thinking", "reasoning", "reasoning_text", "summary_text",
				"image_url", "input_image", "image", "document",
				"message", "function", "namespace", "function_call", "function_call_output",
				"tool_use", "tool_result", "custom_tool_call", "custom_tool_call_output",
				"local_shell_call", "local_shell_call_output",
				"apply_patch_call", "apply_patch_call_output",
				"web_search_call", "file_search_call", "code_interpreter_call",
				"image_generation_call", "computer_call", "computer_call_output",
				"additional_tools", "tool_search_call", "tool_search_output",
				"compaction", "item_reference",
				"mcp_call", "mcp_list_tools", "mcp_approval_request", "mcp_approval_response":
				return true
			}
		}
	}
	return false
}

func (rw *jsonRewriter) walkFinalOutboundValue(start, end, depth int, scope finalProtocolScope) bool {
	if depth > maxOuterJSONDepth {
		rw.partial = true
		return false
	}
	pos := skipWS(rw.data, start)
	if pos >= end {
		return true
	}
	switch rw.data[pos] {
	case '"':
		rw.inspectStringToken(pos, end, true)
		return true
	case '[':
		elemScope := arrayElementScope(scope)
		spans := collectArrayElementSpans(rw.data, pos, end)
		for _, sp := range spans {
			if !rw.walkFinalOutboundValue(sp.start, sp.end, depth+1, elemScope) {
				rw.partial = true
			}
		}
		return true
	case '{':
		fields, _, ok := indexObjectFields(rw.data, pos)
		if !ok {
			rw.partial = true
			return false
		}
		objType := getFieldString(rw.data, fields, "type")
		dupKeys := hasDuplicateObjectKey(fields)
		switch scope {
		case finalScopeMessageContentArray:
			switch objType {
			case "thinking":
				if dupKeys {
					rw.partial = true
					break
				}
				// Never exempt readable thinking text via signature shape: ALWAYS
				// read-only scan thinking text (leaving genuine clean/masked signed
				// blocks byte-identical) and only skip verified opaque signature bytes.
				sigField, hasSig := findField(fields, "signature")
				validSig := false
				if hasSig && rw.data[sigField.valStart] == '"' {
					if sig, ok := decodeJSONString(rw.data[sigField.valStart:sigField.valEnd]); ok {
						if sig != "" {
							validSig = isVerifiedOpaqueProviderBlob(sig, rw.opts)
							if !validSig {
								rw.partial = true
							}
						}
					} else {
						rw.partial = true
					}
				}
				for _, f := range fields {
					if f.key == "type" && isAllowedProtocolEnumField(scope, "type", objType) {
						continue
					}
					if validSig && f.key == "signature" {
						continue
					}
					rw.walkFinalOutboundField(f, depth, finalScopeGeneric)
				}
				return true
			case "redacted_thinking":
				if dupKeys {
					rw.partial = true
					break
				}
				redactedData := getFieldString(rw.data, fields, "data")
				validBlob := isVerifiedOpaqueProviderBlob(redactedData, rw.opts)
				if !validBlob {
					rw.partial = true
				}
				for _, f := range fields {
					if f.key == "type" && isAllowedProtocolEnumField(scope, "type", objType) {
						continue
					}
					if validBlob && f.key == "data" {
						continue
					}
					rw.walkFinalOutboundField(f, depth, finalScopeGeneric)
				}
				return true
			case "image_url":
				if dupKeys {
					rw.partial = true
					break
				}
				rw.walkOpenAIChatImagePart(fields)
				return true
			case "input_image", "image":
				if dupKeys {
					rw.partial = true
					break
				}
				if _, hasSource := findField(fields, "source"); hasSource {
					rw.walkClaudeImageBlock(fields)
				} else {
					rw.walkOpenAIResponsesImageObject(fields)
				}
				return true
			case "input_file", "file", "input_audio", "audio", "audio_url", "video_url", "input_video":
				rw.partial = true
				return true
			case "document":
				if dupKeys {
					rw.partial = true
					break
				}
				rw.walkFinalClaudeDocument(fields, depth)
				return true
			}
		case finalScopeInputItemObject:
			switch objType {
			case "reasoning", "compaction":
				if dupKeys {
					rw.partial = true
					break
				}
				encField, hasEnc := findField(fields, "encrypted_content")
				validEnc := false
				if hasEnc && rw.data[encField.valStart] == '"' {
					if enc, ok := decodeJSONString(rw.data[encField.valStart:encField.valEnd]); ok {
						if enc != "" {
							validEnc = isVerifiedOpaqueProviderBlob(enc, rw.opts)
							if !validEnc {
								rw.partial = true
							}
						}
					} else {
						rw.partial = true
					}
				}
				for _, f := range fields {
					if f.key == "type" && isAllowedProtocolEnumField(scope, "type", objType) {
						continue
					}
					if validEnc && f.key == "encrypted_content" {
						continue
					}
					rw.walkFinalOutboundField(f, depth, finalScopeGeneric)
				}
				return true
			case "input_image", "image":
				if dupKeys {
					rw.partial = true
					break
				}
				rw.walkOpenAIResponsesImageObject(fields)
				return true
			case "image_url":
				if dupKeys {
					rw.partial = true
					break
				}
				rw.walkOpenAIChatImagePart(fields)
				return true
			case "input_file", "file", "input_audio", "audio", "audio_url", "video_url", "input_video":
				rw.partial = true
				return true
			}
		case finalScopeInputContentArray:
			switch objType {
			case "input_image", "image":
				if dupKeys {
					rw.partial = true
					break
				}
				rw.walkOpenAIResponsesImageObject(fields)
				return true
			case "image_url":
				if dupKeys {
					rw.partial = true
					break
				}
				rw.walkOpenAIChatImagePart(fields)
				return true
			case "input_file", "file", "input_audio", "audio", "audio_url", "video_url", "input_video":
				rw.partial = true
				return true
			}
		case finalScopeSystemArray:
			switch objType {
			case "document":
				if dupKeys {
					rw.partial = true
					break
				}
				rw.walkFinalClaudeDocument(fields, depth)
				return true
			case "input_file", "file", "input_audio", "audio", "audio_url", "video_url", "input_video":
				rw.partial = true
				return true
			}
		case finalScopePartsArray:
			// Gemini contents[].parts[] media references:
			// - fileData / file_data (fileUri) is an external/opaque media reference
			//   that MUST be rejected (422) under mandatory protection.
			// - inlineData / inline_data is allowed ONLY when base64 decodes as a
			//   verified raster image matching its declared MIME with no duplicate keys.
			_, hasFileData := findField(fields, "fileData")
			_, hasFileDataSnake := findField(fields, "file_data")
			_, hasFileUri := findField(fields, "fileUri")
			_, hasFileUriSnake := findField(fields, "file_uri")
			if hasFileData || hasFileDataSnake || hasFileUri || hasFileUriSnake {
				rw.partial = true
				for _, f := range fields {
					if (f.key == "fileData" || f.key == "file_data") && rw.data[f.valStart] == '{' {
						if fdFields, _, fdOK := indexObjectFields(rw.data, f.valStart); fdOK {
							if uri := getFieldString(rw.data, fdFields, "fileUri"); isHTTPURL(uri) {
								rw.externalImageURLs = append(rw.externalImageURLs, uri)
							}
							if uri := getFieldString(rw.data, fdFields, "file_uri"); isHTTPURL(uri) {
								rw.externalImageURLs = append(rw.externalImageURLs, uri)
							}
						}
					}
					rw.walkFinalOutboundField(f, depth, finalScopeGeneric)
				}
				return true
			}
			inFieldCamel, hasInlineCamel := findField(fields, "inlineData")
			inFieldSnake, hasInlineSnake := findField(fields, "inline_data")
			if hasInlineCamel && hasInlineSnake {
				rw.partial = true
				break
			}
			inField := inFieldCamel
			hasInline := hasInlineCamel
			if !hasInline {
				inField = inFieldSnake
				hasInline = hasInlineSnake
			}
			if hasInline {
				if dupKeys || rw.data[inField.valStart] != '{' {
					rw.partial = true
					break
				}
				inFields, _, inOK := indexObjectFields(rw.data, inField.valStart)
				if !inOK || hasDuplicateObjectKey(inFields) {
					rw.partial = true
					break
				}
				_, hasMimeCamel := findField(inFields, "mimeType")
				_, hasMimeSnake := findField(inFields, "mime_type")
				if hasMimeCamel && hasMimeSnake {
					rw.partial = true
					for _, sf := range inFields {
						rw.walkFinalOutboundField(sf, depth+1, finalScopeGeneric)
					}
					for _, f := range fields {
						if f.key == inField.key {
							continue
						}
						rw.walkFinalOutboundField(f, depth, finalScopeGeneric)
					}
					return true
				}
				mime := getFieldString(rw.data, inFields, "mimeType")
				if mime == "" {
					mime = getFieldString(rw.data, inFields, "mime_type")
				}
				dataField, hasData := findField(inFields, "data")
				verifiedInline := false
				if hasData && rw.data[dataField.valStart] == '"' {
					if b64, decOK := decodeJSONString(rw.data[dataField.valStart:dataField.valEnd]); decOK {
						if _, ok := VerifyRasterBase64(mime, b64); ok {
							verifiedInline = true
							rw.hasUnscannedImage = true
						}
					}
				}
				if !verifiedInline {
					rw.partial = true
				}
				for _, sf := range inFields {
					if verifiedInline && (sf.key == "mimeType" || sf.key == "mime_type" || sf.key == "data") {
						continue
					}
					rw.walkFinalOutboundField(sf, depth+1, finalScopeGeneric)
				}
				for _, f := range fields {
					if f.key == inField.key {
						continue
					}
					rw.walkFinalOutboundField(f, depth, finalScopeGeneric)
				}
				return true
			}
		}

		for _, f := range fields {
			rw.walkFinalOutboundField(f, depth, scope)
		}
		return true
	default:
		return true
	}
}

func (rw *jsonRewriter) walkFinalClaudeDocument(fields []jsonField, depth int) {
	srcField, found := findField(fields, "source")
	if !found || rw.data[srcField.valStart] != '{' {
		rw.partial = true
		return
	}
	srcFields, _, srcOK := indexObjectFields(rw.data, srcField.valStart)
	if !srcOK || hasDuplicateObjectKey(srcFields) || getFieldString(rw.data, srcFields, "type") != "text" {
		rw.partial = true
		return
	}
	for _, sf := range srcFields {
		if sf.key == "type" {
			continue
		}
		rw.walkFinalOutboundValue(sf.valStart, sf.valEnd, depth+1, finalScopeGeneric)
	}
	for _, f := range fields {
		if f.key == "type" || f.key == "source" {
			continue
		}
		rw.walkFinalOutboundField(f, depth, finalScopeGeneric)
	}
}

func (rw *jsonRewriter) walkFinalOutboundField(f jsonField, depth int, parentScope finalProtocolScope) {
	if rw.data[f.valStart] == '"' {
		if v, ok := decodeJSONString(rw.data[f.valStart:f.valEnd]); ok && isAllowedProtocolEnumField(parentScope, f.key, v) {
			return
		}
		if rw.inspectKeyedSecretString(f.key, f.valStart, f.valEnd) {
			return
		}
	}
	nextScope := childScopeForField(parentScope, f.key)
	rw.walkFinalOutboundValue(f.valStart, f.valEnd, depth+1, nextScope)
}
