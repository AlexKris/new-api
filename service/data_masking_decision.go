package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/dto"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	relaydto "github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service/datamask"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/gin-gonic/gin"
)

type DataMaskingDecisionMode string

const (
	DataMaskingDecisionUnprotected      DataMaskingDecisionMode = "unprotected"
	DataMaskingDecisionExempt           DataMaskingDecisionMode = "exempt"
	DataMaskingDecisionTrustedPlaintext DataMaskingDecisionMode = "trusted_plaintext"
	DataMaskingDecisionProtected        DataMaskingDecisionMode = "protected"
)

// DataMaskingDecision is the immutable per-request (or per-WS-frame) security
// decision locked before first-hop routing, protocol upgrade, or upstream dial.
type DataMaskingDecision struct {
	Mode                    DataMaskingDecisionMode
	PolicyVersion           uint64
	GlobalMode              string
	AllTokens               bool
	TokenMode               string
	TokenID                 int
	ProtectionRequired      bool
	ChannelConstraintLocked bool
}

func GetDataMaskingDecision(c *gin.Context) (*DataMaskingDecision, bool) {
	if c == nil {
		return nil, false
	}
	return common.GetContextKeyType[*DataMaskingDecision](c, constant.ContextKeyDataMaskingDecision)
}

func ClearDataMaskingDecision(c *gin.Context) {
	if c == nil {
		return
	}
	if c.Keys != nil {
		delete(c.Keys, string(constant.ContextKeyDataMaskingDecision))
		delete(c.Keys, string(constant.ContextKeyDataMaskingProtectionRequired))
	}
	if cc := GetChannelConstraints(c); cc != nil && len(cc.Filters) > 0 {
		filtered := make([]dto.ChannelFilter, 0, len(cc.Filters))
		for _, f := range cc.Filters {
			if f.Kind == dto.FilterDataMaskingPolicy {
				continue
			}
			filtered = append(filtered, f)
		}
		cc.Filters = filtered
	}
}

type dataMaskingLogSuppressContextKey struct{}

// ShouldSuppressPlaintextLogs reports whether ordinary operational/debug logs
// must suppress raw request/response bodies under active data masking policy
// (including protected, single-token exempt, and trusted_plaintext branches).
func ShouldSuppressPlaintextLogs(c *gin.Context) bool {
	if model.CurrentRequestPolicy().DataMasking.Mode == operation_setting.DataMaskingModeReplace {
		return true
	}
	if dec, ok := GetDataMaskingDecision(c); ok && dec != nil {
		switch dec.Mode {
		case DataMaskingDecisionProtected, DataMaskingDecisionExempt, DataMaskingDecisionTrustedPlaintext:
			return true
		}
	}
	return false
}

// ShouldSuppressPlaintextLogsFromContext checks plaintext log suppression when
// a helper receives a standard context.Context (such as c.Request.Context())
// rather than *gin.Context.
func ShouldSuppressPlaintextLogsFromContext(ctx context.Context) bool {
	if model.CurrentRequestPolicy().DataMasking.Mode == operation_setting.DataMaskingModeReplace {
		return true
	}
	if ctx == nil {
		return false
	}
	if gc, ok := ctx.(*gin.Context); ok {
		return ShouldSuppressPlaintextLogs(gc)
	}
	if suppressed, ok := ctx.Value(dataMaskingLogSuppressContextKey{}).(bool); ok && suppressed {
		return true
	}
	return false
}

// SafeRelayErrorLogMetadata formats non-secret error metadata for ordinary
// operational/error logs when plaintext logging is suppressed under data masking.
func SafeRelayErrorLogMetadata(err *types.NewAPIError) string {
	if err == nil {
		return "status=0 (message suppressed by data masking)"
	}
	if err.GetErrorType() == types.ErrorTypeNewAPIError {
		return fmt.Sprintf("status=%d code=%s type=%s (message suppressed by data masking)", err.StatusCode, err.GetErrorCode(), err.GetErrorType())
	}
	return fmt.Sprintf("status=%d type=%s (message suppressed by data masking)", err.StatusCode, err.GetErrorType())
}

// ResolveAndLockDataMaskingDecision computes and locks the immutable masking
// decision before any channel pre-selection, first-hop routing, Realtime
// upgrade, SSE header commit, or WebSocket upstream dial.
func ResolveAndLockDataMaskingDecision(c *gin.Context, modelName, usingGroup, requestPath string) (*DataMaskingDecision, *types.NewAPIError) {
	if c == nil {
		return nil, types.NewErrorWithStatusCode(errors.New("request context missing"), types.ErrorCode("DATA_MASKING_INTERNAL_ERROR"), http.StatusServiceUnavailable, types.ErrOptionWithSkipRetry())
	}
	if existing, ok := GetDataMaskingDecision(c); ok && existing != nil {
		return existing, nil
	}

	policy := model.CurrentRequestPolicy()
	masking := policy.DataMasking
	tokenID := common.GetContextKeyInt(c, constant.ContextKeyTokenId)
	cachedMode := common.GetContextKeyString(c, constant.ContextKeyDataMaskingMode)
	cachedLegacy := common.GetContextKeyBool(c, constant.ContextKeyDataMaskingEnabled)
	tokenMode := model.ResolveTokenDataMaskingMode(cachedMode, cachedLegacy)

	// Authoritative primary-DB token verification:
	// Verify immediately whenever the cached token state could relax protection
	// (exempt, missing/empty, corrupted, or inherit when all_tokens=false).
	// When replace+all_tokens=true and cached mode is already inherit/enabled,
	// defer the primary-DB token check until Branch A (trusted_plaintext) is
	// actually reached — Branch B (protected) is already the strictest state.
	verifyAuthoritativeTokenMode := func() *types.NewAPIError {
		if model.DB == nil || tokenID <= 0 {
			return nil
		}
		authMode, err := model.GetTokenAuthoritativeDataMaskingMode(tokenID)
		if err != nil {
			logger.LogError(c, common.LogText("data masking authoritative token lookup failed: token_id=%d err=%v", tokenID, err))
			if masking.Mode == operation_setting.DataMaskingModeReplace {
				return types.NewErrorWithStatusCode(
					errors.New("unable to verify authoritative token data masking policy"),
					types.ErrorCode("DATA_MASKING_INTERNAL_ERROR"),
					http.StatusServiceUnavailable,
					types.ErrOptionWithSkipRetry(),
				)
			}
			tokenMode = model.TokenDataMaskingModeCorrupted
			return nil
		}
		tokenMode = authMode
		common.SetContextKey(c, constant.ContextKeyDataMaskingMode, tokenMode)
		common.SetContextKey(c, constant.ContextKeyDataMaskingEnabled, tokenMode == model.TokenDataMaskingModeEnabled)
		return nil
	}

	tokenVerifiedDB := false
	if masking.Mode == operation_setting.DataMaskingModeReplace || masking.Mode == operation_setting.DataMaskingModeDetect {
		couldRelax := tokenMode == model.TokenDataMaskingModeExempt ||
			tokenMode == model.TokenDataMaskingModeCorrupted ||
			(tokenMode == model.TokenDataMaskingModeInherit && !masking.AllTokens) ||
			cachedMode == ""
		if couldRelax {
			if err := verifyAuthoritativeTokenMode(); err != nil {
				return nil, err
			}
			tokenVerifiedDB = true
		}
	}

	decision := &DataMaskingDecision{
		PolicyVersion: policy.Version,
		GlobalMode:    masking.Mode,
		AllTokens:     masking.AllTokens,
		TokenMode:     tokenMode,
		TokenID:       tokenID,
	}

	// Priority 1: Corrupted token mode ALWAYS forces protected mode (never Branch A).
	if tokenMode == model.TokenDataMaskingModeCorrupted {
		if masking.Mode == operation_setting.DataMaskingModeReplace {
			lockProtectedDecision(c, decision)
			return decision, nil
		}
		decision.Mode = DataMaskingDecisionUnprotected
		storeDataMaskingDecision(c, decision)
		return decision, nil
	}

	// Priority 2: Root-authorized exempt token skips masking only for itself.
	if tokenMode == model.TokenDataMaskingModeExempt {
		decision.Mode = DataMaskingDecisionExempt
		storeDataMaskingDecision(c, decision)
		return decision, nil
	}

	// Non-replace global mode preserves existing detect/off behavior.
	if masking.Mode != operation_setting.DataMaskingModeReplace {
		decision.Mode = DataMaskingDecisionUnprotected
		storeDataMaskingDecision(c, decision)
		return decision, nil
	}

	// Priority 3: Inherit when global AllTokens is disabled.
	if tokenMode == model.TokenDataMaskingModeInherit && !masking.AllTokens {
		decision.Mode = DataMaskingDecisionUnprotected
		storeDataMaskingDecision(c, decision)
		return decision, nil
	}

	// Priority 4 vs Priority 5: Policy-governed token under global replace mode.
	// Prove whether EVERY reachable enabled candidate channel is explicitly
	// root-authorized "trusted_plaintext".
	candidateCount, provenTrusted, proveErr := proveReachablePoolTrustedPlaintext(c, modelName, usingGroup, requestPath)
	if proveErr != nil {
		logger.LogError(c, common.LogText("data masking candidate proof failed: model=%s group=%s err=%v", modelName, usingGroup, proveErr))
		return nil, dataMaskingInternalError("unable to verify authoritative channel data masking policy")
	}
	if candidateCount > 0 && provenTrusted {
		// Before relaxing into Branch A (trusted_plaintext), confirm the token
		// mode authoritatively in the primary DB so a corrupted enum never
		// enters plaintext forwarding.
		if !tokenVerifiedDB {
			if err := verifyAuthoritativeTokenMode(); err != nil {
				return nil, err
			}
			decision.TokenMode = tokenMode
			if tokenMode == model.TokenDataMaskingModeCorrupted {
				lockProtectedDecision(c, decision)
				return decision, nil
			}
			if tokenMode == model.TokenDataMaskingModeExempt {
				decision.Mode = DataMaskingDecisionExempt
				storeDataMaskingDecision(c, decision)
				return decision, nil
			}
		}
		decision.Mode = DataMaskingDecisionTrustedPlaintext
		decision.ProtectionRequired = false
		decision.ChannelConstraintLocked = true
		GetChannelConstraints(c).AddFilter(dto.ChannelFilter{
			Kind:                  dto.FilterDataMaskingPolicy,
			DataMaskingConstraint: dto.DataMaskingConstraintTrustedPlaintext,
		})
		storeDataMaskingDecision(c, decision)
		return decision, nil
	}

	lockProtectedDecision(c, decision)
	return decision, nil
}

func lockProtectedDecision(c *gin.Context, decision *DataMaskingDecision) {
	decision.Mode = DataMaskingDecisionProtected
	decision.ProtectionRequired = true
	decision.ChannelConstraintLocked = true
	GetChannelConstraints(c).AddFilter(dto.ChannelFilter{
		Kind:                  dto.FilterDataMaskingPolicy,
		DataMaskingConstraint: dto.DataMaskingConstraintProtected,
	})
	storeDataMaskingDecision(c, decision)
}

func storeDataMaskingDecision(c *gin.Context, decision *DataMaskingDecision) {
	common.SetContextKey(c, constant.ContextKeyDataMaskingDecision, decision)
	common.SetContextKey(c, constant.ContextKeyDataMaskingProtectionRequired, decision.ProtectionRequired)
	if c != nil && c.Request != nil && decision != nil {
		switch decision.Mode {
		case DataMaskingDecisionProtected, DataMaskingDecisionExempt, DataMaskingDecisionTrustedPlaintext:
			c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), dataMaskingLogSuppressContextKey{}, true))
		}
	}
}

// proveReachablePoolTrustedPlaintext uses the exact same group traversal,
// model exact/normalized lookup, request-path/task/WS filters, and winning-pin
// rules as service/channel_select.go. For Branch B fast path when memory cache
// is warm and already shows a healthy protected channel, avoids redundant DB
// reads; otherwise proves in a single primary-DB pass whether every reachable
// candidate channel is enabled and explicitly authorized trusted_plaintext.
func proveReachablePoolTrustedPlaintext(c *gin.Context, modelName, usingGroup, requestPath string) (int, bool, error) {
	constraints := GetChannelConstraints(c)
	nonMaskingFilters := make([]dto.ChannelFilter, 0, len(constraints.Filters)+1)
	hasPathFilter := false
	for _, f := range constraints.Filters {
		if f.Kind == dto.FilterDataMaskingPolicy {
			continue
		}
		if f.Kind == dto.FilterRequestPath {
			hasPathFilter = true
		}
		nonMaskingFilters = append(nonMaskingFilters, f)
	}
	if !hasPathFilter && requestPath != "" {
		nonMaskingFilters = append(nonMaskingFilters, dto.ChannelFilter{
			Kind:        dto.FilterRequestPath,
			RequestPath: requestPath,
		})
	}

	// Winning pin: pin itself NEVER grants trust; we verify the pinned channel
	// directly in the primary DB.
	if pin, found, _ := constraints.ResolvedPin(); found {
		if pin.ChannelId <= 0 {
			return 0, false, nil
		}
		trusted, err := model.VerifyAllChannelsTrustedPlaintextDB([]int{pin.ChannelId})
		if err != nil {
			return 0, false, err
		}
		return 1, trusted, nil
	}

	if modelName == "" {
		return 0, false, nil
	}
	if usingGroup == "" {
		usingGroup = common.GetContextKeyString(c, constant.ContextKeyUsingGroup)
	}
	var groups []string
	if usingGroup == "auto" {
		userGroup := common.GetContextKeyString(c, constant.ContextKeyUserGroup)
		groups = GetRequestAutoGroups(c, userGroup)
	} else if usingGroup != "" {
		groups = []string{usingGroup}
	}
	if len(groups) == 0 {
		return 0, false, nil
	}

	// Fast path for Branch B: if the warm channel cache already proves at least
	// one reachable group has a healthy protected (required/unset) channel and
	// zero corrupted/missing entries, the pool cannot qualify for Branch A.
	if common.MemoryCacheEnabled {
		for _, g := range groups {
			if model.CachedPoolHasProtectedChannel(g, modelName, nonMaskingFilters) {
				return 1, false, nil
			}
		}
	}

	totalCandidates := 0
	allTrusted := true
	for _, g := range groups {
		count, groupTrusted, err := model.EvaluateCandidatePoolTrustedPlaintextDB(g, modelName, nonMaskingFilters)
		if err != nil {
			return 0, false, err
		}
		if count > 0 {
			totalCandidates += count
			if !groupTrusted {
				allTrusted = false
			}
		}
	}
	if totalCandidates == 0 {
		return 0, false, nil
	}
	return totalCandidates, allTrusted, nil
}

// VerifyPreSendDataMaskingPolicyOnly asserts the locked DataMaskingDecision,
// active policy version, and authoritative selected-channel policy without
// re-scanning a JSON body. Used immediately before WebSocket dials (Realtime
// trusted branch, Responses WS) and right before writing an already-verified
// WebSocket frame after dial completion.
func VerifyPreSendDataMaskingPolicyOnly(
	c *gin.Context,
	channelID int,
	fallbackSetting *relaydto.ChannelSettings,
) *types.NewAPIError {
	return verifyPreSendDataMasking(c, channelID, fallbackSetting, nil, nil, false)
}

// VerifyPreSendDataMaskingInvariant symmetrically checks the selected channel's
// authoritative policy against the request's locked DataMaskingDecision and
// enforces mandatory post-conversion final outbound text & media verification
// before any upstream dial, frame write, or HTTP Do(req).
func VerifyPreSendDataMaskingInvariant(
	c *gin.Context,
	channelID int,
	fallbackSetting *relaydto.ChannelSettings,
	payload []byte,
	session *datamask.ResponseUnmaskSession,
) *types.NewAPIError {
	return verifyPreSendDataMasking(c, channelID, fallbackSetting, payload, session, true)
}

func verifyPreSendDataMasking(
	c *gin.Context,
	channelID int,
	fallbackSetting *relaydto.ChannelSettings,
	payload []byte,
	session *datamask.ResponseUnmaskSession,
	verifyPayload bool,
) *types.NewAPIError {
	if c == nil {
		return nil
	}
	policy := model.CurrentRequestPolicy()
	masking := policy.DataMasking
	decision, hasDecision := GetDataMaskingDecision(c)

	// Enforce decision/version invariants whenever replace mode is currently
	// active OR the locked decision originated from replace protection/exemption
	// (preventing mid-request global mode flips or policy drift from bypassing
	// an already-locked decision, while leaving unrelated policy reloads when
	// masking is completely off unaffected).
	replaceRelevant := masking.Mode == operation_setting.DataMaskingModeReplace ||
		(hasDecision && decision != nil && (decision.GlobalMode == operation_setting.DataMaskingModeReplace ||
			decision.Mode == DataMaskingDecisionProtected ||
			decision.Mode == DataMaskingDecisionTrustedPlaintext ||
			decision.Mode == DataMaskingDecisionExempt))
	if !replaceRelevant {
		return nil
	}

	if hasDecision && decision != nil {
		if decision.PolicyVersion != 0 && policy.Version != 0 && decision.PolicyVersion != policy.Version {
			logger.LogWarn(c, common.LogText("data masking pre-send invariant failed: policy version drift decision_v=%d active_v=%d channel_id=%d", decision.PolicyVersion, policy.Version, channelID))
			return dataMaskingInternalError("data masking policy version changed after routing decision")
		}
		if decision.GlobalMode == operation_setting.DataMaskingModeReplace && masking.Mode != operation_setting.DataMaskingModeReplace {
			logger.LogWarn(c, common.LogText("data masking pre-send invariant failed: global mode changed from replace to %s channel_id=%d", masking.Mode, channelID))
			return dataMaskingInternalError("data masking global mode changed after routing decision")
		}
	}

	if !hasDecision || decision == nil {
		// Fail closed if replace mode is active without a locked pre-routing decision.
		logger.LogWarn(c, common.LogText("data masking pre-send invariant failed: missing decision channel_id=%d", channelID))
		return types.NewErrorWithStatusCode(
			errors.New("data masking policy decision missing"),
			types.ErrorCode("DATA_MASKING_INTERNAL_ERROR"),
			http.StatusServiceUnavailable,
			types.ErrOptionWithSkipRetry(),
		)
	}

	resolveChannelPolicy := func() (string, error) {
		if model.DB != nil && channelID > 0 {
			return model.GetChannelAuthoritativeDataMaskingPolicy(channelID)
		}
		if fallbackSetting != nil {
			p := fallbackSetting.EffectiveDataMaskingPolicy()
			if p == relaydto.ChannelDataMaskingPolicyCorrupted {
				return p, errors.New("corrupted channel data masking policy")
			}
			return p, nil
		}
		return relaydto.ChannelDataMaskingPolicyCorrupted, errors.New("missing channel policy")
	}

	switch decision.Mode {
	case DataMaskingDecisionExempt:
		if decision.TokenMode != model.TokenDataMaskingModeExempt {
			return dataMaskingInternalError("invalid exempt decision state")
		}
		return nil

	case DataMaskingDecisionUnprotected:
		if decision.TokenMode != model.TokenDataMaskingModeInherit || masking.AllTokens {
			return dataMaskingInternalError("data masking policy tightened after routing decision")
		}
		return nil

	case DataMaskingDecisionTrustedPlaintext:
		chPolicy, err := resolveChannelPolicy()
		if err != nil || chPolicy != relaydto.ChannelDataMaskingPolicyTrustedPlaintext {
			logger.LogWarn(c, common.LogText("data masking pre-send invariant blocked branch A: channel_id=%d policy=%s err=%v", channelID, chPolicy, err))
			return dataMaskingInternalError("selected channel is not authorized for trusted plaintext forwarding")
		}
		return nil

	case DataMaskingDecisionProtected:
		chPolicy, err := resolveChannelPolicy()
		if err != nil || (chPolicy != relaydto.ChannelDataMaskingPolicyRequired && chPolicy != relaydto.ChannelDataMaskingPolicyUnset) {
			logger.LogWarn(c, common.LogText("data masking pre-send invariant blocked branch B: channel_id=%d policy=%s err=%v", channelID, chPolicy, err))
			return dataMaskingInternalError("selected channel violates mandatory data masking protection")
		}
		if !verifyPayload {
			return nil
		}

		// Verify prior inspection state was CompleteClean or CompleteReplaced.
		rawRep, ok := common.GetContextKey(c, constant.ContextKeyDataMasking)
		if !ok || rawRep == nil {
			return dataMaskingInternalError("missing data masking inspection report")
		}
		rep, ok := rawRep.(datamask.Report)
		if !ok {
			return dataMaskingInternalError("invalid data masking inspection report")
		}
		status := rep.InspectionStatus
		if status == "" {
			status = rep.ComputeInspectionStatus()
		}
		if status != datamask.InspectionStatusCompleteClean && status != datamask.InspectionStatusCompleteReplaced {
			return dataMaskingInternalError("incomplete data masking inspection state")
		}

		// Mandatory email protection check + unconditional post-conversion final check
		// (NEVER skipped on rep.Replaced == 0).
		opts := datamask.Options{
			Categories:         masking.Categories,
			ReplaceCategories:  masking.ReplaceCategories,
			MaxBodyBytes:       datamask.ResolveReplaceMaxBodyBytes(masking.MaxBodyBytes),
			CompiledDictionary: policy.DataMaskingMatcher,
		}
		ver := datamask.VerifyFinalOutboundPayload(payload, opts, session)
		rep.OutboundVerified = ver.Verified
		rep.OutboundBytes = ver.Bytes
		rep.OutboundSHA256 = ver.SHA256
		rep.OutboundResidual = ver.ResidualCount
		rep.HasUnscannedImage = rep.HasUnscannedImage || ver.Report.HasUnscannedImage
		common.SetContextKey(c, constant.ContextKeyDataMasking, rep)
		if !ver.Verified {
			logger.LogWarn(c, common.LogText("data masking final outbound check blocked: reason=%s residual=%d unhandled=%d bytes=%d sha256=%s",
				ver.FailureReason, ver.ResidualCount, ver.UnhandledCount, ver.Bytes, ver.SHA256))
			switch ver.FailureReason {
			case datamask.FinalFailureTruncated:
				return types.NewErrorWithStatusCode(
					errors.New("request payload exceeds data masking size limit"),
					types.ErrorCode("DATA_MASKING_PAYLOAD_TOO_LARGE"),
					http.StatusRequestEntityTooLarge,
					types.ErrOptionWithSkipRetry(),
				)
			case datamask.FinalFailureIncomplete:
				return types.NewErrorWithStatusCode(
					errors.New("request contains unsupported or incomplete content under mandatory data masking"),
					types.ErrorCode("DATA_MASKING_UNSUPPORTED_PROTOCOL"),
					http.StatusUnprocessableEntity,
					types.ErrOptionWithSkipRetry(),
				)
			case datamask.FinalFailureAmbiguousEmail:
				datamask.RecordAmbiguousEmailBlocked(1)
				return types.NewErrorWithStatusCode(
					errors.New("ambiguous glued email detected; separate the email address with spaces or punctuation and retry"),
					types.ErrorCode("DATA_MASKING_AMBIGUOUS_EMAIL"),
					http.StatusUnprocessableEntity,
					types.ErrOptionWithSkipRetry(),
				)
			default:
				return dataMaskingInternalError("final outbound data masking verification failed")
			}
		}
		// Under mandatory protection, all legitimate external image URLs MUST
		// have been downloaded, raster-decoded, and materialized as inline
		// base64 bytes before protocol conversion so upstream providers never
		// re-fetch a mutable URL (TOCTOU). Any http(s) image URL remaining in
		// the final outbound payload is strictly rejected with 422.
		if len(ver.Report.ExternalImageURLs) > 0 {
			rep.OutboundVerified = false
			common.SetContextKey(c, constant.ContextKeyDataMasking, rep)
			logger.LogWarn(c, common.LogText("data masking final outbound check blocked external image url=%s", RedactURLForLog(ver.Report.ExternalImageURLs[0])))
			return types.NewErrorWithStatusCode(
				errors.New("outbound payload references an external image URL under mandatory data masking; verified inline raster bytes are required"),
				types.ErrorCode("DATA_MASKING_UNSUPPORTED_PROTOCOL"),
				http.StatusUnprocessableEntity,
				types.ErrOptionWithSkipRetry(),
			)
		}
		return nil

	default:
		return dataMaskingInternalError("unknown data masking decision mode")
	}
}

func dataMaskingInternalError(msg string) *types.NewAPIError {
	return types.NewErrorWithStatusCode(
		errors.New(msg),
		types.ErrorCode("DATA_MASKING_INTERNAL_ERROR"),
		http.StatusServiceUnavailable,
		types.ErrOptionWithSkipRetry(),
	)
}

// ValidateExternalImageURLBeforeFetch inspects an external http(s) image URL
// and all of its query/userinfo/path text BEFORE any remote HTTP or Worker
// fetch occurs in protected mode. Returns a 422 NewAPIError with zero raw URL
// echoed when sensitive data or ambiguous glued emails are detected.
func ValidateExternalImageURLBeforeFetch(c *gin.Context, rawURL string) *types.NewAPIError {
	decision, ok := GetDataMaskingDecision(c)
	if !ok || decision == nil || !decision.ProtectionRequired {
		return nil
	}
	policy := model.CurrentRequestPolicy()
	masking := policy.DataMasking
	opts := datamask.Options{
		Categories:         masking.Categories,
		ReplaceCategories:  masking.ReplaceCategories,
		CompiledDictionary: policy.DataMaskingMatcher,
	}
	if !datamask.HasMandatoryEmailProtection(opts) {
		return dataMaskingInternalError("email data masking category is required in protected mode")
	}
	toScan := rawURL
	if parsed, err := url.Parse(rawURL); err == nil {
		parts := []string{rawURL}
		if parsed.Path != "" {
			parts = append(parts, parsed.Path)
		}
		if parsed.RawPath != "" && parsed.RawPath != parsed.Path {
			parts = append(parts, parsed.RawPath)
		}
		if escaped := parsed.EscapedPath(); escaped != "" {
			if unescaped, pErr := url.PathUnescape(escaped); pErr == nil && unescaped != "" {
				parts = append(parts, unescaped)
				if strings.ContainsRune(unescaped, '%') {
					if unescaped2, pErr2 := url.PathUnescape(unescaped); pErr2 == nil && unescaped2 != "" && unescaped2 != unescaped {
						parts = append(parts, unescaped2)
					}
				}
			}
		}
		if parsed.RawQuery != "" {
			if decodedQuery, qErr := url.QueryUnescape(parsed.RawQuery); qErr == nil && decodedQuery != "" {
				parts = append(parts, decodedQuery)
				if strings.ContainsRune(decodedQuery, '%') {
					if decodedQuery2, qErr2 := url.QueryUnescape(decodedQuery); qErr2 == nil && decodedQuery2 != "" && decodedQuery2 != decodedQuery {
						parts = append(parts, decodedQuery2)
					}
				}
			}
		}
		if parsed.Fragment != "" {
			parts = append(parts, parsed.Fragment)
			if decodedFrag, fErr := url.QueryUnescape(parsed.Fragment); fErr == nil && decodedFrag != "" && decodedFrag != parsed.Fragment {
				parts = append(parts, decodedFrag)
			}
		}
		if parsed.User != nil {
			parts = append(parts, parsed.User.String())
		}
		toScan = strings.Join(parts, " ")
	}
	rep := datamask.Inspect(toScan, opts)
	if rep.Truncated {
		return types.NewErrorWithStatusCode(
			errors.New("external media URL exceeds data masking inspection limit"),
			types.ErrorCode("DATA_MASKING_PAYLOAD_TOO_LARGE"),
			http.StatusRequestEntityTooLarge,
			types.ErrOptionWithSkipRetry(),
		)
	}
	if rep.Partial || len(rep.Errors) > 0 {
		return types.NewErrorWithStatusCode(
			errors.New("external media URL could not be completely inspected under mandatory data masking"),
			types.ErrorCode("DATA_MASKING_UNSUPPORTED_PROTOCOL"),
			http.StatusUnprocessableEntity,
			types.ErrOptionWithSkipRetry(),
		)
	}
	if rep.AmbiguousEmailCount > 0 {
		datamask.RecordAmbiguousEmailBlocked(1)
		return types.NewErrorWithStatusCode(
			errors.New("ambiguous glued email detected in media URL; separate the email address and retry"),
			types.ErrorCode("DATA_MASKING_AMBIGUOUS_EMAIL"),
			http.StatusUnprocessableEntity,
			types.ErrOptionWithSkipRetry(),
		)
	}
	for _, cat := range masking.ReplaceCategories {
		if rep.Hits[cat] > 0 {
			return types.NewErrorWithStatusCode(
				errors.New("external media URL contains sensitive data and cannot be fetched in protected mode"),
				types.ErrorCode("DATA_MASKING_UNSUPPORTED_PROTOCOL"),
				http.StatusUnprocessableEntity,
				types.ErrOptionWithSkipRetry(),
			)
		}
	}
	return nil
}

// RedactURLForLog removes credentials, paths, query strings, and fragments from
// a URL before writing any operational log line so sensitive URL segments never
// leak into ordinary logs.
func RedactURLForLog(rawURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return "[redacted-url]"
	}
	return parsed.Scheme + "://" + parsed.Host
}
