package relay

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relay/helper"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/service/datamask"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/gin-gonic/gin"
	"github.com/samber/lo"
)

const contextKeyDataMaskingAttemptState = "data_masking_attempt_state"

type dataMaskingAttemptState struct {
	rawBytes     []byte
	patchedBytes []byte
	report       datamask.Report
	hasReport    bool
	applied      bool
	hasPolicy    bool
	masking      operation_setting.DataMaskingSetting
	matcher      *datamask.Dictionary
}

func isDataMaskingActive(c *gin.Context, masking operation_setting.DataMaskingSetting) bool {
	if c == nil {
		return false
	}
	if masking.Mode != operation_setting.DataMaskingModeDetect &&
		masking.Mode != operation_setting.DataMaskingModeReplace {
		return false
	}
	if decision, ok := service.GetDataMaskingDecision(c); ok && decision != nil {
		switch decision.Mode {
		case service.DataMaskingDecisionExempt, service.DataMaskingDecisionTrustedPlaintext:
			return false
		case service.DataMaskingDecisionProtected:
			return true
		case service.DataMaskingDecisionUnprotected:
			if masking.Mode == operation_setting.DataMaskingModeReplace {
				return false
			}
		}
	}
	tokenMode := model.ResolveTokenDataMaskingMode(
		common.GetContextKeyString(c, constant.ContextKeyDataMaskingMode),
		common.GetContextKeyBool(c, constant.ContextKeyDataMaskingEnabled),
	)
	if tokenMode == model.TokenDataMaskingModeExempt {
		return false
	}
	if tokenMode == model.TokenDataMaskingModeInherit && !masking.AllTokens {
		return false
	}
	channelSetting, ok := common.GetContextKeyType[dto.ChannelSettings](c, constant.ContextKeyChannelSetting)
	if !ok {
		return false
	}
	chPolicy := channelSetting.EffectiveDataMaskingPolicy()
	if masking.Mode == operation_setting.DataMaskingModeReplace {
		return chPolicy != dto.ChannelDataMaskingPolicyTrustedPlaintext
	}
	return chPolicy == dto.ChannelDataMaskingPolicyRequired
}

func isProtectedReplaceDecision(c *gin.Context, masking operation_setting.DataMaskingSetting) bool {
	if c == nil || masking.Mode != operation_setting.DataMaskingModeReplace {
		return false
	}
	if decision, ok := service.GetDataMaskingDecision(c); ok && decision != nil {
		return decision.ProtectionRequired
	}
	return isDataMaskingActive(c, masking)
}

func resolveOrFallbackDataMaskingDecision(c *gin.Context, info *relaycommon.RelayInfo, masking operation_setting.DataMaskingSetting) (*service.DataMaskingDecision, *types.NewAPIError) {
	if existing, ok := service.GetDataMaskingDecision(c); ok && existing != nil {
		return existing, nil
	}
	if masking.Mode != operation_setting.DataMaskingModeReplace {
		return &service.DataMaskingDecision{Mode: service.DataMaskingDecisionUnprotected, GlobalMode: masking.Mode}, nil
	}
	// When called outside Distributor (e.g. unit tests directly invoking
	// PrepareRequestBilling with a pre-set channel setting), resolve consistently.
	if model.DB != nil && info != nil && info.OriginModelName != "" {
		usingGroup := info.UsingGroup
		if usingGroup == "" {
			usingGroup = common.GetContextKeyString(c, constant.ContextKeyUsingGroup)
		}
		path := ""
		if c != nil && c.Request != nil && c.Request.URL != nil {
			path = c.Request.URL.Path
		}
		return service.ResolveAndLockDataMaskingDecision(c, info.OriginModelName, usingGroup, path)
	}
	tokenMode := model.ResolveTokenDataMaskingMode(
		common.GetContextKeyString(c, constant.ContextKeyDataMaskingMode),
		common.GetContextKeyBool(c, constant.ContextKeyDataMaskingEnabled),
	)
	dec := &service.DataMaskingDecision{
		GlobalMode: masking.Mode,
		AllTokens:  masking.AllTokens,
		TokenMode:  tokenMode,
		TokenID:    common.GetContextKeyInt(c, constant.ContextKeyTokenId),
	}
	switch {
	case tokenMode == model.TokenDataMaskingModeCorrupted:
		dec.Mode = service.DataMaskingDecisionProtected
		dec.ProtectionRequired = true
	case tokenMode == model.TokenDataMaskingModeExempt:
		dec.Mode = service.DataMaskingDecisionExempt
	case tokenMode == model.TokenDataMaskingModeInherit && !masking.AllTokens:
		dec.Mode = service.DataMaskingDecisionUnprotected
	default:
		chSetting, ok := common.GetContextKeyType[dto.ChannelSettings](c, constant.ContextKeyChannelSetting)
		if ok && chSetting.EffectiveDataMaskingPolicy() == dto.ChannelDataMaskingPolicyTrustedPlaintext {
			dec.Mode = service.DataMaskingDecisionTrustedPlaintext
		} else {
			dec.Mode = service.DataMaskingDecisionProtected
			dec.ProtectionRequired = true
		}
	}
	common.SetContextKey(c, constant.ContextKeyDataMaskingDecision, dec)
	common.SetContextKey(c, constant.ContextKeyDataMaskingProtectionRequired, dec.ProtectionRequired)
	return dec, nil
}

func dataMaskingScopeKey(c *gin.Context) string {
	if c == nil {
		return "tok:0"
	}
	return fmt.Sprintf("tok:%d", common.GetContextKeyInt(c, constant.ContextKeyTokenId))
}

func bindDataMaskingUnmaskSession(c *gin.Context, mappings, categories map[string]string) *datamask.ResponseUnmaskSession {
	if c == nil {
		return nil
	}
	session := datamask.NewResponseUnmaskSessionWithCategories(dataMaskingScopeKey(c), mappings, categories, datamask.DefaultVault)
	common.SetContextKey(c, constant.ContextKeyDataMaskingUnmask, session)
	return session
}

func clearDataMaskingUnmaskSession(c *gin.Context) {
	if c != nil && c.Keys != nil {
		delete(c.Keys, string(constant.ContextKeyDataMaskingUnmask))
	}
}

// PrepareRequestBilling estimates and reserves one request's charge. Transports
// provide the current request body through BodyStorage or BillingRequestInput;
// channel retries retain the resulting billing session and pricing snapshot.
func PrepareRequestBilling(c *gin.Context, info *relaycommon.RelayInfo) *types.NewAPIError {
	needSensitiveCheck := setting.ShouldCheckPromptSensitive()
	policy := model.CurrentRequestPolicy()
	masking := policy.DataMasking
	decision, dmErr := resolveOrFallbackDataMaskingDecision(c, info, masking)
	if dmErr != nil {
		service.SuppressRelayCallArchiveBodies(c)
		return dmErr
	}
	if masking.Mode == operation_setting.DataMaskingModeReplace &&
		(decision.Mode == service.DataMaskingDecisionExempt || decision.Mode == service.DataMaskingDecisionTrustedPlaintext) {
		// Exempt and trusted_plaintext authorize upstream forwarding only;
		// never capture unmasked plaintext into call archive bodies.
		service.SuppressRelayCallArchiveBodies(c)
	}
	protectedReplace := decision.ProtectionRequired && masking.Mode == operation_setting.DataMaskingModeReplace
	needDataMasking := protectedReplace || isDataMaskingActive(c, masking)

	meta := &types.TokenCountMeta{TokenType: types.TokenTypeTokenizer}
	if info != nil && info.Request != nil && (needSensitiveCheck || constant.CountToken || needDataMasking) {
		meta = info.Request.GetTokenCountMeta()
	} else if info != nil {
		// Avoid building CombineText when only the pricing quantities are needed.
		switch request := info.Request.(type) {
		case *dto.GeneralOpenAIRequest:
			meta.MaxTokens = int(max(lo.FromPtr(request.MaxTokens), lo.FromPtr(request.MaxCompletionTokens)))
		case *dto.OpenAIResponsesRequest:
			meta.MaxTokens = int(lo.FromPtr(request.MaxOutputTokens))
		case *dto.ClaudeRequest:
			meta.MaxTokens = int(lo.FromPtr(request.MaxTokens))
		case *dto.ImageRequest:
			meta = request.GetTokenCountMeta()
		}
	}

	// Enforce hard-block sensitive word checks on the raw prompt before any
	// outbound data-masking replacement mutates the request text.
	if needSensitiveCheck && meta != nil {
		if contains, words := service.CheckSensitiveText(meta.CombineText); contains {
			service.SuppressRelayCallArchiveBodies(c)
			service.RequestPolicy(c).AddEvent(service.PolicyEvent{ErrorCode: string(types.ErrorCodeSensitiveWordsDetected), ErrorSource: "local", Decision: service.PolicyDecision{Action: "stop", Reason: "local_rejection", Source: "global"}, Health: "unchanged"})
			logger.LogWarn(c, common.LogText("user sensitive words detected: count=%d", len(words)))
			return types.NewError(errors.New("user sensitive words detected"), types.ErrorCodeSensitiveWordsDetected)
		}
	}

	// In replace mode on supported text protocols, rewrite the incoming JSON and
	// refresh both BodyStorage and info.Request before token estimation so
	// passthrough channels, converted channels, WebSocket create payloads, and
	// call archives all see the masked request.
	var rewrittenReport *datamask.Report
	var maskState *dataMaskingAttemptState
	if needDataMasking && masking.Mode == operation_setting.DataMaskingModeReplace {
		if protectedReplace {
			optsCheck := datamask.Options{
				Categories:        masking.Categories,
				ReplaceCategories: masking.ReplaceCategories,
			}
			if !datamask.HasMandatoryEmailProtection(optsCheck) {
				service.SuppressRelayCallArchiveBodies(c)
				return types.NewErrorWithStatusCode(
					errors.New("mandatory email data masking category is missing from active replace configuration"),
					types.ErrorCode("DATA_MASKING_INTERNAL_ERROR"),
					http.StatusServiceUnavailable,
					types.ErrOptionWithSkipRetry(),
				)
			}
			if info == nil || info.Request == nil {
				service.SuppressRelayCallArchiveBodies(c)
				return types.NewErrorWithStatusCode(
					errors.New("protocol is not supported under mandatory data masking"),
					types.ErrorCode("DATA_MASKING_UNSUPPORTED_PROTOCOL"),
					http.StatusUnprocessableEntity,
					types.ErrOptionWithSkipRetry(),
				)
			}
		}
		if info != nil && info.Request != nil {
			protocol, supported := dataMaskingProtocolForRequest(info.Request)
			if !supported {
				if protectedReplace {
					service.SuppressRelayCallArchiveBodies(c)
					return types.NewErrorWithStatusCode(
						errors.New("protocol is not supported under mandatory data masking"),
						types.ErrorCode("DATA_MASKING_UNSUPPORTED_PROTOCOL"),
						http.StatusUnprocessableEntity,
						types.ErrOptionWithSkipRetry(),
					)
				}
			} else {
				rawBytes, patchedBytes, rep := applyDataMaskingReplace(c, info, protocol, masking, policy.DataMaskingMatcher)
				inlinedImages := false
				if protectedReplace {
					if blockErr := enforceProtectedReportGate(c, &rep, meta); blockErr != nil {
						service.SuppressRelayCallArchiveBodies(c)
						return blockErr
					}
					// Verify every external http(s) image URL and materialize the
					// exact verified raster bytes inline before token estimation or
					// protocol conversion so upstream never re-fetches a mutable URL.
					if len(rep.ExternalImageURLs) > 0 {
						currentBody := rawBytes
						if len(patchedBytes) > 0 {
							currentBody = patchedBytes
						}
						inlinedBody, imgErr := verifyAndInlineProtectedExternalImages(c, info, protocol, currentBody, &rep)
						if imgErr != nil {
							service.SuppressRelayCallArchiveBodies(c)
							return imgErr
						}
						patchedBytes = inlinedBody
						inlinedImages = true
					}
				}
				rewrittenReport = &rep
				maskState = &dataMaskingAttemptState{
					rawBytes:     rawBytes,
					patchedBytes: patchedBytes,
					applied:      true,
					hasPolicy:    true,
					masking:      masking,
					matcher:      policy.DataMaskingMatcher,
				}
				session := bindDataMaskingUnmaskSession(c, rep.Mappings, rep.MappingCategories)
				rep.SevereHits = rep.CountSevereHits()
				if session != nil {
					rep.NovelSevereHits = session.NovelSevereCount()
				}
				if rep.Replaced > 0 || inlinedImages {
					meta = info.Request.GetTokenCountMeta()
				} else if protectedReplace && len(rawBytes) > 0 {
					// CompleteClean: safe to capture request body into archive only AFTER
					// inspection proved zero unhandled sensitive data.
					service.CaptureRelayCallRequest(c, rawBytes)
				}
			}
		}
	}

	if needDataMasking && meta != nil {
		if rewrittenReport != nil {
			rewrittenReport.Mode = operation_setting.DataMaskingModeReplace
			if !protectedReplace {
				rewrittenReport.Partial = rewrittenReport.Partial || hasNonVerifiedNonImageFiles(meta.Files)
			}
			rewrittenReport.InspectionStatus = rewrittenReport.ComputeInspectionStatus()
			common.SetContextKey(c, constant.ContextKeyDataMasking, *rewrittenReport)
			if maskState != nil {
				maskState.report = *rewrittenReport
				maskState.hasReport = true
				c.Set(contextKeyDataMaskingAttemptState, maskState)
			}
			logger.LogInfo(c, common.LogText("data masking replace: status=%s hits=%s replaced=%d has_unscanned_image=%t errors=%s elapsed_ms=%d",
				rewrittenReport.InspectionStatus, common.GetJsonString(rewrittenReport.Hits), rewrittenReport.Replaced, rewrittenReport.HasUnscannedImage, common.GetJsonString(rewrittenReport.Errors), rewrittenReport.ElapsedMS))
		} else {
			partial := meta.TokenCountPartial || len(meta.Files) > 0
			fallbackText := func() string {
				text := meta.CombineText
				if request, ok := info.Request.(*dto.OpenAIResponsesRequest); ok && meta.TokenCountPartial {
					text = appendResponsesDataMaskingText(text, request.Input)
				}
				return text
			}
			rep := recordDataMaskingReport(c, info, fallbackText, partial, len(meta.Files) > 0, masking, policy.DataMaskingMatcher)
			c.Set(contextKeyDataMaskingAttemptState, &dataMaskingAttemptState{
				report:    rep,
				hasReport: true,
				applied:   true,
				hasPolicy: true,
				masking:   masking,
				matcher:   policy.DataMaskingMatcher,
			})
		}
	} else if c != nil {
		c.Set(contextKeyDataMaskingAttemptState, &dataMaskingAttemptState{
			hasPolicy: true,
			masking:   masking,
			matcher:   policy.DataMaskingMatcher,
		})
	}

	tokens, err := service.EstimateRequestToken(c, meta, info)
	if err != nil {
		var apiErr *types.NewAPIError
		if errors.As(err, &apiErr) {
			service.SuppressRelayCallArchiveBodies(c)
			return apiErr
		}
		return types.NewError(err, types.ErrorCodeCountTokenFailed)
	}
	info.SetEstimatePromptTokens(tokens)
	if meta != nil {
		localCoverage := "full"
		if meta.TokenCountPartial || len(meta.Files) > 0 {
			localCoverage = "partial"
		}
		common.SetContextKey(c, constant.ContextKeyUsageAuditLocalCoverage, localCoverage)
	}

	priceData, err := helper.ModelPriceHelper(c, info, tokens, meta)
	if err != nil {
		if err.Error() == "unmarshal_model_mapping_failed" || err.Error() == "model_mapping_contains_cycle" {
			return types.NewError(err, types.ErrorCodeChannelModelMappedError, types.ErrOptionWithSkipRetry())
		}
		return types.NewError(err, types.ErrorCodeModelPriceError, types.ErrOptionWithStatusCode(http.StatusBadRequest))
	}
	if priceData.FreeModel {
		logger.LogInfo(c, common.LogText("model %s is free, skipping pre-consume", info.GetBillingModelName()))
		return nil
	}
	return service.PreConsumeBilling(c, priceData.QuotaToPreConsume, info)
}

// SyncRequestBillingForAttempt refreshes the effective billing model, pricing
// snapshot (across tiered_expr and legacy modes), and quota reservation when a
// channel attempt selects a channel with a different mapped billing target or
// group ratio.
func SyncRequestBillingForAttempt(c *gin.Context, info *relaycommon.RelayInfo) *types.NewAPIError {
	if c == nil || info == nil {
		return nil
	}
	nextBillingModel, err := helper.ResolveEffectiveBillingModel(c, info)
	if err != nil {
		return types.NewError(err, types.ErrorCodeChannelModelMappedError, types.ErrOptionWithSkipRetry())
	}
	if nextBillingModel == info.GetBillingModelName() {
		return service.PrepareTieredBillingForSelectedGroup(c, info)
	}

	meta := &types.TokenCountMeta{TokenType: types.TokenTypeTokenizer}
	if imgReq, ok := info.Request.(*dto.ImageRequest); ok {
		meta = imgReq.GetTokenCountMeta()
	}
	priceData, priceErr := helper.ModelPriceHelper(c, info, info.GetEstimatePromptTokens(), meta)
	if priceErr != nil {
		return types.NewError(priceErr, types.ErrorCodeModelPriceError, types.ErrOptionWithStatusCode(http.StatusBadRequest), types.ErrOptionWithSkipRetry())
	}
	if priceData.FreeModel || priceData.GroupRatioInfo.GroupRatio == 0 {
		if info.Billing != nil {
			info.PriceData.FreeModel = false
		}
		return nil
	}
	info.PriceData.FreeModel = false
	if info.Billing == nil {
		return service.PreConsumeBilling(c, priceData.QuotaToPreConsume, info)
	}
	if reserveErr := info.Billing.Reserve(priceData.QuotaToPreConsume); reserveErr != nil {
		var apiErr *types.NewAPIError
		if errors.As(reserveErr, &apiErr) {
			return apiErr
		}
		return types.NewError(reserveErr, types.ErrorCodeUpdateDataError, types.ErrOptionWithSkipRetry())
	}
	info.FinalPreConsumedQuota = info.Billing.GetPreConsumedQuota()
	return nil
}

func dataMaskingProtocolForRequest(req dto.Request) (datamask.ProtocolFormat, bool) {
	switch req.(type) {
	case *dto.GeneralOpenAIRequest:
		return datamask.ProtocolOpenAIChat, true
	case *dto.OpenAIResponsesRequest, *dto.OpenAIResponsesCompactionRequest:
		return datamask.ProtocolOpenAIResponses, true
	case *dto.ClaudeRequest:
		return datamask.ProtocolClaudeMessages, true
	default:
		return "", false
	}
}

func hasNonVerifiedNonImageFiles(files []*types.FileMeta) bool {
	for _, f := range files {
		if f == nil {
			continue
		}
		if f.FileType != types.FileTypeImage {
			return true
		}
	}
	return false
}

var protectedInlineImageMaxBodyBytes = datamask.DefaultMaxInlineImageBodyBytes

func estimatedInlinedImageByteDelta(protocol datamask.ProtocolFormat, rawURL, mime, b64 string) int {
	if protocol == datamask.ProtocolClaudeMessages {
		// Replaces {"type":"url","url":"<rawURL>"} with {"type":"base64","media_type":"<mime>","data":"<b64>"}.
		replLen := len(`{"type":"base64","media_type":"`) + len(mime) + len(`","data":"`) + len(b64) + len(`"}`)
		origLen := len(`{"type":"url","url":"`) + len(rawURL) + len(`"}`)
		return replLen - origLen
	}
	replLen := len("data:") + len(mime) + len(";base64,") + len(b64)
	return replLen - len(rawURL)
}

func verifyAndInlineProtectedExternalImages(
	c *gin.Context,
	info *relaycommon.RelayInfo,
	protocol datamask.ProtocolFormat,
	currentBody []byte,
	rep *datamask.Report,
) ([]byte, *types.NewAPIError) {
	maxBytes := protectedInlineImageMaxBodyBytes
	if maxBytes <= 0 {
		maxBytes = datamask.DefaultMaxInlineImageBodyBytes
	}
	if len(currentBody) > maxBytes {
		return nil, types.NewErrorWithStatusCode(
			errors.New("request payload exceeds data masking size limit before inlining verified image"),
			types.ErrorCode("DATA_MASKING_PAYLOAD_TOO_LARGE"),
			http.StatusRequestEntityTooLarge,
			types.ErrOptionWithSkipRetry(),
		)
	}
	urlCounts := make(map[string]int, len(rep.ExternalImageURLs))
	for _, imgURL := range rep.ExternalImageURLs {
		urlCounts[imgURL]++
	}
	estimatedBytes := len(currentBody)
	verifiedMap := make(map[string]datamask.VerifiedInlineImage, len(urlCounts))
	for _, imgURL := range rep.ExternalImageURLs {
		if _, done := verifiedMap[imgURL]; done {
			continue
		}
		mime, b64, urlErr := service.VerifyExternalImageURLAsRaster(c, imgURL)
		if urlErr != nil {
			return nil, urlErr
		}
		delta := estimatedInlinedImageByteDelta(protocol, imgURL, mime, b64)
		estimatedBytes += urlCounts[imgURL] * delta
		if estimatedBytes > maxBytes {
			return nil, types.NewErrorWithStatusCode(
				errors.New("request payload exceeds data masking size limit while inlining verified images"),
				types.ErrorCode("DATA_MASKING_PAYLOAD_TOO_LARGE"),
				http.StatusRequestEntityTooLarge,
				types.ErrOptionWithSkipRetry(),
			)
		}
		verifiedMap[imgURL] = datamask.VerifiedInlineImage{
			MIME:   mime,
			Base64: b64,
		}
	}
	inlinedBytes, changed, tooLarge := datamask.InlineVerifiedExternalImages(
		currentBody,
		protocol,
		verifiedMap,
		maxBytes,
	)
	if tooLarge {
		return nil, types.NewErrorWithStatusCode(
			errors.New("request payload exceeds data masking size limit after inlining verified image"),
			types.ErrorCode("DATA_MASKING_PAYLOAD_TOO_LARGE"),
			http.StatusRequestEntityTooLarge,
			types.ErrOptionWithSkipRetry(),
		)
	}
	if !changed {
		return nil, types.NewErrorWithStatusCode(
			errors.New("unable to bind verified external image bytes into protected request payload"),
			types.ErrorCode("DATA_MASKING_UNSUPPORTED_PROTOCOL"),
			http.StatusUnprocessableEntity,
			types.ErrOptionWithSkipRetry(),
		)
	}
	if err := setRequestBodyAndArchive(c, info, inlinedBytes); err != nil {
		return nil, types.NewErrorWithStatusCode(
			errors.New("failed to apply verified inline image bytes to request"),
			types.ErrorCode("DATA_MASKING_INTERNAL_ERROR"),
			http.StatusServiceUnavailable,
			types.ErrOptionWithSkipRetry(),
		)
	}
	rep.HasUnscannedImage = true
	rep.ExternalImageURLs = nil
	return inlinedBytes, nil
}

func enforceProtectedReportGate(c *gin.Context, rep *datamask.Report, meta *types.TokenCountMeta) *types.NewAPIError {
	if rep == nil {
		return types.NewErrorWithStatusCode(
			errors.New("data masking inspection failed"),
			types.ErrorCode("DATA_MASKING_INTERNAL_ERROR"),
			http.StatusServiceUnavailable,
			types.ErrOptionWithSkipRetry(),
		)
	}
	if len(rep.Errors) > 0 {
		if rep.Errors["invalid_json"] > 0 {
			return types.NewErrorWithStatusCode(
				errors.New("invalid JSON request body"),
				types.ErrorCode("DATA_MASKING_INVALID_JSON"),
				http.StatusBadRequest,
				types.ErrOptionWithSkipRetry(),
			)
		}
		return types.NewErrorWithStatusCode(
			errors.New("data masking internal failure"),
			types.ErrorCode("DATA_MASKING_INTERNAL_ERROR"),
			http.StatusServiceUnavailable,
			types.ErrOptionWithSkipRetry(),
		)
	}
	if rep.AmbiguousEmailCount > 0 {
		datamask.RecordAmbiguousEmailBlocked(1)
		logger.LogWarn(c, common.LogText("data masking blocked ambiguous glued email: count=%d", rep.AmbiguousEmailCount))
		return types.NewErrorWithStatusCode(
			errors.New("检测到疑似粘连邮箱且无法安全确定脱敏边界，请用空格或分隔符隔开邮箱后重试。"),
			types.ErrorCode("DATA_MASKING_AMBIGUOUS_EMAIL"),
			http.StatusUnprocessableEntity,
			types.ErrOptionWithSkipRetry(),
		)
	}
	if rep.Truncated {
		return types.NewErrorWithStatusCode(
			errors.New("request payload exceeds data masking size limit"),
			types.ErrorCode("DATA_MASKING_PAYLOAD_TOO_LARGE"),
			http.StatusRequestEntityTooLarge,
			types.ErrOptionWithSkipRetry(),
		)
	}
	if meta != nil && hasNonVerifiedNonImageFiles(meta.Files) {
		rep.Partial = true
	}
	if rep.Partial {
		return types.NewErrorWithStatusCode(
			errors.New("request contains unsupported media or incomplete content under mandatory data masking"),
			types.ErrorCode("DATA_MASKING_UNSUPPORTED_PROTOCOL"),
			http.StatusUnprocessableEntity,
			types.ErrOptionWithSkipRetry(),
		)
	}
	rep.InspectionStatus = rep.ComputeInspectionStatus()
	if rep.InspectionStatus != datamask.InspectionStatusCompleteClean &&
		rep.InspectionStatus != datamask.InspectionStatusCompleteReplaced {
		return types.NewErrorWithStatusCode(
			errors.New("data masking inspection did not reach complete state"),
			types.ErrorCode("DATA_MASKING_INTERNAL_ERROR"),
			http.StatusServiceUnavailable,
			types.ErrOptionWithSkipRetry(),
		)
	}
	return nil
}

// SyncDataMaskingForAttempt reconciles BodyStorage, info.Request, call archive,
// and consume-log masking metadata across channel retries. Under D1-A mandatory
// protection (ProtectionRequired == true), rawBytes restoration and plaintext
// downgrade are permanently forbidden and any channel mismatch fails closed.
func SyncDataMaskingForAttempt(c *gin.Context, info *relaycommon.RelayInfo) *types.NewAPIError {
	if c == nil || info == nil {
		return nil
	}
	var state *dataMaskingAttemptState
	if val, ok := c.Get(contextKeyDataMaskingAttemptState); ok {
		state, _ = val.(*dataMaskingAttemptState)
	}
	masking := model.CurrentRequestPolicy().DataMasking
	matcher := model.CurrentRequestPolicy().DataMaskingMatcher
	if state != nil && state.hasPolicy {
		masking = state.masking
		matcher = state.matcher
	}
	protectedReplace := isProtectedReplaceDecision(c, masking)
	active := isDataMaskingActive(c, masking)

	if protectedReplace {
		// Under mandatory protection, never downgrade to plaintext or restore rawBytes.
		chSetting, ok := common.GetContextKeyType[dto.ChannelSettings](c, constant.ContextKeyChannelSetting)
		if !ok || chSetting.EffectiveDataMaskingPolicy() == dto.ChannelDataMaskingPolicyTrustedPlaintext ||
			chSetting.EffectiveDataMaskingPolicy() == dto.ChannelDataMaskingPolicyCorrupted {
			service.SuppressRelayCallArchiveBodies(c)
			return types.NewErrorWithStatusCode(
				errors.New("retry channel violates mandatory data masking protection"),
				types.ErrorCode("DATA_MASKING_INTERNAL_ERROR"),
				http.StatusServiceUnavailable,
				types.ErrOptionWithSkipRetry(),
			)
		}
		if !datamask.HasMandatoryEmailProtection(datamask.Options{
			Categories:        masking.Categories,
			ReplaceCategories: masking.ReplaceCategories,
		}) {
			service.SuppressRelayCallArchiveBodies(c)
			return types.NewErrorWithStatusCode(
				errors.New("mandatory email data masking category is missing from active replace configuration"),
				types.ErrorCode("DATA_MASKING_INTERNAL_ERROR"),
				http.StatusServiceUnavailable,
				types.ErrOptionWithSkipRetry(),
			)
		}
		if state != nil && state.applied {
			return nil
		}
		if info.RetryIndex > 0 {
			service.SuppressRelayCallArchiveBodies(c)
			return types.NewErrorWithStatusCode(
				errors.New("mandatory data masking state missing on retry"),
				types.ErrorCode("DATA_MASKING_INTERNAL_ERROR"),
				http.StatusServiceUnavailable,
				types.ErrOptionWithSkipRetry(),
			)
		}
	}

	if !active {
		clearDataMaskingUnmaskSession(c)
		if state == nil || !state.applied {
			return nil
		}
		if len(state.rawBytes) > 0 && state.report.Replaced > 0 {
			_ = setRequestBodyAndArchive(c, info, state.rawBytes)
			refreshPromptTokenEstimateAfterMaskToggle(c, info)
		}
		if c.Keys != nil {
			delete(c.Keys, string(constant.ContextKeyDataMasking))
		}
		state.applied = false
		return nil
	}

	if state != nil && state.applied {
		return nil
	}
	if state != nil && state.hasReport {
		if len(state.patchedBytes) > 0 {
			_ = setRequestBodyAndArchive(c, info, state.patchedBytes)
			refreshPromptTokenEstimateAfterMaskToggle(c, info)
		}
		common.SetContextKey(c, constant.ContextKeyDataMasking, state.report)
		if state.report.Mode == operation_setting.DataMaskingModeReplace {
			bindDataMaskingUnmaskSession(c, state.report.Mappings, state.report.MappingCategories)
		}
		state.applied = true
		return nil
	}

	if info.Request == nil {
		if protectedReplace {
			service.SuppressRelayCallArchiveBodies(c)
			return types.NewErrorWithStatusCode(
				errors.New("protocol is not supported under mandatory data masking"),
				types.ErrorCode("DATA_MASKING_UNSUPPORTED_PROTOCOL"),
				http.StatusUnprocessableEntity,
				types.ErrOptionWithSkipRetry(),
			)
		}
		return nil
	}
	if masking.Mode == operation_setting.DataMaskingModeReplace {
		protocol, supported := dataMaskingProtocolForRequest(info.Request)
		if !supported {
			if protectedReplace {
				service.SuppressRelayCallArchiveBodies(c)
				return types.NewErrorWithStatusCode(
					errors.New("protocol is not supported under mandatory data masking"),
					types.ErrorCode("DATA_MASKING_UNSUPPORTED_PROTOCOL"),
					http.StatusUnprocessableEntity,
					types.ErrOptionWithSkipRetry(),
				)
			}
		} else {
			rawBytes, patchedBytes, rep := applyDataMaskingReplace(c, info, protocol, masking, matcher)
			meta := info.Request.GetTokenCountMeta()
			rep.Mode = operation_setting.DataMaskingModeReplace
			inlinedImages := false
			if protectedReplace {
				if blockErr := enforceProtectedReportGate(c, &rep, meta); blockErr != nil {
					service.SuppressRelayCallArchiveBodies(c)
					return blockErr
				}
				if len(rep.ExternalImageURLs) > 0 {
					currentBody := rawBytes
					if len(patchedBytes) > 0 {
						currentBody = patchedBytes
					}
					inlinedBody, imgErr := verifyAndInlineProtectedExternalImages(c, info, protocol, currentBody, &rep)
					if imgErr != nil {
						service.SuppressRelayCallArchiveBodies(c)
						return imgErr
					}
					patchedBytes = inlinedBody
					inlinedImages = true
				}
			} else {
				rep.Partial = rep.Partial || hasNonVerifiedNonImageFiles(meta.Files)
			}
			rep.InspectionStatus = rep.ComputeInspectionStatus()
			session := bindDataMaskingUnmaskSession(c, rep.Mappings, rep.MappingCategories)
			rep.SevereHits = rep.CountSevereHits()
			if session != nil {
				rep.NovelSevereHits = session.NovelSevereCount()
			}
			common.SetContextKey(c, constant.ContextKeyDataMasking, rep)
			c.Set(contextKeyDataMaskingAttemptState, &dataMaskingAttemptState{
				rawBytes:     rawBytes,
				patchedBytes: patchedBytes,
				report:       rep,
				hasReport:    true,
				applied:      true,
				hasPolicy:    true,
				masking:      masking,
				matcher:      matcher,
			})
			if rep.Replaced > 0 || inlinedImages {
				refreshPromptTokenEstimateAfterMaskToggle(c, info)
			} else if protectedReplace && len(rawBytes) > 0 {
				service.CaptureRelayCallRequest(c, rawBytes)
			}
			logger.LogInfo(c, common.LogText("data masking replace: status=%s hits=%s replaced=%d has_unscanned_image=%t errors=%s elapsed_ms=%d",
				rep.InspectionStatus, common.GetJsonString(rep.Hits), rep.Replaced, rep.HasUnscannedImage, common.GetJsonString(rep.Errors), rep.ElapsedMS))
			return nil
		}
	}
	meta := info.Request.GetTokenCountMeta()
	partial := meta.TokenCountPartial || len(meta.Files) > 0
	fallbackText := func() string {
		text := meta.CombineText
		if request, ok := info.Request.(*dto.OpenAIResponsesRequest); ok && meta.TokenCountPartial {
			text = appendResponsesDataMaskingText(text, request.Input)
		}
		return text
	}
	rep := recordDataMaskingReport(c, info, fallbackText, partial, len(meta.Files) > 0, masking, matcher)
	c.Set(contextKeyDataMaskingAttemptState, &dataMaskingAttemptState{
		report:    rep,
		hasReport: true,
		applied:   true,
		hasPolicy: true,
		masking:   masking,
		matcher:   matcher,
	})
	return nil
}

func readRawRequestBytes(c *gin.Context, info *relaycommon.RelayInfo) []byte {
	var raw []byte
	if c != nil && c.Request != nil {
		if bs, err := common.GetBodyStorage(c); err == nil {
			raw, _ = bs.Bytes()
		}
	}
	if len(raw) == 0 && info != nil && info.Request != nil {
		raw, _ = common.Marshal(info.Request)
	}
	return raw
}

func refreshPromptTokenEstimateAfterMaskToggle(c *gin.Context, info *relaycommon.RelayInfo) {
	if c == nil || info == nil || info.Request == nil {
		return
	}
	meta := info.Request.GetTokenCountMeta()
	if tokens, err := service.EstimateRequestToken(c, meta, info); err == nil {
		info.SetEstimatePromptTokens(tokens)
	}
}

func applyDataMaskingReplace(
	c *gin.Context,
	info *relaycommon.RelayInfo,
	protocol datamask.ProtocolFormat,
	masking operation_setting.DataMaskingSetting,
	matcher *datamask.Dictionary,
) ([]byte, []byte, datamask.Report) {
	if matcher == nil && len(masking.Dictionary) > 0 {
		matcher = datamask.CompileDictionaryMatcher(masking.Dictionary)
	}
	replaceMaxBytes := datamask.ResolveReplaceMaxBodyBytes(masking.MaxBodyBytes)
	opts := datamask.Options{
		Categories:         masking.Categories,
		ReplaceCategories:  masking.ReplaceCategories,
		MaxBodyBytes:       replaceMaxBytes,
		HMACKey:            model.DataMaskingHMACKey(),
		CompiledDictionary: matcher,
		KnownSecrets:       datamask.DefaultVault.KnownSecretsMatcher(dataMaskingScopeKey(c)),
	}

	raw := readRawRequestBytes(c, info)
	if len(raw) == 0 {
		return nil, nil, datamask.Report{}
	}

	patched, report := datamask.RewriteRequestJSON(raw, protocol, opts)
	if report.Replaced == 0 {
		return raw, nil, report
	}

	if err := setRequestBodyAndArchive(c, info, patched); err != nil {
		_ = setRequestBodyAndArchive(c, info, raw)
		if report.Errors == nil {
			report.Errors = make(map[string]int, 1)
		}
		report.Errors["dto_refresh"]++
		report.Replaced = 0
		report.Mappings = nil
		return raw, nil, report
	}
	return raw, patched, report
}

func setRequestBodyAndArchive(c *gin.Context, info *relaycommon.RelayInfo, body []byte) error {
	if info != nil && info.Request != nil {
		if err := refreshMaskedDTOInPlace(info.Request, body); err != nil {
			return err
		}
	}
	if c != nil {
		var previous common.BodyStorage
		if c.Request != nil {
			if bs, err := common.GetBodyStorage(c); err == nil {
				previous = bs
			}
		}
		newStorage, err := common.CreateBodyStorage(body)
		if err != nil {
			return err
		}
		if previous != nil {
			_ = previous.Close()
		}
		c.Set(common.KeyBodyStorage, newStorage)
		c.Set(common.KeyRequestBody, nil)
		if c.Request != nil {
			c.Request.Body = io.NopCloser(newStorage)
			c.Request.ContentLength = int64(len(body))
		}
		service.CaptureRelayCallRequest(c, body)
	}
	return nil
}

func refreshMaskedDTOInPlace(target dto.Request, patched []byte) error {
	switch req := target.(type) {
	case *dto.GeneralOpenAIRequest:
		prevModel := req.Model
		prevReasoning := req.ReasoningConversion
		var prevSearchContextSize string
		if req.WebSearchOptions != nil {
			prevSearchContextSize = req.WebSearchOptions.SearchContextSize
		}
		var next dto.GeneralOpenAIRequest
		if err := common.Unmarshal(patched, &next); err != nil {
			return err
		}
		if next.Model == "" {
			next.Model = prevModel
		}
		next.ReasoningConversion = prevReasoning
		if next.WebSearchOptions != nil && next.WebSearchOptions.SearchContextSize == "" {
			next.WebSearchOptions.SearchContextSize = prevSearchContextSize
		}
		*req = next
	case *dto.OpenAIResponsesRequest:
		prevReasoning := req.ReasoningConversion
		prevStream := req.Stream
		prevStreamOpts := req.StreamOptions
		var next dto.OpenAIResponsesRequest
		if err := common.Unmarshal(patched, &next); err != nil {
			return err
		}
		next.ReasoningConversion = prevReasoning
		next.Stream = prevStream
		next.StreamOptions = prevStreamOpts
		*req = next
	case *dto.OpenAIResponsesCompactionRequest:
		var next dto.OpenAIResponsesCompactionRequest
		if err := common.Unmarshal(patched, &next); err != nil {
			return err
		}
		*req = next
	case *dto.ClaudeRequest:
		var next dto.ClaudeRequest
		if err := common.Unmarshal(patched, &next); err != nil {
			return err
		}
		*req = next
	}
	return nil
}

// recordDataMaskingReport stores the detect-mode report for the consume log and
// prints one line of counts. Supported JSON protocols share the structural
// scanner used by replace mode so detect and replace see identical spans.
func recordDataMaskingReport(c *gin.Context, info *relaycommon.RelayInfo, fallbackText func() string, fallbackPartial bool, hasFiles bool, masking operation_setting.DataMaskingSetting, matcher *datamask.Dictionary) datamask.Report {
	if matcher == nil && len(masking.Dictionary) > 0 {
		matcher = datamask.CompileDictionaryMatcher(masking.Dictionary)
	}
	opts := datamask.Options{
		Categories:         masking.Categories,
		ReplaceCategories:  masking.ReplaceCategories,
		MaxBodyBytes:       masking.MaxBodyBytes,
		HMACKey:            model.DataMaskingHMACKey(),
		CompiledDictionary: matcher,
		KnownSecrets:       datamask.DefaultVault.KnownSecretsMatcher(dataMaskingScopeKey(c)),
	}
	var report datamask.Report
	inspectedJSON := false
	if info != nil && info.Request != nil {
		if protocol, supported := dataMaskingProtocolForRequest(info.Request); supported {
			if raw := readRawRequestBytes(c, info); len(raw) > 0 {
				report, inspectedJSON = datamask.InspectRequestJSON(raw, protocol, opts)
			}
		}
	}
	if !inspectedJSON {
		text := ""
		if fallbackText != nil {
			text = fallbackText()
		}
		report = datamask.Inspect(text, opts)
		report.Partial = fallbackPartial
	} else {
		report.Partial = report.Partial || hasFiles
	}
	report.Mode = operation_setting.DataMaskingModeDetect
	common.SetContextKey(c, constant.ContextKeyDataMasking, report)
	logger.LogInfo(c, common.LogText("data masking detect: hits=%s errors=%s elapsed_ms=%d truncated=%t",
		common.GetJsonString(report.Hits), common.GetJsonString(report.Errors), report.ElapsedMS, report.Truncated))
	return report
}

// Structured tool outputs containing media are excluded from the token estimate.
// Inspect their non-media values separately, without changing billing or the DTO.
func appendResponsesDataMaskingText(text string, rawInput common.RawMessage) string {
	var items []struct {
		Type   string            `json:"type"`
		Output common.RawMessage `json:"output"`
	}
	if common.Unmarshal(rawInput, &items) != nil {
		return text
	}
	var result strings.Builder
	result.WriteString(text)
	for _, item := range items {
		if item.Type != "function_call_output" && item.Type != "custom_tool_call_output" {
			continue
		}
		if common.GetJsonType(item.Output) != "object" || !strings.Contains(string(item.Output), ";base64,") {
			continue
		}
		result.WriteByte('\n')
		result.Write(withoutDataMaskingMedia(item.Output))
	}
	return result.String()
}

// Keep numeric values as raw JSON so long identifiers do not lose precision.
func withoutDataMaskingMedia(raw common.RawMessage) common.RawMessage {
	var cleaned any
	switch common.GetJsonType(raw) {
	case "string":
		var value string
		if common.Unmarshal(raw, &value) == nil && strings.HasPrefix(value, "data:") && strings.Contains(value, ";base64,") {
			return common.RawMessage("null")
		}
	case "object":
		var values map[string]common.RawMessage
		if common.Unmarshal(raw, &values) != nil {
			return raw
		}
		for key, child := range values {
			values[key] = withoutDataMaskingMedia(child)
		}
		cleaned = values
	case "array":
		var values []common.RawMessage
		if common.Unmarshal(raw, &values) != nil {
			return raw
		}
		for i, child := range values {
			values[i] = withoutDataMaskingMedia(child)
		}
		cleaned = values
	}
	if cleaned != nil {
		if encoded, err := common.Marshal(cleaned); err == nil {
			return encoded
		}
	}
	return raw
}

// RefundFailedRequestBilling applies the common final-failure policy after all
// eligible attempts have ended. A settled BillingSession never refunds again.
func RefundFailedRequestBilling(c *gin.Context, info *relaycommon.RelayInfo, apiErr *types.NewAPIError) *types.NewAPIError {
	if apiErr == nil {
		return nil
	}
	apiErr = service.NormalizeViolationFeeError(apiErr)
	if info.Billing != nil {
		info.Billing.Refund(c)
	}
	service.ChargeViolationFeeIfNeeded(c, info, apiErr)
	return apiErr
}
