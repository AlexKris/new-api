package relay

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	appdto "github.com/QuantumNous/new-api/dto"
	"github.com/QuantumNous/new-api/model"
	relaychannel "github.com/QuantumNous/new-api/relay/channel"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	relayconstant "github.com/QuantumNous/new-api/relay/constant"
	"github.com/QuantumNous/new-api/relay/helper"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/service/datamask"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/QuantumNous/new-api/setting/ratio_setting"
	"github.com/QuantumNous/new-api/setting/system_setting"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestResponsesDataMaskingPreservesBillingAndScanLimit(t *testing.T) {
	input := common.RawMessage(`[{"type":"function_call_output","output":{"email":"alice@corp.com","id":110105194912310011,"values":["data:image/png;base64,AAAA","13812345678"]}},{"type":"custom_tool_call_output","output":{"email":"bob@corp.com","image":"data:image/png;base64,AAAA"}}]`)
	originalInput := string(input)
	request := &dto.OpenAIResponsesRequest{Input: input}
	before := request.GetTokenCountMeta()
	text := appendResponsesDataMaskingText(before.CombineText, input)
	report := datamask.Inspect(text, datamask.Options{Categories: datamask.Categories()})
	assert.Equal(t, map[string]int{"email": 2, "phone": 1, "id_card": 1}, report.Hits)
	assert.NotContains(t, text, "base64")
	assert.Equal(t, before, request.GetTokenCountMeta(), "detection must not change billing inputs")
	assert.Equal(t, originalInput, string(request.Input))
	require.True(t, before.TokenCountPartial)
	text = appendResponsesDataMaskingText(strings.Repeat("a", 20), input)
	report = datamask.Inspect(text, datamask.Options{Categories: datamask.Categories(), MaxBodyBytes: 20})
	assert.True(t, report.Truncated)
	assert.Empty(t, report.Hits, "additional text shares the same scan budget")
}

func TestApplyDataMaskingReplaceUpdatesBodyStorageDTOAndCallArchive(t *testing.T) {
	t.Setenv("DATA_MASKING_HMAC_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	raw := []byte(`{"model":"gpt-4o","web_search_options":{},"messages":[{"role":"user","content":"联系 云帆科技 13812345678 或 alice@corp.com，路径 /project/contoso/app.go"}]}`)

	var req dto.GeneralOpenAIRequest
	require.NoError(t, common.Unmarshal(raw, &req))
	reasoningState := &dto.ReasoningConversionState{}
	req.ReasoningConversion = reasoningState
	req.WebSearchOptions = &dto.WebSearchOptions{SearchContextSize: "medium"}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(string(raw)))
	bs, err := common.CreateBodyStorage(raw)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bs.Close() })
	c.Set(common.KeyBodyStorage, bs)

	info := &relaycommon.RelayInfo{
		RequestId:       "req-mask-archive-check",
		OriginModelName: "gpt-4o",
		Request:         &req,
	}
	if service.StartRelayCallArchive(c, info) != nil {
		service.CaptureRelayCallRequest(c, raw)
	}

	masking := operation_setting.DataMaskingSetting{
		Mode:              operation_setting.DataMaskingModeReplace,
		Categories:        datamask.Categories(),
		ReplaceCategories: datamask.DefaultReplaceCategories(),
		Dictionary:        []string{"云帆科技", "contoso"},
	}
	_, _, report := applyDataMaskingReplace(c, info, datamask.ProtocolOpenAIChat, masking, datamask.CompileDictionaryMatcher(masking.Dictionary))
	assert.Equal(t, 3, report.Replaced)
	assert.Equal(t, map[string]int{"dictionary": 1, "email": 1, "phone": 1}, report.Hits)

	updatedStorage, err := common.GetBodyStorage(c)
	require.NoError(t, err)
	t.Cleanup(func() { _ = updatedStorage.Close() })
	patchedBytes, err := updatedStorage.Bytes()
	require.NoError(t, err)
	bodyBytes, err := io.ReadAll(c.Request.Body)
	require.NoError(t, err)
	assert.Equal(t, string(patchedBytes), string(bodyBytes))
	assert.Contains(t, string(patchedBytes), "/project/contoso/app.go", "ASCII code/path token must stay intact")
	assert.Contains(t, string(patchedBytes), "[ENTITY_")
	assert.Contains(t, string(patchedBytes), "[PHONE_")
	assert.Contains(t, string(patchedBytes), "[EMAIL_")
	for _, secret := range []string{"云帆科技", "13812345678", "alice@corp.com"} {
		assert.NotContains(t, string(patchedBytes), secret)
		assert.NotContains(t, req.GetTokenCountMeta().CombineText, secret)
	}
	assert.Same(t, reasoningState, req.ReasoningConversion)
	require.NotNil(t, req.WebSearchOptions)
	assert.Equal(t, "medium", req.WebSearchOptions.SearchContextSize, "in-memory normalized search_context_size must survive DTO refresh")

	if service.RelayCallArchiveEnabled() {
		db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
		require.NoError(t, err)
		require.NoError(t, db.AutoMigrate(&model.RelayCallArchive{}))
		prevDB := model.DB
		model.DB = db
		t.Cleanup(func() { model.DB = prevDB })

		service.FinishRelayCallArchive(c, nil)
		var stored *model.RelayCallArchive
		require.Eventually(t, func() bool {
			var lookupErr error
			stored, lookupErr = model.GetRelayCallArchiveByRequestId("req-mask-archive-check")
			return lookupErr == nil && stored != nil && stored.Id > 0
		}, 2*time.Second, 10*time.Millisecond)
		envelope, err := service.ReadRelayCallArchiveEnvelope(stored)
		require.NoError(t, err)
		assert.JSONEq(t, string(patchedBytes), envelope.RequestBody)
		for _, secret := range []string{"云帆科技", "13812345678", "alice@corp.com"} {
			assert.NotContains(t, envelope.RequestBody, secret, "call archive must never persist unmasked PII")
		}
	}
}

func TestSyncDataMaskingForAttemptCrossChannelRetry(t *testing.T) {
	t.Setenv("DATA_MASKING_HMAC_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.Option{}))
	prevDB := model.DB
	model.DB = db
	common.OptionMapRWMutex.Lock()
	prevOptions := common.OptionMap
	common.OptionMap = map[string]string{}
	common.OptionMapRWMutex.Unlock()
	t.Cleanup(func() {
		_ = model.UpdateRequestPolicyOptions(map[string]string{
			"data_masking_setting.mode":       "off",
			"data_masking_setting.all_tokens": "false",
		})
		common.OptionMapRWMutex.Lock()
		common.OptionMap = prevOptions
		common.OptionMapRWMutex.Unlock()
		model.DB = prevDB
	})
	require.NoError(t, model.UpdateRequestPolicyOptions(map[string]string{
		"data_masking_setting.mode":               "replace",
		"data_masking_setting.replace_categories": `["email","phone","dictionary"]`,
		"data_masking_setting.dictionary":         `["云帆科技"]`,
	}))

	raw := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"联系 云帆科技 13812345678"}]}`)
	var req dto.GeneralOpenAIRequest
	require.NoError(t, common.Unmarshal(raw, &req))

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(string(raw)))
	bs, err := common.CreateBodyStorage(raw)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bs.Close() })
	c.Set(common.KeyBodyStorage, bs)
	common.SetContextKey(c, constant.ContextKeyDataMaskingEnabled, true)

	info := &relaycommon.RelayInfo{OriginModelName: "gpt-4o", Request: &req}

	// Attempt 0: explicitly authorized trusted_plaintext channel leaves payload untouched.
	common.SetContextKey(c, constant.ContextKeyChannelSetting, dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyTrustedPlaintext})
	assert.False(t, isDataMaskingActive(c, model.CurrentRequestPolicy().DataMasking))
	require.Nil(t, SyncDataMaskingForAttempt(c, info))
	_, hasReport := common.GetContextKey(c, constant.ContextKeyDataMasking)
	assert.False(t, hasReport)
	assert.Contains(t, req.GetTokenCountMeta().CombineText, "13812345678")

	// Attempt 1: protected external channel (DataMaskingEnabled=true) masks payload and locks protection.
	common.SetContextKey(c, constant.ContextKeyChannelSetting, dto.ChannelSettings{DataMaskingEnabled: true, DataMaskingPolicy: dto.ChannelDataMaskingPolicyRequired})
	common.SetContextKey(c, constant.ContextKeyDataMaskingDecision, &service.DataMaskingDecision{
		Mode:               service.DataMaskingDecisionProtected,
		GlobalMode:         operation_setting.DataMaskingModeReplace,
		TokenMode:          model.TokenDataMaskingModeEnabled,
		ProtectionRequired: true,
	})
	require.Nil(t, SyncDataMaskingForAttempt(c, info))
	storedReport, ok := common.GetContextKeyType[datamask.Report](c, constant.ContextKeyDataMasking)
	require.True(t, ok)
	assert.Equal(t, 2, storedReport.Replaced)
	_, hasUnmask := common.GetContextKey(c, constant.ContextKeyDataMaskingUnmask)
	assert.True(t, hasUnmask)
	assert.NotContains(t, req.GetTokenCountMeta().CombineText, "13812345678")
	assert.NotContains(t, req.GetTokenCountMeta().CombineText, "云帆科技")
	assert.Contains(t, req.GetTokenCountMeta().CombineText, "[PHONE_")
	assert.Contains(t, req.GetTokenCountMeta().CombineText, "[ENTITY_")

	// Attempt 2 (D1-A): once locked in protected mode, retrying onto a trusted_plaintext
	// channel MUST fail closed (503) and NEVER restore rawBytes plaintext.
	info.RetryIndex = 1
	common.SetContextKey(c, constant.ContextKeyChannelSetting, dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyTrustedPlaintext})
	downgradeErr := SyncDataMaskingForAttempt(c, info)
	require.NotNil(t, downgradeErr)
	assert.Equal(t, http.StatusServiceUnavailable, downgradeErr.StatusCode)
	assert.NotContains(t, req.GetTokenCountMeta().CombineText, "13812345678")
	assert.NotContains(t, req.GetTokenCountMeta().CombineText, "云帆科技")
	stillMaskedBS, err := common.GetBodyStorage(c)
	require.NoError(t, err)
	t.Cleanup(func() { _ = stillMaskedBS.Close() })
	stillMaskedBytes, err := stillMaskedBS.Bytes()
	require.NoError(t, err)
	assert.NotContains(t, string(stillMaskedBytes), "13812345678")
	assert.NotContains(t, string(stillMaskedBytes), "云帆科技")
}

func TestRelayDataMaskingUnmaskingEncryptedReasoningAndSensitiveOrder(t *testing.T) {
	t.Setenv("DATA_MASKING_HMAC_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.Option{}))
	prevDB := model.DB
	model.DB = db
	common.OptionMapRWMutex.Lock()
	prevOptions := common.OptionMap
	common.OptionMap = map[string]string{}
	common.OptionMapRWMutex.Unlock()
	prevCheckSensitive := setting.CheckSensitiveEnabled
	prevCheckOnPrompt := setting.CheckSensitiveOnPromptEnabled
	prevSensitiveWords := setting.SensitiveWords
	t.Cleanup(func() {
		setting.CheckSensitiveEnabled = prevCheckSensitive
		setting.CheckSensitiveOnPromptEnabled = prevCheckOnPrompt
		setting.SensitiveWords = prevSensitiveWords
		_ = model.UpdateRequestPolicyOptions(map[string]string{
			"data_masking_setting.mode":       "off",
			"data_masking_setting.all_tokens": "false",
		})
		common.OptionMapRWMutex.Lock()
		common.OptionMap = prevOptions
		common.OptionMapRWMutex.Unlock()
		model.DB = prevDB
	})

	require.NoError(t, model.UpdateRequestPolicyOptions(map[string]string{
		"data_masking_setting.mode":               "replace",
		"data_masking_setting.replace_categories": `["email","secret_prefix","dictionary"]`,
		"data_masking_setting.dictionary":         `["星辰科技"]`,
	}))

	raw := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"reasoning","encrypted_content":"ZW5jX2Jsb2JfMTIzNDU2Nzg5MDEyMzQ1Njc4OTA="},{"type":"message","role":"user","content":"修改星辰科技并检查 sk-abcdefghijklmnopqrstuvwxyz0123"}]}`)
	var req dto.OpenAIResponsesRequest
	require.NoError(t, common.Unmarshal(raw, &req))

	// 1. Sensitive-word hard block runs BEFORE data masking replacement so it cannot be bypassed.
	setting.CheckSensitiveEnabled = true
	setting.CheckSensitiveOnPromptEnabled = true
	setting.SensitiveWords = []string{"星辰科技"}
	wBlock := httptest.NewRecorder()
	cBlock, _ := gin.CreateTestContext(wBlock)
	cBlock.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(string(raw)))
	bsBlock, err := common.CreateBodyStorage(raw)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bsBlock.Close() })
	cBlock.Set(common.KeyBodyStorage, bsBlock)
	common.SetContextKey(cBlock, constant.ContextKeyDataMaskingEnabled, true)
	common.SetContextKey(cBlock, constant.ContextKeyChannelSetting, dto.ChannelSettings{DataMaskingEnabled: true})
	apiErr := PrepareRequestBilling(cBlock, &relaycommon.RelayInfo{OriginModelName: "gpt-6.1-sol", Request: &req})
	require.NotNil(t, apiErr)
	assert.Equal(t, types.ErrorCodeSensitiveWordsDetected, apiErr.GetErrorCode())
	assert.NotContains(t, apiErr.Error(), "星辰科技")
	setting.CheckSensitiveEnabled = false
	setting.CheckSensitiveOnPromptEnabled = false

	// 2. Encrypted reasoning alone does NOT mark Partial=true, and HTTP/SSE responses unmask placeholders while updating Content-Length.
	datamask.DefaultVault = datamask.NewPlaceholderVault(256, 0)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(string(raw)))
	bs, err := common.CreateBodyStorage(raw)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bs.Close() })
	c.Set(common.KeyBodyStorage, bs)
	common.SetContextKey(c, constant.ContextKeyTokenId, 77)
	common.SetContextKey(c, constant.ContextKeyDataMaskingEnabled, true)
	common.SetContextKey(c, constant.ContextKeyChannelSetting, dto.ChannelSettings{DataMaskingEnabled: true})
	common.SetContextKey(c, constant.ContextKeyDataMaskingDecision, &service.DataMaskingDecision{
		Mode:               service.DataMaskingDecisionProtected,
		GlobalMode:         operation_setting.DataMaskingModeReplace,
		TokenMode:          model.TokenDataMaskingModeEnabled,
		ProtectionRequired: true,
	})
	info := &relaycommon.RelayInfo{OriginModelName: "gpt-6.1-sol", Request: &req, ChannelMeta: &relaycommon.ChannelMeta{ChannelSetting: dto.ChannelSettings{DataMaskingEnabled: true}}}
	require.Nil(t, SyncDataMaskingForAttempt(c, info))

	rep, ok := common.GetContextKeyType[datamask.Report](c, constant.ContextKeyDataMasking)
	require.True(t, ok)
	assert.Equal(t, 2, rep.Replaced)
	assert.Equal(t, 1, rep.SevereHits)
	assert.Equal(t, 1, rep.NovelSevereHits)
	assert.False(t, rep.Partial, "opaque reasoning.encrypted_content must not trigger Partial false alarm")

	maskedBS, err := common.GetBodyStorage(c)
	require.NoError(t, err)
	t.Cleanup(func() { _ = maskedBS.Close() })
	maskedWireBytes, err := maskedBS.Bytes()
	require.NoError(t, err)
	require.Nil(t, relaychannel.VerifyOutboundDataMaskingBytes(c, info, maskedWireBytes))
	verifiedRep, ok := common.GetContextKeyType[datamask.Report](c, constant.ContextKeyDataMasking)
	require.True(t, ok)
	assert.True(t, verifiedRep.OutboundVerified)
	assert.Zero(t, verifiedRep.OutboundResidual)
	assert.Equal(t, len(maskedWireBytes), verifiedRep.OutboundBytes)
	assert.Len(t, verifiedRep.OutboundSHA256, 64)

	// Turn 2 with the same token re-sending the same secret stays masked without re-alerting NovelSevereHits.
	var reqTurn2 dto.OpenAIResponsesRequest
	require.NoError(t, common.Unmarshal(raw, &reqTurn2))
	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	c2.Request = httptest.NewRequest("POST", "/v1/responses", strings.NewReader(string(raw)))
	bs2, err := common.CreateBodyStorage(raw)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bs2.Close() })
	c2.Set(common.KeyBodyStorage, bs2)
	common.SetContextKey(c2, constant.ContextKeyTokenId, 77)
	common.SetContextKey(c2, constant.ContextKeyDataMaskingEnabled, true)
	common.SetContextKey(c2, constant.ContextKeyChannelSetting, dto.ChannelSettings{DataMaskingEnabled: true})
	SyncDataMaskingForAttempt(c2, &relaycommon.RelayInfo{OriginModelName: "gpt-6.1-sol", Request: &reqTurn2})
	rep2, ok := common.GetContextKeyType[datamask.Report](c2, constant.ContextKeyDataMasking)
	require.True(t, ok)
	assert.Equal(t, 2, rep2.Replaced)
	assert.Equal(t, 1, rep2.SevereHits)
	assert.Zero(t, rep2.NovelSevereHits)

	entPH := datamask.FormatPlaceholder(datamask.PlaceholderEntity, model.DataMaskingHMACKey(), "星辰科技")
	secPH := datamask.FormatPlaceholder(datamask.PlaceholderSecret, model.DataMaskingHMACKey(), "sk-abcdefghijklmnopqrstuvwxyz0123")

	// Non-streaming JSON response unmasks placeholders and recalculates Content-Length.
	jsonBody := []byte(`{"id":"resp_1","output":[{"type":"reasoning","encrypted_content":"` + entPH + `"},{"type":"message","content":[{"type":"output_text","text":"结果：` + entPH + ` / ` + secPH + `"}]}]}`)
	service.IOCopyBytesGracefully(c, nil, jsonBody)
	assert.Contains(t, w.Body.String(), "结果：星辰科技 / sk-abcdefghijklmnopqrstuvwxyz0123")
	assert.Contains(t, w.Body.String(), `"encrypted_content":"`+entPH+`"`)
	assert.Equal(t, len(w.Body.Bytes()), w.Body.Len())

	// SSE stream chunk via ResponseChunkData unmasks split placeholders across deltas.
	wSSE := httptest.NewRecorder()
	cSSE, _ := gin.CreateTestContext(wSSE)
	cSSE.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	unmaskSession, _ := common.GetContextKeyType[*datamask.ResponseUnmaskSession](c, constant.ContextKeyDataMaskingUnmask)
	common.SetContextKey(cSSE, constant.ContextKeyDataMaskingUnmask, unmaskSession)
	require.NoError(t, helper.ResponseChunkData(cSSE, dto.ResponsesStreamResponse{Type: "response.output_text.delta"}, `{"type":"response.output_text.delta","item_id":"m1","output_index":0,"content_index":0,"delta":"`+entPH[:7]+`"}`))
	require.NoError(t, helper.ResponseChunkData(cSSE, dto.ResponsesStreamResponse{Type: "response.output_text.delta"}, `{"type":"response.output_text.delta","item_id":"m1","output_index":0,"content_index":0,"delta":"`+entPH[7:]+`"}`))
	assert.Contains(t, wSSE.Body.String(), `"delta":"星辰科技"`)
}

func TestDataMaskingDecisionPriorityPoolsPreSendAndExternalImageURLGate(t *testing.T) {
	t.Setenv("DATA_MASKING_HMAC_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.Option{}, &model.Token{}, &model.Channel{}, &model.Ability{}))
	prevDB := model.DB
	prevMemoryCache := common.MemoryCacheEnabled
	model.DB = db
	common.MemoryCacheEnabled = false
	common.OptionMapRWMutex.Lock()
	prevOptions := common.OptionMap
	common.OptionMap = map[string]string{}
	common.OptionMapRWMutex.Unlock()
	t.Cleanup(func() {
		_ = model.UpdateRequestPolicyOptions(map[string]string{
			"data_masking_setting.mode":       "off",
			"data_masking_setting.all_tokens": "false",
		})
		common.OptionMapRWMutex.Lock()
		common.OptionMap = prevOptions
		common.OptionMapRWMutex.Unlock()
		common.MemoryCacheEnabled = prevMemoryCache
		model.DB = prevDB
	})
	require.NoError(t, model.UpdateRequestPolicyOptions(map[string]string{
		"data_masking_setting.mode":               "replace",
		"data_masking_setting.all_tokens":         "true",
		"data_masking_setting.replace_categories": `["email","phone","secret_prefix"]`,
	}))

	// Seed channels across distinct pools: unset-only, trusted_plaintext-only, mixed, and auto-group cross-pool.
	createCh := func(name, group, modelName string, settingJSON string) *model.Channel {
		ch := &model.Channel{
			Name:    name,
			Type:    constant.ChannelTypeOpenAI,
			Key:     "sk-" + name,
			Group:   group,
			Models:  modelName,
			Status:  common.ChannelStatusEnabled,
			Setting: &settingJSON,
		}
		require.NoError(t, db.Create(ch).Error)
		require.NoError(t, db.Create(&model.Ability{
			Group:     group,
			Model:     modelName,
			ChannelId: ch.Id,
			Enabled:   true,
		}).Error)
		return ch
	}
	chUnset := createCh("ch-unset", "g-unset", "gpt-pool", `{}`)
	chTrusted := createCh("ch-trusted", "g-trusted", "gpt-pool", `{"data_masking_policy":"trusted_plaintext"}`)
	chMixReq := createCh("ch-mix-req", "g-mixed", "gpt-pool", `{"data_masking_enabled":true,"data_masking_policy":"required"}`)
	_ = createCh("ch-mix-trusted", "g-mixed", "gpt-pool", `{"data_masking_policy":"trusted_plaintext"}`)
	chCorrupted := createCh("ch-corrupt", "g-corrupt", "gpt-pool", `{broken`)

	tokInherit := &model.Token{UserId: 1, Key: "k-inherit", Name: "inherit", Status: common.TokenStatusEnabled, DataMaskingMode: model.TokenDataMaskingModeInherit}
	tokExempt := &model.Token{UserId: 1, Key: "k-exempt", Name: "exempt", Status: common.TokenStatusEnabled, DataMaskingMode: model.TokenDataMaskingModeExempt}
	tokCorrupt := &model.Token{UserId: 1, Key: "k-corrupt", Name: "corrupt", Status: common.TokenStatusEnabled, DataMaskingMode: "corrupt_enum"}
	require.NoError(t, db.Create(tokInherit).Error)
	require.NoError(t, db.Create(tokExempt).Error)
	require.NoError(t, db.Create(tokCorrupt).Error)

	newCtx := func(tok *model.Token, group string) *gin.Context {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		common.SetContextKey(c, constant.ContextKeyTokenId, tok.Id)
		common.SetContextKey(c, constant.ContextKeyDataMaskingMode, tok.DataMaskingMode)
		common.SetContextKey(c, constant.ContextKeyDataMaskingEnabled, tok.DataMaskingEnabled)
		common.SetContextKey(c, constant.ContextKeyUsingGroup, group)
		common.SetContextKey(c, constant.ContextKeyUserGroup, group)
		return c
	}

	// 1. Ordinary unset all-off pool -> Branch B DecisionProtected (never Branch A).
	cUnset := newCtx(tokInherit, "g-unset")
	dUnset, apiErr := service.ResolveAndLockDataMaskingDecision(cUnset, "gpt-pool", "g-unset", "/v1/chat/completions")
	require.Nil(t, apiErr)
	assert.Equal(t, service.DataMaskingDecisionProtected, dUnset.Mode)
	assert.True(t, dUnset.ProtectionRequired)

	// 2. Root-authorized trusted_plaintext pool -> Branch A DecisionTrustedPlaintext.
	cTrusted := newCtx(tokInherit, "g-trusted")
	dTrusted, apiErr := service.ResolveAndLockDataMaskingDecision(cTrusted, "gpt-pool", "g-trusted", "/v1/chat/completions")
	require.Nil(t, apiErr)
	assert.Equal(t, service.DataMaskingDecisionTrustedPlaintext, dTrusted.Mode)
	assert.False(t, dTrusted.ProtectionRequired)

	// 3. Mixed pool: Token B (inherit) -> DecisionProtected; Token A (exempt) -> DecisionExempt (isolated to Token A).
	cMixInherit := newCtx(tokInherit, "g-mixed")
	dMixInherit, apiErr := service.ResolveAndLockDataMaskingDecision(cMixInherit, "gpt-pool", "g-mixed", "/v1/chat/completions")
	require.Nil(t, apiErr)
	assert.Equal(t, service.DataMaskingDecisionProtected, dMixInherit.Mode)
	cMixExempt := newCtx(tokExempt, "g-mixed")
	dMixExempt, apiErr := service.ResolveAndLockDataMaskingDecision(cMixExempt, "gpt-pool", "g-mixed", "/v1/chat/completions")
	require.Nil(t, apiErr)
	assert.Equal(t, service.DataMaskingDecisionExempt, dMixExempt.Mode)

	// 4. Admin Pin NEVER grants trust: Pin to unset -> Protected; Pin to trusted -> TrustedPlaintext; Pin to corrupt -> Protected.
	cPinUnset := newCtx(tokInherit, "g-trusted")
	service.GetChannelConstraints(cPinUnset).AddPin(appdto.ChannelPin{Source: appdto.PinSourceToken, ChannelId: chUnset.Id})
	dPinUnset, apiErr := service.ResolveAndLockDataMaskingDecision(cPinUnset, "gpt-pool", "g-trusted", "/v1/chat/completions")
	require.Nil(t, apiErr)
	assert.Equal(t, service.DataMaskingDecisionProtected, dPinUnset.Mode)

	cPinTrusted := newCtx(tokInherit, "g-unset")
	service.GetChannelConstraints(cPinTrusted).AddPin(appdto.ChannelPin{Source: appdto.PinSourceToken, ChannelId: chTrusted.Id})
	dPinTrusted, apiErr := service.ResolveAndLockDataMaskingDecision(cPinTrusted, "gpt-pool", "g-unset", "/v1/chat/completions")
	require.Nil(t, apiErr)
	assert.Equal(t, service.DataMaskingDecisionTrustedPlaintext, dPinTrusted.Mode)

	cPinCorrupt := newCtx(tokInherit, "g-trusted")
	service.GetChannelConstraints(cPinCorrupt).AddPin(appdto.ChannelPin{Source: appdto.PinSourceToken, ChannelId: chCorrupted.Id})
	dPinCorrupt, apiErr := service.ResolveAndLockDataMaskingDecision(cPinCorrupt, "gpt-pool", "g-trusted", "/v1/chat/completions")
	require.NotNil(t, apiErr, "corrupted pinned channel setting MUST fail closed with 503 immediately")
	assert.Equal(t, http.StatusServiceUnavailable, apiErr.StatusCode)
	assert.Nil(t, dPinCorrupt)

	// 5. Corrupted token enum NEVER enters Branch A, even on an all-trusted pool, and SelectChannelForRequest fails closed (503).
	cCorruptTok := newCtx(tokCorrupt, "g-trusted")
	dCorruptTok, apiErr := service.ResolveAndLockDataMaskingDecision(cCorruptTok, "gpt-pool", "g-trusted", "/v1/chat/completions")
	require.Nil(t, apiErr)
	assert.Equal(t, service.DataMaskingDecisionProtected, dCorruptTok.Mode)
	service.GetChannelConstraints(cCorruptTok).AddPin(appdto.ChannelPin{Source: appdto.PinSourceToken, ChannelId: chTrusted.Id})
	_, _, selErr := service.SelectChannelForRequest(cCorruptTok, "gpt-pool", &service.RetryParam{Ctx: cCorruptTok, TokenGroup: "g-trusted", ModelName: "gpt-pool"})
	require.NotNil(t, selErr)
	assert.Equal(t, http.StatusServiceUnavailable, selErr.StatusCode)

	// 6. auto multi-group traversal: g-trusted + g-unset -> Branch B DecisionProtected (proves across all auto groups).
	cAuto := newCtx(tokInherit, "auto")
	common.SetContextKey(cAuto, constant.ContextKeyTokenAutoGroups, []string{"g-trusted", "g-unset"})
	common.SetContextKey(cAuto, constant.ContextKeyTokenCrossGroupRetry, true)
	dAuto, apiErr := service.ResolveAndLockDataMaskingDecision(cAuto, "gpt-pool", "auto", "/v1/chat/completions")
	require.Nil(t, apiErr)
	assert.Equal(t, service.DataMaskingDecisionProtected, dAuto.Mode)

	// 7. Bidirectional mid-request channel flips & missing decision fail closed (503).
	// 7a. Branch A channel flipped to required -> 503.
	reqSetting := `{"data_masking_enabled":true,"data_masking_policy":"required"}`
	require.NoError(t, db.Model(&model.Channel{}).Where("id = ?", chTrusted.Id).Update("setting", &reqSetting).Error)
	errFlipA := service.VerifyPreSendDataMaskingInvariant(cTrusted, chTrusted.Id, nil, []byte(`{"model":"gpt-pool"}`), nil)
	require.NotNil(t, errFlipA)
	assert.Equal(t, http.StatusServiceUnavailable, errFlipA.StatusCode)

	// 7b. Branch B channel flipped to trusted_plaintext -> 503.
	tpSetting := `{"data_masking_policy":"trusted_plaintext"}`
	require.NoError(t, db.Model(&model.Channel{}).Where("id = ?", chMixReq.Id).Update("setting", &tpSetting).Error)
	errFlipB := service.VerifyPreSendDataMaskingInvariant(cMixInherit, chMixReq.Id, nil, []byte(`{"model":"gpt-pool"}`), nil)
	require.NotNil(t, errFlipB)
	assert.Equal(t, http.StatusServiceUnavailable, errFlipB.StatusCode)

	// 7c. Missing DataMaskingDecision in replace mode -> 503.
	cNoDecision := newCtx(tokInherit, "g-unset")
	errNoDecision := service.VerifyPreSendDataMaskingInvariant(cNoDecision, chUnset.Id, nil, []byte(`{"model":"gpt-pool"}`), nil)
	require.NotNil(t, errNoDecision)
	assert.Equal(t, http.StatusServiceUnavailable, errNoDecision.StatusCode)

	// 8. CompleteClean (Replaced == 0) MUST STILL execute final outbound scan (no short-circuit!).
	common.SetContextKey(cUnset, constant.ContextKeyDataMasking, datamask.Report{
		Mode:             operation_setting.DataMaskingModeReplace,
		Replaced:         0,
		InspectionStatus: datamask.InspectionStatusCompleteClean,
	})
	errInjectedLeak := service.VerifyPreSendDataMaskingInvariant(cUnset, chUnset.Id, nil, []byte(`{"messages":[{"role":"user","content":"leaked alice@acme-partner.com"}]}`), nil)
	require.NotNil(t, errInjectedLeak, "Replaced==0 must never skip final outbound scan")
	assert.Equal(t, http.StatusServiceUnavailable, errInjectedLeak.StatusCode)

	// 9. Missing CategoryEmail in replace_categories -> fail-closed 503.
	require.NoError(t, model.UpdateRequestPolicyOptions(map[string]string{
		"data_masking_setting.replace_categories": `["phone","secret_prefix"]`,
	}))
	cMissingEmail := newCtx(tokInherit, "g-unset")
	_, apiErr = service.ResolveAndLockDataMaskingDecision(cMissingEmail, "gpt-pool", "g-unset", "/v1/chat/completions")
	require.Nil(t, apiErr)
	rawClean := []byte(`{"model":"gpt-pool","messages":[{"role":"user","content":"hello world"}]}`)
	var reqClean dto.GeneralOpenAIRequest
	require.NoError(t, common.Unmarshal(rawClean, &reqClean))
	bsClean, err := common.CreateBodyStorage(rawClean)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bsClean.Close() })
	cMissingEmail.Set(common.KeyBodyStorage, bsClean)
	missingEmailErr := PrepareRequestBilling(cMissingEmail, &relaycommon.RelayInfo{OriginModelName: "gpt-pool", Request: &reqClean})
	require.NotNil(t, missingEmailErr)
	assert.Equal(t, http.StatusServiceUnavailable, missingEmailErr.StatusCode)

	// Restore email category for remaining checks.
	require.NoError(t, model.UpdateRequestPolicyOptions(map[string]string{
		"data_masking_setting.replace_categories": `["email","phone","secret_prefix"]`,
	}))

	// 10. Unsupported protocol (ImageRequest) under DecisionProtected -> 422 DATA_MASKING_UNSUPPORTED_PROTOCOL.
	cImgProto := newCtx(tokInherit, "g-unset")
	_, apiErr = service.ResolveAndLockDataMaskingDecision(cImgProto, "gpt-pool", "g-unset", "/v1/images/generations")
	require.Nil(t, apiErr)
	imgErr := PrepareRequestBilling(cImgProto, &relaycommon.RelayInfo{OriginModelName: "gpt-pool", Request: &dto.ImageRequest{Model: "gpt-pool", Prompt: "draw a cat"}})
	require.NotNil(t, imgErr)
	assert.Equal(t, http.StatusUnprocessableEntity, imgErr.StatusCode)
	assert.Equal(t, "DATA_MASKING_UNSUPPORTED_PROTOCOL", string(imgErr.GetErrorCode()))

	// 11. External image URL containing synthetic email -> 422 with ZERO fetches to remote media server.
	fetchSettings := system_setting.GetFetchSetting()
	prevFetch := *fetchSettings
	prevMaxMB := constant.MaxFileDownloadMB
	constant.MaxFileDownloadMB = 10
	fetchSettings.EnableSSRFProtection = false
	fetchSettings.AllowPrivateIp = true
	fetchSettings.AllowedPorts = []string{"1-65535"}
	t.Cleanup(func() {
		*fetchSettings = prevFetch
		constant.MaxFileDownloadMB = prevMaxMB
	})
	service.InitHttpClient()

	var mediaFetches atomic.Int32
	mediaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mediaFetches.Add(1)
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><text>secret</text></svg>`))
	}))
	defer mediaServer.Close()

	// 11a. URL with embedded synthetic email -> blocked BEFORE download (0 media fetches).
	rawSensitiveURL := []byte(`{"model":"gpt-pool","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + mediaServer.URL + `/avatar.png?user=alice@acme-partner.com"}}]}]}`)
	var reqSensURL dto.GeneralOpenAIRequest
	require.NoError(t, common.Unmarshal(rawSensitiveURL, &reqSensURL))
	cSensURL := newCtx(tokInherit, "g-unset")
	_, apiErr = service.ResolveAndLockDataMaskingDecision(cSensURL, "gpt-pool", "g-unset", "/v1/chat/completions")
	require.Nil(t, apiErr)
	bsSensURL, err := common.CreateBodyStorage(rawSensitiveURL)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bsSensURL.Close() })
	cSensURL.Set(common.KeyBodyStorage, bsSensURL)
	sensURLErr := PrepareRequestBilling(cSensURL, &relaycommon.RelayInfo{OriginModelName: "gpt-pool", Request: &reqSensURL})
	require.NotNil(t, sensURLErr)
	assert.Equal(t, http.StatusUnprocessableEntity, sensURLErr.StatusCode)
	assert.NotContains(t, sensURLErr.Error(), "alice@acme-partner.com", "error message must never echo raw sensitive URL")
	assert.Zero(t, mediaFetches.Load(), "sensitive image URL must be rejected BEFORE any HTTP fetch")

	// 11b. Clean URL returning SVG (non-raster) -> rejected 422 before model upstream.
	rawSVGURL := []byte(`{"model":"gpt-pool","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + mediaServer.URL + `/logo.svg"}}]}]}`)
	var reqSVGURL dto.GeneralOpenAIRequest
	require.NoError(t, common.Unmarshal(rawSVGURL, &reqSVGURL))
	cSVGURL := newCtx(tokInherit, "g-unset")
	_, apiErr = service.ResolveAndLockDataMaskingDecision(cSVGURL, "gpt-pool", "g-unset", "/v1/chat/completions")
	require.Nil(t, apiErr)
	bsSVGURL, err := common.CreateBodyStorage(rawSVGURL)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bsSVGURL.Close() })
	cSVGURL.Set(common.KeyBodyStorage, bsSVGURL)
	svgURLErr := PrepareRequestBilling(cSVGURL, &relaycommon.RelayInfo{OriginModelName: "gpt-pool", Request: &reqSVGURL})
	require.NotNil(t, svgURLErr)
	assert.Equal(t, http.StatusUnprocessableEntity, svgURLErr.StatusCode)
}

func TestCodexP1ZeroHitHTTPAndSSELogIsolationAndFinalMediaCheck(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(sqlite.Open("file:codex_p1_relay_test?mode=memory&cache=shared"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(&model.Option{}, &model.Token{}, &model.Channel{}, &model.Ability{}, &model.Log{}, &model.User{}, &model.UserSubscription{}, &model.QuotaData{}))

	prevDB, prevLogDB := model.DB, model.LOG_DB
	prevRedis := common.RedisEnabled
	model.DB = db
	model.LOG_DB = db
	common.RedisEnabled = false
	common.OptionMapRWMutex.Lock()
	prevOptMap := common.OptionMap
	common.OptionMap = map[string]string{}
	common.OptionMapRWMutex.Unlock()
	t.Cleanup(func() {
		_ = model.UpdateRequestPolicyOptions(map[string]string{
			"data_masking_setting.mode":       operation_setting.DataMaskingModeOff,
			"data_masking_setting.all_tokens": "false",
		})
		common.OptionMapRWMutex.Lock()
		common.OptionMap = prevOptMap
		common.OptionMapRWMutex.Unlock()
		common.RedisEnabled = prevRedis
		model.DB = prevDB
		model.LOG_DB = prevLogDB
		_ = sqlDB.Close()
	})
	require.NoError(t, model.UpdateRequestPolicyOptions(map[string]string{
		"data_masking_setting.mode":               operation_setting.DataMaskingModeReplace,
		"data_masking_setting.all_tokens":         "true",
		"data_masking_setting.categories":         `["email","phone","secret_prefix"]`,
		"data_masking_setting.replace_categories": `["email","phone","secret_prefix"]`,
	}))
	prevPrices := ratio_setting.ModelPrice2JSONString()
	prevGroups := ratio_setting.GroupRatio2JSONString()
	require.NoError(t, ratio_setting.UpdateModelPriceByJSONString(`{"gpt-4o":0}`))
	require.NoError(t, ratio_setting.UpdateGroupRatioByJSONString(`{"g-prot":1,"g-trust":1}`))
	t.Cleanup(func() {
		_ = ratio_setting.UpdateModelPriceByJSONString(prevPrices)
		_ = ratio_setting.UpdateGroupRatioByJSONString(prevGroups)
	})
	datamask.DefaultVault = datamask.NewPlaceholderVault(256, 0)

	require.NoError(t, db.Create(&model.User{Id: 1, Username: "p1-user", DisplayName: "p1-user", Quota: 1000000, Group: "g-prot", Status: common.UserStatusEnabled}).Error)
	chProt := &model.Channel{Name: "p1-prot", Type: constant.ChannelTypeOpenAI, Key: "sk-p1-prot", Group: "g-prot", Models: "gpt-4o", Status: common.ChannelStatusEnabled}
	chProt.SetSetting(dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyRequired, DataMaskingEnabled: true})
	require.NoError(t, db.Create(chProt).Error)
	require.NoError(t, db.Create(&model.Ability{Group: "g-prot", Model: "gpt-4o", ChannelId: chProt.Id, Enabled: true}).Error)

	chTrust := &model.Channel{Name: "p1-trust", Type: constant.ChannelTypeOpenAI, Key: "sk-p1-trust", Group: "g-trust", Models: "gpt-4o", Status: common.ChannelStatusEnabled}
	chTrust.SetSetting(dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyTrustedPlaintext})
	require.NoError(t, db.Create(chTrust).Error)
	require.NoError(t, db.Create(&model.Ability{Group: "g-trust", Model: "gpt-4o", ChannelId: chTrust.Id, Enabled: true}).Error)

	tokInherit := &model.Token{UserId: 1, Name: "tok-inh", Key: "sk-p1-inh", Group: "g-prot", Status: common.TokenStatusEnabled, DataMaskingMode: model.TokenDataMaskingModeInherit}
	tokExempt := &model.Token{UserId: 1, Name: "tok-exm", Key: "sk-p1-exm", Group: "g-prot", Status: common.TokenStatusEnabled, DataMaskingMode: model.TokenDataMaskingModeExempt}
	require.NoError(t, db.Create(tokInherit).Error)
	require.NoError(t, db.Create(tokExempt).Error)

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok"}`))
	}))
	defer upstream.Close()

	// 1. P1-1: Real PrepareRequestBilling zero-hit clean request passes HTTP AND SSE;
	// post-conversion injected synthetic email blocks with 0 upstream hits and keeps
	// first-hop SSE response uncommitted (NOT text/event-stream).
	for _, isStream := range []bool{false, true} {
		upstreamHits.Store(0)
		cleanRaw := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"summarize quarterly roadmap"}]}`)
		var cleanReq dto.GeneralOpenAIRequest
		require.NoError(t, common.Unmarshal(cleanRaw, &cleanReq))

		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(cleanRaw))
		common.SetContextKey(c, constant.ContextKeyUserId, 1)
		common.SetContextKey(c, constant.ContextKeyTokenId, tokInherit.Id)
		common.SetContextKey(c, constant.ContextKeyDataMaskingMode, tokInherit.DataMaskingMode)
		common.SetContextKey(c, constant.ContextKeyUsingGroup, "g-prot")
		common.SetContextKey(c, constant.ContextKeyUserGroup, "g-prot")
		common.SetContextKey(c, constant.ContextKeyTokenUnlimited, true)
		common.SetContextKey(c, constant.ContextKeyChannelId, chProt.Id)
		bs, bsErr := common.CreateBodyStorage(cleanRaw)
		require.NoError(t, bsErr)
		t.Cleanup(func() { _ = bs.Close() })
		c.Set(common.KeyBodyStorage, bs)

		dec, lockErr := service.ResolveAndLockDataMaskingDecision(c, "gpt-4o", "g-prot", "/v1/chat/completions")
		require.Nil(t, lockErr)
		require.Equal(t, service.DataMaskingDecisionProtected, dec.Mode)

		info := &relaycommon.RelayInfo{
			UserId:          1,
			UsingGroup:      "g-prot",
			OriginModelName: "gpt-4o",
			Request:         &cleanReq,
			IsStream:        isStream,
			ChannelMeta: &relaycommon.ChannelMeta{
				ChannelId:      chProt.Id,
				ChannelSetting: dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyRequired, DataMaskingEnabled: true},
			},
		}
		require.Nil(t, PrepareRequestBilling(c, info), "clean zero-hit protected request must succeed PrepareRequestBilling")
		// Real session was bound with 0 mappings.
		rawSess, hasSess := common.GetContextKey(c, constant.ContextKeyDataMaskingUnmask)
		require.True(t, hasSess)
		sess, ok := rawSess.(*datamask.ResponseUnmaskSession)
		require.True(t, ok && sess != nil && !sess.HasMappings())

		httpReq, err := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, upstream.URL, bytes.NewReader(cleanRaw))
		require.NoError(t, err)
		resp, doErr := relaychannel.DoRequest(c, httpReq, info)
		require.NoError(t, doErr, "clean zero-hit protected request must pass DoRequest (isStream=%v)", isStream)
		require.NotNil(t, resp)
		_ = resp.Body.Close()
		assert.EqualValues(t, 1, upstreamHits.Load())

		// Same zero-hit context with post-conversion injected synthetic email MUST reject BEFORE SSE header commit.
		upstreamHits.Store(0)
		wInject := httptest.NewRecorder()
		cInject, _ := gin.CreateTestContext(wInject)
		cInject.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(cleanRaw))
		common.SetContextKey(cInject, constant.ContextKeyUserId, 1)
		common.SetContextKey(cInject, constant.ContextKeyTokenId, tokInherit.Id)
		common.SetContextKey(cInject, constant.ContextKeyDataMaskingMode, tokInherit.DataMaskingMode)
		common.SetContextKey(cInject, constant.ContextKeyUsingGroup, "g-prot")
		common.SetContextKey(cInject, constant.ContextKeyUserGroup, "g-prot")
		common.SetContextKey(cInject, constant.ContextKeyTokenUnlimited, true)
		common.SetContextKey(cInject, constant.ContextKeyChannelId, chProt.Id)
		bs2, bsErr2 := common.CreateBodyStorage(cleanRaw)
		require.NoError(t, bsErr2)
		t.Cleanup(func() { _ = bs2.Close() })
		cInject.Set(common.KeyBodyStorage, bs2)
		_, lockErr = service.ResolveAndLockDataMaskingDecision(cInject, "gpt-4o", "g-prot", "/v1/chat/completions")
		require.Nil(t, lockErr)
		require.Nil(t, PrepareRequestBilling(cInject, info))

		injectedBody := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"summarize"}],"override_leak":"synth.postconv@acme-partner.com"}`)
		injectReq, err := http.NewRequestWithContext(cInject.Request.Context(), http.MethodPost, upstream.URL, bytes.NewReader(injectedBody))
		require.NoError(t, err)
		resp2, doErr2 := relaychannel.DoRequest(cInject, injectReq, info)
		assert.Nil(t, resp2)
		require.Error(t, doErr2)
		assert.Zero(t, upstreamHits.Load(), "post-conversion sensitive injection must send 0 bytes upstream")
		assert.NotContains(t, wInject.Header().Get("Content-Type"), "text/event-stream", "first-hop SSE reject must NOT commit SSE headers")
	}

	// 2. P1-5: 5-channel isolation across protected-success, rejected, exempt, and trusted_plaintext.
	var logBuf bytes.Buffer
	common.LogWriterMu.Lock()
	prevOut, prevErrOut := gin.DefaultWriter, gin.DefaultErrorWriter
	gin.DefaultWriter = &logBuf
	gin.DefaultErrorWriter = &logBuf
	common.LogWriterMu.Unlock()
	prevDebug := common.DebugEnabled
	common.DebugEnabled = true
	t.Cleanup(func() {
		common.DebugEnabled = prevDebug
		common.LogWriterMu.Lock()
		gin.DefaultWriter = prevOut
		gin.DefaultErrorWriter = prevErrOut
		common.LogWriterMu.Unlock()
	})

	// 2a. Protected success: RecordConsumeLog Info log MUST NOT leak admin_info.data_masking.items[].preview,
	// while DB logs.other retains admin preview and strips it for non-admin viewers.
	synthMarker := "synth.logiso@acme-partner.com"
	rawMasked := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"email ` + synthMarker + `"}]}`)
	var reqMasked dto.GeneralOpenAIRequest
	require.NoError(t, common.Unmarshal(rawMasked, &reqMasked))
	cProt, _ := gin.CreateTestContext(httptest.NewRecorder())
	cProt.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(rawMasked))
	common.SetContextKey(cProt, constant.ContextKeyUserId, 1)
	common.SetContextKey(cProt, constant.ContextKeyTokenId, tokInherit.Id)
	common.SetContextKey(cProt, constant.ContextKeyDataMaskingMode, tokInherit.DataMaskingMode)
	common.SetContextKey(cProt, constant.ContextKeyUsingGroup, "g-prot")
	common.SetContextKey(cProt, constant.ContextKeyUserGroup, "g-prot")
	common.SetContextKey(cProt, constant.ContextKeyTokenUnlimited, true)
	bsMasked, err := common.CreateBodyStorage(rawMasked)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bsMasked.Close() })
	cProt.Set(common.KeyBodyStorage, bsMasked)
	_, lockErr := service.ResolveAndLockDataMaskingDecision(cProt, "gpt-4o", "g-prot", "/v1/chat/completions")
	require.Nil(t, lockErr)
	require.Nil(t, PrepareRequestBilling(cProt, &relaycommon.RelayInfo{UserId: 1, UsingGroup: "g-prot", OriginModelName: "gpt-4o", Request: &reqMasked}))

	other := model.NewLogOther()
	service.AppendRelayLogAdminInfo(cProt, &relaycommon.RelayInfo{OriginModelName: "gpt-4o"}, other)
	prevLogConsume := common.LogConsumeEnabled
	common.LogConsumeEnabled = true
	t.Cleanup(func() { common.LogConsumeEnabled = prevLogConsume })
	model.RecordConsumeLog(cProt, 1, model.RecordConsumeLogParams{
		ChannelId: chProt.Id, TokenId: tokInherit.Id, ModelName: "gpt-4o", Group: "g-prot", Other: other,
	})
	assert.NotContains(t, logBuf.String(), synthMarker, "RecordConsumeLog Info log MUST NOT leak admin data_masking preview")
	var storedLog model.Log
	require.NoError(t, db.Order("id DESC").First(&storedLog).Error)
	assert.Contains(t, storedLog.Other, synthMarker, "DB admin_info preview remains in admin channel")
	userLogs, _, err := model.GetUserLogs(1, model.LogFilter{Type: model.LogTypeConsume}, 0, 10)
	require.NoError(t, err)
	require.NotEmpty(t, userLogs)
	assert.NotContains(t, userLogs[0].Other, synthMarker, "non-admin user log projection must strip admin_info preview")

	// 2b. Rejected sensitive word: Warn log and client error MUST NOT echo matched word.
	logBuf.Reset()
	prevSens, prevSensPrompt, prevWords := setting.CheckSensitiveEnabled, setting.CheckSensitiveOnPromptEnabled, setting.SensitiveWords
	setting.CheckSensitiveEnabled = true
	setting.CheckSensitiveOnPromptEnabled = true
	setting.SensitiveWords = []string{"SYNTH_FORBIDDEN_TOKEN_99"}
	t.Cleanup(func() {
		setting.CheckSensitiveEnabled = prevSens
		setting.CheckSensitiveOnPromptEnabled = prevSensPrompt
		setting.SensitiveWords = prevWords
	})
	rawSens := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"contains SYNTH_FORBIDDEN_TOKEN_99"}]}`)
	var reqSens dto.GeneralOpenAIRequest
	require.NoError(t, common.Unmarshal(rawSens, &reqSens))
	cSens, _ := gin.CreateTestContext(httptest.NewRecorder())
	cSens.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(rawSens))
	common.SetContextKey(cSens, constant.ContextKeyTokenId, tokInherit.Id)
	common.SetContextKey(cSens, constant.ContextKeyDataMaskingMode, tokInherit.DataMaskingMode)
	common.SetContextKey(cSens, constant.ContextKeyUsingGroup, "g-prot")
	bsSens, err := common.CreateBodyStorage(rawSens)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bsSens.Close() })
	cSens.Set(common.KeyBodyStorage, bsSens)
	_, lockErr = service.ResolveAndLockDataMaskingDecision(cSens, "gpt-4o", "g-prot", "/v1/chat/completions")
	require.Nil(t, lockErr)
	sensErr := PrepareRequestBilling(cSens, &relaycommon.RelayInfo{OriginModelName: "gpt-4o", Request: &reqSens})
	require.NotNil(t, sensErr)
	assert.NotContains(t, sensErr.Error(), "SYNTH_FORBIDDEN_TOKEN_99")
	assert.NotContains(t, logBuf.String(), "SYNTH_FORBIDDEN_TOKEN_99")
	setting.CheckSensitiveEnabled = false
	setting.CheckSensitiveOnPromptEnabled = false

	// 2c. Exempt and trusted_plaintext MUST suppress debug request logs.
	for _, tc := range []struct {
		name  string
		tok   *model.Token
		group string
		want  service.DataMaskingDecisionMode
	}{
		{"protected", tokInherit, "g-prot", service.DataMaskingDecisionProtected},
		{"exempt", tokExempt, "g-prot", service.DataMaskingDecisionExempt},
		{"trusted_plaintext", tokInherit, "g-trust", service.DataMaskingDecisionTrustedPlaintext},
	} {
		cBranch, _ := gin.CreateTestContext(httptest.NewRecorder())
		cBranch.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		common.SetContextKey(cBranch, constant.ContextKeyTokenId, tc.tok.Id)
		common.SetContextKey(cBranch, constant.ContextKeyDataMaskingMode, tc.tok.DataMaskingMode)
		common.SetContextKey(cBranch, constant.ContextKeyUsingGroup, tc.group)
		dec, err := service.ResolveAndLockDataMaskingDecision(cBranch, "gpt-4o", tc.group, "/v1/chat/completions")
		require.Nil(t, err, tc.name)
		assert.Equal(t, tc.want, dec.Mode, tc.name)
		assert.True(t, service.ShouldSuppressPlaintextLogs(cBranch), tc.name)
		assert.True(t, service.ShouldSuppressPlaintextLogsFromContext(cBranch.Request.Context()), tc.name)

		// R2-5: Shared SSE scanner MUST NOT write raw SSE lines into Debug logs.
		sseMarker := "SYNTH_SSE_" + tc.name + "_MARKER"
		logBuf.Reset()
		sseResp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader("data: {\"text\":\"" + sseMarker + "\"}\n\ndata: [DONE]\n\n")),
		}
		sseInfo := &relaycommon.RelayInfo{IsStream: true}
		helper.StreamScannerHandler(cBranch, sseResp, sseInfo, func(data string, sr *helper.StreamResult) {})
		assert.NotContains(t, logBuf.String(), sseMarker, "SSE scanner Debug log must suppress raw frame in %s", tc.name)

		// R2-5: Upstream RelayErrorHandler MUST NOT write raw non-JSON or empty-msg JSON
		// body snippets into ordinary Error logs even when DebugEnabled is false.
		errMarkerNonJSON := "SYNTH_ERR_NONJSON_" + tc.name
		errMarkerEmptyJSON := "SYNTH_ERR_EMPTYJSON_" + tc.name
		prevDbg := common.DebugEnabled
		common.DebugEnabled = false
		logBuf.Reset()
		nonJSONResp := &http.Response{
			StatusCode: http.StatusBadGateway,
			Body:       io.NopCloser(strings.NewReader("<html>upstream failure " + errMarkerNonJSON + "</html>")),
		}
		apiErrNonJSON := service.RelayErrorHandler(cBranch.Request.Context(), nonJSONResp, false)
		require.NotNil(t, apiErrNonJSON)
		emptyMsgResp := &http.Response{
			StatusCode: http.StatusBadGateway,
			Body:       io.NopCloser(strings.NewReader(`{"detail":"` + errMarkerEmptyJSON + `"}`)),
		}
		apiErrEmpty := service.RelayErrorHandler(cBranch.Request.Context(), emptyMsgResp, false)
		require.NotNil(t, apiErrEmpty)
		common.DebugEnabled = prevDbg
		assert.NotContains(t, logBuf.String(), errMarkerNonJSON, "RelayErrorHandler non-JSON error log must suppress raw body in %s", tc.name)
		assert.NotContains(t, logBuf.String(), errMarkerEmptyJSON, "RelayErrorHandler empty-msg JSON error log must suppress raw body in %s", tc.name)

		// R3-#5: Structured JSON upstream error with non-empty message through ProcessChannelError +
		// RecordErrorLog (with ErrorLogEnabled=true) MUST NOT write synthetic marker to Error log,
		// Info log, or persisted logs.content row!
		errMarkerStruct := "SYNTH_STRUCT_ERR_MSG_" + tc.name
		prevErrLogEnabled := constant.ErrorLogEnabled
		constant.ErrorLogEnabled = true
		cBranch.Set("id", 1)
		cBranch.Set("username", "root")
		cBranch.Set("token_name", tc.tok.Name)
		cBranch.Set("original_model", "gpt-4o")
		cBranch.Set("token_id", tc.tok.Id)
		cBranch.Set("group", tc.group)
		logBuf.Reset()
		structErrResp := &http.Response{
			StatusCode: http.StatusBadRequest,
			Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"upstream echoed ` + errMarkerStruct + `","type":"invalid_request_error","code":"bad_prompt"}}`)),
		}
		apiErrStruct := service.RelayErrorHandler(cBranch.Request.Context(), structErrResp, false)
		require.NotNil(t, apiErrStruct)
		service.ProcessChannelError(cBranch, types.ChannelError{ChannelId: chProt.Id, ChannelType: constant.ChannelTypeOpenAI, AutoBan: false}, apiErrStruct, &relaycommon.RelayInfo{OriginModelName: "gpt-4o"})
		constant.ErrorLogEnabled = prevErrLogEnabled
		assert.NotContains(t, logBuf.String(), errMarkerStruct, "ProcessChannelError & RecordErrorLog logs must suppress structured upstream message in %s", tc.name)
		var errLogs []model.Log
		require.NoError(t, db.Where("type = ? AND token_id = ?", model.LogTypeError, tc.tok.Id).Find(&errLogs).Error)
		require.NotEmpty(t, errLogs)
		for _, el := range errLogs {
			assert.NotContains(t, el.Content, errMarkerStruct, "persisted error log table must not store upstream sensitive error message in %s", tc.name)
		}
	}

	// 3. R2-6: Verified external raster bytes are materialized INLINE before conversion
	// (preventing same-URL TOCTOU), sensitive raw/encoded paths & 302 redirect targets
	// are blocked before fetch with 0 path leakage in logs, and any external URL left
	// in final outbound payload is rejected 422.
	fetchSettings := system_setting.GetFetchSetting()
	prevFetch := *fetchSettings
	prevMaxMB := constant.MaxFileDownloadMB
	constant.MaxFileDownloadMB = 10
	fetchSettings.EnableSSRFProtection = false
	fetchSettings.AllowPrivateIp = true
	fetchSettings.AllowedPorts = []string{"1-65535"}
	t.Cleanup(func() {
		*fetchSettings = prevFetch
		constant.MaxFileDownloadMB = prevMaxMB
	})
	service.InitHttpClient()

	var pngBuf bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 10, G: 20, B: 30, A: 255})
	require.NoError(t, png.Encode(&pngBuf, img))
	validPNG := pngBuf.Bytes()

	var imgHits atomic.Int32
	var sensitiveRedirectTargetHits atomic.Int32
	var imgServer *httptest.Server
	imgServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect-to-secret":
			w.Header().Set("Location", imgServer.URL+"/users/synth.redir@acme-partner.com/pic.png")
			w.WriteHeader(http.StatusFound)
			return
		case "/users/synth.redir@acme-partner.com/pic.png":
			sensitiveRedirectTargetHits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(validPNG)
			return
		}
		hit := imgHits.Add(1)
		if r.URL.Path == "/toctou/secret_path_seg/ok.png" && hit > 1 {
			// Simulate TOCTOU mutation at the same URL if anything tries to re-fetch it!
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>mutated non-image payload</html>"))
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(validPNG)
	}))
	defer imgServer.Close()

	validURL := imgServer.URL + "/toctou/secret_path_seg/ok.png?ref=synth_secret_url_param"
	swappedURL := imgServer.URL + "/injected.png"
	rawImg := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + validURL + `"}}]}]}`)
	var reqImg dto.GeneralOpenAIRequest
	require.NoError(t, common.Unmarshal(rawImg, &reqImg))
	cImg, _ := gin.CreateTestContext(httptest.NewRecorder())
	cImg.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(rawImg))
	common.SetContextKey(cImg, constant.ContextKeyUserId, 1)
	common.SetContextKey(cImg, constant.ContextKeyTokenId, tokInherit.Id)
	common.SetContextKey(cImg, constant.ContextKeyDataMaskingMode, tokInherit.DataMaskingMode)
	common.SetContextKey(cImg, constant.ContextKeyUsingGroup, "g-prot")
	common.SetContextKey(cImg, constant.ContextKeyUserGroup, "g-prot")
	common.SetContextKey(cImg, constant.ContextKeyTokenUnlimited, true)
	common.SetContextKey(cImg, constant.ContextKeyChannelId, chProt.Id)
	bsImg, err := common.CreateBodyStorage(rawImg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bsImg.Close() })
	cImg.Set(common.KeyBodyStorage, bsImg)

	logBuf.Reset()
	_, lockErr = service.ResolveAndLockDataMaskingDecision(cImg, "gpt-4o", "g-prot", "/v1/chat/completions")
	require.Nil(t, lockErr)
	imgInfo := &relaycommon.RelayInfo{
		UserId:          1,
		UsingGroup:      "g-prot",
		OriginModelName: "gpt-4o",
		Request:         &reqImg,
		ChannelMeta: &relaycommon.ChannelMeta{
			ChannelId:      chProt.Id,
			ChannelSetting: dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyRequired, DataMaskingEnabled: true},
		},
	}
	require.Nil(t, PrepareRequestBilling(cImg, imgInfo))
	assert.EqualValues(t, 1, imgHits.Load(), "media origin must be fetched exactly once during verification")
	assert.NotContains(t, logBuf.String(), "synth_secret_url_param", "ordinary logs must redact URL query")
	assert.NotContains(t, logBuf.String(), "secret_path_seg", "ordinary logs must omit URL path completely")

	// BodyStorage and DTO now contain verified inline data:image/png;base64,... bytes, NOT the mutable http URL!
	bsUpdated, bsErr := common.GetBodyStorage(cImg)
	require.NoError(t, bsErr)
	inlinedBody, bErr := bsUpdated.Bytes()
	require.NoError(t, bErr)
	assert.NotContains(t, string(inlinedBody), validURL, "protected request must materialize verified image bytes inline")
	assert.Contains(t, string(inlinedBody), "data:image/png;base64,")
	assert.Nil(t, relaychannel.VerifyOutboundDataMaskingBytes(cImg, imgInfo, inlinedBody), "materialized inline PNG must pass final outbound check")

	// If any downstream step or override leaves or injects an external http(s) URL in final outbound bytes -> 422!
	assert.Equal(t, http.StatusUnprocessableEntity, relaychannel.VerifyOutboundDataMaskingBytes(cImg, imgInfo, rawImg).StatusCode)
	swappedBody := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + swappedURL + `"}}]}]}`)
	swapErr := relaychannel.VerifyOutboundDataMaskingBytes(cImg, imgInfo, swappedBody)
	require.NotNil(t, swapErr)
	assert.Equal(t, http.StatusUnprocessableEntity, swapErr.StatusCode)

	// Sensitive percent-encoded path -> 422 BEFORE any HTTP fetch, 0 path leakage in logs!
	imgHits.Store(0)
	logBuf.Reset()
	_, _, encPathErr := service.VerifyExternalImageURLAsRaster(cImg, imgServer.URL+"/users/synth.path%40acme-partner.com/a.png")
	require.NotNil(t, encPathErr)
	assert.Equal(t, http.StatusUnprocessableEntity, encPathErr.StatusCode)
	assert.Zero(t, imgHits.Load(), "encoded sensitive path must stop before fetch")
	assert.NotContains(t, logBuf.String(), "synth.path")

	// 302 Redirect to sensitive URL -> blocked by CheckRedirect BEFORE redirect target is fetched!
	// Even when Worker is enabled globally, protected mode MUST NOT delegate to Worker (0 Worker hits,
	// 0 redirect-target hits) so per-hop CheckRedirect always runs locally!
	var workerHits atomic.Int32
	workerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		workerHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer workerSrv.Close()
	prevWorkerURL, prevWorkerKey, prevWorkerAllowHTTP := system_setting.WorkerUrl, system_setting.WorkerValidKey, system_setting.WorkerAllowHttpImageRequestEnabled
	system_setting.WorkerUrl = workerSrv.URL
	system_setting.WorkerValidKey = "test-worker-key"
	system_setting.WorkerAllowHttpImageRequestEnabled = true
	t.Cleanup(func() {
		system_setting.WorkerUrl = prevWorkerURL
		system_setting.WorkerValidKey = prevWorkerKey
		system_setting.WorkerAllowHttpImageRequestEnabled = prevWorkerAllowHTTP
	})

	sensitiveRedirectTargetHits.Store(0)
	workerHits.Store(0)
	logBuf.Reset()
	_, _, redirErr := service.VerifyExternalImageURLAsRaster(cImg, imgServer.URL+"/redirect-to-secret")
	require.NotNil(t, redirErr)
	assert.Equal(t, http.StatusUnprocessableEntity, redirErr.StatusCode)
	assert.Zero(t, workerHits.Load(), "protected mode image fetch must NOT delegate to Worker (which skips local CheckRedirect)")
	assert.Zero(t, sensitiveRedirectTargetHits.Load(), "redirect target with sensitive path must NEVER be fetched")
	assert.NotContains(t, logBuf.String(), "synth.redir")
	assert.NotContains(t, redirErr.Error(), "synth.redir")

	// Oversized URL causing truncation in ValidateExternalImageURLBeforeFetch -> 413 with ZERO media fetches.
	imgHits.Store(0)
	hugeURL := imgServer.URL + "/huge.png?p=" + strings.Repeat("a", datamask.DefaultMaxBodyBytes+128)
	_, _, truncErr := service.VerifyExternalImageURLAsRaster(cImg, hugeURL)
	require.NotNil(t, truncErr)
	assert.Equal(t, http.StatusRequestEntityTooLarge, truncErr.StatusCode)
	assert.Zero(t, imgHits.Load(), "truncated URL pre-check must stop BEFORE any HTTP fetch")

	// R3-#6 & R3-#2: Actual outbound DoApiRequest against an httptest upstream server:
	// (a) Converted Gemini fileData.fileUri (https:// and gs://) MUST fail 422 with ZERO upstream hits;
	// (b) Duplicate-key thinking signature & dictionary word in metadata.status MUST fail with ZERO upstream hits;
	// (c) Valid signed thinking block MUST reach upstream with signature bytes preserved verbatim!
	var modelUpstreamHits atomic.Int32
	var lastUpstreamBody []byte
	modelUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		modelUpstreamHits.Add(1)
		lastUpstreamBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"ok","choices":[]}`))
	}))
	defer modelUpstream.Close()

	geminiAdaptor := GetAdaptor(constant.ChannelTypeGemini)
	require.NotNil(t, geminiAdaptor)
	geminiInfo := &relaycommon.RelayInfo{
		OriginModelName: "gemini-2.5-flash",
		RelayMode:       relayconstant.RelayModeChatCompletions,
		ChannelMeta: &relaycommon.ChannelMeta{
			ChannelId:         chProt.Id,
			ChannelType:       constant.ChannelTypeGemini,
			ChannelBaseUrl:    modelUpstream.URL,
			ApiKey:            "sk-test-gemini",
			UpstreamModelName: "gemini-2.5-flash",
			ApiType:           constant.APITypeGemini,
			ChannelSetting:    dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyRequired, DataMaskingEnabled: true},
		},
	}
	geminiAdaptor.Init(geminiInfo)

	for _, gemCase := range []struct {
		name string
		body string
	}{
		{
			name: "gemini_fileData_https",
			body: `{"contents":[{"role":"user","parts":[{"fileData":{"mimeType":"image/png","fileUri":"https://cdn.example.com/pic.png"}}]}]}`,
		},
		{
			name: "gemini_fileData_gs",
			body: `{"contents":[{"role":"user","parts":[{"file_data":{"mime_type":"image/png","file_uri":"gs://private-bucket/doc.png"}}]}]}`,
		},
	} {
		modelUpstreamHits.Store(0)
		resp, reqErr := relaychannel.DoApiRequest(geminiAdaptor, cImg, geminiInfo, strings.NewReader(gemCase.body))
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		require.Error(t, reqErr, "%s must be rejected before dialing model upstream", gemCase.name)
		assert.Zero(t, modelUpstreamHits.Load(), "%s must produce ZERO model upstream requests", gemCase.name)
	}

	// OpenAI/Claude outbound check for duplicate signature keys, metadata dictionary hit, and clean signed thinking block.
	require.NoError(t, model.UpdateRequestPolicyOptions(map[string]string{
		"data_masking_setting.categories":         `["email","phone","secret_prefix","dictionary"]`,
		"data_masking_setting.replace_categories": `["email","phone","secret_prefix","dictionary"]`,
		"data_masking_setting.dictionary":         `["SecretProjectAlpha"]`,
	}))
	// Re-lock decision after policy update so PolicyVersion matches the updated active dictionary policy.
	service.ClearDataMaskingDecision(cImg)
	_, lockErr = service.ResolveAndLockDataMaskingDecision(cImg, "gpt-4o", "g-prot", "/v1/chat/completions")
	require.Nil(t, lockErr)

	openaiAdaptor := GetAdaptor(constant.ChannelTypeOpenAI)
	require.NotNil(t, openaiAdaptor)
	oaiInfo := &relaycommon.RelayInfo{
		OriginModelName: "gpt-4o",
		RelayMode:       relayconstant.RelayModeChatCompletions,
		RequestURLPath:  "/v1/chat/completions",
		ChannelMeta: &relaycommon.ChannelMeta{
			ChannelId:         chProt.Id,
			ChannelType:       constant.ChannelTypeOpenAI,
			ChannelBaseUrl:    modelUpstream.URL,
			ApiKey:            "sk-test-oai",
			UpstreamModelName: "gpt-4o",
			ApiType:           constant.APITypeOpenAI,
			ChannelSetting:    dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyRequired, DataMaskingEnabled: true},
		},
	}
	openaiAdaptor.Init(oaiInfo)

	validSig := "EqoBCkYIARgCKkD3q8M7w2P5x9N1v6R4t8Y0u3I2o5P7a9S1d4F6g8H0j2K4l6M8n0P2q4R6s8T0u2V4w6X8y0Z2a4=="
	dupSigBody := `{"model":"gpt-4o","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"ok","signature":"alice@corp.com","signature":"` + validSig + `"}]}]}`
	metaDictBody := `{"model":"gpt-4o","metadata":{"status":"SecretProjectAlpha"},"messages":[{"role":"user","content":"hello"}]}`
	cleanSignedBody := `{"model":"gpt-4o","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"ok","signature":"` + validSig + `"}]}]}`

	for _, bad := range []struct {
		name string
		body string
	}{
		{name: "duplicate_signature_key", body: dupSigBody},
		{name: "metadata_status_dict_hit", body: metaDictBody},
	} {
		modelUpstreamHits.Store(0)
		resp, reqErr := relaychannel.DoApiRequest(openaiAdaptor, cImg, oaiInfo, strings.NewReader(bad.body))
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		require.Error(t, reqErr, "%s must be rejected before dialing upstream", bad.name)
		assert.Zero(t, modelUpstreamHits.Load(), "%s must send ZERO requests upstream", bad.name)
	}

	modelUpstreamHits.Store(0)
	lastUpstreamBody = nil
	respOK, errOK := relaychannel.DoApiRequest(openaiAdaptor, cImg, oaiInfo, strings.NewReader(cleanSignedBody))
	require.NoError(t, errOK, "clean signed thinking block must succeed")
	if respOK != nil && respOK.Body != nil {
		_ = respOK.Body.Close()
	}
	assert.EqualValues(t, 1, modelUpstreamHits.Load(), "clean signed thinking block must reach upstream")
	assert.Equal(t, cleanSignedBody, string(lastUpstreamBody), "clean signed thinking block bytes must be preserved verbatim")

	// R4-#2: End-to-end outbound DoApiRequest checks for Responses image non-enum dictionary hit
	// and Gemini dual mimeType/mime_type ambiguity (both 0 upstream hits), plus valid Gemini inlineData (1 hit).
	pngB64Valid := base64.StdEncoding.EncodeToString(validPNG)
	respImgDictBody := `{"model":"gpt-4o","input":[{"type":"input_image","status":"SecretProjectAlpha","image_url":"data:image/png;base64,` + pngB64Valid + `","detail":"high"}]}`
	modelUpstreamHits.Store(0)
	if rBad, errBad := relaychannel.DoApiRequest(openaiAdaptor, cImg, oaiInfo, strings.NewReader(respImgDictBody)); errBad == nil {
		if rBad != nil && rBad.Body != nil {
			_ = rBad.Body.Close()
		}
		t.Fatalf("Responses input_image with non-enum dictionary hit in status must be rejected")
	}
	assert.Zero(t, modelUpstreamHits.Load(), "Responses input_image dictionary hit must send ZERO upstream requests")

	gemAmbigBody := `{"contents":[{"role":"user","parts":[{"inlineData":{"mimeType":"image/png","mime_type":"image/png","data":"` + pngB64Valid + `"}}]}]}`
	modelUpstreamHits.Store(0)
	if rBad, errBad := relaychannel.DoApiRequest(geminiAdaptor, cImg, geminiInfo, strings.NewReader(gemAmbigBody)); errBad == nil {
		if rBad != nil && rBad.Body != nil {
			_ = rBad.Body.Close()
		}
		t.Fatalf("Gemini inlineData with both mimeType and mime_type must be rejected")
	}
	assert.Zero(t, modelUpstreamHits.Load(), "ambiguous Gemini mimeType+mime_type must send ZERO upstream requests")

	gemValidBody := `{"contents":[{"role":"user","parts":[{"inlineData":{"mimeType":"image/png","data":"` + pngB64Valid + `"}}]}]}`
	modelUpstreamHits.Store(0)
	rGemOK, errGemOK := relaychannel.DoApiRequest(geminiAdaptor, cImg, geminiInfo, strings.NewReader(gemValidBody))
	require.NoError(t, errGemOK, "valid Gemini inlineData must succeed")
	if rGemOK != nil && rGemOK.Body != nil {
		_ = rGemOK.Body.Close()
	}
	assert.EqualValues(t, 1, modelUpstreamHits.Load(), "valid Gemini inlineData must reach upstream")

	// R4-#6B: Multi-image cumulative budget in verifyAndInlineProtectedExternalImages MUST stop
	// immediately with 413 once cumulative size exceeds budget, BEFORE fetching subsequent images,
	// with ZERO model upstream requests.
	var img1Hits, img2Hits, img3Hits atomic.Int32
	multiImgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/img1.png":
			img1Hits.Add(1)
		case "/img2.png":
			img2Hits.Add(1)
		case "/img3.png":
			img3Hits.Add(1)
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(validPNG)
	}))
	defer multiImgSrv.Close()

	// Size budget to comfortably fit 1 inlined image + wrapper (~400 bytes), but overflow on 2nd image!
	oneImgBody := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + multiImgSrv.URL + `/img1.png"}}]}]}`)
	threeImgBody := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + multiImgSrv.URL + `/img1.png"}},{"type":"image_url","image_url":{"url":"` + multiImgSrv.URL + `/img2.png"}},{"type":"image_url","image_url":{"url":"` + multiImgSrv.URL + `/img3.png"}}]}]}`)

	perImgDelta := len("data:image/png;base64,") + len(pngB64Valid) - len(multiImgSrv.URL+"/img1.png")
	prevBudget := protectedInlineImageMaxBodyBytes
	protectedInlineImageMaxBodyBytes = len(threeImgBody) + perImgDelta + 16
	t.Cleanup(func() { protectedInlineImageMaxBodyBytes = prevBudget })

	newMultiImgCtx := func(raw []byte) (*gin.Context, *relaycommon.RelayInfo) {
		var reqObj dto.GeneralOpenAIRequest
		require.NoError(t, common.Unmarshal(raw, &reqObj))
		cM, _ := gin.CreateTestContext(httptest.NewRecorder())
		cM.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(raw))
		common.SetContextKey(cM, constant.ContextKeyUserId, 1)
		common.SetContextKey(cM, constant.ContextKeyTokenId, tokInherit.Id)
		common.SetContextKey(cM, constant.ContextKeyDataMaskingMode, tokInherit.DataMaskingMode)
		common.SetContextKey(cM, constant.ContextKeyUsingGroup, "g-prot")
		common.SetContextKey(cM, constant.ContextKeyUserGroup, "g-prot")
		common.SetContextKey(cM, constant.ContextKeyTokenUnlimited, true)
		common.SetContextKey(cM, constant.ContextKeyChannelId, chProt.Id)
		bsM, bsErr := common.CreateBodyStorage(raw)
		require.NoError(t, bsErr)
		t.Cleanup(func() { _ = bsM.Close() })
		cM.Set(common.KeyBodyStorage, bsM)
		_, lErr := service.ResolveAndLockDataMaskingDecision(cM, "gpt-4o", "g-prot", "/v1/chat/completions")
		require.Nil(t, lErr)
		inf := &relaycommon.RelayInfo{
			UserId:          1,
			UsingGroup:      "g-prot",
			OriginModelName: "gpt-4o",
			Request:         &reqObj,
			ChannelMeta: &relaycommon.ChannelMeta{
				ChannelId:         chProt.Id,
				ChannelType:       constant.ChannelTypeOpenAI,
				ChannelBaseUrl:    modelUpstream.URL,
				ApiKey:            "sk-test-oai",
				UpstreamModelName: "gpt-4o",
				ApiType:           constant.APITypeOpenAI,
				ChannelSetting:    dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyRequired, DataMaskingEnabled: true},
			},
		}
		return cM, inf
	}

	// Within-budget single-image request succeeds and reaches model upstream.
	img1Hits.Store(0)
	modelUpstreamHits.Store(0)
	cWithin, infWithin := newMultiImgCtx(oneImgBody)
	require.Nil(t, PrepareRequestBilling(cWithin, infWithin), "within-budget image request must succeed")
	assert.EqualValues(t, 1, img1Hits.Load())
	bsWithin, _ := common.GetBodyStorage(cWithin)
	withinBytes, _ := bsWithin.Bytes()
	rWithin, errWithin := relaychannel.DoApiRequest(openaiAdaptor, cWithin, infWithin, bytes.NewReader(withinBytes))
	require.NoError(t, errWithin)
	if rWithin != nil && rWithin.Body != nil {
		_ = rWithin.Body.Close()
	}
	assert.EqualValues(t, 1, modelUpstreamHits.Load(), "within-budget image request must reach upstream")

	// Over-budget 3-image request overflows on img2 -> returns 413 immediately, img3 is NEVER fetched, 0 upstream requests!
	img1Hits.Store(0)
	img2Hits.Store(0)
	img3Hits.Store(0)
	modelUpstreamHits.Store(0)
	cOver, infOver := newMultiImgCtx(threeImgBody)
	overErr := PrepareRequestBilling(cOver, infOver)
	require.NotNil(t, overErr, "over-budget multi-image request must return 413")
	assert.Equal(t, http.StatusRequestEntityTooLarge, overErr.StatusCode)
	assert.EqualValues(t, 1, img1Hits.Load(), "first image fetched within budget")
	assert.EqualValues(t, 1, img2Hits.Load(), "second image triggers budget overflow")
	assert.Zero(t, img3Hits.Load(), "third image MUST NOT be fetched after cumulative budget is exceeded")
	assert.Zero(t, modelUpstreamHits.Load(), "over-budget multi-image request must send ZERO requests to model upstream")
}
