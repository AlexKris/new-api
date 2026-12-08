package controller

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	appdto "github.com/QuantumNous/new-api/dto"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/QuantumNous/new-api/setting/ratio_setting"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// rootTokenFlag describes a token field that only a root dashboard session may
// read or change. Every flag added to the token must follow the same gates.
type rootTokenFlag struct {
	field string
	audit string
	value func(*model.Token) bool
}

var rootTokenFlags = []rootTokenFlag{
	{field: "disable_payload_retention", audit: "token.payload_retention_update", value: func(token *model.Token) bool { return token.DisablePayloadRetention }},
	{field: "data_masking_enabled", audit: "token.data_masking_update", value: func(token *model.Token) bool { return token.DataMaskingEnabled }},
}

func rootFlagUpdateBody(token *model.Token, field string, value bool) map[string]any {
	return map[string]any{
		"id":                   token.Id,
		"name":                 token.Name,
		"expired_time":         token.ExpiredTime,
		"remain_quota":         token.RemainQuota,
		"unlimited_quota":      token.UnlimitedQuota,
		"model_limits_enabled": token.ModelLimitsEnabled,
		"model_limits":         token.ModelLimits,
		"allow_ips":            token.AllowIps,
		"group":                token.Group,
		"cross_group_retry":    token.CrossGroupRetry,
		field:                  value,
	}
}

func TestTokenRootFlagsAreRootOnlyInResponses(t *testing.T) {
	db := setupTokenControllerTestDB(t)
	token := seedToken(t, db, 1, "retention-policy", "retention-policy-key")
	require.NoError(t, db.Model(token).Updates(map[string]any{"disable_payload_retention": true, "data_masking_enabled": true}).Error)

	for _, test := range []struct {
		name string
		role int
	}{
		{name: "ordinary user", role: common.RoleCommonUser},
		{name: "administrator", role: common.RoleAdminUser},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, recorder := newAuthenticatedContext(t, http.MethodGet, "/api/token/"+stringInt(token.Id), nil, token.UserId)
			ctx.Params = append(ctx.Params, gin.Param{Key: "id", Value: stringInt(token.Id)})
			ctx.Set("role", test.role)
			GetToken(ctx)

			response := decodeAPIResponse(t, recorder)
			require.True(t, response.Success, response.Message)

			listCtx, listRecorder := newAuthenticatedContext(t, http.MethodGet, "/api/token/?p=1&size=10", nil, token.UserId)
			listCtx.Set("role", test.role)
			GetAllTokens(listCtx)
			listResponse := decodeAPIResponse(t, listRecorder)
			require.True(t, listResponse.Success, listResponse.Message)

			searchCtx, searchRecorder := newAuthenticatedContext(t, http.MethodGet, "/api/token/search?keyword=retention-policy&p=1&size=10", nil, token.UserId)
			searchCtx.Set("role", test.role)
			SearchTokens(searchCtx)
			searchResponse := decodeAPIResponse(t, searchRecorder)
			require.True(t, searchResponse.Success, searchResponse.Message)

			for _, flag := range rootTokenFlags {
				assert.NotContains(t, string(response.Data), flag.field)
				assert.NotContains(t, string(listResponse.Data), flag.field)
				assert.NotContains(t, string(searchResponse.Data), flag.field)
			}
		})
	}

	rootCtx, rootRecorder := newAuthenticatedContext(t, http.MethodGet, "/api/token/"+stringInt(token.Id), nil, token.UserId)
	rootCtx.Params = append(rootCtx.Params, gin.Param{Key: "id", Value: stringInt(token.Id)})
	rootCtx.Set("role", common.RoleRootUser)
	GetToken(rootCtx)
	rootResponse := decodeAPIResponse(t, rootRecorder)
	require.True(t, rootResponse.Success, rootResponse.Message)

	rootListCtx, rootListRecorder := newAuthenticatedContext(t, http.MethodGet, "/api/token/?p=1&size=10", nil, token.UserId)
	rootListCtx.Set("role", common.RoleRootUser)
	GetAllTokens(rootListCtx)
	rootListResponse := decodeAPIResponse(t, rootListRecorder)
	require.True(t, rootListResponse.Success, rootListResponse.Message)

	rootSearchCtx, rootSearchRecorder := newAuthenticatedContext(t, http.MethodGet, "/api/token/search?keyword=retention-policy&p=1&size=10", nil, token.UserId)
	rootSearchCtx.Set("role", common.RoleRootUser)
	SearchTokens(rootSearchCtx)
	rootSearchResponse := decodeAPIResponse(t, rootSearchRecorder)
	require.True(t, rootSearchResponse.Success, rootSearchResponse.Message)

	for _, flag := range rootTokenFlags {
		assert.Contains(t, string(rootResponse.Data), `"`+flag.field+`":true`)
		assert.Contains(t, string(rootListResponse.Data), `"`+flag.field+`":true`)
		assert.Contains(t, string(rootSearchResponse.Data), `"`+flag.field+`":true`)
	}
}

func TestNonRootCannotChangeTokenRootFlags(t *testing.T) {
	for _, flag := range rootTokenFlags {
		for _, test := range []struct {
			name string
			role int
		}{
			{name: "ordinary user", role: common.RoleCommonUser},
			{name: "administrator", role: common.RoleAdminUser},
		} {
			t.Run(flag.field+"/"+test.name, func(t *testing.T) {
				db := setupTokenControllerTestDB(t)
				token := seedToken(t, db, 1, "retention-update", "retention-update-key-"+strings.ReplaceAll(test.name, " ", "-"))
				ctx, recorder := newAuthenticatedContext(t, http.MethodPut, "/api/token/", rootFlagUpdateBody(token, flag.field, true), token.UserId)
				ctx.Set("role", test.role)
				UpdateToken(ctx)

				response := decodeAPIResponse(t, recorder)
				require.True(t, response.Success, response.Message)
				var persisted model.Token
				require.NoError(t, db.First(&persisted, token.Id).Error)
				assert.False(t, flag.value(&persisted))
				assert.NotContains(t, string(response.Data), flag.field)
			})
		}
	}
}

func TestTokenRootFlagsOnCreateAreRootSessionOnly(t *testing.T) {
	for _, flag := range rootTokenFlags {
		baseRequest := func() map[string]any {
			return map[string]any{
				"name":            "created-retention",
				"expired_time":    -1,
				"remain_quota":    0,
				"unlimited_quota": true,
				"group":           "default",
				flag.field:        true,
			}
		}

		for _, test := range []struct {
			name string
			role int
		}{
			{name: "ordinary user field is ignored", role: common.RoleCommonUser},
			{name: "administrator field is ignored", role: common.RoleAdminUser},
		} {
			t.Run(flag.field+"/"+test.name, func(t *testing.T) {
				db := setupTokenControllerTestDB(t)
				ctx, recorder := newAuthenticatedContext(t, http.MethodPost, "/api/token/", baseRequest(), 1)
				ctx.Set("role", test.role)
				AddToken(ctx)
				require.True(t, decodeAPIResponse(t, recorder).Success)
				var token model.Token
				require.NoError(t, db.Where("name = ?", "created-retention").First(&token).Error)
				assert.False(t, flag.value(&token))
			})
		}

		t.Run(flag.field+"/root access token is rejected", func(t *testing.T) {
			db := setupTokenControllerTestDB(t)
			ctx, recorder := newAuthenticatedContext(t, http.MethodPost, "/api/token/", baseRequest(), 1)
			ctx.Set("role", common.RoleRootUser)
			ctx.Set("use_access_token", true)
			AddToken(ctx)
			assert.Equal(t, http.StatusForbidden, recorder.Code)
			var count int64
			require.NoError(t, db.Model(&model.Token{}).Count(&count).Error)
			assert.Zero(t, count)
		})

		t.Run(flag.field+"/root session persists policy", func(t *testing.T) {
			db := setupTokenControllerTestDB(t)
			ctx, recorder := newAuthenticatedContext(t, http.MethodPost, "/api/token/", baseRequest(), 1)
			ctx.Set("role", common.RoleRootUser)
			AddToken(ctx)
			require.True(t, decodeAPIResponse(t, recorder).Success)
			var token model.Token
			require.NoError(t, db.Where("name = ?", "created-retention").First(&token).Error)
			for _, other := range rootTokenFlags {
				assert.Equal(t, other.field == flag.field, other.value(&token), other.field)
			}
		})
	}
}

func TestRootTokenFlagsRequireSessionAndWriteAudit(t *testing.T) {
	for _, flag := range rootTokenFlags {
		t.Run(flag.field, func(t *testing.T) {
			db := setupTokenControllerTestDB(t)
			require.NoError(t, db.AutoMigrate(&model.Log{}, &model.AuditLog{}))
			token := seedToken(t, db, 1, "root-retention", "root-retention-key")

			patCtx, patRecorder := newAuthenticatedContext(t, http.MethodPut, "/api/token/", rootFlagUpdateBody(token, flag.field, true), token.UserId)
			patCtx.Set("role", common.RoleRootUser)
			patCtx.Set("use_access_token", true)
			UpdateToken(patCtx)
			assert.Equal(t, http.StatusForbidden, patRecorder.Code)
			var persisted model.Token
			require.NoError(t, db.First(&persisted, token.Id).Error)
			assert.False(t, flag.value(&persisted))

			sessionCtx, sessionRecorder := newAuthenticatedContext(t, http.MethodPut, "/api/token/", rootFlagUpdateBody(token, flag.field, true), token.UserId)
			sessionCtx.Set("role", common.RoleRootUser)
			sessionCtx.Set("username", "root")
			UpdateToken(sessionCtx)
			sessionResponse := decodeAPIResponse(t, sessionRecorder)
			require.True(t, sessionResponse.Success, sessionResponse.Message)
			require.NoError(t, db.First(&persisted, token.Id).Error)
			for _, other := range rootTokenFlags {
				assert.Equal(t, other.field == flag.field, other.value(&persisted), other.field)
			}
			assert.Contains(t, string(sessionResponse.Data), `"`+flag.field+`":true`)

			var audit model.AuditLog
			require.NoError(t, db.Where("action = ?", flag.audit).Last(&audit).Error)
			assert.Contains(t, audit.Content, "Updated token")
			assert.NotContains(t, audit.Content, token.Key)
			require.NotNil(t, audit.Other.Op)
			assert.Equal(t, flag.audit, audit.Other.Op.Action)
			params, err := common.Marshal(audit.Other.Op.Params)
			require.NoError(t, err)
			if flag.field == "data_masking_enabled" {
				assert.JSONEq(t, fmt.Sprintf(`{"token_id":%d,"from":false,"to":true,"from_mode":"inherit","to_mode":"enabled"}`, token.Id), string(params))
			} else {
				assert.JSONEq(t, fmt.Sprintf(`{"token_id":%d,"from":false,"to":true}`, token.Id), string(params))
			}
			require.NotNil(t, audit.Other.AdminInfo)
			assert.Equal(t, "session", audit.Other.AdminInfo.AuthMethod)

			unchangedCtx, unchangedRecorder := newAuthenticatedContext(t, http.MethodPut, "/api/token/", rootFlagUpdateBody(&persisted, flag.field, true), token.UserId)
			unchangedCtx.Set("role", common.RoleRootUser)
			unchangedCtx.Set("username", "root")
			UpdateToken(unchangedCtx)
			require.True(t, decodeAPIResponse(t, unchangedRecorder).Success)
			var auditCount int64
			require.NoError(t, db.Model(&model.AuditLog{}).Where("action LIKE ?", "token.%_update").Count(&auditCount).Error)
			assert.Equal(t, int64(1), auditCount, "only the changed flag writes an audit entry, once")
		})
	}
}

func TestBatchTokenDataMaskingRequestPolicyAndChannelScopeGuards(t *testing.T) {
	db := setupTokenControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.Log{}, &model.AuditLog{}, &model.Option{}, &model.Channel{}, &model.Ability{}))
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
	})

	// 1. Batch token data masking endpoint: rejects non-root & PAT, updates only data_masking_enabled without clobbering remain_quota, and audits changed tokens.
	tok1 := seedToken(t, db, 1, "batch-1", "batch-key-1")
	tok2 := seedToken(t, db, 2, "batch-2", "batch-key-2")
	require.NoError(t, db.Model(&model.Token{}).Where("id = ?", tok2.Id).Update("data_masking_enabled", true).Error)

	batchBody := map[string]any{"ids": []int{tok1.Id, tok2.Id}, "enabled": true}
	adminCtx, adminRec := newAuthenticatedContext(t, http.MethodPatch, "/api/token/data_masking", batchBody, 1)
	adminCtx.Set("role", common.RoleAdminUser)
	UpdateTokenDataMaskingBatch(adminCtx)
	assert.Equal(t, http.StatusForbidden, adminRec.Code)

	patCtx, patRec := newAuthenticatedContext(t, http.MethodPatch, "/api/token/data_masking", batchBody, 1)
	patCtx.Set("role", common.RoleRootUser)
	patCtx.Set("use_access_token", true)
	UpdateTokenDataMaskingBatch(patCtx)
	assert.Equal(t, http.StatusForbidden, patRec.Code)
	assert.Contains(t, patRec.Body.String(), "AUTH_SESSION_REQUIRED")

	// Simulate concurrent quota consumption on tok1 before batch masking toggle commits.
	require.NoError(t, db.Model(&model.Token{}).Where("id = ?", tok1.Id).Update("remain_quota", 777).Error)
	rootCtx, rootRec := newAuthenticatedContext(t, http.MethodPatch, "/api/token/data_masking", batchBody, 1)
	rootCtx.Set("role", common.RoleRootUser)
	rootCtx.Set("username", "root")
	common.SetContextKey(rootCtx, constant.ContextKeyTokenManagementScope, model.AllUserTokenScope())
	UpdateTokenDataMaskingBatch(rootCtx)
	require.True(t, decodeAPIResponse(t, rootRec).Success)

	var refreshedTok1 model.Token
	require.NoError(t, db.First(&refreshedTok1, tok1.Id).Error)
	assert.True(t, refreshedTok1.DataMaskingEnabled)
	assert.Equal(t, 777, refreshedTok1.RemainQuota, "batch masking update must not clobber concurrent remain_quota")

	var batchAudits []model.AuditLog
	require.NoError(t, db.Where("action = ?", "token.data_masking_update").Find(&batchAudits).Error)
	assert.Len(t, batchAudits, 1, "only tok1 changed from false->true")

	// 2. RequestPolicy & UpdateOption: PAT rejected on data_masking_setting.*, root session succeeds and writes option.request_policy_update audit.
	polPatCtx, polPatRec := newAuthenticatedContext(t, http.MethodPatch, "/api/option/request_policy", map[string]any{"options": map[string]string{"data_masking_setting.mode": "detect"}}, 1)
	polPatCtx.Set("role", common.RoleRootUser)
	polPatCtx.Set("use_access_token", true)
	UpdateRequestPolicy(polPatCtx)
	assert.Equal(t, http.StatusForbidden, polPatRec.Code)
	assert.Contains(t, polPatRec.Body.String(), "AUTH_SESSION_REQUIRED")

	optPatCtx, optPatRec := newAuthenticatedContext(t, http.MethodPut, "/api/option/", map[string]any{"key": "data_masking_setting.mode", "value": "detect"}, 1)
	optPatCtx.Set("role", common.RoleRootUser)
	optPatCtx.Set("use_access_token", true)
	UpdateOption(optPatCtx)
	assert.Equal(t, http.StatusForbidden, optPatRec.Code)
	assert.Contains(t, optPatRec.Body.String(), "AUTH_SESSION_REQUIRED")

	polRootCtx, polRootRec := newAuthenticatedContext(t, http.MethodPatch, "/api/option/request_policy", map[string]any{"options": map[string]string{"data_masking_setting.mode": "replace"}}, 1)
	polRootCtx.Set("role", common.RoleRootUser)
	polRootCtx.Set("username", "root")
	UpdateRequestPolicy(polRootCtx)
	assert.Equal(t, http.StatusOK, polRootRec.Code)
	var policyAudit model.AuditLog
	require.NoError(t, db.Where("action = ?", "option.request_policy_update").Last(&policyAudit).Error)
	assert.Contains(t, policyAudit.Content, "data_masking_setting.mode")

	// 3. UpdateChannel: scoped PAT with channel:write only is denied on setting.data_masking_enabled; root session records setting.data_masking_enabled in changed_fields.
	ch := &model.Channel{Name: "sub2api-ext", Type: constant.ChannelTypeOpenAI, Key: "sk-ch", Group: "default", Models: "gpt-4o", Status: common.ChannelStatusEnabled}
	require.NoError(t, db.Create(ch).Error)
	chUpdateBody := map[string]any{
		"id":      ch.Id,
		"name":    "sub2api-ext",
		"type":    ch.Type,
		"group":   "default",
		"models":  "gpt-4o",
		"setting": `{"data_masking_enabled":true}`,
	}

	chPatCtx, chPatRec := newAuthenticatedContext(t, http.MethodPut, "/api/channel/", chUpdateBody, 1)
	chPatCtx.Set("role", common.RoleRootUser)
	chPatCtx.Set("use_access_token", true)
	chPatCtx.Set("access_token_legacy", false)
	chPatCtx.Set("access_token_scopes", []string{"channel:write"})
	UpdateChannel(chPatCtx)
	assert.Equal(t, http.StatusForbidden, chPatRec.Code)
	assert.Contains(t, chPatRec.Body.String(), "ACCESS_TOKEN_SCOPE_DENIED")

	chRootCtx, chRootRec := newAuthenticatedContext(t, http.MethodPut, "/api/channel/", chUpdateBody, 1)
	chRootCtx.Set("role", common.RoleRootUser)
	chRootCtx.Set("username", "root")
	UpdateChannel(chRootCtx)
	assert.Equal(t, http.StatusOK, chRootRec.Code)
	var chAudit model.AuditLog
	require.NoError(t, db.Where("action = ?", "channel.update").Last(&chAudit).Error)
	auditJSON, err := common.Marshal(chAudit.Other)
	require.NoError(t, err)
	assert.Contains(t, string(auditJSON), "setting.data_masking_enabled")
}

func TestTokenAndChannelThreeStatePoliciesAuditOutboxAndNoClobber(t *testing.T) {
	db := setupTokenControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.Log{}, &model.AuditLog{}, &model.Option{}, &model.Channel{}, &model.Ability{}))

	// 0. Cutover safety default: explicit exemption write paths are disabled by
	// default during mixed-version rollouts (DATA_MASKING_EXPLICIT_EXEMPTION_ENABLED=false).
	assert.False(t, common.IsDataMaskingExplicitExemptionEnabled())
	tok := seedToken(t, db, 1, "tri-state-tok", "tri-state-secret-key")
	{
		ctx, rec := newAuthenticatedContext(t, http.MethodPut, "/api/token/", map[string]any{
			"id": tok.Id, "name": tok.Name, "data_masking_mode": "exempt",
		}, tok.UserId)
		ctx.Set("role", common.RoleRootUser)
		ctx.Set("username", "root")
		UpdateToken(ctx)
		assert.Equal(t, http.StatusForbidden, rec.Code, "exempt grant must be blocked by default until cutover flag is enabled")
	}
	prevExplicitFlag := common.IsDataMaskingExplicitExemptionEnabled()
	common.SetDataMaskingExplicitExemptionEnabled(true)
	t.Cleanup(func() { common.SetDataMaskingExplicitExemptionEnabled(prevExplicitFlag) })

	// 1. Conflict validation & legacy false -> inherit (zero silent exempt).
	for _, tc := range []struct {
		name string
		body map[string]any
		code int
	}{
		{name: "exempt + true conflict", body: map[string]any{"id": tok.Id, "name": tok.Name, "data_masking_mode": "exempt", "data_masking_enabled": true}, code: http.StatusBadRequest},
		{name: "inherit + true conflict", body: map[string]any{"id": tok.Id, "name": tok.Name, "data_masking_mode": "inherit", "data_masking_enabled": true}, code: http.StatusBadRequest},
		{name: "enabled + false conflict", body: map[string]any{"id": tok.Id, "name": tok.Name, "data_masking_mode": "enabled", "data_masking_enabled": false}, code: http.StatusBadRequest},
		{name: "invalid enum", body: map[string]any{"id": tok.Id, "name": tok.Name, "data_masking_mode": "bypass_all"}, code: http.StatusBadRequest},
		{name: "exempt + false compatible projection", body: map[string]any{"id": tok.Id, "name": tok.Name, "data_masking_mode": "exempt", "data_masking_enabled": false}, code: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, rec := newAuthenticatedContext(t, http.MethodPut, "/api/token/", tc.body, tok.UserId)
			ctx.Set("role", common.RoleRootUser)
			ctx.Set("username", "root")
			UpdateToken(ctx)
			assert.Equal(t, tc.code, rec.Code)
		})
	}
	var persisted model.Token
	require.NoError(t, db.First(&persisted, tok.Id).Error)
	assert.Equal(t, model.TokenDataMaskingModeExempt, persisted.EffectiveDataMaskingMode())
	assert.False(t, persisted.DataMaskingEnabled)

	// Non-root response strictly omits data_masking_mode and data_masking_enabled.
	userGetCtx, userGetRec := newAuthenticatedContext(t, http.MethodGet, "/api/token/"+stringInt(tok.Id), nil, tok.UserId)
	userGetCtx.Params = append(userGetCtx.Params, gin.Param{Key: "id", Value: stringInt(tok.Id)})
	userGetCtx.Set("role", common.RoleCommonUser)
	GetToken(userGetCtx)
	assert.NotContains(t, userGetRec.Body.String(), "data_masking_mode")
	assert.NotContains(t, userGetRec.Body.String(), "data_masking_enabled")

	// 2. Ordinary edit omitting policy fields MUST NOT clobber concurrent root revocation (exempt -> inherit).
	staleSnapshot := persisted // still has DataMaskingMode == "exempt"
	revokeCtx, revokeRec := newAuthenticatedContext(t, http.MethodPut, "/api/token/", map[string]any{
		"id": tok.Id, "name": tok.Name, "data_masking_mode": "inherit",
	}, tok.UserId)
	revokeCtx.Set("role", common.RoleRootUser)
	revokeCtx.Set("username", "root")
	UpdateToken(revokeCtx)
	require.Equal(t, http.StatusOK, revokeRec.Code)

	staleSnapshot.Name = "renamed-without-policy"
	require.NoError(t, staleSnapshot.Update())
	require.NoError(t, db.First(&persisted, tok.Id).Error)
	assert.Equal(t, "renamed-without-policy", persisted.Name)
	assert.Equal(t, model.TokenDataMaskingModeInherit, persisted.EffectiveDataMaskingMode(), "ordinary Update must never overwrite concurrent policy revocation")

	// 3. Batch PATCH /api/token/data_masking distinguishes exempt <-> inherit (both project false).
	batchExemptCtx, batchExemptRec := newAuthenticatedContext(t, http.MethodPatch, "/api/token/data_masking", map[string]any{
		"ids": []int{tok.Id}, "mode": "exempt",
	}, 1)
	batchExemptCtx.Set("role", common.RoleRootUser)
	batchExemptCtx.Set("username", "root")
	common.SetContextKey(batchExemptCtx, constant.ContextKeyTokenManagementScope, model.AllUserTokenScope())
	UpdateTokenDataMaskingBatch(batchExemptCtx)
	require.Equal(t, http.StatusOK, batchExemptRec.Code)
	require.NoError(t, db.First(&persisted, tok.Id).Error)
	assert.Equal(t, model.TokenDataMaskingModeExempt, persisted.EffectiveDataMaskingMode())

	// Legacy enabled=false maps to inherit, never exempt.
	batchInheritCtx, batchInheritRec := newAuthenticatedContext(t, http.MethodPatch, "/api/token/data_masking", map[string]any{
		"ids": []int{tok.Id}, "enabled": false,
	}, 1)
	batchInheritCtx.Set("role", common.RoleRootUser)
	batchInheritCtx.Set("username", "root")
	common.SetContextKey(batchInheritCtx, constant.ContextKeyTokenManagementScope, model.AllUserTokenScope())
	UpdateTokenDataMaskingBatch(batchInheritCtx)
	require.Equal(t, http.StatusOK, batchInheritRec.Code)
	require.NoError(t, db.First(&persisted, tok.Id).Error)
	assert.Equal(t, model.TokenDataMaskingModeInherit, persisted.EffectiveDataMaskingMode())

	// 4. Channel 3-state batch & single policy + LOG_DB outage durable outbox + idempotent replay.
	ch := &model.Channel{Name: "domestic-ch", Type: constant.ChannelTypeOpenAI, Key: "sk-domestic-secret", Group: "default", Models: "gpt-4o", Status: common.ChannelStatusEnabled}
	require.NoError(t, db.Create(ch).Error)

	// PAT cannot invoke batch channel policy update.
	chPatCtx, chPatRec := newAuthenticatedContext(t, http.MethodPatch, "/api/channel/data_masking", map[string]any{
		"ids": []int{ch.Id}, "policy": "trusted_plaintext",
	}, 1)
	chPatCtx.Set("role", common.RoleRootUser)
	chPatCtx.Set("use_access_token", true)
	UpdateChannelDataMaskingBatch(chPatCtx)
	assert.Equal(t, http.StatusForbidden, chPatRec.Code)
	assert.Contains(t, chPatRec.Body.String(), "AUTH_SESSION_REQUIRED")

	chRootCtx, chRootRec := newAuthenticatedContext(t, http.MethodPatch, "/api/channel/data_masking", map[string]any{
		"ids": []int{ch.Id}, "policy": "trusted_plaintext",
	}, 1)
	chRootCtx.Set("role", common.RoleRootUser)
	chRootCtx.Set("username", "root")
	UpdateChannelDataMaskingBatch(chRootCtx)
	require.Equal(t, http.StatusOK, chRootRec.Code)

	var chAudits []model.AuditLog
	require.NoError(t, db.Where("category = ? AND action = ? AND content LIKE ?", model.AuditCategorySecurity, "channel.data_masking_policy_update", fmt.Sprintf("%%channel %d %%", ch.Id)).Find(&chAudits).Error)
	require.Len(t, chAudits, 1, "synchronous security audit must persist in audit_logs")
	otherJSON, _ := common.Marshal(chAudits[0].Other)
	assert.Contains(t, string(otherJSON), `"from_mode":"unset"`)
	assert.Contains(t, string(otherJSON), `"to_mode":"trusted_plaintext"`)
	assert.NotContains(t, string(otherJSON), "sk-domestic-secret")

	// 5. Rollout switch DATA_MASKING_EXPLICIT_EXEMPTION_ENABLED=false blocks new exempt/trusted_plaintext writes
	// while still allowing revocation (trusted_plaintext -> required).
	common.SetDataMaskingExplicitExemptionEnabled(false)
	t.Cleanup(func() { common.SetDataMaskingExplicitExemptionEnabled(true) })

	blockedTokCtx, blockedTokRec := newAuthenticatedContext(t, http.MethodPatch, "/api/token/data_masking", map[string]any{
		"ids": []int{tok.Id}, "mode": "exempt",
	}, 1)
	blockedTokCtx.Set("role", common.RoleRootUser)
	common.SetContextKey(blockedTokCtx, constant.ContextKeyTokenManagementScope, model.AllUserTokenScope())
	UpdateTokenDataMaskingBatch(blockedTokCtx)
	assert.Equal(t, http.StatusForbidden, blockedTokRec.Code)

	revokeChCtx, revokeChRec := newAuthenticatedContext(t, http.MethodPatch, "/api/channel/data_masking", map[string]any{
		"ids": []int{ch.Id}, "policy": "required",
	}, 1)
	revokeChCtx.Set("role", common.RoleRootUser)
	revokeChCtx.Set("username", "root")
	UpdateChannelDataMaskingBatch(revokeChCtx)
	assert.Equal(t, http.StatusOK, revokeChRec.Code)
}

func TestChannelCopyMultiKeyAtomicInsertDBProofAndCorruptSettingFailClosed(t *testing.T) {
	db := setupTokenControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.Log{}, &model.AuditLog{}, &model.Option{}, &model.Channel{}, &model.Ability{}, &model.ChannelGroup{}, &model.ServiceGroup{}, &model.UserSubscription{}))

	prevFlag := common.IsDataMaskingExplicitExemptionEnabled()
	common.SetDataMaskingExplicitExemptionEnabled(true)
	t.Cleanup(func() { common.SetDataMaskingExplicitExemptionEnabled(prevFlag) })

	prevMem := common.MemoryCacheEnabled
	common.MemoryCacheEnabled = true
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
		common.MemoryCacheEnabled = prevMem
	})
	require.NoError(t, model.UpdateRequestPolicyOptions(map[string]string{
		"data_masking_setting.mode":               operation_setting.DataMaskingModeReplace,
		"data_masking_setting.all_tokens":         "true",
		"data_masking_setting.categories":         `["email","phone"]`,
		"data_masking_setting.replace_categories": `["email","phone"]`,
	}))

	// 1. P1-7a: CopyChannel on a trusted_plaintext channel ALWAYS creates clone with unset (never inherits plaintext auth).
	src := &model.Channel{
		Name:   "src-trusted",
		Type:   constant.ChannelTypeOpenAI,
		Key:    "sk-src-1\nsk-src-2",
		Group:  "g-copy",
		Models: "gpt-copy",
		Status: common.ChannelStatusEnabled,
		ChannelInfo: model.ChannelInfo{
			IsMultiKey:   true,
			MultiKeySize: 2,
		},
	}
	src.SetSetting(dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyTrustedPlaintext, Proxy: "http://proxy.internal:8080"})
	require.NoError(t, src.Insert())

	copyCtx, copyRec := newAuthenticatedContext(t, http.MethodPost, "/api/channel/copy/"+stringInt(src.Id), nil, 1)
	copyCtx.Params = append(copyCtx.Params, gin.Param{Key: "id", Value: stringInt(src.Id)})
	copyCtx.Set("role", common.RoleAdminUser)
	CopyChannel(copyCtx)
	require.Equal(t, http.StatusOK, copyRec.Code)
	var copyResp struct {
		Success bool `json:"success"`
		Data    struct {
			ID int `json:"id"`
		} `json:"data"`
	}
	require.NoError(t, common.Unmarshal(copyRec.Body.Bytes(), &copyResp))
	require.True(t, copyResp.Success)
	require.Greater(t, copyResp.Data.ID, 0)

	cloned, err := model.GetChannelById(copyResp.Data.ID, false)
	require.NoError(t, err)
	clonedPolicy, err := cloned.EffectiveDataMaskingPolicy()
	require.NoError(t, err)
	assert.Equal(t, dto.ChannelDataMaskingPolicyUnset, clonedPolicy, "copied channel MUST reset data_masking_policy to unset")
	clonedSetting, err := cloned.ParseSetting()
	require.NoError(t, err)
	assert.Equal(t, "http://proxy.internal:8080", clonedSetting.Proxy, "other settings must still be preserved")

	// 2. P1-7b: Multi-key ordinary maintenance MUST NOT overwrite concurrent root revocation.
	staleLoaded, err := model.GetChannelById(src.Id, true)
	require.NoError(t, err)
	// Root revokes src from trusted_plaintext -> required in DB.
	revCtx, revRec := newAuthenticatedContext(t, http.MethodPatch, "/api/channel/data_masking", map[string]any{
		"ids": []int{src.Id}, "policy": "required",
	}, 1)
	revCtx.Set("role", common.RoleRootUser)
	revCtx.Set("username", "root")
	UpdateChannelDataMaskingBatch(revCtx)
	require.Equal(t, http.StatusOK, revRec.Code)

	// Stale multi-key maintenance executes UpdateMultiKeyFields on old snapshot (which still had trusted_plaintext in memory).
	staleLoaded.ChannelInfo.MultiKeyStatusList = map[int]int{0: 2}
	require.NoError(t, staleLoaded.UpdateMultiKeyFields())
	reloaded, err := model.GetChannelById(src.Id, false)
	require.NoError(t, err)
	reloadedPolicy, err := reloaded.EffectiveDataMaskingPolicy()
	require.NoError(t, err)
	assert.Equal(t, dto.ChannelDataMaskingPolicyRequired, reloadedPolicy, "multi-key update MUST NOT clobber concurrent root revocation")

	// 3. AddChannel atomic transaction with synchronous security audit (rollback on audit_logs write error).
	cbName := "test:fail_security_audit_insert"
	require.NoError(t, db.Callback().Create().Before("gorm:create").Register(cbName, func(tx *gorm.DB) {
		if tx.Statement != nil && tx.Statement.Table == "audit_logs" {
			_ = tx.AddError(errors.New("simulated audit log write failure"))
		}
	}))
	addBody := map[string]any{
		"mode": "batch",
		"channel": map[string]any{
			"name":    "atomic-trusted",
			"type":    constant.ChannelTypeOpenAI,
			"key":     "sk-atomic-1\nsk-atomic-2",
			"group":   "g-atomic",
			"models":  "gpt-atomic",
			"setting": `{"data_masking_policy":"trusted_plaintext"}`,
		},
	}
	failCtx, failRec := newAuthenticatedContext(t, http.MethodPost, "/api/channel/", addBody, 1)
	failCtx.Set("role", common.RoleRootUser)
	failCtx.Set("username", "root")
	AddChannel(failCtx)
	assert.Contains(t, failRec.Body.String(), `"success":false`)
	var atomicChCount, atomicAbCount int64
	require.NoError(t, db.Model(&model.Channel{}).Where("name LIKE ?", "atomic-trusted%").Count(&atomicChCount).Error)
	require.NoError(t, db.Model(&model.Ability{}).Where("model = ?", "gpt-atomic").Count(&atomicAbCount).Error)
	assert.Zero(t, atomicChCount, "channels must roll back when synchronous audit write fails")
	assert.Zero(t, atomicAbCount, "abilities must roll back when synchronous audit write fails")
	require.NoError(t, db.Callback().Create().Remove(cbName))

	okAddCtx, okAddRec := newAuthenticatedContext(t, http.MethodPost, "/api/channel/", addBody, 1)
	okAddCtx.Set("role", common.RoleRootUser)
	okAddCtx.Set("username", "root")
	AddChannel(okAddCtx)
	require.Equal(t, http.StatusOK, okAddRec.Code)
	assert.Contains(t, okAddRec.Body.String(), `"success":true`)

	var insertedChannels []model.Channel
	require.NoError(t, db.Where("name LIKE ?", "atomic-trusted%").Order("id ASC").Find(&insertedChannels).Error)
	require.Len(t, insertedChannels, 2)
	for _, ic := range insertedChannels {
		var auditCnt int64
		require.NoError(t, db.Model(&model.AuditLog{}).Where("category = ? AND content LIKE ?", model.AuditCategorySecurity, fmt.Sprintf("%%channel %d %%", ic.Id)).Count(&auditCnt).Error)
		assert.EqualValues(t, 1, auditCnt, "each created channel ID must have its own synchronous audit record")
	}

	// 4. P1-9: Stale channel_cache missing newly inserted DB protected channel -> Branch B (NOT A);
	// DB-corrupted token while cache says enabled -> DecisionProtected (NEVER Branch A);
	// Mid-request global mode flip -> blocked.
	chTrusted := &model.Channel{Name: "pool-t", Type: constant.ChannelTypeOpenAI, Key: "sk-pt", Group: "g-stale", Models: "gpt-stale", Status: common.ChannelStatusEnabled}
	chTrusted.SetSetting(dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyTrustedPlaintext})
	require.NoError(t, chTrusted.Insert())
	model.InitChannelCache() // cache ONLY knows chTrusted!

	// Insert a protected channel directly into primary DB WITHOUT refreshing channel_cache.
	chNewProt := &model.Channel{Name: "pool-p", Type: constant.ChannelTypeOpenAI, Key: "sk-pp", Group: "g-stale", Models: "gpt-stale", Status: common.ChannelStatusEnabled}
	chNewProt.SetSetting(dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyRequired, DataMaskingEnabled: true})
	require.NoError(t, chNewProt.Insert())

	tokOk := seedToken(t, db, 1, "tok-stale", "sk-tok-stale")
	cStale, _ := gin.CreateTestContext(httptest.NewRecorder())
	cStale.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	common.SetContextKey(cStale, constant.ContextKeyTokenId, tokOk.Id)
	common.SetContextKey(cStale, constant.ContextKeyDataMaskingMode, model.TokenDataMaskingModeInherit)
	common.SetContextKey(cStale, constant.ContextKeyUsingGroup, "g-stale")
	decStale, lockErr := service.ResolveAndLockDataMaskingDecision(cStale, "gpt-stale", "g-stale", "/v1/chat/completions")
	require.Nil(t, lockErr)
	assert.Equal(t, service.DataMaskingDecisionProtected, decStale.Mode, "stale cache missing new DB protected channel MUST NOT enter Branch A")

	// DB-corrupted token while cached context says enabled -> MUST NOT enter Branch A even on pure trusted_plaintext pool.
	chPure := &model.Channel{Name: "pool-pure", Type: constant.ChannelTypeOpenAI, Key: "sk-pure", Group: "g-pure", Models: "gpt-pure", Status: common.ChannelStatusEnabled}
	chPure.SetSetting(dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyTrustedPlaintext})
	require.NoError(t, chPure.Insert())
	tokCorrupt := seedToken(t, db, 1, "tok-corrupt", "sk-tok-corrupt")
	require.NoError(t, db.Model(&model.Token{}).Where("id = ?", tokCorrupt.Id).Update("data_masking_mode", "corrupted_bogus").Error)

	cCorruptTok, _ := gin.CreateTestContext(httptest.NewRecorder())
	cCorruptTok.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	common.SetContextKey(cCorruptTok, constant.ContextKeyTokenId, tokCorrupt.Id)
	common.SetContextKey(cCorruptTok, constant.ContextKeyDataMaskingMode, model.TokenDataMaskingModeEnabled) // stale cache says enabled!
	common.SetContextKey(cCorruptTok, constant.ContextKeyUsingGroup, "g-pure")
	decCorruptTok, lockErr := service.ResolveAndLockDataMaskingDecision(cCorruptTok, "gpt-pure", "g-pure", "/v1/chat/completions")
	require.Nil(t, lockErr)
	assert.Equal(t, service.DataMaskingDecisionProtected, decCorruptTok.Mode, "DB-corrupted token MUST force DecisionProtected even if cache says enabled")

	// Mid-request global mode flip replace -> off after locking DecisionProtected MUST block pre-send invariant.
	require.NoError(t, model.UpdateRequestPolicyOptions(map[string]string{
		"data_masking_setting.mode": operation_setting.DataMaskingModeOff,
	}))
	driftErr := service.VerifyPreSendDataMaskingInvariant(cStale, chNewProt.Id, nil, []byte(`{"model":"gpt-stale"}`), nil)
	require.NotNil(t, driftErr)
	assert.Equal(t, http.StatusServiceUnavailable, driftErr.StatusCode)
	require.NoError(t, model.UpdateRequestPolicyOptions(map[string]string{
		"data_masking_setting.mode": operation_setting.DataMaskingModeReplace,
	}))

	// 5. R2-7 & P1-10: Corrupt channel JSON in candidate proof (even alongside a healthy
	// protected channel!), filter evaluation, and channel selection MUST fail closed with 503
	// WITHOUT mutating or clearing primary DB setting!
	brokenJSON := "{broken-channel-json"
	chBroken := &model.Channel{Name: "ch-broken", Type: constant.ChannelTypeOpenAI, Key: "sk-broken", Group: "g-broken", Models: "gpt-broken", Status: common.ChannelStatusEnabled}
	require.NoError(t, chBroken.Insert())
	require.NoError(t, db.Model(&model.Channel{}).Where("id = ?", chBroken.Id).Update("setting", brokenJSON).Error)

	// Add a healthy required channel in the SAME pool: authoritative proof failure MUST STILL
	// immediately fail closed with 503 (0 dials/sends) instead of falling through to Branch B.
	reqSettingStr := `{"data_masking_policy":"required","data_masking_enabled":true}`
	chHealthySibling := &model.Channel{Name: "ch-healthy-sibling", Type: constant.ChannelTypeOpenAI, Key: "sk-ok", Group: "g-broken", Models: "gpt-broken", Status: common.ChannelStatusEnabled, Setting: &reqSettingStr}
	require.NoError(t, chHealthySibling.Insert())

	loadedBroken, err := model.GetChannelById(chBroken.Id, false)
	require.NoError(t, err)
	okFilter, _ := model.ChannelSatisfiesFilters(loadedBroken, "gpt-broken", []appdto.ChannelFilter{{Kind: appdto.FilterResponsesWebSocket}})
	assert.False(t, okFilter)

	cBrokenProof, _ := gin.CreateTestContext(httptest.NewRecorder())
	cBrokenProof.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(nil))
	common.SetContextKey(cBrokenProof, constant.ContextKeyTokenId, tokOk.Id)
	common.SetContextKey(cBrokenProof, constant.ContextKeyDataMaskingMode, model.TokenDataMaskingModeInherit)
	common.SetContextKey(cBrokenProof, constant.ContextKeyUsingGroup, "g-broken")
	decBroken, lockErr := service.ResolveAndLockDataMaskingDecision(cBrokenProof, "gpt-broken", "g-broken", "/v1/chat/completions")
	require.NotNil(t, lockErr, "corrupt channel JSON in candidate pool MUST return 503 immediately")
	assert.Equal(t, http.StatusServiceUnavailable, lockErr.StatusCode)
	assert.Nil(t, decBroken)

	// Missing candidate channel row referenced by an enabled ability MUST also fail closed with 503.
	require.NoError(t, db.Create(&model.Ability{Group: "g-missing-ch", Model: "gpt-missing", ChannelId: 999999, Enabled: true}).Error)
	cMissingProof, _ := gin.CreateTestContext(httptest.NewRecorder())
	cMissingProof.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(nil))
	common.SetContextKey(cMissingProof, constant.ContextKeyTokenId, tokOk.Id)
	common.SetContextKey(cMissingProof, constant.ContextKeyDataMaskingMode, model.TokenDataMaskingModeInherit)
	common.SetContextKey(cMissingProof, constant.ContextKeyUsingGroup, "g-missing-ch")
	_, missingErr := service.ResolveAndLockDataMaskingDecision(cMissingProof, "gpt-missing", "g-missing-ch", "/v1/chat/completions")
	require.NotNil(t, missingErr)
	assert.Equal(t, http.StatusServiceUnavailable, missingErr.StatusCode)

	// Healthy mixed pool (required + trusted_plaintext) MUST succeed and lock Branch B (Protected).
	trustSettingStr := `{"data_masking_policy":"trusted_plaintext","data_masking_enabled":false}`
	chMixProt := &model.Channel{Name: "ch-mix-prot", Type: constant.ChannelTypeOpenAI, Key: "sk-mp", Group: "g-mix-ok", Models: "gpt-mix", Status: common.ChannelStatusEnabled, Setting: &reqSettingStr}
	chMixTrust := &model.Channel{Name: "ch-mix-trust", Type: constant.ChannelTypeOpenAI, Key: "sk-mt", Group: "g-mix-ok", Models: "gpt-mix", Status: common.ChannelStatusEnabled, Setting: &trustSettingStr}
	require.NoError(t, chMixProt.Insert())
	require.NoError(t, chMixTrust.Insert())
	cMixProof, _ := gin.CreateTestContext(httptest.NewRecorder())
	cMixProof.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(nil))
	common.SetContextKey(cMixProof, constant.ContextKeyTokenId, tokOk.Id)
	common.SetContextKey(cMixProof, constant.ContextKeyDataMaskingMode, model.TokenDataMaskingModeInherit)
	common.SetContextKey(cMixProof, constant.ContextKeyUsingGroup, "g-mix-ok")
	decMix, mixErr := service.ResolveAndLockDataMaskingDecision(cMixProof, "gpt-mix", "g-mix-ok", "/v1/chat/completions")
	require.Nil(t, mixErr, "healthy mixed pool must proceed to protected Branch B")
	assert.Equal(t, service.DataMaskingDecisionProtected, decMix.Mode)

	selErr := middleware.SetupContextForSelectedChannel(cBrokenProof, loadedBroken, "gpt-broken")
	require.NotNil(t, selErr)
	assert.Equal(t, http.StatusServiceUnavailable, selErr.StatusCode)

	var afterSetting string
	require.NoError(t, db.Model(&model.Channel{}).Select("setting").Where("id = ?", chBroken.Id).Scan(&afterSetting).Error)
	assert.Equal(t, brokenJSON, afterSetting, "corrupt channel setting MUST remain untouched in primary DB")

	// 6. R2-1: AddChannel single & batch authorization, mixed-case key normalization, and invalid JSON 0-row guarantee!
	callAddChannel := func(role int, usePAT bool, mode string, keyStr string, settingJSON string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		cAdd, _ := gin.CreateTestContext(w)
		payloadMap := map[string]any{
			"mode": mode,
			"channel": map[string]any{
				"name":    "ch-add-r2",
				"type":    constant.ChannelTypeOpenAI,
				"key":     keyStr,
				"group":   "g-add-r2",
				"models":  "gpt-add-r2",
				"setting": settingJSON,
			},
		}
		raw, _ := common.Marshal(payloadMap)
		cAdd.Request = httptest.NewRequest(http.MethodPost, "/api/channel/", bytes.NewReader(raw))
		cAdd.Request.Header.Set("Content-Type", "application/json")
		cAdd.Set("id", 1)
		cAdd.Set("role", role)
		cAdd.Set("use_access_token", usePAT)
		AddChannel(cAdd)
		return w
	}

	// Feature flag OFF -> mixed-case Data_Masking_Policy="trusted_plaintext" rejected (403, 0 rows).
	common.SetDataMaskingExplicitExemptionEnabled(false)
	for _, tc := range []struct {
		name    string
		role    int
		usePAT  bool
		mode    string
		setting string
		want    int
	}{
		{"mixed-case trusted with flag off (single)", common.RoleRootUser, false, "single", `{"Data_Masking_Policy":"trusted_plaintext"}`, http.StatusForbidden},
		{"mixed-case trusted with flag off (batch)", common.RoleRootUser, false, "batch", `{"DATA_MASKING_POLICY":"trusted_plaintext"}`, http.StatusForbidden},
		{"mixed-case trusted non-root", common.RoleAdminUser, false, "single", `{"Data_Masking_Policy":"trusted_plaintext"}`, http.StatusForbidden},
		{"mixed-case trusted root PAT", common.RoleRootUser, true, "single", `{"Data_Masking_Policy":"trusted_plaintext"}`, http.StatusForbidden},
		{"duplicate case-variant policy keys", common.RoleRootUser, false, "single", `{"data_masking_policy":"unset","DATA_MASKING_POLICY":"trusted_plaintext"}`, http.StatusBadRequest},
		{"invalid setting JSON writes 0 rows", common.RoleRootUser, false, "single", `{broken-json`, http.StatusBadRequest},
	} {
		var beforeCnt int64
		require.NoError(t, db.Model(&model.Channel{}).Count(&beforeCnt).Error)
		wAdd := callAddChannel(tc.role, tc.usePAT, tc.mode, "sk-add-1\nsk-add-2", tc.setting)
		assert.Equal(t, tc.want, wAdd.Code, tc.name)
		var afterCnt int64
		require.NoError(t, db.Model(&model.Channel{}).Count(&afterCnt).Error)
		assert.Equal(t, beforeCnt, afterCnt, "%s must create ZERO rows", tc.name)
	}

	// Feature flag ON + root browser session -> batch create with mixed-case key normalizes canonically & writes atomic outbox per channel.
	common.SetDataMaskingExplicitExemptionEnabled(true)
	wAddOK := callAddChannel(common.RoleRootUser, false, "batch", "sk-batch-ok-1\nsk-batch-ok-2", `{"Data_Masking_Policy":"trusted_plaintext"}`)
	require.Equal(t, http.StatusOK, wAddOK.Code, wAddOK.Body.String())
	var createdBatch []model.Channel
	require.NoError(t, db.Where("models = ?", "gpt-add-r2").Find(&createdBatch).Error)
	require.Len(t, createdBatch, 2)
	for _, ch := range createdBatch {
		pol, pErr := ch.EffectiveDataMaskingPolicy()
		require.NoError(t, pErr)
		assert.Equal(t, dto.ChannelDataMaskingPolicyTrustedPlaintext, pol)
		assert.Contains(t, *ch.Setting, `"data_masking_policy":"trusted_plaintext"`, "persisted JSON must be canonical")
		var auditCnt int64
		require.NoError(t, db.Model(&model.AuditLog{}).Where("category = ? AND content LIKE ?", model.AuditCategorySecurity, fmt.Sprintf("%%channel %d %%", ch.Id)).Count(&auditCnt).Error)
		assert.EqualValues(t, 1, auditCnt, "every authorized created channel must have synchronous security audit")
	}

	// 7. R2-8: AdvancedCustom channel with corrupt other_settings in InitChannelCache & CacheUpdateChannel
	// MUST NOT clear other_settings or clobber a concurrent root policy revocation!
	prevMemCache := common.MemoryCacheEnabled
	common.MemoryCacheEnabled = true
	t.Cleanup(func() { common.MemoryCacheEnabled = prevMemCache })
	brokenOther := "{broken-other-settings"
	chAdv := &model.Channel{
		Name:          "ch-adv-corrupt",
		Type:          constant.ChannelTypeAdvancedCustom,
		Key:           "sk-adv",
		Group:         "g-adv",
		Models:        "gpt-adv",
		Status:        common.ChannelStatusEnabled,
		Setting:       &trustSettingStr,
		OtherSettings: brokenOther,
	}
	require.NoError(t, chAdv.Insert())
	// Snapshot stale struct BEFORE root revokes trusted_plaintext -> required in DB.
	staleAdv, err := model.GetChannelById(chAdv.Id, false)
	require.NoError(t, err)
	require.NoError(t, db.Model(&model.Channel{}).Where("id = ?", chAdv.Id).Update("setting", reqSettingStr).Error)

	// Both InitChannelCache and CacheUpdateChannel(staleAdv) must NOT Save stale row or mutate other_settings!
	model.InitChannelCache()
	model.CacheUpdateChannel(staleAdv)

	var afterAdv model.Channel
	require.NoError(t, db.First(&afterAdv, chAdv.Id).Error)
	assert.Equal(t, brokenOther, afterAdv.OtherSettings, "corrupt other_settings must stay untouched in DB")
	advPol, advErr := afterAdv.EffectiveDataMaskingPolicy()
	require.NoError(t, advErr)
	assert.Equal(t, dto.ChannelDataMaskingPolicyRequired, advPol, "cache refresh must NOT overwrite concurrent policy revocation")

	// 8. R2-12: Token creation via InsertWithManagementScopeAndAudit enforces user token cap
	// AND serializes against first-time ReplaceGroupManagerScopes via the users row lock!
	origMaxTokens := operation_setting.GetTokenSetting().MaxUserTokens
	operation_setting.GetTokenSetting().MaxUserTokens = 2
	t.Cleanup(func() { operation_setting.GetTokenSetting().MaxUserTokens = origMaxTokens })

	capUser := &model.User{Username: "cap-user", DisplayName: "cap-user", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "aff-cap-user"}
	require.NoError(t, db.Create(capUser).Error)
	userScope := model.TokenScope{UserID: capUser.Id}
	for i := range 2 {
		tk := &model.Token{UserId: capUser.Id, Name: fmt.Sprintf("cap-%d", i), Key: fmt.Sprintf("sk-cap-%d", i), Status: common.TokenStatusEnabled, Group: "default"}
		require.NoError(t, tk.InsertWithManagementScopeAndAudit(userScope, true, model.SecurityAuditContext{}))
	}
	tkOverflow := &model.Token{UserId: capUser.Id, Name: "cap-overflow", Key: "sk-cap-over", Status: common.TokenStatusEnabled, Group: "default"}
	overflowErr := tkOverflow.InsertWithManagementScopeAndAudit(userScope, true, model.SecurityAuditContext{})
	require.Error(t, overflowErr, "ordinary user exceeding MaxUserTokens must be rejected")

	// Concurrency: InsertWithManagementScopeAndAudit vs first-time ReplaceGroupManagerScopes on same user
	// MUST NOT both succeed!
	raceUser := &model.User{Username: "race-tok-mgr", DisplayName: "race-tok-mgr", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "aff-race-tok-mgr"}
	require.NoError(t, db.Create(raceUser).Error)
	var raceWG sync.WaitGroup
	var tokErr, scopeErr error
	raceWG.Add(2)
	go func() {
		defer raceWG.Done()
		tk := &model.Token{UserId: raceUser.Id, Name: "race-tk", Key: "sk-race-tk", Status: common.TokenStatusEnabled, Group: "default"}
		tokErr = tk.InsertWithManagementScopeAndAudit(model.TokenScope{UserID: raceUser.Id}, true, model.SecurityAuditContext{})
	}()
	go func() {
		defer raceWG.Done()
		_, scopeErr = model.ReplaceGroupManagerScopes(raceUser.Id, []string{"default"})
	}()
	raceWG.Wait()
	assert.False(t, tokErr == nil && scopeErr == nil, "concurrent token creation and first-time manager assignment MUST NOT both succeed")
	var finalTokCnt, finalScopeCnt int64
	require.NoError(t, db.Model(&model.Token{}).Where("user_id = ?", raceUser.Id).Count(&finalTokCnt).Error)
	require.NoError(t, db.Model(&model.GroupManagerScope{}).Where("user_id = ?", raceUser.Id).Count(&finalScopeCnt).Error)
	assert.False(t, finalTokCnt > 0 && finalScopeCnt > 0, "user must never end up with BOTH an API token and a manager scope")

	// 9. R3-#1: Stale root edit after concurrent revocation MUST NOT re-grant trusted_plaintext
	// while DATA_MASKING_EXPLICIT_EXEMPTION_ENABLED=false, and MUST produce 0 re-grant audit events!
	common.SetDataMaskingExplicitExemptionEnabled(true)
	chStaleTrust := &model.Channel{
		Name: "ch-stale-revoke", Type: constant.ChannelTypeOpenAI, Key: "sk-sr",
		Group: "g-sr", Models: "gpt-sr", Status: common.ChannelStatusEnabled,
		Setting: &trustSettingStr,
	}
	require.NoError(t, chStaleTrust.Insert())
	// Turn cutover flag OFF, revoke trusted_plaintext -> required in DB, then submit a stale
	// root edit carrying the old setting={"data_masking_policy":"trusted_plaintext"}.
	common.SetDataMaskingExplicitExemptionEnabled(false)
	require.NoError(t, db.Model(&model.Channel{}).Where("id = ?", chStaleTrust.Id).Update("setting", reqSettingStr).Error)

	staleUpdatePayload, _ := common.Marshal(map[string]any{
		"id":      chStaleTrust.Id,
		"name":    "ch-stale-revoke-renamed",
		"type":    constant.ChannelTypeOpenAI,
		"group":   "g-sr",
		"models":  "gpt-sr",
		"setting": trustSettingStr,
	})
	wStale := httptest.NewRecorder()
	cStaleUpd, _ := gin.CreateTestContext(wStale)
	cStaleUpd.Request = httptest.NewRequest(http.MethodPut, "/api/channel/", bytes.NewReader(staleUpdatePayload))
	cStaleUpd.Request.Header.Set("Content-Type", "application/json")
	cStaleUpd.Set("id", 1)
	cStaleUpd.Set("role", common.RoleRootUser)
	cStaleUpd.Set("use_access_token", false)
	UpdateChannel(cStaleUpd)
	assert.Equal(t, http.StatusForbidden, wStale.Code, "stale root edit cannot re-grant trusted_plaintext when flag is off")

	// Also verify direct model.UpdateWithDataMaskingPolicy inside-lock guard (simulating pre-lock snapshot race)!
	staleModelCh := *chStaleTrust
	staleModelCh.Setting = &trustSettingStr
	_, _, lockGuardErr := staleModelCh.UpdateWithDataMaskingPolicy(true, dto.ChannelDataMaskingPolicyTrustedPlaintext, model.SecurityAuditContext{ActorUserId: 1, ActorRole: common.RoleRootUser})
	assert.ErrorIs(t, lockGuardErr, model.ErrDataMaskingExplicitExemptionDisabled, "in-lock guard must reject re-grant after concurrent revocation")

	var reloadedStaleCh model.Channel
	require.NoError(t, db.First(&reloadedStaleCh, chStaleTrust.Id).Error)
	stalePol, spErr := reloadedStaleCh.EffectiveDataMaskingPolicy()
	require.NoError(t, spErr)
	assert.Equal(t, dto.ChannelDataMaskingPolicyRequired, stalePol, "revocation must remain effective in DB")
	var regrantAuditCnt int64
	require.NoError(t, db.Model(&model.AuditLog{}).
		Where("category = ? AND content LIKE ?", model.AuditCategorySecurity, fmt.Sprintf("%%channel %d %%to trusted_plaintext", chStaleTrust.Id)).
		Count(&regrantAuditCnt).Error)
	assert.Zero(t, regrantAuditCnt, "rejected stale edit must produce 0 re-grant audit events")

	// 10. R3-#7: Winning Pin MUST read & validate primary-DB other_settings even when warm cache looks healthy!
	chPinBadOther := &model.Channel{
		Name: "ch-pin-bad-other", Type: constant.ChannelTypeOpenAI, Key: "sk-pbo",
		Group: "g-pin-other", Models: "gpt-pbo", Status: common.ChannelStatusEnabled,
		Setting: &trustSettingStr, OtherSettings: `{}`,
	}
	require.NoError(t, chPinBadOther.Insert())
	model.InitChannelCache() // warm cache holds healthy other_settings="{}"
	// Corrupt ONLY primary-DB other_settings while leaving setting=trusted_plaintext and cache warm!
	require.NoError(t, db.Model(&model.Channel{}).Where("id = ?", chPinBadOther.Id).Update("settings", "{corrupt-other").Error)

	cPinBadOther, _ := gin.CreateTestContext(httptest.NewRecorder())
	cPinBadOther.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	common.SetContextKey(cPinBadOther, constant.ContextKeyTokenId, tokOk.Id)
	common.SetContextKey(cPinBadOther, constant.ContextKeyDataMaskingMode, model.TokenDataMaskingModeInherit)
	common.SetContextKey(cPinBadOther, constant.ContextKeyUsingGroup, "g-pin-other")
	service.GetChannelConstraints(cPinBadOther).AddPin(appdto.ChannelPin{Source: appdto.PinSourceToken, ChannelId: chPinBadOther.Id})
	decPinBad, pinBadErr := service.ResolveAndLockDataMaskingDecision(cPinBadOther, "gpt-pbo", "g-pin-other", "/v1/chat/completions")
	require.NotNil(t, pinBadErr, "Pin with corrupted primary-DB other_settings MUST return 503 immediately")
	assert.Equal(t, http.StatusServiceUnavailable, pinBadErr.StatusCode)
	assert.Nil(t, decPinBad)

	// 11. R3-#5: Full controller.Relay end-to-end structured upstream error log isolation across
	// protected, exempt, and trusted_plaintext branches (verifies controller/relay.go:116,
	// service/relay_error.go:68, and model/log.go:397,414 Error/Info logs & logs table!).
	var fullRelayErrMsg string
	errUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"upstream echoed ` + fullRelayErrMsg + `","type":"invalid_request_error","code":"bad_input"}}`))
	}))
	defer errUpstream.Close()

	prevLogWriter, prevErrWriter := gin.DefaultWriter, gin.DefaultErrorWriter
	prevErrLogEnabled := constant.ErrorLogEnabled
	prevModelPrices := ratio_setting.ModelPrice2JSONString()
	prevGroupRatios := ratio_setting.GroupRatio2JSONString()
	var relayLogBuf bytes.Buffer
	gin.DefaultWriter = &relayLogBuf
	gin.DefaultErrorWriter = &relayLogBuf
	constant.ErrorLogEnabled = true
	require.NoError(t, ratio_setting.UpdateModelPriceByJSONString(`{"gpt-err-iso":0}`))
	require.NoError(t, ratio_setting.UpdateGroupRatioByJSONString(`{"g-err-prot":1,"g-err-trust":1}`))
	t.Cleanup(func() {
		gin.DefaultWriter = prevLogWriter
		gin.DefaultErrorWriter = prevErrWriter
		constant.ErrorLogEnabled = prevErrLogEnabled
		_ = ratio_setting.UpdateModelPriceByJSONString(prevModelPrices)
		_ = ratio_setting.UpdateGroupRatioByJSONString(prevGroupRatios)
	})
	service.InitHttpClient()

	baseURL := errUpstream.URL
	require.NoError(t, db.Model(&model.User{}).Where("id = ?", 1).Update("quota", 1000000).Error)
	chErrProt := &model.Channel{Name: "ch-err-prot", Type: constant.ChannelTypeOpenAI, Key: "sk-ep", BaseURL: &baseURL, Group: "g-err-prot", Models: "gpt-err-iso", Status: common.ChannelStatusEnabled, Setting: &reqSettingStr}
	chErrTrust := &model.Channel{Name: "ch-err-trust", Type: constant.ChannelTypeOpenAI, Key: "sk-et", BaseURL: &baseURL, Group: "g-err-trust", Models: "gpt-err-iso", Status: common.ChannelStatusEnabled, Setting: &trustSettingStr}
	require.NoError(t, chErrProt.Insert())
	require.NoError(t, chErrTrust.Insert())
	tokErrProt := &model.Token{UserId: 1, Name: "tok-err-prot", Key: "sk-tok-ep", Status: common.TokenStatusEnabled, UnlimitedQuota: true, Group: "g-err-prot", DataMaskingMode: model.TokenDataMaskingModeInherit}
	tokErrExempt := &model.Token{UserId: 1, Name: "tok-err-exempt", Key: "sk-tok-ex", Status: common.TokenStatusEnabled, UnlimitedQuota: true, Group: "g-err-prot", DataMaskingMode: model.TokenDataMaskingModeExempt}
	tokErrTrust := &model.Token{UserId: 1, Name: "tok-err-trust", Key: "sk-tok-et", Status: common.TokenStatusEnabled, UnlimitedQuota: true, Group: "g-err-trust", DataMaskingMode: model.TokenDataMaskingModeInherit}
	require.NoError(t, db.Create(tokErrProt).Error)
	require.NoError(t, db.Create(tokErrExempt).Error)
	require.NoError(t, db.Create(tokErrTrust).Error)
	model.InitChannelCache()

	for _, tc := range []struct {
		name  string
		tok   *model.Token
		ch    *model.Channel
		group string
	}{
		{"protected", tokErrProt, chErrProt, "g-err-prot"},
		{"exempt", tokErrExempt, chErrProt, "g-err-prot"},
		{"trusted_plaintext", tokErrTrust, chErrTrust, "g-err-trust"},
	} {
		fullRelayErrMsg = "SYNTH_FULL_RELAY_ERR_" + tc.name
		relayLogBuf.Reset()
		body := []byte(`{"model":"gpt-err-iso","messages":[{"role":"user","content":"clean hello"}]}`)
		wR := httptest.NewRecorder()
		cR, _ := gin.CreateTestContext(wR)
		cR.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
		cR.Request.Header.Set("Content-Type", "application/json")
		bsR, bsErr := common.CreateBodyStorage(body)
		require.NoError(t, bsErr)
		cR.Set(common.KeyBodyStorage, bsR)
		cR.Set("id", 1)
		cR.Set("username", "root")
		cR.Set("token_id", tc.tok.Id)
		cR.Set("token_name", tc.tok.Name)
		cR.Set("original_model", "gpt-err-iso")
		cR.Set("group", tc.group)
		common.SetContextKey(cR, constant.ContextKeyUserId, 1)
		common.SetContextKey(cR, constant.ContextKeyTokenId, tc.tok.Id)
		common.SetContextKey(cR, constant.ContextKeyTokenUnlimited, true)
		common.SetContextKey(cR, constant.ContextKeyDataMaskingMode, tc.tok.DataMaskingMode)
		common.SetContextKey(cR, constant.ContextKeyUsingGroup, tc.group)
		common.SetContextKey(cR, constant.ContextKeyUserGroup, tc.group)
		common.SetContextKey(cR, constant.ContextKeyOriginalModel, "gpt-err-iso")
		_, decErr := service.ResolveAndLockDataMaskingDecision(cR, "gpt-err-iso", tc.group, "/v1/chat/completions")
		require.Nil(t, decErr, tc.name)
		require.Nil(t, middleware.SetupContextForSelectedChannel(cR, tc.ch, "gpt-err-iso"), tc.name)
		Relay(cR, types.RelayFormatOpenAI)
		_ = bsR.Close()
		assert.Equal(t, http.StatusBadRequest, wR.Code, tc.name)
		assert.NotContains(t, relayLogBuf.String(), fullRelayErrMsg, "full controller.Relay Error/Info logs must NOT leak upstream error message in %s", tc.name)
		var dbErrLogs []model.Log
		require.NoError(t, db.Where("type = ? AND token_id = ?", model.LogTypeError, tc.tok.Id).Find(&dbErrLogs).Error)
		require.NotEmpty(t, dbErrLogs, tc.name)
		for _, l := range dbErrLogs {
			assert.NotContains(t, l.Content, fullRelayErrMsg, "persisted error log row must NOT store upstream sensitive message in %s", tc.name)
		}
	}
}
