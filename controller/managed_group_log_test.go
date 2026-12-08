package controller

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/dto"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/setting"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type managedGroupLogResponse struct {
	Success bool                     `json:"success"`
	Message string                   `json:"message"`
	Code    string                   `json:"code"`
	Data    *dto.ManagedGroupLogPage `json:"data"`
}

func setupManagedGroupLogControllerTest(t *testing.T) (int, int) {
	t.Helper()
	previousUsableGroups := setting.UserUsableGroups2JSONString()
	require.NoError(t, setting.UpdateUserUsableGroupsByJSONString(`{"project":"项目交付组"}`))
	t.Cleanup(func() {
		require.NoError(t, setting.UpdateUserUsableGroupsByJSONString(previousUsableGroups))
	})
	db := setupModelListControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.Log{}))
	manager := model.User{
		Username: "managed-log-manager", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "managed-log-manager-aff",
	}
	normal := model.User{
		Username: "managed-log-normal", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "managed-log-normal-aff",
	}
	require.NoError(t, db.Create(&manager).Error)
	require.NoError(t, db.Create(&normal).Error)
	require.NoError(t, db.Create(&model.GroupManagerScope{UserId: manager.Id, GroupName: "project"}).Error)
	require.NoError(t, db.Create(&[]model.Log{
		{
			CreatedAt: 1200, Type: model.LogTypeError, TokenId: 21, TokenName: "historical-person",
			ModelName: "model-a", Group: "project", RequestId: "managed-error", Other: common.MapToJsonStr(map[string]any{
				"status_code": 429,
				"error_type":  "openai_error",
				"error_code":  "rate_limit:upstream",
				"admin_info":  map[string]any{"secret": "must-not-leak"},
			}),
		},
		{CreatedAt: 1190, Type: model.LogTypeConsume, TokenId: 22, TokenName: "consume-person", ModelName: "model-b", Group: "project", PromptTokens: 30, CompletionTokens: 10, Quota: 200, RequestId: "managed-consume", Other: `{"admin_info":{"secret":"must-not-leak"}}`},
		{CreatedAt: 1180, Type: model.LogTypeError, TokenId: 23, TokenName: "outside", ModelName: "model-c", Group: "other", RequestId: "outside-scope"},
	}).Error)
	return manager.Id, normal.Id
}

func performManagedGroupLogRequest(t *testing.T, userID int, role int, target string, usePAT bool) (*httptest.ResponseRecorder, managedGroupLogResponse) {
	t.Helper()
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodGet, target, nil)
	c.Set("id", userID)
	c.Set("role", role)
	c.Set("use_access_token", usePAT)
	GetManagedGroupLogs(c)
	var response managedGroupLogResponse
	require.NoError(t, common.Unmarshal(recorder.Body.Bytes(), &response))
	return recorder, response
}

func TestGetManagedGroupLogsReturnsOnlyStructuredScopedMetadata(t *testing.T) {
	managerID, _ := setupManagedGroupLogControllerTest(t)
	recorder, response := performManagedGroupLogRequest(
		t, managerID, common.RoleCommonUser,
		"/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000&page_size=20", false,
	)

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.True(t, response.Success, response.Message)
	require.NotNil(t, response.Data)
	require.Len(t, response.Data.Items, 2)
	assert.False(t, response.Data.HasMore)
	assert.Equal(t, []string{"project"}, response.Data.Groups)
	assert.Equal(t, map[string]string{"project": "项目交付组"}, response.Data.GroupDescriptions)
	errorItem := response.Data.Items[0]
	assert.Equal(t, "project", errorItem.UseGroup)
	assert.Equal(t, 429, errorItem.StatusCode)
	assert.Equal(t, "openai_error", errorItem.ErrorType)
	assert.Equal(t, "rate_limit:upstream", errorItem.ErrorCode)
	consumeItem := response.Data.Items[1]
	assert.Zero(t, consumeItem.StatusCode)
	assert.Empty(t, consumeItem.ErrorType)
	assert.Empty(t, consumeItem.ErrorCode)

	var raw struct {
		Data struct {
			Items []map[string]any `json:"items"`
		} `json:"data"`
	}
	require.NoError(t, common.Unmarshal(recorder.Body.Bytes(), &raw))
	require.Len(t, raw.Data.Items, 2)
	baseKeys := []string{
		"created_at", "type", "token_id", "token_name", "model_name", "use_group",
		"prompt_tokens", "completion_tokens", "cache_tokens", "cache_creation_tokens",
		"quota", "use_time", "is_stream", "request_id",
	}
	for index, item := range raw.Data.Items {
		keys := make([]string, 0, len(item))
		for key := range item {
			keys = append(keys, key)
		}
		expectedKeys := baseKeys
		if index == 0 {
			expectedKeys = append(append([]string{}, baseKeys...), "status_code", "error_type", "error_code")
		}
		assert.ElementsMatch(t, expectedKeys, keys)
	}
}

func TestGetManagedGroupLogsRejectsUnsafeCallersAndPagination(t *testing.T) {
	managerID, normalID := setupManagedGroupLogControllerTest(t)
	tests := []struct {
		name   string
		userID int
		role   int
		target string
		usePAT bool
		status int
	}{
		{name: "PAT", userID: managerID, role: common.RoleCommonUser, usePAT: true, target: "/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000", status: http.StatusForbidden},
		{name: "no scope", userID: normalID, role: common.RoleCommonUser, target: "/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000", status: http.StatusForbidden},
		{name: "outside group", userID: managerID, role: common.RoleCommonUser, target: "/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000&group=other", status: http.StatusForbidden},
		{name: "zero page", userID: managerID, role: common.RoleCommonUser, target: "/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000&p=0", status: http.StatusBadRequest},
		{name: "negative page", userID: managerID, role: common.RoleCommonUser, target: "/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000&p=-5", status: http.StatusBadRequest},
		{name: "zero page size", userID: managerID, role: common.RoleCommonUser, target: "/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000&page_size=0", status: http.StatusBadRequest},
		{name: "negative page size", userID: managerID, role: common.RoleCommonUser, target: "/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000&page_size=-1", status: http.StatusBadRequest},
		{name: "oversized page size", userID: managerID, role: common.RoleCommonUser, target: "/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000&page_size=101", status: http.StatusBadRequest},
		{name: "deep offset", userID: managerID, role: common.RoleCommonUser, target: "/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000&p=502&page_size=20", status: http.StatusBadRequest},
		{name: "extreme page", userID: managerID, role: common.RoleCommonUser, target: "/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000&p=99999999", status: http.StatusBadRequest},
		{name: "invalid token id", userID: managerID, role: common.RoleCommonUser, target: "/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000&token_id=-1", status: http.StatusBadRequest},
		{name: "invalid type", userID: managerID, role: common.RoleCommonUser, target: "/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000&type=1", status: http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder, response := performManagedGroupLogRequest(t, test.userID, test.role, test.target, test.usePAT)
			assert.Equal(t, test.status, recorder.Code)
			assert.False(t, response.Success)
			assert.Nil(t, response.Data)
		})
	}
}

func TestExtractManagedGroupLogErrorFieldsRejectsUntrustedValues(t *testing.T) {
	statusCode, errorType, errorCode := extractManagedGroupLogErrorFields(common.MapToJsonStr(map[string]any{
		"status_code": 429.5,
		"error_type":  "attacker-controlled",
		"error_code":  "Authorization: Bearer sk-secret",
	}))
	assert.Zero(t, statusCode)
	assert.Empty(t, errorType)
	assert.Empty(t, errorCode)
}

func TestNormalizeManagedGroupLogErrorFieldsAcceptsJSONNumberStatus(t *testing.T) {
	statusCode, errorType, errorCode := normalizeManagedGroupLogErrorFields(map[string]any{
		"status_code": json.Number("503"),
		"error_type":  "new_api_error",
		"error_code":  "upstream_unavailable",
	})
	assert.Equal(t, 503, statusCode)
	assert.Equal(t, "new_api_error", errorType)
	assert.Equal(t, "upstream_unavailable", errorCode)
}

func TestGetManagedGroupLogsReadsExistingRowsWhenWriteSwitchesAreDisabled(t *testing.T) {
	managerID, _ := setupManagedGroupLogControllerTest(t)
	previousErrorLogEnabled := constant.ErrorLogEnabled
	previousConsumeLogEnabled := common.LogConsumeEnabled
	constant.ErrorLogEnabled = false
	common.LogConsumeEnabled = false
	t.Cleanup(func() {
		constant.ErrorLogEnabled = previousErrorLogEnabled
		common.LogConsumeEnabled = previousConsumeLogEnabled
	})

	recorder, response := performManagedGroupLogRequest(
		t, managerID, common.RoleCommonUser,
		"/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000", false,
	)

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.True(t, response.Success, response.Message)
	require.NotNil(t, response.Data)
	assert.NotEmpty(t, response.Data.Items)
}

func TestGetManagedGroupLogsSignedCursorCacheTokensTamperAndBoundaries(t *testing.T) {
	managerID, _ := setupManagedGroupLogControllerTest(t)
	require.NoError(t, model.DB.AutoMigrate(&model.SystemTask{}))
	require.NoError(t, model.DB.Create(&model.SystemTask{
		TaskID:  "cleanup-done-1",
		Type:    model.SystemTaskTypeLogCleanup,
		Status:  model.SystemTaskStatusSucceeded,
		Payload: `{"target_timestamp":1150,"batch_size":1000}`,
	}).Error)

	// Add 3 more logs with identical timestamp tie-break and cache token metadata (plus invalid values).
	require.NoError(t, model.LOG_DB.Create(&[]model.Log{
		{CreatedAt: 1190, Type: model.LogTypeConsume, TokenId: 22, TokenName: "consume-person", ModelName: "model-b", Group: "project", PromptTokens: 40, CompletionTokens: 15, Quota: 250, RequestId: "tie-1", Other: `{"cache_tokens":123,"cache_write_tokens":45,"admin_info":{"secret":"hidden"}}`},
		{CreatedAt: 1190, Type: model.LogTypeConsume, TokenId: 22, TokenName: "consume-person", ModelName: "model-b", Group: "project", PromptTokens: 50, CompletionTokens: 20, Quota: 300, RequestId: "tie-2", Other: `{"cache_tokens":-5,"cache_write_tokens":999999999999}`},
		{CreatedAt: 1185, Type: model.LogTypeConsume, TokenId: 22, TokenName: "consume-person", ModelName: "model-b", Group: "project", PromptTokens: 10, CompletionTokens: 5, Quota: 80, RequestId: "oldest-1"},
	}).Error)

	// 1. Static keyset scan across pages (page_size=2): exact order, 0 duplicates, 0 skips, cache tokens bounded.
	baseURL := "/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000&page_size=2"
	var seenReqIDs []string
	var firstCursor string
	cursor := ""
	for pageNum := 0; pageNum < 10; pageNum++ {
		target := baseURL
		if cursor != "" {
			target += "&cursor=" + url.QueryEscape(cursor)
		}
		rec, resp := performManagedGroupLogRequest(t, managerID, common.RoleCommonUser, target, false)
		require.Equal(t, http.StatusOK, rec.Code)
		require.True(t, resp.Success, resp.Message)
		require.NotNil(t, resp.Data)
		assert.Equal(t, dto.ManagedGroupLogConsistencyBestEffortKeyset, resp.Data.ConsistencyModel)
		assert.True(t, resp.Data.WindowClosed)
		require.NotNil(t, resp.Data.CleanupBeforeTs)
		assert.EqualValues(t, 1150, *resp.Data.CleanupBeforeTs)
		assert.NotContains(t, rec.Body.String(), "hidden")
		for _, item := range resp.Data.Items {
			seenReqIDs = append(seenReqIDs, item.RequestID)
			if item.RequestID == "tie-1" {
				assert.Equal(t, 123, item.CacheTokens)
				assert.Equal(t, 45, item.CacheCreationTokens)
			}
			if item.RequestID == "tie-2" {
				assert.Zero(t, item.CacheTokens, "negative cache_tokens must clamp to 0")
				assert.Zero(t, item.CacheCreationTokens, "out-of-range cache_write_tokens must reject to 0")
			}
		}
		if pageNum == 0 {
			firstCursor = resp.Data.NextCursor
		}
		if !resp.Data.HasMore {
			assert.Empty(t, resp.Data.NextCursor)
			break
		}
		require.NotEmpty(t, resp.Data.NextCursor)
		cursor = resp.Data.NextCursor
	}
	assert.Equal(t, []string{"managed-error", "tie-2", "tie-1", "managed-consume", "oldest-1"}, seenReqIDs)

	// 2. Tamper matrix & filter mismatch -> 400 INVALID_CURSOR.
	payloadB64, sigB64, ok := strings.Cut(firstCursor, ".")
	require.True(t, ok)
	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadB64)
	require.NoError(t, err)
	var parsedPayload model.ManagedGroupLogCursorPayload
	require.NoError(t, common.Unmarshal(payloadBytes, &parsedPayload))

	makeTamperedPayload := func(mut func(*model.ManagedGroupLogCursorPayload)) string {
		copyP := parsedPayload
		mut(&copyP)
		b, _ := common.Marshal(copyP)
		return base64.RawURLEncoding.EncodeToString(b) + "." + sigB64
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(sigB64)
	require.NoError(t, err)
	sigBytes[0] ^= 0xff
	flippedSig := payloadB64 + "." + base64.RawURLEncoding.EncodeToString(sigBytes)

	tamperCases := []struct {
		name   string
		target string
	}{
		{"tamper ts", baseURL + "&cursor=" + url.QueryEscape(makeTamperedPayload(func(p *model.ManagedGroupLogCursorPayload) { p.TS-- }))},
		{"tamper id", baseURL + "&cursor=" + url.QueryEscape(makeTamperedPayload(func(p *model.ManagedGroupLogCursorPayload) { p.ID++ }))},
		{"tamper qh", baseURL + "&cursor=" + url.QueryEscape(makeTamperedPayload(func(p *model.ManagedGroupLogCursorPayload) { p.QH = strings.Repeat("a", 64) }))},
		{"flip 1 sig byte", baseURL + "&cursor=" + url.QueryEscape(flippedSig)},
		{"strip signature", baseURL + "&cursor=" + url.QueryEscape(payloadB64)},
		{"truncated cursor", baseURL + "&cursor=" + url.QueryEscape(firstCursor[:len(firstCursor)-5])},
		{"unsigned base64", baseURL + "&cursor=" + url.QueryEscape(base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"ts":1200,"id":1,"qh":"`+parsedPayload.QH+`"}`)))},
		{"mismatched start_timestamp", "/api/log/managed-groups?start_timestamp=1001&end_timestamp=2000&page_size=2&cursor=" + url.QueryEscape(firstCursor)},
		{"mismatched token_id", baseURL + "&token_id=22&cursor=" + url.QueryEscape(firstCursor)},
		{"mismatched group", baseURL + "&group=project&cursor=" + url.QueryEscape(firstCursor)},
	}
	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			rec, resp := performManagedGroupLogRequest(t, managerID, common.RoleCommonUser, tc.target, false)
			assert.Equal(t, http.StatusBadRequest, rec.Code)
			assert.Equal(t, "INVALID_CURSOR", resp.Code)
		})
	}

	// 3. Mutual exclusion: cursor + p -> 400.
	mutexRec, _ := performManagedGroupLogRequest(t, managerID, common.RoleCommonUser, baseURL+"&p=2&cursor="+url.QueryEscape(firstCursor), false)
	assert.Equal(t, http.StatusBadRequest, mutexRec.Code)

	// 4. Concurrent cleanup mid-scan: delete already-passed rows & one remaining row -> remaining surviving rows stay stable with zero duplicate.
	require.NoError(t, model.LOG_DB.Where("request_id IN ?", []string{"managed-error", "tie-1"}).Delete(&model.Log{}).Error)
	afterDelRec, afterDelResp := performManagedGroupLogRequest(t, managerID, common.RoleCommonUser, baseURL+"&cursor="+url.QueryEscape(firstCursor), false)
	require.Equal(t, http.StatusOK, afterDelRec.Code)
	require.NotNil(t, afterDelResp.Data)
	var afterDelIDs []string
	for _, it := range afterDelResp.Data.Items {
		afterDelIDs = append(afterDelIDs, it.RequestID)
	}
	assert.Equal(t, []string{"managed-consume", "oldest-1"}, afterDelIDs)

	// 5. ClickHouse negative test -> cursor returns 400 MANAGED_GROUP_LOG_CURSOR_UNSUPPORTED.
	prevMainType, prevLogType := common.MainDatabaseType(), common.LogDatabaseType()
	common.SetDatabaseTypes(prevMainType, common.DatabaseTypeClickHouse)
	chRec, chResp := performManagedGroupLogRequest(t, managerID, common.RoleCommonUser, baseURL+"&cursor="+url.QueryEscape(firstCursor), false)
	common.SetDatabaseTypes(prevMainType, prevLogType)
	assert.Equal(t, http.StatusBadRequest, chRec.Code)
	assert.Equal(t, "MANAGED_GROUP_LOG_CURSOR_UNSUPPORTED", chResp.Code)

	// 7. Mid-pagination revocation: revoking managed group scope between pages immediately returns 403 on valid cursor.
	require.NoError(t, model.DB.Where("user_id = ?", managerID).Delete(&model.GroupManagerScope{}).Error)
	revRec, revResp := performManagedGroupLogRequest(t, managerID, common.RoleCommonUser, baseURL+"&cursor="+url.QueryEscape(firstCursor), false)
	assert.Equal(t, http.StatusForbidden, revRec.Code)
	assert.Equal(t, "GROUP_MANAGER_SCOPE_REQUIRED", revResp.Code)
}
