package controller

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/dto"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/setting"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type managedGroupUsageResponse struct {
	Success bool                        `json:"success"`
	Message string                      `json:"message"`
	Code    string                      `json:"code"`
	Data    *dto.ManagedGroupTokenUsage `json:"data"`
}

func setupManagedGroupUsageControllerTest(t *testing.T) (int, int) {
	t.Helper()
	previousUsableGroups := setting.UserUsableGroups2JSONString()
	require.NoError(t, setting.UpdateUserUsableGroupsByJSONString(`{"project":"项目交付组"}`))
	t.Cleanup(func() {
		require.NoError(t, setting.UpdateUserUsableGroupsByJSONString(previousUsableGroups))
	})
	db := setupModelListControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.GroupManagerScope{}, &model.Token{}, &model.QuotaData{}))
	manager := model.User{
		Username: "managed-usage-manager", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "managed-usage-manager-aff",
	}
	normal := model.User{
		Username: "managed-usage-normal", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "managed-usage-normal-aff",
	}
	require.NoError(t, db.Create(&manager).Error)
	require.NoError(t, db.Create(&normal).Error)
	require.NoError(t, db.Create(&model.GroupManagerScope{UserId: manager.Id, GroupName: "project"}).Error)
	token := model.Token{UserId: 999, Name: "project-person", Key: "managed-usage-key", Status: common.TokenStatusEnabled, RemainQuota: 500, UsedQuota: 300}
	require.NoError(t, db.Create(&token).Error)
	require.NoError(t, db.Create(&[]model.QuotaData{
		{CreatedAt: 1200, UseGroup: "project", TokenID: token.Id, ModelName: "test-model", Count: 2, TokenUsed: 30, Quota: 300},
		{CreatedAt: 1200, UseGroup: "other", TokenID: token.Id, ModelName: "test-model", Count: 99, TokenUsed: 999, Quota: 9999},
	}).Error)
	return manager.Id, normal.Id
}

func performManagedGroupUsageRequest(t *testing.T, userID int, role int, target string, usePAT bool) (*httptest.ResponseRecorder, managedGroupUsageResponse) {
	t.Helper()
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodGet, target, nil)
	c.Set("id", userID)
	c.Set("role", role)
	c.Set("use_access_token", usePAT)
	GetManagedGroupTokenUsage(c)
	var response managedGroupUsageResponse
	require.NoError(t, common.Unmarshal(recorder.Body.Bytes(), &response))
	return recorder, response
}

func TestGetManagedGroupTokenUsageUsesServerScopeOnly(t *testing.T) {
	managerID, _ := setupManagedGroupUsageControllerTest(t)
	recorder, response := performManagedGroupUsageRequest(
		t, managerID, common.RoleCommonUser,
		"/api/data/managed-groups/token-usage?start_timestamp=1000&end_timestamp=2000", false,
	)

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.True(t, response.Success, response.Message)
	require.NotNil(t, response.Data)
	assert.Equal(t, []string{"project"}, response.Data.Groups)
	assert.Equal(t, map[string]string{"project": "项目交付组"}, response.Data.GroupDescriptions)
	require.Len(t, response.Data.Items, 1)
	assert.Equal(t, "project-person", response.Data.Items[0].TokenName)
	assert.Equal(t, "test-model", response.Data.Items[0].ModelName)
	assert.Equal(t, "project", response.Data.Items[0].UseGroup)
	assert.EqualValues(t, 2, response.Data.Summary.RequestCount)
	assert.EqualValues(t, 30, response.Data.Summary.TokenUsed)
	assert.EqualValues(t, 300, response.Data.Summary.Quota)
	var raw struct {
		Data struct {
			Items []map[string]interface{} `json:"items"`
		} `json:"data"`
	}
	require.NoError(t, common.Unmarshal(recorder.Body.Bytes(), &raw))
	require.Len(t, raw.Data.Items, 1)
	keys := make([]string, 0, len(raw.Data.Items[0]))
	for key := range raw.Data.Items[0] {
		keys = append(keys, key)
	}
	assert.ElementsMatch(t, []string{
		"token_id", "token_name", "model_name", "use_group", "request_count", "consume_record_count", "token_used", "quota", "consume_quota",
		"prompt_tokens", "completion_tokens", "cache_read_tokens", "cache_creation_tokens", "breakdown_coverage", "completeness_status",
	}, keys)
}

func TestGetManagedGroupTokenUsageAllowsFullThirtyOneDayRange(t *testing.T) {
	managerID, _ := setupManagedGroupUsageControllerTest(t)
	recorder, response := performManagedGroupUsageRequest(
		t, managerID, common.RoleCommonUser,
		"/api/data/managed-groups/token-usage?start_timestamp=1000&end_timestamp=2682999", false,
	)

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.True(t, response.Success, response.Message)
	require.NotNil(t, response.Data)
	assert.EqualValues(t, 2, response.Data.Summary.RequestCount)
}

func TestGetManagedGroupTokenUsageAppliesAuthorizedExactFilters(t *testing.T) {
	managerID, _ := setupManagedGroupUsageControllerTest(t)
	recorder, response := performManagedGroupUsageRequest(
		t, managerID, common.RoleCommonUser,
		"/api/data/managed-groups/token-usage?start_timestamp=1000&end_timestamp=2000&group=project&model_name=test-model", false,
	)

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.True(t, response.Success, response.Message)
	require.NotNil(t, response.Data)
	require.Len(t, response.Data.Items, 1)
	assert.Equal(t, "project", response.Data.Items[0].UseGroup)
	assert.Equal(t, "test-model", response.Data.Items[0].ModelName)
	assert.EqualValues(t, 2, response.Data.Summary.RequestCount)
}

func TestGetManagedGroupTokenUsageRejectsUnsafeCallersAndParameters(t *testing.T) {
	managerID, normalID := setupManagedGroupUsageControllerTest(t)
	tests := []struct {
		name   string
		userID int
		role   int
		target string
		usePAT bool
	}{
		{
			name: "client group parameter", userID: managerID, role: common.RoleCommonUser,
			target: "/api/data/managed-groups/token-usage?start_timestamp=1000&end_timestamp=2000&group=other",
		},
		{
			name: "dashboard PAT", userID: managerID, role: common.RoleCommonUser, usePAT: true,
			target: "/api/data/managed-groups/token-usage?start_timestamp=1000&end_timestamp=2000",
		},
		{
			name: "unassigned common user", userID: normalID, role: common.RoleCommonUser,
			target: "/api/data/managed-groups/token-usage?start_timestamp=1000&end_timestamp=2000",
		},
		{
			name: "admin with stale scope", userID: managerID, role: common.RoleAdminUser,
			target: "/api/data/managed-groups/token-usage?start_timestamp=1000&end_timestamp=2000",
		},
		{
			name: "over thirty-one-day daylight-saving tolerance", userID: managerID, role: common.RoleCommonUser,
			target: "/api/data/managed-groups/token-usage?start_timestamp=1000&end_timestamp=2683001",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, response := performManagedGroupUsageRequest(t, test.userID, test.role, test.target, test.usePAT)
			assert.False(t, response.Success)
			assert.Nil(t, response.Data)
		})
	}
}

func TestGetManagedGroupTokenUsageReturnsTokenStates(t *testing.T) {
	managerID, _ := setupManagedGroupUsageControllerTest(t)
	unlimited := model.Token{UserId: 999, Name: "unlimited-person", Key: "managed-usage-unlimited-key", Status: common.TokenStatusEnabled, UnlimitedQuota: true}
	require.NoError(t, model.DB.Create(&unlimited).Error)
	deleted := model.Token{UserId: 999, Name: "deleted-person", Key: "managed-usage-deleted-key", Status: common.TokenStatusEnabled, RemainQuota: 7}
	require.NoError(t, model.DB.Create(&deleted).Error)
	require.NoError(t, model.DB.Delete(&deleted).Error)
	var base model.Token
	require.NoError(t, model.DB.Where("name = ?", "project-person").First(&base).Error)
	require.NoError(t, model.DB.Create(&[]model.QuotaData{
		{CreatedAt: 1200, UseGroup: "project", TokenID: unlimited.Id, ModelName: "test-model", Count: 1, TokenUsed: 5, Quota: 50},
		{CreatedAt: 1200, UseGroup: "project", TokenID: deleted.Id, ModelName: "test-model", Count: 1, TokenUsed: 5, Quota: 50},
	}).Error)

	recorder, response := performManagedGroupUsageRequest(
		t, managerID, common.RoleCommonUser,
		"/api/data/managed-groups/token-usage?start_timestamp=1000&end_timestamp=2000", false,
	)

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.True(t, response.Success, response.Message)
	require.NotNil(t, response.Data)
	require.Len(t, response.Data.TokenStates, 3)
	assert.Equal(t, dto.ManagedGroupTokenState{RemainQuota: 500, UsedQuota: 300}, response.Data.TokenStates[base.Id])
	assert.True(t, response.Data.TokenStates[unlimited.Id].UnlimitedQuota)
	assert.False(t, response.Data.TokenStates[unlimited.Id].Deleted)
	assert.True(t, response.Data.TokenStates[deleted.Id].Deleted)
	assert.EqualValues(t, 7, response.Data.TokenStates[deleted.Id].RemainQuota)
	assert.Equal(t, "deleted-person", response.Data.Items[len(response.Data.Items)-1].TokenName)
}

func TestGetManagedGroupTokenUsageTokenStatesScopedToAuthorizedUsage(t *testing.T) {
	managerID, _ := setupManagedGroupUsageControllerTest(t)
	outside := model.Token{UserId: 999, Name: "outside-person", Key: "managed-usage-outside-key", Status: common.TokenStatusEnabled, RemainQuota: 11}
	require.NoError(t, model.DB.Create(&outside).Error)
	require.NoError(t, model.DB.Create(&model.QuotaData{
		CreatedAt: 1200, UseGroup: "other", TokenID: outside.Id, ModelName: "test-model", Count: 4, TokenUsed: 40, Quota: 400,
	}).Error)
	var base model.Token
	require.NoError(t, model.DB.Where("name = ?", "project-person").First(&base).Error)

	recorder, response := performManagedGroupUsageRequest(
		t, managerID, common.RoleCommonUser,
		"/api/data/managed-groups/token-usage?start_timestamp=1000&end_timestamp=2000", false,
	)

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.True(t, response.Success, response.Message)
	require.NotNil(t, response.Data)
	// base token has usage in both the authorized "project" group and the
	// out-of-scope "other" group: items expose only the authorized rows, while
	// token_states returns its token-global quota state (documented relaxation).
	require.Len(t, response.Data.Items, 1)
	assert.Equal(t, "project", response.Data.Items[0].UseGroup)
	require.Len(t, response.Data.TokenStates, 1)
	assert.Equal(t, dto.ManagedGroupTokenState{RemainQuota: 500, UsedQuota: 300}, response.Data.TokenStates[base.Id])
	// tokens with usage only in out-of-scope groups must never leak into token_states
	_, exists := response.Data.TokenStates[outside.Id]
	assert.False(t, exists)
}

func TestGetManagedGroupTokenUsageReturnsStableTooLargeEnvelope(t *testing.T) {
	managerID, _ := setupManagedGroupUsageControllerTest(t)
	rows := make([]model.QuotaData, 0, 5000)
	for index := 0; index < 5000; index++ {
		rows = append(rows, model.QuotaData{
			CreatedAt: 1200,
			UseGroup:  "project",
			TokenID:   1,
			ModelName: fmt.Sprintf("extra-model-%04d", index),
			Count:     1,
		})
	}
	require.NoError(t, model.DB.CreateInBatches(rows, 500).Error)

	recorder, response := performManagedGroupUsageRequest(
		t, managerID, common.RoleCommonUser,
		"/api/data/managed-groups/token-usage?start_timestamp=1000&end_timestamp=2000", false,
	)

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.False(t, response.Success)
	assert.Equal(t, "MANAGED_GROUP_USAGE_RESULT_TOO_LARGE", response.Code)
	assert.Nil(t, response.Data)
}

func TestGetManagedGroupTokenUsageDailyFeatureFlagAndGranularity(t *testing.T) {
	managerID, _ := setupManagedGroupUsageControllerTest(t)

	// Invalid granularity returns 400.
	badRec, badResp := performManagedGroupUsageRequest(
		t, managerID, common.RoleCommonUser,
		"/api/data/managed-groups/token-usage?start_timestamp=1000&end_timestamp=2000&granularity=weekly", false,
	)
	assert.Equal(t, http.StatusBadRequest, badRec.Code)
	assert.False(t, badResp.Success)

	// Daily granularity succeeds when flag enabled.
	okRec, okResp := performManagedGroupUsageRequest(
		t, managerID, common.RoleCommonUser,
		"/api/data/managed-groups/token-usage?start_timestamp=1000&end_timestamp=2000&granularity=daily", false,
	)
	assert.Equal(t, http.StatusOK, okRec.Code)
	require.True(t, okResp.Success)
	require.NotNil(t, okResp.Data)
	assert.Equal(t, dto.ManagedGroupGranularityDaily, okResp.Data.Granularity)
	require.Len(t, okResp.Data.DailyItems, 1)
	assert.Nil(t, okResp.Data.Watermarks.VerifiedCompleteCutoffAt)

	sumRec, sumResp := performManagedGroupUsageRequest(
		t, managerID, common.RoleCommonUser,
		"/api/data/managed-groups/token-usage?start_timestamp=1000&end_timestamp=2000", false,
	)
	assert.Equal(t, http.StatusOK, sumRec.Code)
	assert.True(t, sumResp.Success)
}
