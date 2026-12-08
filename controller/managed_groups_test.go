package controller

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service/authz"
	"github.com/QuantumNous/new-api/setting/ratio_setting"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type managedGroupsResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Code    string `json:"code"`
	Data    struct {
		Groups []string                          `json:"groups"`
		Tokens []model.GroupManagerBlockingToken `json:"tokens"`
	} `json:"data"`
}

func setupManagedGroupsControllerTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	previousDB, previousLogDB := model.DB, model.LOG_DB
	previousRedisEnabled := common.RedisEnabled
	previousMainType, previousLogType := common.MainDatabaseType(), common.LogDatabaseType()
	previousRatios := ratio_setting.GroupRatio2JSONString()
	common.RedisEnabled = false
	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)
	require.NoError(t, ratio_setting.UpdateGroupRatioByJSONString(`{"default":1,"project":1}`))
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	model.DB, model.LOG_DB = db, db
	require.NoError(t, db.AutoMigrate(
		&model.User{}, &model.UserSession{}, &model.UserAccessToken{}, &model.Token{}, &model.GroupManagerScope{}, &model.Log{}, &model.AuditLog{},
	))
	t.Cleanup(func() {
		model.DB, model.LOG_DB = previousDB, previousLogDB
		common.RedisEnabled = previousRedisEnabled
		common.SetDatabaseTypes(previousMainType, previousLogType)
		require.NoError(t, ratio_setting.UpdateGroupRatioByJSONString(previousRatios))
		sqlDB, err := db.DB()
		if err == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func performManagedGroupsUpdate(t *testing.T, userID int, groupsJSON string) (*httptest.ResponseRecorder, managedGroupsResponse) {
	t.Helper()
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/user/%d/managed-groups", userID), strings.NewReader(groupsJSON))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Params = gin.Params{{Key: "id", Value: fmt.Sprintf("%d", userID)}}
	c.Set("id", 999)
	c.Set("role", common.RoleRootUser)
	c.Set("username", "root-operator")
	UpdateManagedGroups(c)
	var response managedGroupsResponse
	require.NoError(t, common.Unmarshal(recorder.Body.Bytes(), &response))
	return recorder, response
}

func performManagedGroupsGet(t *testing.T, userID int) (*httptest.ResponseRecorder, managedGroupsResponse) {
	t.Helper()
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/user/%d/managed-groups", userID), nil)
	c.Params = gin.Params{{Key: "id", Value: fmt.Sprintf("%d", userID)}}
	c.Set("id", 999)
	c.Set("role", common.RoleRootUser)
	GetManagedGroups(c)
	var response managedGroupsResponse
	require.NoError(t, common.Unmarshal(recorder.Body.Bytes(), &response))
	return recorder, response
}

func TestUpdateManagedGroupsRevokesPATAndSessionsAndWritesAudit(t *testing.T) {
	db := setupManagedGroupsControllerTestDB(t)
	pat := "manager-existing-pat"
	user := model.User{
		Username: "managed-groups-user", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AccessToken: &pat,
		AffCode: "managed-groups-user-aff",
	}
	require.NoError(t, db.Create(&user).Error)
	now := time.Now().Unix()
	require.NoError(t, db.Create(&model.UserSession{
		SID: "manager-session", UserID: user.Id, Version: 1, UserAuthVersion: 1,
		Status: model.UserSessionStatusActive, RefreshHash: "manager-refresh", LoginMethod: "password",
		LastActiveAt: now, ExpiresAt: now + 3600,
	}).Error)

	recorder, response := performManagedGroupsUpdate(t, user.Id, `{"groups":["project"]}`)
	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.True(t, response.Success, response.Message)
	assert.Equal(t, []string{"project"}, response.Data.Groups)

	var updated model.User
	require.NoError(t, db.First(&updated, user.Id).Error)
	assert.Nil(t, updated.AccessToken)
	assert.EqualValues(t, 2, updated.AuthVersion)
	var session model.UserSession
	require.NoError(t, db.First(&session, "sid = ?", "manager-session").Error)
	assert.Equal(t, model.UserSessionStatusRevoked, session.Status)
	assert.Equal(t, "managed_groups_changed", session.RevokedReason)

	var audit model.AuditLog
	require.NoError(t, db.Order("id desc").First(&audit).Error)
	require.NotNil(t, audit.Other.Op)
	assert.Equal(t, "user.managed_groups_update", audit.Other.Op.Action)
	other, err := common.Marshal(audit.Other)
	require.NoError(t, err)
	assert.NotContains(t, string(other), "manager-existing-pat")
}

func TestUpdateManagedGroupsReturnsBlockingTokenDetails(t *testing.T) {
	db := setupManagedGroupsControllerTestDB(t)
	user := model.User{
		Username: "managed-groups-token-user", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "managed-groups-token-user-aff",
	}
	require.NoError(t, db.Create(&user).Error)
	token := model.Token{UserId: user.Id, Name: "existing", Key: "managed-groups-existing-key", Status: common.TokenStatusDisabled}
	require.NoError(t, db.Create(&token).Error)

	recorder, response := performManagedGroupsUpdate(t, user.Id, `{"groups":["project"]}`)
	assert.Equal(t, http.StatusConflict, recorder.Code)
	assert.False(t, response.Success)
	assert.Equal(t, "GROUP_MANAGER_HAS_TOKENS", response.Code)
	assert.Equal(t, []model.GroupManagerBlockingToken{{Id: token.Id, Status: common.TokenStatusDisabled}}, response.Data.Tokens)
}

func TestManagedGroupsPreserveInactiveAssignmentsButRejectNewInactiveGroups(t *testing.T) {
	db := setupManagedGroupsControllerTestDB(t)
	user := model.User{
		Username: "managed-groups-inactive-user", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "managed-groups-inactive-user-aff",
	}
	require.NoError(t, db.Create(&user).Error)
	require.NoError(t, db.Create(&model.GroupManagerScope{UserId: user.Id, GroupName: "retired"}).Error)

	recorder, response := performManagedGroupsUpdate(t, user.Id, `{"groups":["retired","project"]}`)
	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.True(t, response.Success, response.Message)
	assert.Equal(t, []string{"project", "retired"}, response.Data.Groups)

	recorder, response = performManagedGroupsGet(t, user.Id)
	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.True(t, response.Success, response.Message)
	assert.Equal(t, []string{"project", "retired"}, response.Data.Groups)

	recorder, response = performManagedGroupsUpdate(t, user.Id, `{"groups":["retired","unknown"]}`)
	assert.False(t, response.Success)
	groups, err := model.GetGroupManagerScopes(user.Id)
	require.NoError(t, err)
	assert.Equal(t, []string{"project", "retired"}, groups)
}

func TestUpdateManagedGroupsRejectsReservedAndCaseAmbiguousGroups(t *testing.T) {
	db := setupManagedGroupsControllerTestDB(t)
	user := model.User{
		Username: "managed-groups-case-user", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "managed-groups-case-user-aff",
	}
	require.NoError(t, db.Create(&user).Error)

	for _, payload := range []string{`{"groups":["auto"]}`, `{"groups":["project","Project"]}`} {
		_, response := performManagedGroupsUpdate(t, user.Id, payload)
		assert.False(t, response.Success)
	}

	require.NoError(t, ratio_setting.UpdateGroupRatioByJSONString(`{"default":1,"proj-a":1,"Proj-A":1}`))
	_, response := performManagedGroupsUpdate(t, user.Id, `{"groups":["proj-a"]}`)
	assert.False(t, response.Success)
	groups, err := model.GetGroupManagerScopes(user.Id)
	require.NoError(t, err)
	assert.Empty(t, groups)
}

func TestBuildSelfUserDataExposesManagedUsageOnlyToCommonManagers(t *testing.T) {
	db := setupManagedGroupsControllerTestDB(t)
	manager := model.User{
		Username: "self-manager", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "self-manager-aff",
	}
	normal := model.User{
		Username: "self-normal", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "self-normal-aff",
	}
	admin := model.User{
		Username: "self-admin", Password: "password", Role: common.RoleAdminUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "self-admin-aff",
	}
	for _, user := range []*model.User{&manager, &normal, &admin} {
		require.NoError(t, db.Create(user).Error)
	}
	for _, user := range []*model.User{&manager, &admin} {
		require.NoError(t, db.Create(&model.GroupManagerScope{UserId: user.Id, GroupName: "project"}).Error)
	}

	for _, test := range []struct {
		name     string
		user     *model.User
		expected bool
	}{
		{name: "common manager", user: &manager, expected: true},
		{name: "common user", user: &normal, expected: false},
		{name: "admin with stale scope", user: &admin, expected: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			data, err := buildSelfUserData(test.user, test.user.Role)
			require.NoError(t, err)
			permissions, ok := data["permissions"].(map[string]interface{})
			require.True(t, ok)
			assert.Equal(t, test.expected, permissions["managed_group_usage"])
		})
	}
}

func TestGetSelfUsesAuthenticatedRoleAndPreservesManagedGroupUsage(t *testing.T) {
	db := setupManagedGroupsControllerTestDB(t)
	user := model.User{
		Username: "self-role-mismatch", Password: "password", Role: common.RoleRootUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "self-role-mismatch-aff",
	}
	require.NoError(t, db.Create(&user).Error)
	require.NoError(t, db.Create(&model.GroupManagerScope{UserId: user.Id, GroupName: "project"}).Error)

	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/user/self", nil)
	c.Set("id", user.Id)
	c.Set("role", common.RoleCommonUser)
	GetSelf(c)

	require.Equal(t, http.StatusOK, recorder.Code)
	var response struct {
		Success bool `json:"success"`
		Data    struct {
			Role        int                    `json:"role"`
			Permissions map[string]interface{} `json:"permissions"`
		} `json:"data"`
	}
	require.NoError(t, common.Unmarshal(recorder.Body.Bytes(), &response))
	require.True(t, response.Success)
	assert.Equal(t, common.RoleRootUser, response.Data.Role)
	assert.Equal(t, true, response.Data.Permissions["managed_group_usage"])

	sidebarModules, ok := response.Data.Permissions["sidebar_modules"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, false, sidebarModules["admin"])
	adminPermissions, ok := response.Data.Permissions["admin_permissions"].(map[string]interface{})
	require.True(t, ok)
	channelPermissions, ok := adminPermissions[authz.ResourceChannel].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, false, channelPermissions[authz.ActionUpstreamInvoke])
}
