package router

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestManagedGroupLogRouteAllowsSessionManagerWithoutRejectMiddleware(t *testing.T) {
	previousDB, previousLogDB := model.DB, model.LOG_DB
	previousMainType, previousLogType := common.MainDatabaseType(), common.LogDatabaseType()
	previousRedis := common.RedisEnabled
	previousSecret := common.SessionSecret
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.User{}, &model.UserSession{}, &model.GroupManagerScope{}, &model.Log{}))
	model.DB, model.LOG_DB = db, db
	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)
	common.RedisEnabled = false
	common.SessionSecret = "managed-group-log-router-test-secret"
	t.Cleanup(func() {
		model.DB, model.LOG_DB = previousDB, previousLogDB
		common.SetDatabaseTypes(previousMainType, previousLogType)
		common.RedisEnabled = previousRedis
		common.SessionSecret = previousSecret
		sqlDB, dbErr := db.DB()
		if dbErr == nil {
			_ = sqlDB.Close()
		}
	})

	manager := model.User{
		Username: "managed-log-route-manager", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "managed-log-route-manager-aff",
	}
	require.NoError(t, db.Create(&manager).Error)
	require.NoError(t, db.Create(&model.GroupManagerScope{UserId: manager.Id, GroupName: "project"}).Error)
	require.NoError(t, db.Create(&model.Log{
		CreatedAt: 1200, Type: model.LogTypeConsume, TokenId: 11, TokenName: "person",
		ModelName: "model-a", Group: "project", RequestId: "managed-route-request",
	}).Error)
	bundle, err := service.CreateLoginSession(manager.Id, "password", "127.0.0.1", "router-test")
	require.NoError(t, err)

	gin.SetMode(gin.TestMode)
	engine := gin.New()
	SetApiRouter(engine)
	request := httptest.NewRequest(http.MethodGet, "/api/log/managed-groups?start_timestamp=1000&end_timestamp=2000", nil)
	request.Header.Set("Authorization", "Bearer "+bundle.AccessToken)
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)

	assert.Equal(t, http.StatusOK, response.Code)
	assert.Contains(t, response.Body.String(), "managed-route-request")
	assert.NotContains(t, response.Body.String(), "GROUP_MANAGER_READ_ONLY")
}

func TestDataMaskingRoutesEnforceAdminRoleAndPATScope(t *testing.T) {
	previousDB, previousLogDB := model.DB, model.LOG_DB
	previousMainType, previousLogType := common.MainDatabaseType(), common.LogDatabaseType()
	previousRedis := common.RedisEnabled
	previousSecret := common.SessionSecret
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&model.User{},
		&model.UserSession{},
		&model.UserAccessToken{},
		&model.GroupManagerScope{},
		&model.GroupAlias{},
		&model.Option{},
		&model.Log{},
		&model.QuotaData{},
	))
	require.NoError(t, model.MigrateDataMaskingStats(db))
	model.DB, model.LOG_DB = db, db
	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)
	common.RedisEnabled = false
	common.SessionSecret = "data-masking-router-test-secret"
	t.Cleanup(func() {
		model.DB, model.LOG_DB = previousDB, previousLogDB
		common.SetDatabaseTypes(previousMainType, previousLogType)
		common.RedisEnabled = previousRedis
		common.SessionSecret = previousSecret
		if sqlDB, dbErr := db.DB(); dbErr == nil {
			_ = sqlDB.Close()
		}
	})

	commonUser := model.User{
		Username: "dm-common", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "dm-common-aff",
	}
	groupMgr := model.User{
		Username: "dm-group-mgr", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "dm-mgr-aff",
	}
	adminUser := model.User{
		Username: "dm-admin", Password: "password", Role: common.RoleAdminUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "dm-admin-aff",
	}
	rootUser := model.User{
		Username: "dm-root", Password: "password", Role: common.RoleRootUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "dm-root-aff",
	}
	require.NoError(t, db.Create(&commonUser).Error)
	require.NoError(t, db.Create(&groupMgr).Error)
	require.NoError(t, db.Create(&adminUser).Error)
	require.NoError(t, db.Create(&rootUser).Error)
	require.NoError(t, db.Create(&model.GroupManagerScope{UserId: groupMgr.Id, GroupName: "vip"}).Error)

	now := common.GetTimestamp()
	stateReplaced := model.LogDataMaskingReplaced
	other := model.NewLogOther()
	other.SetAdmin("data_masking", map[string]any{"mode": "replace", "replaced": 1})
	other.SetRoot("upstream_secret_debug", "root-only-marker")
	require.NoError(t, db.Create(&model.Log{
		UserId: commonUser.Id, Username: commonUser.Username, CreatedAt: now - 60,
		Type: model.LogTypeConsume, TokenId: 501, TokenName: "default",
		ModelName: "gpt-6.1-sol", Group: "vip", RequestId: "req-dm-auth",
		DataMaskingState: &stateReplaced, Other: other.JSONString(),
	}).Error)
	require.NoError(t, db.Create(&model.DataMaskingLogItem{
		ItemHash: "hash-dm-auth-1", LogId: 1, CreatedAt: now - 60, LogType: model.LogTypeConsume,
		UserId: commonUser.Id, Username: commonUser.Username, TokenId: 501, TokenName: "default",
		UseGroup: "vip", Category: "dictionary", Action: "replaced", ValueKey: "vk1", Preview: "星辰科技", HitCount: 1,
	}).Error)

	commonSession, err := service.CreateLoginSession(commonUser.Id, "password", "127.0.0.1", "test")
	require.NoError(t, err)
	mgrSession, err := service.CreateLoginSession(groupMgr.Id, "password", "127.0.0.1", "test")
	require.NoError(t, err)
	adminSession, err := service.CreateLoginSession(adminUser.Id, "password", "127.0.0.1", "test")
	require.NoError(t, err)
	rootSession, err := service.CreateLoginSession(rootUser.Id, "password", "127.0.0.1", "test")
	require.NoError(t, err)

	makePAT := func(userID int, scopes ...string) string {
		suffix, kErr := common.GenerateRandomCharsKey(43)
		require.NoError(t, kErr)
		raw := model.AccessTokenPrefix + suffix
		pat := &model.UserAccessToken{
			Name: "dm-pat", TokenHash: model.AccessTokenFingerprint(raw),
			TokenHint: model.AccessTokenHint(raw), ExpiresAt: now + 3600,
		}
		require.NoError(t, pat.SetScopes(scopes))
		require.NoError(t, model.CreateUserAccessToken(userID, pat, service.AccessTokenMaxPerUser))
		return raw
	}
	adminPATNoScope := makePAT(adminUser.Id, "audit:read")
	adminPATWithLogRead := makePAT(adminUser.Id, "log:read")
	mgrPATWithLogRead := makePAT(groupMgr.Id, "log:read")

	gin.SetMode(gin.TestMode)
	engine := gin.New()
	SetApiRouter(engine)
	SetRelayRouter(engine)

	doGet := func(path, bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		return rec
	}

	for _, endpoint := range []string{
		"/api/data_masking/dashboard",
		"/api/data_masking/item_logs?category=dictionary",
		"/api/data?start_timestamp=1&end_timestamp=9999999999",
		"/api/data/?start_timestamp=1&end_timestamp=9999999999",
	} {
		assert.Equal(t, http.StatusUnauthorized, doGet(endpoint, "").Code, endpoint)
		assert.Equal(t, http.StatusForbidden, doGet(endpoint, commonSession.AccessToken).Code, endpoint)
		assert.Equal(t, http.StatusForbidden, doGet(endpoint, mgrSession.AccessToken).Code, "group manager must not access %s", endpoint)
		assert.Equal(t, http.StatusForbidden, doGet(endpoint, mgrPATWithLogRead).Code, "group manager PAT must not access %s", endpoint)
		assert.Equal(t, http.StatusForbidden, doGet(endpoint, adminPATNoScope).Code, "admin PAT without log:read must be rejected on %s", endpoint)
		okRec := doGet(endpoint, adminPATWithLogRead)
		assert.Equal(t, http.StatusOK, okRec.Code, "admin PAT with log:read must succeed on %s", endpoint)
		assert.Contains(t, okRec.Body.String(), `"success":true`, endpoint)
	}

	// Admin receives data_masking report but never root_info; Root receives both.
	adminLogsRec := doGet("/api/data_masking/item_logs?category=dictionary", adminSession.AccessToken)
	assert.Equal(t, http.StatusOK, adminLogsRec.Code)
	assert.Contains(t, adminLogsRec.Body.String(), "req-dm-auth")
	assert.NotContains(t, adminLogsRec.Body.String(), "root-only-marker")

	rootLogsRec := doGet("/api/data_masking/item_logs?category=dictionary", rootSession.AccessToken)
	assert.Equal(t, http.StatusOK, rootLogsRec.Code)
	assert.Contains(t, rootLogsRec.Body.String(), "root-only-marker")

	// Negative page and malformed timestamp are rejected; huge page does not overflow.
	negPageRec := doGet("/api/data_masking/item_logs?category=dictionary&p=-1", adminSession.AccessToken)
	assert.Contains(t, negPageRec.Body.String(), `"success":false`)
	badTsRec := doGet("/api/data_masking/dashboard?start_timestamp=invalid", adminSession.AccessToken)
	assert.Contains(t, badTsRec.Body.String(), `"success":false`)
	hugePageRec := doGet("/api/data_masking/item_logs?category=dictionary&p=999999999999", adminSession.AccessToken)
	assert.Equal(t, http.StatusOK, hugePageRec.Code)
	assert.Contains(t, hugePageRec.Body.String(), `"success":true`)
}
