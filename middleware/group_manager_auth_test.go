package middleware

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func setupGroupManagerAuthTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	previousDB := model.DB
	previousType := common.MainDatabaseType()
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.GroupManagerScope{}))
	model.DB = db
	common.SetMainDatabaseType(common.DatabaseTypeSQLite)
	t.Cleanup(func() {
		model.DB = previousDB
		common.SetMainDatabaseType(previousType)
		sqlDB, err := db.DB()
		if err == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func performTokenManagementAuth(t *testing.T, userID int, role int) (*httptest.ResponseRecorder, model.TokenScope, bool) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	called := false
	var scope model.TokenScope
	engine := gin.New()
	engine.GET("/api/token/", func(c *gin.Context) {
		c.Set("id", userID)
		c.Set("role", role)
	}, TokenManagementAuth(), func(c *gin.Context) {
		called = true
		scope, _ = common.GetContextKeyType[model.TokenScope](c, constant.ContextKeyTokenManagementScope)
		c.Status(http.StatusNoContent)
	})
	engine.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/token/", nil))
	return recorder, scope, called
}

func TestTokenManagementAuthBuildsExplicitOwnershipScopes(t *testing.T) {
	setupGroupManagerAuthTestDB(t)
	gin.SetMode(gin.TestMode)

	recorder, scope, called := performTokenManagementAuth(t, 11, common.RoleCommonUser)
	assert.True(t, called)
	assert.Equal(t, http.StatusNoContent, recorder.Code)
	assert.Equal(t, model.UserTokenScope(11), scope)

	recorder, scope, called = performTokenManagementAuth(t, 99, common.RoleRootUser)
	assert.True(t, called)
	assert.Equal(t, http.StatusNoContent, recorder.Code)
	assert.Equal(t, model.AllUserTokenScope(), scope)
}

func TestTokenManagementAuthRejectsAnyAccountWithManagerScope(t *testing.T) {
	db := setupGroupManagerAuthTestDB(t)
	gin.SetMode(gin.TestMode)
	for _, test := range []struct {
		name   string
		userID int
		role   int
	}{
		{name: "common manager", userID: 21, role: common.RoleCommonUser},
		{name: "stale admin scope", userID: 22, role: common.RoleAdminUser},
		{name: "stale root scope", userID: 23, role: common.RoleRootUser},
	} {
		t.Run(test.name, func(t *testing.T) {
			require.NoError(t, db.Create(&model.GroupManagerScope{UserId: test.userID, GroupName: "project"}).Error)
			recorder, _, called := performTokenManagementAuth(t, test.userID, test.role)
			assert.False(t, called)
			assert.Equal(t, http.StatusForbidden, recorder.Code)
			assert.Contains(t, recorder.Body.String(), "GROUP_MANAGER_READ_ONLY")
		})
	}
}

func TestRejectGroupManagerReadsDatabaseOnEveryRequest(t *testing.T) {
	db := setupGroupManagerAuthTestDB(t)
	gin.SetMode(gin.TestMode)
	userID := 31

	request := func() *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		engine := gin.New()
		engine.GET("/api/log/self", func(c *gin.Context) { c.Set("id", userID) }, RejectGroupManager(), func(c *gin.Context) {
			c.Status(http.StatusNoContent)
		})
		engine.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/log/self", nil))
		return recorder
	}

	assert.Equal(t, http.StatusNoContent, request().Code)
	require.NoError(t, db.Create(&model.GroupManagerScope{UserId: userID, GroupName: "project"}).Error)
	assert.Equal(t, http.StatusForbidden, request().Code)
	require.NoError(t, db.Where("user_id = ?", userID).Delete(&model.GroupManagerScope{}).Error)
	assert.Equal(t, http.StatusNoContent, request().Code)
}
