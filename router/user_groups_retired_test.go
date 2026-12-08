package router

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

func TestAnonymousUserGroupsRouteIsRetired(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	SetApiRouter(engine)

	routes := make(map[string]struct{}, len(engine.Routes()))
	for _, route := range engine.Routes() {
		routes[route.Method+" "+route.Path] = struct{}{}
	}
	_, hasAuthenticatedGroups := routes[http.MethodGet+" /api/user/self/groups"]
	assert.True(t, hasAuthenticatedGroups)

	request := httptest.NewRequest(http.MethodGet, "/api/user/groups", nil)
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)
	assert.Equal(t, http.StatusNotFound, response.Code)
}
