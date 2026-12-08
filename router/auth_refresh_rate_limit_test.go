package router

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRefreshRouteCannotExhaustLoginProtection(t *testing.T) {
	previousRedis, previousClient := common.RedisEnabled, common.RDB
	previousCritical, previousNum := common.CriticalRateLimitEnable, common.CriticalRateLimitNum
	previousSecure, previousTurnstile := common.SessionCookieSecure, common.TurnstileCheckEnabled
	previousGlobal := common.GlobalApiRateLimitEnable
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() {
		_ = client.Close()
		common.RedisEnabled, common.RDB = previousRedis, previousClient
		common.CriticalRateLimitEnable, common.CriticalRateLimitNum = previousCritical, previousNum
		common.SessionCookieSecure, common.TurnstileCheckEnabled = previousSecure, previousTurnstile
		common.GlobalApiRateLimitEnable = previousGlobal
	})
	common.RedisEnabled, common.RDB = true, client
	common.CriticalRateLimitEnable, common.CriticalRateLimitNum = true, 2
	common.SessionCookieSecure, common.TurnstileCheckEnabled = true, false
	common.GlobalApiRateLimitEnable = false
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	require.NoError(t, engine.SetTrustedProxies(nil))
	SetApiRouter(engine)
	post := func(path, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://example.com"+path, nil)
		r.RemoteAddr = "192.0.2.95:1234"
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, r)
		return w
	}
	assert.Equal(t, http.StatusForbidden, post("/api/user/auth/refresh", "https://untrusted.example").Code)
	// Missing cookies must still fail authentication, not consume login's budget.
	for i := 0; i < 3; i++ {
		require.Equal(t, http.StatusUnauthorized, post("/api/user/auth/refresh", "http://example.com").Code)
	}
	for i := 0; i < 2; i++ {
		response := post("/api/user/login", "http://example.com")
		assert.NotEqual(t, http.StatusTooManyRequests, response.Code)
		assert.Contains(t, response.Body.String(), `"success":false`)
	}
	assert.Equal(t, http.StatusTooManyRequests, post("/api/user/login", "http://example.com").Code)
}
