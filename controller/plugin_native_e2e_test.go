package controller

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	pluginruntime "github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/relay"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/ratio_setting"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type nativeRouteBilling struct {
	events      []string
	preConsumed int
	userID      int
	settled     bool
}

func (b *nativeRouteBilling) ReserveStreamingQuota(int) error { return nil }

func (b *nativeRouteBilling) Settle(int) error {
	b.events = append(b.events, "settle")
	b.settled = true
	return nil
}

func (b *nativeRouteBilling) Refund(*gin.Context) {
	b.events = append(b.events, "refund")
	if !b.settled && b.preConsumed > 0 {
		_ = model.IncreaseUserQuota(b.userID, b.preConsumed, true)
		b.preConsumed = 0
	}
}

func (b *nativeRouteBilling) NeedsRefund() bool {
	return !b.settled && b.preConsumed > 0
}

func (b *nativeRouteBilling) GetPreConsumedQuota() int {
	return b.preConsumed
}

func (b *nativeRouteBilling) Reserve(quota int) error {
	b.events = append(b.events, "reserve")
	if err := model.DecreaseUserQuota(b.userID, quota, true); err != nil {
		return err
	}
	b.preConsumed = quota
	return nil
}

// ReserveBeforeSubmit holds nothing: this fixture charges in Reserve once the
// upstream has accepted.
func (*nativeRouteBilling) ReserveBeforeSubmit(int) error { return nil }

func TestKlingNativeRouteSubmitPollSettleAndQuery(t *testing.T) {
	gin.SetMode(gin.TestMode)
	service.InitHttpClient()

	previousDB := model.DB
	previousLogDB := model.LOG_DB
	previousMemoryCache := common.MemoryCacheEnabled
	previousBatchUpdate := common.BatchUpdateEnabled
	previousLogConsume := common.LogConsumeEnabled
	previousRedisEnabled := common.RedisEnabled
	database, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, database.AutoMigrate(&model.User{}, &model.Channel{}, &model.Task{}, &model.Log{}))
	model.DB = database
	model.LOG_DB = database
	common.MemoryCacheEnabled = false
	common.BatchUpdateEnabled = false
	common.LogConsumeEnabled = false
	common.RedisEnabled = false
	previousModelRatios := ratio_setting.ModelRatio2JSONString()
	require.NoError(t, ratio_setting.UpdateModelRatioByJSONString(`{"kling-v1":1}`))
	t.Cleanup(func() {
		model.DB = previousDB
		model.LOG_DB = previousLogDB
		common.MemoryCacheEnabled = previousMemoryCache
		common.BatchUpdateEnabled = previousBatchUpdate
		common.LogConsumeEnabled = previousLogConsume
		common.RedisEnabled = previousRedisEnabled
		require.NoError(t, ratio_setting.UpdateModelRatioByJSONString(previousModelRatios))
	})
	require.NoError(t, database.Create(&model.User{
		Id:       7,
		Username: "native-route-user",
		Group:    "default",
		Quota:    1_000_000,
	}).Error)

	var submitCalls atomic.Int32
	var queryCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/kling/v1/videos/text2video":
			submitCalls.Add(1)
			body, readErr := io.ReadAll(r.Body)
			if !assert.NoError(t, readErr) {
				http.Error(w, "read request", http.StatusInternalServerError)
				return
			}
			assert.Contains(t, string(body), `"model_name":"kling-v1"`)
			_, _ = io.WriteString(w, `{"code":0,"message":"","data":{"task_id":"kling-private-1","task_status":"submitted"}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/kling/v1/videos/text2video/kling-private-1":
			queryCalls.Add(1)
			_, _ = io.WriteString(w, `{"code":0,"message":"","data":{"task_id":"kling-private-1","task_status":"succeed","task_status_msg":"","task_result":{"videos":[{"id":"video-private","url":"https://cdn.example/video.mp4","duration":"5"}]},"final_unit_deduction":"1"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	channel := model.Channel{
		Type:    constant.ChannelTypeKling,
		Name:    "kling-native-e2e",
		Key:     "sk-test",
		BaseURL: &upstream.URL,
		Status:  common.ChannelStatusEnabled,
		Models:  "kling-v1",
		Group:   "default",
	}
	require.NoError(t, database.Create(&channel).Error)

	generation := pluginruntime.DefaultRegistry.Generation()
	require.NotNil(t, generation)
	submitBinding, found := generation.LookupDeclaredRoute(http.MethodPost, "/kling/v1/videos/text2video")
	require.True(t, found)
	require.Equal(t, "kling", submitBinding.Plugin.Meta.Key)

	submitRecorder := httptest.NewRecorder()
	submitContext, _ := gin.CreateTestContext(submitRecorder)
	submitContext.Request = httptest.NewRequest(
		http.MethodPost,
		"/kling/v1/videos/text2video",
		bytes.NewBufferString(`{"model_name":"kling-v1","prompt":"a lighthouse"}`),
	)
	submitContext.Request.Header.Set("Content-Type", "application/json")
	submitContext.Set(pluginruntime.ContextKeyPinnedRoute, pluginruntime.PinnedRoute{
		Generation: generation,
		Plugin:     submitBinding.Plugin,
		Route:      submitBinding.Route,
	})
	common.SetContextKey(submitContext, constant.ContextKeyUserId, 7)
	common.SetContextKey(submitContext, constant.ContextKeyUserGroup, "default")
	common.SetContextKey(submitContext, constant.ContextKeyUsingGroup, "default")
	common.SetContextKey(submitContext, constant.ContextKeyTokenGroup, "default")
	common.SetContextKey(submitContext, constant.ContextKeyUserQuota, 1_000_000)

	middleware.PrepareTaskPluginRoute()(submitContext)
	require.False(t, submitContext.IsAborted(), submitRecorder.Body.String())
	require.Equal(t, "kling-v1", submitContext.GetString("resolved_task_model"))
	require.Equal(t, "text_to_video", submitContext.GetString("task_action"))
	require.Nil(t, middleware.SetupContextForSelectedChannel(submitContext, &channel, "kling-v1"))

	billing := &nativeRouteBilling{userID: 7}
	relayInfo := &relaycommon.RelayInfo{
		UserId:          7,
		UserGroup:       "default",
		UsingGroup:      "default",
		UserQuota:       1_000_000,
		TokenGroup:      "default",
		OriginModelName: "kling-v1",
		Billing:         billing,
		TaskRelayInfo: &relaycommon.TaskRelayInfo{
			Action:        submitContext.GetString("task_action"),
			PublicTaskID:  "task_kling_public",
			LockedChannel: &channel,
		},
	}

	outcome, taskErr := executeTaskSubmissionWith(submitContext, relayInfo, relay.RelayTaskSubmit)
	require.Nil(t, taskErr)
	require.NotNil(t, outcome)
	require.Equal(t, []string{"reserve", "settle"}, billing.events)
	require.False(t, submitContext.Writer.Written())

	presentTaskSubmission(submitContext, outcome)
	require.Equal(t, http.StatusOK, submitRecorder.Code)
	assert.Contains(t, submitRecorder.Body.String(), `"task_id":"task_kling_public"`)
	assert.NotContains(t, submitRecorder.Body.String(), "kling-private-1")
	assert.Equal(t, int32(1), submitCalls.Load())

	var persisted model.Task
	require.NoError(t, database.Where("task_id = ?", "task_kling_public").First(&persisted).Error)
	assert.Equal(t, constant.TaskPlatform("kling"), persisted.Platform)
	assert.Equal(t, "kling-private-1", persisted.PrivateData.UpstreamTaskID)
	assert.Equal(t, model.TaskStatus(model.TaskStatusNotStart), persisted.Status)

	previousAdaptorFactory := service.GetTaskAdaptorFunc
	service.GetTaskAdaptorFunc = func(platform constant.TaskPlatform) service.TaskPollingAdaptor {
		return relay.GetTaskAdaptor(platform)
	}
	t.Cleanup(func() { service.GetTaskAdaptorFunc = previousAdaptorFactory })
	service.DispatchPlatformUpdate(
		context.Background(),
		persisted.Platform,
		map[int][]string{channel.Id: {"kling-private-1"}},
		map[string]*model.Task{"kling-private-1": &persisted},
	)

	require.NoError(t, database.Where("task_id = ?", "task_kling_public").First(&persisted).Error)
	assert.Equal(t, model.TaskStatus(model.TaskStatusSuccess), persisted.Status)
	assert.Equal(t, "100%", persisted.Progress)
	assert.Equal(t, 1, persisted.Quota)
	assert.Equal(t, int32(1), queryCalls.Load())
	var settledUser model.User
	require.NoError(t, database.First(&settledUser, 7).Error)
	assert.Equal(t, 999_999, settledUser.Quota)

	queryBinding, found := generation.LookupDeclaredRoute(http.MethodGet, "/kling/v1/videos/text2video/:task_id")
	require.True(t, found)
	queryRecorder := httptest.NewRecorder()
	queryContext, _ := gin.CreateTestContext(queryRecorder)
	queryContext.Request = httptest.NewRequest(http.MethodGet, "/kling/v1/videos/text2video/task_kling_public", nil)
	queryContext.Params = gin.Params{{Key: "task_id", Value: "task_kling_public"}}
	queryContext.Set(pluginruntime.ContextKeyPinnedRoute, pluginruntime.PinnedRoute{
		Generation: generation,
		Plugin:     queryBinding.Plugin,
		Route:      queryBinding.Route,
	})
	common.SetContextKey(queryContext, constant.ContextKeyUserId, 7)

	middleware.PrepareTaskPluginRoute()(queryContext)

	require.True(t, queryContext.IsAborted())
	require.Equal(t, http.StatusOK, queryRecorder.Code)
	assert.Contains(t, queryRecorder.Body.String(), `"task_id":"task_kling_public"`)
	assert.Contains(t, queryRecorder.Body.String(), `"task_status":"succeed"`)
	assert.NotContains(t, queryRecorder.Body.String(), "kling-private-1")
	assert.NotContains(t, queryRecorder.Body.String(), upstream.URL)
}

type decisionTransport func(*http.Request) (*http.Response, error)

func (f decisionTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// decisionVendor answers one upstream attempt; cancel cancels the client request.
type decisionVendor func(attempt int, r *http.Request, cancel context.CancelFunc) (*http.Response, error)

func decisionVendorReply(status int, body string) decisionVendor {
	return func(_ int, r *http.Request, _ context.CancelFunc) (*http.Response, error) {
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(bytes.NewBufferString(body)),
			Request:    r,
		}, nil
	}
}

// The Alibaba decision plugin is uploaded rather than embedded. Every standard
// Bailian endpoint goes through the host relay client, whose transport answers
// in process, so no request leaves the machine.
func TestAlibabaDecisionNativeRouteSettlesAcrossStandardEndpoints(t *testing.T) {
	gin.SetMode(gin.TestMode)
	service.InitHttpClient()
	client := service.GetHttpClient()
	require.NotNil(t, client)
	previousTransport := client.Transport
	var vendor decisionVendor
	var attempts int
	var cancelClient context.CancelFunc
	client.Transport = decisionTransport(func(r *http.Request) (*http.Response, error) {
		attempts++
		if vendor == nil {
			return nil, errors.New("unexpected upstream request to " + r.URL.Host)
		}
		return vendor(attempts, r, cancelClient)
	})
	t.Cleanup(func() { client.Transport = previousTransport })

	database, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := database.DB()
	require.NoError(t, err)
	// Every pooled connection to ":memory:" would open a separate empty database.
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, database.AutoMigrate(&model.User{}, &model.Token{}, &model.Channel{}, &model.Task{}, &model.Log{}))
	previousDB, previousLogDB := model.DB, model.LOG_DB
	previousMemoryCache, previousBatchUpdate, previousLogConsume, previousRedis := common.MemoryCacheEnabled, common.BatchUpdateEnabled, common.LogConsumeEnabled, common.RedisEnabled
	previousRetryTimes := common.RetryTimes
	model.DB, model.LOG_DB = database, database
	common.MemoryCacheEnabled, common.BatchUpdateEnabled, common.LogConsumeEnabled, common.RedisEnabled = false, false, true, false
	// One retry shows that a failed attempt never adds a second charge.
	common.RetryTimes = 1
	t.Cleanup(func() {
		model.DB, model.LOG_DB = previousDB, previousLogDB
		common.MemoryCacheEnabled, common.BatchUpdateEnabled, common.LogConsumeEnabled, common.RedisEnabled = previousMemoryCache, previousBatchUpdate, previousLogConsume, previousRedis
		common.RetryTimes = previousRetryTimes
	})
	// $2 per million input tokens; with QuotaPerUnit 500000 a token costs one quota unit.
	require.Equal(t, 500000.0, common.QuotaPerUnit)
	withTieredBillingConfig(t,
		map[string]string{"decision-model-preview": "tiered_expr"},
		map[string]string{"decision-model-preview": `tier("base", u("input_tokens") * 2 / 1000000)`})

	source, err := os.ReadFile("../plugins/custom/alibaba-decision/plugin.js")
	require.NoError(t, err)
	registry := pluginruntime.NewRegistry()
	plugin, err := registry.Register(string(source), pluginruntime.Options{})
	require.NoError(t, err)
	generation := registry.Generation()
	binding, found := generation.LookupDeclaredRoute(http.MethodPost, "/alibaba-decision/v1/systemone")
	require.True(t, found)
	require.Same(t, plugin, binding.Plugin)

	const initialQuota = 1_000_000
	user := model.User{Id: 7, Username: "decision-user", Group: "default", Quota: initialQuota}
	require.NoError(t, database.Create(&user).Error)
	token := model.Token{UserId: user.Id, Key: "decision-token-key", Name: "decision", Status: common.TokenStatusEnabled, ExpiredTime: -1, RemainQuota: initialQuota}
	require.NoError(t, database.Create(&token).Error)

	// The client's member order is not sorted in either state or questions.
	const state = `{"ticket_id":"T-1001","content":"订单支付后超过 24 小时仍未到账"}`
	const questions = `{"severity":{"type":"score","criteria":["轻微","严重"]},"department":{"type":"choice","criteria":{"billing":"账单","technical":"故障"}},"escalate":{"type":"noul"}}`
	const requestBody = `{"model":"decision-model-preview","state":` + state + `,"questions":` + questions + `}`
	// Submission reserves one token per UTF-16 code unit of state and questions.
	reserved := len([]rune(state)) + len([]rune(questions))
	vendorBody := func(usage string) string {
		return `{"model":"decision-model-preview","request_id":"vendor-request-1","answers":{` +
			`"severity":{"type":"score","score":0.9,"confidence":0.8,"legend":{"0":"轻微","1":"严重"},"probabilities":{"0":0.1,"1":0.9}},` +
			`"department":{"type":"choice","choice":"billing","confidence":0.88,"probabilities":{"billing":0.94,"technical":0.06}},` +
			`"escalate":{"type":"noul","noul":0.99}}` + usage + `,"latency_ms":52.9}`
	}

	type submission struct {
		recorder *httptest.ResponseRecorder
		taskID   string
		attempts int
	}
	submit := func(t *testing.T, baseURL, body string, respond decisionVendor) submission {
		t.Helper()
		channel := model.Channel{
			Type:    constant.ChannelTypeTaskPlugin,
			Name:    "bailian-decision",
			Key:     "sk-standard",
			BaseURL: &baseURL,
			Status:  common.ChannelStatusEnabled,
			Models:  "decision-model-preview",
			Group:   "default",
			Setting: common.GetPointer(`{"task_plugin_key":"alibaba-decision"}`),
		}
		require.NoError(t, database.Create(&channel).Error)
		requestCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		vendor, attempts, cancelClient = respond, 0, cancel
		defer func() { vendor, cancelClient = nil, nil }()

		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodPost, "/alibaba-decision/v1/systemone", bytes.NewBufferString(body)).WithContext(requestCtx)
		c.Request.Header.Set("Content-Type", "application/json")
		c.Set(pluginruntime.ContextKeyPinnedRoute, pluginruntime.PinnedRoute{Generation: generation, Plugin: binding.Plugin, Route: binding.Route})
		c.Set("username", user.Username)
		common.SetContextKey(c, constant.ContextKeyUserId, user.Id)
		common.SetContextKey(c, constant.ContextKeyUserGroup, "default")
		common.SetContextKey(c, constant.ContextKeyUsingGroup, "default")
		common.SetContextKey(c, constant.ContextKeyTokenGroup, "default")
		common.SetContextKey(c, constant.ContextKeyUserQuota, initialQuota)

		middleware.PrepareTaskPluginRoute()(c)
		if c.IsAborted() {
			return submission{recorder: recorder, attempts: attempts}
		}
		require.Nil(t, middleware.SetupContextForSelectedChannel(c, &channel, "decision-model-preview"))
		info := &relaycommon.RelayInfo{
			UserId: user.Id, UserGroup: "default", UsingGroup: "default", TokenGroup: "default",
			TokenId: token.Id, TokenKey: token.Key, OriginModelName: "decision-model-preview",
			TaskRelayInfo: &relaycommon.TaskRelayInfo{Action: c.GetString("task_action"), PublicTaskID: model.GenerateTaskID(), LockedChannel: &channel},
		}
		info.UserSetting.BillingPreference = "wallet_only"
		outcome, taskErr := executeTaskSubmissionWith(c, info, relay.RelayTaskSubmit)
		if taskErr != nil {
			respondTaskSubmissionError(c, taskErr)
		} else {
			presentTaskSubmission(c, outcome)
		}
		return submission{recorder: recorder, taskID: info.PublicTaskID, attempts: attempts}
	}
	balances := func(t *testing.T) (int, int) {
		t.Helper()
		var currentUser model.User
		require.NoError(t, database.First(&currentUser, user.Id).Error)
		var currentToken model.Token
		require.NoError(t, database.First(&currentToken, token.Id).Error)
		return currentUser.Quota, currentToken.RemainQuota
	}
	consumeLog := func(t *testing.T, taskID string) (model.Log, map[string]any, bool) {
		t.Helper()
		if taskID == "" {
			return model.Log{}, nil, false
		}
		var logs []model.Log
		require.NoError(t, database.Where("type = ? AND other LIKE ?", model.LogTypeConsume, "%"+taskID+"%").Find(&logs).Error)
		if len(logs) == 0 {
			return model.Log{}, nil, false
		}
		require.Len(t, logs, 1)
		var other map[string]any
		require.NoError(t, common.UnmarshalJsonStr(logs[0].Other, &other))
		return logs[0], other, true
	}

	// https://help.aliyun.com/zh/model-studio/base-url
	endpoints := []string{
		"https://llm-ws.cn-beijing.maas.aliyuncs.com",
		"https://llm-ws.ap-southeast-1.maas.aliyuncs.com",
		"https://llm-ws.ap-northeast-1.maas.aliyuncs.com",
		"https://llm-ws.eu-central-1.maas.aliyuncs.com",
		"https://llm-ws.us-east-1.maas.aliyuncs.com",
		"https://llm-ws.cn-hongkong.maas.aliyuncs.com/compatible-mode/v1",
		"https://trial.cn-beijing.maas.aliyuncs.com",
		"https://trial.ap-southeast-1.maas.aliyuncs.com",
		"https://trial.cn-hongkong.maas.aliyuncs.com",
		"https://dashscope.aliyuncs.com/compatible-mode/v1",
		"https://dashscope-intl.aliyuncs.com",
		"https://dashscope-us.aliyuncs.com",
		"https://cn-hongkong.dashscope.aliyuncs.com",
	}
	for _, endpoint := range endpoints {
		t.Run("settles measured usage via "+endpoint, func(t *testing.T) {
			wantURL := strings.TrimSuffix(endpoint, "/compatible-mode/v1") + "/compatible-mode/v1/systemone"
			var upstreamBody string
			userBefore, tokenBefore := balances(t)
			result := submit(t, endpoint, requestBody, func(_ int, r *http.Request, _ context.CancelFunc) (*http.Response, error) {
				assert.Equal(t, wantURL, r.URL.String())
				assert.Equal(t, "Bearer sk-standard", r.Header.Get("Authorization"))
				body, readErr := io.ReadAll(r.Body)
				assert.NoError(t, readErr)
				upstreamBody = string(body)
				return decisionVendorReply(http.StatusOK, vendorBody(`,"usage":{"input_tokens":125}`))(0, r, nil)
			})
			require.Equal(t, http.StatusOK, result.recorder.Code, result.recorder.Body.String())
			assert.Equal(t, 1, result.attempts)
			assert.Equal(t, requestBody, upstreamBody, "the client's member order reaches the vendor")
			assert.Contains(t, result.recorder.Body.String(), `"request_id":"vendor-request-1"`)
			assert.Contains(t, result.recorder.Body.String(), `"choice":"billing"`)

			userAfter, tokenAfter := balances(t)
			assert.Equal(t, 125, userBefore-userAfter)
			assert.Equal(t, 125, tokenBefore-tokenAfter)
			var task model.Task
			require.NoError(t, database.Where("task_id = ?", result.taskID).First(&task).Error)
			assert.Equal(t, model.TaskStatus(model.TaskStatusSuccess), task.Status)
			assert.Equal(t, 125, task.Quota)
			assert.Empty(t, task.Data, "the decision result is not retained")
			assert.Empty(t, task.Properties.Input, "the request payload is not retained")
			log, other, found := consumeLog(t, result.taskID)
			require.True(t, found)
			assert.Equal(t, 125, log.Quota)
			assert.Equal(t, token.Id, log.TokenId)
			assert.NotContains(t, log.Content, "T-1001")
			assert.Equal(t, float64(125), other["usage_facts"].(map[string]any)["input_tokens"])
			assert.Equal(t, "vendor-request-1", other["root_info"].(map[string]any)["upstream_task_id"])
		})
	}

	outcomes := []struct {
		name          string
		baseURL       string
		body          string
		respond       decisionVendor
		status        int
		attempts      int
		charged       int
		pendingReview bool
		errorContains string
	}{
		{name: "missing usage is not charged from the estimate", respond: decisionVendorReply(http.StatusOK, vendorBody(``)), status: http.StatusOK, attempts: 1, pendingReview: true},
		{name: "usage beyond the context limit is not charged", respond: decisionVendorReply(http.StatusOK, vendorBody(`,"usage":{"input_tokens":65537}`)), status: http.StatusOK, attempts: 1, pendingReview: true},
		{name: "explicit zero usage is charged as zero", respond: decisionVendorReply(http.StatusOK, vendorBody(`,"usage":{"input_tokens":0}`)), status: http.StatusOK, attempts: 1},
		{name: "upstream 500 then success charges once", status: http.StatusOK, attempts: 2, charged: 125,
			respond: func(attempt int, r *http.Request, cancel context.CancelFunc) (*http.Response, error) {
				if attempt == 1 {
					return decisionVendorReply(http.StatusInternalServerError, `{"error":{"message":"internal"}}`)(attempt, r, cancel)
				}
				return decisionVendorReply(http.StatusOK, vendorBody(`,"usage":{"input_tokens":125}`))(attempt, r, cancel)
			}},
		{name: "upstream 401 is refunded", respond: decisionVendorReply(http.StatusUnauthorized, `{"error":{"message":"Incorrect API key provided.","code":"invalid_api_key"}}`), status: http.StatusUnauthorized, attempts: 2, errorContains: "Incorrect API key provided"},
		{name: "upstream 403 is refunded", respond: decisionVendorReply(http.StatusForbidden, `{"error":{"message":"Model access denied.","code":"AccessDenied"}}`), status: http.StatusForbidden, attempts: 2, errorContains: "Model access denied"},
		{name: "upstream 429 is refunded", respond: decisionVendorReply(http.StatusTooManyRequests, `{"error":{"message":"Requests rate limit exceeded","code":"Throttling"}}`), status: http.StatusTooManyRequests, attempts: 2},
		{name: "upstream 422 is refunded", respond: decisionVendorReply(http.StatusUnprocessableEntity, `{"detail":"questions.q: invalid"}`), status: http.StatusUnprocessableEntity, attempts: 2, errorContains: "questions.q"},
		{name: "response without answers is refunded", respond: decisionVendorReply(http.StatusOK, `{"model":"decision-model-preview","usage":{"input_tokens":125}}`), status: http.StatusBadGateway, attempts: 2},
		{name: "transport timeout is refunded", status: http.StatusInternalServerError, attempts: 2,
			respond: func(int, *http.Request, context.CancelFunc) (*http.Response, error) {
				return nil, context.DeadlineExceeded
			}},
		{name: "client cancellation is refunded", status: http.StatusRequestTimeout, attempts: 1,
			respond: func(_ int, r *http.Request, cancel context.CancelFunc) (*http.Response, error) {
				cancel()
				return nil, r.Context().Err()
			}},
		{name: "invalid request never reaches the vendor", body: `{"model":"decision-model-preview","state":"x","questions":{"q":{"type":"choice","criteria":{}}}}`, status: http.StatusBadRequest, errorContains: "Choice criteria"},
		{name: "Token Plan endpoint never reaches the vendor", baseURL: "https://token-plan.cn-beijing.maas.aliyuncs.com/compatible-mode/v1", status: http.StatusBadRequest, errorContains: "Token Plan and Coding Plan endpoints are not supported"},
	}
	for _, tc := range outcomes {
		t.Run(tc.name, func(t *testing.T) {
			baseURL, body := endpoints[0], requestBody
			if tc.baseURL != "" {
				baseURL = tc.baseURL
			}
			if tc.body != "" {
				body = tc.body
			}
			userBefore, tokenBefore := balances(t)
			result := submit(t, baseURL, body, tc.respond)
			require.Equal(t, tc.status, result.recorder.Code, result.recorder.Body.String())
			assert.Equal(t, tc.attempts, result.attempts)
			// A failed submission refunds its reservation asynchronously.
			assert.Eventually(t, func() bool {
				userAfter, tokenAfter := balances(t)
				return userBefore-userAfter == tc.charged && tokenBefore-tokenAfter == tc.charged
			}, 2*time.Second, 10*time.Millisecond, "wallet and token must each be charged %d", tc.charged)

			log, other, found := consumeLog(t, result.taskID)
			if tc.status != http.StatusOK {
				assert.False(t, found, "a failed submission writes no consume log")
				var count int64
				require.NoError(t, database.Model(&model.Task{}).Where("task_id = ?", result.taskID).Count(&count).Error)
				assert.Zero(t, count, "a failed submission persists no task")
				if tc.status == http.StatusRequestTimeout {
					return // the client is gone; nobody reads this body
				}
				var errorBody map[string]any
				require.NoError(t, common.Unmarshal(result.recorder.Body.Bytes(), &errorBody), result.recorder.Body.String())
				assert.Contains(t, errorBody, "error", "the plugin renders native errors")
				if tc.errorContains != "" {
					assert.Contains(t, result.recorder.Body.String(), tc.errorContains)
				}
				assert.NotContains(t, result.recorder.Body.String(), "sk-standard")
				return
			}
			require.True(t, found)
			assert.Equal(t, tc.charged, log.Quota)
			adminInfo, _ := other["admin_info"].(map[string]any)
			if tc.pendingReview {
				assert.Equal(t, "pending_review", adminInfo["token_billing_status"])
				assert.Equal(t, float64(reserved), adminInfo["estimated_usage_facts"].(map[string]any)["input_tokens"])
				assert.NotContains(t, other, "usage_facts")
				assert.Contains(t, log.Content, "pending review")
				return
			}
			assert.NotContains(t, adminInfo, "token_billing_status")
			assert.Equal(t, float64(tc.charged), other["usage_facts"].(map[string]any)["input_tokens"])
		})
	}
}
