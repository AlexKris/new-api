package openai

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relaykit/dto"
	relaytypes "github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/QuantumNous/new-api/setting/ratio_setting"
	"github.com/QuantumNous/new-api/types"
	"github.com/bytedance/gopkg/util/gopool"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const realtimeTransportModel = "local-realtime-transport-fixture"

func setupRealtimeTransportBilling(t *testing.T) (*gin.Context, *relaycommon.RelayInfo, context.CancelFunc) {
	t.Helper()
	oldDB, oldLogDB := model.DB, model.LOG_DB
	oldRedis, oldBatch, oldExport, oldConsume := common.RedisEnabled, common.BatchUpdateEnabled, common.DataExportEnabled, common.LogConsumeEnabled
	oldMainType, oldLogType := common.MainDatabaseType(), common.LogDatabaseType()
	oldThreshold := common.QuotaRemindThreshold
	oldModelRatio, oldCompletionRatio := ratio_setting.ModelRatio2JSONString(), ratio_setting.CompletionRatio2JSONString()
	oldAudioRatio, oldAudioCompletionRatio := ratio_setting.AudioRatio2JSONString(), ratio_setting.AudioCompletionRatio2JSONString()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	model.DB, model.LOG_DB = db, db
	common.RedisEnabled, common.BatchUpdateEnabled, common.DataExportEnabled, common.LogConsumeEnabled = false, false, false, true
	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)
	common.QuotaRemindThreshold = -1
	t.Cleanup(func() {
		require.Eventually(t, func() bool { return gopool.WorkerCount() == 0 }, 5*time.Second, time.Millisecond)
		model.DB, model.LOG_DB = oldDB, oldLogDB
		common.RedisEnabled, common.BatchUpdateEnabled, common.DataExportEnabled, common.LogConsumeEnabled = oldRedis, oldBatch, oldExport, oldConsume
		common.SetDatabaseTypes(oldMainType, oldLogType)
		common.QuotaRemindThreshold = oldThreshold
		require.NoError(t, ratio_setting.UpdateModelRatioByJSONString(oldModelRatio))
		require.NoError(t, ratio_setting.UpdateCompletionRatioByJSONString(oldCompletionRatio))
		require.NoError(t, ratio_setting.UpdateAudioRatioByJSONString(oldAudioRatio))
		require.NoError(t, ratio_setting.UpdateAudioCompletionRatioByJSONString(oldAudioCompletionRatio))
		require.NoError(t, sqlDB.Close())
	})
	require.NoError(t, db.AutoMigrate(&model.User{}, &model.Token{}, &model.Channel{}, &model.Log{}))
	require.NoError(t, db.Create(&model.User{Id: 1, Username: "local-realtime", Quota: 1000, Group: "default"}).Error)
	require.NoError(t, db.Create(&model.Token{Id: 1, UserId: 1, Key: "local-realtime-fixture", RemainQuota: 1000, Group: "default"}).Error)
	require.NoError(t, db.Create(&model.Channel{Id: 1, Name: "local-realtime"}).Error)
	require.NoError(t, ratio_setting.UpdateModelRatioByJSONString(`{"local-realtime-transport-fixture":1}`))
	require.NoError(t, ratio_setting.UpdateCompletionRatioByJSONString(`{"local-realtime-transport-fixture":1}`))
	require.NoError(t, ratio_setting.UpdateAudioRatioByJSONString(`{"local-realtime-transport-fixture":1}`))
	require.NoError(t, ratio_setting.UpdateAudioCompletionRatioByJSONString(`{"local-realtime-transport-fixture":1}`))
	requestContext, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/v1/realtime", nil).WithContext(requestContext)
	c.Set("token_name", "local-realtime")
	common.SetContextKey(c, constant.ContextKeyDisablePayloadRetention, true)
	info := &relaycommon.RelayInfo{
		RequestId: t.Name(), UserId: 1, UserGroup: "default", UsingGroup: "default",
		TokenId: 1, TokenKey: "local-realtime-fixture",
		ChannelMeta: &relaycommon.ChannelMeta{ChannelId: 1, UpstreamModelName: realtimeTransportModel}, OriginModelName: realtimeTransportModel,
		StartTime: time.Now(), IsStream: true, IsFirstRequest: true, InputAudioFormat: "pcm16", OutputAudioFormat: "pcm16",
		UserQuota: 1000, UserSetting: dto.UserSetting{BillingPreference: "wallet_only"}, ForcePreConsume: true,
		PriceData: types.PriceData{ModelRatio: 1, CompletionRatio: 1, ModelPrice: -1, GroupRatioInfo: types.GroupRatioInfo{GroupRatio: 1}},
	}
	info.FirstResponseTime = info.StartTime
	require.Nil(t, service.PreConsumeBilling(c, 10, info))
	return c, info, cancel
}

func realtimeSocketPair(t *testing.T) (serverConn, clientConn *websocket.Conn) {
	t.Helper()
	accepted := make(chan *websocket.Conn, 1)
	upgradeErrors := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			upgradeErrors <- err
			return
		}
		accepted <- conn
	}))
	t.Cleanup(server.Close)
	client, response, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if response != nil && response.Body != nil {
		t.Cleanup(func() { _ = response.Body.Close() })
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	select {
	case conn := <-accepted:
		t.Cleanup(func() { _ = conn.Close() })
		return conn, client
	case err := <-upgradeErrors:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("local websocket upgrade did not complete")
	}
	return nil, nil
}

type realtimeTransportResult struct {
	err   *relaytypes.NewAPIError
	usage dto.RealtimeUsage
}

func runRealtimeTransport(c *gin.Context, info *relaycommon.RelayInfo) <-chan realtimeTransportResult {
	result := make(chan realtimeTransportResult, 1)
	go func() {
		err, usage := OpenaiRealtimeHandler(c, info)
		value := realtimeTransportResult{err: err}
		if usage != nil {
			value.usage = *usage
		}
		result <- value
		// Mirror the caller's cleanup too, so the regression distinguishes a
		// handler that closes and joins before returning from one that returns early.
		_ = info.ClientWs.Close()
		_ = info.TargetWs.Close()
	}()
	return result
}

func waitRealtimeTransport(t *testing.T, result <-chan realtimeTransportResult) dto.RealtimeUsage {
	t.Helper()
	select {
	case value := <-result:
		require.Nil(t, value.err)
		return value.usage
	case <-time.After(5 * time.Second):
		t.Fatal("realtime handler did not join both readers")
		return dto.RealtimeUsage{}
	}
}

func assertRealtimeTransportLedger(t *testing.T, quota int) {
	t.Helper()
	var user model.User
	var token model.Token
	var channel model.Channel
	var logs []model.Log
	require.NoError(t, model.DB.First(&user, 1).Error)
	require.NoError(t, model.DB.First(&token, 1).Error)
	require.NoError(t, model.DB.First(&channel, 1).Error)
	require.NoError(t, model.LOG_DB.Where("type = ?", model.LogTypeConsume).Find(&logs).Error)
	assert.Equal(t, 1000-quota, user.Quota)
	assert.Equal(t, quota, user.UsedQuota)
	assert.Equal(t, 1000-quota, token.RemainQuota)
	assert.Equal(t, quota, token.UsedQuota)
	assert.EqualValues(t, quota, channel.UsedQuota)
	require.Len(t, logs, 1)
	assert.Equal(t, quota, logs[0].Quota)
	assert.Equal(t, "default", logs[0].Group)
}

const realtimeTransportUsageFrame = `{"type":"response.done","response":{"usage":{"total_tokens":36,"input_tokens":36,"output_tokens":0,"input_token_details":{"text_tokens":36}}}}`

func TestRealtimeTransportConcurrentFramesAndCloseReconcile(t *testing.T) {
	c, info, _ := setupRealtimeTransportBilling(t)
	gatewayClient, client := realtimeSocketPair(t)
	target, upstream := realtimeSocketPair(t)
	info.ClientWs, info.TargetWs = gatewayClient, upstream
	result := runRealtimeTransport(c, info)
	start := make(chan struct{})
	writes := make(chan error, 2)
	go func() {
		<-start
		writes <- client.WriteMessage(websocket.TextMessage, []byte(`{"type":"session.update","session":{"instructions":"hello","tools":[]}}`))
	}()
	go func() {
		<-start
		writes <- target.WriteMessage(websocket.TextMessage, []byte(`{"type":"session.updated","session":{"input_audio_format":"g711_ulaw","output_audio_format":"g711_alaw"}}`))
	}()
	close(start)
	require.NoError(t, <-writes)
	require.NoError(t, <-writes)
	for _, peer := range []*websocket.Conn{client, target} {
		require.NoError(t, peer.SetReadDeadline(time.Now().Add(5*time.Second)))
		_, _, err := peer.ReadMessage()
		require.NoError(t, err)
	}
	for range 2 {
		require.NoError(t, target.WriteMessage(websocket.TextMessage, []byte(realtimeTransportUsageFrame)))
		_, message, err := client.ReadMessage()
		require.NoError(t, err)
		assert.JSONEq(t, realtimeTransportUsageFrame, string(message))
	}
	closeStart := make(chan struct{})
	var peers sync.WaitGroup
	peers.Add(2)
	for _, peer := range []*websocket.Conn{client, target} {
		go func(conn *websocket.Conn) {
			defer peers.Done()
			<-closeStart
			_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(5*time.Second))
		}(peer)
	}
	close(closeStart)
	peers.Wait()
	usage := waitRealtimeTransport(t, result)
	assert.Equal(t, dto.RealtimeUsage{TotalTokens: 72, InputTokens: 72, InputTokenDetails: dto.InputTokenDetails{TextTokens: 72}}, usage)
	assert.Equal(t, "g711_ulaw", info.InputAudioFormat)
	assert.Equal(t, "g711_alaw", info.OutputAudioFormat)
	service.PostWssConsumeQuota(c, info, realtimeTransportModel, &usage, nil)
	assertRealtimeTransportLedger(t, 72)
}

type realtimeTransportReservation struct {
	relaycommon.BillingSettler
	entered    chan struct{}
	release    chan struct{}
	err        error
	panicValue any
}

func (billing *realtimeTransportReservation) ReserveStreamingQuota(quota int) error {
	if billing.entered != nil {
		close(billing.entered)
		<-billing.release
	}
	if billing.panicValue != nil {
		panic(billing.panicValue)
	}
	if billing.err != nil {
		return billing.err
	}
	return billing.BillingSettler.ReserveStreamingQuota(quota)
}

func TestRealtimeTransportJoinsInFlightReservationBeforeSettlement(t *testing.T) {
	c, info, _ := setupRealtimeTransportBilling(t)
	gatewayClient, client := realtimeSocketPair(t)
	target, upstream := realtimeSocketPair(t)
	info.ClientWs, info.TargetWs = gatewayClient, upstream
	billing := &realtimeTransportReservation{BillingSettler: info.Billing, entered: make(chan struct{}), release: make(chan struct{})}
	info.Billing = billing
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(billing.release) }) }
	t.Cleanup(release)
	result := runRealtimeTransport(c, info)
	require.NoError(t, target.WriteMessage(websocket.TextMessage, []byte(realtimeTransportUsageFrame)))
	select {
	case <-billing.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream usage did not reach the reservation barrier")
	}
	require.NoError(t, client.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(5*time.Second)))
	require.NoError(t, target.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, _, err := target.ReadMessage()
	require.Error(t, err, "the opposite socket must close to unblock its reader")
	select {
	case <-result:
		t.Fatal("handler returned before the in-flight reservation completed")
	default:
	}
	release()
	usage := waitRealtimeTransport(t, result)
	assert.Equal(t, 36, usage.TotalTokens)
	service.PostWssConsumeQuota(c, info, realtimeTransportModel, &usage, nil)
	assertRealtimeTransportLedger(t, 36)
}

func TestRealtimeTransportReservationFailureSettlesObservedUsageOnce(t *testing.T) {
	for _, panicInstead := range []bool{false, true} {
		name := "error"
		if panicInstead {
			name = "panic"
		}
		t.Run(name, func(t *testing.T) {
			c, info, _ := setupRealtimeTransportBilling(t)
			logFile, err := os.Create(filepath.Join(t.TempDir(), "realtime-error.log"))
			require.NoError(t, err)
			common.LogWriterMu.Lock()
			oldWriter := gin.DefaultErrorWriter
			gin.DefaultErrorWriter = logFile
			common.LogWriterMu.Unlock()
			t.Cleanup(func() {
				common.LogWriterMu.Lock()
				gin.DefaultErrorWriter = oldWriter
				common.LogWriterMu.Unlock()
				require.NoError(t, logFile.Close())
			})
			info.ClientWs, _ = realtimeSocketPair(t)
			target, upstream := realtimeSocketPair(t)
			info.TargetWs = upstream
			billing := &realtimeTransportReservation{BillingSettler: info.Billing, err: errors.New("local reservation failure")}
			message := "local reservation failure"
			if panicInstead {
				billing.panicValue = "local reservation panic"
				message = "panic in realtime reader: local reservation panic"
			}
			info.Billing = billing
			result := runRealtimeTransport(c, info)
			require.NoError(t, target.WriteMessage(websocket.TextMessage, []byte(realtimeTransportUsageFrame)))
			usage := waitRealtimeTransport(t, result)
			assert.Equal(t, 36, usage.TotalTokens)
			service.PostWssConsumeQuota(c, info, realtimeTransportModel, &usage, nil)
			assertRealtimeTransportLedger(t, 36)
			logged, err := os.ReadFile(logFile.Name())
			require.NoError(t, err)
			assert.Equal(t, 1, strings.Count(string(logged), message), "reader failure must survive shutdown and be recorded once")
		})
	}
}

func TestRealtimeTransportConcurrentAudioAndToolMetadata(t *testing.T) {
	c, info, _ := setupRealtimeTransportBilling(t)
	gatewayClient, client := realtimeSocketPair(t)
	target, upstream := realtimeSocketPair(t)
	info.ClientWs, info.TargetWs = gatewayClient, upstream
	tool := dto.RealTimeTool{Type: "function", Name: "local_time", Description: "Returns fixture time"}
	toolTokens := 8 + service.CountTokenInput(tool, realtimeTransportModel)
	tools := dto.RealtimeEvent{Type: dto.RealtimeEventTypeSessionUpdate, Session: &dto.RealtimeSession{Tools: []dto.RealTimeTool{tool}}}
	formats := dto.RealtimeEvent{Type: dto.RealtimeEventTypeSessionUpdated, Session: &dto.RealtimeSession{InputAudioFormat: "g711_ulaw", OutputAudioFormat: "g711_alaw"}}
	create := dto.RealtimeEvent{Type: dto.RealtimeEventTypeResponseCreate}
	done := dto.RealtimeEvent{Type: dto.RealtimeEventTypeResponseDone, Response: &dto.RealtimeResponse{}}
	oneSecondAudio := base64.StdEncoding.EncodeToString(make([]byte, 8000))
	pairs := [][2]dto.RealtimeEvent{
		{tools, formats},
		{create, done}, // Complete the first fallback turn before counting tools again.
		{tools, done},
		{{Type: dto.RealtimeEventInputAudioBufferAppend, Audio: oneSecondAudio}, formats},
		{create, {Type: dto.RealtimeEventResponseAudioDelta, Delta: oneSecondAudio}},
	}
	result := runRealtimeTransport(c, info)
	for _, pair := range pairs {
		start := make(chan struct{})
		writes := make(chan error, 2)
		for direction, peer := range []*websocket.Conn{client, target} {
			message, err := common.Marshal(pair[direction])
			require.NoError(t, err)
			go func(conn *websocket.Conn, message []byte) {
				<-start
				writes <- conn.WriteMessage(websocket.TextMessage, message)
			}(peer, message)
		}
		close(start)
		require.NoError(t, <-writes)
		require.NoError(t, <-writes)
		for _, peer := range []*websocket.Conn{client, target} {
			require.NoError(t, peer.SetReadDeadline(time.Now().Add(5*time.Second)))
			_, _, err := peer.ReadMessage()
			require.NoError(t, err)
		}
	}
	require.NoError(t, client.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(5*time.Second)))
	usage := waitRealtimeTransport(t, result)
	assert.Equal(t, dto.RealtimeUsage{
		TotalTokens: toolTokens + 40, InputTokens: toolTokens + 27, OutputTokens: 13,
		InputTokenDetails:  dto.InputTokenDetails{TextTokens: toolTokens, AudioTokens: 27},
		OutputTokenDetails: dto.OutputTokenDetails{AudioTokens: 13},
	}, usage)
	assert.Equal(t, []dto.RealTimeTool{tool}, info.RealtimeTools)
	assert.Equal(t, "g711_ulaw", info.InputAudioFormat)
	assert.Equal(t, "g711_alaw", info.OutputAudioFormat)
	service.PostWssConsumeQuota(c, info, realtimeTransportModel, &usage, nil)
	assertRealtimeTransportLedger(t, toolTokens+40)
}

func TestRealtimeTransportRequestCancellationClosesBothPeers(t *testing.T) {
	c, info, cancel := setupRealtimeTransportBilling(t)
	gatewayClient, client := realtimeSocketPair(t)
	target, upstream := realtimeSocketPair(t)
	info.ClientWs, info.TargetWs = gatewayClient, upstream
	result := runRealtimeTransport(c, info)
	cancel()
	usage := waitRealtimeTransport(t, result)
	assert.Zero(t, usage)
	for _, peer := range []*websocket.Conn{client, target} {
		require.NoError(t, peer.SetReadDeadline(time.Now().Add(5*time.Second)))
		_, _, err := peer.ReadMessage()
		require.Error(t, err)
	}
	service.PostWssConsumeQuota(c, info, realtimeTransportModel, &usage, nil)
	assertRealtimeTransportLedger(t, 0)
}

func TestRealtimeTransportBlocksClientFrameWhenChannelTrustRevoked(t *testing.T) {
	c, info, _ := setupRealtimeTransportBilling(t)
	t.Cleanup(func() {
		_ = model.UpdateRequestPolicyOptions(map[string]string{
			"data_masking_setting.mode":       operation_setting.DataMaskingModeOff,
			"data_masking_setting.all_tokens": "false",
		})
	})
	require.NoError(t, model.DB.AutoMigrate(&model.Option{}, &model.Ability{}, &model.ChannelGroup{}))
	model.InitOptionMap()
	require.NoError(t, model.UpdateRequestPolicyOptions(map[string]string{
		"data_masking_setting.mode":               operation_setting.DataMaskingModeReplace,
		"data_masking_setting.all_tokens":         "true",
		"data_masking_setting.categories":         `["email","phone"]`,
		"data_masking_setting.replace_categories": `["email","phone"]`,
	}))

	trustedSetting := `{"data_masking_policy":"trusted_plaintext","data_masking_enabled":false}`
	require.NoError(t, model.DB.Model(&model.Channel{}).Where("id = ?", 1).Updates(map[string]any{
		"status":  common.ChannelStatusEnabled,
		"group":   "default",
		"models":  realtimeTransportModel,
		"setting": trustedSetting,
	}).Error)
	ch1, err := model.GetChannelById(1, false)
	require.NoError(t, err)
	require.NoError(t, ch1.AddAbilities(nil))

	common.SetContextKey(c, constant.ContextKeyTokenId, 1)
	common.SetContextKey(c, constant.ContextKeyDataMaskingMode, model.TokenDataMaskingModeInherit)
	common.SetContextKey(c, constant.ContextKeyUsingGroup, "default")
	dec, lockErr := service.ResolveAndLockDataMaskingDecision(c, realtimeTransportModel, "default", "/v1/realtime")
	require.Nil(t, lockErr)
	require.Equal(t, service.DataMaskingDecisionTrustedPlaintext, dec.Mode)

	gatewayClient, client := realtimeSocketPair(t)
	target, upstream := realtimeSocketPair(t)
	info.ClientWs, info.TargetWs = gatewayClient, upstream
	result := runRealtimeTransport(c, info)

	// Revoke channel trust AFTER handshake and BEFORE client sends a business frame.
	revokedSetting := `{"data_masking_policy":"required","data_masking_enabled":true}`
	require.NoError(t, model.DB.Model(&model.Channel{}).Where("id = ?", 1).Update("setting", revokedSetting).Error)

	require.NoError(t, client.WriteMessage(websocket.TextMessage, []byte(`{"type":"conversation.item.create","item":{"content":[{"type":"input_text","text":"synth.rt@acme-partner.com"}]}}`)))

	select {
	case res := <-result:
		require.NotNil(t, res.err, "realtime handler must fail closed when channel trust is revoked")
		assert.Equal(t, http.StatusServiceUnavailable, res.err.StatusCode)
	case <-time.After(5 * time.Second):
		t.Fatal("realtime handler did not terminate after channel trust revocation")
	}

	require.NoError(t, target.SetReadDeadline(time.Now().Add(2*time.Second)))
	_, leaked, readErr := target.ReadMessage()
	require.Error(t, readErr, "upstream must receive 0 business frames after trust revocation, got %q", string(leaked))
}
