package volcengine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestVolcengineTTSBlocksWriteWhenChannelTrustRevokedAfterHandshake(t *testing.T) {
	gin.SetMode(gin.TestMode)
	oldDB := model.DB
	oldRedis := common.RedisEnabled
	oldMem := common.MemoryCacheEnabled
	oldDial := volcengineTTSDialFunc

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(&model.Option{}, &model.Token{}, &model.Channel{}, &model.Ability{}, &model.ChannelGroup{}))

	model.DB = db
	common.RedisEnabled = false
	common.MemoryCacheEnabled = false
	model.InitOptionMap()
	t.Cleanup(func() {
		volcengineTTSDialFunc = oldDial
		_ = model.UpdateRequestPolicyOptions(map[string]string{
			"data_masking_setting.mode":       operation_setting.DataMaskingModeOff,
			"data_masking_setting.all_tokens": "false",
		})
		model.DB = oldDB
		common.RedisEnabled = oldRedis
		common.MemoryCacheEnabled = oldMem
		_ = sqlDB.Close()
	})

	require.NoError(t, model.UpdateRequestPolicyOptions(map[string]string{
		"data_masking_setting.mode":               operation_setting.DataMaskingModeReplace,
		"data_masking_setting.all_tokens":         "true",
		"data_masking_setting.categories":         `["email","phone"]`,
		"data_masking_setting.replace_categories": `["email","phone"]`,
	}))

	tok := &model.Token{UserId: 1, Name: "tok-volc", Key: "sk-volc", Status: common.TokenStatusEnabled, Group: "g-volc", DataMaskingMode: model.TokenDataMaskingModeInherit}
	require.NoError(t, db.Create(tok).Error)

	trustedSetting := `{"data_masking_policy":"trusted_plaintext","data_masking_enabled":false}`
	ch := &model.Channel{Name: "volc-trusted", Type: constant.ChannelTypeVolcEngine, Key: "app1|tok1", Group: "g-volc", Models: "tts-1", Status: common.ChannelStatusEnabled, Setting: &trustedSetting}
	require.NoError(t, ch.Insert())

	var receivedFrames atomic.Int32
	serverClosed := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		conn, upErr := upgrader.Upgrade(w, r, nil)
		if upErr != nil {
			return
		}
		defer func() {
			_ = conn.Close()
			select {
			case serverClosed <- struct{}{}:
			default:
			}
		}()
		for {
			_, _, rErr := conn.ReadMessage()
			if rErr != nil {
				return
			}
			receivedFrames.Add(1)
		}
	}))
	defer srv.Close()

	// Complete handshake, then revoke channel trust BEFORE returning conn so the
	// post-dial pre-write assertion MUST abort with 503 and 0 business frames.
	volcengineTTSDialFunc = func(ctx context.Context, _ string, header http.Header) (*websocket.Conn, *http.Response, error) {
		wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
		conn, resp, dErr := websocket.DefaultDialer.DialContext(ctx, wsURL, header)
		if dErr != nil {
			return nil, resp, dErr
		}
		revokedSetting := `{"data_masking_policy":"required","data_masking_enabled":true}`
		if uErr := db.Model(&model.Channel{}).Where("id = ?", ch.Id).Update("setting", revokedSetting).Error; uErr != nil {
			_ = conn.Close()
			return nil, resp, uErr
		}
		return conn, resp, nil
	}

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/audio/speech", nil)
	common.SetContextKey(c, constant.ContextKeyTokenId, tok.Id)
	common.SetContextKey(c, constant.ContextKeyDataMaskingMode, tok.DataMaskingMode)
	common.SetContextKey(c, constant.ContextKeyUsingGroup, "g-volc")

	dec, lockErr := service.ResolveAndLockDataMaskingDecision(c, "tts-1", "g-volc", "/v1/audio/speech")
	require.Nil(t, lockErr)
	require.Equal(t, service.DataMaskingDecisionTrustedPlaintext, dec.Mode)

	info := &relaycommon.RelayInfo{
		ChannelMeta: &relaycommon.ChannelMeta{
			ApiKey:         "app1|tok1",
			ChannelId:      ch.Id,
			ChannelSetting: dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyTrustedPlaintext},
		},
	}
	req := VolcengineTTSRequest{
		App:     VolcengineTTSApp{AppID: "app1", Token: "tok1", Cluster: "volcano_tts"},
		Request: VolcengineTTSReqInfo{ReqID: "req1", Text: "synth.tts@acme-partner.com"},
	}

	_, apiErr := handleTTSWebSocketResponse(c, "wss://example.invalid/tts", req, info, "mp3")
	require.NotNil(t, apiErr)
	assert.Equal(t, http.StatusServiceUnavailable, apiErr.StatusCode)
	select {
	case <-serverClosed:
	case <-time.After(3 * time.Second):
		t.Fatal("expected websocket connection to close cleanly after revocation")
	}
	assert.Zero(t, receivedFrames.Load(), "volcengine TTS must write 0 business frames after post-dial trust revocation")
}
