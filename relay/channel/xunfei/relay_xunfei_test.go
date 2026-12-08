package xunfei

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type closeNotifyRecorder struct {
	*httptest.ResponseRecorder
}

func (r *closeNotifyRecorder) CloseNotify() <-chan bool {
	return make(chan bool)
}

type fakeXunfeiConn struct {
	writeCount *atomic.Int32
	closed     *atomic.Bool
	readDone   bool
}

func (f *fakeXunfeiConn) WriteMessage(_ int, _ []byte) error {
	f.writeCount.Add(1)
	return nil
}

func (f *fakeXunfeiConn) ReadMessage() (int, []byte, error) {
	if f.readDone {
		return 0, nil, fmt.Errorf("eof")
	}
	f.readDone = true
	return 1, []byte(`{"payload":{"choices":{"status":2,"text":[{"content":"ok"}]},"usage":{"text":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}}}`), nil
}

func (f *fakeXunfeiConn) Close() error {
	f.closed.Store(true)
	return nil
}

func TestXunfeiPreDialAndPreWriteDataMaskingAssertions(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(&model.Option{}, &model.Channel{}, &model.Ability{}))

	prevDB := model.DB
	model.DB = db
	common.OptionMapRWMutex.Lock()
	prevOptMap := common.OptionMap
	common.OptionMap = map[string]string{}
	common.OptionMapRWMutex.Unlock()
	t.Cleanup(func() {
		_ = model.UpdateRequestPolicyOptions(map[string]string{
			"data_masking_setting.mode":       operation_setting.DataMaskingModeOff,
			"data_masking_setting.all_tokens": "false",
		})
		common.OptionMapRWMutex.Lock()
		common.OptionMap = prevOptMap
		common.OptionMapRWMutex.Unlock()
		model.DB = prevDB
		_ = sqlDB.Close()
	})

	require.NoError(t, model.UpdateRequestPolicyOptions(map[string]string{
		"data_masking_setting.mode":               operation_setting.DataMaskingModeReplace,
		"data_masking_setting.all_tokens":         "true",
		"data_masking_setting.categories":         `["email","phone"]`,
		"data_masking_setting.replace_categories": `["email","phone"]`,
	}))

	ch := &model.Channel{
		Name:   "xunfei-ch",
		Type:   constant.ChannelTypeXunfei,
		Key:    "appid|apisecret|apikey",
		Group:  "default",
		Models: "SparkDesk-v3.5",
		Status: common.ChannelStatusEnabled,
	}
	ch.SetSetting(dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyTrustedPlaintext})
	require.NoError(t, db.Create(ch).Error)

	newAdaptorAndCtx := func(isStream bool, decisionMode service.DataMaskingDecisionMode) (*Adaptor, *gin.Context, *relaycommon.RelayInfo) {
		w := &closeNotifyRecorder{ResponseRecorder: httptest.NewRecorder()}
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		common.SetContextKey(c, constant.ContextKeyChannelId, ch.Id)
		common.SetContextKey(c, constant.ContextKeyDataMaskingDecision, &service.DataMaskingDecision{
			Mode:               decisionMode,
			PolicyVersion:      model.CurrentRequestPolicy().Version,
			GlobalMode:         operation_setting.DataMaskingModeReplace,
			AllTokens:          true,
			TokenMode:          model.TokenDataMaskingModeInherit,
			ProtectionRequired: decisionMode == service.DataMaskingDecisionProtected,
		})
		req := &dto.GeneralOpenAIRequest{
			Model:  "SparkDesk-v3.5",
			Stream: common.GetPointer(isStream),
			Messages: []dto.Message{
				{Role: "user", Content: []byte(`"hello synthetic test"`)},
			},
		}
		info := &relaycommon.RelayInfo{
			ChannelMeta: &relaycommon.ChannelMeta{
				ChannelId:      ch.Id,
				ApiKey:         ch.Key,
				ChannelSetting: dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyTrustedPlaintext},
			},
			IsStream: isStream,
		}
		adaptor := &Adaptor{}
		_, convErr := adaptor.ConvertOpenAIRequest(c, info, req)
		require.NoError(t, convErr)
		return adaptor, c, info
	}

	for _, isStream := range []bool{false, true} {
		modeName := "non_stream"
		if isStream {
			modeName = "stream"
		}
		t.Run(modeName, func(t *testing.T) {
			// Reset channel to trusted_plaintext before each sub-case.
			ch.SetSetting(dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyTrustedPlaintext})
			require.NoError(t, db.Model(&model.Channel{}).Where("id = ?", ch.Id).Update("setting", ch.Setting).Error)

			var dialCount, writeCount atomic.Int32
			var closed atomic.Bool
			prevDial := xunfeiDialFunc
			xunfeiDialFunc = func(_ string) (xunfeiWSConn, *http.Response, error) {
				dialCount.Add(1)
				return &fakeXunfeiConn{writeCount: &writeCount, closed: &closed}, &http.Response{StatusCode: http.StatusSwitchingProtocols}, nil
			}
			t.Cleanup(func() { xunfeiDialFunc = prevDial })

			// 1. Protected decision -> rejected 422 before ANY dial or write.
			adaptor, c, info := newAdaptorAndCtx(isStream, service.DataMaskingDecisionProtected)
			_, apiErr := adaptor.DoResponse(c, &http.Response{StatusCode: http.StatusOK}, info)
			require.NotNil(t, apiErr)
			assert.Equal(t, http.StatusUnprocessableEntity, apiErr.StatusCode)
			assert.Zero(t, dialCount.Load())
			assert.Zero(t, writeCount.Load())

			// 2. Trusted plaintext decision with authorized DB channel -> 1 dial, 1 write.
			adaptor, c, info = newAdaptorAndCtx(isStream, service.DataMaskingDecisionTrustedPlaintext)
			_, apiErr = adaptor.DoResponse(c, &http.Response{StatusCode: http.StatusOK}, info)
			require.Nil(t, apiErr)
			assert.EqualValues(t, 1, dialCount.Load())
			assert.EqualValues(t, 1, writeCount.Load())

			// 3. Channel policy flips away from trusted_plaintext BEFORE dial -> 503, 0 extra dials, 0 extra writes.
			dialCount.Store(0)
			writeCount.Store(0)
			ch.SetSetting(dto.ChannelSettings{DataMaskingPolicy: dto.ChannelDataMaskingPolicyRequired, DataMaskingEnabled: true})
			require.NoError(t, db.Model(&model.Channel{}).Where("id = ?", ch.Id).Update("setting", ch.Setting).Error)

			adaptor, c, info = newAdaptorAndCtx(isStream, service.DataMaskingDecisionTrustedPlaintext)
			_, apiErr = adaptor.DoResponse(c, &http.Response{StatusCode: http.StatusOK}, info)
			require.NotNil(t, apiErr)
			assert.Equal(t, http.StatusServiceUnavailable, apiErr.StatusCode)
			assert.Zero(t, dialCount.Load())
			assert.Zero(t, writeCount.Load())
		})
	}
}
