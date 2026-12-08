package service

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerateTextOtherInfoMarksTokenPayloadRetentionPolicy(t *testing.T) {
	now := time.Now()
	relayInfo := &relaycommon.RelayInfo{
		StartTime:         now,
		FirstResponseTime: now,
		ChannelMeta:       &relaycommon.ChannelMeta{},
	}

	for _, test := range []struct {
		name     string
		disabled bool
	}{
		{name: "retained"},
		{name: "disabled by token", disabled: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
			common.SetContextKey(ctx, constant.ContextKeyDisablePayloadRetention, test.disabled)
			other := GenerateTextOtherInfo(ctx, relayInfo, 1, 1, 1, 0, 1, 0, 1)
			adminInfo, ok := other.Snapshot()["admin_info"].(map[string]any)
			require.True(t, ok)
			if test.disabled {
				assert.Equal(t, "disabled_by_token", adminInfo["payload_retention"])
			} else {
				assert.NotContains(t, adminInfo, "payload_retention")
			}
		})
	}
}

func TestGenerateTextOtherInfoRecordsDataMaskingReport(t *testing.T) {
	now := time.Now()
	relayInfo := &relaycommon.RelayInfo{
		StartTime:         now,
		FirstResponseTime: now,
		ChannelMeta:       &relaycommon.ChannelMeta{},
	}

	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	common.SetContextKey(ctx, constant.ContextKeyDataMasking, map[string]any{"mode": "detect", "hits": map[string]int{"email": 1}})
	adminInfo, ok := GenerateTextOtherInfo(ctx, relayInfo, 1, 1, 1, 0, 1, 0, 1).Snapshot()["admin_info"].(map[string]any)
	require.True(t, ok)
	encoded, err := common.Marshal(adminInfo["data_masking"])
	require.NoError(t, err)
	assert.JSONEq(t, `{"mode":"detect","hits":{"email":1}}`, string(encoded))

	ctx, _ = gin.CreateTestContext(httptest.NewRecorder())
	adminInfo, ok = GenerateTextOtherInfo(ctx, relayInfo, 1, 1, 1, 0, 1, 0, 1).Snapshot()["admin_info"].(map[string]any)
	require.True(t, ok)
	assert.NotContains(t, adminInfo, "data_masking", "requests without a report carry no key")
}
