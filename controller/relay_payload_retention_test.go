package controller

import (
	"errors"
	"net/http"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProcessChannelErrorMarksTokenPayloadRetentionPolicy(t *testing.T) {
	db := setupTokenControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.Log{}))
	oldErrorLogEnabled := constant.ErrorLogEnabled
	constant.ErrorLogEnabled = true
	t.Cleanup(func() {
		constant.ErrorLogEnabled = oldErrorLogEnabled
	})

	ctx, _ := newAuthenticatedContext(t, http.MethodPost, "/v1/chat/completions", nil, 1)
	ctx.Set("token_id", 9)
	ctx.Set("token_name", "payload-retention")
	ctx.Set("original_model", "test-model")
	ctx.Set("group", "default")
	common.SetContextKey(ctx, constant.ContextKeyDisablePayloadRetention, true)

	processChannelError(ctx, types.ChannelError{ChannelId: 3}, types.NewError(
		errors.New("upstream failed"),
		types.ErrorCodeBadResponse,
	), nil)

	var log model.Log
	require.NoError(t, db.Where("type = ?", model.LogTypeError).Last(&log).Error)
	var other map[string]any
	require.NoError(t, common.UnmarshalJsonStr(log.Other, &other))
	adminInfo, ok := other["admin_info"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "disabled_by_token", adminInfo["payload_retention"])
}
