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

func TestProcessChannelErrorUsesSelectedAutoGroup(t *testing.T) {
	db := setupTokenControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.Log{}))
	oldErrorLogEnabled := constant.ErrorLogEnabled
	constant.ErrorLogEnabled = true
	t.Cleanup(func() {
		constant.ErrorLogEnabled = oldErrorLogEnabled
	})

	ctx, _ := newAuthenticatedContext(t, http.MethodPost, "/v1/chat/completions", nil, 1)
	ctx.Set("token_id", 9)
	ctx.Set("token_name", "managed-error")
	ctx.Set("original_model", "test-model")
	ctx.Set("group", "auto")
	common.SetContextKey(ctx, constant.ContextKeyAutoGroup, "actual-project")

	processChannelError(ctx, types.ChannelError{ChannelId: 3}, types.NewError(
		errors.New("upstream failed"),
		types.ErrorCodeBadResponse,
	), nil)

	var log model.Log
	require.NoError(t, db.Where("type = ?", model.LogTypeError).Last(&log).Error)
	assert.Equal(t, "actual-project", log.Group)
}

func TestProcessChannelErrorDoesNotWriteWhenErrorLoggingIsDisabled(t *testing.T) {
	db := setupTokenControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.Log{}))
	oldErrorLogEnabled := constant.ErrorLogEnabled
	constant.ErrorLogEnabled = false
	t.Cleanup(func() {
		constant.ErrorLogEnabled = oldErrorLogEnabled
	})

	ctx, _ := newAuthenticatedContext(t, http.MethodPost, "/v1/chat/completions", nil, 1)
	ctx.Set("token_id", 9)
	ctx.Set("group", "auto")
	common.SetContextKey(ctx, constant.ContextKeyAutoGroup, "actual-project")
	processChannelError(ctx, types.ChannelError{ChannelId: 3}, types.NewError(
		errors.New("upstream failed"),
		types.ErrorCodeBadResponse,
	), nil)

	var count int64
	require.NoError(t, db.Model(&model.Log{}).Where("type = ?", model.LogTypeError).Count(&count).Error)
	assert.Zero(t, count)
}
