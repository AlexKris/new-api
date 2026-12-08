package model

import (
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetManagedGroupLogsEnforcesScopeAndBoundedPagination(t *testing.T) {
	truncateTables(t)
	rows := []Log{
		{CreatedAt: 190, Type: LogTypeConsume, TokenId: 11, TokenName: "alice", ModelName: "model-a", Group: "project", PromptTokens: 10, CompletionTokens: 5, Quota: 100, RequestId: "request-a"},
		{CreatedAt: 180, Type: LogTypeError, TokenId: 12, TokenName: "bob", ModelName: "model-b", Group: "project", Quota: 0, RequestId: "request-b", Other: common.MapToJsonStr(map[string]any{"status_code": 429})},
		{CreatedAt: 170, Type: LogTypeConsume, TokenId: 13, TokenName: "carol", ModelName: "model-c", Group: "project", Quota: 50, RequestId: "request-c"},
		{CreatedAt: 195, Type: LogTypeConsume, TokenId: 14, Group: "other", RequestId: "outside-scope"},
		{CreatedAt: 196, Type: LogTypeError, TokenId: 15, Group: "auto", RequestId: "auto-group"},
		{CreatedAt: 197, Type: LogTypeConsume, TokenId: 0, Group: "project", RequestId: "zero-token"},
		{CreatedAt: 198, Type: LogTypeManage, TokenId: 16, Group: "project", RequestId: "manage-log"},
	}
	require.NoError(t, LOG_DB.Create(&rows).Error)

	logs, hasMore, err := GetManagedGroupLogs([]string{"project"}, ManagedGroupLogFilter{
		StartTime: 100,
		EndTime:   200,
		Types:     []int{LogTypeConsume, LogTypeError},
		PageSize:  2,
	})
	require.NoError(t, err)
	assert.True(t, hasMore)
	require.Len(t, logs, 2)
	assert.Equal(t, []string{"request-a", "request-b"}, []string{logs[0].RequestID, logs[1].RequestID})
	assert.Equal(t, "project", logs[0].Group)

	filtered, hasMore, err := GetManagedGroupLogs([]string{"project"}, ManagedGroupLogFilter{
		StartTime: 100,
		EndTime:   200,
		Types:     []int{LogTypeConsume, LogTypeError},
		Group:     "project",
		TokenID:   12,
		ModelName: "model-b",
		HasModel:  true,
		RequestID: "request-b",
		PageSize:  20,
	})
	require.NoError(t, err)
	assert.False(t, hasMore)
	require.Len(t, filtered, 1)
	assert.Equal(t, LogTypeError, filtered[0].Type)
}
