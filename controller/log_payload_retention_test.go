package controller

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type relayArchiveRetentionResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Data    *struct {
		RequestBody              string `json:"request_body"`
		ResponseBody             string `json:"response_body"`
		PayloadRetentionDisabled bool   `json:"payload_retention_disabled"`
	} `json:"data"`
}

func TestGetRelayCallArchiveHidesHistoricalPayloadForCurrentlyExemptToken(t *testing.T) {
	db := setupTokenControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.RelayCallArchive{}))
	token := seedToken(t, db, 1, "historical-retention", "historical-retention-key")
	require.NoError(t, db.Model(token).Update("disable_payload_retention", true).Error)
	archive := model.RelayCallArchive{
		RequestId: "req-historical-retention",
		UserId:    token.UserId,
		TokenId:   token.Id,
		CreatedAt: 1,
		UpdatedAt: 1,
	}
	require.NoError(t, db.Create(&archive).Error)

	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/log/archive/"+archive.RequestId, nil)
	c.Params = append(c.Params, gin.Param{Key: "request_id", Value: archive.RequestId})

	GetRelayCallArchive(c)

	var response relayArchiveRetentionResponse
	require.NoError(t, common.Unmarshal(recorder.Body.Bytes(), &response))
	require.True(t, response.Success, response.Message)
	require.NotNil(t, response.Data)
	assert.True(t, response.Data.PayloadRetentionDisabled)
	assert.Empty(t, response.Data.RequestBody)
	assert.Empty(t, response.Data.ResponseBody)
	var archiveCount int64
	require.NoError(t, db.Model(&model.RelayCallArchive{}).Where("request_id = ?", archive.RequestId).Count(&archiveCount).Error)
	assert.EqualValues(t, 1, archiveCount)

	require.NoError(t, db.Model(token).Update("disable_payload_retention", false).Error)
	restoredRecorder := httptest.NewRecorder()
	restoredContext, _ := gin.CreateTestContext(restoredRecorder)
	restoredContext.Request = httptest.NewRequest(http.MethodGet, "/api/log/archive/"+archive.RequestId, nil)
	restoredContext.Params = append(restoredContext.Params, gin.Param{Key: "request_id", Value: archive.RequestId})
	GetRelayCallArchive(restoredContext)

	var restoredResponse relayArchiveRetentionResponse
	require.NoError(t, common.Unmarshal(restoredRecorder.Body.Bytes(), &restoredResponse))
	assert.False(t, restoredResponse.Success)
	assert.NotEmpty(t, restoredResponse.Message)
}
