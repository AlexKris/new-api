package controller

import (
	"net/http"
	"slices"
	"strings"

	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
)

func GetRequestPolicy(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"success": true, "data": gin.H{"options": model.CurrentRequestPolicy().Options}})
}

func UpdateRequestPolicy(c *gin.Context) {
	var request struct {
		Options map[string]string `json:"options"`
	}
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": err.Error()})
		return
	}
	touchesDataMasking := false
	for key := range request.Options {
		if strings.HasPrefix(key, "data_masking_setting.") {
			touchesDataMasking = true
			break
		}
	}
	if touchesDataMasking && c.GetBool("use_access_token") {
		c.JSON(http.StatusForbidden, gin.H{
			"success": false,
			"code":    "AUTH_SESSION_REQUIRED",
			"message": "This operation requires dashboard session authentication. API access token is not allowed.",
		})
		return
	}
	before := model.CurrentRequestPolicy()
	if err := model.UpdateRequestPolicyOptions(request.Options); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": err.Error()})
		return
	}
	after := model.CurrentRequestPolicy()
	changedKeys := make([]string, 0, len(request.Options))
	for key := range request.Options {
		if before.Options[key] != after.Options[key] {
			changedKeys = append(changedKeys, key)
		}
	}
	slices.Sort(changedKeys)
	auditParams := map[string]any{
		"changed_keys": strings.Join(changedKeys, ", "),
		"keys":         changedKeys,
	}
	if touchesDataMasking {
		auditParams["data_masking_mode_from"] = before.DataMasking.Mode
		auditParams["data_masking_mode_to"] = after.DataMasking.Mode
		auditParams["data_masking_all_tokens_from"] = before.DataMasking.AllTokens
		auditParams["data_masking_all_tokens_to"] = after.DataMasking.AllTokens
		auditParams["data_masking_dictionary_count"] = len(after.DataMasking.Dictionary)
	}
	recordManageAudit(c, "option.request_policy_update", auditParams)
	GetRequestPolicy(c)
}
