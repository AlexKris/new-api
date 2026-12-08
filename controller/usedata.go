package controller

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting"

	"github.com/gin-gonic/gin"
)

// A 31-day natural-date range can span one extra hour when it includes a
// daylight-saving fallback. The UI still enforces at most 31 calendar days.
const managedGroupUsageMaxRangeSeconds int64 = 31*24*60*60 + 60*60

func getManagedGroupDescriptions(groups []string) map[string]string {
	descriptions := make(map[string]string, len(groups))
	for _, group := range groups {
		description := strings.TrimSpace(setting.GetGroupDescription(group))
		if description == "" {
			description = group
		}
		descriptions[group] = description
	}
	return descriptions
}

func parseFlowQuotaTimeRange(c *gin.Context) (int64, int64, bool) {
	startTimestamp, err := strconv.ParseInt(c.Query("start_timestamp"), 10, 64)
	if err != nil || startTimestamp <= 0 {
		common.ApiErrorMsg(c, "invalid start_timestamp")
		return 0, 0, false
	}
	endTimestamp, err := strconv.ParseInt(c.Query("end_timestamp"), 10, 64)
	if err != nil || endTimestamp <= 0 {
		common.ApiErrorMsg(c, "invalid end_timestamp")
		return 0, 0, false
	}
	if endTimestamp < startTimestamp {
		common.ApiErrorMsg(c, "invalid time range")
		return 0, 0, false
	}
	return startTimestamp, endTimestamp, true
}

func GetAllQuotaDates(c *gin.Context) {
	startTimestamp, _ := strconv.ParseInt(c.Query("start_timestamp"), 10, 64)
	endTimestamp, _ := strconv.ParseInt(c.Query("end_timestamp"), 10, 64)
	username := c.Query("username")
	dates, err := model.GetAllQuotaDates(startTimestamp, endTimestamp, username)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    dates,
	})
	return
}

func GetQuotaDatesByUser(c *gin.Context) {
	startTimestamp, _ := strconv.ParseInt(c.Query("start_timestamp"), 10, 64)
	endTimestamp, _ := strconv.ParseInt(c.Query("end_timestamp"), 10, 64)
	dates, err := model.GetQuotaDataGroupByUser(startTimestamp, endTimestamp)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    dates,
	})
}

func GetUserQuotaDates(c *gin.Context) {
	userId := c.GetInt("id")
	startTimestamp, _ := strconv.ParseInt(c.Query("start_timestamp"), 10, 64)
	endTimestamp, _ := strconv.ParseInt(c.Query("end_timestamp"), 10, 64)
	startTimestamp, err := limitLogTimeRange(startTimestamp, endTimestamp)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	dates, err := model.GetQuotaDataByUserId(userId, startTimestamp, endTimestamp)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    dates,
	})
	return
}

func GetAllFlowQuotaDates(c *gin.Context) {
	startTimestamp, endTimestamp, ok := parseFlowQuotaTimeRange(c)
	if !ok {
		return
	}
	username := c.Query("username")
	dates, err := model.GetFlowQuotaData(startTimestamp, endTimestamp, username, 0, c.GetInt("role"))
	if err != nil {
		common.ApiError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    dates,
	})
	return
}

func GetUserFlowQuotaDates(c *gin.Context) {
	userId := c.GetInt("id")
	startTimestamp, endTimestamp, ok := parseFlowQuotaTimeRange(c)
	if !ok {
		return
	}
	if _, err := limitLogTimeRange(startTimestamp, endTimestamp); err != nil {
		common.ApiError(c, err)
		return
	}
	dates, err := model.GetFlowQuotaData(startTimestamp, endTimestamp, "", userId, common.RoleCommonUser)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    dates,
	})
	return
}

func GetManagedGroupTokenUsage(c *gin.Context) {
	usePAT := c.GetBool("use_access_token")
	if usePAT {
		if !common.IsManagedGroupPATEnabled() {
			c.JSON(http.StatusServiceUnavailable, gin.H{"success": false, "code": "FEATURE_DISABLED", "message": "Managed group access tokens are currently disabled."})
			return
		}
		if c.GetBool("access_token_legacy") || !service.IsGroupManagerOnlyScopes(c.GetStringSlice("access_token_scopes")) {
			c.JSON(http.StatusForbidden, gin.H{"success": false, "code": "ACCESS_TOKEN_SCOPE_DENIED", "message": "Unauthorized, insufficient privileges"})
			return
		}
	}
	if c.GetInt("role") != common.RoleCommonUser {
		c.JSON(http.StatusForbidden, gin.H{"success": false, "message": "Managed group usage is only available to assigned group managers."})
		return
	}
	startTimestamp, endTimestamp, ok := parseFlowQuotaTimeRange(c)
	if !ok {
		return
	}
	if endTimestamp-startTimestamp > managedGroupUsageMaxRangeSeconds {
		common.ApiErrorMsg(c, "time range cannot exceed 31 days")
		return
	}
	groups, err := service.GetManagedGroupScope(c.GetInt("id"))
	if err != nil {
		common.ApiError(c, err)
		return
	}
	if len(groups) == 0 {
		c.JSON(http.StatusForbidden, gin.H{"success": false, "code": "GROUP_MANAGER_SCOPE_REQUIRED", "message": "No managed groups are assigned."})
		return
	}
	filter := model.ManagedGroupUsageFilter{}
	if rawGroup, exists := c.GetQuery("group"); exists {
		filter.Group = strings.TrimSpace(rawGroup)
		if filter.Group == "" || strings.EqualFold(filter.Group, "auto") || !slices.Contains(groups, filter.Group) {
			c.JSON(http.StatusForbidden, gin.H{"success": false, "code": "MANAGED_GROUP_SCOPE_DENIED", "message": "The requested group is outside the managed scope."})
			return
		}
	}
	if rawTokenID, exists := c.GetQuery("token_id"); exists {
		filter.TokenID, err = strconv.Atoi(rawTokenID)
		if err != nil || filter.TokenID <= 0 {
			common.ApiErrorMsg(c, "invalid token_id")
			return
		}
	}
	if modelName, exists := c.GetQuery("model_name"); exists {
		filter.ModelName = modelName
		filter.HasModelName = true
	}
	granularity := strings.TrimSpace(c.Query("granularity"))
	switch granularity {
	case "", "summary":
		filter.Granularity = "summary"
	case "daily":
		filter.Granularity = "daily"
	default:
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "invalid granularity"})
		return
	}
	usage, err := model.GetManagedGroupTokenUsage(groups, startTimestamp, endTimestamp, filter)
	if err != nil {
		if errors.Is(err, model.ErrManagedGroupUsageResultTooLarge) {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"code":    "MANAGED_GROUP_USAGE_RESULT_TOO_LARGE",
				"message": "The result is too large. Narrow the time range or filters.",
			})
			return
		}
		common.ApiError(c, err)
		return
	}
	usage.GroupDescriptions = getManagedGroupDescriptions(groups)
	if usePAT {
		// PAT callers receive scoped group usage only, never token-global quota state.
		usage.TokenStates = nil
	}
	common.ApiSuccess(c, usage)
}
