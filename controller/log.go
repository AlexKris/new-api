package controller

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/dto"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/model"
	relaytypes "github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/operation_setting"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type relayCallArchiveResponse struct {
	*model.RelayCallArchive
	RequestBody              string `json:"request_body"`
	ResponseBody             string `json:"response_body"`
	PayloadRetentionDisabled bool   `json:"payload_retention_disabled,omitempty"`
}

// logFilterFromQuery reads the log search shared by the log list and the log
// export. Username and channel are read only for administrators.
func logFilterFromQuery(c *gin.Context, admin bool) model.LogFilter {
	logType, _ := strconv.Atoi(c.Query("type"))
	startTimestamp, _ := strconv.ParseInt(c.Query("start_timestamp"), 10, 64)
	endTimestamp, _ := strconv.ParseInt(c.Query("end_timestamp"), 10, 64)
	filter := model.LogFilter{
		Type:              logType,
		StartTimestamp:    startTimestamp,
		EndTimestamp:      endTimestamp,
		ModelName:         c.Query("model_name"),
		TokenName:         c.Query("token_name"),
		Group:             c.Query("group"),
		RequestId:         c.Query("request_id"),
		UpstreamRequestId: c.Query("upstream_request_id"),
	}
	if admin {
		filter.Username = c.Query("username")
		filter.Channel, _ = strconv.Atoi(c.Query("channel"))
		filter.DataMasking = c.Query("data_masking")
	}
	return filter
}

// limitLogTimeRange returns the start of a log or dashboard search kept within
// the longest log time range. A missing start reaches back the whole range, and
// time after now does not count toward it.
func limitLogTimeRange(startTimestamp int64, endTimestamp int64) (int64, error) {
	maxRange := operation_setting.GetLogSetting().MaxRangeSeconds()
	end := common.GetTimestamp()
	if endTimestamp != 0 {
		end = min(end, endTimestamp)
	}
	if startTimestamp == 0 {
		return end - maxRange, nil
	}
	if end-startTimestamp > maxRange {
		return 0, common.NewMessage("The time range cannot exceed {{days}} days", map[string]any{"days": maxRange / (24 * 60 * 60)})
	}
	return startTimestamp, nil
}

func GetAllLogs(c *gin.Context) {
	pageInfo := common.GetPageQuery(c)
	logs, total, err := model.GetAllLogs(logFilterFromQuery(c, true), pageInfo.GetStartIdx(), pageInfo.GetPageSize())
	if err != nil {
		common.ApiError(c, err)
		return
	}
	if c.GetInt("role") < common.RoleRootUser {
		model.FormatAdminLogs(logs)
	} else {
		model.FormatRootLogs(logs)
	}
	pageInfo.SetTotal(int(total))
	pageInfo.SetItems(logs)
	common.ApiSuccess(c, pageInfo)
	return
}

func GetUserLogs(c *gin.Context) {
	pageInfo := common.GetPageQuery(c)
	filter := logFilterFromQuery(c, false)
	if c.GetInt("role") < common.RoleAdminUser {
		startTimestamp, err := limitLogTimeRange(filter.StartTimestamp, filter.EndTimestamp)
		if err != nil {
			common.ApiError(c, err)
			return
		}
		filter.StartTimestamp = startTimestamp
	}
	logs, total, err := model.GetUserLogs(c.GetInt("id"), filter, pageInfo.GetStartIdx(), pageInfo.GetPageSize())
	if err != nil {
		common.ApiError(c, err)
		return
	}
	pageInfo.SetTotal(int(total))
	pageInfo.SetItems(logs)
	common.ApiSuccess(c, pageInfo)
	return
}

// ExportAllLogs streams every user's logs matching the search.
func ExportAllLogs(c *gin.Context) {
	exportLogs(c, true)
}

// ExportUserLogs streams the caller's own logs matching the search.
func ExportUserLogs(c *gin.Context) {
	if c.GetInt("role") < common.RoleAdminUser && !operation_setting.GetLogSetting().UserExportEnabled {
		common.ApiErrorT(c, "Log export is disabled")
		return
	}
	exportLogs(c, false)
}

// exportLogs writes one JSON log per line, newest first, and ends with an API
// response object: success with the log count, or the failure. Each user runs
// one export at a time, and every export stays within the longest log time
// range.
func exportLogs(c *gin.Context, all bool) {
	filter := logFilterFromQuery(c, all)
	startTimestamp, err := limitLogTimeRange(filter.StartTimestamp, filter.EndTimestamp)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	filter.StartTimestamp = startTimestamp

	userId := c.GetInt("id")
	release, ok, err := service.AcquireLogExportLock(userId)
	if err != nil {
		common.SysError(common.LogText("failed to lock log export: %s", err.Error()))
		common.ApiErrorT(c, "Failed to export logs")
		return
	}
	if !ok {
		common.ApiErrorT(c, "Another log export is running. Try again after it finishes.")
		return
	}
	defer release()

	c.Header("Content-Type", "application/x-ndjson; charset=utf-8")
	c.Header("Cache-Control", "no-store")
	c.Header("X-Accel-Buffering", "no")
	c.Status(http.StatusOK)

	count := 0
	writeLog := func(log *model.Log) error {
		line, err := common.Marshal(log)
		if err != nil {
			return err
		}
		if _, err := c.Writer.Write(append(line, '\n')); err != nil {
			return err
		}
		count++
		return nil
	}
	ctx := c.Request.Context()
	if all {
		err = model.StreamAllLogs(ctx, filter, c.GetInt("role"), writeLog)
	} else {
		err = model.StreamUserLogs(ctx, userId, filter, writeLog)
	}
	if ctx.Err() != nil {
		return
	}
	// The status is already sent, so the result object becomes the last line.
	if err != nil {
		common.SysError(common.LogText("failed to export logs: %s", err.Error()))
		common.ApiErrorT(c, "Failed to export logs")
		return
	}
	common.ApiSuccess(c, gin.H{"count": count})
}

// Deprecated: SearchAllLogs 已废弃，前端未使用该接口。
func SearchAllLogs(c *gin.Context) {
	common.ApiErrorT(c, "This API is deprecated")
}

// Deprecated: SearchUserLogs 已废弃，前端未使用该接口。
func SearchUserLogs(c *gin.Context) {
	common.ApiErrorT(c, "This API is deprecated")
}

func parseBoundedNonNegativeInt(raw any) int {
	switch value := raw.(type) {
	case float64:
		if !math.IsNaN(value) && !math.IsInf(value, 0) && value == math.Trunc(value) && value >= 0 && value <= math.MaxInt32 {
			return int(value)
		}
	case json.Number:
		if parsed, err := value.Int64(); err == nil && parsed >= 0 && parsed <= math.MaxInt32 {
			return int(parsed)
		}
	case int:
		if value >= 0 && value <= math.MaxInt32 {
			return value
		}
	case int64:
		if value >= 0 && value <= math.MaxInt32 {
			return int(value)
		}
	}
	return 0
}

func extractManagedGroupLogCacheTokens(otherMap map[string]any) (int, int) {
	if otherMap == nil {
		return 0, 0
	}
	cacheWrite := parseBoundedNonNegativeInt(otherMap["cache_write_tokens"])
	if cacheWrite == 0 {
		cacheWrite = parseBoundedNonNegativeInt(otherMap["cache_creation_tokens"])
	}
	return parseBoundedNonNegativeInt(otherMap["cache_tokens"]), cacheWrite
}

func extractManagedGroupLogErrorFields(other string) (int, string, string) {
	otherMap, err := common.StrToMap(other)
	if err != nil || otherMap == nil {
		return 0, "", ""
	}
	return normalizeManagedGroupLogErrorFields(otherMap)
}

func normalizeManagedGroupLogErrorFields(otherMap map[string]interface{}) (int, string, string) {
	statusCode := 0
	switch value := otherMap["status_code"].(type) {
	case float64:
		if value == math.Trunc(value) && value >= 100 && value <= 599 {
			statusCode = int(value)
		}
	case json.Number:
		if parsed, parseErr := value.Int64(); parseErr == nil && parsed >= 100 && parsed <= 599 {
			statusCode = int(parsed)
		}
	}

	errorType, _ := otherMap["error_type"].(string)
	switch relaytypes.ErrorType(errorType) {
	case relaytypes.ErrorTypeNewAPIError,
		relaytypes.ErrorTypeOpenAIError,
		relaytypes.ErrorTypeClaudeError,
		relaytypes.ErrorTypeMidjourneyError,
		relaytypes.ErrorTypeGeminiError,
		relaytypes.ErrorTypeRerankError,
		relaytypes.ErrorTypeUpstreamError:
	default:
		errorType = ""
	}

	errorCode, _ := otherMap["error_code"].(string)
	if len(errorCode) > 64 {
		errorCode = ""
	} else {
		for index := 0; index < len(errorCode); index++ {
			character := errorCode[index]
			if (character >= 'a' && character <= 'z') ||
				(character >= 'A' && character <= 'Z') ||
				(character >= '0' && character <= '9') ||
				character == '.' || character == '_' || character == ':' || character == '-' {
				continue
			}
			errorCode = ""
			break
		}
	}
	return statusCode, errorType, errorCode
}

func GetManagedGroupLogs(c *gin.Context) {
	if c.GetBool("use_access_token") {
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
		c.JSON(http.StatusForbidden, gin.H{"success": false, "message": "Managed group logs are only available to assigned group managers."})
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
	startTimestamp, endTimestamp, ok := parseFlowQuotaTimeRange(c)
	if !ok {
		return
	}
	if endTimestamp-startTimestamp > managedGroupUsageMaxRangeSeconds {
		common.ApiErrorMsg(c, "time range cannot exceed 31 days")
		return
	}

	filter := model.ManagedGroupLogFilter{
		StartTime: startTimestamp,
		EndTime:   endTimestamp,
		Types:     []int{model.LogTypeConsume, model.LogTypeError},
		PageSize:  20,
	}
	rawCursor, hasCursor := c.GetQuery("cursor")
	rawPage, hasPage := c.GetQuery("p")
	if hasCursor {
		if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"code":    "MANAGED_GROUP_LOG_CURSOR_UNSUPPORTED",
				"message": "Cursor pagination is not supported on ClickHouse log storage.",
			})
			return
		}
		if hasPage {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "cursor and p cannot be used together"})
			return
		}
	}
	page := int64(1)
	if hasPage {
		page, err = strconv.ParseInt(rawPage, 10, 64)
		if err != nil || page < 1 {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "invalid p"})
			return
		}
	}
	if rawPageSize, exists := c.GetQuery("page_size"); exists {
		filter.PageSize, err = strconv.Atoi(rawPageSize)
		if err != nil || filter.PageSize < 1 || filter.PageSize > 100 {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "invalid page_size"})
			return
		}
	}
	if !hasCursor {
		if page-1 > 10000/int64(filter.PageSize) {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "pagination offset cannot exceed 10000"})
			return
		}
		offset := (page - 1) * int64(filter.PageSize)
		if offset > 10000 {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "pagination offset cannot exceed 10000"})
			return
		}
		filter.Offset = int(offset)
	}
	if rawType, exists := c.GetQuery("type"); exists {
		logType, parseErr := strconv.Atoi(rawType)
		if parseErr != nil || (logType != model.LogTypeConsume && logType != model.LogTypeError) {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "invalid type"})
			return
		}
		filter.Types = []int{logType}
	}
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
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "invalid token_id"})
			return
		}
	}
	if modelName, exists := c.GetQuery("model_name"); exists {
		filter.ModelName = modelName
		filter.HasModel = true
	}
	if requestID, exists := c.GetQuery("request_id"); exists {
		filter.RequestID = strings.TrimSpace(requestID)
		if filter.RequestID == "" {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "invalid request_id"})
			return
		}
	}

	queryHash := model.ManagedGroupLogQueryHash(filter)
	if hasCursor {
		decodedCursor, cursorErr := model.DecodeManagedGroupLogCursor(rawCursor, queryHash)
		if cursorErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"code":    "INVALID_CURSOR",
				"message": "Invalid or mismatched pagination cursor.",
			})
			return
		}
		filter.HasCursor = true
		filter.CursorCreatedAt = decodedCursor.TS
		filter.CursorID = decodedCursor.ID
		page = 0
	}

	rows, hasMore, err := model.GetManagedGroupLogs(groups, filter)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	items := make([]dto.ManagedGroupLogItem, 0, len(rows))
	for _, row := range rows {
		tokenName := row.TokenName
		if tokenName == "" {
			tokenName = fmt.Sprintf("#%d", row.TokenID)
		}
		otherMap, _ := common.StrToMap(row.Other)
		cacheTokens, cacheCreationTokens := extractManagedGroupLogCacheTokens(otherMap)
		item := dto.ManagedGroupLogItem{
			CreatedAt:           row.CreatedAt,
			Type:                row.Type,
			TokenID:             row.TokenID,
			TokenName:           tokenName,
			ModelName:           row.ModelName,
			UseGroup:            row.Group,
			PromptTokens:        row.PromptTokens,
			CompletionTokens:    row.CompletionTokens,
			CacheTokens:         cacheTokens,
			CacheCreationTokens: cacheCreationTokens,
			Quota:               row.Quota,
			UseTime:             row.UseTime,
			IsStream:            row.IsStream,
			RequestID:           row.RequestID,
		}
		if row.Type == model.LogTypeError && otherMap != nil {
			item.StatusCode, item.ErrorType, item.ErrorCode = normalizeManagedGroupLogErrorFields(otherMap)
		}
		items = append(items, item)
	}

	isClickHouse := common.UsingLogDatabase(common.DatabaseTypeClickHouse)
	consistencyModel := dto.ManagedGroupLogConsistencyBestEffortKeyset
	if isClickHouse {
		consistencyModel = dto.ManagedGroupLogConsistencyOffsetPagination
	}
	nextCursor := ""
	if !isClickHouse && hasMore && len(rows) > 0 {
		lastRow := rows[len(rows)-1]
		if encoded, encErr := model.EncodeManagedGroupLogCursor(lastRow.CreatedAt, lastRow.ID, queryHash); encErr == nil {
			nextCursor = encoded
		}
	}
	settledBeforeTs := common.GetTimestamp() - model.ManagedGroupLogSettleLagSeconds
	common.ApiSuccess(c, dto.ManagedGroupLogPage{
		Page:              int(page),
		PageSize:          filter.PageSize,
		HasMore:           hasMore,
		NextCursor:        nextCursor,
		ConsistencyModel:  consistencyModel,
		WindowClosed:      endTimestamp <= settledBeforeTs,
		SettledBeforeTs:   settledBeforeTs,
		CleanupBeforeTs:   model.GetLatestLogCleanupBeforeTs(),
		Groups:            groups,
		GroupDescriptions: getManagedGroupDescriptions(groups),
		Items:             items,
	})
}

func GetLogByKey(c *gin.Context) {
	tokenId := c.GetInt("token_id")
	if tokenId == 0 {
		common.ApiErrorI18n(c, i18n.MsgTokenInvalid)
		return
	}
	logs, err := model.GetLogByTokenId(tokenId)
	if err != nil {
		c.JSON(200, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	c.JSON(200, gin.H{
		"success": true,
		"message": "",
		"data":    logs,
	})
}

func GetRelayCallArchive(c *gin.Context) {
	requestId := c.Param("request_id")
	if requestId == "" {
		common.ApiErrorMsg(c, "request_id is required")
		return
	}
	archive, err := model.GetRelayCallArchiveByRequestId(requestId)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			common.ApiErrorI18n(c, i18n.MsgRelayCallArchiveNotFound)
			return
		}
		common.ApiError(c, err)
		return
	}
	if archive.TokenId > 0 {
		payloadRetentionDisabled, policyErr := model.GetTokenPayloadRetentionDisabled(archive.TokenId)
		if policyErr != nil && !errors.Is(policyErr, gorm.ErrRecordNotFound) {
			common.ApiError(c, policyErr)
			return
		}
		if payloadRetentionDisabled {
			common.ApiSuccess(c, relayCallArchiveResponse{
				RelayCallArchive:         archive,
				PayloadRetentionDisabled: true,
			})
			return
		}
	}
	envelope, err := service.ReadRelayCallArchiveEnvelope(archive)
	if err != nil {
		if errors.Is(err, service.ErrRelayCallArchiveBodyMissing) {
			common.ApiErrorI18n(c, i18n.MsgRelayCallArchiveBodyMissing)
			return
		}
		common.ApiError(c, err)
		return
	}
	common.ApiSuccess(c, relayCallArchiveResponse{
		RelayCallArchive: archive,
		RequestBody:      envelope.RequestBody,
		ResponseBody:     envelope.ResponseBody,
	})
}

func GetLogsStat(c *gin.Context) {
	logType, _ := strconv.Atoi(c.Query("type"))
	startTimestamp, _ := strconv.ParseInt(c.Query("start_timestamp"), 10, 64)
	endTimestamp, _ := strconv.ParseInt(c.Query("end_timestamp"), 10, 64)
	tokenName := c.Query("token_name")
	username := c.Query("username")
	modelName := c.Query("model_name")
	channel, _ := strconv.Atoi(c.Query("channel"))
	group := c.Query("group")
	dataMasking := c.Query("data_masking")
	stat, err := model.SumUsedQuota(logType, startTimestamp, endTimestamp, modelName, username, tokenName, channel, group, dataMasking)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	//tokenNum := model.SumUsedToken(logType, startTimestamp, endTimestamp, modelName, username, "")
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data": gin.H{
			"quota": stat.Quota,
			"rpm":   stat.Rpm,
			"tpm":   stat.Tpm,
		},
	})
	return
}

func GetLogsSelfStat(c *gin.Context) {
	username := c.GetString("username")
	logType, _ := strconv.Atoi(c.Query("type"))
	startTimestamp, _ := strconv.ParseInt(c.Query("start_timestamp"), 10, 64)
	endTimestamp, _ := strconv.ParseInt(c.Query("end_timestamp"), 10, 64)
	if c.GetInt("role") < common.RoleAdminUser {
		var err error
		if startTimestamp, err = limitLogTimeRange(startTimestamp, endTimestamp); err != nil {
			common.ApiError(c, err)
			return
		}
	}
	tokenName := c.Query("token_name")
	modelName := c.Query("model_name")
	channel, _ := strconv.Atoi(c.Query("channel"))
	group := c.Query("group")
	quotaNum, err := model.SumUsedQuota(logType, startTimestamp, endTimestamp, modelName, username, tokenName, channel, group)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	//tokenNum := model.SumUsedToken(logType, startTimestamp, endTimestamp, modelName, username, tokenName)
	c.JSON(200, gin.H{
		"success": true,
		"message": "",
		"data": gin.H{
			"quota": quotaNum.Quota,
			"rpm":   quotaNum.Rpm,
			"tpm":   quotaNum.Tpm,
			//"token": tokenNum,
		},
	})
	return
}
