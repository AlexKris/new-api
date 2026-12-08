package controller

import (
	"strconv"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
)

const (
	defaultDataMaskingWindowSeconds = 7 * 24 * 60 * 60
	maxDataMaskingWindowSeconds     = 92 * 24 * 60 * 60
	maxDataMaskingPageNumber        = 10000
)

func parseOptionalInt64Param(raw string) (int64, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false, nil
	}
	val, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, true, err
	}
	return val, true, nil
}

func parseDataMaskingDashboardQuery(c *gin.Context) (model.DataMaskingDashboardQuery, error) {
	now := common.GetTimestamp()

	startTimestamp, hasStart, err := parseOptionalInt64Param(c.Query("start_timestamp"))
	if err != nil || (hasStart && startTimestamp <= 0) {
		return model.DataMaskingDashboardQuery{}, common.NewMessage("Invalid parameter", nil)
	}
	endTimestamp, hasEnd, err := parseOptionalInt64Param(c.Query("end_timestamp"))
	if err != nil || (hasEnd && endTimestamp <= 0) {
		return model.DataMaskingDashboardQuery{}, common.NewMessage("Invalid parameter", nil)
	}

	if !hasEnd || endTimestamp > now+3600 {
		endTimestamp = now
	}
	if !hasStart {
		startTimestamp = endTimestamp - defaultDataMaskingWindowSeconds
	}
	if startTimestamp > endTimestamp {
		return model.DataMaskingDashboardQuery{}, common.NewMessage("Start time cannot be later than end time", nil)
	}
	if endTimestamp-startTimestamp > maxDataMaskingWindowSeconds {
		return model.DataMaskingDashboardQuery{}, common.NewMessage("The time range cannot exceed {{days}} days", map[string]any{"days": maxDataMaskingWindowSeconds / 86400})
	}

	var tokenId int
	if rawTokID, hasTokID, tokErr := parseOptionalInt64Param(c.Query("token_id")); tokErr != nil || (hasTokID && rawTokID < 0) {
		return model.DataMaskingDashboardQuery{}, common.NewMessage("Invalid parameter", nil)
	} else if hasTokID {
		tokenId = int(rawTokID)
	}

	var tzOffsetPtr *int
	if rawTz, hasTz, tzErr := parseOptionalInt64Param(c.Query("tz_offset")); tzErr != nil {
		return model.DataMaskingDashboardQuery{}, common.NewMessage("Invalid parameter", nil)
	} else if hasTz && rawTz >= -840 && rawTz <= 840 {
		tzVal := int(rawTz)
		tzOffsetPtr = &tzVal
	}

	emptyToken := c.Query("empty_token") == "1" || strings.EqualFold(c.Query("empty_token"), "true")

	return model.DataMaskingDashboardQuery{
		StartTimestamp: startTimestamp,
		EndTimestamp:   endTimestamp,
		Username:       strings.TrimSpace(c.Query("username")),
		TokenId:        tokenId,
		TokenName:      strings.TrimSpace(c.Query("token_name")),
		EmptyToken:     emptyToken,
		Group:          strings.TrimSpace(c.Query("group")),
		Keyword:        strings.TrimSpace(c.Query("keyword")),
		TzOffsetMin:    tzOffsetPtr,
	}, nil
}

func GetDataMaskingDashboard(c *gin.Context) {
	query, err := parseDataMaskingDashboardQuery(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	resp, err := model.GetDataMaskingDashboard(c.Request.Context(), query)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	common.ApiSuccess(c, resp)
}

func GetDataMaskingItemLogs(c *gin.Context) {
	baseQuery, err := parseDataMaskingDashboardQuery(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	valueKey := strings.TrimSpace(c.Query("value_key"))
	category := strings.TrimSpace(c.Query("category"))
	action := strings.TrimSpace(c.Query("action"))
	includeSkipped := c.Query("include_skipped") == "1" || strings.EqualFold(c.Query("include_skipped"), "true")

	if valueKey == "" && category == "" && baseQuery.TokenId <= 0 && baseQuery.TokenName == "" && !baseQuery.EmptyToken && baseQuery.Username == "" {
		common.ApiErrorT(c, "At least one filter condition is required")
		return
	}

	if rawPage, hasPage, pErr := parseOptionalInt64Param(c.Query("p")); pErr != nil || (hasPage && rawPage < 1) {
		common.ApiErrorT(c, "Invalid parameter")
		return
	} else if hasPage && rawPage > maxDataMaskingPageNumber {
		pageInfo := common.GetPageQuery(c)
		pageInfo.SetTotal(0)
		pageInfo.SetItems([]model.DataMaskingMatchedLog{})
		common.ApiSuccess(c, pageInfo)
		return
	}

	pageInfo := common.GetPageQuery(c)
	pageSize := min(max(pageInfo.GetPageSize(), 1), 100)
	pageNum := min(max(pageInfo.GetPage(), 1), maxDataMaskingPageNumber)
	offset := (pageNum - 1) * pageSize

	matched, total, err := model.GetDataMaskingMatchedLogs(c.Request.Context(), model.DataMaskingItemLogsQuery{
		DataMaskingDashboardQuery: baseQuery,
		ValueKey:                  valueKey,
		Category:                  category,
		Action:                    action,
		IncludeSkipped:            includeSkipped,
	}, offset, pageSize)
	if err != nil {
		common.ApiError(c, err)
		return
	}

	rawLogs := make([]*model.Log, 0, len(matched))
	for i := range matched {
		if matched[i].Log != nil {
			rawLogs = append(rawLogs, matched[i].Log)
		}
	}
	if c.GetInt("role") < common.RoleRootUser {
		model.FormatAdminLogs(rawLogs)
	} else {
		model.FormatRootLogs(rawLogs)
	}

	pageInfo.SetTotal(int(total))
	pageInfo.SetItems(matched)
	common.ApiSuccess(c, pageInfo)
}
