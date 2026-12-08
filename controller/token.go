package controller

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/ratio_setting"

	"github.com/gin-gonic/gin"
	"github.com/shopspring/decimal"
)

const defaultTokenGroupQueryValue = "__default__"

type tokenAutoGroupsInput struct {
	Set    bool
	Groups []string
}

func (input *tokenAutoGroupsInput) UnmarshalJSON(data []byte) error {
	input.Set = true
	if strings.TrimSpace(string(data)) == "null" {
		input.Groups = nil
		return nil
	}
	return common.Unmarshal(data, &input.Groups)
}

type tokenRequest struct {
	model.Token
	AutoGroups              tokenAutoGroupsInput `json:"auto_groups"`
	DisablePayloadRetention *bool                `json:"disable_payload_retention"`
	DataMaskingEnabled      *bool                `json:"data_masking_enabled"`
	DataMaskingMode         *string              `json:"data_masking_mode"`
	// 指针区分“未传”和显式 false：新建时未传即关闭，更新时未传则保留原值。
	AllowUserQuotaQuery *bool `json:"allow_user_quota_query"`
}

type tokenResponse struct {
	*model.Token
	AutoGroups              []string `json:"auto_groups"`
	DisablePayloadRetention *bool    `json:"disable_payload_retention,omitempty"`
	DataMaskingEnabled      *bool    `json:"data_masking_enabled,omitempty"`
	DataMaskingMode         string   `json:"data_masking_mode,omitempty"`
}

func resolveRequestedTokenDataMaskingMode(modePtr *string, enabledPtr *bool) (string, bool, error) {
	if modePtr == nil && enabledPtr == nil {
		return "", false, nil
	}
	if modePtr != nil {
		mode := *modePtr
		if !model.IsValidTokenDataMaskingMode(mode) {
			return "", true, common.NewMessage("Invalid parameters")
		}
		if enabledPtr != nil {
			expectedLegacy := mode == model.TokenDataMaskingModeEnabled
			if *enabledPtr != expectedLegacy {
				return "", true, common.NewMessage("Invalid parameters")
			}
		}
		return mode, true, nil
	}
	if *enabledPtr {
		return model.TokenDataMaskingModeEnabled, true, nil
	}
	// Legacy boolean false maps strictly to inherit, never silently exempt.
	return model.TokenDataMaskingModeInherit, true, nil
}

func maxTokenQuota() int {
	quota, err := common.WalletQuotaFromDecimalStrict(
		decimal.NewFromInt(1_000_000_000).Mul(decimal.NewFromFloat(common.QuotaPerUnit)),
	)
	if err != nil {
		return common.MaxWalletQuota
	}
	return quota
}

func buildMaskedTokenResponse(token *model.Token, includeRetentionPolicy bool) *tokenResponse {
	if token == nil {
		return nil
	}
	maskedToken := *token
	maskedToken.Key = token.GetMaskedKey()
	autoGroups, err := token.GetAutoGroups()
	if err != nil {
		common.SysError(common.LogText("failed to parse auto groups for token %d: %v", token.Id, err))
		autoGroups = nil
	}
	if len(autoGroups) == 0 {
		autoGroups = nil
	}
	response := &tokenResponse{Token: &maskedToken, AutoGroups: autoGroups}
	if includeRetentionPolicy {
		response.DisablePayloadRetention = &maskedToken.DisablePayloadRetention
		effectiveMode := maskedToken.EffectiveDataMaskingMode()
		legacyEnabled := effectiveMode == model.TokenDataMaskingModeEnabled
		response.DataMaskingEnabled = &legacyEnabled
		response.DataMaskingMode = effectiveMode
	}
	return response
}

func buildMaskedTokenResponses(tokens []*model.Token, includeRetentionPolicy bool) []*tokenResponse {
	maskedTokens := make([]*tokenResponse, 0, len(tokens))
	for _, token := range tokens {
		maskedTokens = append(maskedTokens, buildMaskedTokenResponse(token, includeRetentionPolicy))
	}
	return maskedTokens
}

func getTokenManagementScope(c *gin.Context) (model.TokenScope, error) {
	scope, ok := common.GetContextKeyType[model.TokenScope](c, constant.ContextKeyTokenManagementScope)
	if !ok {
		return model.TokenScope{}, model.ErrTokenScopeDenied
	}
	return scope, nil
}

func getTokenRequestUserGroup(c *gin.Context) (string, error) {
	if userGroup := common.GetContextKeyString(c, constant.ContextKeyUserGroup); userGroup != "" {
		return userGroup, nil
	}
	if userGroup := c.GetString("group"); userGroup != "" {
		return userGroup, nil
	}
	return model.GetUserGroup(c.GetInt("id"), false)
}

func setTokenAutoGroups(c *gin.Context, token *model.Token, groups []string) bool {
	if len(groups) == 0 {
		if err := token.SetAutoGroups(nil); err != nil {
			common.ApiError(c, err)
			return false
		}
		return true
	}

	maxCount := setting.GetMaxTokenAutoGroups()
	if len(groups) > maxCount {
		common.ApiErrorT(c, "A token can select at most {{max}} Auto groups", map[string]any{"max": maxCount})
		return false
	}

	userGroup := ""
	if c.GetInt("role") != common.RoleRootUser {
		var err error
		userGroup, err = getTokenRequestUserGroup(c)
		if err != nil {
			common.ApiError(c, err)
			return false
		}
	}
	seen := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		if _, ok := seen[group]; ok {
			common.ApiErrorT(c, "Auto group {{group}} is duplicated", map[string]any{"group": group})
			return false
		}
		seen[group] = struct{}{}
		valid := ratio_setting.ContainsGroupRatio(group)
		if c.GetInt("role") != common.RoleRootUser {
			valid = service.IsUserSelectableGroup(userGroup, group)
		}
		if !valid {
			common.ApiErrorT(c, "Auto group {{group}} is unavailable or unauthorized", map[string]any{"group": group})
			return false
		}
	}

	if err := token.SetAutoGroups(groups); err != nil {
		common.ApiError(c, err)
		return false
	}
	return true
}

func validateTokenGroup(c *gin.Context, group string) bool {
	if group == "" || group == "auto" {
		return true
	}
	valid := ratio_setting.ContainsGroupRatio(group)
	if c.GetInt("role") != common.RoleRootUser {
		userGroup, err := getTokenRequestUserGroup(c)
		if err != nil {
			common.ApiError(c, err)
			return false
		}
		valid = service.IsUserSelectableGroup(userGroup, group)
	}
	if !valid {
		common.ApiErrorT(c, "Auto group {{group}} is unavailable or unauthorized", map[string]any{"group": group})
		return false
	}
	return true
}

func parseTokenStatuses(c *gin.Context) ([]int, error) {
	var statuses []int
	for _, value := range c.QueryArray("status") {
		for _, item := range strings.Split(value, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			status, err := strconv.Atoi(item)
			if err != nil {
				return nil, fmt.Errorf("invalid token status %q: %w", item, err)
			}
			statuses = append(statuses, status)
		}
	}
	return statuses, nil
}

func parseTokenGroups(c *gin.Context) []string {
	var groups []string
	for _, value := range c.QueryArray("group") {
		for _, item := range strings.Split(value, ",") {
			item = strings.TrimSpace(item)
			if item == defaultTokenGroupQueryValue {
				groups = append(groups, "")
			} else if item != "" {
				groups = append(groups, item)
			}
		}
	}
	return groups
}

func buildTokenListFilters(c *gin.Context) (model.TokenListFilters, error) {
	statuses, err := parseTokenStatuses(c)
	if err != nil {
		return model.TokenListFilters{}, err
	}
	return model.TokenListFilters{
		Statuses: statuses,
		Groups:   parseTokenGroups(c),
	}, nil
}

func GetAllTokens(c *gin.Context) {
	scope, err := getTokenManagementScope(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	pageInfo := common.GetPageQuery(c)
	filters, err := buildTokenListFilters(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	tokens, err := model.GetAllUserTokens(scope, pageInfo.GetStartIdx(), pageInfo.GetPageSize(), c.Query("sort_by"), c.Query("sort_order"), filters)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	total, err := model.CountUserTokensWithFilters(scope, filters)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	pageInfo.SetTotal(int(total))
	pageInfo.SetItems(buildMaskedTokenResponses(tokens, c.GetInt("role") == common.RoleRootUser))
	common.ApiSuccess(c, pageInfo)
}

func SearchTokens(c *gin.Context) {
	scope, err := getTokenManagementScope(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	keyword := c.Query("keyword")
	token := c.Query("token")

	pageInfo := common.GetPageQuery(c)
	filters, err := buildTokenListFilters(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}

	tokens, total, err := model.SearchUserTokens(scope, keyword, token, pageInfo.GetStartIdx(), pageInfo.GetPageSize(), c.Query("sort_by"), c.Query("sort_order"), filters)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	pageInfo.SetTotal(int(total))
	pageInfo.SetItems(buildMaskedTokenResponses(tokens, c.GetInt("role") == common.RoleRootUser))
	common.ApiSuccess(c, pageInfo)
}

func GetTokenGroupCounts(c *gin.Context) {
	scope, err := getTokenManagementScope(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	statuses, err := parseTokenStatuses(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	counts, err := model.CountUserTokensByGroup(scope, statuses)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	common.ApiSuccess(c, counts)
}

func GetToken(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		common.ApiError(c, err)
		return
	}
	scope, err := getTokenManagementScope(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	token, err := model.GetTokenByIds(id, scope)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	common.ApiSuccess(c, buildMaskedTokenResponse(token, c.GetInt("role") == common.RoleRootUser))
}

func GetTokenAutoGroups(c *gin.Context) {
	if c.GetInt("role") == common.RoleRootUser {
		groups := make([]string, 0)
		for group := range ratio_setting.GetGroupRatioCopy() {
			groups = append(groups, group)
		}
		sort.Strings(groups)
		common.ApiSuccess(c, gin.H{"groups": groups, "max_count": setting.GetMaxTokenAutoGroups()})
		return
	}
	userGroup, err := getTokenRequestUserGroup(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	common.ApiSuccess(c, gin.H{
		"groups":    service.GetUserAutoGroup(userGroup),
		"max_count": setting.GetMaxTokenAutoGroups(),
	})
}

func GetTokenKey(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		common.ApiError(c, err)
		return
	}
	scope, err := getTokenManagementScope(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	token, err := model.GetTokenByIds(id, scope)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	params := tokenAuditParams(c)
	params["id"], params["name"] = token.Id, token.Name
	common.SetContextKey(c, constant.ContextKeyTokenAuditSucceeded, true)
	common.ApiSuccess(c, gin.H{
		"key": token.GetFullKey(),
	})
}

func GetTokenStatus(c *gin.Context) {
	tokenId := c.GetInt("token_id")
	userId := c.GetInt("id")
	token, err := model.GetTokenByIds(tokenId, model.UserTokenScope(userId))
	if err != nil {
		common.ApiError(c, err)
		return
	}
	expiredAt := token.ExpiredTime
	if expiredAt == -1 {
		expiredAt = 0
	}
	c.JSON(http.StatusOK, gin.H{
		"object":          "credit_summary",
		"total_granted":   token.RemainQuota,
		"total_used":      0, // not supported currently
		"total_available": token.RemainQuota,
		"expires_at":      expiredAt * 1000,
	})
}

func GetTokenUsage(c *gin.Context) {
	authHeader := c.GetHeader("Authorization")
	if authHeader == "" {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"message": "No Authorization header",
		})
		return
	}

	parts := strings.Split(authHeader, " ")
	if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"message": "Invalid Bearer token",
		})
		return
	}
	tokenKey := parts[1]

	token, err := model.GetTokenByKey(strings.TrimPrefix(tokenKey, "sk-"), false)
	if err != nil {
		common.SysError(common.LogText("failed to get token by key: %s", err.Error()))
		common.ApiErrorI18n(c, i18n.MsgTokenGetInfoFailed)
		return
	}

	expiredAt := token.ExpiredTime
	if expiredAt == -1 {
		expiredAt = 0
	}

	data := gin.H{
		"object":               "token_usage",
		"name":                 token.Name,
		"total_granted":        token.RemainQuota + token.UsedQuota,
		"total_used":           token.UsedQuota,
		"total_available":      token.RemainQuota,
		"unlimited_quota":      token.UnlimitedQuota,
		"model_limits":         token.GetModelLimitsMap(),
		"model_limits_enabled": token.ModelLimitsEnabled,
		"expires_at":           expiredAt,
	}
	// 用户额度只在令牌允许时返回；IP 白名单已由 TokenAuthReadOnly 检查。
	if token.AllowUserQuotaQuery {
		userQuota, err := model.GetUserQuota(token.UserId, false)
		var userUsedQuota int
		if err == nil {
			userUsedQuota, err = model.GetUserUsedQuota(token.UserId)
		}
		if err != nil {
			common.SysError(common.LogText("failed to get user quota: %s", err.Error()))
			common.ApiErrorI18n(c, i18n.MsgTokenGetInfoFailed)
			return
		}
		data["user_quota"] = gin.H{
			"total_available": userQuota,
			"total_used":      userUsedQuota,
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    true,
		"message": "ok",
		"data":    data,
	})
}

func AddToken(c *gin.Context) {
	scope, err := getTokenManagementScope(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	request := tokenRequest{}
	err = c.ShouldBindJSON(&request)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	token := request.Token
	if len(token.Name) > 50 {
		common.ApiErrorT(c, "Token name is too long")
		return
	}
	params := tokenAuditParams(c)
	params["name"] = token.Name
	// 非无限额度时，检查额度值是否超出有效范围
	if !token.UnlimitedQuota {
		if token.RemainQuota < 0 {
			common.ApiErrorT(c, "Quota value cannot be negative")
			return
		}
		maxQuotaValue := maxTokenQuota()
		if token.RemainQuota > maxQuotaValue {
			common.ApiErrorT(c, "Quota value exceeds valid range, maximum is {{max}}", map[string]any{"max": logger.FormatQuota(maxQuotaValue)})
			return
		}
	}
	if !validateTokenGroup(c, token.Group) {
		return
	}
	if token.Group == "auto" {
		if !setTokenAutoGroups(c, &token, request.AutoGroups.Groups) {
			return
		}
	} else {
		token.CrossGroupRetry = false
		_ = token.SetAutoGroups(nil)
	}
	key, err := common.GenerateKey()
	if err != nil {
		common.ApiErrorT(c, "Failed to generate token")
		common.SysLog(common.LogText("failed to generate token key: %s", err.Error()))
		return
	}
	cleanToken := model.Token{
		UserId:             c.GetInt("id"),
		Name:               token.Name,
		Key:                key,
		CreatedTime:        common.GetTimestamp(),
		AccessedTime:       common.GetTimestamp(),
		ExpiredTime:        token.ExpiredTime,
		RemainQuota:        token.RemainQuota,
		UnlimitedQuota:     token.UnlimitedQuota,
		ModelLimitsEnabled: token.ModelLimitsEnabled,
		ModelLimits:        token.ModelLimits,
		AllowIps:           token.AllowIps,
		Group:              token.Group,
		CrossGroupRetry:    token.CrossGroupRetry,
		AutoGroups:         token.AutoGroups,
	}
	if c.GetInt("role") == common.RoleRootUser {
		requestedMode, modeSpecified, modeErr := resolveRequestedTokenDataMaskingMode(request.DataMaskingMode, request.DataMaskingEnabled)
		if modeErr != nil {
			common.ApiErrorStatus(c, http.StatusBadRequest, modeErr)
			return
		}
		enablesRootFlag := (request.DisablePayloadRetention != nil && *request.DisablePayloadRetention) ||
			(modeSpecified && requestedMode != model.TokenDataMaskingModeInherit)
		if enablesRootFlag && c.GetBool("use_access_token") {
			c.JSON(http.StatusForbidden, gin.H{
				"success": false,
				"code":    "AUTH_SESSION_REQUIRED",
				"message": "This operation requires dashboard session authentication. API access token is not allowed.",
			})
			return
		}
		if request.DisablePayloadRetention != nil {
			cleanToken.DisablePayloadRetention = *request.DisablePayloadRetention
		}
		if modeSpecified {
			cleanToken.DataMaskingMode = requestedMode
			cleanToken.DataMaskingEnabled = requestedMode == model.TokenDataMaskingModeEnabled
		} else {
			cleanToken.DataMaskingMode = model.TokenDataMaskingModeInherit
			cleanToken.DataMaskingEnabled = false
		}
	} else {
		cleanToken.DataMaskingMode = model.TokenDataMaskingModeInherit
		cleanToken.DataMaskingEnabled = false
	}
	cleanToken.AllowUserQuotaQuery = request.AllowUserQuotaQuery != nil && *request.AllowUserQuotaQuery
	err = cleanToken.InsertWithManagementScopeAndAudit(scope, c.GetInt("role") != common.RoleRootUser, model.BuildSecurityAuditContext(c))
	if err != nil {
		if errors.Is(err, model.ErrTokenManager) {
			c.JSON(http.StatusForbidden, gin.H{"success": false, "code": "GROUP_MANAGER_READ_ONLY", "message": err.Error()})
			return
		}
		if errors.Is(err, model.ErrDataMaskingExplicitExemptionDisabled) {
			c.JSON(http.StatusForbidden, gin.H{
				"success": false,
				"code":    "FEATURE_DISABLED",
				"message": "Explicit data masking exemption is currently disabled.",
			})
			return
		}
		common.ApiError(c, err)
		return
	}
	params["id"] = cleanToken.Id
	common.SetContextKey(c, constant.ContextKeyTokenAuditSucceeded, true)
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
	})
}

func DeleteToken(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	scope, err := getTokenManagementScope(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	token, err := model.GetTokenByIds(id, scope)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	params := tokenAuditParams(c)
	params["id"], params["name"] = token.Id, token.Name
	err = token.Delete()
	if err != nil {
		common.ApiError(c, err)
		return
	}
	common.SetContextKey(c, constant.ContextKeyTokenAuditSucceeded, true)
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
	})
}

func UpdateToken(c *gin.Context) {
	scope, err := getTokenManagementScope(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	statusOnly := c.Query("status_only")
	request := tokenRequest{}
	err = c.ShouldBindJSON(&request)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	token := request.Token
	params := tokenAuditParams(c)
	if token.Id > 0 {
		params["id"] = token.Id
	}
	if len(token.Name) > 50 {
		common.ApiErrorT(c, "Token name is too long")
		return
	}
	if !token.UnlimitedQuota {
		if token.RemainQuota < 0 {
			common.ApiErrorT(c, "Quota value cannot be negative")
			return
		}
		maxQuotaValue := maxTokenQuota()
		if token.RemainQuota > maxQuotaValue {
			common.ApiErrorT(c, "Quota value exceeds valid range, maximum is {{max}}", map[string]any{"max": logger.FormatQuota(maxQuotaValue)})
			return
		}
	}
	cleanToken, err := model.GetTokenByIds(token.Id, scope)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	params["name"] = cleanToken.Name
	previous := *cleanToken
	if token.Status == common.TokenStatusEnabled {
		if cleanToken.Status == common.TokenStatusExpired && cleanToken.ExpiredTime <= common.GetTimestamp() && cleanToken.ExpiredTime != -1 {
			common.ApiErrorT(c, "Token has expired and cannot be enabled. Please modify the expiration time or set it to never expire")
			return
		}
		if cleanToken.Status == common.TokenStatusExhausted && cleanToken.RemainQuota <= 0 && !cleanToken.UnlimitedQuota {
			common.ApiErrorT(c, "Token quota is exhausted and cannot be enabled. Please modify the remaining quota or set it to unlimited")
			return
		}
	}
	if statusOnly != "" {
		cleanToken.Status = token.Status
	} else {
		if !validateTokenGroup(c, token.Group) {
			return
		}
		// If you add more fields, please also update token.Update()
		cleanToken.Name = token.Name
		cleanToken.ExpiredTime = token.ExpiredTime
		cleanToken.RemainQuota = token.RemainQuota
		cleanToken.UnlimitedQuota = token.UnlimitedQuota
		cleanToken.ModelLimitsEnabled = token.ModelLimitsEnabled
		cleanToken.ModelLimits = token.ModelLimits
		cleanToken.AllowIps = token.AllowIps
		if request.AllowUserQuotaQuery != nil {
			cleanToken.AllowUserQuotaQuery = *request.AllowUserQuotaQuery
		}
		cleanToken.Group = token.Group
		cleanToken.CrossGroupRetry = token.CrossGroupRetry
		if token.Group != "auto" {
			cleanToken.CrossGroupRetry = false
			_ = cleanToken.SetAutoGroups(nil)
		} else if request.AutoGroups.Set {
			if !setTokenAutoGroups(c, cleanToken, request.AutoGroups.Groups) {
				return
			}
		}
	}
	retentionPolicyChanged := false
	previousRetentionPolicy := cleanToken.DisablePayloadRetention
	dataMaskingChanged := false
	dataMaskingModeSpecified := false
	requestedDataMaskingMode := ""
	previousDataMaskingMode := cleanToken.EffectiveDataMaskingMode()
	if statusOnly == "" && c.GetInt("role") == common.RoleRootUser {
		var modeErr error
		requestedDataMaskingMode, dataMaskingModeSpecified, modeErr = resolveRequestedTokenDataMaskingMode(request.DataMaskingMode, request.DataMaskingEnabled)
		if modeErr != nil {
			common.ApiErrorStatus(c, http.StatusBadRequest, modeErr)
			return
		}
		retentionPolicyChanged = request.DisablePayloadRetention != nil && cleanToken.DisablePayloadRetention != *request.DisablePayloadRetention
		dataMaskingChanged = dataMaskingModeSpecified && previousDataMaskingMode != requestedDataMaskingMode
		if (retentionPolicyChanged || dataMaskingChanged) && c.GetBool("use_access_token") {
			c.JSON(http.StatusForbidden, gin.H{
				"success": false,
				"code":    "AUTH_SESSION_REQUIRED",
				"message": "This operation requires dashboard session authentication. API access token is not allowed.",
			})
			return
		}
		if retentionPolicyChanged {
			cleanToken.DisablePayloadRetention = *request.DisablePayloadRetention
		}
	}
	if dataMaskingModeSpecified && c.GetInt("role") == common.RoleRootUser && statusOnly == "" {
		// Re-check session gate unconditionally when writing policy columns.
		if c.GetBool("use_access_token") {
			c.JSON(http.StatusForbidden, gin.H{
				"success": false,
				"code":    "AUTH_SESSION_REQUIRED",
				"message": "This operation requires dashboard session authentication. API access token is not allowed.",
			})
			return
		}
		dataMaskingChanged, previousDataMaskingMode, err = cleanToken.UpdateWithDataMaskingPolicy(requestedDataMaskingMode, model.BuildSecurityAuditContext(c))
	} else {
		err = cleanToken.Update()
	}
	if err != nil {
		if errors.Is(err, model.ErrDataMaskingExplicitExemptionDisabled) {
			c.JSON(http.StatusForbidden, gin.H{
				"success": false,
				"code":    "FEATURE_DISABLED",
				"message": "Explicit data masking exemption is currently disabled.",
			})
			return
		}
		common.ApiError(c, err)
		return
	}
	params["name"] = cleanToken.Name
	if statusOnly != "" {
		params["from"], params["to"] = previous.Status, cleanToken.Status
	} else {
		changedFields := []string{}
		for _, field := range []struct {
			name    string
			changed bool
		}{
			{"name", previous.Name != cleanToken.Name},
			{"expired_time", previous.ExpiredTime != cleanToken.ExpiredTime},
			{"remain_quota", previous.RemainQuota != cleanToken.RemainQuota},
			{"unlimited_quota", previous.UnlimitedQuota != cleanToken.UnlimitedQuota},
			{"model_limits_enabled", previous.ModelLimitsEnabled != cleanToken.ModelLimitsEnabled},
			{"model_limits", previous.ModelLimits != cleanToken.ModelLimits},
			{"allow_ips", (previous.AllowIps == nil) != (cleanToken.AllowIps == nil) ||
				(previous.AllowIps != nil && cleanToken.AllowIps != nil && *previous.AllowIps != *cleanToken.AllowIps)},
			{"allow_user_quota_query", previous.AllowUserQuotaQuery != cleanToken.AllowUserQuotaQuery},
			{"group", previous.Group != cleanToken.Group},
			{"cross_group_retry", previous.CrossGroupRetry != cleanToken.CrossGroupRetry},
			{"auto_groups", previous.AutoGroups != cleanToken.AutoGroups},
		} {
			if field.changed {
				changedFields = append(changedFields, field.name)
			}
		}
		params["changed_fields"] = changedFields
	}
	common.SetContextKey(c, constant.ContextKeyTokenAuditSucceeded, true)
	if retentionPolicyChanged {
		recordManageAudit(c, "token.payload_retention_update", map[string]interface{}{
			"token_id": cleanToken.Id,
			"from":     previousRetentionPolicy,
			"to":       cleanToken.DisablePayloadRetention,
		})
	}
	// token.data_masking_update is durably recorded inside the primary-DB
	// transaction via security_audit_outbox and relayed idempotently to LOG_DB.
	_ = dataMaskingChanged
	_ = previousDataMaskingMode
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    buildMaskedTokenResponse(cleanToken, c.GetInt("role") == common.RoleRootUser),
	})
}

type TokenBatch struct {
	Ids []int `json:"ids"`
}

func DeleteTokenBatch(c *gin.Context) {
	tokenBatch := TokenBatch{}
	if err := c.ShouldBindJSON(&tokenBatch); err != nil {
		common.ApiErrorT(c, "Invalid parameters")
		return
	}
	params := tokenBatchAuditParams(c, tokenBatch.Ids)
	if len(tokenBatch.Ids) == 0 {
		common.ApiErrorT(c, "Invalid parameters")
		return
	}
	scope, err := getTokenManagementScope(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	count, err := model.BatchDeleteTokens(tokenBatch.Ids, scope)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	params["count"] = count
	common.SetContextKey(c, constant.ContextKeyTokenAuditSucceeded, true)
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data":    count,
	})
}

func GetTokenKeysBatch(c *gin.Context) {
	tokenBatch := TokenBatch{}
	if err := c.ShouldBindJSON(&tokenBatch); err != nil {
		common.ApiErrorT(c, "Invalid parameters")
		return
	}
	params := tokenBatchAuditParams(c, tokenBatch.Ids)
	if len(tokenBatch.Ids) == 0 {
		common.ApiErrorT(c, "Invalid parameters")
		return
	}
	if len(tokenBatch.Ids) > 100 {
		common.ApiErrorT(c, "Too many items in batch request, maximum is {{max}}", map[string]any{"max": 100})
		return
	}
	scope, err := getTokenManagementScope(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	tokens, err := model.GetTokenKeysByIds(tokenBatch.Ids, scope)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	if len(tokens) != len(tokenBatch.Ids) {
		common.ApiError(c, model.ErrTokenScopeDenied)
		return
	}
	keysMap := make(map[int]string)
	returnedIDs := make([]int, 0, len(tokens))
	for _, t := range tokens {
		keysMap[t.Id] = t.GetFullKey()
		returnedIDs = append(returnedIDs, t.Id)
	}
	params["count"] = len(tokens)
	params["returned_ids"] = returnedIDs
	common.SetContextKey(c, constant.ContextKeyTokenAuditSucceeded, true)
	common.ApiSuccess(c, gin.H{"keys": keysMap})
}

func UpdateTokenDataMaskingBatch(c *gin.Context) {
	if c.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	if c.GetBool("use_access_token") {
		c.JSON(http.StatusForbidden, gin.H{
			"success": false,
			"code":    "AUTH_SESSION_REQUIRED",
			"message": "This operation requires dashboard session authentication. API access token is not allowed.",
		})
		return
	}
	var request struct {
		Ids     []int   `json:"ids"`
		Enabled *bool   `json:"enabled"`
		Mode    *string `json:"mode"`
	}
	if err := c.ShouldBindJSON(&request); err != nil || len(request.Ids) == 0 {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	mode, specified, modeErr := resolveRequestedTokenDataMaskingMode(request.Mode, request.Enabled)
	if modeErr != nil || !specified {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	if mode == model.TokenDataMaskingModeExempt && !common.IsDataMaskingExplicitExemptionEnabled() {
		c.JSON(http.StatusForbidden, gin.H{
			"success": false,
			"code":    "FEATURE_DISABLED",
			"message": "Explicit data masking exemption is currently disabled.",
		})
		return
	}
	if len(request.Ids) > 200 {
		common.ApiErrorT(c, "Too many items in batch request, maximum is {{max}}", map[string]any{"max": 200})
		return
	}
	scope, err := getTokenManagementScope(c)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	matched, changedTokens, err := model.BatchUpdateTokenDataMaskingMode(request.Ids, mode, scope, model.BuildSecurityAuditContext(c))
	if err != nil {
		common.ApiError(c, err)
		return
	}
	// Each changed token's audit event is durably recorded inside the same
	// primary-DB transaction via security_audit_outbox and relayed to LOG_DB.
	markAuditLogged(c)
	common.ApiSuccess(c, gin.H{
		"matched": matched,
		"updated": len(changedTokens),
	})
}
