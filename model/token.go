package model

import (
	"errors"
	"fmt"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/bytedance/gopkg/util/gopool"
	"gorm.io/gorm"
)

const (
	TokenDataMaskingModeInherit   = "inherit"
	TokenDataMaskingModeEnabled   = "enabled"
	TokenDataMaskingModeExempt    = "exempt"
	TokenDataMaskingModeCorrupted = "corrupted"
)

func IsValidTokenDataMaskingMode(mode string) bool {
	switch mode {
	case TokenDataMaskingModeInherit, TokenDataMaskingModeEnabled, TokenDataMaskingModeExempt:
		return true
	default:
		return false
	}
}

type Token struct {
	Id                      int            `json:"id"`
	UserId                  int            `json:"user_id" gorm:"index"`
	Key                     string         `json:"key" gorm:"type:varchar(128);uniqueIndex"`
	Status                  int            `json:"status" gorm:"default:1"`
	Name                    string         `json:"name" gorm:"index" `
	CreatedTime             int64          `json:"created_time" gorm:"bigint"`
	AccessedTime            int64          `json:"accessed_time" gorm:"bigint"`
	ExpiredTime             int64          `json:"expired_time" gorm:"bigint;default:-1"` // -1 means never expired
	RemainQuota             int            `json:"remain_quota" gorm:"default:0"`
	UnlimitedQuota          bool           `json:"unlimited_quota"`
	ModelLimitsEnabled      bool           `json:"model_limits_enabled"`
	ModelLimits             string         `json:"model_limits" gorm:"type:text"`
	AllowIps                *string        `json:"allow_ips" gorm:"default:''"`
	UsedQuota               int            `json:"used_quota" gorm:"default:0"` // used quota
	Group                   string         `json:"group" gorm:"default:''"`
	CrossGroupRetry         bool           `json:"cross_group_retry"` // 跨分组重试，仅auto分组有效
	AutoGroups              string         `json:"-" gorm:"type:text"`
	DisablePayloadRetention bool           `json:"-"`
	DataMaskingEnabled      bool           `json:"-"`
	DataMaskingMode         string         `json:"-" gorm:"type:varchar(16);not null;default:''"`
	DeletedAt               gorm.DeletedAt `gorm:"index"`
	// 允许用此令牌查询所属用户的额度；新建令牌默认关闭，需显式开启
	AllowUserQuotaQuery bool `json:"allow_user_quota_query"`
}

// EffectiveDataMaskingMode resolves the canonical tri-state mode from persisted
// columns. Legacy rows with empty DataMaskingMode never silently become exempt,
// and any unrecognized non-empty value resolves to TokenDataMaskingModeCorrupted
// (fail-closed protection).
func (token *Token) EffectiveDataMaskingMode() string {
	if token == nil {
		return TokenDataMaskingModeCorrupted
	}
	return ResolveTokenDataMaskingMode(token.DataMaskingMode, token.DataMaskingEnabled)
}

func ResolveTokenDataMaskingMode(mode string, legacyEnabled bool) string {
	switch mode {
	case "":
		if legacyEnabled {
			return TokenDataMaskingModeEnabled
		}
		return TokenDataMaskingModeInherit
	case TokenDataMaskingModeInherit, TokenDataMaskingModeEnabled, TokenDataMaskingModeExempt:
		return mode
	default:
		return TokenDataMaskingModeCorrupted
	}
}

type TokenGroupCount struct {
	Group string `json:"group" gorm:"column:token_group"`
	Count int64  `json:"count" gorm:"column:count"`
}

type TokenListFilters struct {
	Statuses []int
	Groups   []string
}

// TokenScope is the ownership boundary for dashboard token management.
// The zero value grants no access. Root callers use AllUsers; all other
// callers are restricted to one explicit user ID.
type TokenScope struct {
	AllUsers bool
	UserID   int
}

func AllUserTokenScope() TokenScope {
	return TokenScope{AllUsers: true}
}

func UserTokenScope(userID int) TokenScope {
	return TokenScope{UserID: userID}
}

func (scope TokenScope) apply(query *gorm.DB) (*gorm.DB, error) {
	switch {
	case scope.AllUsers && scope.UserID == 0:
		return query, nil
	case !scope.AllUsers && scope.UserID > 0:
		return query.Where("user_id = ?", scope.UserID), nil
	default:
		return nil, ErrTokenScopeDenied
	}
}

func (scope TokenScope) CanAccessUser(userID int) bool {
	if userID <= 0 {
		return false
	}
	return (scope.AllUsers && scope.UserID == 0) || (!scope.AllUsers && scope.UserID == userID)
}

func (token *Token) GetAutoGroups() ([]string, error) {
	if token.AutoGroups == "" {
		return nil, nil
	}
	var groups []string
	if err := common.UnmarshalJsonStr(token.AutoGroups, &groups); err != nil {
		return nil, err
	}
	return groups, nil
}

func (token *Token) SetAutoGroups(groups []string) error {
	if len(groups) == 0 {
		token.AutoGroups = ""
		return nil
	}
	data, err := common.Marshal(groups)
	if err != nil {
		return err
	}
	token.AutoGroups = string(data)
	return nil
}

func (token *Token) Clean() {
	token.Key = ""
}

func MaskTokenKey(key string) string {
	if key == "" {
		return ""
	}
	if len(key) <= 4 {
		return strings.Repeat("*", len(key))
	}
	if len(key) <= 8 {
		return key[:2] + "****" + key[len(key)-2:]
	}
	return key[:4] + "**********" + key[len(key)-4:]
}

func (token *Token) GetFullKey() string {
	return token.Key
}

func (token *Token) GetMaskedKey() string {
	return MaskTokenKey(token.Key)
}

func (token *Token) GetIpLimits() []string {
	// delete empty spaces
	//split with \n
	ipLimits := make([]string, 0)
	if token.AllowIps == nil {
		return ipLimits
	}
	cleanIps := strings.ReplaceAll(*token.AllowIps, " ", "")
	if cleanIps == "" {
		return ipLimits
	}
	ips := strings.SplitSeq(cleanIps, "\n")
	for ip := range ips {
		ip = strings.TrimSpace(ip)
		ip = strings.ReplaceAll(ip, ",", "")
		if ip != "" {
			ipLimits = append(ipLimits, ip)
		}
	}
	return ipLimits
}

func applyTokenListFilters(query *gorm.DB, filters TokenListFilters) *gorm.DB {
	if len(filters.Statuses) > 0 {
		query = query.Where("status IN ?", filters.Statuses)
	}
	if len(filters.Groups) > 0 {
		query = query.Where(commonGroupCol+" IN ?", filters.Groups)
	}
	return query
}

func tokenOrderClause(sortBy string, sortOrder string) string {
	columns := map[string]string{
		"id":            "id",
		"name":          "name",
		"status":        "status",
		"quota":         "remain_quota",
		"remain_quota":  "remain_quota",
		"used_quota":    "used_quota",
		"group":         commonGroupCol,
		"created_time":  "created_time",
		"accessed_time": "accessed_time",
		"expired_time":  "expired_time",
	}

	column, ok := columns[sortBy]
	if !ok {
		return "id desc"
	}
	order := strings.ToLower(sortOrder)
	if order != "asc" && order != "desc" {
		order = "desc"
	}
	if column == "id" {
		return column + " " + order
	}
	return column + " " + order + ", id desc"
}

func GetAllUserTokens(scope TokenScope, startIdx int, num int, sortBy string, sortOrder string, filters TokenListFilters) ([]*Token, error) {
	var tokens []*Token
	query, err := scope.apply(DB.Model(&Token{}))
	if err != nil {
		return nil, err
	}
	err = applyTokenListFilters(query, filters).
		Order(tokenOrderClause(sortBy, sortOrder)).
		Limit(num).
		Offset(startIdx).
		Find(&tokens).Error
	return tokens, err
}

func CountUserTokensByGroup(scope TokenScope, statuses []int) ([]TokenGroupCount, error) {
	var counts []TokenGroupCount
	query, err := scope.apply(DB.Model(&Token{}))
	if err != nil {
		return nil, err
	}
	query = query.Select(commonGroupCol + " AS token_group, COUNT(*) AS count")
	if len(statuses) > 0 {
		query = query.Where("status IN ?", statuses)
	}
	err = query.Group("group").Scan(&counts).Error
	return counts, err
}

// sanitizeLikePattern 校验并清洗用户输入的 LIKE 搜索模式。
// 规则：
//  1. 转义 ! 和 _（使用 ! 作为 ESCAPE 字符，兼容 MySQL/PostgreSQL/SQLite）
//  2. 连续的 % 合并为单个 %
//  3. 最多允许 2 个 %
//  4. 含 % 时（模糊搜索），去掉 % 后关键词长度必须 >= 2
//  5. 不含 % 时按精确匹配
func sanitizeLikePattern(input string) (string, error) {
	// 1. 先转义 ESCAPE 字符 ! 自身，再转义 _
	//    使用 ! 而非 \ 作为 ESCAPE 字符，避免 MySQL 中反斜杠的字符串转义问题
	input = strings.ReplaceAll(input, "!", "!!")
	input = strings.ReplaceAll(input, `_`, `!_`)

	if err := validateLikePattern(input); err != nil {
		return "", err
	}

	// 5. 无 % 时，精确全匹配
	return input, nil
}

func validateLikePattern(input string) error {
	// 1. 连续的 % 直接拒绝
	if strings.Contains(input, "%%") {
		return common.NewMessage("The search pattern cannot contain consecutive % wildcards")
	}

	// 2. 统计 % 数量，不得超过 2
	count := strings.Count(input, "%")
	if count > 2 {
		return common.NewMessage("The search pattern can contain at most 2 % wildcards")
	}

	// 3. 含 % 时，去掉 % 后关键词长度必须 >= 2
	if count > 0 {
		stripped := strings.ReplaceAll(input, "%", "")
		if len(stripped) < 2 {
			return common.NewMessage("Fuzzy search keywords must be at least 2 characters long")
		}
	}

	return nil
}

func buildContainsLikePattern(input string) string {
	input = strings.ReplaceAll(input, "!", "!!")
	input = strings.ReplaceAll(input, `%`, `!%`)
	input = strings.ReplaceAll(input, `_`, `!_`)
	return "%" + input + "%"
}

const searchHardLimit = 100

func SearchUserTokens(scope TokenScope, keyword string, token string, offset int, limit int, sortBy string, sortOrder string, filters TokenListFilters) (tokens []*Token, total int64, err error) {
	// model 层强制截断
	if limit <= 0 || limit > searchHardLimit {
		limit = searchHardLimit
	}
	if offset < 0 {
		offset = 0
	}

	if token != "" {
		token = strings.TrimPrefix(token, "sk-")
	}

	// 超量用户（令牌数超过上限）只允许精确搜索，禁止模糊搜索
	maxTokens := operation_setting.GetMaxUserTokens()
	hasFuzzy := keyword != "" || strings.Contains(token, "%")
	if hasFuzzy && !scope.AllUsers {
		count, err := CountUserTokens(scope)
		if err != nil {
			common.SysLog(common.LogText("failed to count user tokens: %s", err.Error()))
			return nil, 0, common.NewMessage("Failed to get the token count")
		}
		if int(count) > maxTokens {
			return nil, 0, common.NewMessage("Token count exceeds the limit. Only exact search is allowed, do not use the % wildcard")
		}
	}

	baseQuery, err := scope.apply(DB.Model(&Token{}))
	if err != nil {
		return nil, 0, err
	}
	baseQuery = applyTokenListFilters(baseQuery, filters)

	// 非空才加 LIKE 条件，空则跳过（不过滤该字段）
	if keyword != "" {
		baseQuery = baseQuery.Where("name LIKE ? ESCAPE '!'", buildContainsLikePattern(keyword))
	}
	if token != "" {
		tokenPattern, err := sanitizeLikePattern(token)
		if err != nil {
			return nil, 0, err
		}
		baseQuery = baseQuery.Where(commonKeyCol+" LIKE ? ESCAPE '!'", tokenPattern)
	}

	// 先查匹配总数（用于分页，受 maxTokens 上限保护，避免全表 COUNT）
	err = baseQuery.Limit(maxTokens).Count(&total).Error
	if err != nil {
		common.SysError(common.LogText("failed to count search tokens: %s", err.Error()))
		return nil, 0, common.NewMessage("Failed to search tokens")
	}

	// 再分页查数据
	err = baseQuery.Order(tokenOrderClause(sortBy, sortOrder)).Offset(offset).Limit(limit).Find(&tokens).Error
	if err != nil {
		common.SysError(common.LogText("failed to search tokens: %s", err.Error()))
		return nil, 0, common.NewMessage("Failed to search tokens")
	}
	return tokens, total, nil
}

func ValidateUserToken(key string) (token *Token, err error) {
	if key == "" {
		return nil, ErrTokenNotProvided
	}
	token, err = GetTokenByKey(key, false)
	if err == nil {
		if token.Status == common.TokenStatusExhausted ||
			token.Status == common.TokenStatusExpired ||
			token.Status != common.TokenStatusEnabled {
			return token, ErrTokenInvalid
		}
		if token.ExpiredTime != -1 && token.ExpiredTime < common.GetTimestamp() {
			if !common.RedisEnabled {
				token.Status = common.TokenStatusExpired
				err := token.SelectUpdate()
				if err != nil {
					common.SysLog(common.LogText("failed to update token status%s", err.Error()))
				}
			}
			return token, ErrTokenInvalid
		}
		if !token.UnlimitedQuota && token.RemainQuota <= 0 {
			if !common.RedisEnabled {
				token.Status = common.TokenStatusExhausted
				err := token.SelectUpdate()
				if err != nil {
					common.SysLog(common.LogText("failed to update token status%s", err.Error()))
				}
			}
			return token, ErrTokenInvalid
		}
		return token, nil
	}
	common.SysLog(common.LogText("ValidateUserToken: failed to get token: %s", err.Error()))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrTokenInvalid
	}
	return nil, fmt.Errorf("%w: %v", ErrDatabase, err)
}

func GetTokenByIds(id int, scope TokenScope) (*Token, error) {
	if id == 0 {
		return nil, common.NewMessage("Token ID or user ID is empty")
	}
	query, err := scope.apply(DB.Model(&Token{}))
	if err != nil {
		return nil, err
	}
	token := Token{Id: id}
	err = query.First(&token, "id = ?", id).Error
	return &token, err
}

func GetTokenById(id int) (*Token, error) {
	if id == 0 {
		return nil, errors.New("token id is empty")
	}
	token := Token{Id: id}
	var err error = nil
	err = DB.First(&token, "id = ?", id).Error
	return &token, err
}

func GetTokenPayloadRetentionDisabled(id int) (bool, error) {
	if id == 0 {
		return false, errors.New("id 为空！")
	}
	token := Token{Id: id}
	err := DB.Unscoped().Select("disable_payload_retention").First(&token, "id = ?", id).Error
	return token.DisablePayloadRetention, err
}

func GetTokenByKey(key string, fromDB bool) (token *Token, err error) {
	if !fromDB && common.RedisEnabled {
		// Try Redis first
		token, err := cacheGetTokenByKey(key)
		if err == nil {
			return token, nil
		}
		// Don't return error - fall through to DB
	}
	token = &Token{}
	if err = DB.Where(commonKeyCol+" = ?", key).First(token).Error; err != nil {
		return nil, err
	}
	if common.RedisEnabled {
		// 冷缓存时用数据库快照初始化；已存在的哈希只刷新 TTL，
		// 避免快照覆盖 Redis 中已被原子预扣的余额。初始化失败不影响本次读取。
		if _, cacheErr := cacheInitToken(*token); cacheErr != nil {
			common.SysLog(common.LogText("failed to init token cache: %s", cacheErr.Error()))
		}
	}
	return token, nil
}

func (token *Token) Insert() error {
	var err error
	err = DB.Create(token).Error
	return err
}

// InsertWithManagementScope serializes token creation with manager-scope
// assignment by locking the owning user row in the same transaction.
func (token *Token) InsertWithManagementScope(scope TokenScope, enforceUserLimit bool) error {
	if !scope.CanAccessUser(token.UserId) {
		return ErrTokenScopeDenied
	}
	return DB.Transaction(func(tx *gorm.DB) error {
		var user User
		if err := lockForUpdate(tx).Select("id").Where("id = ?", token.UserId).First(&user).Error; err != nil {
			return err
		}
		var managerScopeCount int64
		if err := tx.Model(&GroupManagerScope{}).Where("user_id = ?", token.UserId).Count(&managerScopeCount).Error; err != nil {
			return err
		}
		if managerScopeCount > 0 {
			return ErrTokenManager
		}
		if enforceUserLimit {
			var count int64
			if err := tx.Model(&Token{}).Where("user_id = ?", token.UserId).Count(&count).Error; err != nil {
				return err
			}
			if int(count) >= operation_setting.GetMaxUserTokens() {
				return common.NewMessage("Maximum number of tokens reached ({{max}})", map[string]any{"max": operation_setting.GetMaxUserTokens()})
			}
		}
		return tx.Create(token).Error
	})
}

// Update updates ordinary token metadata without touching data_masking_mode or
// data_masking_enabled so concurrent normal edits cannot overwrite an explicit
// root masking policy change or exemption revocation.
func (token *Token) Update() (err error) {
	if cacheErr := invalidateTokenCacheForMutation(token.Key); cacheErr != nil {
		common.SysLog(common.LogText("failed to invalidate token cache before update: %s", cacheErr.Error()))
	}
	return DB.Model(token).Select("name", "status", "expired_time", "remain_quota", "unlimited_quota",
		"model_limits_enabled", "model_limits", "allow_ips", "group", "cross_group_retry", "auto_groups",
		"disable_payload_retention", "allow_user_quota_query").Updates(token).Error
}

// ErrDataMaskingExplicitExemptionDisabled is returned when a locked transaction
// attempts to newly grant token exempt or channel trusted_plaintext while
// DATA_MASKING_EXPLICIT_EXEMPTION_ENABLED is disabled (including after a
// concurrent revocation won the row lock ahead of a stale edit).
var ErrDataMaskingExplicitExemptionDisabled = errors.New("explicit data masking exemption or trusted plaintext authorization is currently disabled")

// UpdateWithDataMaskingPolicy atomically updates token fields together with an
// explicit root-authorized data_masking_mode change, locking the token row to
// compare the real normalized before/after mode and persisting a durable
// plaintext-free SecurityAuditOutbox event in the same primary-DB transaction.
func (token *Token) UpdateWithDataMaskingPolicy(newMode string, auditCtx SecurityAuditContext) (bool, string, error) {
	if !IsValidTokenDataMaskingMode(newMode) {
		return false, "", common.NewMessage("Invalid parameters")
	}
	if cacheErr := invalidateTokenCacheForMutation(token.Key); cacheErr != nil {
		common.SysLog(common.LogText("failed to invalidate token cache before policy update: %s", cacheErr.Error()))
	}
	var changed bool
	var beforeMode string
	err := DB.Transaction(func(tx *gorm.DB) error {
		var current Token
		if err := lockForUpdate(tx).Select("id", "user_id", commonKeyCol, "data_masking_mode", "data_masking_enabled").
			Where("id = ?", token.Id).First(&current).Error; err != nil {
			return err
		}
		beforeMode = current.EffectiveDataMaskingMode()
		changed = beforeMode != newMode
		if changed && newMode == TokenDataMaskingModeExempt && !common.IsDataMaskingExplicitExemptionEnabled() {
			return ErrDataMaskingExplicitExemptionDisabled
		}
		token.DataMaskingMode = newMode
		token.DataMaskingEnabled = newMode == TokenDataMaskingModeEnabled
		if err := tx.Model(token).Select("name", "status", "expired_time", "remain_quota", "unlimited_quota",
			"model_limits_enabled", "model_limits", "allow_ips", "group", "cross_group_retry", "auto_groups",
			"disable_payload_retention", "data_masking_enabled", "data_masking_mode", "allow_user_quota_query").
			Updates(token).Error; err != nil {
			return err
		}
		if changed {
			payloadBytes, _ := common.Marshal(map[string]any{
				"token_id":  token.Id,
				"from_mode": beforeMode,
				"to_mode":   newMode,
				"from":      beforeMode == TokenDataMaskingModeEnabled,
				"to":        newMode == TokenDataMaskingModeEnabled,
			})
			if err := RecordSecurityAuditSync(tx, SecurityAuditEntry{
				Category:     AuditCategorySecurity,
				Action:       "token.data_masking_update",
				EntityType:   "token",
				EntityId:     token.Id,
				TargetUserId: current.UserId,
				ActorUserId:  auditCtx.ActorUserId,
				ActorRole:    auditCtx.ActorRole,
				FromMode:     beforeMode,
				ToMode:       newMode,
				AuthMethod:   auditCtx.AuthMethod,
				Ip:           auditCtx.Ip,
				UserAgent:    auditCtx.UserAgent,
				Method:       auditCtx.Method,
				Route:        auditCtx.Route,
				RequestId:    auditCtx.RequestId,
				Payload:      string(payloadBytes),
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return false, beforeMode, err
	}
	return changed, beforeMode, nil
}

// InsertWithManagementScopeAndAudit inserts a token under the same user row
// lock, group-manager exclusion, and per-user token cap as
// InsertWithManagementScope, and persists a durable SecurityAuditOutbox event
// in the same primary-DB transaction when a non-inherit data_masking_mode was
// explicitly requested by root.
func (token *Token) InsertWithManagementScopeAndAudit(scope TokenScope, enforceUserLimit bool, auditCtx SecurityAuditContext) error {
	if !scope.CanAccessUser(token.UserId) {
		return ErrTokenScopeDenied
	}
	if token.DataMaskingMode == "" {
		if token.DataMaskingEnabled {
			token.DataMaskingMode = TokenDataMaskingModeEnabled
		} else {
			token.DataMaskingMode = TokenDataMaskingModeInherit
		}
	}
	if !IsValidTokenDataMaskingMode(token.DataMaskingMode) {
		return common.NewMessage("Invalid parameters")
	}
	if token.DataMaskingMode == TokenDataMaskingModeExempt && !common.IsDataMaskingExplicitExemptionEnabled() {
		return ErrDataMaskingExplicitExemptionDisabled
	}
	token.DataMaskingEnabled = token.DataMaskingMode == TokenDataMaskingModeEnabled
	err := DB.Transaction(func(tx *gorm.DB) error {
		var user User
		if err := lockForUpdate(tx).Select("id").Where("id = ?", token.UserId).First(&user).Error; err != nil {
			return err
		}
		// Use row-selecting FOR UPDATE (never COUNT(*) FOR UPDATE, which
		// PostgreSQL rejects with SQLSTATE 0A000).
		var existingScopes []GroupManagerScope
		if err := lockForUpdate(tx).Select("id").Where("user_id = ?", token.UserId).Limit(1).Find(&existingScopes).Error; err != nil {
			return err
		}
		if len(existingScopes) > 0 {
			return ErrTokenManager
		}
		if enforceUserLimit {
			maxTokens := operation_setting.GetMaxUserTokens()
			if maxTokens <= 0 {
				return common.NewMessage("Maximum number of tokens reached ({{max}})", map[string]any{"max": maxTokens})
			}
			var existingTokens []Token
			if err := lockForUpdate(tx).Select("id").Where("user_id = ?", token.UserId).Limit(maxTokens).Find(&existingTokens).Error; err != nil {
				return err
			}
			if len(existingTokens) >= maxTokens {
				return common.NewMessage("Maximum number of tokens reached ({{max}})", map[string]any{"max": maxTokens})
			}
		}
		if err := tx.Create(token).Error; err != nil {
			return err
		}
		if token.DataMaskingMode != TokenDataMaskingModeInherit {
			payloadBytes, _ := common.Marshal(map[string]any{
				"token_id":  token.Id,
				"from_mode": TokenDataMaskingModeInherit,
				"to_mode":   token.DataMaskingMode,
				"from":      false,
				"to":        token.DataMaskingEnabled,
			})
			if err := RecordSecurityAuditSync(tx, SecurityAuditEntry{
				Category:     AuditCategorySecurity,
				Action:       "token.data_masking_update",
				EntityType:   "token",
				EntityId:     token.Id,
				TargetUserId: token.UserId,
				ActorUserId:  auditCtx.ActorUserId,
				ActorRole:    auditCtx.ActorRole,
				FromMode:     TokenDataMaskingModeInherit,
				ToMode:       token.DataMaskingMode,
				AuthMethod:   auditCtx.AuthMethod,
				Ip:           auditCtx.Ip,
				UserAgent:    auditCtx.UserAgent,
				Method:       auditCtx.Method,
				Route:        auditCtx.Route,
				RequestId:    auditCtx.RequestId,
				Payload:      string(payloadBytes),
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return nil
}

// GetTokenAuthoritativeDataMaskingMode reads the token's current masking mode
// directly from the primary DB without mutating live Redis quota fields.
func GetTokenAuthoritativeDataMaskingMode(tokenID int) (string, error) {
	if DB == nil || tokenID <= 0 {
		return TokenDataMaskingModeCorrupted, errors.New("invalid token id or db unavailable")
	}
	var tok Token
	if err := DB.Select("id", "data_masking_mode", "data_masking_enabled").
		Where("id = ?", tokenID).
		First(&tok).Error; err != nil {
		return TokenDataMaskingModeCorrupted, err
	}
	return tok.EffectiveDataMaskingMode(), nil
}

func (token *Token) SelectUpdate() (err error) {
	if cacheErr := invalidateTokenCacheForMutation(token.Key); cacheErr != nil {
		common.SysLog(common.LogText("failed to invalidate token cache before status update: %s", cacheErr.Error()))
	}
	// This can update zero values
	return DB.Model(token).Select("accessed_time", "status").Updates(token).Error
}

func (token *Token) Delete() (err error) {
	if cacheErr := invalidateTokenCacheForMutation(token.Key); cacheErr != nil {
		common.SysLog(common.LogText("failed to invalidate token cache before delete: %s", cacheErr.Error()))
	}
	return DB.Delete(token).Error
}

func (token *Token) IsModelLimitsEnabled() bool {
	return token.ModelLimitsEnabled
}

func (token *Token) GetModelLimits() []string {
	if token.ModelLimits == "" {
		return []string{}
	}
	return strings.Split(token.ModelLimits, ",")
}

func (token *Token) GetModelLimitsMap() map[string]bool {
	limits := token.GetModelLimits()
	limitsMap := make(map[string]bool)
	for _, limit := range limits {
		limitsMap[limit] = true
	}
	return limitsMap
}

func DisableModelLimits(tokenId int) error {
	token, err := GetTokenById(tokenId)
	if err != nil {
		return err
	}
	token.ModelLimitsEnabled = false
	token.ModelLimits = ""
	return token.Update()
}

func DeleteTokenById(id int, scope TokenScope) (err error) {
	if id == 0 {
		return common.NewMessage("Token ID or user ID is empty")
	}
	query, err := scope.apply(DB.Model(&Token{}))
	if err != nil {
		return err
	}
	token := Token{Id: id}
	err = query.First(&token, "id = ?", id).Error
	if err != nil {
		return err
	}
	return token.Delete()
}

func IncreaseTokenQuota(tokenId int, key string, quota int) (err error) {
	if quota < 0 {
		return errors.New("quota cannot be negative")
	}
	if common.RedisEnabled {
		gopool.Go(func() {
			// 守卫式增量：哈希不存在时跳过，由下次读取从数据库水合，
			// 绝不创建只有配额字段的残缺哈希。
			if _, err := cacheApplyTokenQuotaDelta(tokenId, key, int64(quota)); err != nil {
				common.SysLog(common.LogText("failed to increase token quota: %s", err.Error()))
			}
		})
	}
	if common.BatchUpdateEnabled {
		addNewRecord(BatchUpdateTypeTokenQuota, tokenId, quota)
		return nil
	}
	return increaseTokenQuota(tokenId, quota)
}

func increaseTokenQuota(id int, quota int) (err error) {
	err = DB.Model(&Token{}).Where("id = ?", id).Updates(
		map[string]any{
			"remain_quota":  gorm.Expr("remain_quota + ?", quota),
			"used_quota":    gorm.Expr("used_quota - ?", quota),
			"accessed_time": common.GetTimestamp(),
		},
	).Error
	return err
}

func DecreaseTokenQuota(id int, key string, quota int) (err error) {
	if quota < 0 {
		return errors.New("quota cannot be negative")
	}
	if common.RedisEnabled {
		gopool.Go(func() {
			if _, err := cacheApplyTokenQuotaDelta(id, key, int64(-quota)); err != nil {
				common.SysLog(common.LogText("failed to decrease token quota: %s", err.Error()))
			}
		})
	}
	if common.BatchUpdateEnabled {
		addNewRecord(BatchUpdateTypeTokenQuota, id, -quota)
		return nil
	}
	return decreaseTokenQuota(id, quota)
}

func decreaseTokenQuota(id int, quota int) (err error) {
	err = DB.Model(&Token{}).Where("id = ?", id).Updates(
		map[string]any{
			"remain_quota":  gorm.Expr("remain_quota - ?", quota),
			"used_quota":    gorm.Expr("used_quota + ?", quota),
			"accessed_time": common.GetTimestamp(),
		},
	).Error
	return err
}

// CountUserTokens returns total number of tokens for the given user, used for pagination
func CountUserTokens(scope TokenScope) (int64, error) {
	return CountUserTokensWithFilters(scope, TokenListFilters{})
}

func CountUserTokensWithFilters(scope TokenScope, filters TokenListFilters) (int64, error) {
	var total int64
	query, err := scope.apply(DB.Model(&Token{}))
	if err != nil {
		return 0, err
	}
	err = applyTokenListFilters(query, filters).Count(&total).Error
	return total, err
}

// BatchDeleteTokens 删除指定用户的一组令牌，返回成功删除数量
func BatchDeleteTokens(ids []int, scope TokenScope) (int, error) {
	if len(ids) == 0 {
		return 0, common.NewMessage("Token IDs cannot be empty")
	}

	tx := DB.Begin()
	if tx.Error != nil {
		return 0, tx.Error
	}

	query, err := scope.apply(tx.Model(&Token{}))
	if err != nil {
		tx.Rollback()
		return 0, err
	}
	var tokens []Token
	if err := query.Where("id IN ?", ids).Find(&tokens).Error; err != nil {
		tx.Rollback()
		return 0, err
	}
	if len(tokens) != len(ids) {
		tx.Rollback()
		return len(tokens), fmt.Errorf("requested %d tokens but matched %d", len(ids), len(tokens))
	}
	if err := invalidateTokensCache(tokens); err != nil {
		common.SysLog(common.LogText("failed to invalidate token cache before batch delete: %s", err.Error()))
	}
	deleteQuery, err := scope.apply(tx.Model(&Token{}))
	if err != nil {
		tx.Rollback()
		return 0, err
	}
	result := deleteQuery.Where("id IN ?", ids).Delete(&Token{})
	if result.Error != nil {
		tx.Rollback()
		return 0, result.Error
	}
	if result.RowsAffected != int64(len(ids)) {
		tx.Rollback()
		return int(result.RowsAffected), fmt.Errorf("requested %d tokens but deleted %d", len(ids), result.RowsAffected)
	}

	if err := tx.Commit().Error; err != nil {
		return 0, err
	}

	return len(tokens), nil
}

func GetTokenKeysByIds(ids []int, scope TokenScope) ([]Token, error) {
	var tokens []Token
	query, err := scope.apply(DB.Model(&Token{}))
	if err != nil {
		return nil, err
	}
	err = query.Select("id", commonKeyCol).Where("id IN ?", ids).Find(&tokens).Error
	return tokens, err
}

// BatchUpdateTokenDataMasking updates tokens using the legacy boolean interface
// (true -> enabled, false -> inherit; never silently produces exempt).
func BatchUpdateTokenDataMasking(ids []int, enabled bool, scope TokenScope) (int, []Token, error) {
	mode := TokenDataMaskingModeInherit
	if enabled {
		mode = TokenDataMaskingModeEnabled
	}
	return BatchUpdateTokenDataMaskingMode(ids, mode, scope, SecurityAuditContext{})
}

// BatchUpdateTokenDataMaskingMode updates data_masking_mode and synced
// data_masking_enabled for the given token IDs within scope, comparing real
// normalized tri-state modes under row locks and persisting durable
// SecurityAuditOutbox rows in the same primary-DB transaction.
func BatchUpdateTokenDataMaskingMode(ids []int, mode string, scope TokenScope, auditCtx SecurityAuditContext) (int, []Token, error) {
	if !IsValidTokenDataMaskingMode(mode) {
		return 0, nil, common.NewMessage("Invalid parameters")
	}
	if len(ids) == 0 {
		return 0, nil, common.NewMessage("Token IDs cannot be empty")
	}
	uniqueIDs := make([]int, 0, len(ids))
	seen := make(map[int]struct{}, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return 0, nil, common.NewMessage("Invalid parameters")
		}
		if _, exists := seen[id]; !exists {
			seen[id] = struct{}{}
			uniqueIDs = append(uniqueIDs, id)
		}
	}

	tx := DB.Begin()
	if tx.Error != nil {
		return 0, nil, tx.Error
	}
	query, err := scope.apply(lockForUpdate(tx).Model(&Token{}))
	if err != nil {
		tx.Rollback()
		return 0, nil, err
	}
	var tokens []Token
	if err := query.Select("id", "user_id", commonKeyCol, "data_masking_enabled", "data_masking_mode").
		Where("id IN ?", uniqueIDs).
		Order("id ASC").
		Find(&tokens).Error; err != nil {
		tx.Rollback()
		return 0, nil, err
	}
	if len(tokens) != len(uniqueIDs) {
		tx.Rollback()
		return len(tokens), nil, ErrTokenScopeDenied
	}

	changed := make([]Token, 0, len(tokens))
	changedIDs := make([]int, 0, len(tokens))
	beforeModes := make(map[int]string, len(tokens))
	for _, tok := range tokens {
		beforeMode := tok.EffectiveDataMaskingMode()
		if beforeMode != mode {
			changed = append(changed, tok)
			changedIDs = append(changedIDs, tok.Id)
			beforeModes[tok.Id] = beforeMode
		}
	}
	legacyEnabled := mode == TokenDataMaskingModeEnabled
	if len(changed) > 0 {
		if cacheErr := invalidateTokensCache(changed); cacheErr != nil {
			common.SysLog(common.LogText("failed to invalidate token cache before batch data masking update: %s", cacheErr.Error()))
		}
		updateQuery, err := scope.apply(tx.Model(&Token{}))
		if err != nil {
			tx.Rollback()
			return 0, nil, err
		}
		if err := updateQuery.Where("id IN ?", changedIDs).Updates(map[string]any{
			"data_masking_mode":    mode,
			"data_masking_enabled": legacyEnabled,
		}).Error; err != nil {
			tx.Rollback()
			return 0, nil, err
		}
		for _, tok := range changed {
			beforeMode := beforeModes[tok.Id]
			payloadBytes, _ := common.Marshal(map[string]any{
				"token_id":  tok.Id,
				"from_mode": beforeMode,
				"to_mode":   mode,
				"from":      beforeMode == TokenDataMaskingModeEnabled,
				"to":        legacyEnabled,
			})
			if err := RecordSecurityAuditSync(tx, SecurityAuditEntry{
				Category:     AuditCategorySecurity,
				Action:       "token.data_masking_update",
				EntityType:   "token",
				EntityId:     tok.Id,
				TargetUserId: tok.UserId,
				ActorUserId:  auditCtx.ActorUserId,
				ActorRole:    auditCtx.ActorRole,
				FromMode:     beforeMode,
				ToMode:       mode,
				AuthMethod:   auditCtx.AuthMethod,
				Ip:           auditCtx.Ip,
				UserAgent:    auditCtx.UserAgent,
				Method:       auditCtx.Method,
				Route:        auditCtx.Route,
				RequestId:    auditCtx.RequestId,
				Payload:      string(payloadBytes),
			}); err != nil {
				tx.Rollback()
				return 0, nil, err
			}
		}
	}
	if err := tx.Commit().Error; err != nil {
		return 0, nil, err
	}
	return len(tokens), changed, nil
}

// InvalidateUserTokensCache 清理指定用户所有令牌在 Redis 中的缓存，
// 配合 InvalidateUserCache 使用，可在用户被禁用/删除时立即阻断其令牌的请求。
// 下一次请求将从数据库重新加载令牌及用户状态，从而立即识别出被禁用的用户。
func InvalidateUserTokensCache(userId int) error {
	if !common.RedisEnabled {
		return nil
	}
	if userId <= 0 {
		return errors.New("invalid user id")
	}
	var tokens []Token
	if err := DB.Unscoped().
		Select("id", commonKeyCol).
		Where("user_id = ?", userId).
		Find(&tokens).Error; err != nil {
		return err
	}
	return invalidateTokensCache(tokens)
}

func invalidateTokensCache(tokens []Token) error {
	if !common.RedisEnabled {
		return nil
	}
	var firstErr error
	for _, t := range tokens {
		if t.Key == "" {
			continue
		}
		if err := invalidateTokenCacheForMutation(t.Key); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
