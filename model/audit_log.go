package model

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	AuditCategoryLogin       = "login"
	AuditCategorySecurity    = "security"
	AuditCategoryOperation   = "operation"
	AuditCategoryAccessToken = "access_token"
)

// AuditLog is retained independently of usage logs and their cleanup/TTL policy.
// TokenRef identifies a PAT generation without storing its bearer credential.
type AuditLog struct {
	Id         int        `json:"id"`
	EventId    string     `json:"event_id" gorm:"type:varchar(64);uniqueIndex;index:idx_audit_time_event,priority:2"`
	UserId     int        `json:"user_id" gorm:"index:idx_audit_user_time,priority:1"`
	Username   string     `json:"username" gorm:"type:varchar(64);index"`
	ActorRole  int        `json:"actor_role"` // Immutable role of the actor when the event began, not the log owner.
	CreatedAt  int64      `json:"created_at" gorm:"type:bigint;index:idx_audit_user_time,priority:2;index:idx_audit_token_time,priority:2;index;index:idx_audit_time_event,priority:1"`
	Category   string     `json:"category" gorm:"type:varchar(24);index"`
	Action     string     `json:"action" gorm:"type:varchar(128)"`
	TokenRef   string     `json:"token_ref" gorm:"type:varchar(64);index:idx_audit_token_time,priority:1"`
	AuthMethod string     `json:"auth_method" gorm:"type:varchar(24)"`
	Ip         string     `json:"ip" gorm:"type:varchar(64)"`
	UserAgent  string     `json:"user_agent" gorm:"type:varchar(512)"`
	Method     string     `json:"method" gorm:"type:varchar(16)"`
	Route      string     `json:"route" gorm:"type:varchar(255)"`
	Status     int        `json:"status"`
	Success    bool       `json:"success"`
	RequestId  string     `json:"request_id" gorm:"type:varchar(64);index"`
	Content    string     `json:"content" gorm:"type:text"`
	Other      AuditOther `json:"other" gorm:"type:json"`
}

type AuditLogFilter struct {
	SelfView        bool // Server-selected metadata projection, independent of the viewer's actual role.
	UserId          int
	Username        string
	Category        string
	TokenRef        string
	ExcludeTokenRef string
	RequestId       string
	StartTimestamp  int64
	EndTimestamp    int64
	Success         *bool
}

func AccessTokenFingerprint(token string) string {
	// PostgreSQL returns CHAR(32) tokens padded with spaces. Normalize that
	// storage padding so persisted tokens and incoming credentials share a ref.
	token = strings.TrimRight(token, " ")
	if token == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(token))
	return fmt.Sprintf("%x", digest)
}

// RecordAuditLog captures safe request metadata only; raw URLs, query strings,
// credentials and response/request bodies must never enter this table.
func RecordAuditLog(c *gin.Context, entry AuditLog) {
	ctx := context.Background()
	if c != nil && c.Request != nil {
		ctx = c.Request.Context()
		entry.RequestId = c.GetString(common.RequestIdKey)
		entry.Ip = c.ClientIP()
		entry.UserAgent = c.Request.UserAgent()
		entry.Method = c.Request.Method
		entry.Route = c.FullPath()
		if entry.Status == 0 {
			entry.Status = c.Writer.Status()
		}
		if entry.AuthMethod == "" {
			entry.AuthMethod = "session"
			if c.GetBool("use_access_token") {
				entry.AuthMethod = "access_token"
			}
		}
	}
	if entry.CreatedAt == 0 {
		entry.CreatedAt = common.GetTimestamp()
	}
	if entry.RequestId == "" {
		entry.RequestId = common.NewRequestId()
	}
	if entry.EventId == "" {
		entry.EventId = common.NewRequestId()
	}
	switch entry.ActorRole {
	case common.RoleCommonUser, common.RoleAdminUser, common.RoleRootUser:
	default:
		logger.LogError(ctx, common.LogText("audit actor role unavailable (request_id=%s, actor_role=%d)", entry.RequestId, entry.ActorRole))
		entry.ActorRole = 0 // Unknown actors remain visible to root only.
	}
	if entry.Username == "" {
		entry.Username, _ = GetUsernameById(entry.UserId, false)
	}
	ua := []rune(entry.UserAgent)
	if len(ua) > 512 {
		entry.UserAgent = string(ua[:512])
	}
	if LOG_DB == nil {
		logger.LogError(ctx, common.LogText("audit log write failed (request_id=%s): log database unavailable", entry.RequestId))
		return
	}
	var row any = &entry
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		encoded, err := common.Marshal(entry.Other)
		if err != nil {
			logger.LogError(ctx, common.LogText("audit log write failed (request_id=%s): %v", entry.RequestId, err))
			return
		}
		// The ClickHouse GORM insert callback passes structs to the native
		// driver without resolving their Valuer. Bind this column's JSON
		// encoding while retaining AuditOther in the domain and API models.
		row = &struct {
			AuditLog     `gorm:"embedded"`
			EncodedOther string `gorm:"column:other;type:json"`
		}{AuditLog: entry, EncodedOther: string(encoded)}
	}
	if err := LOG_DB.Table("audit_logs").Create(row).Error; err != nil {
		logger.LogError(ctx, common.LogText("audit log write failed (request_id=%s): %v", entry.RequestId, err))
	}
}

func GetAuditLogs(filter AuditLogFilter, start, limit, viewerRole int) ([]*AuditLog, int64, error) {
	query := LOG_DB.Model(&AuditLog{})
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		// Decode native JSON through database/sql as text for AuditOther.Scan.
		// Preserve numeric metadata instead of returning quoted Int64 values.
		query = query.WithContext(clickhouse.Context(query.Statement.Context, clickhouse.WithSettings(clickhouse.Settings{
			"output_format_native_write_json_as_string": 1,
			"output_format_json_quote_64bit_integers":   0,
		})))
	}
	if viewerRole < common.RoleRootUser {
		query = query.Where("actor_role IN ?", []int{common.RoleCommonUser, common.RoleAdminUser})
	}
	if filter.UserId > 0 {
		query = query.Where("user_id = ?", filter.UserId)
	}
	if filter.Username != "" {
		query = query.Where("username = ?", filter.Username)
	}
	if filter.Category != "" {
		query = query.Where("category = ?", filter.Category)
	}
	if filter.TokenRef != "" {
		query = query.Where("token_ref = ?", filter.TokenRef)
	}
	if filter.ExcludeTokenRef != "" {
		query = query.Where("token_ref <> ?", filter.ExcludeTokenRef)
	}
	if filter.RequestId != "" {
		query = query.Where("request_id = ?", filter.RequestId)
	}
	if filter.StartTimestamp > 0 {
		query = query.Where("created_at >= ?", filter.StartTimestamp)
	}
	if filter.EndTimestamp > 0 {
		query = query.Where("created_at <= ?", filter.EndTimestamp)
	}
	if filter.Success != nil {
		query = query.Where("success = ?", *filter.Success)
	}
	var total int64
	logs := make([]*AuditLog, 0)
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		// Deduplicate by stable event_id on read as defense-in-depth alongside
		// insert_deduplication_token so an unknown/delayed ClickHouse insert
		// retry never exposes duplicate audit events to queries.
		if err := query.Session(&gorm.Session{}).Select("count(DISTINCT event_id)").Scan(&total).Error; err != nil {
			return nil, 0, err
		}
		if err := query.Session(&gorm.Session{}).
			Order("created_at DESC, event_id DESC LIMIT 1 BY event_id").
			Offset(start).Limit(limit).
			Find(&logs).Error; err != nil {
			return nil, 0, err
		}
	} else {
		if err := query.Count(&total).Error; err != nil {
			return nil, 0, err
		}
		if err := query.Order("created_at DESC").Order("event_id DESC").Offset(start).Limit(limit).Find(&logs).Error; err != nil {
			return nil, 0, err
		}
	}
	visibility := logOtherVisibilityUser
	if !filter.SelfView && viewerRole >= common.RoleRootUser {
		visibility = logOtherVisibilityRoot
	} else if !filter.SelfView && viewerRole >= common.RoleAdminUser {
		visibility = logOtherVisibilityAdmin
	}
	for _, entry := range logs {
		if visibility != logOtherVisibilityRoot {
			entry.Other.RootInfo = nil
		}
		if visibility == logOtherVisibilityUser {
			entry.Other.AdminInfo = nil
			entry.Other.AuditInfo = nil
		}
	}
	return logs, total, nil
}

// UserAccessTokenStatus describes the legacy users.access_token credential.
//
// Deprecated: 旧版面板访问令牌，仅在升级后的过渡期内使用；删除 users.access_token 列时一并移除。
type UserAccessTokenStatus struct {
	Exists     bool   `json:"exists"`
	TokenHint  string `json:"token_hint"`
	TokenRef   string `json:"token_ref"`
	CreatedAt  *int64 `json:"created_at"`
	LastUsedAt *int64 `json:"last_used_at"`
	LastUsedIp string `json:"last_used_ip"`
}

// GetUserAccessTokenStatus reads last use of the legacy token from the access audit.
//
// Deprecated: 旧版面板访问令牌，仅在升级后的过渡期内使用；删除 users.access_token 列时一并移除。
func GetUserAccessTokenStatus(userId int) (*UserAccessTokenStatus, error) {
	var user User
	if err := DB.Select("id", "role", "access_token", "access_token_created_at").First(&user, userId).Error; err != nil {
		return nil, err
	}
	status := &UserAccessTokenStatus{Exists: user.GetAccessToken() != ""}
	if !status.Exists {
		return status, nil
	}
	status.TokenRef = AccessTokenFingerprint(user.GetAccessToken())
	status.TokenHint = AccessTokenHint(user.GetAccessToken())
	status.CreatedAt = user.AccessTokenCreatedAt
	var latest AuditLog
	query := LOG_DB.Select("created_at", "ip").Where("user_id = ? AND token_ref = ? AND category = ?", userId, status.TokenRef, AuditCategoryAccessToken)
	if user.Role < common.RoleRootUser {
		query = query.Where("actor_role IN ?", []int{common.RoleCommonUser, common.RoleAdminUser})
	}
	err := query.Order("created_at DESC").Order("event_id DESC").Take(&latest).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return status, nil
	}
	if err != nil {
		return nil, err
	}
	status.LastUsedAt = &latest.CreatedAt
	status.LastUsedIp = latest.Ip
	return status, nil
}

// SecurityAuditContext carries non-secret request actor metadata for
// synchronous security audit writes on privileged policy mutations.
type SecurityAuditContext struct {
	ActorUserId int
	ActorRole   int
	AuthMethod  string
	Ip          string
	UserAgent   string
	Method      string
	Route       string
	RequestId   string
}

type SecurityAuditEntry struct {
	Category     string
	Action       string
	EntityType   string
	EntityId     int
	TargetUserId int
	ActorUserId  int
	ActorRole    int
	FromMode     string
	ToMode       string
	AuthMethod   string
	Ip           string
	UserAgent    string
	Method       string
	Route        string
	RequestId    string
	Payload      string
}

func truncateAuditField(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

func BuildSecurityAuditContext(c *gin.Context) SecurityAuditContext {
	ctx := SecurityAuditContext{
		AuthMethod: "session",
	}
	if c == nil {
		return ctx
	}
	ctx.ActorUserId = c.GetInt("id")
	ctx.ActorRole = c.GetInt("role")
	if c.GetBool("use_access_token") {
		ctx.AuthMethod = "access_token"
	}
	ctx.Ip = truncateAuditField(c.ClientIP(), 64)
	if c.Request != nil {
		ctx.UserAgent = truncateAuditField(c.Request.UserAgent(), 255)
		ctx.Method = truncateAuditField(c.Request.Method, 16)
		route := c.FullPath()
		if route == "" && c.Request.URL != nil {
			route = c.Request.URL.Path
		}
		ctx.Route = truncateAuditField(route, 255)
	}
	ctx.RequestId = truncateAuditField(c.GetString(common.RequestIdKey), 64)
	return ctx
}

// RecordSecurityAuditSync synchronously records a plaintext-free security audit
// log entry. When LOG_DB shares the primary DB, the write executes inside tx
// atomically; when LOG_DB is a separate store (e.g. ClickHouse), the write
// executes synchronously before tx commits so audit write failure rolls back
// the privileged mutation.
func RecordSecurityAuditSync(tx *gorm.DB, entry SecurityAuditEntry) error {
	targetDB := LOG_DB
	if targetDB == nil {
		targetDB = DB
	}
	if targetDB == nil {
		return errors.New("audit log database unavailable")
	}
	category := entry.Category
	if category == "" {
		category = AuditCategorySecurity
	}
	now := common.GetTimestamp()
	eventID := common.NewRequestId()
	reqID := entry.RequestId
	if reqID == "" {
		reqID = eventID
	}
	username := ""
	lookupDB := tx
	if lookupDB == nil {
		lookupDB = DB
	}
	if entry.ActorUserId > 0 && lookupDB != nil {
		var u User
		if err := lookupDB.Select("username").Where("id = ?", entry.ActorUserId).Take(&u).Error; err == nil {
			username = u.Username
		}
	}
	var params AuditFields
	if entry.Payload != "" {
		var parsed map[string]any
		if err := common.Unmarshal([]byte(entry.Payload), &parsed); err == nil {
			params = AuditFields(parsed)
		}
	}
	if params == nil {
		params = AuditFields{
			"entity_type": entry.EntityType,
			"entity_id":   entry.EntityId,
			"from_mode":   entry.FromMode,
			"to_mode":     entry.ToMode,
		}
		if entry.TargetUserId > 0 {
			params["target_user_id"] = entry.TargetUserId
		}
	}
	content := fmt.Sprintf("Updated %s %d (%s) from %s to %s", entry.EntityType, entry.EntityId, entry.Action, entry.FromMode, entry.ToMode)
	audit := AuditLog{
		EventId:    eventID,
		UserId:     entry.ActorUserId,
		Username:   truncateAuditField(username, 64),
		ActorRole:  entry.ActorRole,
		CreatedAt:  now,
		Category:   truncateAuditField(category, 24),
		Action:     truncateAuditField(entry.Action, 128),
		AuthMethod: truncateAuditField(entry.AuthMethod, 24),
		Ip:         truncateAuditField(entry.Ip, 64),
		UserAgent:  truncateAuditField(entry.UserAgent, 255),
		Method:     truncateAuditField(entry.Method, 16),
		Route:      truncateAuditField(entry.Route, 255),
		Status:     200,
		Success:    true,
		RequestId:  truncateAuditField(reqID, 64),
		Content:    content,
		Other: AuditOther{
			Op: &AuditOperation{
				Action: entry.Action,
				Params: params,
			},
			AdminInfo: &AuditAdminInfo{
				AdminID:       entry.ActorUserId,
				AdminUsername: truncateAuditField(username, 64),
				AdminRole:     entry.ActorRole,
				AuthMethod:    truncateAuditField(entry.AuthMethod, 24),
			},
		},
	}
	if targetDB == DB && tx != nil {
		return tx.Table("audit_logs").Create(&audit).Error
	}
	var row any = &audit
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		encoded, err := common.Marshal(audit.Other)
		if err != nil {
			return err
		}
		row = &struct {
			AuditLog     `gorm:"embedded"`
			EncodedOther string `gorm:"column:other;type:json"`
		}{AuditLog: audit, EncodedOther: string(encoded)}
	}
	return targetDB.Table("audit_logs").Create(row).Error
}

// MigrateAuditLogs also supports independently configured ClickHouse log stores.
// No TTL clause or usage-log cleanup integration is intentional.
func MigrateAuditLogs() error {
	if !common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		return LOG_DB.AutoMigrate(&AuditLog{})
	}
	return LOG_DB.Exec(`CREATE TABLE IF NOT EXISTS audit_logs (
		id Int64 DEFAULT 0, event_id String, user_id Int64, username String, actor_role Int32,
		created_at Int64, category String, action String, token_ref String,
		auth_method String, ip String, user_agent String, method String, route String,
		status Int32, success UInt8, request_id String, content String, other JSON
	) ENGINE = MergeTree()
	PARTITION BY toYYYYMM(toDateTime(created_at))
	ORDER BY (created_at, event_id)`).Error
}

func ValidAuditCategory(category string) bool {
	return category == "" || category == AuditCategoryLogin || category == AuditCategorySecurity || category == AuditCategoryOperation || category == AuditCategoryAccessToken
}

func ValidTokenFingerprint(value string) bool {
	if value == "" {
		return true
	}
	if len(value) != 64 {
		return false
	}
	return strings.Trim(value, "0123456789abcdef") == ""
}
