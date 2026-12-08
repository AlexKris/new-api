package model

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/QuantumNous/new-api/common"
)

const (
	managedGroupLogCursorVersion    = 1
	managedGroupLogCursorKeyDomain  = "managed_group_log_cursor_v1"
	ManagedGroupLogSettleLagSeconds = int64(60)
)

var ErrInvalidManagedGroupLogCursor = errors.New("invalid managed group log cursor")

type ManagedGroupLogCursorPayload struct {
	V  int    `json:"v"`
	TS int64  `json:"ts"`
	ID int    `json:"id"`
	QH string `json:"qh"`
}

type ManagedGroupLogFilter struct {
	StartTime       int64
	EndTime         int64
	Types           []int
	Group           string
	TokenID         int
	ModelName       string
	HasModel        bool
	RequestID       string
	Offset          int
	PageSize        int
	HasCursor       bool
	CursorCreatedAt int64
	CursorID        int
}

type ManagedGroupLogRecord struct {
	ID               int    `gorm:"column:id"`
	CreatedAt        int64  `gorm:"column:created_at"`
	Type             int    `gorm:"column:type"`
	TokenID          int    `gorm:"column:token_id"`
	TokenName        string `gorm:"column:token_name"`
	ModelName        string `gorm:"column:model_name"`
	Group            string `gorm:"column:use_group"`
	PromptTokens     int    `gorm:"column:prompt_tokens"`
	CompletionTokens int    `gorm:"column:completion_tokens"`
	Quota            int    `gorm:"column:quota"`
	UseTime          int    `gorm:"column:use_time"`
	IsStream         bool   `gorm:"column:is_stream"`
	RequestID        string `gorm:"column:request_id"`
	Other            string `gorm:"column:other"`
}

func managedGroupLogCursorSigningKey() []byte {
	mac := hmac.New(sha256.New, []byte(common.SessionSecret))
	_, _ = mac.Write([]byte(managedGroupLogCursorKeyDomain))
	return mac.Sum(nil)
}

// ManagedGroupLogQueryHash computes a deterministic SHA-256 fingerprint of the
// caller's query filter parameters (never authorization claims) so cursors
// cannot be replayed across different filter windows or predicates.
func ManagedGroupLogQueryHash(filter ManagedGroupLogFilter) string {
	typesCopy := append([]int(nil), filter.Types...)
	slices.Sort(typesCopy)
	var b strings.Builder
	fmt.Fprintf(&b, "s=%d&e=%d&g=%s&tid=%d&hm=%t&m=%s&rid=%s&t=",
		filter.StartTime, filter.EndTime, filter.Group, filter.TokenID, filter.HasModel, filter.ModelName, filter.RequestID)
	for i, typ := range typesCopy {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d", typ)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// EncodeManagedGroupLogCursor serializes and signs a relational keyset cursor:
// base64url(payload_json) + "." + base64url(HMAC-SHA256(cursorSigningKey, payload_json)).
func EncodeManagedGroupLogCursor(createdAt int64, id int, queryHash string) (string, error) {
	if createdAt <= 0 || id <= 0 || len(queryHash) != 64 {
		return "", ErrInvalidManagedGroupLogCursor
	}
	payloadJSON, err := common.Marshal(ManagedGroupLogCursorPayload{
		V:  managedGroupLogCursorVersion,
		TS: createdAt,
		ID: id,
		QH: queryHash,
	})
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, managedGroupLogCursorSigningKey())
	_, _ = mac.Write(payloadJSON)
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(payloadJSON) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// DecodeManagedGroupLogCursor verifies the HMAC signature first using
// constant-time comparison, then parses and validates the version, keyset
// bounds, and query fingerprint.
func DecodeManagedGroupLogCursor(raw string, expectedQueryHash string) (ManagedGroupLogCursorPayload, error) {
	var zero ManagedGroupLogCursorPayload
	raw = strings.TrimSpace(raw)
	payloadPart, sigPart, ok := strings.Cut(raw, ".")
	if !ok || payloadPart == "" || sigPart == "" || strings.Contains(sigPart, ".") {
		return zero, ErrInvalidManagedGroupLogCursor
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(payloadPart)
	if err != nil || len(payloadJSON) == 0 {
		return zero, ErrInvalidManagedGroupLogCursor
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(sigPart)
	if err != nil || len(sigBytes) != sha256.Size {
		return zero, ErrInvalidManagedGroupLogCursor
	}
	mac := hmac.New(sha256.New, managedGroupLogCursorSigningKey())
	_, _ = mac.Write(payloadJSON)
	expectedSig := mac.Sum(nil)
	if !hmac.Equal(sigBytes, expectedSig) {
		return zero, ErrInvalidManagedGroupLogCursor
	}

	var payload ManagedGroupLogCursorPayload
	if err := common.Unmarshal(payloadJSON, &payload); err != nil {
		return zero, ErrInvalidManagedGroupLogCursor
	}
	if payload.V != managedGroupLogCursorVersion || payload.TS <= 0 || payload.ID <= 0 || len(payload.QH) != 64 {
		return zero, ErrInvalidManagedGroupLogCursor
	}
	if !hmac.Equal([]byte(payload.QH), []byte(expectedQueryHash)) {
		return zero, ErrInvalidManagedGroupLogCursor
	}
	return payload, nil
}

// GetLatestLogCleanupBeforeTs returns the target_timestamp of the most recent
// succeeded log_cleanup system task if available, or nil otherwise.
func GetLatestLogCleanupBeforeTs() *int64 {
	if DB == nil {
		return nil
	}
	var task SystemTask
	if err := DB.Where("type = ? AND status = ?", SystemTaskTypeLogCleanup, SystemTaskStatusSucceeded).
		Order("id DESC").
		First(&task).Error; err != nil {
		return nil
	}
	var payload struct {
		TargetTimestamp int64 `json:"target_timestamp"`
	}
	if err := common.UnmarshalJsonStr(task.Payload, &payload); err != nil || payload.TargetTimestamp <= 0 {
		return nil
	}
	ts := payload.TargetTimestamp
	return &ts
}

func GetManagedGroupLogs(groups []string, filter ManagedGroupLogFilter) ([]ManagedGroupLogRecord, bool, error) {
	if len(groups) == 0 {
		return []ManagedGroupLogRecord{}, false, nil
	}
	expandedGroups, toCanonical := ExpandGroupNamesWithAliases(groups)
	groupColumn := "logs." + logGroupCol
	query := LOG_DB.Table("logs").
		Select("logs.id, logs.created_at, logs.type, logs.token_id, logs.token_name, logs.model_name, "+groupColumn+" AS use_group, logs.prompt_tokens, logs.completion_tokens, logs.quota, logs.use_time, logs.is_stream, logs.request_id, logs.other").
		Where("logs.created_at >= ? AND logs.created_at <= ?", filter.StartTime, filter.EndTime).
		Where("logs.type IN ?", filter.Types).
		Where(groupColumn+" <> ''").
		Where(groupColumn+" <> 'auto'").
		Where(groupColumn+" IN ?", expandedGroups).
		Where("logs.token_id <> 0")
	if common.LogDatabaseType() == common.DatabaseTypeMySQL {
		query = query.Where("BINARY "+groupColumn+" IN ?", expandedGroups)
	}
	if filter.Group != "" {
		filterNames, _ := ExpandGroupNamesWithAliases([]string{filter.Group})
		query = query.Where(groupColumn+" IN ?", filterNames)
		if common.LogDatabaseType() == common.DatabaseTypeMySQL {
			query = query.Where("BINARY "+groupColumn+" IN ?", filterNames)
		}
	}
	if filter.TokenID > 0 {
		query = query.Where("logs.token_id = ?", filter.TokenID)
	}
	if filter.HasModel {
		query = query.Where("logs.model_name = ?", filter.ModelName)
	}
	if filter.RequestID != "" {
		query = query.Where("logs.request_id = ?", filter.RequestID)
	}
	if filter.HasCursor && !common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		// Include the upper bound logs.created_at <= ? explicitly so MySQL 5.7/8.0,
		// PostgreSQL 9.6/15, and SQLite push the cursor seek directly into idx_created_at_id
		// instead of scanning past newer rows before evaluating the OR tie-breaker.
		query = query.Where("logs.created_at <= ? AND (logs.created_at < ? OR (logs.created_at = ? AND logs.id < ?))",
			filter.CursorCreatedAt, filter.CursorCreatedAt, filter.CursorCreatedAt, filter.CursorID)
	}
	order := "logs.created_at desc, logs.id desc"
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		order = clickHouseLogOrder("logs.")
	}
	query = query.Order(order)
	if !filter.HasCursor {
		query = query.Offset(filter.Offset)
	}
	var candidates []ManagedGroupLogRecord
	if err := query.Limit(filter.PageSize + 1).Find(&candidates).Error; err != nil {
		return nil, false, err
	}
	hasMore := len(candidates) > filter.PageSize
	if hasMore {
		candidates = candidates[:filter.PageSize]
	}
	scopeSet := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		scopeSet[group] = struct{}{}
	}
	rows := make([]ManagedGroupLogRecord, 0, len(candidates))
	for _, candidate := range candidates {
		canonicalGroup, mapped := toCanonical[candidate.Group]
		if mapped {
			candidate.Group = canonicalGroup
		}
		if _, ok := scopeSet[candidate.Group]; !ok {
			common.SysError(fmt.Sprintf("managed group log query returned out-of-scope group %q", candidate.Group))
			continue
		}
		rows = append(rows, candidate)
	}
	return rows, hasMore, nil
}
