package model

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/QuantumNous/new-api/common"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	quotaDataBreakdownStartedAtKey = "QuotaDataBreakdownCollectionStartedAt"
	defaultMaxPendingQuotaFlush    = 100000
	quotaFlushBatchRetentionSec    = 7 * 24 * 60 * 60
)

var (
	maxPendingQuotaFlushEntries       = defaultMaxPendingQuotaFlush
	quotaFlushRunMu                   sync.Mutex
	quotaBreakdownCollectionStartedAt atomic.Int64
	lastSuccessfulQuotaFlushAt        atomic.Int64
	quotaFlushBatchSeq                atomic.Uint64
	quotaDataNowFunc                  = common.GetTimestamp
	// quotaDataFlushAfterCommitHook is a test-only seam invoked immediately after
	// a single-bucket transaction commits (simulating a post-commit client timeout).
	quotaDataFlushAfterCommitHook func(entry quotaDataFlushEntry) error
	// quotaDataFlushBeforeTxHook is a test-only seam invoked before flushing an entry.
	quotaDataFlushBeforeTxHook func(entry quotaDataFlushEntry) error
)

// QuotaData 柱状图数据
type QuotaData struct {
	Id                    int    `json:"id"`
	UserID                int    `json:"user_id" gorm:"index"`
	Username              string `json:"username" gorm:"index:idx_qdt_model_user_name,priority:2;size:64;default:''"`
	ModelName             string `json:"model_name" gorm:"index:idx_qdt_model_user_name,priority:1;size:64;default:''"`
	CreatedAt             int64  `json:"created_at" gorm:"bigint;index:idx_qdt_created_at,priority:2"`
	UseGroup              string `json:"use_group" gorm:"index;size:64;default:''"`
	TokenID               int    `json:"token_id" gorm:"index;default:0"`
	ChannelID             int    `json:"channel_id" gorm:"index;default:0"`
	NodeName              string `json:"node_name" gorm:"index;size:64;default:''"`
	TokenUsed             int    `json:"token_used" gorm:"default:0"`
	Count                 int    `json:"count" gorm:"default:0"`
	Quota                 int    `json:"quota" gorm:"default:0"`
	PromptTokens          int64  `json:"prompt_tokens" gorm:"bigint;not null;default:0"`
	CompletionTokens      int64  `json:"completion_tokens" gorm:"bigint;not null;default:0"`
	BreakdownTrackedCount int64  `json:"breakdown_tracked_count" gorm:"bigint;not null;default:0"`
	CacheReadTokens       int64  `json:"cache_read_tokens" gorm:"default:0"`
	CacheCreationTokens   int64  `json:"cache_creation_tokens" gorm:"default:0"`
}

// QuotaDataFlushBatch records idempotent (batch_id, bucket_key) commits in the
// same transaction as quota_data updates so flush retries never double-count.
type QuotaDataFlushBatch struct {
	Id        int64  `json:"id" gorm:"primaryKey"`
	DedupKey  string `json:"dedup_key" gorm:"type:varchar(64);not null;uniqueIndex"`
	BatchId   string `json:"batch_id" gorm:"type:varchar(128);not null;index"`
	CreatedAt int64  `json:"created_at" gorm:"bigint;not null;index"`
}

func (QuotaDataFlushBatch) TableName() string {
	return "quota_data_flush_batches"
}

type quotaDataFlushEntry struct {
	BatchID   string
	BucketKey string
	DedupKey  string
	CreatedAt int64
	Data      *QuotaData
}

type QuotaDataLogParams struct {
	UserID              int
	Username            string
	ModelName           string
	Quota               int
	CreatedAt           int64
	TokenUsed           int
	PromptTokens        int64
	CompletionTokens    int64
	CacheReadTokens     int64
	CacheCreationTokens int64
	UseGroup            string
	TokenID             int
	ChannelID           int
	NodeName            string
}

// EnsureQuotaBreakdownCollectionStartedAt records the deployment's first
// breakdown-tracking timestamp once (write-once in options) so restarts never drift it.
func EnsureQuotaBreakdownCollectionStartedAt(now int64) error {
	if DB == nil {
		return nil
	}
	if now <= 0 {
		now = quotaDataNowFunc()
	}
	val := strconv.FormatInt(now, 10)
	if err := DB.Clauses(clause.OnConflict{DoNothing: true}).Create(&Option{
		Key:   quotaDataBreakdownStartedAtKey,
		Value: val,
	}).Error; err != nil {
		return err
	}
	var opt Option
	if err := DB.Where(&Option{Key: quotaDataBreakdownStartedAtKey}).First(&opt).Error; err != nil {
		return err
	}
	parsed, err := strconv.ParseInt(strings.TrimSpace(opt.Value), 10, 64)
	if err != nil || parsed <= 0 {
		return errors.New("invalid QuotaDataBreakdownCollectionStartedAt option value")
	}
	quotaBreakdownCollectionStartedAt.Store(parsed)
	return nil
}

// GetQuotaBreakdownCollectionStartedAt returns the persisted write-once start
// timestamp for prompt/completion breakdown collection, or nil if unavailable.
func GetQuotaBreakdownCollectionStartedAt() *int64 {
	if cached := quotaBreakdownCollectionStartedAt.Load(); cached > 0 {
		v := cached
		return &v
	}
	if DB == nil {
		return nil
	}
	var opt Option
	if err := DB.Where(&Option{Key: quotaDataBreakdownStartedAtKey}).First(&opt).Error; err != nil {
		return nil
	}
	parsed, err := strconv.ParseInt(strings.TrimSpace(opt.Value), 10, 64)
	if err != nil || parsed <= 0 {
		return nil
	}
	quotaBreakdownCollectionStartedAt.Store(parsed)
	return &parsed
}

// GetLastSuccessfulQuotaFlushAt returns the timestamp of the most recent
// zero-error SaveQuotaDataCache flush, or nil if none has succeeded yet.
func GetLastSuccessfulQuotaFlushAt() *int64 {
	if ts := lastSuccessfulQuotaFlushAt.Load(); ts > 0 {
		v := ts
		return &v
	}
	return nil
}

func UpdateQuotaData() {
	for {
		if common.DataExportEnabled {
			common.SysLog(common.LogText("updating dashboard data..."))
			SaveQuotaDataCache()
		}
		time.Sleep(time.Duration(common.DataExportInterval) * time.Minute)
	}
}

var CacheQuotaData = make(map[string]*QuotaData)
var CacheQuotaDataLock = sync.Mutex{}
var pendingQuotaFlushEntries []quotaDataFlushEntry
var pendingQuotaFlushLock sync.Mutex

func quotaDataBucketKey(quotaData *QuotaData) string {
	return fmt.Sprintf("%d\x00%s\x00%s\x00%d\x00%s\x00%d\x00%d\x00%s",
		quotaData.UserID,
		quotaData.Username,
		quotaData.ModelName,
		quotaData.CreatedAt,
		quotaData.UseGroup,
		quotaData.TokenID,
		quotaData.ChannelID,
		quotaData.NodeName,
	)
}

func quotaDataFlushDedupKey(batchID, bucketKey string) string {
	sum := sha256.Sum256([]byte(batchID + "\x00" + bucketKey))
	return hex.EncodeToString(sum[:])
}

func logQuotaDataCache(quotaData *QuotaData) {
	key := quotaDataBucketKey(quotaData)
	cachedQuotaData, ok := CacheQuotaData[key]
	if ok {
		cachedQuotaData.Count += quotaData.Count
		cachedQuotaData.Quota += quotaData.Quota
		cachedQuotaData.TokenUsed += quotaData.TokenUsed
		cachedQuotaData.PromptTokens += quotaData.PromptTokens
		cachedQuotaData.CompletionTokens += quotaData.CompletionTokens
		cachedQuotaData.BreakdownTrackedCount += quotaData.BreakdownTrackedCount
		cachedQuotaData.CacheReadTokens += quotaData.CacheReadTokens
		cachedQuotaData.CacheCreationTokens += quotaData.CacheCreationTokens
		quotaData = cachedQuotaData
	}
	CacheQuotaData[key] = quotaData
}

func LogQuotaData(params QuotaDataLogParams) {
	// Truncate to hour bucket.
	createdAt := params.CreatedAt - (params.CreatedAt % 3600)
	quotaData := &QuotaData{
		UserID:                params.UserID,
		Username:              params.Username,
		ModelName:             params.ModelName,
		CreatedAt:             createdAt,
		UseGroup:              params.UseGroup,
		TokenID:               params.TokenID,
		ChannelID:             params.ChannelID,
		NodeName:              params.NodeName,
		Count:                 1,
		Quota:                 params.Quota,
		TokenUsed:             params.TokenUsed,
		PromptTokens:          max(0, params.PromptTokens),
		CompletionTokens:      max(0, params.CompletionTokens),
		BreakdownTrackedCount: 1,
		CacheReadTokens:       max(0, params.CacheReadTokens),
		CacheCreationTokens:   max(0, params.CacheCreationTokens),
	}

	CacheQuotaDataLock.Lock()
	defer CacheQuotaDataLock.Unlock()
	logQuotaDataCache(quotaData)
}

func isDuplicateQuotaFlushError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "duplicate") ||
		strings.Contains(msg, "unique constraint") ||
		strings.Contains(msg, "unique failed") ||
		strings.Contains(msg, "23505") ||
		strings.Contains(msg, "1062")
}

func flushQuotaDataEntry(entry quotaDataFlushEntry, now int64) error {
	if quotaDataFlushBeforeTxHook != nil {
		if err := quotaDataFlushBeforeTxHook(entry); err != nil {
			return err
		}
	}
	alreadyCommitted := false
	txErr := DB.Transaction(func(tx *gorm.DB) error {
		createdAt := entry.CreatedAt
		if createdAt <= 0 {
			createdAt = now
		}
		batchRow := &QuotaDataFlushBatch{
			DedupKey:  entry.DedupKey,
			BatchId:   entry.BatchID,
			CreatedAt: createdAt,
		}
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(batchRow)
		if res.Error != nil {
			if isDuplicateQuotaFlushError(res.Error) {
				alreadyCommitted = true
				return nil
			}
			return res.Error
		}
		if res.RowsAffected == 0 {
			alreadyCommitted = true
			return nil
		}
		var existing QuotaData
		findErr := tx.Table("quota_data").
			Where("user_id = ? and username = ? and model_name = ? and created_at = ? and use_group = ? and token_id = ? and channel_id = ? and node_name = ?",
				entry.Data.UserID, entry.Data.Username, entry.Data.ModelName, entry.Data.CreatedAt,
				entry.Data.UseGroup, entry.Data.TokenID, entry.Data.ChannelID, entry.Data.NodeName).
			First(&existing).Error
		if findErr != nil && !errors.Is(findErr, gorm.ErrRecordNotFound) {
			return findErr
		}
		if existing.Id > 0 {
			if err := tx.Table("quota_data").
				Where("id = ?", existing.Id).
				Updates(map[string]any{
					"count":                   gorm.Expr("count + ?", entry.Data.Count),
					"quota":                   gorm.Expr("quota + ?", entry.Data.Quota),
					"token_used":              gorm.Expr("token_used + ?", entry.Data.TokenUsed),
					"prompt_tokens":           gorm.Expr("prompt_tokens + ?", entry.Data.PromptTokens),
					"completion_tokens":       gorm.Expr("completion_tokens + ?", entry.Data.CompletionTokens),
					"breakdown_tracked_count": gorm.Expr("breakdown_tracked_count + ?", entry.Data.BreakdownTrackedCount),
					"cache_read_tokens":       gorm.Expr("cache_read_tokens + ?", entry.Data.CacheReadTokens),
					"cache_creation_tokens":   gorm.Expr("cache_creation_tokens + ?", entry.Data.CacheCreationTokens),
				}).Error; err != nil {
				return err
			}
		} else {
			if err := tx.Table("quota_data").Create(entry.Data).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if txErr != nil {
		return txErr
	}
	if !alreadyCommitted && quotaDataFlushAfterCommitHook != nil {
		return quotaDataFlushAfterCommitHook(entry)
	}
	return nil
}

// CleanupExpiredQuotaFlushBatches removes idempotency keys older than the
// 7-day retention window while preserving any key still referenced by this
// node's in-memory pending retry entries.
func CleanupExpiredQuotaFlushBatches(now int64) {
	if DB == nil {
		return
	}
	cutoff := now - quotaFlushBatchRetentionSec
	pendingQuotaFlushLock.Lock()
	for _, entry := range pendingQuotaFlushEntries {
		if entry.CreatedAt > 0 && entry.CreatedAt < cutoff {
			cutoff = entry.CreatedAt
		}
	}
	pendingQuotaFlushLock.Unlock()
	if cutoff > 0 {
		_ = DB.Where("created_at < ?", cutoff).Delete(&QuotaDataFlushBatch{}).Error
	}
}

// SaveQuotaDataCache flushes pending retry entries and drains healthy in-memory
// hourly buckets in bounded chunks without letting a single persistently failing
// bucket block subsequent healthy buckets or fill pending slots with duplicate
// retries for the same bucket. New deltas for an already-failing bucket remain
// coalescing inside CacheQuotaData while its single pending entry retains its
// original DedupKey and CreatedAt. last_successful_flush_at advances ONLY when
// every pending and active bucket commits with zero errors.
func SaveQuotaDataCache() {
	if DB == nil {
		return
	}
	quotaFlushRunMu.Lock()
	defer quotaFlushRunMu.Unlock()

	now := quotaDataNowFunc()
	capLimit := max(1, maxPendingQuotaFlushEntries)
	succeeded := 0

	// Phase 1: Retry previously failed entries first while preserving their
	// original DedupKeys and CreatedAt timestamps.
	pendingQuotaFlushLock.Lock()
	pending := pendingQuotaFlushEntries
	pendingQuotaFlushEntries = nil
	pendingQuotaFlushLock.Unlock()

	stillFailed := make([]quotaDataFlushEntry, 0, min(len(pending), capLimit))
	failedBuckets := make(map[string]struct{}, len(pending))
	for _, entry := range pending {
		if entry.CreatedAt <= 0 {
			entry.CreatedAt = now
		}
		if err := flushQuotaDataEntry(entry, now); err != nil {
			common.SysError(common.LogText("save quota_data bucket failed (batch=%s): %s", entry.BatchID, err.Error()))
			stillFailed = append(stillFailed, entry)
			failedBuckets[entry.BucketKey] = struct{}{}
			continue
		}
		succeeded++
	}

	// Phase 2: Continue draining healthy buckets from CacheQuotaData in bounded
	// chunks up to remaining capacity (capLimit - len(stillFailed)). Skip any
	// bucketKey already in failedBuckets so repeated traffic for a failing
	// bucket stays coalescing in CacheQuotaData instead of spawning extra retry
	// keys that could exhaust capLimit and starve healthy buckets.
	for len(stillFailed) < capLimit {
		available := capLimit - len(stillFailed)
		batchID := fmt.Sprintf("%s-%d-%s", common.NodeName, quotaFlushBatchSeq.Add(1), common.GetUUID())
		chunk := make([]quotaDataFlushEntry, 0, available)

		CacheQuotaDataLock.Lock()
		for bucketKey, data := range CacheQuotaData {
			if len(chunk) >= available {
				break
			}
			if _, blocked := failedBuckets[bucketKey]; blocked {
				continue
			}
			delete(CacheQuotaData, bucketKey)
			if data == nil {
				continue
			}
			chunk = append(chunk, quotaDataFlushEntry{
				BatchID:   batchID,
				BucketKey: bucketKey,
				DedupKey:  quotaDataFlushDedupKey(batchID, bucketKey),
				CreatedAt: now,
				Data:      data,
			})
		}
		CacheQuotaDataLock.Unlock()

		if len(chunk) == 0 {
			break
		}

		for _, entry := range chunk {
			if err := flushQuotaDataEntry(entry, now); err != nil {
				common.SysError(common.LogText("save quota_data bucket failed (batch=%s): %s", entry.BatchID, err.Error()))
				stillFailed = append(stillFailed, entry)
				failedBuckets[entry.BucketKey] = struct{}{}
				continue
			}
			succeeded++
		}
	}

	if len(stillFailed) > 0 {
		pendingQuotaFlushLock.Lock()
		pendingQuotaFlushEntries = append(stillFailed, pendingQuotaFlushEntries...)
		pendingQuotaFlushLock.Unlock()
		return
	}

	lastSuccessfulQuotaFlushAt.Store(now)
	CleanupExpiredQuotaFlushBatches(now)
	common.SysLog(common.LogText("saved dashboard data, %d records", succeeded))
}

func resetQuotaDataFlushStateForTest() {
	CacheQuotaDataLock.Lock()
	CacheQuotaData = make(map[string]*QuotaData)
	CacheQuotaDataLock.Unlock()
	pendingQuotaFlushLock.Lock()
	pendingQuotaFlushEntries = nil
	pendingQuotaFlushLock.Unlock()
	quotaBreakdownCollectionStartedAt.Store(0)
	lastSuccessfulQuotaFlushAt.Store(0)
}

func GetQuotaDataByUsername(username string, startTime int64, endTime int64) (quotaData []*QuotaData, err error) {
	var quotaDatas []*QuotaData
	// 从quota_data表中查询数据
	err = DB.Table("quota_data").
		Select("user_id, username, model_name, created_at, sum(count) as count, sum(quota) as quota, sum(token_used) as token_used, sum(cache_read_tokens) as cache_read_tokens, sum(cache_creation_tokens) as cache_creation_tokens").
		Where("username = ? and created_at >= ? and created_at <= ?", username, startTime, endTime).
		Group("user_id, username, model_name, created_at").
		Find(&quotaDatas).Error
	return quotaDatas, err
}

func GetQuotaDataByUserId(userId int, startTime int64, endTime int64) (quotaData []*QuotaData, err error) {
	var quotaDatas []*QuotaData
	// 从quota_data表中查询数据
	err = DB.Table("quota_data").
		Select("user_id, username, model_name, created_at, sum(count) as count, sum(quota) as quota, sum(token_used) as token_used, sum(cache_read_tokens) as cache_read_tokens, sum(cache_creation_tokens) as cache_creation_tokens").
		Where("user_id = ? and created_at >= ? and created_at <= ?", userId, startTime, endTime).
		Group("user_id, username, model_name, created_at").
		Find(&quotaDatas).Error
	return quotaDatas, err
}

func GetQuotaDataGroupByUser(startTime int64, endTime int64) (quotaData []*QuotaData, err error) {
	var quotaDatas []*QuotaData
	err = DB.Table("quota_data").
		Select("username, created_at, sum(count) as count, sum(quota) as quota, sum(token_used) as token_used, sum(cache_read_tokens) as cache_read_tokens, sum(cache_creation_tokens) as cache_creation_tokens").
		Where("created_at >= ? and created_at <= ?", startTime, endTime).
		Group("username, created_at").
		Find(&quotaDatas).Error
	return quotaDatas, err
}

func GetAllQuotaDates(startTime int64, endTime int64, username string) (quotaData []*QuotaData, err error) {
	if username != "" {
		return GetQuotaDataByUsername(username, startTime, endTime)
	}
	var quotaDatas []*QuotaData
	// 从quota_data表中查询数据
	// only select model_name, sum(count) as count, sum(quota) as quota, model_name, created_at from quota_data group by model_name, created_at;
	//err = DB.Table("quota_data").Where("created_at >= ? and created_at <= ?", startTime, endTime).Find(&quotaDatas).Error
	err = DB.Table("quota_data").Select("model_name, sum(count) as count, sum(quota) as quota, sum(token_used) as token_used, sum(cache_read_tokens) as cache_read_tokens, sum(cache_creation_tokens) as cache_creation_tokens, created_at").Where("created_at >= ? and created_at <= ?", startTime, endTime).Group("model_name, created_at").Find(&quotaDatas).Error
	return quotaDatas, err
}
