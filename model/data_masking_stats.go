package model

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/service/datamask"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/QuantumNous/new-api/types"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	dataMaskingStatsSchemaVersion  = 6
	dataMaskingRuleTightenCutoffTs = int64(1796304000)
	dataMaskingBackfillDefaultDays = 30
	dataMaskingBackfillBatchIDs    = 2000
	dataMaskingTailBatchSize       = 500
	dataMaskingTailGapGraceSec     = 3
	dataMaskingWorkerFlushInterval = 2 * time.Second
	dataMaskingLeaseDurationSec    = 30
	dataMaskingDeleteBatchSize     = 5000
	dataMaskingMaxItemsPerCategory = 300
	dataMaskingMaxTokensReturned   = 200
)

// DataMaskingHourlyStat stores hourly consume-request data masking counters per
// user/token/group so dashboard KPIs and trends share one exact denominator and
// never scan logs.other blobs.
type DataMaskingHourlyStat struct {
	Id                  int    `json:"id" gorm:"primaryKey"`
	BucketHash          string `json:"-" gorm:"size:64;not null;uniqueIndex:ux_dm_hourly_bucket"`
	HourTimestamp       int64  `json:"hour_timestamp" gorm:"bigint;not null;index:idx_dm_hourly_ts"`
	UserId              int    `json:"user_id" gorm:"not null;default:0"`
	Username            string `json:"username" gorm:"size:64;not null;default:'';index:idx_dm_hourly_username"`
	TokenId             int    `json:"token_id" gorm:"not null;default:0;index:idx_dm_hourly_token_id"`
	TokenName           string `json:"token_name" gorm:"size:128;not null;default:'';index:idx_dm_hourly_token_name"`
	UseGroup            string `json:"use_group" gorm:"size:64;not null;default:'';index:idx_dm_hourly_group"`
	TotalRequests       int64  `json:"total_requests" gorm:"bigint;not null;default:0"`
	ScannedRequests     int64  `json:"scanned_requests" gorm:"bigint;not null;default:0"`
	HitRequests         int64  `json:"hit_requests" gorm:"bigint;not null;default:0"`
	ReplacedRequests    int64  `json:"replaced_requests" gorm:"bigint;not null;default:0"`
	VerifiedRequests    int64  `json:"verified_requests" gorm:"bigint;not null;default:0"`
	SevereRequests      int64  `json:"severe_requests" gorm:"bigint;not null;default:0"`
	NovelSevereRequests int64  `json:"novel_severe_requests" gorm:"bigint;not null;default:0"`
	IncompleteRequests  int64  `json:"incomplete_requests" gorm:"bigint;not null;default:0"`
	UnverifiedRequests  int64  `json:"unverified_requests" gorm:"bigint;not null;default:0"`
}

func (DataMaskingHourlyStat) TableName() string {
	return "data_masking_hourly_stats"
}

// DataMaskingLogItem indexes each unique matched item per consume log for
// sub-50ms category/value/dictionary/token Top-N pushdown and reverse log lookup.
type DataMaskingLogItem struct {
	Id          int64  `json:"id" gorm:"primaryKey"`
	ItemHash    string `json:"-" gorm:"size:64;not null;uniqueIndex:ux_dm_log_item_hash"`
	LogId       int    `json:"log_id" gorm:"not null;index:idx_dm_item_log_id;index:idx_dm_item_key_ts,priority:3"`
	CreatedAt   int64  `json:"created_at" gorm:"bigint;not null;index:idx_dm_item_ts;index:idx_dm_item_cat_ts,priority:2;index:idx_dm_item_key_ts,priority:2"`
	LogType     int    `json:"log_type" gorm:"not null;default:2"`
	UserId      int    `json:"user_id" gorm:"not null;default:0"`
	Username    string `json:"username" gorm:"size:64;not null;default:'';index:idx_dm_item_username"`
	TokenId     int    `json:"token_id" gorm:"not null;default:0;index:idx_dm_item_token_id"`
	TokenName   string `json:"token_name" gorm:"size:128;not null;default:'';index:idx_dm_item_token_name"`
	UseGroup    string `json:"use_group" gorm:"size:64;not null;default:'';index:idx_dm_item_group"`
	ModelName   string `json:"model_name" gorm:"size:128;not null;default:''"`
	Category    string `json:"category" gorm:"size:32;not null;index:idx_dm_item_cat_ts,priority:1"`
	Action      string `json:"action" gorm:"size:24;not null"`
	ValueKey    string `json:"value_key" gorm:"size:64;not null;index:idx_dm_item_key_ts,priority:1"`
	Placeholder string `json:"placeholder" gorm:"size:64;not null;default:''"`
	Preview     string `json:"preview" gorm:"type:text;not null"`
	HitCount    int    `json:"hit_count" gorm:"not null;default:1"`
}

func (DataMaskingLogItem) TableName() string {
	return "data_masking_log_items"
}

// DataMaskingIndexState coordinates crash-safe, single-leader forward tail
// indexing and historical backfill across restarts and blue-green deployments.
type DataMaskingIndexState struct {
	Id               int    `json:"id" gorm:"primaryKey"`
	SchemaVersion    int    `json:"schema_version" gorm:"not null;default:0"`
	TailCursorId     int    `json:"tail_cursor_id" gorm:"not null;default:0"`
	BackfillUpperId  int    `json:"backfill_upper_id" gorm:"not null;default:0"`
	BackfillCursorId int    `json:"backfill_cursor_id" gorm:"not null;default:0"`
	BackfillMinTs    int64  `json:"backfill_min_ts" gorm:"bigint;not null;default:0"`
	CleanupCutoffTs  int64  `json:"cleanup_cutoff_ts" gorm:"bigint;not null;default:0"`
	Completed        int    `json:"completed" gorm:"not null;default:0"`
	LeaseOwner       string `json:"lease_owner" gorm:"size:64;not null;default:''"`
	LeaseUntil       int64  `json:"lease_until" gorm:"bigint;not null;default:0"`
	LeaseSeq         int64  `json:"lease_seq" gorm:"bigint;not null;default:0"`
	UpdatedAt        int64  `json:"updated_at" gorm:"bigint;not null;default:0"`
}

func (DataMaskingIndexState) TableName() string {
	return "data_masking_index_states"
}

func MigrateDataMaskingStats(db *gorm.DB) error {
	if db == nil || (db == LOG_DB && common.UsingLogDatabase(common.DatabaseTypeClickHouse)) || db.Dialector.Name() == "clickhouse" {
		return nil
	}
	return db.AutoMigrate(
		&DataMaskingHourlyStat{},
		&DataMaskingLogItem{},
		&DataMaskingIndexState{},
	)
}

func sanitizeMaskingText(s string) string {
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	s = strings.ToValidUTF8(s, "\ufffd")
	return strings.TrimSpace(s)
}

func truncateUTF8Chars(s string, maxChars int) string {
	s = sanitizeMaskingText(s)
	if len(s) <= maxChars {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxChars {
		return s
	}
	return string(runes[:maxChars])
}

// DataMaskingValueKey computes a stable 32-hex identifier for a (category, preview)
// pair after stripping NULs and invalid UTF-8 sequences. Dictionary and email
// entries fold case so case variants aggregate under one logical entry.
func DataMaskingValueKey(category, preview string) string {
	cat := sanitizeMaskingText(category)
	normalized := sanitizeMaskingText(preview)
	if cat == datamask.CategoryDictionary || cat == datamask.CategoryEmail {
		normalized = strings.ToLower(normalized)
	}
	sum := sha256.Sum256([]byte(cat + "\x00" + normalized))
	return hex.EncodeToString(sum[:16])
}

func computeHourlyBucketHash(hourTs int64, userId int, username string, tokenId int, tokenName, useGroup string) string {
	raw := fmt.Sprintf("%d\x00%d\x00%s\x00%d\x00%s\x00%s", hourTs, userId, username, tokenId, tokenName, useGroup)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func computeLogItemHash(logId int, category, action, valueKey string) string {
	raw := fmt.Sprintf("%d\x00%s\x00%s\x00%s", logId, category, action, valueKey)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func extractReportFromLogOtherJSON(otherStr string) (datamask.Report, bool) {
	if otherStr == "" || !strings.Contains(otherStr, "data_masking") {
		return datamask.Report{}, false
	}
	var envelope struct {
		AdminInfo struct {
			DataMasking *datamask.Report `json:"data_masking"`
		} `json:"admin_info"`
		LegacyDataMasking *datamask.Report `json:"data_masking"`
	}
	if err := common.UnmarshalJsonStr(otherStr, &envelope); err != nil {
		return datamask.Report{}, false
	}
	if envelope.AdminInfo.DataMasking != nil {
		return *envelope.AdminInfo.DataMasking, true
	}
	if envelope.LegacyDataMasking != nil {
		return *envelope.LegacyDataMasking, true
	}
	return datamask.Report{}, false
}

func buildDataMaskingDeltaFromLog(log *Log) (*DataMaskingHourlyStat, []DataMaskingLogItem) {
	if log == nil || log.Id <= 0 || log.Type != LogTypeConsume {
		return nil, nil
	}
	hourTs := log.CreatedAt - (log.CreatedAt % 3600)
	username := truncateUTF8Chars(log.Username, 64)
	tokenName := truncateUTF8Chars(log.TokenName, 128)
	useGroup := truncateUTF8Chars(log.Group, 64)
	modelName := truncateUTF8Chars(log.ModelName, 128)

	hourly := &DataMaskingHourlyStat{
		BucketHash:    computeHourlyBucketHash(hourTs, log.UserId, username, log.TokenId, tokenName, useGroup),
		HourTimestamp: hourTs,
		UserId:        log.UserId,
		Username:      username,
		TokenId:       log.TokenId,
		TokenName:     tokenName,
		UseGroup:      useGroup,
		TotalRequests: 1,
	}

	if log.DataMaskingState == nil || *log.DataMaskingState < LogDataMaskingClean {
		return hourly, nil
	}

	state := *log.DataMaskingState
	hourly.ScannedRequests = 1
	if state == LogDataMaskingDetected || state == LogDataMaskingReplaced || state == LogDataMaskingSevereNew {
		hourly.HitRequests = 1
	}
	if state == LogDataMaskingReplaced || state == LogDataMaskingSevereNew {
		hourly.ReplacedRequests = 1
	}
	if state == LogDataMaskingSevereNew {
		hourly.NovelSevereRequests = 1
	}
	if state == LogDataMaskingIncomplete {
		hourly.IncompleteRequests = 1
	}

	if state == LogDataMaskingClean && !strings.Contains(log.Other, `"skipped_code"`) {
		return hourly, nil
	}

	rep, ok := extractReportFromLogOtherJSON(log.Other)
	if !ok {
		if state == LogDataMaskingSevereNew {
			hourly.SevereRequests = 1
		}
		if hourly.ReplacedRequests > 0 {
			hourly.UnverifiedRequests = 1
		}
		return hourly, nil
	}

	isHistorical := log.CreatedAt < dataMaskingRuleTightenCutoffTs
	configuredCats := operation_setting.GetDataMaskingSetting().Categories
	if len(configuredCats) == 0 {
		configuredCats = datamask.DefaultReplaceCategories()
	}
	var configuredDictKeys map[string]struct{}
	if isHistorical {
		rawDict := operation_setting.GetDataMaskingSetting().Dictionary
		if len(rawDict) > 0 {
			configuredDictKeys = make(map[string]struct{}, len(rawDict))
			for _, entry := range rawDict {
				src, _, _ := datamask.ParseDictionaryEntry(entry)
				if src != "" {
					configuredDictKeys[DataMaskingValueKey(datamask.CategoryDictionary, src)] = struct{}{}
				}
			}
		}
	}

	hasPositiveHits := false
	hasSevereHits := false
	for cat, cnt := range rep.Hits {
		if cnt <= 0 {
			continue
		}
		if isHistorical && !slices.Contains(configuredCats, cat) {
			continue
		}
		hasPositiveHits = true
		if datamask.IsSevereCategory(cat) {
			hasSevereHits = true
		}
	}

	if len(rep.Items) == 0 {
		hourly.HitRequests = 0
		hourly.ReplacedRequests = 0
		hourly.VerifiedRequests = 0
		hourly.UnverifiedRequests = 0
		hourly.SevereRequests = 0
		hourly.NovelSevereRequests = 0
		if hasPositiveHits {
			hourly.HitRequests = 1
			if rep.Replaced > 0 || state == LogDataMaskingReplaced || state == LogDataMaskingSevereNew {
				hourly.ReplacedRequests = 1
			}
		}
		if hasSevereHits && (rep.SevereHits > 0 || rep.CountSevereHits() > 0) {
			hourly.SevereRequests = 1
			if rep.NovelSevereHits > 0 || state == LogDataMaskingSevereNew {
				hourly.NovelSevereRequests = 1
			}
		}
		if hourly.ReplacedRequests > 0 {
			if rep.OutboundSHA256 != "" && rep.OutboundVerified && rep.OutboundResidual == 0 {
				hourly.VerifiedRequests = 1
			} else {
				hourly.UnverifiedRequests = 1
			}
		} else if hasPositiveHits && rep.OutboundSHA256 != "" && (!rep.OutboundVerified || rep.OutboundResidual > 0) {
			hourly.UnverifiedRequests = 1
		}
		return hourly, nil
	}

	type itemKey struct {
		category string
		action   string
		valueKey string
	}
	dedup := make(map[itemKey]*DataMaskingLogItem, len(rep.Items))
	order := make([]itemKey, 0, len(rep.Items))
	hasActionableItem := false
	hasReplacedItem := false
	hasSevereItem := false
	for i := range rep.Items {
		it := rep.Items[i]
		cat := truncateUTF8Chars(it.Category, 32)
		act := truncateUTF8Chars(it.Action, 24)
		prev := truncateUTF8Chars(it.Preview, 1024)
		if cat == "" || act == "" || prev == "" || it.Count <= 0 {
			continue
		}
		if cat == datamask.CategorySecretKeyword && datamask.IsBarePrivateKeyValue(prev) {
			cat = datamask.CategoryPrivateKey
		}
		if isHistorical && !slices.Contains(configuredCats, cat) {
			continue
		}
		if !datamask.IsValidIndexedMatchItem(cat, prev, isHistorical) {
			continue
		}
		vk := DataMaskingValueKey(cat, prev)
		if isHistorical && cat == datamask.CategoryDictionary && len(configuredDictKeys) > 0 {
			if _, ok := configuredDictKeys[vk]; !ok {
				continue
			}
		}
		if act != datamask.MatchActionSkippedCode {
			hasActionableItem = true
			if act == datamask.MatchActionReplaced {
				hasReplacedItem = true
			}
			if datamask.IsSevereCategory(cat) {
				hasSevereItem = true
			}
		}
		k := itemKey{category: cat, action: act, valueKey: vk}
		if existing, exists := dedup[k]; exists {
			existing.HitCount += it.Count
			if existing.Placeholder == "" && it.Placeholder != "" {
				existing.Placeholder = truncateUTF8Chars(it.Placeholder, 64)
			}
			continue
		}
		row := &DataMaskingLogItem{
			ItemHash:    computeLogItemHash(log.Id, cat, act, vk),
			LogId:       log.Id,
			CreatedAt:   log.CreatedAt,
			LogType:     log.Type,
			UserId:      log.UserId,
			Username:    username,
			TokenId:     log.TokenId,
			TokenName:   tokenName,
			UseGroup:    useGroup,
			ModelName:   modelName,
			Category:    cat,
			Action:      act,
			ValueKey:    vk,
			Placeholder: truncateUTF8Chars(it.Placeholder, 64),
			Preview:     prev,
			HitCount:    it.Count,
		}
		dedup[k] = row
		order = append(order, k)
	}

	hourly.HitRequests = 0
	hourly.ReplacedRequests = 0
	hourly.VerifiedRequests = 0
	hourly.UnverifiedRequests = 0
	hourly.SevereRequests = 0
	hourly.NovelSevereRequests = 0

	if hasActionableItem || (rep.ItemsTruncated && hasPositiveHits) {
		hourly.HitRequests = 1
	}
	if hasReplacedItem || (rep.ItemsTruncated && hasPositiveHits && rep.Replaced > 0) {
		hourly.ReplacedRequests = 1
		hourly.HitRequests = 1
	}
	if hasSevereItem || (rep.ItemsTruncated && hasSevereHits) {
		hourly.SevereRequests = 1
		if rep.NovelSevereHits > 0 || state == LogDataMaskingSevereNew {
			hourly.NovelSevereRequests = 1
		}
	}
	if hourly.ReplacedRequests > 0 {
		if rep.OutboundSHA256 != "" && rep.OutboundVerified && rep.OutboundResidual == 0 {
			hourly.VerifiedRequests = 1
		} else {
			hourly.UnverifiedRequests = 1
		}
	} else if hourly.HitRequests > 0 && rep.OutboundSHA256 != "" && (!rep.OutboundVerified || rep.OutboundResidual > 0) {
		hourly.UnverifiedRequests = 1
	}

	items := make([]DataMaskingLogItem, 0, len(order))
	for _, k := range order {
		items = append(items, *dedup[k])
	}
	return hourly, items
}

func mergeHourlyDeltas(target, delta *DataMaskingHourlyStat) {
	target.TotalRequests += delta.TotalRequests
	target.ScannedRequests += delta.ScannedRequests
	target.HitRequests += delta.HitRequests
	target.ReplacedRequests += delta.ReplacedRequests
	target.VerifiedRequests += delta.VerifiedRequests
	target.SevereRequests += delta.SevereRequests
	target.NovelSevereRequests += delta.NovelSevereRequests
	target.IncompleteRequests += delta.IncompleteRequests
	target.UnverifiedRequests += delta.UnverifiedRequests
}

func persistDataMaskingBatch(db *gorm.DB, hourlies []*DataMaskingHourlyStat, items []DataMaskingLogItem) error {
	if db == nil {
		return nil
	}
	if len(hourlies) > 0 {
		merged := make(map[string]*DataMaskingHourlyStat, len(hourlies))
		for _, h := range hourlies {
			if h == nil {
				continue
			}
			if cur, exists := merged[h.BucketHash]; exists {
				mergeHourlyDeltas(cur, h)
			} else {
				copyRow := *h
				merged[h.BucketHash] = &copyRow
			}
		}
		keys := make([]string, 0, len(merged))
		for k := range merged {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if err := upsertDataMaskingHourlyStat(db, merged[k]); err != nil {
				return err
			}
		}
	}
	if len(items) > 0 {
		const chunkSize = 200
		for start := 0; start < len(items); start += chunkSize {
			end := min(len(items), start+chunkSize)
			chunk := items[start:end]
			if err := db.Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "item_hash"}},
				DoNothing: true,
			}).Create(&chunk).Error; err != nil {
				return err
			}
		}
	}
	return nil
}

// upsertDataMaskingHourlyStat atomically increments hourly bucket counters across
// SQLite, MySQL (both clientFoundRows=false and true), and PostgreSQL by inserting
// a zero-counter skeleton row on miss and applying increments via UPDATE.
func upsertDataMaskingHourlyStat(db *gorm.DB, delta *DataMaskingHourlyStat) error {
	updates := map[string]any{
		"total_requests":        gorm.Expr("total_requests + ?", delta.TotalRequests),
		"scanned_requests":      gorm.Expr("scanned_requests + ?", delta.ScannedRequests),
		"hit_requests":          gorm.Expr("hit_requests + ?", delta.HitRequests),
		"replaced_requests":     gorm.Expr("replaced_requests + ?", delta.ReplacedRequests),
		"verified_requests":     gorm.Expr("verified_requests + ?", delta.VerifiedRequests),
		"severe_requests":       gorm.Expr("severe_requests + ?", delta.SevereRequests),
		"novel_severe_requests": gorm.Expr("novel_severe_requests + ?", delta.NovelSevereRequests),
		"incomplete_requests":   gorm.Expr("incomplete_requests + ?", delta.IncompleteRequests),
		"unverified_requests":   gorm.Expr("unverified_requests + ?", delta.UnverifiedRequests),
	}
	res := db.Model(&DataMaskingHourlyStat{}).Where("bucket_hash = ?", delta.BucketHash).Updates(updates)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected > 0 {
		return nil
	}

	skeleton := DataMaskingHourlyStat{
		BucketHash:    delta.BucketHash,
		HourTimestamp: delta.HourTimestamp,
		UserId:        delta.UserId,
		Username:      delta.Username,
		TokenId:       delta.TokenId,
		TokenName:     delta.TokenName,
		UseGroup:      delta.UseGroup,
	}
	if err := db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "bucket_hash"}},
		DoNothing: true,
	}).Create(&skeleton).Error; err != nil {
		return err
	}
	return db.Model(&DataMaskingHourlyStat{}).Where("bucket_hash = ?", delta.BucketHash).Updates(updates).Error
}

var (
	dataMaskingWorkerEnabled atomic.Bool
	dataMaskingBackfillBusy  atomic.Bool
	dataMaskingWakeCh        = make(chan struct{}, 1)
	dataMaskingWorkerWG      sync.WaitGroup
)

func NotifyDataMaskingLogWritten(log *Log) {
	if !dataMaskingWorkerEnabled.Load() || log == nil || log.Id <= 0 || log.Type != LogTypeConsume {
		return
	}
	select {
	case dataMaskingWakeCh <- struct{}{}:
	default:
	}
}

func resolveLogGroupColumn(db *gorm.DB) string {
	if logGroupCol != "" {
		return logGroupCol
	}
	if db != nil && db.Dialector.Name() == "postgres" {
		return `"group"`
	}
	return "`group`"
}

type narrowIndexLogMeta struct {
	Id               int
	Type             int
	CreatedAt        int64
	UserId           int
	Username         string
	TokenId          int
	TokenName        string
	Group            string `gorm:"column:group"`
	ModelName        string
	DataMaskingState *int
}

func hydrateLogsForIndexing(db *gorm.DB, metas []narrowIndexLogMeta, scanCleanSkipped bool) ([]*Log, error) {
	if len(metas) == 0 {
		return nil, nil
	}
	var needOtherIDs []int
	var cleanCheckIDs []int
	for _, m := range metas {
		if m.Type != LogTypeConsume || m.DataMaskingState == nil || *m.DataMaskingState < LogDataMaskingClean {
			continue
		}
		if *m.DataMaskingState >= LogDataMaskingDetected {
			needOtherIDs = append(needOtherIDs, m.Id)
		} else if scanCleanSkipped && *m.DataMaskingState == LogDataMaskingClean {
			cleanCheckIDs = append(cleanCheckIDs, m.Id)
		}
	}

	otherByID := make(map[int]string, len(needOtherIDs))
	fetchOther := func(ids []int, onlySkippedCode bool) error {
		if len(ids) == 0 {
			return nil
		}
		var rows []struct {
			Id    int
			Other string
		}
		q := db.Table("logs").Select("id, other").Where("id IN ?", ids)
		if onlySkippedCode {
			q = q.Where("other LIKE ?", `%"skipped_code"%`)
		}
		if err := q.Find(&rows).Error; err != nil {
			return err
		}
		for _, r := range rows {
			otherByID[r.Id] = r.Other
		}
		return nil
	}
	if err := fetchOther(needOtherIDs, false); err != nil {
		return nil, err
	}
	if err := fetchOther(cleanCheckIDs, true); err != nil {
		return nil, err
	}

	out := make([]*Log, 0, len(metas))
	for i := range metas {
		m := metas[i]
		out = append(out, &Log{
			Id:               m.Id,
			Type:             m.Type,
			CreatedAt:        m.CreatedAt,
			UserId:           m.UserId,
			Username:         m.Username,
			TokenId:          m.TokenId,
			TokenName:        m.TokenName,
			Group:            m.Group,
			ModelName:        m.ModelName,
			DataMaskingState: m.DataMaskingState,
			Other:            otherByID[m.Id],
		})
	}
	return out, nil
}

func ensureDataMaskingIndexState(db *gorm.DB, minTs int64, owner string) (*DataMaskingIndexState, error) {
	if db == nil || db.Dialector.Name() == "clickhouse" {
		return nil, nil
	}
	if !db.Migrator().HasTable(&DataMaskingIndexState{}) {
		return nil, errors.New("data_masking_index_states table not migrated yet")
	}

	var state DataMaskingIndexState
	err := db.First(&state, 1).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}

	now := common.GetTimestamp()
	if errors.Is(err, gorm.ErrRecordNotFound) {
		var maxID int
		if maxErr := db.Model(&Log{}).Select("COALESCE(MAX(id), 0)").Scan(&maxID).Error; maxErr != nil {
			return nil, maxErr
		}
		completed := 0
		if maxID <= 0 {
			completed = 1
		}
		initState := DataMaskingIndexState{
			Id:               1,
			SchemaVersion:    dataMaskingStatsSchemaVersion,
			TailCursorId:     maxID,
			BackfillUpperId:  maxID,
			BackfillCursorId: maxID,
			BackfillMinTs:    minTs,
			Completed:        completed,
			UpdatedAt:        now,
		}
		if createErr := db.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "id"}},
			DoNothing: true,
		}).Create(&initState).Error; createErr != nil {
			return nil, createErr
		}
		if firstErr := db.First(&state, 1).Error; firstErr != nil {
			return nil, firstErr
		}
	}

	if state.SchemaVersion < dataMaskingStatsSchemaVersion {
		var maxID int
		if maxErr := db.Model(&Log{}).Select("COALESCE(MAX(id), 0)").Scan(&maxID).Error; maxErr != nil {
			return nil, maxErr
		}
		completed := 0
		if maxID <= 0 {
			completed = 1
		}
		errUpgrade := db.Transaction(func(tx *gorm.DB) error {
			cas := tx.Model(&DataMaskingIndexState{}).
				Where("id = ? AND schema_version < ? AND (lease_until < ? OR lease_owner = '')", 1, dataMaskingStatsSchemaVersion, now).
				Updates(map[string]any{
					"schema_version":     dataMaskingStatsSchemaVersion,
					"tail_cursor_id":     maxID,
					"backfill_upper_id":  maxID,
					"backfill_cursor_id": maxID,
					"backfill_min_ts":    minTs,
					"completed":          completed,
					"lease_owner":        owner,
					"lease_until":        now + dataMaskingLeaseDurationSec,
					"lease_seq":          gorm.Expr("lease_seq + 1"),
					"updated_at":         now,
				})
			if cas.Error != nil || cas.RowsAffected == 0 {
				return cas.Error
			}
			if delErr := tx.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&DataMaskingHourlyStat{}).Error; delErr != nil {
				return delErr
			}
			return tx.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&DataMaskingLogItem{}).Error
		})
		if errUpgrade != nil {
			return nil, errUpgrade
		}
		if firstErr := db.First(&state, 1).Error; firstErr != nil {
			return nil, firstErr
		}
	}

	return &state, nil
}

func persistLogsWithFallbackIsolation(db *gorm.DB, logs []*Log, casUpdate func(tx *gorm.DB) (bool, error)) error {
	hourlies := make([]*DataMaskingHourlyStat, 0, len(logs))
	var items []DataMaskingLogItem
	for _, lg := range logs {
		h, it := buildDataMaskingDeltaFromLog(lg)
		if h != nil {
			hourlies = append(hourlies, h)
		}
		if len(it) > 0 {
			items = append(items, it...)
		}
	}

	batchErr := db.Transaction(func(tx *gorm.DB) error {
		applied, err := casUpdate(tx)
		if err != nil || !applied {
			return err
		}
		return persistDataMaskingBatch(tx, hourlies, items)
	})
	if batchErr == nil {
		return nil
	}

	// Isolate any poison row so a single malformed log never stalls cursor progress.
	return db.Transaction(func(tx *gorm.DB) error {
		applied, err := casUpdate(tx)
		if err != nil || !applied {
			return err
		}
		for _, lg := range logs {
			h, it := buildDataMaskingDeltaFromLog(lg)
			if h == nil && len(it) == 0 {
				continue
			}
			spName := fmt.Sprintf("sp_dm_log_%d", lg.Id)
			_ = tx.SavePoint(spName)
			var hs []*DataMaskingHourlyStat
			if h != nil {
				hs = []*DataMaskingHourlyStat{h}
			}
			if rowErr := persistDataMaskingBatch(tx, hs, it); rowErr != nil {
				_ = tx.RollbackTo(spName)
				common.SysError(common.LogText("skipping poison data masking log %d: %s", lg.Id, rowErr.Error()))
			}
		}
		return nil
	})
}

// AdvanceDataMaskingTailCursor incrementally indexes all committed logs with
// id > tail_cursor_id in ascending order inside atomic CAS transactions.
func AdvanceDataMaskingTailCursor(ctx context.Context, db *gorm.DB, owner string, allowRecentGap bool) error {
	if db == nil || db.Dialector.Name() == "clickhouse" {
		return nil
	}
	minTs := common.GetTimestamp() - int64(dataMaskingBackfillDefaultDays)*86400
	state, err := ensureDataMaskingIndexState(db, minTs, owner)
	if err != nil || state == nil {
		return err
	}

	groupCol := resolveLogGroupColumn(db)
	selectCols := fmt.Sprintf("id, type, created_at, user_id, username, token_id, token_name, %s AS %s, model_name, data_masking_state", groupCol, groupCol)

	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err := db.First(state, 1).Error; err != nil {
			return err
		}

		var metas []narrowIndexLogMeta
		if err := db.WithContext(ctx).Table("logs").
			Select(selectCols).
			Where("id > ?", state.TailCursorId).
			Order("id ASC").
			Limit(dataMaskingTailBatchSize).
			Find(&metas).Error; err != nil {
			return err
		}
		if len(metas) == 0 {
			return nil
		}

		now := common.GetTimestamp()
		expectedID := state.TailCursorId + 1
		usable := make([]narrowIndexLogMeta, 0, len(metas))
		for _, m := range metas {
			if !allowRecentGap && m.Id > expectedID && now-m.CreatedAt < dataMaskingTailGapGraceSec {
				break
			}
			usable = append(usable, m)
			expectedID = m.Id + 1
		}
		if len(usable) == 0 {
			return nil
		}

		lastID := usable[len(usable)-1].Id
		filtered := make([]narrowIndexLogMeta, 0, len(usable))
		for _, m := range usable {
			if m.Type == LogTypeConsume && m.CreatedAt >= state.CleanupCutoffTs {
				filtered = append(filtered, m)
			}
		}

		logs, err := hydrateLogsForIndexing(db.WithContext(ctx), filtered, true)
		if err != nil {
			return err
		}

		prevTail := state.TailCursorId
		err = persistLogsWithFallbackIsolation(db.WithContext(ctx), logs, func(tx *gorm.DB) (bool, error) {
			cas := tx.Model(&DataMaskingIndexState{}).
				Where("id = ? AND tail_cursor_id = ?", 1, prevTail).
				Updates(map[string]any{
					"tail_cursor_id": lastID,
					"lease_seq":      gorm.Expr("lease_seq + 1"),
					"updated_at":     common.GetTimestamp(),
				})
			return cas.RowsAffected > 0, cas.Error
		})
		if err != nil {
			return err
		}
		if len(usable) < len(metas) {
			return nil
		}
	}
}

// FlushDataMaskingIndexQueue synchronously advances the persistent tail cursor
// through all currently committed logs (used by graceful shutdown and tests).
func FlushDataMaskingIndexQueue() error {
	if LOG_DB == nil || common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		return nil
	}
	return AdvanceDataMaskingTailCursor(context.Background(), LOG_DB, "sync-flush", true)
}

// WaitDataMaskingWorkerShutdown waits for background worker goroutines to exit
// after their context is cancelled, then performs one final tail flush.
func WaitDataMaskingWorkerShutdown() error {
	dataMaskingWorkerWG.Wait()
	return FlushDataMaskingIndexQueue()
}

// StartDataMaskingStatsWorker starts the persistent forward tail indexer and
// single-leader historical backfill goroutine.
func StartDataMaskingStatsWorker(ctx context.Context) {
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		return
	}
	owner := fmt.Sprintf("node-%d-%d", os.Getpid(), time.Now().UnixNano())
	dataMaskingWorkerEnabled.Store(true)

	dataMaskingWorkerWG.Add(2)
	go func() {
		defer dataMaskingWorkerWG.Done()
		ticker := time.NewTicker(dataMaskingWorkerFlushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-dataMaskingWakeCh:
				if err := AdvanceDataMaskingTailCursor(ctx, LOG_DB, owner, false); err != nil && ctx.Err() == nil {
					common.SysError(common.LogText("failed to advance data masking tail cursor: %s", err.Error()))
				}
			case <-ticker.C:
				if err := AdvanceDataMaskingTailCursor(ctx, LOG_DB, owner, false); err != nil && ctx.Err() == nil {
					common.SysError(common.LogText("failed to advance data masking tail tick: %s", err.Error()))
				}
			}
		}
	}()

	go func() {
		defer dataMaskingWorkerWG.Done()
		backoff := 2 * time.Second
		for {
			if ctx.Err() != nil {
				return
			}
			minTs := common.GetTimestamp() - int64(dataMaskingBackfillDefaultDays)*86400
			err := RunDataMaskingHistoricalBackfill(ctx, LOG_DB, 0, minTs, owner)
			if err == nil || ctx.Err() != nil {
				return
			}
			common.SysError(common.LogText("data masking historical backfill retrying after error: %s", err.Error()))
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				backoff = min(backoff*2, 30*time.Second)
			}
		}
	}()
}

// RunDataMaskingHistoricalBackfill backfills existing logs in reverse ID order
// down to minTs using lease-protected, atomic checkpoint transactions.
func RunDataMaskingHistoricalBackfill(ctx context.Context, db *gorm.DB, snapshotMaxID int, minTs int64, owner string) error {
	if db == nil || db.Dialector.Name() == "clickhouse" {
		return nil
	}
	state, err := ensureDataMaskingIndexState(db, minTs, owner)
	if err != nil || state == nil {
		return err
	}
	if snapshotMaxID > 0 && state.BackfillUpperId == 0 && state.Completed == 1 {
		// Allow explicit snapshot override on freshly initialized test state.
		_ = db.Model(&DataMaskingIndexState{}).Where("id = ?", 1).Updates(map[string]any{
			"tail_cursor_id":     snapshotMaxID,
			"backfill_upper_id":  snapshotMaxID,
			"backfill_cursor_id": snapshotMaxID,
			"completed":          0,
		}).Error
		if err := db.First(state, 1).Error; err != nil {
			return err
		}
	}
	if state.Completed == 1 || state.BackfillCursorId <= 0 {
		return nil
	}

	dataMaskingBackfillBusy.Store(true)
	defer dataMaskingBackfillBusy.Store(false)
	defer func() {
		_ = db.Model(&DataMaskingIndexState{}).
			Where("id = ? AND lease_owner = ?", 1, owner).
			Updates(map[string]any{
				"lease_until": 0,
				"lease_seq":   gorm.Expr("lease_seq + 1"),
			}).Error
	}()

	groupSelectCol := resolveLogGroupColumn(db)
	selectCols := fmt.Sprintf("id, type, created_at, user_id, username, token_id, token_name, %s AS %s, model_name, data_masking_state", groupSelectCol, groupSelectCol)
	isSQLite := db.Dialector.Name() == "sqlite"

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := common.GetTimestamp()
		leaseRes := db.Model(&DataMaskingIndexState{}).
			Where("id = ? AND completed = 0 AND (lease_until < ? OR lease_owner = ?)", 1, now, owner).
			Updates(map[string]any{
				"lease_owner": owner,
				"lease_until": now + dataMaskingLeaseDurationSec,
				"lease_seq":   gorm.Expr("lease_seq + 1"),
				"updated_at":  now,
			})
		if leaseRes.Error != nil {
			return leaseRes.Error
		}
		if leaseRes.RowsAffected == 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(3 * time.Second):
				if err := db.First(state, 1).Error; err != nil {
					return err
				}
				if state.Completed == 1 {
					return nil
				}
				continue
			}
		}

		if err := db.First(state, 1).Error; err != nil {
			return err
		}
		if state.Completed == 1 || state.BackfillCursorId <= 0 {
			return nil
		}

		upperID := state.BackfillCursorId
		lowerID := max(0, upperID-dataMaskingBackfillBatchIDs)
		effectiveMinTs := max(state.BackfillMinTs, state.CleanupCutoffTs)
		if effectiveMinTs <= 0 {
			effectiveMinTs = minTs
		}

		var metas []narrowIndexLogMeta
		if err := db.WithContext(ctx).Table("logs").
			Select(selectCols).
			Where("id > ? AND id <= ?", lowerID, upperID).
			Order("id DESC").
			Find(&metas).Error; err != nil {
			return err
		}

		sawOlderRow := false
		validMetas := make([]narrowIndexLogMeta, 0, len(metas))
		for _, m := range metas {
			if m.CreatedAt < effectiveMinTs {
				sawOlderRow = true
				continue
			}
			if m.Type == LogTypeConsume {
				validMetas = append(validMetas, m)
			}
		}

		nextCursor := lowerID
		completedVal := 0
		if nextCursor <= 0 {
			nextCursor = 0
			completedVal = 1
		} else if len(metas) == 0 || sawOlderRow {
			// Verify no out-of-order eligible rows remain at or below lowerID before declaring completion.
			var olderEligibleMaxID int
			if err := db.WithContext(ctx).Table("logs").
				Select("COALESCE(MAX(id), 0)").
				Where("id <= ? AND created_at >= ?", lowerID, effectiveMinTs).
				Scan(&olderEligibleMaxID).Error; err != nil {
				return err
			}
			if olderEligibleMaxID == 0 {
				nextCursor = 0
				completedVal = 1
			} else if len(metas) == 0 && olderEligibleMaxID < lowerID {
				nextCursor = olderEligibleMaxID
			}
		}

		logs, err := hydrateLogsForIndexing(db.WithContext(ctx), validMetas, true)
		if err != nil {
			return err
		}

		err = persistLogsWithFallbackIsolation(db.WithContext(ctx), logs, func(tx *gorm.DB) (bool, error) {
			cas := tx.Model(&DataMaskingIndexState{}).
				Where("id = ? AND lease_owner = ? AND backfill_cursor_id = ? AND completed = 0", 1, owner, upperID).
				Updates(map[string]any{
					"backfill_cursor_id": nextCursor,
					"completed":          completedVal,
					"lease_until":        common.GetTimestamp() + dataMaskingLeaseDurationSec,
					"lease_seq":          gorm.Expr("lease_seq + 1"),
					"updated_at":         common.GetTimestamp(),
				})
			return cas.RowsAffected > 0, cas.Error
		})
		if err != nil {
			return err
		}

		if completedVal == 1 {
			common.SysLog(common.LogText("data masking historical backfill completed"))
			return nil
		}
		if !isSQLite && len(metas) >= dataMaskingBackfillBatchIDs/2 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(15 * time.Millisecond):
			}
		}
	}
}

// DeleteOldDataMaskingStats purges expired and orphaned index rows in bounded
// batches and recomputes the boundary hour from surviving logs so partial-hour
// retention never leaves ghost counts or sensitive previews behind.
func DeleteOldDataMaskingStats(ctx context.Context, targetTimestamp int64) error {
	if LOG_DB == nil || common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		return nil
	}
	if !LOG_DB.Migrator().HasTable(&DataMaskingLogItem{}) {
		return nil
	}

	// Record retention cutoff so concurrent backfill/tail workers skip older rows.
	if LOG_DB.Migrator().HasTable(&DataMaskingIndexState{}) {
		_ = LOG_DB.WithContext(ctx).Model(&DataMaskingIndexState{}).
			Where("id = ? AND cleanup_cutoff_ts < ?", 1, targetTimestamp).
			Updates(map[string]any{
				"cleanup_cutoff_ts": targetTimestamp,
				"lease_seq":         gorm.Expr("lease_seq + 1"),
				"updated_at":        common.GetTimestamp(),
			}).Error
	}

	// 1. Batched deletion of expired item rows.
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var ids []int64
		if err := LOG_DB.WithContext(ctx).Model(&DataMaskingLogItem{}).
			Where("created_at < ?", targetTimestamp).
			Limit(dataMaskingDeleteBatchSize).
			Pluck("id", &ids).Error; err != nil {
			return err
		}
		if len(ids) == 0 {
			break
		}
		if err := LOG_DB.WithContext(ctx).Where("id IN ?", ids).Delete(&DataMaskingLogItem{}).Error; err != nil {
			return err
		}
		if len(ids) < dataMaskingDeleteBatchSize {
			break
		}
	}

	// 2. Sweep any orphaned item rows whose parent log was deleted out-of-band.
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var orphanIDs []int64
		if err := LOG_DB.WithContext(ctx).Table("data_masking_log_items AS i").
			Select("i.id").
			Where("NOT EXISTS (SELECT 1 FROM logs l WHERE l.id = i.log_id)").
			Limit(dataMaskingDeleteBatchSize).
			Pluck("id", &orphanIDs).Error; err != nil {
			return err
		}
		if len(orphanIDs) == 0 {
			break
		}
		if err := LOG_DB.WithContext(ctx).Where("id IN ?", orphanIDs).Delete(&DataMaskingLogItem{}).Error; err != nil {
			return err
		}
		if len(orphanIDs) < dataMaskingDeleteBatchSize {
			break
		}
	}

	// 3. Delete full hours strictly before boundaryHour, then recompute boundaryHour
	// exactly from surviving consume logs in [boundaryHour, boundaryHour+3600).
	boundaryHour := targetTimestamp - (targetTimestamp % 3600)
	if err := LOG_DB.WithContext(ctx).Where("hour_timestamp < ?", boundaryHour).Delete(&DataMaskingHourlyStat{}).Error; err != nil {
		return err
	}

	groupCol := resolveLogGroupColumn(LOG_DB)
	selectCols := fmt.Sprintf("id, type, created_at, user_id, username, token_id, token_name, %s AS %s, model_name, data_masking_state", groupCol, groupCol)
	var survivingMetas []narrowIndexLogMeta
	if err := LOG_DB.WithContext(ctx).Table("logs").
		Select(selectCols).
		Where("created_at >= ? AND created_at < ? AND type = ?", boundaryHour, boundaryHour+3600, LogTypeConsume).
		Find(&survivingMetas).Error; err != nil {
		return err
	}
	survivingLogs, err := hydrateLogsForIndexing(LOG_DB.WithContext(ctx), survivingMetas, true)
	if err != nil {
		return err
	}
	rebuilt := make([]*DataMaskingHourlyStat, 0, len(survivingLogs))
	for _, lg := range survivingLogs {
		if h, _ := buildDataMaskingDeltaFromLog(lg); h != nil {
			rebuilt = append(rebuilt, h)
		}
	}

	return LOG_DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if delErr := tx.Where("hour_timestamp = ?", boundaryHour).Delete(&DataMaskingHourlyStat{}).Error; delErr != nil {
			return delErr
		}
		return persistDataMaskingBatch(tx, rebuilt, nil)
	})
}

type DataMaskingDashboardQuery struct {
	StartTimestamp int64
	EndTimestamp   int64
	Username       string
	TokenId        int
	TokenName      string
	EmptyToken     bool
	Group          string
	Keyword        string
	TzOffsetMin    *int
}

type DataMaskingDashboardSummary struct {
	TotalRequests             int64 `json:"total_requests"`
	ScannedRequests           int64 `json:"scanned_requests"`
	HitRequests               int64 `json:"hit_requests"`
	ReplacedRequests          int64 `json:"replaced_requests"`
	VerifiedRequests          int64 `json:"verified_requests"`
	SevereRequests            int64 `json:"severe_requests"`
	NovelSevereRequests       int64 `json:"novel_severe_requests"`
	IncompleteRequests        int64 `json:"incomplete_requests"`
	UnverifiedRequests        int64 `json:"unverified_requests"`
	DistinctSevereValues      int   `json:"distinct_severe_values"`
	DistinctPrivacyValues     int   `json:"distinct_privacy_values"`
	DistinctTotalValues       int   `json:"distinct_total_values"`
	TotalReplacedHits         int64 `json:"total_replaced_hits"`
	TotalDetectedHits         int64 `json:"total_detected_hits"`
	TotalSkippedCodeHits      int64 `json:"total_skipped_code_hits"`
	DictionaryConfiguredCount int   `json:"dictionary_configured_count"`
	DictionaryHitCount        int   `json:"dictionary_hit_count"`
	ItemsTruncated            bool  `json:"items_truncated"`
	BackfillInProgress        bool  `json:"backfill_in_progress"`
	CoverageStartTimestamp    int64 `json:"coverage_start_timestamp,omitempty"`
}

type DataMaskingTrendPoint struct {
	Timestamp           int64 `json:"timestamp"`
	TotalRequests       int64 `json:"total_requests"`
	ScannedRequests     int64 `json:"scanned_requests"`
	HitRequests         int64 `json:"hit_requests"`
	ReplacedRequests    int64 `json:"replaced_requests"`
	SevereRequests      int64 `json:"severe_requests"`
	NovelSevereRequests int64 `json:"novel_severe_requests"`
}

type DataMaskingCategoryStat struct {
	Category        string `json:"category"`
	IsSevere        bool   `json:"is_severe"`
	DistinctValues  int    `json:"distinct_values"`
	ConfiguredCount int    `json:"configured_count,omitempty"`
	LogCount        int64  `json:"log_count"`
	ReplacedHits    int64  `json:"replaced_hits"`
	DetectedHits    int64  `json:"detected_hits"`
	SkippedCodeHits int64  `json:"skipped_code_hits"`
}

type DataMaskingValueStat struct {
	Category        string   `json:"category"`
	IsSevere        bool     `json:"is_severe"`
	ValueKey        string   `json:"value_key"`
	Preview         string   `json:"preview"`
	Placeholder     string   `json:"placeholder,omitempty"`
	LogCount        int64    `json:"log_count"`
	ReplacedHits    int64    `json:"replaced_hits"`
	DetectedHits    int64    `json:"detected_hits"`
	SkippedCodeHits int64    `json:"skipped_code_hits"`
	TokenCount      int      `json:"token_count"`
	TopTokens       []string `json:"top_tokens,omitempty"`
	FirstSeenAt     int64    `json:"first_seen_at"`
	LastSeenAt      int64    `json:"last_seen_at"`
}

type DataMaskingDictionaryStat struct {
	Source          string   `json:"source"`
	ValueKey        string   `json:"value_key"`
	Placeholder     string   `json:"placeholder"`
	Configured      bool     `json:"configured"`
	LogCount        int64    `json:"log_count"`
	ReplacedHits    int64    `json:"replaced_hits"`
	DetectedHits    int64    `json:"detected_hits"`
	SkippedCodeHits int64    `json:"skipped_code_hits"`
	TokenCount      int      `json:"token_count"`
	TopTokens       []string `json:"top_tokens,omitempty"`
	LastSeenAt      int64    `json:"last_seen_at,omitempty"`
}

type DataMaskingTokenStat struct {
	TokenId               int      `json:"token_id"`
	TokenName             string   `json:"token_name"`
	UserId                int      `json:"user_id"`
	Username              string   `json:"username"`
	HitLogCount           int64    `json:"hit_log_count"`
	DistinctSevereValues  int      `json:"distinct_severe_values"`
	DistinctPrivacyValues int      `json:"distinct_privacy_values"`
	TotalHits             int64    `json:"total_hits"`
	Categories            []string `json:"categories"`
	LastSeenAt            int64    `json:"last_seen_at"`
}

type DataMaskingDashboardResponse struct {
	Granularity     string                      `json:"granularity"`
	Summary         DataMaskingDashboardSummary `json:"summary"`
	Trend           []DataMaskingTrendPoint     `json:"trend"`
	Categories      []DataMaskingCategoryStat   `json:"categories"`
	Items           []DataMaskingValueStat      `json:"items"`
	DictionaryItems []DataMaskingDictionaryStat `json:"dictionary_items"`
	Tokens          []DataMaskingTokenStat      `json:"tokens"`
}

func applyDataMaskingStatFilters(tx *gorm.DB, q DataMaskingDashboardQuery) (*gorm.DB, error) {
	var err error
	if tx, err = applyExplicitLogTextFilter(tx, "username", q.Username); err != nil {
		return nil, err
	}
	if q.TokenId > 0 {
		tx = tx.Where("token_id = ?", q.TokenId)
	}
	if q.EmptyToken {
		tx = tx.Where("token_id = 0 AND token_name = ''")
	} else if q.TokenName != "" {
		tx = tx.Where("token_name = ?", q.TokenName)
	}
	if q.Group != "" {
		tx = applyLogGroupFilter(tx, "use_group", q.Group)
	}
	return tx, nil
}

type hourlyAggBucket struct {
	Timestamp           int64
	TotalRequests       int64
	ScannedRequests     int64
	HitRequests         int64
	ReplacedRequests    int64
	VerifiedRequests    int64
	SevereRequests      int64
	NovelSevereRequests int64
	IncompleteRequests  int64
	UnverifiedRequests  int64
}

func queryPartialWindowBucketsFromLogs(ctx context.Context, q DataMaskingDashboardQuery, startTs, endTs int64) ([]hourlyAggBucket, error) {
	if startTs > endTs {
		return nil, nil
	}
	groupCol := resolveLogGroupColumn(LOG_DB)
	selectCols := fmt.Sprintf("id, type, created_at, user_id, username, token_id, token_name, %s AS %s, model_name, data_masking_state", groupCol, groupCol)
	tx := LOG_DB.WithContext(ctx).Table("logs").
		Select(selectCols).
		Where("type = ? AND created_at >= ? AND created_at <= ?", LogTypeConsume, startTs, endTs)
	var err error
	if tx, err = applyExplicitLogTextFilter(tx, "username", q.Username); err != nil {
		return nil, err
	}
	if q.TokenId > 0 {
		tx = tx.Where("token_id = ?", q.TokenId)
	}
	if q.EmptyToken {
		tx = tx.Where("token_id = 0 AND token_name = ''")
	} else if q.TokenName != "" {
		tx = tx.Where("token_name = ?", q.TokenName)
	}
	if q.Group != "" {
		tx = applyLogGroupFilter(tx, groupCol, q.Group)
	}

	var metas []narrowIndexLogMeta
	if err := tx.Find(&metas).Error; err != nil {
		return nil, err
	}
	logs, err := hydrateLogsForIndexing(LOG_DB.WithContext(ctx), metas, false)
	if err != nil {
		return nil, err
	}
	byHour := make(map[int64]*hourlyAggBucket)
	for _, lg := range logs {
		h, _ := buildDataMaskingDeltaFromLog(lg)
		if h == nil {
			continue
		}
		b := byHour[h.HourTimestamp]
		if b == nil {
			b = &hourlyAggBucket{Timestamp: h.HourTimestamp}
			byHour[h.HourTimestamp] = b
		}
		b.TotalRequests += h.TotalRequests
		b.ScannedRequests += h.ScannedRequests
		b.HitRequests += h.HitRequests
		b.ReplacedRequests += h.ReplacedRequests
		b.VerifiedRequests += h.VerifiedRequests
		b.SevereRequests += h.SevereRequests
		b.NovelSevereRequests += h.NovelSevereRequests
		b.IncompleteRequests += h.IncompleteRequests
		b.UnverifiedRequests += h.UnverifiedRequests
	}
	out := make([]hourlyAggBucket, 0, len(byHour))
	for _, b := range byHour {
		out = append(out, *b)
	}
	slices.SortFunc(out, func(a, b hourlyAggBucket) int {
		if a.Timestamp < b.Timestamp {
			return -1
		}
		if a.Timestamp > b.Timestamp {
			return 1
		}
		return 0
	})
	return out, nil
}

// queryWindowHourlyBuckets combines pre-aggregated full interior hours from
// data_masking_hourly_stats with exact second-level partial boundary hours from
// logs so KPIs and item tables always cover the identical [StartTimestamp, EndTimestamp] window.
func queryWindowHourlyBuckets(ctx context.Context, q DataMaskingDashboardQuery) ([]hourlyAggBucket, error) {
	startHour := q.StartTimestamp - (q.StartTimestamp % 3600)
	endHour := q.EndTimestamp - (q.EndTimestamp % 3600)

	startAligned := q.StartTimestamp == startHour
	endAligned := q.EndTimestamp == endHour+3599

	// Single partial hour window (e.g. 10:15..10:20).
	if startHour == endHour && (!startAligned || !endAligned) {
		return queryPartialWindowBucketsFromLogs(ctx, q, q.StartTimestamp, q.EndTimestamp)
	}

	fullStart := startHour
	if !startAligned {
		fullStart = startHour + 3600
	}
	fullEnd := endHour
	if !endAligned {
		fullEnd = endHour - 3600
	}

	merged := make(map[int64]*hourlyAggBucket)
	addBuckets := func(rows []hourlyAggBucket) {
		for _, r := range rows {
			cur := merged[r.Timestamp]
			if cur == nil {
				cp := r
				merged[r.Timestamp] = &cp
				continue
			}
			cur.TotalRequests += r.TotalRequests
			cur.ScannedRequests += r.ScannedRequests
			cur.HitRequests += r.HitRequests
			cur.ReplacedRequests += r.ReplacedRequests
			cur.VerifiedRequests += r.VerifiedRequests
			cur.SevereRequests += r.SevereRequests
			cur.NovelSevereRequests += r.NovelSevereRequests
			cur.IncompleteRequests += r.IncompleteRequests
			cur.UnverifiedRequests += r.UnverifiedRequests
		}
	}

	if fullStart <= fullEnd {
		tx, err := applyDataMaskingStatFilters(LOG_DB.WithContext(ctx).Model(&DataMaskingHourlyStat{}), q)
		if err != nil {
			return nil, err
		}
		var fullRows []hourlyAggBucket
		if err := tx.
			Select(`hour_timestamp AS timestamp,
				COALESCE(SUM(total_requests), 0) AS total_requests,
				COALESCE(SUM(scanned_requests), 0) AS scanned_requests,
				COALESCE(SUM(hit_requests), 0) AS hit_requests,
				COALESCE(SUM(replaced_requests), 0) AS replaced_requests,
				COALESCE(SUM(verified_requests), 0) AS verified_requests,
				COALESCE(SUM(severe_requests), 0) AS severe_requests,
				COALESCE(SUM(novel_severe_requests), 0) AS novel_severe_requests,
				COALESCE(SUM(incomplete_requests), 0) AS incomplete_requests,
				COALESCE(SUM(unverified_requests), 0) AS unverified_requests`).
			Where("hour_timestamp >= ? AND hour_timestamp <= ?", fullStart, fullEnd).
			Group("hour_timestamp").
			Order("hour_timestamp ASC").
			Scan(&fullRows).Error; err != nil {
			return nil, err
		}
		addBuckets(fullRows)
	}

	if !startAligned {
		headEnd := min(q.EndTimestamp, startHour+3599)
		headRows, err := queryPartialWindowBucketsFromLogs(ctx, q, q.StartTimestamp, headEnd)
		if err != nil {
			return nil, err
		}
		addBuckets(headRows)
	}
	if !endAligned && endHour > startHour {
		tailStart := max(q.StartTimestamp, endHour)
		tailRows, err := queryPartialWindowBucketsFromLogs(ctx, q, tailStart, q.EndTimestamp)
		if err != nil {
			return nil, err
		}
		addBuckets(tailRows)
	}

	out := make([]hourlyAggBucket, 0, len(merged))
	for _, b := range merged {
		out = append(out, *b)
	}
	slices.SortFunc(out, func(a, b hourlyAggBucket) int {
		if a.Timestamp < b.Timestamp {
			return -1
		}
		if a.Timestamp > b.Timestamp {
			return 1
		}
		return 0
	})
	return out, nil
}

type dataMaskingTokenTopRow struct {
	TokenId     int
	TokenName   string
	UserId      int
	Username    string
	HitLogCount int64
	TotalHits   int64
	LastSeenAt  int64
}

func GetDataMaskingDashboard(ctx context.Context, q DataMaskingDashboardQuery) (*DataMaskingDashboardResponse, error) {
	if LOG_DB == nil || common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		return &DataMaskingDashboardResponse{
			Granularity:     "day",
			Trend:           []DataMaskingTrendPoint{},
			Categories:      []DataMaskingCategoryStat{},
			Items:           []DataMaskingValueStat{},
			DictionaryItems: []DataMaskingDictionaryStat{},
			Tokens:          []DataMaskingTokenStat{},
		}, nil
	}

	type catAggRow struct {
		Category        string
		DistinctValues  int
		HitLogCount     int64
		AnyLogCount     int64
		ReplacedHits    int64
		DetectedHits    int64
		SkippedCodeHits int64
	}
	type rawValueRow struct {
		Category        string
		ValueKey        string
		Preview         string
		Placeholder     string
		ActionLogCount  int64
		AnyLogCount     int64
		ReplacedHits    int64
		DetectedHits    int64
		SkippedCodeHits int64
		FirstSeenAt     int64
		LastSeenAt      int64
	}
	var (
		hourlyBuckets []hourlyAggBucket
		catRows       []catAggRow
		tokTopRows    []dataMaskingTokenTopRow
		errHourly     error
		errCats       error
		errTokTop     error
	)

	runHourly := func() {
		hourlyBuckets, errHourly = queryWindowHourlyBuckets(ctx, q)
	}

	runCats := func() {
		tx, err := applyDataMaskingStatFilters(LOG_DB.WithContext(ctx).Model(&DataMaskingLogItem{}), q)
		if err != nil {
			errCats = err
			return
		}
		errCats = tx.
			Select(`category,
				COUNT(DISTINCT CASE WHEN action <> 'skipped_code' THEN value_key END) AS distinct_values,
				COUNT(DISTINCT CASE WHEN action <> 'skipped_code' THEN log_id END) AS hit_log_count,
				COUNT(DISTINCT log_id) AS any_log_count,
				COALESCE(SUM(CASE WHEN action = 'replaced' THEN hit_count ELSE 0 END), 0) AS replaced_hits,
				COALESCE(SUM(CASE WHEN action = 'detected' THEN hit_count ELSE 0 END), 0) AS detected_hits,
				COALESCE(SUM(CASE WHEN action = 'skipped_code' THEN hit_count ELSE 0 END), 0) AS skipped_code_hits`).
			Where("created_at >= ? AND created_at <= ?", q.StartTimestamp, q.EndTimestamp).
			Group("category").
			Scan(&catRows).Error
	}

	runTokTop := func() {
		tx, err := applyDataMaskingStatFilters(LOG_DB.WithContext(ctx).Model(&DataMaskingLogItem{}), q)
		if err != nil {
			errTokTop = err
			return
		}
		errTokTop = tx.
			Select(`token_id,
				token_name,
				user_id,
				username,
				COUNT(DISTINCT log_id) AS hit_log_count,
				COALESCE(SUM(hit_count), 0) AS total_hits,
				MAX(created_at) AS last_seen_at`).
			Where("created_at >= ? AND created_at <= ? AND action <> 'skipped_code'", q.StartTimestamp, q.EndTimestamp).
			Group("token_id, token_name, user_id, username").
			Order("hit_log_count DESC, total_hits DESC, token_name ASC").
			Limit(dataMaskingMaxTokensReturned).
			Scan(&tokTopRows).Error
	}

	isSQLite := common.UsingLogDatabase(common.DatabaseTypeSQLite) || LOG_DB.Dialector.Name() == "sqlite"
	if isSQLite {
		runHourly()
		runCats()
		runTokTop()
	} else {
		var wg sync.WaitGroup
		wg.Go(runHourly)
		wg.Go(runCats)
		wg.Go(runTokTop)
		wg.Wait()
	}
	for _, qErr := range []error{errHourly, errCats, errTokTop} {
		if qErr != nil {
			return nil, qErr
		}
	}

	var summary DataMaskingDashboardSummary
	summary.BackfillInProgress = dataMaskingBackfillBusy.Load()
	if LOG_DB.Migrator().HasTable(&DataMaskingIndexState{}) {
		var idxState DataMaskingIndexState
		if err := LOG_DB.WithContext(ctx).First(&idxState, 1).Error; err == nil {
			summary.CoverageStartTimestamp = max(idxState.BackfillMinTs, idxState.CleanupCutoffTs)
			if idxState.Completed == 0 && idxState.BackfillCursorId > 0 {
				summary.BackfillInProgress = true
			}
		}
	}
	trendSource := make([]DataMaskingTrendPoint, 0, len(hourlyBuckets))
	for _, hb := range hourlyBuckets {
		summary.TotalRequests += hb.TotalRequests
		summary.ScannedRequests += hb.ScannedRequests
		summary.HitRequests += hb.HitRequests
		summary.ReplacedRequests += hb.ReplacedRequests
		summary.VerifiedRequests += hb.VerifiedRequests
		summary.SevereRequests += hb.SevereRequests
		summary.NovelSevereRequests += hb.NovelSevereRequests
		summary.IncompleteRequests += hb.IncompleteRequests
		summary.UnverifiedRequests += hb.UnverifiedRequests
		trendSource = append(trendSource, DataMaskingTrendPoint{
			Timestamp:           hb.Timestamp,
			TotalRequests:       hb.TotalRequests,
			ScannedRequests:     hb.ScannedRequests,
			HitRequests:         hb.HitRequests,
			ReplacedRequests:    hb.ReplacedRequests,
			SevereRequests:      hb.SevereRequests,
			NovelSevereRequests: hb.NovelSevereRequests,
		})
	}

	granularity := "day"
	if q.EndTimestamp-q.StartTimestamp <= 48*3600 {
		granularity = "hour"
	}
	trend := buildDataMaskingTrend(trendSource, q.StartTimestamp, q.EndTimestamp, granularity, q.TzOffsetMin)

	catStatMap := make(map[string]*DataMaskingCategoryStat, len(datamask.Categories()))
	for _, c := range datamask.Categories() {
		catStatMap[c] = &DataMaskingCategoryStat{
			Category: c,
			IsSevere: datamask.IsSevereCategory(c),
		}
	}

	activeCategories := make([]string, 0, len(catRows))
	for _, cr := range catRows {
		summary.TotalReplacedHits += cr.ReplacedHits
		summary.TotalDetectedHits += cr.DetectedHits
		summary.TotalSkippedCodeHits += cr.SkippedCodeHits

		logCnt := cr.HitLogCount
		if logCnt == 0 {
			logCnt = cr.AnyLogCount
		}
		cs := catStatMap[cr.Category]
		if cs == nil {
			cs = &DataMaskingCategoryStat{
				Category: cr.Category,
				IsSevere: datamask.IsSevereCategory(cr.Category),
			}
			catStatMap[cr.Category] = cs
		}
		cs.DistinctValues = cr.DistinctValues
		cs.LogCount = logCnt
		cs.ReplacedHits = cr.ReplacedHits
		cs.DetectedHits = cr.DetectedHits
		cs.SkippedCodeHits = cr.SkippedCodeHits

		if cs.IsSevere {
			summary.DistinctSevereValues += cr.DistinctValues
		} else {
			summary.DistinctPrivacyValues += cr.DistinctValues
		}
		summary.DistinctTotalValues += cr.DistinctValues

		if cr.DistinctValues > dataMaskingMaxItemsPerCategory {
			summary.ItemsTruncated = true
		}
		if cr.AnyLogCount > 0 {
			activeCategories = append(activeCategories, cr.Category)
		}
	}

	// Push Top-N per active category down to SQL (at most 300 rows per category).
	keywordPattern := ""
	if kw := strings.ToLower(strings.TrimSpace(q.Keyword)); kw != "" {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(kw)
		keywordPattern = "%" + escaped + "%"
	}

	queryTopCategoryValues := func(cat string) ([]rawValueRow, error) {
		tx, err := applyDataMaskingStatFilters(LOG_DB.WithContext(ctx).Model(&DataMaskingLogItem{}), q)
		if err != nil {
			return nil, err
		}
		tx = tx.Where("category = ? AND created_at >= ? AND created_at <= ?", cat, q.StartTimestamp, q.EndTimestamp)
		if keywordPattern != "" {
			tx = tx.Where("(LOWER(preview) LIKE ? OR LOWER(placeholder) LIKE ?)", keywordPattern, keywordPattern)
		}
		var rows []rawValueRow
		err = tx.
			Select(`category,
				value_key,
				MAX(preview) AS preview,
				MAX(placeholder) AS placeholder,
				COUNT(DISTINCT CASE WHEN action <> 'skipped_code' THEN log_id END) AS action_log_count,
				COUNT(DISTINCT log_id) AS any_log_count,
				COALESCE(SUM(CASE WHEN action = 'replaced' THEN hit_count ELSE 0 END), 0) AS replaced_hits,
				COALESCE(SUM(CASE WHEN action = 'detected' THEN hit_count ELSE 0 END), 0) AS detected_hits,
				COALESCE(SUM(CASE WHEN action = 'skipped_code' THEN hit_count ELSE 0 END), 0) AS skipped_code_hits,
				MIN(created_at) AS first_seen_at,
				MAX(created_at) AS last_seen_at`).
			Group("category, value_key").
			Order("action_log_count DESC, any_log_count DESC, replaced_hits DESC, value_key ASC").
			Limit(dataMaskingMaxItemsPerCategory).
			Scan(&rows).Error
		return rows, err
	}

	var rawValues []rawValueRow
	if isSQLite || len(activeCategories) <= 1 {
		for _, cat := range activeCategories {
			rows, err := queryTopCategoryValues(cat)
			if err != nil {
				return nil, err
			}
			rawValues = append(rawValues, rows...)
		}
	} else {
		perCatResults := make([][]rawValueRow, len(activeCategories))
		perCatErrs := make([]error, len(activeCategories))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 4)
		for idx, cat := range activeCategories {
			wg.Go(func() {
				sem <- struct{}{}
				defer func() { <-sem }()
				perCatResults[idx], perCatErrs[idx] = queryTopCategoryValues(cat)
			})
		}
		wg.Wait()
		for idx, err := range perCatErrs {
			if err != nil {
				return nil, err
			}
			rawValues = append(rawValues, perCatResults[idx]...)
		}
	}

	dictHitByKey := make(map[string]rawValueRow)
	for _, rv := range rawValues {
		if rv.Category == datamask.CategoryDictionary {
			dictHitByKey[rv.ValueKey] = rv
		}
	}

	// Ensure all configured dictionary entries have exact stats even if dictionary > 300 entries.
	hmacKey := DataMaskingHMACKey()
	configuredRaw := operation_setting.GetDataMaskingSetting().Dictionary
	seenDictKeys := make(map[string]struct{}, len(configuredRaw))
	var missingConfiguredKeys []string
	for _, entry := range configuredRaw {
		src, _, _ := datamask.ParseDictionaryEntry(entry)
		if src == "" {
			continue
		}
		vk := DataMaskingValueKey(datamask.CategoryDictionary, src)
		if _, dup := seenDictKeys[vk]; dup {
			continue
		}
		seenDictKeys[vk] = struct{}{}
		if _, loaded := dictHitByKey[vk]; !loaded {
			missingConfiguredKeys = append(missingConfiguredKeys, vk)
		}
	}
	if len(missingConfiguredKeys) > 0 {
		tx, err := applyDataMaskingStatFilters(LOG_DB.WithContext(ctx).Model(&DataMaskingLogItem{}), q)
		if err != nil {
			return nil, err
		}
		var extraDictRows []rawValueRow
		if err := tx.
			Select(`category,
				value_key,
				MAX(preview) AS preview,
				MAX(placeholder) AS placeholder,
				COUNT(DISTINCT CASE WHEN action <> 'skipped_code' THEN log_id END) AS action_log_count,
				COUNT(DISTINCT log_id) AS any_log_count,
				COALESCE(SUM(CASE WHEN action = 'replaced' THEN hit_count ELSE 0 END), 0) AS replaced_hits,
				COALESCE(SUM(CASE WHEN action = 'detected' THEN hit_count ELSE 0 END), 0) AS detected_hits,
				COALESCE(SUM(CASE WHEN action = 'skipped_code' THEN hit_count ELSE 0 END), 0) AS skipped_code_hits,
				MIN(created_at) AS first_seen_at,
				MAX(created_at) AS last_seen_at`).
			Where("category = ? AND value_key IN ? AND created_at >= ? AND created_at <= ?", datamask.CategoryDictionary, missingConfiguredKeys, q.StartTimestamp, q.EndTimestamp).
			Group("category, value_key").
			Scan(&extraDictRows).Error; err != nil {
			return nil, err
		}
		for _, er := range extraDictRows {
			dictHitByKey[er.ValueKey] = er
		}
	}

	// Build dictionary stats preserving 0-hit configured entries.
	seenDictBuild := make(map[string]struct{}, len(configuredRaw))
	dictStats := make([]DataMaskingDictionaryStat, 0, len(configuredRaw))
	for _, entry := range configuredRaw {
		src, customRepl, mapped := datamask.ParseDictionaryEntry(entry)
		if src == "" {
			continue
		}
		vk := DataMaskingValueKey(datamask.CategoryDictionary, src)
		if _, dup := seenDictBuild[vk]; dup {
			continue
		}
		seenDictBuild[vk] = struct{}{}
		summary.DictionaryConfiguredCount++

		ph := customRepl
		if !mapped || ph == "" {
			ph = datamask.FormatPlaceholder(datamask.PlaceholderEntity, hmacKey, src)
		}
		stat := DataMaskingDictionaryStat{
			Source:      src,
			ValueKey:    vk,
			Placeholder: ph,
			Configured:  true,
		}
		if hit, ok := dictHitByKey[vk]; ok {
			logCnt := hit.ActionLogCount
			if logCnt == 0 {
				logCnt = hit.AnyLogCount
			}
			stat.LogCount = logCnt
			stat.ReplacedHits = hit.ReplacedHits
			stat.DetectedHits = hit.DetectedHits
			stat.SkippedCodeHits = hit.SkippedCodeHits
			stat.LastSeenAt = hit.LastSeenAt
			if hit.Placeholder != "" {
				stat.Placeholder = hit.Placeholder
			}
			if hit.ReplacedHits > 0 || hit.DetectedHits > 0 {
				summary.DictionaryHitCount++
			}
		}
		dictStats = append(dictStats, stat)
	}
	for vk, hit := range dictHitByKey {
		if _, exists := seenDictBuild[vk]; exists {
			continue
		}
		logCnt := hit.ActionLogCount
		if logCnt == 0 {
			logCnt = hit.AnyLogCount
		}
		dictStats = append(dictStats, DataMaskingDictionaryStat{
			Source:          hit.Preview,
			ValueKey:        vk,
			Placeholder:     hit.Placeholder,
			Configured:      false,
			LogCount:        logCnt,
			ReplacedHits:    hit.ReplacedHits,
			DetectedHits:    hit.DetectedHits,
			SkippedCodeHits: hit.SkippedCodeHits,
			LastSeenAt:      hit.LastSeenAt,
		})
	}

	allValueItems := make([]DataMaskingValueStat, 0, len(rawValues))
	needValueKeys := make([]string, 0, len(rawValues)+len(dictStats))
	seenVK := make(map[string]struct{}, len(rawValues)+len(dictStats))
	for _, rv := range rawValues {
		logCnt := rv.ActionLogCount
		if logCnt == 0 {
			logCnt = rv.AnyLogCount
		}
		allValueItems = append(allValueItems, DataMaskingValueStat{
			Category:        rv.Category,
			IsSevere:        datamask.IsSevereCategory(rv.Category),
			ValueKey:        rv.ValueKey,
			Preview:         rv.Preview,
			Placeholder:     rv.Placeholder,
			LogCount:        logCnt,
			ReplacedHits:    rv.ReplacedHits,
			DetectedHits:    rv.DetectedHits,
			SkippedCodeHits: rv.SkippedCodeHits,
			FirstSeenAt:     rv.FirstSeenAt,
			LastSeenAt:      rv.LastSeenAt,
		})
		if _, ok := seenVK[rv.ValueKey]; !ok {
			seenVK[rv.ValueKey] = struct{}{}
			needValueKeys = append(needValueKeys, rv.ValueKey)
		}
	}
	for i := range dictStats {
		if dictStats[i].LogCount > 0 {
			if _, ok := seenVK[dictStats[i].ValueKey]; !ok {
				seenVK[dictStats[i].ValueKey] = struct{}{}
				needValueKeys = append(needValueKeys, dictStats[i].ValueKey)
			}
		}
	}

	// Targeted token attribution lookup ONLY for returned value_keys (uses idx_dm_item_key_ts).
	if len(needValueKeys) > 0 {
		tokCountMap, topTokMap, tokErr := fetchValueTokenStats(ctx, q, needValueKeys)
		if tokErr == nil {
			for i := range allValueItems {
				vk := allValueItems[i].ValueKey
				allValueItems[i].TokenCount = tokCountMap[vk]
				allValueItems[i].TopTokens = topTokMap[vk]
			}
			for i := range dictStats {
				vk := dictStats[i].ValueKey
				dictStats[i].TokenCount = tokCountMap[vk]
				dictStats[i].TopTokens = topTokMap[vk]
			}
		}
	}

	slices.SortFunc(allValueItems, func(a, b DataMaskingValueStat) int {
		if a.LogCount != b.LogCount {
			if a.LogCount > b.LogCount {
				return -1
			}
			return 1
		}
		aHits := a.ReplacedHits + a.DetectedHits + a.SkippedCodeHits
		bHits := b.ReplacedHits + b.DetectedHits + b.SkippedCodeHits
		if aHits != bHits {
			if aHits > bHits {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ValueKey, b.ValueKey)
	})

	slices.SortFunc(dictStats, func(a, b DataMaskingDictionaryStat) int {
		if a.LogCount != b.LogCount {
			if a.LogCount > b.LogCount {
				return -1
			}
			return 1
		}
		if a.ReplacedHits != b.ReplacedHits {
			if a.ReplacedHits > b.ReplacedHits {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Source, b.Source)
	})
	if dictCat := catStatMap[datamask.CategoryDictionary]; dictCat != nil {
		dictCat.ConfiguredCount = summary.DictionaryConfiguredCount
	}

	enabledCats := operation_setting.GetDataMaskingSetting().Categories
	if len(enabledCats) == 0 {
		enabledCats = datamask.DefaultReplaceCategories()
	}
	categories := make([]DataMaskingCategoryStat, 0, len(catStatMap))
	for _, c := range datamask.Categories() {
		if cs, ok := catStatMap[c]; ok {
			if cs.LogCount == 0 && cs.DistinctValues == 0 && !slices.Contains(enabledCats, c) {
				continue
			}
			categories = append(categories, *cs)
		}
	}
	slices.SortStableFunc(categories, func(a, b DataMaskingCategoryStat) int {
		if (a.LogCount > 0) != (b.LogCount > 0) {
			if a.LogCount > 0 {
				return -1
			}
			return 1
		}
		if a.LogCount != b.LogCount {
			if a.LogCount > b.LogCount {
				return -1
			}
			return 1
		}
		return 0
	})

	tokens, err := hydrateTokenCategoryBreakdown(ctx, q, tokTopRows)
	if err != nil {
		return nil, err
	}

	return &DataMaskingDashboardResponse{
		Granularity:     granularity,
		Summary:         summary,
		Trend:           trend,
		Categories:      categories,
		Items:           allValueItems,
		DictionaryItems: dictStats,
		Tokens:          tokens,
	}, nil
}

func fetchValueTokenStats(ctx context.Context, q DataMaskingDashboardQuery, keys []string) (map[string]int, map[string][]string, error) {
	countMap := make(map[string]int, len(keys))
	topMap := make(map[string][]string, len(keys))

	type principalKey struct {
		tokenId   int
		tokenName string
		userId    int
		username  string
	}
	type principalEntry struct {
		pk  principalKey
		cnt int64
	}
	grouped := make(map[string][]principalEntry, len(keys))

	const chunk = 500
	for start := 0; start < len(keys); start += chunk {
		end := min(len(keys), start+chunk)
		tx, err := applyDataMaskingStatFilters(LOG_DB.WithContext(ctx).Model(&DataMaskingLogItem{}), q)
		if err != nil {
			return nil, nil, err
		}
		var rows []struct {
			ValueKey  string
			TokenId   int
			TokenName string
			UserId    int
			Username  string
			ActionCnt int64
			AnyCnt    int64
		}
		if err := tx.
			Select(`value_key,
				token_id,
				token_name,
				user_id,
				username,
				COUNT(DISTINCT CASE WHEN action <> 'skipped_code' THEN log_id END) AS action_cnt,
				COUNT(DISTINCT log_id) AS any_cnt`).
			Where("value_key IN ? AND created_at >= ? AND created_at <= ?", keys[start:end], q.StartTimestamp, q.EndTimestamp).
			Group("value_key, token_id, token_name, user_id, username").
			Scan(&rows).Error; err != nil {
			return nil, nil, err
		}
		for _, r := range rows {
			cnt := r.ActionCnt
			if cnt == 0 {
				cnt = r.AnyCnt
			}
			if cnt <= 0 {
				continue
			}
			grouped[r.ValueKey] = append(grouped[r.ValueKey], principalEntry{
				pk: principalKey{
					tokenId:   r.TokenId,
					tokenName: strings.TrimSpace(r.TokenName),
					userId:    r.UserId,
					username:  strings.TrimSpace(r.Username),
				},
				cnt: cnt,
			})
		}
	}

	for vk, list := range grouped {
		countMap[vk] = len(list)
		nameFreq := make(map[string]int, len(list))
		for _, e := range list {
			if e.pk.tokenName != "" {
				nameFreq[e.pk.tokenName]++
			}
		}
		type renderedTok struct {
			label string
			cnt   int64
		}
		rendered := make([]renderedTok, 0, len(list))
		for _, e := range list {
			lbl := e.pk.tokenName
			if lbl == "" {
				lbl = e.pk.username
			} else if nameFreq[lbl] > 1 && e.pk.username != "" {
				lbl = fmt.Sprintf("%s (@%s)", lbl, e.pk.username)
			}
			if lbl == "" {
				lbl = fmt.Sprintf("uid:%d", e.pk.userId)
			}
			rendered = append(rendered, renderedTok{label: lbl, cnt: e.cnt})
		}
		slices.SortFunc(rendered, func(a, b renderedTok) int {
			if a.cnt != b.cnt {
				if a.cnt > b.cnt {
					return -1
				}
				return 1
			}
			return strings.Compare(a.label, b.label)
		})
		top := make([]string, 0, min(3, len(rendered)))
		for i := range min(3, len(rendered)) {
			top = append(top, rendered[i].label)
		}
		topMap[vk] = top
	}
	return countMap, topMap, nil
}

func hydrateTokenCategoryBreakdown(
	ctx context.Context,
	q DataMaskingDashboardQuery,
	topRows []dataMaskingTokenTopRow,
) ([]DataMaskingTokenStat, error) {
	if len(topRows) == 0 {
		return []DataMaskingTokenStat{}, nil
	}
	type tokPK struct {
		tokenId   int
		tokenName string
		userId    int
		username  string
	}
	byPK := make(map[tokPK]*DataMaskingTokenStat, len(topRows))
	ordered := make([]tokPK, 0, len(topRows))
	var tokenIDs []int
	hasZeroTokenID := false

	for _, r := range topRows {
		pk := tokPK{tokenId: r.TokenId, tokenName: r.TokenName, userId: r.UserId, username: r.Username}
		byPK[pk] = &DataMaskingTokenStat{
			TokenId:     r.TokenId,
			TokenName:   r.TokenName,
			UserId:      r.UserId,
			Username:    r.Username,
			HitLogCount: r.HitLogCount,
			TotalHits:   r.TotalHits,
			LastSeenAt:  r.LastSeenAt,
		}
		ordered = append(ordered, pk)
		if r.TokenId > 0 {
			tokenIDs = append(tokenIDs, r.TokenId)
		} else {
			hasZeroTokenID = true
		}
	}

	tx, err := applyDataMaskingStatFilters(LOG_DB.WithContext(ctx).Model(&DataMaskingLogItem{}), q)
	if err != nil {
		return nil, err
	}
	tx = tx.Where("created_at >= ? AND created_at <= ? AND action <> 'skipped_code'", q.StartTimestamp, q.EndTimestamp)
	if len(tokenIDs) > 0 && !hasZeroTokenID {
		tx = tx.Where("token_id IN ?", tokenIDs)
	} else if len(tokenIDs) > 0 && hasZeroTokenID {
		tx = tx.Where("(token_id IN ? OR token_id = 0)", tokenIDs)
	} else {
		tx = tx.Where("token_id = 0")
	}

	var catRows []struct {
		TokenId        int
		TokenName      string
		UserId         int
		Username       string
		Category       string
		DistinctValues int
	}
	if err := tx.
		Select(`token_id,
			token_name,
			user_id,
			username,
			category,
			COUNT(DISTINCT value_key) AS distinct_values`).
		Group("token_id, token_name, user_id, username, category").
		Scan(&catRows).Error; err != nil {
		return nil, err
	}

	for _, cr := range catRows {
		pk := tokPK{tokenId: cr.TokenId, tokenName: cr.TokenName, userId: cr.UserId, username: cr.Username}
		ts := byPK[pk]
		if ts == nil {
			continue
		}
		if datamask.IsSevereCategory(cr.Category) {
			ts.DistinctSevereValues += cr.DistinctValues
		} else {
			ts.DistinctPrivacyValues += cr.DistinctValues
		}
		ts.Categories = append(ts.Categories, cr.Category)
	}

	out := make([]DataMaskingTokenStat, 0, len(ordered))
	for _, pk := range ordered {
		ts := byPK[pk]
		slices.Sort(ts.Categories)
		out = append(out, *ts)
	}
	return out, nil
}

func buildDataMaskingTrend(hourly []DataMaskingTrendPoint, startTs, endTs int64, granularity string, tzOffsetMin *int) []DataMaskingTrendPoint {
	if endTs < startTs {
		return []DataMaskingTrendPoint{}
	}
	if granularity == "hour" {
		byHour := make(map[int64]DataMaskingTrendPoint, len(hourly))
		for _, h := range hourly {
			byHour[h.Timestamp] = h
		}
		first := startTs - (startTs % 3600)
		last := endTs - (endTs % 3600)
		out := make([]DataMaskingTrendPoint, 0, int((last-first)/3600)+1)
		for ts := first; ts <= last; ts += 3600 {
			if pt, ok := byHour[ts]; ok {
				out = append(out, pt)
			} else {
				out = append(out, DataMaskingTrendPoint{Timestamp: ts})
			}
		}
		return out
	}

	loc := time.Local
	if tzOffsetMin != nil && *tzOffsetMin >= -840 && *tzOffsetMin <= 840 {
		// JS Date.getTimezoneOffset() returns minutes WEST of UTC (e.g. -480 for UTC+8).
		loc = time.FixedZone("client", -(*tzOffsetMin)*60)
	}
	dayStart := func(ts int64) int64 {
		t := time.Unix(ts, 0).In(loc)
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc).Unix()
	}
	byDay := make(map[int64]*DataMaskingTrendPoint)
	for _, h := range hourly {
		ds := dayStart(h.Timestamp)
		pt := byDay[ds]
		if pt == nil {
			pt = &DataMaskingTrendPoint{Timestamp: ds}
			byDay[ds] = pt
		}
		pt.TotalRequests += h.TotalRequests
		pt.ScannedRequests += h.ScannedRequests
		pt.HitRequests += h.HitRequests
		pt.ReplacedRequests += h.ReplacedRequests
		pt.SevereRequests += h.SevereRequests
		pt.NovelSevereRequests += h.NovelSevereRequests
	}
	cur := time.Unix(dayStart(startTs), 0).In(loc)
	endDay := dayStart(endTs)
	var out []DataMaskingTrendPoint
	for cur.Unix() <= endDay {
		ds := cur.Unix()
		if pt, ok := byDay[ds]; ok {
			out = append(out, *pt)
		} else {
			out = append(out, DataMaskingTrendPoint{Timestamp: ds})
		}
		cur = cur.AddDate(0, 0, 1)
	}
	return out
}

type DataMaskingItemLogsQuery struct {
	DataMaskingDashboardQuery
	ValueKey       string
	Category       string
	Action         string
	IncludeSkipped bool
}

type DataMaskingMatchedLog struct {
	*Log
	MatchedCount int `json:"matched_count"`
}

func hydrateMatchedLogChannelNames(logs []*Log) {
	if len(logs) == 0 {
		return
	}
	channelIds := types.NewSet[int]()
	for _, lg := range logs {
		if lg != nil && lg.ChannelId != 0 {
			channelIds.Add(lg.ChannelId)
		}
	}
	if channelIds.Len() == 0 {
		return
	}
	channelMap := make(map[int]string, channelIds.Len())
	if common.MemoryCacheEnabled {
		for _, cid := range channelIds.Items() {
			if ch, err := CacheGetChannel(cid); err == nil && ch != nil {
				channelMap[cid] = ch.Name
			}
		}
	} else if DB != nil && DB.Migrator().HasTable(&Channel{}) {
		var channels []struct {
			Id   int    `gorm:"column:id"`
			Name string `gorm:"column:name"`
		}
		if err := DB.Table("channels").Select("id, name").Where("id IN ?", channelIds.Items()).Find(&channels).Error; err == nil {
			for _, ch := range channels {
				channelMap[ch.Id] = ch.Name
			}
		}
	}
	for _, lg := range logs {
		if lg != nil && lg.ChannelId != 0 {
			lg.ChannelName = channelMap[lg.ChannelId]
		}
	}
}

// GetDataMaskingMatchedLogs returns paginated Log records matching a specific
// value_key, category, or token_id/token_name using the narrow index table.
func GetDataMaskingMatchedLogs(ctx context.Context, q DataMaskingItemLogsQuery, offset, limit int) ([]DataMaskingMatchedLog, int64, error) {
	if LOG_DB == nil || common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		return []DataMaskingMatchedLog{}, 0, nil
	}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	buildBase := func() (*gorm.DB, error) {
		tx, err := applyDataMaskingStatFilters(LOG_DB.WithContext(ctx).Model(&DataMaskingLogItem{}), q.DataMaskingDashboardQuery)
		if err != nil {
			return nil, err
		}
		tx = tx.Where("created_at >= ? AND created_at <= ?", q.StartTimestamp, q.EndTimestamp)
		if q.ValueKey != "" {
			tx = tx.Where("value_key = ?", q.ValueKey)
		}
		if q.Category != "" {
			tx = tx.Where("category = ?", q.Category)
		}
		if q.Action != "" {
			tx = tx.Where("action = ?", q.Action)
		} else if !q.IncludeSkipped {
			tx = tx.Where("action <> 'skipped_code'")
		}
		return tx, nil
	}

	countTx, err := buildBase()
	if err != nil {
		return nil, 0, err
	}
	var total int64
	if err := countTx.Distinct("log_id").Count(&total).Error; err != nil {
		return nil, 0, err
	}
	if total == 0 || int64(offset) >= total {
		return []DataMaskingMatchedLog{}, total, nil
	}

	pageTx, err := buildBase()
	if err != nil {
		return nil, 0, err
	}
	var pageHits []struct {
		LogId        int
		MatchedCount int
		MaxCreatedAt int64
	}
	if err := pageTx.
		Select("log_id, COALESCE(SUM(hit_count), 0) AS matched_count, MAX(created_at) AS max_created_at").
		Group("log_id").
		Order("MAX(created_at) DESC, log_id DESC").
		Offset(offset).
		Limit(limit).
		Scan(&pageHits).Error; err != nil {
		return nil, 0, err
	}
	if len(pageHits) == 0 {
		return []DataMaskingMatchedLog{}, total, nil
	}

	logIDs := make([]int, 0, len(pageHits))
	for _, ph := range pageHits {
		logIDs = append(logIDs, ph.LogId)
	}
	var logs []*Log
	if err := LOG_DB.WithContext(ctx).Where("id IN ?", logIDs).Find(&logs).Error; err != nil {
		return nil, 0, err
	}
	hydrateMatchedLogChannelNames(logs)

	logByID := make(map[int]*Log, len(logs))
	for _, lg := range logs {
		logByID[lg.Id] = lg
	}

	out := make([]DataMaskingMatchedLog, 0, len(pageHits))
	for _, ph := range pageHits {
		if lg, ok := logByID[ph.LogId]; ok {
			out = append(out, DataMaskingMatchedLog{
				Log:          lg,
				MatchedCount: ph.MatchedCount,
			})
		}
	}
	return out, total, nil
}
