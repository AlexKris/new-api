package model

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/dto"
	kitdto "github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/clickhouse"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestGetManagedGroupTokenUsageUsesOnlyAuthorizedTokenRecords(t *testing.T) {
	truncateTables(t)
	active := Token{UserId: 1, Name: "active-person", Key: "usage-active-key", Status: common.TokenStatusEnabled}
	deleted := Token{UserId: 1, Name: "former-person", Key: "usage-deleted-key", Status: common.TokenStatusEnabled}
	require.NoError(t, DB.Create(&active).Error)
	require.NoError(t, DB.Create(&deleted).Error)
	require.NoError(t, DB.Delete(&deleted).Error)

	rows := []QuotaData{
		{CreatedAt: 120, UseGroup: "project", TokenID: active.Id, Count: 2, TokenUsed: 20, Quota: 200},
		{CreatedAt: 130, UseGroup: "project", TokenID: active.Id, Count: 1, TokenUsed: 10, Quota: 100},
		{CreatedAt: 140, UseGroup: "project", TokenID: deleted.Id, Count: 1, TokenUsed: 7, Quota: 70},
		{CreatedAt: 150, UseGroup: "project", TokenID: 99999, Count: 1, TokenUsed: 5, Quota: 50},
		{CreatedAt: 150, UseGroup: "other", TokenID: active.Id, Count: 9, TokenUsed: 90, Quota: 900},
		{CreatedAt: 150, UseGroup: "", TokenID: active.Id, Count: 9, TokenUsed: 90, Quota: 900},
		{CreatedAt: 150, UseGroup: "project", TokenID: 0, Count: 9, TokenUsed: 90, Quota: 900},
		{CreatedAt: 99, UseGroup: "project", TokenID: active.Id, Count: 9, TokenUsed: 90, Quota: 900},
		{CreatedAt: 201, UseGroup: "project", TokenID: active.Id, Count: 9, TokenUsed: 90, Quota: 900},
	}
	require.NoError(t, DB.Create(&rows).Error)

	usage, err := GetManagedGroupTokenUsage([]string{"project"}, 100, 200, ManagedGroupUsageFilter{})
	require.NoError(t, err)
	assert.Equal(t, []string{"project"}, usage.Groups)
	assert.EqualValues(t, 5, usage.Summary.RequestCount)
	assert.EqualValues(t, 42, usage.Summary.TokenUsed)
	assert.EqualValues(t, 420, usage.Summary.Quota)
	require.Len(t, usage.Items, 3)

	assert.Equal(t, active.Id, usage.Items[0].TokenID)
	assert.Equal(t, "active-person", usage.Items[0].TokenName)
	assert.EqualValues(t, 3, usage.Items[0].RequestCount)
	assert.EqualValues(t, 30, usage.Items[0].TokenUsed)
	assert.EqualValues(t, 300, usage.Items[0].Quota)
	assert.Equal(t, deleted.Id, usage.Items[1].TokenID)
	assert.Equal(t, "former-person", usage.Items[1].TokenName)
	assert.Equal(t, 99999, usage.Items[2].TokenID)
	assert.Equal(t, "#99999", usage.Items[2].TokenName)
}

func TestGetManagedGroupTokenUsageEmptyScopeFailsClosed(t *testing.T) {
	truncateTables(t)
	require.NoError(t, DB.Create(&QuotaData{
		CreatedAt: 150, UseGroup: "project", TokenID: 1, Count: 1, TokenUsed: 10, Quota: 100,
	}).Error)

	usage, err := GetManagedGroupTokenUsage(nil, 100, 200, ManagedGroupUsageFilter{})
	require.NoError(t, err)
	assert.Empty(t, usage.Groups)
	assert.Empty(t, usage.Items)
	assert.Zero(t, usage.Summary.RequestCount)
}

func TestGetManagedGroupTokenUsageSplitsModelsWithoutChangingTotals(t *testing.T) {
	truncateTables(t)
	token := Token{UserId: 1, Name: "model-person", Key: "model-usage-key", Status: common.TokenStatusEnabled}
	require.NoError(t, DB.Create(&token).Error)
	require.NoError(t, DB.Create(&[]QuotaData{
		{CreatedAt: 150, UseGroup: "project", TokenID: token.Id, ModelName: "model-a", Count: 2, TokenUsed: 20, Quota: 200},
		{CreatedAt: 160, UseGroup: "project", TokenID: token.Id, ModelName: "model-b", Count: 3, TokenUsed: 30, Quota: 300},
		{CreatedAt: 170, UseGroup: "project", TokenID: token.Id, ModelName: "", Count: 1, TokenUsed: 5, Quota: 50},
	}).Error)

	usage, err := GetManagedGroupTokenUsage([]string{"project"}, 100, 200, ManagedGroupUsageFilter{})
	require.NoError(t, err)
	require.Len(t, usage.Items, 3)
	assert.EqualValues(t, 6, usage.Summary.RequestCount)
	assert.EqualValues(t, 55, usage.Summary.TokenUsed)
	assert.EqualValues(t, 550, usage.Summary.Quota)
	assert.Equal(t, []string{"model-b", "model-a", ""}, []string{
		usage.Items[0].ModelName,
		usage.Items[1].ModelName,
		usage.Items[2].ModelName,
	})

	filtered, err := GetManagedGroupTokenUsage([]string{"project"}, 100, 200, ManagedGroupUsageFilter{
		TokenID:      token.Id,
		ModelName:    "model-a",
		HasModelName: true,
	})
	require.NoError(t, err)
	require.Len(t, filtered.Items, 1)
	assert.Equal(t, "model-a", filtered.Items[0].ModelName)
	assert.EqualValues(t, 2, filtered.Summary.RequestCount)
}

func TestGetManagedGroupTokenUsageRejectsMoreThanFiveThousandCombinations(t *testing.T) {
	const maxResults = 5000
	truncateTables(t)
	token := Token{UserId: 1, Name: "limit-person", Key: "model-usage-limit-key", Status: common.TokenStatusEnabled}
	require.NoError(t, DB.Create(&token).Error)
	rows := make([]QuotaData, 0, maxResults+1)
	for index := 0; index < maxResults+1; index++ {
		rows = append(rows, QuotaData{
			CreatedAt: 150,
			UseGroup:  "project",
			TokenID:   token.Id,
			ModelName: fmt.Sprintf("model-%04d", index),
			Count:     1,
			TokenUsed: 1,
			Quota:     1,
		})
	}
	require.NoError(t, DB.CreateInBatches(rows[:maxResults], 500).Error)

	usage, err := GetManagedGroupTokenUsage([]string{"project"}, 100, 200, ManagedGroupUsageFilter{})
	require.NoError(t, err)
	require.Len(t, usage.Items, maxResults)
	assert.EqualValues(t, maxResults, usage.Summary.RequestCount)

	require.NoError(t, DB.Create(&rows[maxResults]).Error)
	usage, err = GetManagedGroupTokenUsage([]string{"project"}, 100, 200, ManagedGroupUsageFilter{})
	assert.ErrorIs(t, err, ErrManagedGroupUsageResultTooLarge)
	assert.Nil(t, usage)
}

func TestSaveQuotaDataCacheIdempotentFlushAndRetryFaultInjection(t *testing.T) {
	truncateTables(t)
	require.NoError(t, DB.AutoMigrate(&Option{}))
	require.NoError(t, DB.Where(&Option{Key: quotaDataBreakdownStartedAtKey}).Delete(&Option{}).Error)
	resetQuotaDataFlushStateForTest()
	prevNow := quotaDataNowFunc
	prevBefore := quotaDataFlushBeforeTxHook
	prevAfter := quotaDataFlushAfterCommitHook
	fixedNow := int64(1760000000)
	quotaDataNowFunc = func() int64 { return fixedNow }
	t.Cleanup(func() {
		quotaDataNowFunc = prevNow
		quotaDataFlushBeforeTxHook = prevBefore
		quotaDataFlushAfterCommitHook = prevAfter
		resetQuotaDataFlushStateForTest()
	})

	// 1. Write-once breakdown_collection_started_at never drifts on restart.
	require.NoError(t, EnsureQuotaBreakdownCollectionStartedAt(1759990000))
	require.NoError(t, EnsureQuotaBreakdownCollectionStartedAt(1760009999))
	started := GetQuotaBreakdownCollectionStartedAt()
	require.NotNil(t, started)
	assert.EqualValues(t, 1759990000, *started)

	// 2. Partial failure: 3 buckets in one batch, bucket 2 fails before commit.
	// Buckets 1 and 3 commit once; last_successful_flush_at does NOT advance.
	hourTs := int64(1759996800)
	for _, m := range []string{"m1", "m2", "m3"} {
		LogQuotaData(QuotaDataLogParams{
			UserID: 1, Username: "u1", ModelName: m, Quota: 100, CreatedAt: hourTs,
			TokenUsed: 30, PromptTokens: 20, CompletionTokens: 10,
			CacheReadTokens: 5, CacheCreationTokens: 2, UseGroup: "project", TokenID: 11,
		})
	}
	failM2Once := true
	quotaDataFlushBeforeTxHook = func(entry quotaDataFlushEntry) error {
		if entry.Data.ModelName == "m2" && failM2Once {
			failM2Once = false
			return errors.New("injected transient DB error on m2")
		}
		return nil
	}
	SaveQuotaDataCache()
	assert.Nil(t, GetLastSuccessfulQuotaFlushAt(), "partial batch failure must NOT advance last_successful_flush_at")

	// Retry flushes ONLY m2; all 3 buckets end up counted exactly once and watermark advances.
	SaveQuotaDataCache()
	flushed := GetLastSuccessfulQuotaFlushAt()
	require.NotNil(t, flushed)
	assert.EqualValues(t, fixedNow, *flushed)
	for _, m := range []string{"m1", "m2", "m3"} {
		var row QuotaData
		require.NoError(t, DB.Where("model_name = ?", m).First(&row).Error)
		assert.Equal(t, 1, row.Count, m)
		assert.Equal(t, 100, row.Quota, m)
		assert.EqualValues(t, 20, row.PromptTokens, m)
		assert.EqualValues(t, 10, row.CompletionTokens, m)
		assert.EqualValues(t, 1, row.BreakdownTrackedCount, m)
	}

	// 3. Post-commit timeout simulation: DB committed the bucket + dedup key,
	// then client received timeout error -> retry same batch_id produces ZERO double-counting!
	quotaDataFlushBeforeTxHook = nil
	timeoutOnce := true
	quotaDataFlushAfterCommitHook = func(entry quotaDataFlushEntry) error {
		if entry.Data.ModelName == "m1" && timeoutOnce {
			timeoutOnce = false
			return errors.New("injected post-commit network timeout")
		}
		return nil
	}
	fixedNow += 60
	LogQuotaData(QuotaDataLogParams{
		UserID: 1, Username: "u1", ModelName: "m1", Quota: 50, CreatedAt: hourTs,
		TokenUsed: 15, PromptTokens: 10, CompletionTokens: 5,
		UseGroup: "project", TokenID: 11,
	})
	SaveQuotaDataCache()
	// Flush failed from caller's perspective -> m1 entry stays queued with same dedup key, watermark unchanged.
	assert.EqualValues(t, fixedNow-60, *GetLastSuccessfulQuotaFlushAt())

	// Retry the queued entry: dedup key conflict skips increment -> exact count=2, quota=150 (ZERO double-count).
	SaveQuotaDataCache()
	assert.EqualValues(t, fixedNow, *GetLastSuccessfulQuotaFlushAt())
	var m1 QuotaData
	require.NoError(t, DB.Where("model_name = ?", "m1").First(&m1).Error)
	assert.Equal(t, 2, m1.Count)
	assert.Equal(t, 150, m1.Quota)
	assert.EqualValues(t, 30, m1.PromptTokens)
	assert.EqualValues(t, 15, m1.CompletionTokens)
	assert.EqualValues(t, 2, m1.BreakdownTrackedCount)
}

func TestManagedGroupUsageTruthTableDailyBeijingAndZeroLogsScan(t *testing.T) {
	truncateTables(t)
	require.NoError(t, DB.AutoMigrate(&Option{}))
	require.NoError(t, DB.Where(&Option{Key: quotaDataBreakdownStartedAtKey}).Delete(&Option{}).Error)
	resetQuotaDataFlushStateForTest()
	prevNow := quotaDataNowFunc
	// Fixed "now" = 2026-12-08 10:30:00+08:00 (current hour start = 10:00:00+08:00).
	nowBeijing := time.Date(2026, 12, 8, 10, 30, 0, 0, beijingLocation)
	quotaDataNowFunc = func() int64 { return nowBeijing.Unix() }
	t.Cleanup(func() {
		quotaDataNowFunc = prevNow
		resetQuotaDataFlushStateForTest()
	})
	require.NoError(t, EnsureQuotaBreakdownCollectionStartedAt(nowBeijing.Add(-48*time.Hour).Unix()))
	lastSuccessfulQuotaFlushAt.Store(nowBeijing.Unix())

	tok := Token{UserId: 1, Name: "truth-tok", Key: "truth-tok-key", Status: common.TokenStatusEnabled}
	require.NoError(t, DB.Create(&tok).Error)

	// Guard: assert ZERO queries touch `logs` table during usage aggregation.
	logsQueried := false
	cbName := "test:assert_zero_logs_scan"
	require.NoError(t, DB.Callback().Query().Before("gorm:query").Register(cbName, func(tx *gorm.DB) {
		if tx.Statement != nil && tx.Statement.Table == "logs" {
			logsQueried = true
		}
	}))
	t.Cleanup(func() { _ = DB.Callback().Query().Remove(cbName) })

	// 1. Pure-legacy bucket (tracked=0, count=5) -> none / unknown / null
	hLegacy := time.Date(2026, 12, 6, 14, 0, 0, 0, beijingLocation).Unix()
	// 2. Mixed-write bucket (tracked=2, count=5) -> partial / partial / null
	hMixed := time.Date(2026, 12, 7, 14, 0, 0, 0, beijingLocation).Unix()
	// 3. Completed pure-new historical buckets straddling Beijing midnight (23:00 Dec 7 vs 00:00 Dec 8)
	hDec7Late := time.Date(2026, 12, 7, 23, 0, 0, 0, beijingLocation).Unix()
	hDec8Early := time.Date(2026, 12, 8, 0, 0, 0, 0, beijingLocation).Unix()
	// 4. Current in-flight hour (10:00 Dec 8) -> partial / partial / null
	hInFlight := time.Date(2026, 12, 8, 10, 0, 0, 0, beijingLocation).Unix()

	require.NoError(t, DB.Create(&[]QuotaData{
		{CreatedAt: hLegacy, UseGroup: "project", TokenID: tok.Id, ModelName: "m-legacy", Count: 5, TokenUsed: 500, Quota: 5000, BreakdownTrackedCount: 0},
		{CreatedAt: hMixed, UseGroup: "project", TokenID: tok.Id, ModelName: "m-mixed", Count: 5, TokenUsed: 500, Quota: 5000, PromptTokens: 120, CompletionTokens: 80, BreakdownTrackedCount: 2},
		{CreatedAt: hDec7Late, UseGroup: "project", TokenID: tok.Id, ModelName: "m-new", Count: 2, TokenUsed: 300, Quota: 3000, PromptTokens: 200, CompletionTokens: 100, BreakdownTrackedCount: 2, CacheReadTokens: 40, CacheCreationTokens: 10},
		{CreatedAt: hDec8Early, UseGroup: "project", TokenID: tok.Id, ModelName: "m-new", Count: 3, TokenUsed: 450, Quota: 4500, PromptTokens: 300, CompletionTokens: 150, BreakdownTrackedCount: 3, CacheReadTokens: 60, CacheCreationTokens: 20},
		{CreatedAt: hInFlight, UseGroup: "project", TokenID: tok.Id, ModelName: "m-inflight", Count: 1, TokenUsed: 100, Quota: 1000, PromptTokens: 60, CompletionTokens: 40, BreakdownTrackedCount: 1},
	}).Error)

	startTs := time.Date(2026, 12, 6, 0, 0, 0, 0, beijingLocation).Unix()
	endTs := time.Date(2026, 12, 8, 23, 59, 59, 0, beijingLocation).Unix()
	usage, err := GetManagedGroupTokenUsage([]string{"project"}, startTs, endTs, ManagedGroupUsageFilter{Granularity: dto.ManagedGroupGranularityDaily})
	require.NoError(t, err)
	assert.False(t, logsQueried, "managed group usage MUST NEVER query the logs table")

	// Watermarks & basis
	assert.Equal(t, dto.ManagedGroupUsageTimezone, usage.Timezone)
	assert.Equal(t, dto.ManagedGroupUsageAccountingBasis, usage.QuotaAccountingBasis)
	assert.Equal(t, dto.ManagedGroupUsageFlushNote, usage.Watermarks.FlushNote)
	assert.Nil(t, usage.Watermarks.VerifiedCompleteCutoffAt, "v1 verified_complete_cutoff_at MUST always be nil")
	require.NotNil(t, usage.Watermarks.BreakdownCollectionStartedAt)
	require.NotNil(t, usage.Watermarks.LastSuccessfulFlushAt)

	byModel := map[string]dto.ManagedGroupTokenUsageItem{}
	for _, it := range usage.Items {
		byModel[it.ModelName] = it
		assert.NotEqual(t, "verified", it.BreakdownCoverage)
		assert.NotEqual(t, "complete", it.CompletenessStatus)
		assert.Equal(t, it.RequestCount, it.ConsumeRecordCount)
		assert.Equal(t, it.Quota, it.ConsumeQuota)
	}
	assert.Equal(t, dto.BreakdownCoverageNone, byModel["m-legacy"].BreakdownCoverage)
	assert.Equal(t, dto.CompletenessStatusUnknown, byModel["m-legacy"].CompletenessStatus)
	assert.Nil(t, byModel["m-legacy"].PromptTokens)
	assert.Nil(t, byModel["m-legacy"].CompletionTokens)

	assert.Equal(t, dto.BreakdownCoveragePartial, byModel["m-mixed"].BreakdownCoverage)
	assert.Equal(t, dto.CompletenessStatusPartial, byModel["m-mixed"].CompletenessStatus)
	assert.Nil(t, byModel["m-mixed"].PromptTokens)
	assert.Nil(t, byModel["m-mixed"].CompletionTokens)

	assert.Equal(t, dto.BreakdownCoveragePartial, byModel["m-inflight"].BreakdownCoverage)
	assert.Equal(t, dto.CompletenessStatusPartial, byModel["m-inflight"].CompletenessStatus)
	assert.Nil(t, byModel["m-inflight"].PromptTokens)
	assert.Nil(t, byModel["m-inflight"].CompletionTokens)

	assert.Equal(t, dto.BreakdownCoverageUnverified, byModel["m-new"].BreakdownCoverage)
	assert.Equal(t, dto.CompletenessStatusUnknown, byModel["m-new"].CompletenessStatus)
	require.NotNil(t, byModel["m-new"].PromptTokens)
	require.NotNil(t, byModel["m-new"].CompletionTokens)
	assert.EqualValues(t, 500, *byModel["m-new"].PromptTokens)
	assert.EqualValues(t, 250, *byModel["m-new"].CompletionTokens)
	assert.EqualValues(t, 100, byModel["m-new"].CacheReadTokens)
	assert.EqualValues(t, 30, byModel["m-new"].CacheCreationTokens)

	// Verify Beijing midnight split on m-new: 2026-12-07 (23:00+08) vs 2026-12-08 (00:00+08).
	mNewByDate := map[string]dto.ManagedGroupDailyTokenUsageItem{}
	for _, di := range usage.DailyItems {
		if di.ModelName == "m-new" {
			mNewByDate[di.Date] = di
		}
	}
	require.Contains(t, mNewByDate, "2026-12-07")
	require.Contains(t, mNewByDate, "2026-12-08")
	assert.EqualValues(t, 2, mNewByDate["2026-12-07"].ConsumeRecordCount)
	assert.False(t, mNewByDate["2026-12-07"].IsPartialDay)
	assert.EqualValues(t, 3, mNewByDate["2026-12-08"].ConsumeRecordCount)
	assert.True(t, mNewByDate["2026-12-08"].IsPartialDay, "today includes uncompleted hours")

	// Empty window -> unknown / unknown / null (never fake 0!).
	emptyUsage, err := GetManagedGroupTokenUsage([]string{"project"}, 1000, 2000, ManagedGroupUsageFilter{Granularity: dto.ManagedGroupGranularityDaily})
	require.NoError(t, err)
	assert.Empty(t, emptyUsage.Items)
	assert.Empty(t, emptyUsage.DailyItems)
	assert.Equal(t, dto.BreakdownCoverageUnknown, emptyUsage.Summary.BreakdownCoverage)
	assert.Equal(t, dto.CompletenessStatusUnknown, emptyUsage.Summary.CompletenessStatus)
	assert.Nil(t, emptyUsage.Summary.PromptTokens)
	assert.Nil(t, emptyUsage.Summary.CompletionTokens)
}

func TestQuotaFlushBackpressureExactOnceAcrossCapacityBound(t *testing.T) {
	truncateTables(t)
	resetQuotaDataFlushStateForTest()
	t.Cleanup(resetQuotaDataFlushStateForTest)

	prevCap := maxPendingQuotaFlushEntries
	prevBefore := quotaDataFlushBeforeTxHook
	prevNow := quotaDataNowFunc
	maxPendingQuotaFlushEntries = 3
	t.Cleanup(func() {
		maxPendingQuotaFlushEntries = prevCap
		quotaDataFlushBeforeTxHook = prevBefore
		quotaDataNowFunc = prevNow
	})

	clock := int64(1700000000)
	quotaDataNowFunc = func() int64 { return clock }

	// Seed 10 distinct hourly buckets (> 3x pending queue cap=3) during sustained DB write failures.
	quotaDataFlushBeforeTxHook = func(_ quotaDataFlushEntry) error {
		return errors.New("simulated sustained db outage")
	}
	for i := range 10 {
		LogQuotaData(QuotaDataLogParams{
			UserID:           100 + i,
			Username:         fmt.Sprintf("user-%d", i),
			ModelName:        fmt.Sprintf("model-%d", i),
			Quota:            100,
			CreatedAt:        1700000000,
			TokenUsed:        50,
			PromptTokens:     30,
			CompletionTokens: 20,
			UseGroup:         "g-backpressure",
			TokenID:          200 + i,
			ChannelID:        1,
			NodeName:         "node-a",
		})
	}

	// Run 4 failing flush ticks while also ingesting additional synthetic deltas during the outage.
	for tick := range 4 {
		clock += 60
		SaveQuotaDataCache()
		assert.Nil(t, GetLastSuccessfulQuotaFlushAt(), "failed flush tick %d must NOT advance last_successful_flush_at", tick)
		pendingQuotaFlushLock.Lock()
		pendingLen := len(pendingQuotaFlushEntries)
		pendingQuotaFlushLock.Unlock()
		assert.LessOrEqual(t, pendingLen, 3, "pending retry queue must stay bounded by capacity")

		// Add another consume delta for bucket 0 during outage (must coalesce in CacheQuotaData, never lost!).
		LogQuotaData(QuotaDataLogParams{
			UserID:           100,
			Username:         "user-0",
			ModelName:        "model-0",
			Quota:            25,
			CreatedAt:        1700000000,
			TokenUsed:        15,
			PromptTokens:     10,
			CompletionTokens: 5,
			UseGroup:         "g-backpressure",
			TokenID:          200,
			ChannelID:        1,
			NodeName:         "node-a",
		})
	}

	// Restore DB availability and flush once -> EVERY delta must land EXACTLY ONCE.
	quotaDataFlushBeforeTxHook = nil
	clock += 60
	SaveQuotaDataCache()

	require.NotNil(t, GetLastSuccessfulQuotaFlushAt())
	assert.Equal(t, clock, *GetLastSuccessfulQuotaFlushAt())

	pendingQuotaFlushLock.Lock()
	assert.Empty(t, pendingQuotaFlushEntries)
	pendingQuotaFlushLock.Unlock()
	CacheQuotaDataLock.Lock()
	assert.Empty(t, CacheQuotaData)
	CacheQuotaDataLock.Unlock()

	var rows []QuotaData
	require.NoError(t, DB.Where("use_group = ?", "g-backpressure").Find(&rows).Error)
	require.Len(t, rows, 10, "all 10 buckets must survive outage without any drops")

	totalCount, totalQuota, totalTokens := 0, 0, 0
	var totalPrompt, totalCompletion int64
	for _, r := range rows {
		totalCount += r.Count
		totalQuota += r.Quota
		totalTokens += r.TokenUsed
		totalPrompt += r.PromptTokens
		totalCompletion += r.CompletionTokens
	}
	// 10 initial deltas + 4 outage deltas on bucket 0 = 14 exact deltas.
	assert.Equal(t, 14, totalCount)
	assert.Equal(t, 10*100+4*25, totalQuota)
	assert.Equal(t, 10*50+4*15, totalTokens)
	assert.EqualValues(t, 10*30+4*10, totalPrompt)
	assert.EqualValues(t, 10*20+4*5, totalCompletion)

	// R2-10a: Single persistently failing bucket MUST NOT starve subsequent healthy buckets,
	// while last_successful_flush_at does NOT advance during partial-failure cycles.
	prevWatermark := *GetLastSuccessfulQuotaFlushAt()
	quotaDataFlushBeforeTxHook = func(entry quotaDataFlushEntry) error {
		if entry.Data != nil && entry.Data.ModelName == "model-poison" {
			return errors.New("persistent poison bucket failure")
		}
		return nil
	}
	LogQuotaData(QuotaDataLogParams{
		UserID: 301, Username: "u-poison", ModelName: "model-poison",
		Quota: 77, CreatedAt: 1700003600, TokenUsed: 11, PromptTokens: 6, CompletionTokens: 5,
		UseGroup: "g-isolate", TokenID: 301, ChannelID: 1, NodeName: "node-a",
	})
	LogQuotaData(QuotaDataLogParams{
		UserID: 302, Username: "u-healthy", ModelName: "model-healthy-1",
		Quota: 88, CreatedAt: 1700003600, TokenUsed: 22, PromptTokens: 12, CompletionTokens: 10,
		UseGroup: "g-isolate", TokenID: 302, ChannelID: 1, NodeName: "node-a",
	})
	clock += 60
	SaveQuotaDataCache()
	assert.Equal(t, prevWatermark, *GetLastSuccessfulQuotaFlushAt(), "watermark must NOT advance while poison bucket is still failing")
	var healthyRow QuotaData
	require.NoError(t, DB.Where("use_group = ? AND model_name = ?", "g-isolate", "model-healthy-1").First(&healthyRow).Error)
	assert.Equal(t, 88, healthyRow.Quota, "healthy bucket must commit immediately despite poison bucket failure")

	// Add repeated traffic for the SAME poison bucket (> capLimit ticks) AND new healthy buckets:
	// poison bucket must occupy ONLY 1 pending slot (new deltas stay coalesced in CacheQuotaData),
	// never starving healthy buckets!
	for extraTick := range 5 {
		LogQuotaData(QuotaDataLogParams{
			UserID: 301, Username: "u-poison", ModelName: "model-poison",
			Quota: 10, CreatedAt: 1700003600, TokenUsed: 2, PromptTokens: 1, CompletionTokens: 1,
			UseGroup: "g-isolate", TokenID: 301, ChannelID: 1, NodeName: "node-a",
		})
		LogQuotaData(QuotaDataLogParams{
			UserID: 310 + extraTick, Username: fmt.Sprintf("u-h-%d", extraTick), ModelName: fmt.Sprintf("model-healthy-flood-%d", extraTick),
			Quota: 50, CreatedAt: 1700003600, TokenUsed: 10, PromptTokens: 5, CompletionTokens: 5,
			UseGroup: "g-isolate", TokenID: 310 + extraTick, ChannelID: 1, NodeName: "node-a",
		})
		clock += 60
		SaveQuotaDataCache()
		assert.Equal(t, prevWatermark, *GetLastSuccessfulQuotaFlushAt(), "watermark still must NOT advance on tick %d", extraTick)
		pendingQuotaFlushLock.Lock()
		pLen := len(pendingQuotaFlushEntries)
		pendingQuotaFlushLock.Unlock()
		assert.Equal(t, 1, pLen, "same failing bucket must NOT spawn duplicate pending entries across ticks")
		var floodRow QuotaData
		require.NoError(t, DB.Where("use_group = ? AND model_name = ?", "g-isolate", fmt.Sprintf("model-healthy-flood-%d", extraTick)).First(&floodRow).Error)
		assert.Equal(t, 50, floodRow.Quota, "healthy bucket %d must commit even after >capLimit poison-bucket ticks", extraTick)
	}

	// Post-commit retry idempotency + 7-day retention cleanup preserves pending keys.
	quotaDataFlushBeforeTxHook = nil
	var injectedCrossCommit atomic.Bool
	quotaDataFlushAfterCommitHook = func(entry quotaDataFlushEntry) error {
		if entry.Data != nil && entry.Data.ModelName == "model-cross-clean" && injectedCrossCommit.CompareAndSwap(false, true) {
			return errors.New("simulated ack timeout after DB commit")
		}
		return nil
	}
	LogQuotaData(QuotaDataLogParams{
		UserID: 304, Username: "u-cross", ModelName: "model-cross-clean",
		Quota: 123, CreatedAt: 1700007200, TokenUsed: 45, PromptTokens: 20, CompletionTokens: 25,
		UseGroup: "g-cross-clean", TokenID: 304, ChannelID: 1, NodeName: "node-a",
	})
	clock += 60
	SaveQuotaDataCache()

	// Cleanup within the 7-day retention window preserves committed DedupKeys.
	CleanupExpiredQuotaFlushBatches(clock + 24*3600)

	// Recover and retry pending entries -> model-cross-clean MUST NOT double-count, and all
	// coalesced poison-bucket deltas (77 + 5*10 = 127) must land EXACTLY ONCE!
	quotaDataFlushAfterCommitHook = nil
	clock += 24*3600 + 60
	SaveQuotaDataCache()
	assert.Equal(t, clock, *GetLastSuccessfulQuotaFlushAt(), "watermark advances once all pending buckets clear")

	var crossRow QuotaData
	require.NoError(t, DB.Where("use_group = ? AND model_name = ?", "g-cross-clean", "model-cross-clean").First(&crossRow).Error)
	assert.Equal(t, 1, crossRow.Count, "post-commit retry must apply delta EXACTLY ONCE")
	assert.Equal(t, 123, crossRow.Quota)
	var poisonFinal QuotaData
	require.NoError(t, DB.Where("use_group = ? AND model_name = ?", "g-isolate", "model-poison").First(&poisonFinal).Error)
	assert.Equal(t, 6, poisonFinal.Count, "all 6 coalesced poison-bucket deltas must land exactly once after recovery")
	assert.Equal(t, 77+5*10, poisonFinal.Quota)
}

func TestSyncSecurityAuditClickHouseConfigured(t *testing.T) {
	pgDSN := strings.TrimSpace(os.Getenv("TEST_OUTBOX_POSTGRES_DSN"))
	chDSN := strings.TrimSpace(os.Getenv("TEST_OUTBOX_CLICKHOUSE_DSN"))
	if pgDSN == "" || chDSN == "" {
		t.Skip("TEST_OUTBOX_POSTGRES_DSN and TEST_OUTBOX_CLICKHOUSE_DSN must be set")
	}

	pgDB, err := gorm.Open(postgres.New(postgres.Config{DSN: pgDSN, PreferSimpleProtocol: true}), &gorm.Config{})
	require.NoError(t, err)
	chDB, err := gorm.Open(clickhouse.Open(chDSN), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, pgDB.AutoMigrate(&User{}))

	prevDB, prevLogDB := DB, LOG_DB
	prevMainType, prevLogType := common.MainDatabaseType(), common.LogDatabaseType()
	DB, LOG_DB = pgDB, chDB
	common.SetDatabaseTypes(common.DatabaseTypePostgreSQL, common.DatabaseTypeClickHouse)
	t.Cleanup(func() {
		DB, LOG_DB = prevDB, prevLogDB
		common.SetDatabaseTypes(prevMainType, prevLogType)
	})

	// Migrate ClickHouse audit_logs twice to prove idempotency.
	require.NoError(t, MigrateAuditLogs())
	require.NoError(t, MigrateAuditLogs())

	reqID := fmt.Sprintf("sync-ch-audit-%d", time.Now().UnixNano())
	require.NoError(t, RecordSecurityAuditSync(pgDB, SecurityAuditEntry{
		Category:    AuditCategorySecurity,
		Action:      "channel.data_masking_policy_update",
		EntityType:  "channel",
		EntityId:    701,
		ActorUserId: 1,
		ActorRole:   common.RoleRootUser,
		FromMode:    "unset",
		ToMode:      "trusted_plaintext",
		AuthMethod:  "session",
		RequestId:   reqID,
		Payload:     `{"channel_id":701,"from_mode":"unset","to_mode":"trusted_plaintext"}`,
	}))

	entries, total, err := GetAuditLogs(AuditLogFilter{RequestId: reqID}, 0, 10, common.RoleRootUser)
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	require.Len(t, entries, 1)
	assert.Equal(t, "channel.data_masking_policy_update", entries[0].Action)
	require.NotNil(t, entries[0].Other.Op)
	otherJSON, err := common.Marshal(entries[0].Other)
	require.NoError(t, err)
	assert.Contains(t, string(otherJSON), `"to_mode":"trusted_plaintext"`)
}

func TestSyncSecurityAuditFailClosedAndSplitDBUpgradeCleanup(t *testing.T) {
	prevDB, prevLogDB := DB, LOG_DB
	prevMainType, prevLogType := common.MainDatabaseType(), common.LogDatabaseType()
	prevSQLitePath := common.SQLitePath
	prevMaster := common.IsMasterNode
	prevExplicitFlag := common.IsDataMaskingExplicitExemptionEnabled()
	prevRedis := common.RedisEnabled
	t.Cleanup(func() {
		DB, LOG_DB = prevDB, prevLogDB
		common.SetDatabaseTypes(prevMainType, prevLogType)
		common.SQLitePath = prevSQLitePath
		common.IsMasterNode = prevMaster
		common.SetDataMaskingExplicitExemptionEnabled(prevExplicitFlag)
		common.RedisEnabled = prevRedis
	})
	common.RedisEnabled = false
	common.SetDataMaskingExplicitExemptionEnabled(true)

	// Part A: Missing audit_logs table MUST fail closed and roll back privileged authorization changes.
	noAuditDB, err := gorm.Open(sqlite.Open("file:sync_audit_missing_table?mode=memory&cache=shared"), &gorm.Config{})
	require.NoError(t, err)
	noAuditSQL, err := noAuditDB.DB()
	require.NoError(t, err)
	noAuditSQL.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = noAuditSQL.Close() })
	require.NoError(t, noAuditDB.AutoMigrate(&User{}, &Token{}, &Channel{}, &Ability{}, &ChannelGroup{}))

	DB, LOG_DB = noAuditDB, noAuditDB
	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)
	u := &User{Username: "audit-fail-root", DisplayName: "root", Role: common.RoleRootUser, Status: common.UserStatusEnabled, Group: "default"}
	require.NoError(t, noAuditDB.Create(u).Error)
	ch := &Channel{Name: "ch-audit-fail", Type: 1, Key: "sk-af", Group: "default", Models: "gpt-4o", Status: common.ChannelStatusEnabled}
	require.NoError(t, ch.Insert())
	tok := &Token{UserId: u.Id, Name: "tok-audit-fail", Key: "sk-tok-af", Status: common.TokenStatusEnabled, Group: "default", DataMaskingMode: TokenDataMaskingModeInherit}
	require.NoError(t, noAuditDB.Create(tok).Error)

	_, _, chErr := ch.UpdateWithDataMaskingPolicy(true, kitdto.ChannelDataMaskingPolicyTrustedPlaintext, SecurityAuditContext{ActorUserId: u.Id, ActorRole: common.RoleRootUser, AuthMethod: "session"})
	require.Error(t, chErr, "missing audit_logs table must fail closed on channel policy grant")
	var chAfter Channel
	require.NoError(t, noAuditDB.First(&chAfter, ch.Id).Error)
	chPol, polErr := chAfter.EffectiveDataMaskingPolicy()
	require.NoError(t, polErr)
	assert.Equal(t, kitdto.ChannelDataMaskingPolicyUnset, chPol, "channel authorization must remain unchanged when audit write fails")

	_, _, tokErr := tok.UpdateWithDataMaskingPolicy(TokenDataMaskingModeExempt, SecurityAuditContext{ActorUserId: u.Id, ActorRole: common.RoleRootUser, AuthMethod: "session"})
	require.Error(t, tokErr, "missing audit_logs table must fail closed on token exempt grant")
	var tokAfter Token
	require.NoError(t, noAuditDB.First(&tokAfter, tok.Id).Error)
	assert.Equal(t, TokenDataMaskingModeInherit, tokAfter.EffectiveDataMaskingMode(), "token authorization must remain unchanged when audit write fails")

	// Part B: Split-DB startup (InitDB -> InitLogDB on master node) runs disallowed token cleanup
	// AFTER LOG_DB & audit_logs are migrated, landing the audit record in the dedicated LOG_DB.
	tmpDir := t.TempDir()
	mainPath := filepath.Join(tmpDir, "split_main.db")
	logPath := filepath.Join(tmpDir, "split_log.db")

	t.Setenv("SQL_DSN", "")
	t.Setenv("LOG_SQL_DSN", "local")
	common.IsMasterNode = true
	common.SQLitePath = mainPath
	require.NoError(t, InitDB())
	mainDB := DB
	mainSQL, err := mainDB.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = mainSQL.Close() })

	legacyTok := "legacy-mgr-secret-token"
	mgr := &User{
		Username:    "split-mgr",
		DisplayName: "split-mgr",
		Role:        common.RoleCommonUser,
		Status:      common.UserStatusEnabled,
		Group:       "default",
		AccessToken: &legacyTok,
		AuthVersion: 1,
	}
	require.NoError(t, mainDB.Create(mgr).Error)
	require.NoError(t, mainDB.Create(&GroupManagerScope{UserId: mgr.Id, GroupName: "default"}).Error)
	badPAT := &UserAccessToken{UserId: mgr.Id, Name: "disallowed-pat", TokenHash: AccessTokenFingerprint("nap_disallowed_split"), TokenHint: "splt"}
	require.NoError(t, badPAT.SetScopes([]string{"user:read"}))
	require.NoError(t, mainDB.Create(badPAT).Error)

	// Now initialize separate LOG_DB via InitLogDB() (master node): migrates audit_logs on logPath
	// and runs CleanupGroupManagerDisallowedTokens(), writing audit strictly to LOG_DB.
	common.SQLitePath = logPath
	require.NoError(t, InitLogDB())
	splitLogDB := LOG_DB
	splitLogSQL, err := splitLogDB.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = splitLogSQL.Close() })
	require.NotSame(t, mainDB, splitLogDB)

	var mgrAfter User
	require.NoError(t, mainDB.First(&mgrAfter, mgr.Id).Error)
	assert.Nil(t, mgrAfter.AccessToken, "legacy access_token must be cleared on primary DB")
	assert.EqualValues(t, 2, mgrAfter.AuthVersion, "auth_version must increment on cleanup")
	var patCnt int64
	require.NoError(t, mainDB.Model(&UserAccessToken{}).Where("user_id = ?", mgr.Id).Count(&patCnt).Error)
	assert.Zero(t, patCnt, "disallowed PAT must be removed on primary DB")

	assert.False(t, mainDB.Migrator().HasTable(&AuditLog{}), "split-DB primary DB must not hold the log audit table")
	var logAudits []AuditLog
	require.NoError(t, splitLogDB.Where("action = ?", "group_manager.pat_cleanup").Find(&logAudits).Error)
	require.Len(t, logAudits, 1, "split-DB upgrade cleanup audit record must land in dedicated LOG_DB")
	assert.Equal(t, AuditCategorySecurity, logAudits[0].Category)
	assert.NotContains(t, logAudits[0].Content, legacyTok)
}
