package model

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/service/datamask"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func requireDedicatedTestDatabase(t *testing.T, db *gorm.DB, dialect string) {
	t.Helper()
	var dbName string
	switch dialect {
	case "postgres":
		require.NoError(t, db.Raw("SELECT current_database()").Scan(&dbName).Error)
	case "mysql":
		require.NoError(t, db.Raw("SELECT DATABASE()").Scan(&dbName).Error)
	default:
		return
	}
	require.Contains(
		t,
		strings.ToLower(dbName),
		"test",
		"refusing to run destructive table tests against non-test database %q",
		dbName,
	)
}

func runDataMaskingStatsDatabaseSuite(t *testing.T, db *gorm.DB, dialect string) {
	t.Helper()
	requireDedicatedTestDatabase(t, db, dialect)

	prevLogDB := LOG_DB
	prevMainDB := DB
	prevLogDBType := common.LogDatabaseType()
	prevLogGroupCol := logGroupCol
	prevDict := slices.Clone(operation_setting.GetDataMaskingSetting().Dictionary)
	prevWorker := dataMaskingWorkerEnabled.Swap(false)

	cleanupTables := func() {
		_ = db.Migrator().DropTable(
			&DataMaskingHourlyStat{},
			&DataMaskingLogItem{},
			&DataMaskingIndexState{},
			&GroupAlias{},
			&Option{},
			&Log{},
		)
	}
	t.Cleanup(func() {
		dataMaskingWorkerEnabled.Store(prevWorker)
		operation_setting.GetDataMaskingSetting().Dictionary = prevDict
		LOG_DB = prevLogDB
		DB = prevMainDB
		common.SetLogDatabaseType(prevLogDBType)
		logGroupCol = prevLogGroupCol
		cleanupTables()
	})

	switch dialect {
	case "postgres":
		common.SetLogDatabaseType(common.DatabaseTypePostgreSQL)
		logGroupCol = `"group"`
	case "mysql":
		common.SetLogDatabaseType(common.DatabaseTypeMySQL)
		logGroupCol = "`group`"
	default:
		common.SetLogDatabaseType(common.DatabaseTypeSQLite)
		logGroupCol = "`group`"
	}
	LOG_DB = db
	DB = db
	cleanupTables()

	operation_setting.GetDataMaskingSetting().Dictionary = []string{
		"星辰科技",
		"acme",
		"未触发新词条",
	}

	// 1. Fresh DB migration + idempotency.
	require.NoError(t, db.AutoMigrate(&Option{}, &GroupAlias{}, &Log{}))
	require.NoError(t, ensureLogDataMaskingIndex(db))
	require.NoError(t, MigrateDataMaskingStats(db))
	require.NoError(t, MigrateDataMaskingStats(db), "second migration on fresh DB must be idempotent")

	// Simulate upgrading an existing database with historical logs.
	_ = db.Migrator().DropTable(&DataMaskingHourlyStat{}, &DataMaskingLogItem{}, &DataMaskingIndexState{})

	baseHour := time.Date(2026, 12, 3, 10, 0, 0, 0, time.Local).Unix()
	now := baseHour + 30*60 // 10:30:00
	veryOldTs := now - 40*86400
	day1Ts := baseHour - 2*86400 // 2 days ago 10:00:00

	stateClean := LogDataMaskingClean
	stateReplaced := LogDataMaskingReplaced
	stateSevereNew := LogDataMaskingSevereNew

	makeOther := func(rep datamask.Report) string {
		o := NewLogOther()
		o.SetAdmin("data_masking", rep)
		return o.JSONString()
	}

	// Out-of-order timestamps in backfill:
	// ID 1: eligible recent hit containing a NUL byte (\u0000) in Preview (Claude P0-1 + Codex P1-1).
	require.NoError(t, db.Create(&Log{
		UserId:           1,
		Username:         "alice",
		CreatedAt:        day1Ts + 300,
		Type:             LogTypeConsume,
		TokenId:          101,
		TokenName:        "default",
		ModelName:        "gpt-6.1-sol",
		Group:            "vip",
		RequestId:        "req-nul-hist",
		DataMaskingState: &stateSevereNew,
		Other: makeOther(datamask.Report{
			Mode:             "replace",
			Hits:             map[string]int{datamask.CategorySecretPrefix: 2, datamask.CategoryDictionary: 4},
			SevereHits:       2,
			NovelSevereHits:  1,
			Replaced:         6,
			OutboundSHA256:   "deadbeef",
			OutboundVerified: true,
			Items: []datamask.MatchItem{
				{Category: datamask.CategorySecretPrefix, Preview: "sk-Abc\x00def9912xx0011223344", Placeholder: "[SECRET_nul00001]", Action: datamask.MatchActionReplaced, Count: 2},
				{Category: datamask.CategoryDictionary, Preview: "星辰科技", Placeholder: "[ENTITY_19ab926f]", Action: datamask.MatchActionReplaced, Count: 4},
			},
		}),
	}).Error)

	// ID 2: old >30d log sandwiched between eligible IDs (Codex P1-1 non-monotonic timestamp check).
	require.NoError(t, db.Create(&Log{
		UserId:           1,
		Username:         "alice",
		CreatedAt:        veryOldTs,
		Type:             LogTypeConsume,
		TokenId:          101,
		TokenName:        "default",
		ModelName:        "gpt-6.1-sol",
		Group:            "vip",
		RequestId:        "req-too-old-sandwiched",
		DataMaskingState: &stateSevereNew,
		Other: makeOther(datamask.Report{
			Mode:     "replace",
			Hits:     map[string]int{datamask.CategorySecretKeyword: 1},
			Replaced: 1,
			Items:    []datamask.MatchItem{{Category: datamask.CategorySecretKeyword, Preview: "old_secret_ignored", Action: datamask.MatchActionReplaced, Count: 1}},
		}),
	}).Error)

	// ID 3: clean log carrying only skipped_code for 'acme' AND '星辰科技' (Claude P2-3 mixed action parity).
	require.NoError(t, db.Create(&Log{
		UserId:           1,
		Username:         "alice",
		CreatedAt:        day1Ts + 600,
		Type:             LogTypeConsume,
		TokenId:          101,
		TokenName:        "default",
		ModelName:        "gpt-6.1-sol",
		Group:            "vip",
		RequestId:        "req-skipped-only",
		DataMaskingState: &stateClean,
		Other: makeOther(datamask.Report{
			Mode: "replace",
			Items: []datamask.MatchItem{
				{Category: datamask.CategoryDictionary, Preview: "acme", Action: datamask.MatchActionSkippedCode, Count: 3},
				{Category: datamask.CategoryDictionary, Preview: "星辰科技", Action: datamask.MatchActionSkippedCode, Count: 2},
			},
		}),
	}).Error)

	// ID 4: unmasked consume log (DataMaskingState == nil) — counts toward TotalRequests only.
	require.NoError(t, db.Create(&Log{
		UserId:    1,
		Username:  "alice",
		CreatedAt: day1Ts + 700,
		Type:      LogTypeConsume,
		TokenId:   101,
		TokenName: "default",
		ModelName: "gpt-6.1-sol",
		Group:     "vip",
		RequestId: "req-unscanned-consume",
	}).Error)

	// ID 5: retry error log (LogTypeError) carrying masking state — MUST NOT inflate consume request counters (Claude P1-4).
	require.NoError(t, db.Create(&Log{
		UserId:           1,
		Username:         "alice",
		CreatedAt:        day1Ts + 750,
		Type:             LogTypeError,
		TokenId:          101,
		TokenName:        "default",
		ModelName:        "gpt-6.1-sol",
		Group:            "vip",
		RequestId:        "req-error-retry",
		DataMaskingState: &stateReplaced,
		Other: makeOther(datamask.Report{
			Mode:     "replace",
			Hits:     map[string]int{datamask.CategoryPhone: 1},
			Replaced: 1,
			Items:    []datamask.MatchItem{{Category: datamask.CategoryPhone, Preview: "13812345678", Action: datamask.MatchActionReplaced, Count: 1}},
		}),
	}).Error)

	// Upgrade migration & idempotent re-run on populated legacy database.
	require.NoError(t, MigrateDataMaskingStats(db))
	require.NoError(t, MigrateDataMaskingStats(db))

	minBackfillTs := now - 30*86400
	require.NoError(t, RunDataMaskingHistoricalBackfill(context.Background(), db, 0, minBackfillTs, "node-a"))
	require.NoError(t, RunDataMaskingHistoricalBackfill(context.Background(), db, 0, minBackfillTs, "node-b"), "completed backfill must be a no-op")

	// 2. Live tail cursor indexing:
	// Simulate bob with the SAME token_name "default" (TokenId: 202) inserted directly into DB
	// without in-memory queue notification (simulating crash/old-replica write, Claude P1-3 & P1-5),
	// PLUS a NUL-containing live log at 10:05 and another log at 10:18 for partial-hour testing!
	require.NoError(t, db.Create(&Log{
		UserId:           2,
		Username:         "bob",
		CreatedAt:        baseHour + 5*60, // 10:05:00
		Type:             LogTypeConsume,
		TokenId:          202,
		TokenName:        "default",
		ModelName:        "claude-sonnet-4-6",
		Group:            "vip",
		RequestId:        "req-bob-1005",
		DataMaskingState: &stateReplaced,
		Other: makeOther(datamask.Report{
			Mode:             "replace",
			Hits:             map[string]int{datamask.CategorySecretPrefix: 3, datamask.CategoryDictionary: 1},
			SevereHits:       3,
			Replaced:         4,
			OutboundSHA256:   "cafebabe",
			OutboundVerified: true,
			Items: []datamask.MatchItem{
				{Category: datamask.CategorySecretPrefix, Preview: "sk-Abc\x00def9912xx0011223344", Placeholder: "[SECRET_nul00001]", Action: datamask.MatchActionReplaced, Count: 3},
				{Category: datamask.CategoryDictionary, Preview: "ACME", Placeholder: "[ENTITY_acme0001]", Action: datamask.MatchActionReplaced, Count: 1},
			},
		}),
	}).Error)

	dataMaskingWorkerEnabled.Store(true)
	require.NoError(t, createLog(&Log{
		UserId:           2,
		Username:         "bob",
		CreatedAt:        baseHour + 18*60, // 10:18:00
		Type:             LogTypeConsume,
		TokenId:          202,
		TokenName:        "default",
		ModelName:        "claude-sonnet-4-6",
		Group:            "vip",
		RequestId:        "req-bob-1018",
		DataMaskingState: &stateReplaced,
		Other: makeOther(datamask.Report{
			Mode:             "replace",
			Hits:             map[string]int{datamask.CategoryDictionary: 1, datamask.CategoryPhone: 1},
			Replaced:         2,
			OutboundSHA256:   "feedface",
			OutboundVerified: true,
			Items: []datamask.MatchItem{
				{Category: datamask.CategoryDictionary, Preview: "星辰科技", Placeholder: "[ENTITY_19ab926f]", Action: datamask.MatchActionReplaced, Count: 1},
				{Category: datamask.CategoryPhone, Preview: "13812345678", Placeholder: "[PHONE_b3cc0e81]", Action: datamask.MatchActionReplaced, Count: 1},
			},
		}),
	}))
	require.NoError(t, FlushDataMaskingIndexQueue())

	// 3. Verify 7d dashboard totals, NUL sanitization, verification counts, and dictionary 0-hit join.
	dash, err := GetDataMaskingDashboard(context.Background(), DataMaskingDashboardQuery{
		StartTimestamp: now - 7*86400,
		EndTimestamp:   now,
	})
	require.NoError(t, err)
	assert.EqualValues(t, 5, dash.Summary.TotalRequests, "4 scanned consume logs + 1 unscanned consume log; error retry excluded")
	assert.EqualValues(t, 4, dash.Summary.ScannedRequests)
	assert.EqualValues(t, 3, dash.Summary.HitRequests)
	assert.EqualValues(t, 3, dash.Summary.ReplacedRequests)
	assert.EqualValues(t, 3, dash.Summary.VerifiedRequests)
	assert.EqualValues(t, 0, dash.Summary.UnverifiedRequests)
	assert.Equal(t, 1, dash.Summary.DistinctSevereValues)
	assert.Equal(t, 3, dash.Summary.DistinctPrivacyValues)

	// Verify NUL byte was sanitized cleanly and aggregated across historical + live paths.
	secretVK := DataMaskingValueKey(datamask.CategorySecretPrefix, "sk-Abcdef9912xx0011223344")
	var secretItem *DataMaskingValueStat
	var entityItem *DataMaskingValueStat
	for i := range dash.Items {
		switch dash.Items[i].ValueKey {
		case secretVK:
			secretItem = &dash.Items[i]
		case DataMaskingValueKey(datamask.CategoryDictionary, "星辰科技"):
			entityItem = &dash.Items[i]
		}
	}
	require.NotNil(t, secretItem)
	assert.Equal(t, "sk-Abcdef9912xx0011223344", secretItem.Preview)
	assert.EqualValues(t, 2, secretItem.LogCount)
	assert.Equal(t, 2, secretItem.TokenCount, "alice's 'default' and bob's 'default' must count as 2 distinct tokens")
	assert.ElementsMatch(t, []string{"default (@alice)", "default (@bob)"}, secretItem.TopTokens)

	// Verify mixed replaced + skipped_code LogCount matches GetDataMaskingMatchedLogs total (Claude P2-3 / Codex P1-8).
	require.NotNil(t, entityItem)
	assert.EqualValues(t, 2, entityItem.LogCount, "actionable log count excludes skipped-only log")
	assert.EqualValues(t, 2, entityItem.SkippedCodeHits)
	entityLogs, entityTotal, err := GetDataMaskingMatchedLogs(context.Background(), DataMaskingItemLogsQuery{
		DataMaskingDashboardQuery: DataMaskingDashboardQuery{
			StartTimestamp: now - 7*86400,
			EndTimestamp:   now,
		},
		Category: datamask.CategoryDictionary,
		ValueKey: entityItem.ValueKey,
	}, 0, 20)
	require.NoError(t, err)
	assert.Equal(t, entityItem.LogCount, entityTotal, "button LogCount and drawer total must match")
	require.Len(t, entityLogs, 2)

	// 4. Verify same token_name ("default") isolation via TokenId (Claude P1-5 / Codex P1-7).
	require.Len(t, dash.Tokens, 2)
	aliceLogs, aliceTotal, err := GetDataMaskingMatchedLogs(context.Background(), DataMaskingItemLogsQuery{
		DataMaskingDashboardQuery: DataMaskingDashboardQuery{
			StartTimestamp: now - 7*86400,
			EndTimestamp:   now,
			TokenId:        101,
		},
	}, 0, 20)
	require.NoError(t, err)
	assert.EqualValues(t, 1, aliceTotal)
	require.Len(t, aliceLogs, 1)
	assert.Equal(t, "req-nul-hist", aliceLogs[0].RequestId)

	// 5. Verify partial sub-hour window [10:15, 10:20] excludes 10:05 log (Codex P1-3).
	subHourDash, err := GetDataMaskingDashboard(context.Background(), DataMaskingDashboardQuery{
		StartTimestamp: baseHour + 15*60,
		EndTimestamp:   baseHour + 20*60,
	})
	require.NoError(t, err)
	assert.EqualValues(t, 1, subHourDash.Summary.TotalRequests)
	assert.EqualValues(t, 1, subHourDash.Summary.HitRequests)
	assert.Equal(t, 0, subHourDash.Summary.DistinctSevereValues)
	assert.Equal(t, 2, subHourDash.Summary.DistinctPrivacyValues)

	// 6. Verify multi-batch DeleteOldLogBatch (>100 rows and exact 200-row multiple, Claude P0-2 & Codex P1-2)
	// plus partial boundary-hour recomputation (cutoff at 10:10 deletes 10:05 log while keeping 10:18 log!).
	bulkExpired := make([]*Log, 0, 200)
	for i := range 200 {
		bulkExpired = append(bulkExpired, &Log{
			UserId:           1,
			Username:         "alice",
			CreatedAt:        day1Ts - 7200 + int64(i),
			Type:             LogTypeConsume,
			TokenId:          101,
			TokenName:        "default",
			ModelName:        "gpt-6.1-sol",
			Group:            "vip",
			RequestId:        fmt.Sprintf("req-bulk-exp-%d", i),
			DataMaskingState: &stateReplaced,
			Other: makeOther(datamask.Report{
				Mode:             "replace",
				Hits:             map[string]int{datamask.CategoryEmail: 1},
				Replaced:         1,
				OutboundSHA256:   "abcd1234",
				OutboundVerified: true,
				Items:            []datamask.MatchItem{{Category: datamask.CategoryEmail, Preview: fmt.Sprintf("exp%d@acme.ai", i), Action: datamask.MatchActionReplaced, Count: 1}},
			}),
		})
	}
	require.NoError(t, db.CreateInBatches(bulkExpired, 100).Error)
	require.NoError(t, FlushDataMaskingIndexQueue())

	// Cutoff at 10:10:00 deletes all day1Ts + 200 bulk logs AND the 10:05 log, leaving ONLY the 10:18 log!
	cutoff := baseHour + 10*60
	for {
		deleted, delErr := DeleteOldLogBatch(context.Background(), cutoff, 100)
		require.NoError(t, delErr)
		if deleted == 0 {
			break
		}
	}

	var orphanCount int64
	require.NoError(t, db.Table("data_masking_log_items AS i").
		Where("NOT EXISTS (SELECT 1 FROM logs l WHERE l.id = i.log_id)").
		Count(&orphanCount).Error)
	assert.Zero(t, orphanCount, "zero orphan item rows may remain after multi-batch log cleanup")

	dashAfterCleanup, err := GetDataMaskingDashboard(context.Background(), DataMaskingDashboardQuery{
		StartTimestamp: baseHour,
		EndTimestamp:   baseHour + 3599,
	})
	require.NoError(t, err)
	assert.EqualValues(t, 1, dashAfterCleanup.Summary.TotalRequests, "boundary hour bucket must be recomputed to exclude deleted 10:05 log")
	assert.EqualValues(t, 1, dashAfterCleanup.Summary.HitRequests)
	assert.Equal(t, 0, dashAfterCleanup.Summary.DistinctSevereValues)

	// 7. Concurrent first-bucket creation & atomic increment stress check (Codex P1-9).
	concHour := baseHour - 10*3600
	concHash := computeHourlyBucketHash(concHour, 77, "conc-user", 707, "conc-key", "vip")
	writers := 8
	if dialect == "sqlite" {
		writers = 1
	}
	const perWriter = 25
	errCh := make(chan error, writers*perWriter)
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			for range perWriter {
				if uErr := upsertDataMaskingHourlyStat(db, &DataMaskingHourlyStat{
					BucketHash:       concHash,
					HourTimestamp:    concHour,
					UserId:           77,
					Username:         "conc-user",
					TokenId:          707,
					TokenName:        "conc-key",
					UseGroup:         "vip",
					TotalRequests:    1,
					ScannedRequests:  1,
					HitRequests:      1,
					ReplacedRequests: 1,
					VerifiedRequests: 1,
				}); uErr != nil {
					errCh <- uErr
				}
			}
		})
	}
	wg.Wait()
	close(errCh)
	for uErr := range errCh {
		require.NoError(t, uErr)
	}
	var concRow DataMaskingHourlyStat
	require.NoError(t, db.Where("bucket_hash = ?", concHash).First(&concRow).Error)
	assert.EqualValues(t, writers*perWriter, concRow.TotalRequests)
	assert.EqualValues(t, writers*perWriter, concRow.VerifiedRequests)

	// 8. Verify schema v2 -> v3 upgrade purges legacy passwords, disabled private_ip,
	// intranet DSNs, OA int64 bank_card false positives, and JumpServer email noise
	// from both data_masking_log_items and data_masking_hourly_stats while preserving
	// real credentials/PII.
	dataMaskingWorkerEnabled.Store(false)
	noisyLog := &Log{
		UserId:           2,
		Username:         "bob",
		CreatedAt:        baseHour + 22*60,
		Type:             LogTypeConsume,
		TokenId:          202,
		TokenName:        "default",
		ModelName:        "claude-sonnet-4-6",
		Group:            "vip",
		RequestId:        "req-bob-legacy-noise",
		DataMaskingState: &stateSevereNew,
		Other: makeOther(datamask.Report{
			Mode:             "replace",
			Hits:             map[string]int{datamask.CategorySecretKeyword: 2, datamask.CategoryPrivateIP: 1, datamask.CategoryConnectionString: 2, datamask.CategoryBankCard: 1, datamask.CategoryEmail: 2, datamask.CategoryPhone: 1, datamask.CategoryDictionary: 1},
			SevereHits:       5,
			NovelSevereHits:  2,
			Replaced:         10,
			OutboundSHA256:   "badc0ffee0",
			OutboundVerified: true,
			Items: []datamask.MatchItem{
				{Category: datamask.CategorySecretKeyword, Preview: "devuser@123", Placeholder: "[SECRET_265db982]", Action: datamask.MatchActionReplaced, Count: 1},
				{Category: datamask.CategorySecretKeyword, Preview: "6R2Cya>m", Placeholder: "[SECRET_e7ed6a08]", Action: datamask.MatchActionReplaced, Count: 1},
				{Category: datamask.CategoryPrivateIP, Preview: "10.0.1.18", Placeholder: "[HOST_11223344]", Action: datamask.MatchActionReplaced, Count: 1},
				{Category: datamask.CategoryConnectionString, Preview: "4kxB7r%7BQ", Placeholder: "[SECRET_fc07a890]", Action: datamask.MatchActionReplaced, Count: 1},
				{Category: datamask.CategoryConnectionString, Preview: "glp****xyz", Placeholder: "[SECRET_12345678]", Action: datamask.MatchActionReplaced, Count: 1},
				{Category: datamask.CategoryBankCard, Preview: "6554702306177337195", Placeholder: "[BANKCARD_5c179e4b]", Action: datamask.MatchActionReplaced, Count: 1},
				{Category: datamask.CategoryEmail, Preview: "10.0.1.15@jumpserver.example.net", Placeholder: "[EMAIL_23a78edf]", Action: datamask.MatchActionReplaced, Count: 1},
				{Category: datamask.CategoryEmail, Preview: "li***@acme.ai", Placeholder: "[EMAIL_ed93ecbd]", Action: datamask.MatchActionReplaced, Count: 1},
				{Category: datamask.CategoryPhone, Preview: "16777216000", Placeholder: "[PHONE_936c4a0d]", Action: datamask.MatchActionReplaced, Count: 1},
				{Category: datamask.CategoryDictionary, Preview: "星辰", Placeholder: "[ENTITY_deadbeef]", Action: datamask.MatchActionReplaced, Count: 1},
			},
		}),
	}
	require.NoError(t, db.Create(noisyLog).Error)
	// Seed a stale pre-v3 item row directly and downgrade schema_version to 2 to simulate upgrade.
	require.NoError(t, db.Create(&DataMaskingLogItem{
		ItemHash:    computeLogItemHash(noisyLog.Id, datamask.CategorySecretKeyword, datamask.MatchActionReplaced, DataMaskingValueKey(datamask.CategorySecretKeyword, "devuser@123")),
		LogId:       noisyLog.Id,
		CreatedAt:   noisyLog.CreatedAt,
		LogType:     LogTypeConsume,
		UserId:      2,
		Username:    "bob",
		TokenId:     202,
		TokenName:   "default",
		UseGroup:    "vip",
		ModelName:   "claude-sonnet-4-6",
		Category:    datamask.CategorySecretKeyword,
		Action:      datamask.MatchActionReplaced,
		ValueKey:    DataMaskingValueKey(datamask.CategorySecretKeyword, "devuser@123"),
		Placeholder: "[SECRET_265db982]",
		Preview:     "devuser@123",
		HitCount:    1,
	}).Error)
	require.NoError(t, db.Model(&DataMaskingIndexState{}).Where("id = ?", 1).Updates(map[string]any{
		"schema_version": 2,
		"lease_owner":    "",
		"lease_until":    0,
	}).Error)

	require.NoError(t, RunDataMaskingHistoricalBackfill(context.Background(), db, 0, minBackfillTs, "node-upgrade"))

	dashUpgraded, err := GetDataMaskingDashboard(context.Background(), DataMaskingDashboardQuery{
		StartTimestamp: baseHour,
		EndTimestamp:   baseHour + 3599,
	})
	require.NoError(t, err)
	assert.EqualValues(t, 2, dashUpgraded.Summary.TotalRequests, "both 10:18 clean-hit log and 10:22 legacy-noise log were scanned")
	assert.EqualValues(t, 2, dashUpgraded.Summary.ScannedRequests)
	assert.EqualValues(t, 1, dashUpgraded.Summary.HitRequests, "legacy-noise-only log must not count as a hit request")
	assert.EqualValues(t, 1, dashUpgraded.Summary.ReplacedRequests)
	assert.Equal(t, 0, dashUpgraded.Summary.DistinctSevereValues, "purged legacy passwords/int64 IDs must not appear in severe values")
	for _, cat := range dashUpgraded.Categories {
		assert.NotEqual(t, datamask.CategoryPrivateIP, cat.Category, "disabled 0-hit private_ip category must be hidden from rail")
		assert.NotEqual(t, datamask.CategoryPassword, cat.Category, "disabled 0-hit password category must be hidden from rail")
		assert.NotEqual(t, datamask.CategorySecretKeyword, cat.Category, "disabled 0-hit secret_keyword category must be hidden from rail")
	}
}

func TestDataMaskingStatsSQLite(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	runDataMaskingStatsDatabaseSuite(t, db, "sqlite")
}

func TestDataMaskingStatsConfiguredDatabases(t *testing.T) {
	tests := []struct {
		name      string
		env       string
		dialector func(string) gorm.Dialector
	}{
		{name: "mysql", env: "TEST_MYSQL_DSN", dialector: func(dsn string) gorm.Dialector { return mysql.Open(dsn) }},
		{name: "mysql57", env: "TEST_MYSQL57_DSN", dialector: func(dsn string) gorm.Dialector { return mysql.Open(dsn) }},
		{name: "postgres", env: "TEST_POSTGRES_DSN", dialector: func(dsn string) gorm.Dialector {
			return postgres.New(postgres.Config{DSN: dsn, PreferSimpleProtocol: true})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dsn := strings.TrimSpace(os.Getenv(tc.env))
			if dsn == "" {
				t.Skip(tc.env + " is not configured")
			}
			db, err := gorm.Open(tc.dialector(dsn), &gorm.Config{})
			require.NoError(t, err)
			sqlDB, err := db.DB()
			require.NoError(t, err)
			t.Cleanup(func() { _ = sqlDB.Close() })
			runDataMaskingStatsDatabaseSuite(t, db, strings.TrimSuffix(tc.name, "57"))
		})
	}
}
