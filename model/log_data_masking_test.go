package model

import (
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/service/datamask"

	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type logLegacyBeforeDataMaskingState struct {
	Id                int   `gorm:"primaryKey"`
	UserId            int   `gorm:"index;index:idx_user_id_id,priority:1"`
	CreatedAt         int64 `gorm:"bigint;index:idx_created_at_id,priority:1;index:idx_created_at_type"`
	Type              int   `gorm:"index:idx_created_at_type"`
	Content           string
	Username          string `gorm:"index;index:index_username_model_name,priority:2;default:''"`
	TokenName         string `gorm:"index;default:''"`
	ModelName         string `gorm:"index;index:index_username_model_name,priority:1;default:''"`
	Quota             int    `gorm:"default:0"`
	PromptTokens      int    `gorm:"default:0"`
	CompletionTokens  int    `gorm:"default:0"`
	UseTime           int    `gorm:"default:0"`
	IsStream          bool
	ChannelId         int    `gorm:"index"`
	TokenId           int    `gorm:"default:0;index"`
	Group             string `gorm:"index"`
	Ip                string `gorm:"index;default:''"`
	RequestId         string `gorm:"type:varchar(64);index:idx_logs_request_id;default:''"`
	UpstreamRequestId string `gorm:"type:varchar(128);index:idx_logs_upstream_request_id;default:''"`
	Other             string
}

func (logLegacyBeforeDataMaskingState) TableName() string {
	return "logs"
}

func TestDeriveLogDataMaskingState(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("no report returns nil", func(t *testing.T) {
		ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
		assert.Nil(t, deriveLogDataMaskingState(ctx, NewLogOther()))
		assert.Nil(t, deriveLogDataMaskingState(nil, nil))
	})

	t.Run("clean report returns clean state even when media attachments set partial", func(t *testing.T) {
		ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
		common.SetContextKey(ctx, constant.ContextKeyDataMasking, datamask.Report{
			Mode:    "replace",
			Partial: true,
		})
		state := deriveLogDataMaskingState(ctx, nil)
		require.NotNil(t, state)
		assert.Equal(t, LogDataMaskingClean, *state)
	})

	t.Run("first-seen severe replacement classifies as severe_new while repeat stays replaced", func(t *testing.T) {
		ctxFirst, _ := gin.CreateTestContext(httptest.NewRecorder())
		common.SetContextKey(ctxFirst, constant.ContextKeyDataMasking, datamask.Report{
			Mode:            "replace",
			Hits:            map[string]int{"secret_prefix": 1, "dictionary": 2},
			SevereHits:      1,
			NovelSevereHits: 1,
			Replaced:        3,
		})
		sFirst := deriveLogDataMaskingState(ctxFirst, nil)
		require.NotNil(t, sFirst)
		assert.Equal(t, LogDataMaskingSevereNew, *sFirst)

		ctxRepeat, _ := gin.CreateTestContext(httptest.NewRecorder())
		common.SetContextKey(ctxRepeat, constant.ContextKeyDataMasking, datamask.Report{
			Mode:            "replace",
			Hits:            map[string]int{"secret_prefix": 1, "dictionary": 2},
			SevereHits:      1,
			NovelSevereHits: 0,
			Replaced:        3,
		})
		sRepeat := deriveLogDataMaskingState(ctxRepeat, nil)
		require.NotNil(t, sRepeat)
		assert.Equal(t, LogDataMaskingReplaced, *sRepeat)
	})

	t.Run("detect hits without replacements returns detected state", func(t *testing.T) {
		ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
		common.SetContextKey(ctx, constant.ContextKeyDataMasking, datamask.Report{
			Mode: "detect",
			Hits: map[string]int{"phone_cn": 2},
		})
		state := deriveLogDataMaskingState(ctx, nil)
		require.NotNil(t, state)
		assert.Equal(t, LogDataMaskingDetected, *state)
	})

	t.Run("replaced report returns replaced state", func(t *testing.T) {
		ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
		common.SetContextKey(ctx, constant.ContextKeyDataMasking, datamask.Report{
			Mode:     "replace",
			Hits:     map[string]int{"phone_cn": 2, "email": 1},
			Replaced: 2,
		})
		state := deriveLogDataMaskingState(ctx, nil)
		require.NotNil(t, state)
		assert.Equal(t, LogDataMaskingReplaced, *state)
	})

	t.Run("falls back to LogOther admin_info when context is nil", func(t *testing.T) {
		other := NewLogOther()
		other.SetAdmin("data_masking", map[string]any{
			"mode":     "replace",
			"hits":     map[string]int{"dictionary": 1},
			"replaced": 1,
		})
		state := deriveLogDataMaskingState(nil, other)
		require.NotNil(t, state)
		assert.Equal(t, LogDataMaskingReplaced, *state)
	})

	t.Run("truncated or errored reports classify as incomplete instead of clean or full replaced", func(t *testing.T) {
		ctxTruncClean, _ := gin.CreateTestContext(httptest.NewRecorder())
		common.SetContextKey(ctxTruncClean, constant.ContextKeyDataMasking, datamask.Report{
			Mode:      "detect",
			Truncated: true,
		})
		s1 := deriveLogDataMaskingState(ctxTruncClean, nil)
		require.NotNil(t, s1)
		assert.Equal(t, LogDataMaskingIncomplete, *s1)

		ctxTruncReplace, _ := gin.CreateTestContext(httptest.NewRecorder())
		common.SetContextKey(ctxTruncReplace, constant.ContextKeyDataMasking, datamask.Report{
			Mode:      "replace",
			Hits:      map[string]int{"secret_keyword": 2},
			Replaced:  1,
			Truncated: true,
		})
		s2 := deriveLogDataMaskingState(ctxTruncReplace, nil)
		require.NotNil(t, s2)
		assert.Equal(t, LogDataMaskingIncomplete, *s2)

		ctxErr, _ := gin.CreateTestContext(httptest.NewRecorder())
		common.SetContextKey(ctxErr, constant.ContextKeyDataMasking, datamask.Report{
			Mode:   "replace",
			Errors: map[string]int{"invalid_json": 1},
		})
		s3 := deriveLogDataMaskingState(ctxErr, nil)
		require.NotNil(t, s3)
		assert.Equal(t, LogDataMaskingIncomplete, *s3)
	})
}

func runLogDataMaskingMigrationAndFilterSuite(t *testing.T, db *gorm.DB, recorder *migrationSQLRecorder, dialect string) {
	t.Helper()
	prevLogDB := LOG_DB
	prevMainDB := DB
	prevLogDBType := common.LogDatabaseType()
	prevLogGroupCol := logGroupCol
	prevMemCache := common.MemoryCacheEnabled
	t.Cleanup(func() {
		LOG_DB = prevLogDB
		DB = prevMainDB
		common.SetLogDatabaseType(prevLogDBType)
		logGroupCol = prevLogGroupCol
		common.MemoryCacheEnabled = prevMemCache
		_ = db.Migrator().DropTable("logs")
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
	common.MemoryCacheEnabled = true
	LOG_DB = db
	DB = db

	_ = db.Migrator().DropTable("logs")

	// 1. Fresh database migration and idempotency.
	require.NoError(t, db.AutoMigrate(&Log{}))
	require.NoError(t, ensureLogDataMaskingIndex(db))
	assert.True(t, db.Migrator().HasColumn(&Log{}, "data_masking_state"))
	assert.True(t, db.Migrator().HasIndex(&Log{}, logDataMaskingIndexName))

	recorder.reset()
	require.NoError(t, db.AutoMigrate(&Log{}))
	require.NoError(t, ensureLogDataMaskingIndex(db))
	assert.Empty(t, recorder.schemaMutations(), "fresh database second migration must be a no-op")

	require.NoError(t, db.Migrator().DropTable("logs"))

	// 2. Upgrade from legacy logs schema (created before data_masking_state existed).
	require.NoError(t, db.AutoMigrate(&logLegacyBeforeDataMaskingState{}))
	now := time.Now().Unix()
	legacyRow := logLegacyBeforeDataMaskingState{
		UserId:       7,
		CreatedAt:    now - 10,
		Type:         LogTypeConsume,
		Username:     "alice",
		TokenName:    "tok-legacy",
		ModelName:    "gpt-5",
		Quota:        100,
		PromptTokens: 10,
		Group:        "default",
		RequestId:    "req-legacy",
		Other:        `{"model_price":0.01}`,
	}
	require.NoError(t, db.Create(&legacyRow).Error)

	recorder.reset()
	require.NoError(t, db.AutoMigrate(&Log{}))
	require.NoError(t, ensureLogDataMaskingIndex(db))
	firstUpgradeDDL := recorder.schemaMutations()
	assert.NotEmpty(t, firstUpgradeDDL)

	if dialect == "sqlite" {
		var columns []struct {
			Name         string  `gorm:"column:name"`
			NotNull      int     `gorm:"column:notnull"`
			DefaultValue *string `gorm:"column:dflt_value"`
		}
		require.NoError(t, db.Raw("PRAGMA table_info(`logs`)").Scan(&columns).Error)
		found := false
		for _, col := range columns {
			if strings.EqualFold(col.Name, "data_masking_state") {
				found = true
				assert.Zero(t, col.NotNull)
				assert.Nil(t, col.DefaultValue)
			}
		}
		assert.True(t, found)
	} else {
		columnTypes, err := db.Migrator().ColumnTypes(&Log{})
		require.NoError(t, err)
		found := false
		for _, ct := range columnTypes {
			if strings.EqualFold(ct.Name(), "data_masking_state") {
				found = true
				nullable, ok := ct.Nullable()
				require.True(t, ok)
				assert.True(t, nullable)
				defaultVal, hasDefault := ct.DefaultValue()
				assert.False(t, hasDefault, "unexpected default %q", defaultVal)
			}
		}
		assert.True(t, found)
	}

	for _, idxName := range []string{
		"idx_created_at_id",
		"idx_user_id_id",
		"idx_created_at_type",
		"idx_logs_request_id",
		"idx_logs_upstream_request_id",
		logDataMaskingIndexName,
	} {
		assert.True(t, db.Migrator().HasIndex(&Log{}, idxName), "missing index %s", idxName)
	}
	assert.False(t, db.Migrator().HasIndex(&Log{}, legacyLogDataMaskingIndexName), "legacy index must not remain")

	recorder.reset()
	require.NoError(t, db.AutoMigrate(&Log{}))
	require.NoError(t, ensureLogDataMaskingIndex(db))
	assert.Empty(t, recorder.schemaMutations(), "upgraded database second migration must be a no-op")

	// 2b. Upgrade from the intermediate idx_logs_data_masking_state index replaces it cleanly and idempotently.
	switch dialect {
	case "postgres":
		require.NoError(t, db.Exec(`DROP INDEX IF EXISTS `+logDataMaskingIndexName).Error)
		require.NoError(t, db.Exec(`CREATE INDEX `+legacyLogDataMaskingIndexName+` ON "logs" ("data_masking_state", "created_at" DESC) WHERE "data_masking_state" > 0`).Error)
	case "sqlite":
		require.NoError(t, db.Exec("DROP INDEX IF EXISTS "+logDataMaskingIndexName).Error)
		require.NoError(t, db.Exec("CREATE INDEX "+legacyLogDataMaskingIndexName+" ON `logs` (`data_masking_state`, `created_at` DESC) WHERE `data_masking_state` > 0").Error)
	case "mysql":
		require.NoError(t, db.Migrator().DropIndex(&Log{}, logDataMaskingIndexName))
		require.NoError(t, db.Exec("CREATE INDEX "+legacyLogDataMaskingIndexName+" ON `logs` (`data_masking_state`, `created_at`)").Error)
	}
	require.NoError(t, ensureLogDataMaskingIndex(db))
	assert.False(t, db.Migrator().HasIndex(&Log{}, legacyLogDataMaskingIndexName))
	assert.True(t, db.Migrator().HasIndex(&Log{}, logDataMaskingIndexName))
	recorder.reset()
	require.NoError(t, ensureLogDataMaskingIndex(db))
	assert.Empty(t, recorder.schemaMutations(), "post-legacy-index upgrade second run must be a no-op")

	if dialect == "postgres" {
		require.NoError(t, db.Exec(`DROP INDEX IF EXISTS `+logDataMaskingIndexName).Error)
		require.NoError(t, db.Exec(`CREATE INDEX `+legacyLogDataMaskingIndexName+` ON "logs" ("data_masking_state", "created_at" DESC) WHERE "data_masking_state" > 0`).Error)
		require.NoError(t, db.Exec(`CREATE TABLE IF NOT EXISTS logs_archive (id int)`).Error)
		t.Cleanup(func() { _ = db.Exec(`DROP TABLE IF EXISTS logs_archive`).Error })
		require.NoError(t, db.Exec(`CREATE INDEX `+logDataMaskingIndexName+` ON logs_archive (id)`).Error)
		require.Error(t, ensureLogDataMaskingIndex(db), "schema collision with archive table index must fail before dropping legacy index")
		assert.True(t, db.Migrator().HasIndex(&Log{}, legacyLogDataMaskingIndexName))
		require.NoError(t, db.Exec(`DROP TABLE IF EXISTS logs_archive`).Error)
		require.NoError(t, ensureLogDataMaskingIndex(db))
		assert.False(t, db.Migrator().HasIndex(&Log{}, legacyLogDataMaskingIndexName))
		assert.True(t, db.Migrator().HasIndex(&Log{}, logDataMaskingIndexName))
	}

	// 3. Insert logs across all data masking states and verify filter queries + stats.
	intPtr := func(v int) *int { return &v }
	seed := []*Log{
		{
			UserId:           7,
			CreatedAt:        now - 5,
			Type:             LogTypeConsume,
			Username:         "alice",
			TokenName:        "tok-clean",
			ModelName:        "gpt-5",
			Quota:            200,
			PromptTokens:     20,
			CompletionTokens: 5,
			Group:            "default",
			RequestId:        "req-clean",
			DataMaskingState: intPtr(LogDataMaskingClean),
		},
		{
			UserId:           7,
			CreatedAt:        now - 3,
			Type:             LogTypeConsume,
			Username:         "alice",
			TokenName:        "tok-detected",
			ModelName:        "gpt-5",
			Quota:            300,
			PromptTokens:     30,
			CompletionTokens: 10,
			Group:            "default",
			RequestId:        "req-detected",
			DataMaskingState: intPtr(LogDataMaskingDetected),
		},
		{
			UserId:           7,
			CreatedAt:        now - 2,
			Type:             LogTypeConsume,
			Username:         "alice",
			TokenName:        "tok-severe-new",
			ModelName:        "gpt-5",
			Quota:            600,
			PromptTokens:     50,
			CompletionTokens: 20,
			Group:            "default",
			RequestId:        "req-severe-new",
			DataMaskingState: intPtr(LogDataMaskingSevereNew),
		},
		{
			UserId:           7,
			CreatedAt:        now - 1,
			Type:             LogTypeConsume,
			Username:         "alice",
			TokenName:        "tok-replaced",
			ModelName:        "gpt-5",
			Quota:            400,
			PromptTokens:     40,
			CompletionTokens: 15,
			Group:            "default",
			RequestId:        "req-replaced",
			DataMaskingState: intPtr(LogDataMaskingReplaced),
		},
		{
			UserId:           7,
			CreatedAt:        now,
			Type:             LogTypeConsume,
			Username:         "alice",
			TokenName:        "tok-incomplete",
			ModelName:        "gpt-5",
			Quota:            50,
			PromptTokens:     10,
			CompletionTokens: 5,
			Group:            "default",
			RequestId:        "req-incomplete",
			DataMaskingState: intPtr(LogDataMaskingIncomplete),
		},
	}
	for _, entry := range seed {
		require.NoError(t, createLog(entry))
	}

	cases := []struct {
		filter        string
		wantRequests  []string
		wantStatQuota int
	}{
		{
			filter:        "",
			wantRequests:  []string{"req-incomplete", "req-replaced", "req-severe-new", "req-detected", "req-clean", "req-legacy"},
			wantStatQuota: 1650,
		},
		{
			filter:        LogDataMaskingFilterAll,
			wantRequests:  []string{"req-incomplete", "req-replaced", "req-severe-new", "req-detected", "req-clean", "req-legacy"},
			wantStatQuota: 1650,
		},
		{
			filter:        LogDataMaskingFilterSevereNew,
			wantRequests:  []string{"req-severe-new"},
			wantStatQuota: 600,
		},
		{
			filter:        LogDataMaskingFilterHit,
			wantRequests:  []string{"req-replaced", "req-severe-new", "req-detected"},
			wantStatQuota: 1300,
		},
		{
			filter:        LogDataMaskingFilterIncomplete,
			wantRequests:  []string{"req-incomplete"},
			wantStatQuota: 50,
		},
		{
			filter:        LogDataMaskingFilterReplaced,
			wantRequests:  []string{"req-replaced", "req-severe-new"},
			wantStatQuota: 1000,
		},
		{
			filter:        LogDataMaskingFilterClean,
			wantRequests:  []string{"req-clean"},
			wantStatQuota: 200,
		},
	}

	for _, tc := range cases {
		logs, total, err := GetAllLogs(LogFilter{DataMasking: tc.filter}, 0, 20)
		require.NoError(t, err, "filter=%q", tc.filter)
		assert.EqualValues(t, len(tc.wantRequests), total, "filter=%q", tc.filter)
		got := make([]string, 0, len(logs))
		for _, item := range logs {
			got = append(got, item.RequestId)
		}
		assert.Equal(t, tc.wantRequests, got, "filter=%q", tc.filter)

		stat, err := SumUsedQuota(LogTypeConsume, now-60, now+60, "", "", "", 0, "", tc.filter)
		require.NoError(t, err, "stat filter=%q", tc.filter)
		assert.Equal(t, tc.wantStatQuota, stat.Quota, "stat filter=%q", tc.filter)
		assert.Equal(t, len(tc.wantRequests), stat.Rpm, "stat rpm filter=%q", tc.filter)
	}

	_, _, err := GetAllLogs(LogFilter{DataMasking: "invalid-mode"}, 0, 20)
	require.Error(t, err)
	assert.Equal(t, "Invalid data masking filter", err.Error())

	_, err = SumUsedQuota(LogTypeConsume, now-60, now+60, "", "", "", 0, "", "invalid-mode")
	require.Error(t, err)
	assert.Equal(t, "Invalid data masking filter", err.Error())

	// Non-admin user log query ignores data_masking because controller leaves DataMasking empty.
	userLogs, userTotal, err := GetUserLogs(7, LogFilter{}, 0, 20)
	require.NoError(t, err)
	assert.EqualValues(t, 6, userTotal)
	assert.True(t, slices.ContainsFunc(userLogs, func(item *Log) bool { return item.RequestId == "req-legacy" }))

	// On PostgreSQL, verify the partial index idx_logs_data_masking_hit serves
	// severe_new and hit filters in (created_at DESC, id DESC) order without a Sort node.
	if dialect == "postgres" {
		for _, sqlQuery := range []string{
			`EXPLAIN SELECT * FROM "logs" WHERE "logs"."data_masking_state" >= 2 AND "logs"."data_masking_state" IN (2, 3, 5) ORDER BY "logs"."created_at" DESC, "logs"."id" DESC LIMIT 20`,
			`EXPLAIN SELECT * FROM "logs" WHERE "logs"."data_masking_state" >= 2 AND "logs"."data_masking_state" = 5 ORDER BY "logs"."created_at" DESC, "logs"."id" DESC LIMIT 20`,
		} {
			var planLines []string
			require.NoError(t, db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Exec("SET LOCAL enable_seqscan = off").Error; err != nil {
					return err
				}
				return tx.Raw(sqlQuery).Scan(&planLines).Error
			}))
			planText := strings.Join(planLines, "\n")
			assert.Contains(t, planText, logDataMaskingIndexName)
			assert.NotContains(t, planText, "Sort")
		}
	}
}

func TestLogDataMaskingMigrationAndFilterSQLite(t *testing.T) {
	recorder := &migrationSQLRecorder{}
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: recorder})
	require.NoError(t, err)
	runLogDataMaskingMigrationAndFilterSuite(t, db, recorder, "sqlite")
}

func TestLogDataMaskingMigrationAndFilterConfiguredDatabases(t *testing.T) {
	tests := []struct {
		name      string
		env       string
		dialector func(string) gorm.Dialector
	}{
		{name: "mysql", env: "TEST_MYSQL_DSN", dialector: func(dsn string) gorm.Dialector { return mysql.Open(dsn) }},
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
			recorder := &migrationSQLRecorder{}
			db, err := gorm.Open(tc.dialector(dsn), &gorm.Config{Logger: recorder})
			require.NoError(t, err)
			sqlDB, err := db.DB()
			require.NoError(t, err)
			t.Cleanup(func() { _ = sqlDB.Close() })
			runLogDataMaskingMigrationAndFilterSuite(t, db, recorder, tc.name)
		})
	}
}
