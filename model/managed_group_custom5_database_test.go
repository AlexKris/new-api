package model

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/clickhouse"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func runManagedGroupCustom5DatabaseTest(t *testing.T, dialect string, dsn string) {
	t.Helper()
	var (
		db     *gorm.DB
		dbType common.DatabaseType
		err    error
	)
	switch dialect {
	case "sqlite":
		db, err = gorm.Open(sqlite.Open(dsn), &gorm.Config{})
		dbType = common.DatabaseTypeSQLite
	case "mysql":
		db, err = gorm.Open(mysql.Open(dsn), &gorm.Config{})
		dbType = common.DatabaseTypeMySQL
	case "postgres":
		db, err = gorm.Open(postgres.New(postgres.Config{DSN: dsn, PreferSimpleProtocol: true}), &gorm.Config{})
		dbType = common.DatabaseTypePostgreSQL
	default:
		t.Fatalf("unsupported dialect %q", dialect)
	}
	require.NoError(t, err)
	for _, table := range []any{&Token{}, &QuotaData{}, &Log{}} {
		require.False(t, db.Migrator().HasTable(table), "custom.5 compatibility test requires an empty database")
	}

	previousDB, previousLogDB := DB, LOG_DB
	previousMainType, previousLogType := common.MainDatabaseType(), common.LogDatabaseType()
	DB, LOG_DB = db, db
	common.SetDatabaseTypes(dbType, dbType)
	initCol()
	t.Cleanup(func() {
		_ = db.Migrator().DropTable(&Log{}, &QuotaData{}, &Token{})
		DB, LOG_DB = previousDB, previousLogDB
		common.SetDatabaseTypes(previousMainType, previousLogType)
		initCol()
		sqlDB, dbErr := db.DB()
		if dbErr == nil {
			_ = sqlDB.Close()
		}
	})

	require.NoError(t, db.AutoMigrate(&Token{}, &QuotaData{}, &Log{}))
	token := Token{UserId: 100, Name: "custom5-person", Key: "custom5-key-" + dialect, Status: common.TokenStatusEnabled}
	require.NoError(t, db.Create(&token).Error)
	require.NoError(t, db.Create(&[]QuotaData{
		{CreatedAt: 1200, UseGroup: "proj-a", TokenID: token.Id, ModelName: "model-a", Count: 2, TokenUsed: 20, Quota: 200},
		{CreatedAt: 1200, UseGroup: "proj-a", TokenID: token.Id, ModelName: "model-b", Count: 3, TokenUsed: 30, Quota: 300},
		{CreatedAt: 1200, UseGroup: "Proj-A", TokenID: token.Id, ModelName: "model-a", Count: 50, TokenUsed: 500, Quota: 5000},
	}).Error)
	require.NoError(t, db.Create(&[]Log{
		{CreatedAt: 1300, Type: LogTypeConsume, TokenId: token.Id, TokenName: "custom5-person", ModelName: "model-a", Group: "proj-a", RequestId: "exact-consume"},
		{CreatedAt: 1290, Type: LogTypeError, TokenId: token.Id, TokenName: "custom5-person", ModelName: "model-b", Group: "proj-a", RequestId: "exact-error"},
		{CreatedAt: 1280, Type: LogTypeConsume, TokenId: token.Id, Group: "Proj-A", RequestId: "case-variant"},
		{CreatedAt: 1270, Type: LogTypeError, TokenId: token.Id, Group: "auto", RequestId: "auto-group"},
		{CreatedAt: 1260, Type: LogTypeConsume, TokenId: 0, Group: "proj-a", RequestId: "zero-token"},
	}).Error)

	usage, err := GetManagedGroupTokenUsage([]string{"proj-a"}, 1000, 2000, ManagedGroupUsageFilter{})
	require.NoError(t, err)
	require.Len(t, usage.Items, 2)
	assert.EqualValues(t, 5, usage.Summary.RequestCount)
	assert.EqualValues(t, 50, usage.Summary.TokenUsed)
	assert.EqualValues(t, 500, usage.Summary.Quota)
	assert.ElementsMatch(t, []string{"model-a", "model-b"}, []string{usage.Items[0].ModelName, usage.Items[1].ModelName})

	logs, hasMore, err := GetManagedGroupLogs([]string{"proj-a"}, ManagedGroupLogFilter{
		StartTime: 1000,
		EndTime:   2000,
		Types:     []int{LogTypeConsume, LogTypeError},
		PageSize:  20,
	})
	require.NoError(t, err)
	assert.False(t, hasMore)
	require.Len(t, logs, 2)
	assert.Equal(t, []string{"exact-consume", "exact-error"}, []string{logs[0].RequestID, logs[1].RequestID})

	if dialect == "mysql" {
		var usagePlan []struct {
			PossibleKeys string `gorm:"column:possible_keys"`
			Key          string `gorm:"column:key"`
		}
		require.NoError(t, db.Raw(`EXPLAIN SELECT token_id, model_name, use_group, SUM(count)
			FROM quota_data
			WHERE created_at BETWEEN ? AND ? AND use_group IN (?) AND BINARY use_group IN (?) AND token_id <> 0
			GROUP BY token_id, model_name, use_group LIMIT 5001`, 1000, 2000, "proj-a", "proj-a").Scan(&usagePlan).Error)
		require.NotEmpty(t, usagePlan)
		assert.Contains(t, usagePlan[0].PossibleKeys, "idx_quota_data_use_group")

		var logPlan []struct {
			PossibleKeys string `gorm:"column:possible_keys"`
			Key          string `gorm:"column:key"`
		}
		require.NoError(t, db.Raw("EXPLAIN SELECT created_at, request_id FROM logs WHERE created_at BETWEEN ? AND ? AND "+logGroupCol+" IN (?) AND BINARY "+logGroupCol+" IN (?) AND type IN (?, ?) AND token_id <> 0 LIMIT 21", 1000, 2000, "proj-a", "proj-a", LogTypeConsume, LogTypeError).Scan(&logPlan).Error)
		require.NotEmpty(t, logPlan)
		assert.Contains(t, logPlan[0].PossibleKeys, "idx_logs_group")
		t.Logf("MySQL usage EXPLAIN: %+v", usagePlan)
		t.Logf("MySQL log EXPLAIN: %+v", logPlan)
		return
	}

	var planRows []map[string]interface{}
	if dialect == "sqlite" {
		require.NoError(t, db.Raw("EXPLAIN QUERY PLAN SELECT token_id FROM quota_data WHERE created_at BETWEEN ? AND ? AND use_group IN (?)", 1000, 2000, "proj-a").Scan(&planRows).Error)
	} else {
		require.NoError(t, db.Raw("EXPLAIN SELECT token_id FROM quota_data WHERE created_at BETWEEN ? AND ? AND use_group IN (?)", 1000, 2000, "proj-a").Scan(&planRows).Error)
	}
	t.Logf("%s usage EXPLAIN: %+v", dialect, planRows)
}

func TestManagedGroupCustom5DatabaseSQLite(t *testing.T) {
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	runManagedGroupCustom5DatabaseTest(t, "sqlite", dsn)
}

func TestManagedGroupCustom5KeepsMainAndLogDialectBranchesSeparate(t *testing.T) {
	truncateTables(t)
	previousMainType, previousLogType := common.MainDatabaseType(), common.LogDatabaseType()
	t.Cleanup(func() {
		common.SetDatabaseTypes(previousMainType, previousLogType)
		initCol()
	})
	token := Token{UserId: 1, Name: "dialect-person", Key: "dialect-key", Status: common.TokenStatusEnabled}
	require.NoError(t, DB.Create(&token).Error)
	require.NoError(t, DB.Create(&QuotaData{CreatedAt: 1200, UseGroup: "project", TokenID: token.Id, ModelName: "model-a", Count: 1}).Error)
	require.NoError(t, LOG_DB.Create(&Log{CreatedAt: 1200, Type: LogTypeConsume, TokenId: token.Id, Group: "project", RequestId: "dialect-request"}).Error)

	common.SetDatabaseTypes(common.DatabaseTypeMySQL, common.DatabaseTypeSQLite)
	initCol()
	logs, _, err := GetManagedGroupLogs([]string{"project"}, ManagedGroupLogFilter{
		StartTime: 1000,
		EndTime:   2000,
		Types:     []int{LogTypeConsume},
		PageSize:  20,
	})
	require.NoError(t, err)
	require.Len(t, logs, 1)

	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeMySQL)
	initCol()
	usage, err := GetManagedGroupTokenUsage([]string{"project"}, 1000, 2000, ManagedGroupUsageFilter{})
	require.NoError(t, err)
	require.Len(t, usage.Items, 1)
}

func TestManagedGroupCustom5DatabaseMySQL(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_CUSTOM5_MYSQL_DSN"))
	if dsn == "" {
		t.Skip("set TEST_CUSTOM5_MYSQL_DSN to run the MySQL custom.5 query test")
	}
	runManagedGroupCustom5DatabaseTest(t, "mysql", dsn)
}

func TestManagedGroupCustom5DatabasePostgres(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_CUSTOM5_POSTGRES_DSN"))
	if dsn == "" {
		t.Skip("set TEST_CUSTOM5_POSTGRES_DSN to run the PostgreSQL custom.5 query test")
	}
	runManagedGroupCustom5DatabaseTest(t, "postgres", dsn)
}

func TestManagedGroupCustom5DatabaseClickHouse(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_CUSTOM5_CLICKHOUSE_DSN"))
	if dsn == "" {
		t.Skip("set TEST_CUSTOM5_CLICKHOUSE_DSN to run the ClickHouse custom.5 query test")
	}
	db, err := gorm.Open(clickhouse.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	var tableCount int
	require.NoError(t, db.Raw("SELECT count() FROM system.tables WHERE database = currentDatabase() AND name = 'logs'").Scan(&tableCount).Error)
	require.Zero(t, tableCount, "custom.5 ClickHouse test requires an empty database")

	previousLogDB := LOG_DB
	previousLogType := common.LogDatabaseType()
	LOG_DB = db
	common.SetLogDatabaseType(common.DatabaseTypeClickHouse)
	initCol()
	t.Cleanup(func() {
		_ = db.Exec("DROP TABLE IF EXISTS logs").Error
		LOG_DB = previousLogDB
		common.SetLogDatabaseType(previousLogType)
		initCol()
		sqlDB, dbErr := db.DB()
		if dbErr == nil {
			_ = sqlDB.Close()
		}
	})

	require.NoError(t, db.Exec(clickHouseLogCreateTableSQL(0)).Error)
	require.NoError(t, db.Exec("INSERT INTO logs (created_at, type, token_id, token_name, model_name, `group`, request_id) VALUES (?, ?, ?, ?, ?, ?, ?), (?, ?, ?, ?, ?, ?, ?), (?, ?, ?, ?, ?, ?, ?)",
		1300, LogTypeConsume, 1, "alice", "model-a", "project", "clickhouse-consume",
		1290, LogTypeError, 2, "bob", "model-b", "project", "clickhouse-error",
		1280, LogTypeConsume, 3, "outside", "model-c", "other", "clickhouse-outside",
	).Error)
	logs, hasMore, err := GetManagedGroupLogs([]string{"project"}, ManagedGroupLogFilter{
		StartTime: 1000,
		EndTime:   2000,
		Types:     []int{LogTypeConsume, LogTypeError},
		PageSize:  20,
	})
	require.NoError(t, err)
	assert.False(t, hasMore)
	require.Len(t, logs, 2)
	assert.Equal(t, []string{"clickhouse-consume", "clickhouse-error"}, []string{logs[0].RequestID, logs[1].RequestID})

	var explainRows []struct {
		Explain string `gorm:"column:explain"`
	}
	require.NoError(t, db.Raw("EXPLAIN indexes = 1 SELECT created_at, request_id FROM logs WHERE created_at BETWEEN ? AND ? AND `group` IN (?) AND type IN (?, ?) AND token_id <> 0 ORDER BY created_at DESC, request_id DESC LIMIT 21", 1000, 2000, "project", LogTypeConsume, LogTypeError).Scan(&explainRows).Error)
	require.NotEmpty(t, explainRows)
	t.Logf("ClickHouse EXPLAIN: %s", fmt.Sprint(explainRows))
}
