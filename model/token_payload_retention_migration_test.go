package model

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type tokenPayloadRetentionLegacy struct {
	Id                 int
	UserId             int    `gorm:"index"`
	Key                string `gorm:"type:varchar(128);uniqueIndex"`
	Status             int    `gorm:"default:1"`
	Name               string `gorm:"index"`
	CreatedTime        int64  `gorm:"bigint"`
	AccessedTime       int64  `gorm:"bigint"`
	ExpiredTime        int64  `gorm:"bigint;default:-1"`
	RemainQuota        int    `gorm:"default:0"`
	UnlimitedQuota     bool
	ModelLimitsEnabled bool
	ModelLimits        string  `gorm:"type:text"`
	AllowIps           *string `gorm:"default:''"`
	UsedQuota          int     `gorm:"default:0"`
	Group              string  `gorm:"default:''"`
	CrossGroupRetry    bool
	AutoGroups         string         `gorm:"type:text"`
	DeletedAt          gorm.DeletedAt `gorm:"index"`
}

func tokenPayloadRetentionSchemaDump(t *testing.T, db *gorm.DB, dialect string, tableName string) string {
	t.Helper()
	switch dialect {
	case "sqlite":
		var createSQL string
		require.NoError(t, db.Raw("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", tableName).Scan(&createSQL).Error)
		return createSQL
	case "mysql":
		var name, createSQL string
		require.NoError(t, db.Raw("SHOW CREATE TABLE `"+tableName+"`").Row().Scan(&name, &createSQL))
		return createSQL
	case "postgres":
		var columns []struct {
			Name         string `gorm:"column:column_name"`
			Type         string `gorm:"column:data_type"`
			Nullable     string `gorm:"column:is_nullable"`
			DefaultValue string `gorm:"column:column_default"`
		}
		require.NoError(t, db.Raw(`SELECT column_name, data_type, is_nullable,
			COALESCE(column_default, '<NULL>') AS column_default
			FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = ?
			ORDER BY ordinal_position`, tableName).Scan(&columns).Error)
		return fmt.Sprintf("%+v", columns)
	default:
		t.Fatalf("unsupported dialect %q", dialect)
		return ""
	}
}

// rootFlagColumns are the root-only token columns added after the legacy
// schema; each must arrive as a nullable column without a default.
var rootFlagColumns = []string{"disable_payload_retention", "data_masking_enabled"}

func testTokenPayloadRetentionMigration(t *testing.T, db *gorm.DB, recorder *migrationSQLRecorder, dialect string) {
	t.Helper()
	const tableName = "token_payload_retention_migration_test"
	require.False(t, db.Migrator().HasTable(tableName), "migration test table already exists")
	t.Cleanup(func() { _ = db.Migrator().DropTable(tableName) })

	require.NoError(t, db.Table(tableName).AutoMigrate(&tokenPayloadRetentionLegacy{}))
	require.NoError(t, db.Table(tableName).Create(&tokenPayloadRetentionLegacy{
		UserId:      1,
		Key:         "legacy-retention-key",
		Name:        "legacy-retention",
		ExpiredTime: -1,
	}).Error)

	recorder.reset()
	require.NoError(t, db.Table(tableName).AutoMigrate(&Token{}))
	firstMigrationDDL := recorder.schemaMutations()
	t.Logf("%s first migration DDL: %v", dialect, firstMigrationDDL)
	columnDDL := map[string]int{}
	for _, statement := range firstMigrationDDL {
		for _, column := range rootFlagColumns {
			if strings.Contains(strings.ToLower(statement), column) {
				columnDDL[column]++
			}
		}
	}
	assert.Equal(t, map[string]int{"disable_payload_retention": 1, "data_masking_enabled": 1}, columnDDL)

	if dialect == "sqlite" {
		var columns []struct {
			Name         string  `gorm:"column:name"`
			Type         string  `gorm:"column:type"`
			NotNull      int     `gorm:"column:notnull"`
			DefaultValue *string `gorm:"column:dflt_value"`
		}
		require.NoError(t, db.Raw("PRAGMA table_info("+tableName+")").Scan(&columns).Error)
		var found []string
		for _, column := range columns {
			if !slices.Contains(rootFlagColumns, strings.ToLower(column.Name)) {
				continue
			}
			found = append(found, strings.ToLower(column.Name))
			assert.Zero(t, column.NotNull, column.Name)
			assert.Nil(t, column.DefaultValue, column.Name)
			t.Logf("%s column %s: type=%s notnull=%d default=%v", dialect, column.Name, column.Type, column.NotNull, column.DefaultValue)
		}
		assert.ElementsMatch(t, rootFlagColumns, found)
	} else {
		columnTypes, err := db.Table(tableName).Migrator().ColumnTypes(&Token{})
		require.NoError(t, err)
		var found []string
		for _, columnType := range columnTypes {
			if !slices.Contains(rootFlagColumns, strings.ToLower(columnType.Name())) {
				continue
			}
			found = append(found, strings.ToLower(columnType.Name()))
			nullable, ok := columnType.Nullable()
			require.True(t, ok)
			assert.True(t, nullable, columnType.Name())
			defaultValue, hasDefault := columnType.DefaultValue()
			assert.False(t, hasDefault, "unexpected default value %q for %s", defaultValue, columnType.Name())
			t.Logf("%s column %s: type=%s nullable=%t default_present=%t default=%q", dialect, columnType.Name(), columnType.DatabaseTypeName(), nullable, hasDefault, defaultValue)
		}
		assert.ElementsMatch(t, rootFlagColumns, found)
	}
	t.Logf("%s table structure: %s", dialect, tokenPayloadRetentionSchemaDump(t, db, dialect, tableName))

	var migrated Token
	require.NoError(t, db.Table(tableName).Where("name = ?", "legacy-retention").First(&migrated).Error)
	assert.False(t, migrated.DisablePayloadRetention)
	assert.False(t, migrated.DataMaskingEnabled)

	recorder.reset()
	require.NoError(t, db.Table(tableName).AutoMigrate(&Token{}))
	secondMigrationDDL := recorder.schemaMutations()
	t.Logf("%s second migration DDL: %v", dialect, secondMigrationDDL)
	var secondRetentionDDL []string
	for _, statement := range secondMigrationDDL {
		for _, column := range rootFlagColumns {
			if strings.Contains(strings.ToLower(statement), column) {
				secondRetentionDDL = append(secondRetentionDDL, statement)
			}
		}
	}
	assert.Empty(t, secondRetentionDDL)
}

func TestTokenPayloadRetentionMigrationSQLite(t *testing.T) {
	recorder := &migrationSQLRecorder{}
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: recorder})
	require.NoError(t, err)
	testTokenPayloadRetentionMigration(t, db, recorder, "sqlite")
}

func TestTokenPayloadRetentionMigrationConfiguredDatabases(t *testing.T) {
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
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dsn := strings.TrimSpace(os.Getenv(test.env))
			if dsn == "" {
				t.Skip(test.env + " is not configured")
			}
			recorder := &migrationSQLRecorder{}
			db, err := gorm.Open(test.dialector(dsn), &gorm.Config{Logger: recorder})
			require.NoError(t, err)
			sqlDB, err := db.DB()
			require.NoError(t, err)
			t.Cleanup(func() { _ = sqlDB.Close() })
			testTokenPayloadRetentionMigration(t, db, recorder, test.name)
		})
	}
}
