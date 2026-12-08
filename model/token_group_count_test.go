package model

import (
	"os"
	"strings"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestCountUserTokensByGroupSQLite(t *testing.T) {
	testCountUserTokensByGroup(t, sqlite.Open(":memory:"), common.DatabaseTypeSQLite)
}

func TestCountUserTokensByGroupConfiguredDatabases(t *testing.T) {
	tests := []struct {
		name      string
		env       string
		dbType    common.DatabaseType
		dialector func(string) gorm.Dialector
	}{
		{name: "mysql", env: "TEST_MYSQL_DSN", dbType: common.DatabaseTypeMySQL, dialector: func(dsn string) gorm.Dialector { return mysql.Open(dsn) }},
		{name: "postgres", env: "TEST_POSTGRES_DSN", dbType: common.DatabaseTypePostgreSQL, dialector: func(dsn string) gorm.Dialector {
			return postgres.New(postgres.Config{DSN: dsn, PreferSimpleProtocol: true})
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dsn := strings.TrimSpace(os.Getenv(test.env))
			if dsn == "" {
				t.Skip(test.env + " is not configured")
			}
			db, err := gorm.Open(test.dialector(dsn), &gorm.Config{})
			require.NoError(t, err)
			if db.Migrator().HasTable("tokens") {
				t.Skip("refusing to modify an external database that already has a tokens table")
			}
			testCountUserTokensByGroupWithDB(t, db, test.dbType)
		})
	}
}

func testCountUserTokensByGroup(t *testing.T, dialector gorm.Dialector, dbType common.DatabaseType) {
	t.Helper()
	db, err := gorm.Open(dialector, &gorm.Config{})
	require.NoError(t, err)
	testCountUserTokensByGroupWithDB(t, db, dbType)
}

func testCountUserTokensByGroupWithDB(t *testing.T, db *gorm.DB, dbType common.DatabaseType) {
	t.Helper()
	previousDB := DB
	previousMainType := common.MainDatabaseType()
	previousLogType := common.LogDatabaseType()
	DB = db
	common.SetDatabaseTypes(dbType, dbType)
	initCol()
	t.Cleanup(func() {
		_ = db.Migrator().DropTable(&Token{})
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
		DB = previousDB
		common.SetDatabaseTypes(previousMainType, previousLogType)
		initCol()
	})

	require.NoError(t, db.AutoMigrate(&Token{}))
	require.NoError(t, db.Create([]*Token{
		{UserId: 42, Name: "default", Key: "group-count-default", Group: ""},
		{UserId: 42, Name: "vip-enabled", Key: "group-count-vip-enabled", Group: "vip"},
		{UserId: 42, Name: "vip-disabled", Key: "group-count-vip-disabled", Group: "vip", Status: common.TokenStatusDisabled},
		{UserId: 7, Name: "other-user", Key: "group-count-other-user", Group: "vip"},
	}).Error)

	counts, err := CountUserTokensByGroup(UserTokenScope(42), []int{common.TokenStatusEnabled})
	require.NoError(t, err)
	countByGroup := make(map[string]int64, len(counts))
	for _, count := range counts {
		countByGroup[count.Group] = count.Count
	}
	assert.Equal(t, map[string]int64{"": 1, "vip": 1}, countByGroup)

	tokens, err := GetAllUserTokens(UserTokenScope(42), 0, 10, "group", "asc", TokenListFilters{
		Statuses: []int{common.TokenStatusEnabled},
	})
	require.NoError(t, err)
	require.Len(t, tokens, 2)
	assert.Equal(t, "default", tokens[0].Name)
	assert.Equal(t, "vip-enabled", tokens[1].Name)

	tokens, err = GetAllUserTokens(UserTokenScope(42), 0, 10, "name", "asc", TokenListFilters{
		Statuses: []int{common.TokenStatusEnabled},
		Groups:   []string{"vip"},
	})
	require.NoError(t, err)
	require.Len(t, tokens, 1)
	assert.Equal(t, "vip-enabled", tokens[0].Name)
}
