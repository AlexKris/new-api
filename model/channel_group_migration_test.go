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

type legacyChannelGroup struct {
	Channel `gorm:"embedded"`
	Group   string `gorm:"column:group;type:varchar(64);default:'default'"`
}

func (legacyChannelGroup) TableName() string { return "channels" }

func TestChannelGroupSchemaUsesVarchar255(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	statement := &gorm.Statement{DB: db}
	require.NoError(t, statement.Parse(&Channel{}))
	field := statement.Schema.LookUpField("Group")
	require.NotNil(t, field)
	assert.Equal(t, "varchar(255)", field.TagSettings["TYPE"])
	assert.False(t, field.IgnoreMigration)
	assert.True(t, field.Creatable)
	assert.True(t, field.Updatable)
	assert.True(t, field.Readable)

	require.NoError(t, statement.Parse(&existingChannelMigration{}))
	field = statement.Schema.LookUpField("Group")
	require.NotNil(t, field)
	assert.True(t, field.IgnoreMigration)
}

func TestChannelInfoValueUsesJSONText(t *testing.T) {
	value, err := (ChannelInfo{IsMultiKey: true, MultiKeySize: 2}).Value()
	require.NoError(t, err)
	jsonText, ok := value.(string)
	require.True(t, ok, "database/json columns must receive text instead of PostgreSQL bytea")
	assert.JSONEq(t, `{"is_multi_key":true,"multi_key_size":2,"multi_key_status_list":null,"multi_key_polling_index":0,"multi_key_mode":""}`, jsonText)
}

func TestChannelGroupMigrationSQLiteAddsColumn(t *testing.T) {
	recorder := &migrationSQLRecorder{}
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: recorder})
	require.NoError(t, err)

	previousDB := DB
	previousMainType := common.MainDatabaseType()
	previousLogType := common.LogDatabaseType()
	DB = db
	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)
	initCol()
	t.Cleanup(func() {
		DB = previousDB
		common.SetDatabaseTypes(previousMainType, previousLogType)
		initCol()
	})

	require.NoError(t, db.AutoMigrate(&Channel{}))
	assert.True(t, db.Migrator().HasColumn(&channelGroupMigrationColumn{}, "Group"))
	require.NoError(t, migrateChannelGroupToVarchar255())
	assert.True(t, db.Migrator().HasColumn(&channelGroupMigrationColumn{}, "Group"))

	group := strings.Repeat("g", 255)
	require.NoError(t, db.Create(&Channel{Name: "migration-test", Group: group}).Error)
	var channel Channel
	require.NoError(t, db.First(&channel).Error)
	assert.Equal(t, group, channel.Group)

	recorder.reset()
	require.NoError(t, migrateChannelGroupToVarchar255())
	assert.Empty(t, recorder.schemaMutations(), "a repeated migration must be idempotent")
}

func TestChannelGroupMigrationConfiguredDatabases(t *testing.T) {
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
			recorder := &migrationSQLRecorder{}
			db, err := gorm.Open(test.dialector(dsn), &gorm.Config{Logger: recorder})
			require.NoError(t, err)
			if db.Migrator().HasTable("channels") {
				t.Skip("refusing to modify an external database that already has a channels table")
			}

			previousDB := DB
			previousMainType := common.MainDatabaseType()
			previousLogType := common.LogDatabaseType()
			DB = db
			common.SetDatabaseTypes(test.dbType, test.dbType)
			initCol()
			t.Cleanup(func() {
				_ = db.Migrator().DropTable("channels")
				if sqlDB, dbErr := db.DB(); dbErr == nil {
					_ = sqlDB.Close()
				}
				DB = previousDB
				common.SetDatabaseTypes(previousMainType, previousLogType)
				initCol()
			})

			require.NoError(t, db.AutoMigrate(&legacyChannelGroup{}))
			legacyValue := strings.Repeat("g", 64)
			require.NoError(t, db.Create(&legacyChannelGroup{
				Channel: Channel{Name: "legacy-channel", Key: "legacy-key"},
				Group:   legacyValue,
			}).Error)
			require.NoError(t, migrateChannelGroupToVarchar255())
			require.NoError(t, db.AutoMigrate(&existingChannelMigration{}))
			require.NoError(t, migrateChannelGroupToVarchar255())

			columnTypes, err := db.Migrator().ColumnTypes(&legacyChannelGroup{})
			require.NoError(t, err)
			var found bool
			for _, columnType := range columnTypes {
				if !strings.EqualFold(columnType.Name(), "group") {
					continue
				}
				found = true
				length, ok := columnType.Length()
				require.True(t, ok)
				assert.GreaterOrEqual(t, length, int64(255))
			}
			assert.True(t, found)

			var row legacyChannelGroup
			require.NoError(t, db.First(&row).Error)
			assert.Equal(t, legacyValue, row.Group)

			switch test.dbType {
			case common.DatabaseTypeMySQL:
				require.NoError(t, db.Exec("ALTER TABLE channels MODIFY COLUMN `group` varchar(512) DEFAULT 'default'").Error)
			case common.DatabaseTypePostgreSQL:
				require.NoError(t, db.Exec(`ALTER TABLE channels ALTER COLUMN "group" TYPE text`).Error)
			}
			require.NoError(t, db.AutoMigrate(&existingChannelMigration{}))
			require.NoError(t, migrateChannelGroupToVarchar255())
			columnTypes, err = db.Migrator().ColumnTypes(&legacyChannelGroup{})
			require.NoError(t, err)
			for _, columnType := range columnTypes {
				if !strings.EqualFold(columnType.Name(), "group") {
					continue
				}
				if test.dbType == common.DatabaseTypeMySQL {
					length, ok := columnType.Length()
					require.True(t, ok)
					assert.GreaterOrEqual(t, length, int64(512))
				} else {
					assert.Equal(t, "text", strings.ToLower(columnType.DatabaseTypeName()))
				}
			}

			recorder.reset()
			require.NoError(t, migrateChannelGroupToVarchar255())
			assert.Empty(t, recorder.schemaMutations(), "a repeated migration must be idempotent")
		})
	}
}
