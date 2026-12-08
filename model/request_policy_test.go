package model

import (
	"errors"
	"maps"
	"math"
	"os"
	"strconv"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

func TestRequestPolicyDatabaseMatrix(t *testing.T) {
	for _, dialect := range []string{"sqlite", "mysql", "postgres"} {
		t.Run(dialect, func(t *testing.T) {
			var driver gorm.Dialector
			switch dialect {
			case "sqlite":
				driver = sqlite.Open(":memory:")
			case "mysql":
				dsn := os.Getenv("TEST_MYSQL_DSN")
				if dsn == "" {
					t.Skip("TEST_MYSQL_DSN not configured")
				}
				driver = mysql.Open(dsn)
			case "postgres":
				dsn := os.Getenv("TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("TEST_POSTGRES_DSN not configured")
				}
				driver = postgres.Open(dsn)
			}
			db, err := gorm.Open(driver, &gorm.Config{NamingStrategy: schema.NamingStrategy{TablePrefix: "policy_test_"}})
			require.NoError(t, err)
			sqlDB, err := db.DB()
			require.NoError(t, err)
			sqlDB.SetMaxOpenConns(1)
			previousDB, previousType, previousSnapshot := DB, common.MainDatabaseType(), CurrentRequestPolicy()
			common.OptionMapRWMutex.Lock()
			previousOptions := maps.Clone(common.OptionMap)
			common.OptionMap = maps.Clone(previousSnapshot.Options)
			common.OptionMapRWMutex.Unlock()
			DB = db
			common.SetMainDatabaseType(common.DatabaseType(dialect))
			initCol()
			t.Cleanup(func() {
				require.NoError(t, db.Migrator().DropTable(&Option{}))
				for k, v := range previousSnapshot.Options {
					require.NoError(t, updateOptionMap(k, v))
				}
				requestPolicySnapshot.Store(previousSnapshot)
				common.OptionMapRWMutex.Lock()
				common.OptionMap = previousOptions
				common.OptionMapRWMutex.Unlock()
				DB = previousDB
				common.SetMainDatabaseType(previousType)
				initCol()
				require.NoError(t, sqlDB.Close())
			})
			require.NoError(t, db.AutoMigrate(&Option{}))
			var version string
			query := "SELECT version()"
			if dialect == "sqlite" {
				query = "SELECT sqlite_version()"
			}
			require.NoError(t, db.Raw(query).Scan(&version).Error)
			t.Logf("database version: %s", version)
			rules := `[{"name":"session","model_regex":[".*"],"key_sources":[{"type":"request_header","key":"X-Session"}],"ttl_seconds":0,"skip_retry_on_failure":false,"include_using_group":false,"param_override_template":{"temperature":0},"future_field":{"enabled":false}}]`
			require.NoError(t, UpdateRequestPolicyOptions(map[string]string{"RetryTimes": "2", "channel_affinity_setting.rules": rules}))
			assert.Equal(t, 2, CurrentRequestPolicy().RetryTimes)
			assert.Equal(t, 2, common.RetryTimes, "the runtime global follows the same write")
			require.NoError(t, UpdateOption("AutomaticRetryStatusCodes", "429,500-503"))
			assert.Equal(t, "429,500-503", CurrentRequestPolicy().Options["AutomaticRetryStatusCodes"])
			assert.Equal(t, "429,500-503", operation_setting.AutomaticRetryStatusCodesToString())
			assert.Error(t, UpdateRequestPolicyOptions(map[string]string{"request_policy_setting.mode": "off"}), "the removed mode switch is not a policy option")
			assert.False(t, CurrentRequestPolicy().Affinity.Rules[0].SkipRetryOnFailure)
			assert.Equal(t, rules, CurrentRequestPolicy().Options["channel_affinity_setting.rules"])
			verBeforeReload := CurrentRequestPolicy().Version
			loadOptionsFromDatabase()
			loadOptionsFromDatabase()
			assert.Equal(t, verBeforeReload, CurrentRequestPolicy().Version, "routine 60s option reloads with unchanged policy must not bump Version")
			assert.Equal(t, rules, CurrentRequestPolicy().Options["channel_affinity_setting.rules"], "legacy rule JSON survives reloads without dropping extension fields")
			require.NoError(t, UpdateRequestPolicyOptions(map[string]string{"channel_affinity_setting.session_mode": "strict"}))
			assert.Greater(t, CurrentRequestPolicy().Version, verBeforeReload, "real policy option update must bump Version")
			verAfterChange := CurrentRequestPolicy().Version
			loadOptionsFromDatabase()
			loadOptionsFromDatabase()
			assert.Equal(t, verAfterChange, CurrentRequestPolicy().Version, "repeated reloads after update must keep Version stable")
			assert.Equal(t, "strict", CurrentRequestPolicy().Affinity.SessionMode)
			assert.Equal(t, rules, CurrentRequestPolicy().Options["channel_affinity_setting.rules"], "a global mode never rewrites rule fields")
			snapshot := CurrentRequestPolicy()
			assert.Error(t, UpdateRequestPolicyOptions(map[string]string{"channel_affinity_setting.session_mode": "unknown"}))
			assert.Same(t, snapshot, CurrentRequestPolicy())
			for _, value := range []string{"-1", "1.5", "bad", strconv.Itoa(math.MaxInt)} {
				assert.Error(t, UpdateRequestPolicyOptions(map[string]string{"RetryTimes": value}))
				assert.Same(t, snapshot, CurrentRequestPolicy())
			}
			assert.Error(t, UpdateRequestPolicyOptions(map[string]string{"channel_affinity_setting.rules": "[", "RetryTimes": "8"}))
			assert.Same(t, snapshot, CurrentRequestPolicy())
			var option Option
			require.NoError(t, db.Where(map[string]any{"key": "RetryTimes"}).First(&option).Error)
			assert.Equal(t, "2", option.Value)
			require.NoError(t, db.Callback().Update().Before("gorm:update").Register("policy_fail", func(tx *gorm.DB) {
				if tx.Statement.Table == "policy_test_options" {
					tx.AddError(errors.New("save rejected"))
				}
			}))
			assert.Error(t, UpdateRequestPolicyOptions(map[string]string{"RetryTimes": "8", "channel_affinity_setting.session_mode": "off"}))
			assert.Same(t, snapshot, CurrentRequestPolicy())
			require.NoError(t, db.Callback().Update().Remove("policy_fail"))
			option = Option{}
			require.NoError(t, db.Where(map[string]any{"key": "RetryTimes"}).First(&option).Error)
			assert.Equal(t, "2", option.Value)
			loadOptionsFromDatabase()
			assert.Equal(t, "strict", CurrentRequestPolicy().Affinity.SessionMode, "a failed save keeps the persisted global mode")

			require.NoError(t, UpdateRequestPolicyOptions(map[string]string{
				"data_masking_setting.mode":               "replace",
				"data_masking_setting.all_tokens":         "true",
				"data_masking_setting.categories":         `["email"," phone ","email"]`,
				"data_masking_setting.replace_categories": `["phone","phone"]`,
				"data_masking_setting.max_body_bytes":     "4096",
				"data_masking_setting.dictionary":         `["projectx"]`,
			}))
			masking := operation_setting.DataMaskingSetting{
				Mode:              "replace",
				AllTokens:         true,
				Categories:        []string{"email", "phone"},
				ReplaceCategories: []string{"phone"},
				MaxBodyBytes:      4096,
				Dictionary:        []string{"projectx"},
			}
			assert.Equal(t, masking, CurrentRequestPolicy().DataMasking)
			assert.Equal(t, "replace", operation_setting.GetDataMaskingSetting().Mode, "the runtime global follows the same write")
			assert.True(t, operation_setting.GetDataMaskingSetting().AllTokens)
			assert.Equal(t, 4096, operation_setting.GetDataMaskingSetting().MaxBodyBytes)
			require.NoError(t, UpdateOption("data_masking_setting.mode", "off"))
			require.NoError(t, UpdateOption("data_masking_setting.all_tokens", "false"))
			assert.Equal(t, "off", CurrentRequestPolicy().DataMasking.Mode)
			assert.False(t, CurrentRequestPolicy().DataMasking.AllTokens)
			assert.Equal(t, "off", operation_setting.GetDataMaskingSetting().Mode)

			t.Setenv("DATA_MASKING_HMAC_KEY", "")
			common.OptionMapRWMutex.Lock()
			delete(common.OptionMap, dataMaskingHMACOptionKey)
			common.OptionMapRWMutex.Unlock()
			firstHMACKey := DataMaskingHMACKey()
			require.Len(t, firstHMACKey, 32)
			var hmacOption Option
			require.NoError(t, db.Where(map[string]any{"key": dataMaskingHMACOptionKey}).First(&hmacOption).Error)
			assert.Len(t, hmacOption.Value, 64)
			common.OptionMapRWMutex.Lock()
			delete(common.OptionMap, dataMaskingHMACOptionKey)
			common.OptionMapRWMutex.Unlock()
			assert.Equal(t, firstHMACKey, DataMaskingHMACKey(), "DataMaskingHMACSecret persists atomically and stays idempotent across restarts")
			snapshot = CurrentRequestPolicy()
			for _, values := range []map[string]string{
				{"data_masking_setting.mode": "block"},
				{"data_masking_setting.all_tokens": "maybe"},
				{"data_masking_setting.categories": `["email","future_rule"]`},
				{"data_masking_setting.replace_categories": `["phone","future_rule"]`},
				{"data_masking_setting.categories": `["email"`},
				{"data_masking_setting.max_body_bytes": "1.5"},
				{"data_masking_setting.dictionary": `"projectx"`},
				{"data_masking_setting.dictionary": `["星辰 => 星辰集团"]`},
				{"data_masking_setting.dictionary": `["星辰科技 => "]`},
				{"data_masking_setting.unknown": "1"},
			} {
				assert.Error(t, UpdateRequestPolicyOptions(values), values)
				assert.Same(t, snapshot, CurrentRequestPolicy())
			}
			require.NoError(t, db.Model(&Option{}).Where(map[string]any{"key": "data_masking_setting.categories"}).Update("value", `["email","future_rule"]`).Error)
			loadOptionsFromDatabase()
			loadOptionsFromDatabase()
			assert.Equal(t, []string{"email"}, CurrentRequestPolicy().DataMasking.Categories, "an unknown category is dropped at load")
			assert.Equal(t, "strict", CurrentRequestPolicy().Affinity.SessionMode, "and never drops the rest of the policy")
		})
	}
}
