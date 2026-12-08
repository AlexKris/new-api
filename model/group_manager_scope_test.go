package model

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type groupManagerMigrationLog struct {
	bytes.Buffer
}

func (writer *groupManagerMigrationLog) Printf(format string, args ...interface{}) {
	_, _ = fmt.Fprintf(&writer.Buffer, format+"\n", args...)
}

func containsGroupManagerScopeDDL(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		upper := strings.ToUpper(line)
		if strings.Contains(line, "group_manager_scopes") &&
			(strings.Contains(upper, "CREATE TABLE") || strings.Contains(upper, "ALTER TABLE") || strings.Contains(upper, "CREATE INDEX") || strings.Contains(upper, "CREATE UNIQUE INDEX")) {
			return true
		}
	}
	return false
}

func createGroupManagerTestUser(t *testing.T, username string, role int, accessToken *string) *User {
	t.Helper()
	user := &User{
		Username:    username,
		Password:    "hashed-password",
		Role:        role,
		Status:      common.UserStatusEnabled,
		Group:       "default",
		AuthVersion: 1,
		AccessToken: accessToken,
		AffCode:     username + "-aff",
	}
	require.NoError(t, DB.Create(user).Error)
	return user
}

func TestReplaceGroupManagerScopesReplacesAtomicallyAndRevokesPAT(t *testing.T) {
	truncateTables(t)
	pat := "manager-pat"
	user := createGroupManagerTestUser(t, "scope-manager", common.RoleCommonUser, &pat)

	result, err := ReplaceGroupManagerScopes(user.Id, []string{"project", "default"})
	require.NoError(t, err)
	assert.True(t, result.Changed)
	assert.Empty(t, result.Before)
	assert.Equal(t, []string{"default", "project"}, result.After)
	assert.EqualValues(t, 2, result.AuthVersion)

	groups, err := GetGroupManagerScopes(user.Id)
	require.NoError(t, err)
	assert.Equal(t, []string{"default", "project"}, groups)

	var updated User
	require.NoError(t, DB.First(&updated, user.Id).Error)
	assert.Nil(t, updated.AccessToken)
	assert.EqualValues(t, 2, updated.AuthVersion)

	unchanged, err := ReplaceGroupManagerScopes(user.Id, []string{"project", "default"})
	require.NoError(t, err)
	assert.False(t, unchanged.Changed)
	assert.EqualValues(t, 0, unchanged.AuthVersion)
	require.NoError(t, DB.First(&updated, user.Id).Error)
	assert.EqualValues(t, 2, updated.AuthVersion)

	removed, err := ReplaceGroupManagerScopes(user.Id, nil)
	require.NoError(t, err)
	assert.True(t, removed.Changed)
	assert.Equal(t, []string{"default", "project"}, removed.Before)
	assert.Empty(t, removed.After)
	assert.EqualValues(t, 3, removed.AuthVersion)
	hasScopes, err := HasGroupManagerScopes(user.Id)
	require.NoError(t, err)
	assert.False(t, hasScopes)
}

func TestReplaceGroupManagerScopesRejectsInvalidAssignments(t *testing.T) {
	truncateTables(t)
	commonUser := createGroupManagerTestUser(t, "scope-common", common.RoleCommonUser, nil)
	adminUser := createGroupManagerTestUser(t, "scope-admin", common.RoleAdminUser, nil)

	tests := []struct {
		name   string
		userID int
		groups []string
	}{
		{name: "blank", userID: commonUser.Id, groups: []string{" "}},
		{name: "reserved auto", userID: commonUser.Id, groups: []string{"AuTo"}},
		{name: "duplicate", userID: commonUser.Id, groups: []string{"project", "project"}},
		{name: "case-insensitive duplicate", userID: commonUser.Id, groups: []string{"project", "Project"}},
		{name: "too long", userID: commonUser.Id, groups: []string{strings.Repeat("组", 65)}},
		{name: "admin role", userID: adminUser.Id, groups: []string{"project"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := ReplaceGroupManagerScopes(test.userID, test.groups)
			require.Error(t, err)
		})
	}
}

func TestGroupManagerScopeUniqueIndexAllowsSharedGroupsButRejectsDuplicateAssignment(t *testing.T) {
	truncateTables(t)
	first := createGroupManagerTestUser(t, "scope-shared-first", common.RoleCommonUser, nil)
	second := createGroupManagerTestUser(t, "scope-shared-second", common.RoleCommonUser, nil)

	require.NoError(t, DB.Create(&GroupManagerScope{UserId: first.Id, GroupName: "project"}).Error)
	require.NoError(t, DB.Create(&GroupManagerScope{UserId: second.Id, GroupName: "project"}).Error)
	err := DB.Create(&GroupManagerScope{UserId: first.Id, GroupName: "project"}).Error
	require.Error(t, err)
}

func TestReplaceGroupManagerScopesRejectsEveryUndeletedToken(t *testing.T) {
	truncateTables(t)
	pat := "unchanged-pat"
	user := createGroupManagerTestUser(t, "scope-token-owner", common.RoleCommonUser, &pat)
	token := Token{
		UserId: user.Id, Name: "disabled-token", Key: "disabled-token-key",
		Status: common.TokenStatusDisabled, CreatedTime: 1, AccessedTime: 1, ExpiredTime: -1,
	}
	require.NoError(t, DB.Create(&token).Error)

	_, err := ReplaceGroupManagerScopes(user.Id, []string{"project"})
	require.Error(t, err)
	var conflict *GroupManagerScopeConflictError
	require.True(t, errors.As(err, &conflict))
	assert.Equal(t, []GroupManagerBlockingToken{{Id: token.Id, Status: common.TokenStatusDisabled}}, conflict.Tokens)

	var unchanged User
	require.NoError(t, DB.First(&unchanged, user.Id).Error)
	require.NotNil(t, unchanged.AccessToken)
	assert.Equal(t, pat, *unchanged.AccessToken)
	assert.EqualValues(t, 1, unchanged.AuthVersion)
	hasScopes, err := HasGroupManagerScopes(user.Id)
	require.NoError(t, err)
	assert.False(t, hasScopes)
}

func TestReplaceGroupManagerScopesTreatsBlankLegacyRowsAsNoEffectiveScope(t *testing.T) {
	truncateTables(t)
	user := createGroupManagerTestUser(t, "scope-blank-legacy", common.RoleCommonUser, nil)
	token := Token{
		UserId: user.Id, Name: "blocking-token", Key: "scope-blank-blocking-key",
		Status: common.TokenStatusEnabled, CreatedTime: 1, AccessedTime: 1, ExpiredTime: -1,
	}
	require.NoError(t, DB.Create(&token).Error)
	require.NoError(t, DB.Create(&GroupManagerScope{UserId: user.Id, GroupName: ""}).Error)

	_, err := ReplaceGroupManagerScopes(user.Id, []string{"project"})
	var conflict *GroupManagerScopeConflictError
	require.ErrorAs(t, err, &conflict)
	assert.Equal(t, []GroupManagerBlockingToken{{Id: token.Id, Status: common.TokenStatusEnabled}}, conflict.Tokens)

	require.NoError(t, DB.Delete(&token).Error)
	result, err := ReplaceGroupManagerScopes(user.Id, []string{"project"})
	require.NoError(t, err)
	assert.Empty(t, result.Before)
	assert.Equal(t, []string{"project"}, result.After)
	groups, err := GetGroupManagerScopes(user.Id)
	require.NoError(t, err)
	assert.Equal(t, []string{"project"}, groups)
}

func TestUserDeletionClearsGroupManagerScopes(t *testing.T) {
	truncateTables(t)
	softDeleted := createGroupManagerTestUser(t, "scope-soft-delete", common.RoleCommonUser, nil)
	hardDeleted := createGroupManagerTestUser(t, "scope-hard-delete", common.RoleCommonUser, nil)
	for _, user := range []*User{softDeleted, hardDeleted} {
		require.NoError(t, DB.Create(&GroupManagerScope{UserId: user.Id, GroupName: "project"}).Error)
	}

	_, err := softDeleted.Delete()
	require.NoError(t, err)
	_, err = hardDeleted.HardDelete()
	require.NoError(t, err)

	for _, userID := range []int{softDeleted.Id, hardDeleted.Id} {
		var count int64
		require.NoError(t, DB.Unscoped().Model(&GroupManagerScope{}).Where("user_id = ?", userID).Count(&count).Error)
		assert.Zero(t, count)
	}
}

func TestTokenScopeEnforcesOwnershipAndAtomicBatchDelete(t *testing.T) {
	truncateTables(t)
	firstUser := createGroupManagerTestUser(t, "token-scope-first", common.RoleCommonUser, nil)
	secondUser := createGroupManagerTestUser(t, "token-scope-second", common.RoleCommonUser, nil)
	firstToken := Token{UserId: firstUser.Id, Name: "first", Key: "scope-first-key", Status: common.TokenStatusEnabled}
	secondToken := Token{UserId: secondUser.Id, Name: "second", Key: "scope-second-key", Status: common.TokenStatusEnabled}
	require.NoError(t, DB.Create(&firstToken).Error)
	require.NoError(t, DB.Create(&secondToken).Error)

	owned, err := GetAllUserTokens(UserTokenScope(firstUser.Id), 0, 10, "id", "asc", TokenListFilters{})
	require.NoError(t, err)
	require.Len(t, owned, 1)
	assert.Equal(t, firstToken.Id, owned[0].Id)

	all, err := GetAllUserTokens(AllUserTokenScope(), 0, 10, "id", "asc", TokenListFilters{})
	require.NoError(t, err)
	assert.Len(t, all, 2)
	_, err = GetAllUserTokens(TokenScope{}, 0, 10, "id", "asc", TokenListFilters{})
	assert.ErrorIs(t, err, ErrTokenScopeDenied)

	count, err := BatchDeleteTokens([]int{firstToken.Id, secondToken.Id}, UserTokenScope(firstUser.Id))
	require.Error(t, err)
	assert.Equal(t, 1, count)
	var remaining int64
	require.NoError(t, DB.Model(&Token{}).Where("id IN ?", []int{firstToken.Id, secondToken.Id}).Count(&remaining).Error)
	assert.EqualValues(t, 2, remaining)

	count, err = BatchDeleteTokens([]int{firstToken.Id, secondToken.Id}, AllUserTokenScope())
	require.NoError(t, err)
	assert.Equal(t, 2, count)
	require.NoError(t, DB.Model(&Token{}).Where("id IN ?", []int{firstToken.Id, secondToken.Id}).Count(&remaining).Error)
	assert.Zero(t, remaining)
}

func TestTokenDeletionInvalidatesRedisBeforeReturning(t *testing.T) {
	truncateTables(t)
	useUserCacheMiniRedis(t)
	user := createGroupManagerTestUser(t, "token-delete-cache", common.RoleCommonUser, nil)
	first := Token{UserId: user.Id, Name: "first", Key: "delete-cache-first", Status: common.TokenStatusEnabled}
	second := Token{UserId: user.Id, Name: "second", Key: "delete-cache-second", Status: common.TokenStatusEnabled}
	third := Token{UserId: user.Id, Name: "third", Key: "delete-cache-third", Status: common.TokenStatusEnabled}
	for _, token := range []*Token{&first, &second, &third} {
		require.NoError(t, DB.Create(token).Error)
		require.NoError(t, cacheSetTokenForTest(*token))
		_, err := GetTokenByKey(token.Key, false)
		require.NoError(t, err)
	}

	require.NoError(t, DeleteTokenById(first.Id, UserTokenScope(user.Id)))
	_, err := GetTokenByKey(first.Key, false)
	require.Error(t, err)

	count, err := BatchDeleteTokens([]int{second.Id, third.Id}, AllUserTokenScope())
	require.NoError(t, err)
	assert.Equal(t, 2, count)
	for _, key := range []string{second.Key, third.Key} {
		_, err := GetTokenByKey(key, false)
		require.Error(t, err)
	}
}

func TestTokenCreationAndManagerAssignmentCannotBothCommit(t *testing.T) {
	previousDB, previousLogDB := DB, LOG_DB
	previousMainType, previousLogType := common.MainDatabaseType(), common.LogDatabaseType()
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared&_pragma=busy_timeout(5000)", strings.ReplaceAll(t.Name(), "/", "_"))
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	DB, LOG_DB = db, db
	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)
	require.NoError(t, db.AutoMigrate(&User{}, &Token{}, &GroupManagerScope{}, &UserAccessToken{}))
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(2)
	t.Cleanup(func() {
		DB, LOG_DB = previousDB, previousLogDB
		common.SetDatabaseTypes(previousMainType, previousLogType)
		_ = sqlDB.Close()
	})

	user := createGroupManagerTestUser(t, "scope-concurrent", common.RoleCommonUser, nil)
	token := Token{UserId: user.Id, Name: "concurrent", Key: "scope-concurrent-key", Status: common.TokenStatusEnabled}
	start := make(chan struct{})
	var waitGroup sync.WaitGroup
	waitGroup.Add(2)
	var tokenErr, scopeErr error
	go func() {
		defer waitGroup.Done()
		<-start
		tokenErr = token.InsertWithManagementScope(UserTokenScope(user.Id), true)
	}()
	go func() {
		defer waitGroup.Done()
		<-start
		_, scopeErr = ReplaceGroupManagerScopes(user.Id, []string{"project"})
	}()
	close(start)
	waitGroup.Wait()

	var tokenCount, scopeCount int64
	require.NoError(t, db.Model(&Token{}).Where("user_id = ?", user.Id).Count(&tokenCount).Error)
	require.NoError(t, db.Model(&GroupManagerScope{}).Where("user_id = ?", user.Id).Count(&scopeCount).Error)
	assert.False(t, tokenCount > 0 && scopeCount > 0)
	assert.True(t, tokenErr == nil || scopeErr == nil, "both operations failed: token=%v scope=%v", tokenErr, scopeErr)
}

func runGroupManagerMigrationCompatibilityTest(t *testing.T, dialect string, dsn string) {
	t.Helper()
	previousDB, previousLogDB := DB, LOG_DB
	previousRedisEnabled := common.RedisEnabled
	previousMainType, previousLogType := common.MainDatabaseType(), common.LogDatabaseType()
	migrationLog := &groupManagerMigrationLog{}
	gormLogger := logger.New(log.New(migrationLog, "", 0), logger.Config{LogLevel: logger.Info})

	var (
		db     *gorm.DB
		dbType common.DatabaseType
		err    error
	)
	switch dialect {
	case "sqlite":
		dbType = common.DatabaseTypeSQLite
		db, err = gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: gormLogger})
	case "mysql":
		dbType = common.DatabaseTypeMySQL
		db, err = gorm.Open(mysql.Open(dsn), &gorm.Config{Logger: gormLogger})
	case "postgres":
		dbType = common.DatabaseTypePostgreSQL
		db, err = gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: gormLogger})
	default:
		t.Fatalf("unsupported dialect %q", dialect)
	}
	require.NoError(t, err)
	for _, table := range []any{&User{}, &Token{}, &QuotaData{}, &GroupManagerScope{}, &UserAccessToken{}} {
		require.False(t, db.Migrator().HasTable(table), "compatibility test requires an empty database")
	}
	DB, LOG_DB = db, db
	common.RedisEnabled = false
	common.SetDatabaseTypes(dbType, dbType)
	initCol()
	created := false
	t.Cleanup(func() {
		if created {
			_ = db.Migrator().DropTable(&QuotaData{}, &Token{}, &GroupManagerScope{}, &UserAccessToken{}, &User{})
		}
		DB, LOG_DB = previousDB, previousLogDB
		common.RedisEnabled = previousRedisEnabled
		common.SetDatabaseTypes(previousMainType, previousLogType)
		initCol()
		sqlDB, dbErr := db.DB()
		if dbErr == nil {
			_ = sqlDB.Close()
		}
	})

	migrationLog.Reset()
	require.NoError(t, db.AutoMigrate(&User{}, &Token{}, &QuotaData{}, &UserAccessToken{}, groupManagerScopeAutoMigrationModel()))
	require.NoError(t, ensureGroupManagerScopeIndexes())
	created = true
	assert.True(t, containsGroupManagerScopeDDL(migrationLog.String()), "first migration did not create scope table:\n%s", migrationLog.String())
	assert.True(t, db.Migrator().HasIndex(&GroupManagerScope{}, "idx_group_manager_scope"))
	assert.True(t, db.Migrator().HasIndex(&GroupManagerScope{}, "idx_group_manager_scope_group_name"))

	migrationLog.Reset()
	require.NoError(t, db.AutoMigrate(&User{}, &Token{}, &QuotaData{}, &UserAccessToken{}, groupManagerScopeAutoMigrationModel()))
	require.NoError(t, ensureGroupManagerScopeIndexes())
	assert.False(t, containsGroupManagerScopeDDL(migrationLog.String()), "second migration repeated scope DDL:\n%s", migrationLog.String())

	first := createGroupManagerTestUser(t, "migration-first-"+dialect, common.RoleCommonUser, nil)
	second := createGroupManagerTestUser(t, "migration-second-"+dialect, common.RoleCommonUser, nil)
	_, err = ReplaceGroupManagerScopes(first.Id, []string{"project"})
	require.NoError(t, err)
	_, err = ReplaceGroupManagerScopes(second.Id, []string{"project"})
	require.NoError(t, err)
	require.Error(t, db.Create(&GroupManagerScope{UserId: first.Id, GroupName: "project"}).Error)

	token := Token{UserId: 999, Name: "migration-person", Key: "migration-key-" + dialect, Status: common.TokenStatusEnabled}
	require.NoError(t, db.Create(&token).Error)
	require.NoError(t, db.Create(&QuotaData{
		CreatedAt: 1200, UseGroup: "project", TokenID: token.Id, Count: 2, TokenUsed: 30, Quota: 300,
	}).Error)
	usage, err := GetManagedGroupTokenUsage([]string{"project"}, 1000, 2000, ManagedGroupUsageFilter{})
	require.NoError(t, err)
	require.Len(t, usage.Items, 1)
	assert.Equal(t, "migration-person", usage.Items[0].TokenName)
	assert.EqualValues(t, 2, usage.Summary.RequestCount)
	assert.EqualValues(t, 30, usage.Summary.TokenUsed)
	assert.EqualValues(t, 300, usage.Summary.Quota)
}

func TestGroupManagerMigrationCompatibilitySQLite(t *testing.T) {
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	runGroupManagerMigrationCompatibilityTest(t, "sqlite", dsn)
}

func TestGroupManagerMigrationCompatibilityMySQL(t *testing.T) {
	dsn := os.Getenv("TEST_CUSTOM4_MYSQL_DSN")
	if dsn == "" {
		t.Skip("set TEST_CUSTOM4_MYSQL_DSN to run MySQL compatibility test")
	}
	runGroupManagerMigrationCompatibilityTest(t, "mysql", dsn)
}

func TestGroupManagerMigrationCompatibilityPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_CUSTOM4_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set TEST_CUSTOM4_POSTGRES_DSN to run PostgreSQL compatibility test")
	}
	runGroupManagerMigrationCompatibilityTest(t, "postgres", dsn)
}
