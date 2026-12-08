package model

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/QuantumNous/new-api/setting/ratio_setting"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func runServiceGroupLifecycleSuite(t *testing.T, dialect string, dialector gorm.Dialector, dbType common.DatabaseType) {
	t.Helper()

	recorder := &migrationSQLRecorder{}
	db, err := gorm.Open(dialector, &gorm.Config{Logger: recorder})
	require.NoError(t, err)

	tables := []any{
		&ServiceGroup{},
		&ChannelGroup{},
		&GroupAlias{},
		&Option{},
		&Channel{},
		&Ability{},
		&Token{},
		&User{},
		&UserAccessToken{},
		&UserSession{},
		&GroupManagerScope{},
		&SubscriptionPlan{},
		&UserSubscription{},
		&Task{},
		&QuotaData{},
		&Log{},
		&AuditLog{},
	}
	for _, tbl := range tables {
		if db.Migrator().HasTable(tbl) {
			t.Skipf("refusing to run destructive test on %s database with existing table %T", dialect, tbl)
		}
	}

	prevDB, prevLogDB := DB, LOG_DB
	prevMainType, prevLogType := common.MainDatabaseType(), common.LogDatabaseType()
	prevMemCache := common.MemoryCacheEnabled
	prevGroupRatios := ratio_setting.GroupRatio2JSONString()
	prevNestedRatios := ratio_setting.GroupGroupRatio2JSONString()
	prevUsable := setting.UserUsableGroups2JSONString()
	prevTopup := common.TopupGroupRatio2JSONString()
	prevAuto := setting.AutoGroups2JsonString()
	prevRateLimit := setting.ModelRequestRateLimitGroup2JSONString()

	DB, LOG_DB = db, db
	common.SetDatabaseTypes(dbType, dbType)
	common.MemoryCacheEnabled = true
	initCol()

	t.Cleanup(func() {
		for _, tbl := range tables {
			_ = db.Migrator().DropTable(tbl)
		}
		if sqlDB, dbErr := db.DB(); dbErr == nil {
			_ = sqlDB.Close()
		}
		DB, LOG_DB = prevDB, prevLogDB
		common.SetDatabaseTypes(prevMainType, prevLogType)
		common.MemoryCacheEnabled = prevMemCache
		initCol()
		_ = ratio_setting.UpdateGroupRatioByJSONString(prevGroupRatios)
		_ = ratio_setting.UpdateGroupGroupRatioByJSONString(prevNestedRatios)
		_ = setting.UpdateUserUsableGroupsByJSONString(prevUsable)
		_ = common.UpdateTopupGroupRatioByJSONString(prevTopup)
		_ = setting.UpdateAutoGroupsByJsonString(prevAuto)
		_ = setting.UpdateModelRequestRateLimitGroupByJSONString(prevRateLimit)
		setting.ResetGroupStatusSnapshot()
	})

	migrateGroupSchema := func() {
		require.NoError(t, db.AutoMigrate(
			&ServiceGroup{},
			channelGroupAutoMigrationModel(),
			&GroupAlias{},
			channelAutoMigrationModel(),
			&Token{},
			groupManagerScopeAutoMigrationModel(),
		))
		require.NoError(t, ensureGroupManagerScopeIndexes())
		require.NoError(t, ensureChannelGroupIndexes())
	}

	migrateFixtureSchema := func() {
		migrateGroupSchema()
		require.NoError(t, db.AutoMigrate(
			&User{},
			&UserAccessToken{},
			&UserSession{},
			&Option{},
			&Ability{},
			&QuotaData{},
			&Log{},
			&AuditLog{},
			&Task{},
			&UserSubscription{},
		))
		if dbType == common.DatabaseTypeSQLite {
			require.NoError(t, ensureSubscriptionPlanTableSQLite())
		} else {
			require.NoError(t, db.AutoMigrate(&SubscriptionPlan{}))
		}
	}

	// 1. Simulate upgrading a legacy database with options + orphan channel group "other".
	migrateFixtureSchema()

	require.NoError(t, ratio_setting.UpdateGroupRatioByJSONString(`{"default":1,"team-alpha":1.2}`))
	require.NoError(t, setting.UpdateUserUsableGroupsByJSONString(`{"team-alpha":"R&D Dept 2","auto":"Smart fallback"}`))
	require.NoError(t, common.UpdateTopupGroupRatioByJSONString(`{"default":1,"team-alpha":0.95}`))
	require.NoError(t, setting.UpdateAutoGroupsByJsonString(`["team-alpha","default"]`))
	require.NoError(t, setting.UpdateModelRequestRateLimitGroupByJSONString(`{"team-alpha":[200,100]}`))

	chMain := Channel{Name: "ch-main", Type: 1, Key: "sk-ch1", Status: common.ChannelStatusEnabled, Models: "gpt-6.1-sol", Group: "team-alpha,default"}
	chDisabled := Channel{Name: "ch-disabled", Type: 1, Key: "sk-ch-dis", Status: common.ChannelStatusManuallyDisabled, Models: "gpt-6.1-sol", Group: "team-alpha"}
	chOrphan := Channel{Name: "ch-orphan", Type: 1, Key: "sk-ch2", Status: common.ChannelStatusEnabled, Models: "gpt-6.1-sol", Group: "other"}
	require.NoError(t, db.Create(&chMain).Error)
	require.NoError(t, chMain.AddAbilities(nil))
	require.NoError(t, db.Create(&chDisabled).Error)
	require.NoError(t, db.Create(&chOrphan).Error)
	require.NoError(t, chOrphan.AddAbilities(nil))

	usr := User{Username: "dev1", Password: "hashedpassword123", AffCode: "aff1", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, Group: "team-alpha"}
	mgr := User{Username: "mgr1", Password: "hashedpassword123", AffCode: "aff2", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, Group: "default"}
	require.NoError(t, db.Create(&usr).Error)
	require.NoError(t, db.Create(&mgr).Error)
	require.NoError(t, db.Create(&GroupManagerScope{UserId: mgr.Id, GroupName: "team-alpha"}).Error)

	tokDirect := Token{UserId: usr.Id, Name: "tok-direct", Key: "sk-tok-direct-" + dialect, Status: common.TokenStatusEnabled, Group: "team-alpha"}
	tokAuto := Token{UserId: usr.Id, Name: "tok-auto", Key: "sk-tok-auto-" + dialect, Status: common.TokenStatusEnabled, Group: "auto"}
	require.NoError(t, tokAuto.SetAutoGroups([]string{"team-alpha", "default"}))
	require.NoError(t, db.Create(&tokDirect).Error)
	require.NoError(t, db.Create(&tokAuto).Error)

	plan := SubscriptionPlan{Title: "Pro", PriceAmount: 10, Currency: "USD", DurationUnit: "month", DurationValue: 1, UpgradeGroup: "team-alpha", DowngradeGroup: "default"}
	require.NoError(t, db.Create(&plan).Error)
	pendingTask := Task{TaskID: "task-pending", Platform: "suno", UserId: usr.Id, Group: "team-alpha", Status: "IN_PROGRESS"}
	require.NoError(t, db.Create(&pendingTask).Error)

	// Historical logs & quota_data under old group name "team-alpha".
	require.NoError(t, db.Create(&QuotaData{CreatedAt: 1500, UseGroup: "team-alpha", TokenID: tokDirect.Id, ModelName: "gpt-6.1-sol", Count: 4, TokenUsed: 400, Quota: 4000}).Error)
	require.NoError(t, db.Create(&Log{CreatedAt: 1500, Type: LogTypeConsume, TokenId: tokDirect.Id, TokenName: tokDirect.Name, ModelName: "gpt-6.1-sol", Quota: 4000, Group: "team-alpha", RequestId: "hist-req-1"}).Error)

	// Run bootstrap twice AND migration twice to verify strict idempotency.
	require.NoError(t, BootstrapServiceGroupsIfNeeded())
	InitChannelCache()

	recorder.reset()
	migrateGroupSchema()
	require.NoError(t, BootstrapServiceGroupsIfNeeded())
	assert.Empty(t, recorder.schemaMutations(), "second startup/migration on %s must emit zero DDL mutations", dialect)

	overview, err := GetServiceGroupOverview()
	require.NoError(t, err)
	assert.True(t, overview.AutoSelectable)
	assert.Equal(t, "Smart fallback", overview.AutoDescription)

	byName := make(map[string]ServiceGroupItem, len(overview.Items))
	for _, it := range overview.Items {
		byName[it.Name] = it
	}
	require.Contains(t, byName, "default")
	require.Contains(t, byName, "team-alpha")
	require.Contains(t, byName, "other", "orphan channel group must be discovered and registered")
	assert.False(t, byName["other"].UserSelectable, "discovered orphan group must default to non-selectable")
	assert.EqualValues(t, 1, byName["other"].ChannelCount)

	dept := byName["team-alpha"]
	assert.EqualValues(t, 1, dept.EnabledTokenCount)
	assert.EqualValues(t, 1, dept.DirectTokenCount)
	assert.EqualValues(t, 1, dept.AutoTokenCount)
	assert.EqualValues(t, 2, dept.TokenCount, "both direct token and auto_groups token must be counted")
	assert.EqualValues(t, 1, dept.EnabledChannelCount, "only enabled channels count toward EnabledChannelCount")
	assert.EqualValues(t, 2, dept.ChannelCount, "total ChannelCount includes disabled channels for safe cascade")
	assert.EqualValues(t, 1, dept.EnabledUserCount)
	assert.EqualValues(t, 1, dept.UserCount)
	assert.EqualValues(t, 1, dept.ManagerCount)
	assert.EqualValues(t, 1, dept.SubscriptionPlanCount)

	// 2. Atomic rename "team-alpha" -> "team-beta" cascades everywhere & preserves log history via group_aliases.
	renamed, err := UpdateServiceGroup(dept.Id, ServiceGroupUpsertInput{
		Name:             "team-beta",
		Description:      "R&D Dept 2 Renamed",
		Status:           ServiceGroupStatusEnabled,
		Ratio:            1.5,
		HasTopupRatio:    true,
		TopupRatio:       0.9,
		UserSelectable:   true,
		AutoOrder:        dept.AutoOrder,
		RateLimitTotal:   300,
		RateLimitSuccess: 150,
	})
	require.NoError(t, err)
	assert.Equal(t, "team-beta", renamed.Name)
	assert.Equal(t, []string{"team-alpha"}, renamed.Aliases)
	assert.InDelta(t, 1.5, ratio_setting.GetGroupRatio("team-beta"), 1e-9)
	assert.False(t, ratio_setting.ContainsGroupRatio("team-alpha"))
	assert.Equal(t, []string{"team-beta", "default"}, setting.GetAutoGroups())

	var reloadedUser User
	require.NoError(t, db.First(&reloadedUser, usr.Id).Error)
	assert.Equal(t, "team-beta", reloadedUser.Group)

	var reloadedDirect, reloadedAuto Token
	require.NoError(t, db.First(&reloadedDirect, tokDirect.Id).Error)
	assert.Equal(t, "team-beta", reloadedDirect.Group)
	require.NoError(t, db.First(&reloadedAuto, tokAuto.Id).Error)
	autoArr, err := reloadedAuto.GetAutoGroups()
	require.NoError(t, err)
	assert.Equal(t, []string{"team-beta", "default"}, autoArr)

	var reloadedCh Channel
	require.NoError(t, db.First(&reloadedCh, chMain.Id).Error)
	assert.Equal(t, "team-beta,default", reloadedCh.Group)
	var oldAbilities int64
	require.NoError(t, db.Model(&Ability{}).Where(commonGroupCol+" = ?", "team-alpha").Count(&oldAbilities).Error)
	assert.Zero(t, oldAbilities)
	var newAbilities int64
	require.NoError(t, db.Model(&Ability{}).Where(commonGroupCol+" = ?", "team-beta").Count(&newAbilities).Error)
	assert.EqualValues(t, 2, newAbilities)
	var enabledAbilities int64
	require.NoError(t, db.Model(&Ability{}).Where(commonGroupCol+" = ? AND enabled = ?", "team-beta", true).Count(&enabledAbilities).Error)
	assert.EqualValues(t, 1, enabledAbilities, "disabled channel ability must stay enabled=false after group rename")

	scopes, err := GetGroupManagerScopes(mgr.Id)
	require.NoError(t, err)
	assert.Equal(t, []string{"team-beta"}, scopes)

	var reloadedPlan SubscriptionPlan
	require.NoError(t, db.First(&reloadedPlan, plan.Id).Error)
	assert.Equal(t, "team-beta", reloadedPlan.UpgradeGroup)

	var reloadedTask Task
	require.NoError(t, db.Where("task_id = ?", "task-pending").First(&reloadedTask).Error)
	assert.Equal(t, "team-beta", reloadedTask.Group)

	// Add new post-rename usage & log row and verify seamless merge with historical "team-alpha" rows!
	require.NoError(t, db.Create(&QuotaData{CreatedAt: 1600, UseGroup: "team-beta", TokenID: tokDirect.Id, ModelName: "gpt-6.1-sol", Count: 6, TokenUsed: 600, Quota: 6000}).Error)
	require.NoError(t, db.Create(&Log{CreatedAt: 1600, Type: LogTypeConsume, TokenId: tokDirect.Id, TokenName: tokDirect.Name, ModelName: "gpt-6.1-sol", Quota: 6000, Group: "team-beta", RequestId: "new-req-2"}).Error)

	usage, err := GetManagedGroupTokenUsage([]string{"team-beta"}, 1000, 2000, ManagedGroupUsageFilter{Group: "team-beta"})
	require.NoError(t, err)
	require.Len(t, usage.Items, 1, "historical and renamed quota_data buckets must merge into one item")
	assert.Equal(t, "team-beta", usage.Items[0].UseGroup)
	assert.EqualValues(t, 10, usage.Items[0].RequestCount)
	assert.EqualValues(t, 10000, usage.Summary.Quota)

	logs, _, err := GetManagedGroupLogs([]string{"team-beta"}, ManagedGroupLogFilter{
		StartTime: 1000,
		EndTime:   2000,
		Types:     []int{LogTypeConsume},
		Group:     "team-beta",
		PageSize:  20,
	})
	require.NoError(t, err)
	require.Len(t, logs, 2)
	assert.Equal(t, "team-beta", logs[0].Group)
	assert.Equal(t, "team-beta", logs[1].Group)

	// Main usage-logs filter, quota stats, and flow analytics also merge historical aliases!
	allLogs, totalLogs, err := GetAllLogs(LogFilter{
		Type:           LogTypeConsume,
		StartTimestamp: 1000,
		EndTimestamp:   2000,
		Group:          "team-beta",
	}, 0, 20)
	require.NoError(t, err)
	assert.EqualValues(t, 2, totalLogs)
	assert.Len(t, allLogs, 2)

	stat, err := SumUsedQuota(LogTypeConsume, 1000, 2000, "", "", "", 0, "team-beta")
	require.NoError(t, err)
	assert.Equal(t, 10000, stat.Quota)

	flowRows, err := GetFlowQuotaData(1000, 2000, "", usr.Id, common.RoleRootUser)
	require.NoError(t, err)
	require.Len(t, flowRows, 1, "flow quota data must merge pre-rename and post-rename rows")
	assert.Equal(t, "team-beta", flowRows[0].UseGroup)
	assert.Equal(t, 10, flowRows[0].Count)
	assert.Equal(t, 10000, flowRows[0].Quota)

	// Internal-only group (user_selectable=false) retains its description in snapshot while staying enabled.
	_, err = UpdateServiceGroup(dept.Id, ServiceGroupUpsertInput{
		Name:           "team-beta",
		Description:    "Internal Dept Only",
		Status:         ServiceGroupStatusEnabled,
		Ratio:          1.5,
		UserSelectable: false,
	})
	require.NoError(t, err)
	assert.Equal(t, "Internal Dept Only", setting.GetGroupDescription("team-beta"))
	assert.False(t, setting.IsGroupDisabled("team-beta"))
	assert.True(t, ratio_setting.ContainsGroupRatio("team-beta"))

	// 3. Disabling group flips IsGroupDisabled without losing references.
	_, err = UpdateServiceGroup(dept.Id, ServiceGroupUpsertInput{
		Name:           "team-beta",
		Description:    "R&D Dept 2 Renamed",
		Status:         ServiceGroupStatusDisabled,
		Ratio:          1.5,
		UserSelectable: true,
	})
	require.NoError(t, err)
	assert.True(t, setting.IsGroupDisabled("team-beta"))
	assert.False(t, ratio_setting.ContainsGroupRatio("team-beta"))

	// 4. Deleting a referenced group without target fails with ServiceGroupInUseError; with target migrates cleanly.
	err = DeleteServiceGroup(dept.Id, nil)
	var inUse *ServiceGroupInUseError
	require.ErrorAs(t, err, &inUse)
	assert.EqualValues(t, 2, inUse.Counts.TokenCount)

	defaultID := byName["default"].Id
	require.NoError(t, DeleteServiceGroup(dept.Id, &defaultID))
	assert.False(t, setting.IsGroupDisabled("team-beta"))

	require.NoError(t, db.First(&reloadedDirect, tokDirect.Id).Error)
	assert.Equal(t, "default", reloadedDirect.Group)
	require.NoError(t, db.First(&reloadedAuto, tokAuto.Id).Error)
	autoArrAfter, err := reloadedAuto.GetAutoGroups()
	require.NoError(t, err)
	assert.Equal(t, []string{"default"}, autoArrAfter, "duplicate 'default' in auto_groups must be deduplicated on migration")

	require.NoError(t, db.First(&reloadedCh, chMain.Id).Error)
	assert.Equal(t, "default", reloadedCh.Group, "duplicate 'default' in channel.Group CSV must be deduplicated on migration")
}

func TestServiceGroupLifecycleSQLite(t *testing.T) {
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	runServiceGroupLifecycleSuite(t, "sqlite", sqlite.Open(dsn), common.DatabaseTypeSQLite)
}

func TestServiceGroupLifecycleConfiguredDatabases(t *testing.T) {
	tests := []struct {
		name      string
		env       string
		dbType    common.DatabaseType
		dialector func(string) gorm.Dialector
	}{
		{
			name:   "mysql",
			env:    "TEST_SERVICE_GROUP_MYSQL_DSN",
			dbType: common.DatabaseTypeMySQL,
			dialector: func(dsn string) gorm.Dialector {
				return mysql.Open(dsn)
			},
		},
		{
			name:   "postgres",
			env:    "TEST_SERVICE_GROUP_POSTGRES_DSN",
			dbType: common.DatabaseTypePostgreSQL,
			dialector: func(dsn string) gorm.Dialector {
				return postgres.New(postgres.Config{DSN: dsn, PreferSimpleProtocol: true})
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dsn := strings.TrimSpace(os.Getenv(tc.env))
			if dsn == "" {
				t.Skip(tc.env + " is not set")
			}
			runServiceGroupLifecycleSuite(t, tc.name, tc.dialector(dsn), tc.dbType)
		})
	}
}

func runServiceGroupRevocationAndTOCTOUSuite(t *testing.T, dialect string, dialector gorm.Dialector, dbType common.DatabaseType) {
	t.Helper()
	db, err := gorm.Open(dialector, &gorm.Config{})
	require.NoError(t, err)
	if dbType == common.DatabaseTypeSQLite {
		sqlDB, err := db.DB()
		require.NoError(t, err)
		sqlDB.SetMaxOpenConns(1)
	}

	tables := []any{
		&ServiceGroup{}, &ChannelGroup{}, &GroupAlias{}, &Option{},
		&Channel{}, &Ability{}, &Token{}, &User{}, &UserAccessToken{},
		&UserSession{}, &AuditLog{}, &GroupManagerScope{},
		&SubscriptionPlan{}, &UserSubscription{}, &Task{}, &QuotaData{}, &Log{},
	}
	prevDB, prevLogDB := DB, LOG_DB
	prevMainType, prevLogType := common.MainDatabaseType(), common.LogDatabaseType()
	prevMemCache := common.MemoryCacheEnabled
	DB, LOG_DB = db, db
	common.SetDatabaseTypes(dbType, dbType)
	common.MemoryCacheEnabled = false
	initCol()
	t.Cleanup(func() {
		serviceGroupMergeAfterUserLockHook = nil
		serviceGroupRenameAfterUserLockHook = nil
		if dialect != "sqlite" {
			for _, tbl := range tables {
				_ = db.Migrator().DropTable(tbl)
			}
		}
		if sqlDB, dbErr := db.DB(); dbErr == nil {
			_ = sqlDB.Close()
		}
		DB, LOG_DB = prevDB, prevLogDB
		common.SetDatabaseTypes(prevMainType, prevLogType)
		common.MemoryCacheEnabled = prevMemCache
		initCol()
	})
	require.NoError(t, db.AutoMigrate(tables...))

	seedGroup := func(name string) ServiceGroup {
		g := ServiceGroup{Name: name, LowerName: strings.ToLower(name), Status: ServiceGroupStatusEnabled, Ratio: 1}
		require.NoError(t, db.Create(&g).Error)
		return g
	}
	seedGroup("default")
	gA := seedGroup("merge_a")
	gB := seedGroup("merge_b")
	gPure := seedGroup("pure_old")
	gConflictOwner := seedGroup("conflict_owner")
	gConflictRenamer := seedGroup("conflict_renamer")
	require.NoError(t, db.Create(&GroupAlias{OldName: "stolen_alias", LowerOldName: "stolen_alias", GroupId: gConflictOwner.Id}).Error)

	seedMgr := func(username string, groups ...string) (*User, *UserAccessToken) {
		u := &User{Username: username, Password: "pw", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "aff-" + username}
		require.NoError(t, db.Create(u).Error)
		for _, g := range groups {
			require.NoError(t, db.Create(&GroupManagerScope{UserId: u.Id, GroupName: g}).Error)
		}
		pat := &UserAccessToken{Name: "pat-" + username, TokenHash: AccessTokenFingerprint("nap_" + username), TokenHint: "1234"}
		require.NoError(t, pat.SetScopes([]string{"managed_group:read"}))
		require.NoError(t, CreateUserAccessToken(u.Id, pat, 20))
		return u, pat
	}

	// 1. Merge gA -> gB: only-A and only-B managers revoke; both-{A,B} manager keeps PAT!
	mgrOnlyA, patOnlyA := seedMgr("mgr-only-a", "merge_a")
	mgrOnlyB, patOnlyB := seedMgr("mgr-only-b", "merge_b")
	mgrBothAB, patBothAB := seedMgr("mgr-both-ab", "merge_a", "merge_b")

	// Order A + Order B TOCTOU on Merge:
	// - Order A: patOnlyA already created before merge -> merge hard-deletes it;
	// - Order B: concurrent Create/Update carrying old auth_version=1 runs right after merge lock releases -> fails ErrAccessTokenAuthStale!
	mergeTarget := gB.Id
	require.NoError(t, DeleteServiceGroup(gA.Id, &mergeTarget))

	var uA, uB, uBoth User
	require.NoError(t, db.First(&uA, mgrOnlyA.Id).Error)
	require.NoError(t, db.First(&uB, mgrOnlyB.Id).Error)
	require.NoError(t, db.First(&uBoth, mgrBothAB.Id).Error)
	assert.EqualValues(t, 2, uA.AuthVersion, "only-A manager auth_version must increment")
	assert.EqualValues(t, 2, uB.AuthVersion, "only-B manager auth_version must increment")
	assert.EqualValues(t, 1, uBoth.AuthVersion, "both-{A,B} manager auth_version must stay unchanged")

	foundA, err := FindUserAccessTokenByHash(patOnlyA.TokenHash)
	require.NoError(t, err)
	assert.Nil(t, foundA, "Order A: only-A PAT must be hard-deleted")
	foundB, err := FindUserAccessTokenByHash(patOnlyB.TokenHash)
	require.NoError(t, err)
	assert.Nil(t, foundB, "Order A: only-B PAT must be hard-deleted")
	foundBoth, err := FindUserAccessTokenByHash(patBothAB.TokenHash)
	require.NoError(t, err)
	require.NotNil(t, foundBoth, "both-{A,B} PAT must be preserved")

	// Order B against merge: stale auth_version=1 Create & Update fail closed.
	staleCreate := &UserAccessToken{Name: "stale-merge-create", TokenHash: AccessTokenFingerprint("nap_stale_mc"), TokenHint: "e_mc"}
	assert.ErrorIs(t, CreateUserAccessTokenChecked(mgrOnlyA.Id, 1, staleCreate, 20, nil), ErrAccessTokenAuthStale)
	_, errUpd := UpdateUserAccessTokenChecked(mgrOnlyA.Id, 1, patOnlyA.Id, "stale-upd", nil)
	assert.ErrorIs(t, errUpd, ErrAccessTokenAuthStale)

	// 2. Pure Rename pure_old -> pure_new (no alias conflict): PAT preserved & auth_version unchanged!
	mgrPure, patPure := seedMgr("mgr-pure", "pure_old")
	_, err = UpdateServiceGroup(gPure.Id, ServiceGroupUpsertInput{Name: "pure_new", Status: ServiceGroupStatusEnabled, Ratio: 1})
	require.NoError(t, err)
	var uPure User
	require.NoError(t, db.First(&uPure, mgrPure.Id).Error)
	assert.EqualValues(t, 1, uPure.AuthVersion, "pure rename must not increment auth_version")
	foundPure, err := FindUserAccessTokenByHash(patPure.TokenHash)
	require.NoError(t, err)
	require.NotNil(t, foundPure, "pure rename must preserve PAT")

	// 3. Conflict-Alias Rename conflict_renamer -> stolen_alias (steals alias from conflict_owner):
	// both conflict_owner manager and conflict_renamer manager have effective coverage changed -> REVOKE!
	mgrCOwner, patCOwner := seedMgr("mgr-c-owner", "conflict_owner")
	mgrCRenamer, patCRenamer := seedMgr("mgr-c-renamer", "conflict_renamer")
	mgrCBoth, patCBoth := seedMgr("mgr-c-both", "conflict_owner", "conflict_renamer")
	_, err = UpdateServiceGroup(gConflictRenamer.Id, ServiceGroupUpsertInput{Name: "stolen_alias", Status: ServiceGroupStatusEnabled, Ratio: 1})
	require.NoError(t, err)

	var uCO, uCR, uCB User
	require.NoError(t, db.First(&uCO, mgrCOwner.Id).Error)
	require.NoError(t, db.First(&uCR, mgrCRenamer.Id).Error)
	require.NoError(t, db.First(&uCB, mgrCBoth.Id).Error)
	assert.EqualValues(t, 2, uCO.AuthVersion)
	assert.EqualValues(t, 2, uCR.AuthVersion)
	assert.EqualValues(t, 1, uCB.AuthVersion, "manager covering both conflict groups stays equivalent")

	fCO, _ := FindUserAccessTokenByHash(patCOwner.TokenHash)
	fCR, _ := FindUserAccessTokenByHash(patCRenamer.TokenHash)
	fCB, _ := FindUserAccessTokenByHash(patCBoth.TokenHash)
	assert.Nil(t, fCO)
	assert.Nil(t, fCR)
	require.NotNil(t, fCB)

	// Order B against conflict-alias rename: stale auth_version=1 fails ErrAccessTokenAuthStale.
	staleRenameCreate := &UserAccessToken{Name: "stale-rename-create", TokenHash: AccessTokenFingerprint("nap_stale_rc"), TokenHint: "e_rc"}
	assert.ErrorIs(t, CreateUserAccessTokenChecked(mgrCRenamer.Id, 1, staleRenameCreate, 20, nil), ErrAccessTokenAuthStale)
	_, errRenameUpd := UpdateUserAccessTokenChecked(mgrCRenamer.Id, 1, patCRenamer.Id, "stale-ru", nil)
	assert.ErrorIs(t, errRenameUpd, ErrAccessTokenAuthStale)

	// 4. Multi-connection real concurrency barrier TOCTOU test on MySQL / PostgreSQL
	// (SQLite in-memory MaxOpenConns=1 serializes at connection pool level; MySQL/PG exercise true row-level FOR UPDATE).
	if dialect != "sqlite" {
		gRaceA := seedGroup("race_a")
		gRaceB := seedGroup("race_b")
		mgrRace, _ := seedMgr("mgr-race", "race_a")
		locked := make(chan struct{})
		release := make(chan struct{})
		serviceGroupMergeAfterUserLockHook = func(_ []int) {
			close(locked)
			<-release
		}
		mergeDone := make(chan error, 1)
		go func() {
			tid := gRaceB.Id
			mergeDone <- DeleteServiceGroup(gRaceA.Id, &tid)
		}()
		<-locked
		createDone := make(chan error, 1)
		go func() {
			tok := &UserAccessToken{Name: "race-create", TokenHash: AccessTokenFingerprint("nap_race_create"), TokenHint: "race"}
			_ = tok.SetScopes([]string{"managed_group:read"})
			createDone <- CreateUserAccessTokenChecked(mgrRace.Id, 1, tok, 20, nil)
		}()
		close(release)
		require.NoError(t, <-mergeDone)
		serviceGroupMergeAfterUserLockHook = nil
		assert.ErrorIs(t, <-createDone, ErrAccessTokenAuthStale, "concurrent PAT create blocked on FOR UPDATE must fail with ErrAccessTokenAuthStale after merge commits")
		var raceCount int64
		require.NoError(t, db.Model(&UserAccessToken{}).Where("user_id = ?", mgrRace.Id).Count(&raceCount).Error)
		assert.Zero(t, raceCount, "no active PAT may survive concurrent merge")

		// 5. P1-11: Real concurrency barrier interleaving ReplaceGroupManagerScopes (adding
		// mgrNew to target group B) + CreateUserAccessTokenChecked + DeleteServiceGroup(A -> B).
		// Shared lock order service_groups(id ASC) -> users(id ASC) ensures zero deadlocks
		// and zero surviving pre-merge PATs for newly added target-group managers.
		gScopeA := seedGroup("scope_race_a")
		gScopeB := seedGroup("scope_race_b")
		mgrBoth, patBothScope := seedMgr("mgr-scope-both", "scope_race_a", "scope_race_b")
		mgrCandidate := &User{Username: "mgr-scope-new", DisplayName: "mgr-scope-new", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1}
		require.NoError(t, db.Create(mgrCandidate).Error)

		scopeLocked := make(chan struct{})
		scopeRelease := make(chan struct{})
		replaceGroupManagerScopesAfterGroupLockHook = func(uid int, _ []int) {
			if uid == mgrCandidate.Id {
				close(scopeLocked)
				<-scopeRelease
			}
		}
		t.Cleanup(func() { replaceGroupManagerScopesAfterGroupLockHook = nil })

		scopeDone := make(chan error, 1)
		go func() {
			_, sErr := ReplaceGroupManagerScopes(mgrCandidate.Id, []string{gScopeB.Name})
			scopeDone <- sErr
		}()
		<-scopeLocked

		// Launch merge A -> B while ReplaceGroupManagerScopes holds FOR UPDATE on service_groups(B).
		// Merge MUST block on service_groups(B), NOT miss mgrCandidate!
		merge2Done := make(chan error, 1)
		go func() {
			tid := gScopeB.Id
			merge2Done <- DeleteServiceGroup(gScopeA.Id, &tid)
		}()

		// Release ReplaceGroupManagerScopes; it commits mgrCandidate into B (auth_version -> 2).
		close(scopeRelease)
		require.NoError(t, <-scopeDone)
		replaceGroupManagerScopesAfterGroupLockHook = nil

		// Concurrently attempt to issue a PAT using auth_version=2 (pre-merge scope B only).
		patRaceDone := make(chan error, 1)
		go func() {
			tok := &UserAccessToken{Name: "pre-merge-b-pat", TokenHash: AccessTokenFingerprint("nap_scope_race_b"), TokenHint: "scrb"}
			_ = tok.SetScopes([]string{"managed_group:read"})
			patRaceDone <- CreateUserAccessTokenChecked(mgrCandidate.Id, 2, tok, 20, nil)
		}()

		require.NoError(t, <-merge2Done, "merge A -> B must complete without deadlock")
		patRaceErr := <-patRaceDone
		// Either PAT ran before merge (and merge immediately revoked it + bumped auth_version -> 3)
		// OR PAT ran after merge (and failed ErrAccessTokenAuthStale because auth_version is now 3).
		var postMergeCandidate User
		require.NoError(t, db.First(&postMergeCandidate, mgrCandidate.Id).Error)
		assert.EqualValues(t, 3, postMergeCandidate.AuthVersion, "merge MUST observe newly added target-group manager and bump auth_version")
		var survivingPATs int64
		require.NoError(t, db.Model(&UserAccessToken{}).Where("user_id = ?", mgrCandidate.Id).Count(&survivingPATs).Error)
		assert.Zero(t, survivingPATs, "zero pre-merge PATs may survive for newly added target-group manager (patRaceErr=%v)", patRaceErr)

		// Equivalent-coverage manager covering BOTH {A, B} still keeps their PAT!
		keptBoth, _ := FindUserAccessTokenByHash(patBothScope.TokenHash)
		assert.NotNil(t, keptBoth, "manager already covering both A and B keeps PAT")
		var postMergeBoth User
		require.NoError(t, db.First(&postMergeBoth, mgrBoth.Id).Error)
		assert.EqualValues(t, 1, postMergeBoth.AuthVersion)

		// 6-8. R2-9: MySQL REPEATABLE READ / PG post-lock current-read verification!
		// While ReplaceGroupManagerScopes holds service_groups locks and blocks on
		// users FOR UPDATE, another committed transaction mutates scopes or tokens.
		// After waking up, ReplaceGroupManagerScopes MUST judge real change / conflict
		// strictly from post-lock committed state (never a stale pre-lock snapshot).
		gRRA := seedGroup("rr_group_a")
		gRRB := seedGroup("rr_group_b")
		gRRC := seedGroup("rr_group_c")

		// Case 6: Concurrent tx changes uRR1 from [A] -> [B] while Tx1 waits to set [B].
		// Tx1 MUST observe current [B] == [B], return Changed=false, and KEEP uRR1's PAT!
		uRR1, patRR1 := seedMgr("mgr-rr-noop", gRRA.Name)
		txHold6 := db.Begin()
		require.NoError(t, txHold6.Error)
		var heldUser6 User
		require.NoError(t, lockForUpdate(txHold6).Where("id = ?", uRR1.Id).First(&heldUser6).Error)

		entered6 := make(chan struct{})
		replaceGroupManagerScopesAfterGroupLockHook = func(uid int, _ []int) {
			if uid == uRR1.Id {
				select {
				case <-entered6:
				default:
					close(entered6)
				}
			}
		}
		type scopeResPair struct {
			res GroupManagerScopeUpdateResult
			err error
		}
		resCh6 := make(chan scopeResPair, 1)
		go func() {
			r, e := ReplaceGroupManagerScopes(uRR1.Id, []string{gRRB.Name})
			resCh6 <- scopeResPair{res: r, err: e}
		}()
		<-entered6
		// Commit competing scope change [A] -> [B] on txHold6 while Tx1 waits on users lock.
		require.NoError(t, txHold6.Where("user_id = ?", uRR1.Id).Delete(&GroupManagerScope{}).Error)
		require.NoError(t, txHold6.Create(&GroupManagerScope{UserId: uRR1.Id, GroupName: gRRB.Name}).Error)
		require.NoError(t, txHold6.Commit().Error)
		replaceGroupManagerScopesAfterGroupLockHook = nil

		out6 := <-resCh6
		require.NoError(t, out6.err)
		assert.False(t, out6.res.Changed, "Tx1 must observe post-lock current state [B] == [B] and report Changed=false")
		assert.Equal(t, []string{gRRB.Name}, out6.res.Before)
		keptRR1, _ := FindUserAccessTokenByHash(patRR1.TokenHash)
		assert.NotNil(t, keptRR1, "no-op scope update after concurrent identical commit must NOT revoke PAT")

		// Case 7: Concurrent tx inserts an API token for uRR2 while Tx1 waits to assign first scope [B].
		// Tx1 MUST current-read the newly committed token and fail with GroupManagerScopeConflictError!
		uRR2 := &User{Username: "mgr-rr-tok-conflict", DisplayName: "mgr-rr-tok-conflict", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "aff-rr-tok-conflict"}
		require.NoError(t, db.Create(uRR2).Error)
		txHold7 := db.Begin()
		require.NoError(t, txHold7.Error)
		var heldUser7 User
		require.NoError(t, lockForUpdate(txHold7).Where("id = ?", uRR2.Id).First(&heldUser7).Error)

		entered7 := make(chan struct{})
		replaceGroupManagerScopesAfterGroupLockHook = func(uid int, _ []int) {
			if uid == uRR2.Id {
				select {
				case <-entered7:
				default:
					close(entered7)
				}
			}
		}
		resCh7 := make(chan scopeResPair, 1)
		go func() {
			r, e := ReplaceGroupManagerScopes(uRR2.Id, []string{gRRB.Name})
			resCh7 <- scopeResPair{res: r, err: e}
		}()
		<-entered7
		require.NoError(t, txHold7.Create(&Token{UserId: uRR2.Id, Name: "rr-tok", Key: "sk-rr-tok-conflict", Status: common.TokenStatusEnabled, Group: "default"}).Error)
		require.NoError(t, txHold7.Commit().Error)
		replaceGroupManagerScopesAfterGroupLockHook = nil

		out7 := <-resCh7
		var conflictErr *GroupManagerScopeConflictError
		require.ErrorAs(t, out7.err, &conflictErr, "Tx1 must current-read concurrently created token and return conflict")
		var rr2Scopes int64
		require.NoError(t, db.Model(&GroupManagerScope{}).Where("user_id = ?", uRR2.Id).Count(&rr2Scopes).Error)
		assert.Zero(t, rr2Scopes, "conflicted user must retain 0 manager scopes")

		// Case 8: Concurrent tx changes uRR3 from [A] -> [C] (a group NOT pre-locked by Tx1)
		// while Tx1 waits to set [B]. Tx1 MUST detect uncovered C, retry with {B, C} locked,
		// report Before=[C], After=[B], Changed=true, and revoke uRR3's credentials!
		uRR3, patRR3 := seedMgr("mgr-rr-retry", gRRA.Name)
		txHold8 := db.Begin()
		require.NoError(t, txHold8.Error)
		var heldUser8 User
		require.NoError(t, lockForUpdate(txHold8).Where("id = ?", uRR3.Id).First(&heldUser8).Error)

		entered8 := make(chan struct{})
		replaceGroupManagerScopesAfterGroupLockHook = func(uid int, _ []int) {
			if uid == uRR3.Id {
				select {
				case <-entered8:
				default:
					close(entered8)
				}
			}
		}
		resCh8 := make(chan scopeResPair, 1)
		go func() {
			r, e := ReplaceGroupManagerScopes(uRR3.Id, []string{gRRB.Name})
			resCh8 <- scopeResPair{res: r, err: e}
		}()
		<-entered8
		require.NoError(t, txHold8.Where("user_id = ?", uRR3.Id).Delete(&GroupManagerScope{}).Error)
		require.NoError(t, txHold8.Create(&GroupManagerScope{UserId: uRR3.Id, GroupName: gRRC.Name}).Error)
		require.NoError(t, txHold8.Commit().Error)
		replaceGroupManagerScopesAfterGroupLockHook = nil

		out8 := <-resCh8
		require.NoError(t, out8.err)
		assert.True(t, out8.res.Changed, "real change [C] -> [B] must report Changed=true")
		assert.Equal(t, []string{gRRC.Name}, out8.res.Before, "Before must reflect committed post-lock state [C]")
		assert.Equal(t, []string{gRRB.Name}, out8.res.After)
		revokedRR3, _ := FindUserAccessTokenByHash(patRR3.TokenHash)
		assert.Nil(t, revokedRR3, "real scope change [C] -> [B] must revoke PAT")

		// Case 9 (R3-#9): Real concurrency barrier — Merge commits FIRST (deleting
		// source group gGone -> gKeep) while first-time ReplaceGroupManagerScopes(uGone, [gGone])
		// is already in-flight waiting on gGone's FOR UPDATE lock and acquires locks afterwards.
		// MUST reject binding the disappeared group and create ZERO scopes!
		gGone := seedGroup("merge_gone_src")
		gKeep := seedGroup("merge_keep_dst")
		_, _ = seedMgr("mgr-gone-existing", gGone.Name)
		uGone := &User{Username: "mgr-gone-target", DisplayName: "mgr-gone-target", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "aff-mgr-gone"}
		require.NoError(t, db.Create(uGone).Error)

		merge9Locked := make(chan struct{})
		merge9Release := make(chan struct{})
		serviceGroupMergeAfterUserLockHook = func(_ []int) {
			select {
			case <-merge9Locked:
			default:
				close(merge9Locked)
			}
			<-merge9Release
		}
		t.Cleanup(func() { serviceGroupMergeAfterUserLockHook = nil })

		merge9Done := make(chan error, 1)
		go func() {
			keepID := gKeep.Id
			merge9Done <- DeleteServiceGroup(gGone.Id, &keepID)
		}()
		<-merge9Locked

		goneScopeDone := make(chan error, 1)
		go func() {
			_, gErr := ReplaceGroupManagerScopes(uGone.Id, []string{gGone.Name})
			goneScopeDone <- gErr
		}()
		// Allow ReplaceGroupManagerScopes to enter its transaction and block on gGone's row lock,
		// then commit merge FIRST.
		close(merge9Release)
		require.NoError(t, <-merge9Done)
		serviceGroupMergeAfterUserLockHook = nil
		require.Error(t, <-goneScopeDone, "concurrent first-time manager assignment arriving after merge commits must reject disappeared group")
		var goneScopes int64
		require.NoError(t, db.Model(&GroupManagerScope{}).Where("user_id = ?", uGone.Id).Count(&goneScopes).Error)
		assert.Zero(t, goneScopes, "no scope may be created for a merged/deleted group")

		// Case 10 (R3-#12): Real PostgreSQL 9.6/15 & MySQL 5.7/8.0 API key creation via
		// InsertWithManagementScopeAndAudit (no COUNT(*) FOR UPDATE SQLSTATE 0A000!):
		// first key succeeds, exceeding MaxUserTokens fails, and concurrent key creation vs
		// first-time manager assignment allows at most one winner!
		prevMaxTok := operation_setting.GetTokenSetting().MaxUserTokens
		operation_setting.GetTokenSetting().MaxUserTokens = 2
		t.Cleanup(func() { operation_setting.GetTokenSetting().MaxUserTokens = prevMaxTok })

		uKeyCap := &User{Username: "pg-key-cap", DisplayName: "pg-key-cap", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "aff-pg-key-cap"}
		require.NoError(t, db.Create(uKeyCap).Error)
		for i := range 2 {
			tk := &Token{UserId: uKeyCap.Id, Name: fmt.Sprintf("pg-k-%d", i), Key: fmt.Sprintf("sk-pg-k-%d-%d", uKeyCap.Id, i), Status: common.TokenStatusEnabled, Group: "default"}
			require.NoError(t, tk.InsertWithManagementScopeAndAudit(TokenScope{UserID: uKeyCap.Id}, true, SecurityAuditContext{}), "normal API key creation %d must succeed on %s", i, dialect)
		}
		tkCapOver := &Token{UserId: uKeyCap.Id, Name: "pg-k-over", Key: fmt.Sprintf("sk-pg-k-over-%d", uKeyCap.Id), Status: common.TokenStatusEnabled, Group: "default"}
		require.Error(t, tkCapOver.InsertWithManagementScopeAndAudit(TokenScope{UserID: uKeyCap.Id}, true, SecurityAuditContext{}), "exceeding MaxUserTokens must fail on %s", dialect)

		uKeyRace := &User{Username: "pg-key-mgr-race", DisplayName: "pg-key-mgr-race", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "aff-pg-key-race"}
		require.NoError(t, db.Create(uKeyRace).Error)
		var keyRaceWG sync.WaitGroup
		var keyCreateErr, mgrAssignErr error
		keyRaceWG.Add(2)
		go func() {
			defer keyRaceWG.Done()
			tk := &Token{UserId: uKeyRace.Id, Name: "pg-race-k", Key: fmt.Sprintf("sk-pg-race-%d", uKeyRace.Id), Status: common.TokenStatusEnabled, Group: "default"}
			keyCreateErr = tk.InsertWithManagementScopeAndAudit(TokenScope{UserID: uKeyRace.Id}, true, SecurityAuditContext{})
		}()
		go func() {
			defer keyRaceWG.Done()
			_, mgrAssignErr = ReplaceGroupManagerScopes(uKeyRace.Id, []string{gKeep.Name})
		}()
		keyRaceWG.Wait()
		assert.False(t, keyCreateErr == nil && mgrAssignErr == nil, "concurrent API key create and first-time manager assignment must NEVER both succeed on %s", dialect)
		assert.True(t, keyCreateErr == nil || mgrAssignErr == nil, "at least one of key create or manager assignment should succeed on %s (keyErr=%v mgrErr=%v)", dialect, keyCreateErr, mgrAssignErr)
		var raceTokCnt, raceMgrCnt int64
		require.NoError(t, db.Model(&Token{}).Where("user_id = ?", uKeyRace.Id).Count(&raceTokCnt).Error)
		require.NoError(t, db.Model(&GroupManagerScope{}).Where("user_id = ?", uKeyRace.Id).Count(&raceMgrCnt).Error)
		assert.False(t, raceTokCnt > 0 && raceMgrCnt > 0, "user must never end up with both API token and manager scope on %s", dialect)
	}
}

func TestServiceGroupRevocationAndTOCTOUSQLite(t *testing.T) {
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	runServiceGroupRevocationAndTOCTOUSuite(t, "sqlite", sqlite.Open(dsn), common.DatabaseTypeSQLite)
}

func TestServiceGroupRevocationAndTOCTOUConfiguredDatabases(t *testing.T) {
	tests := []struct {
		name      string
		env       string
		dbType    common.DatabaseType
		dialector func(string) gorm.Dialector
	}{
		{name: "mysql", env: "TEST_SERVICE_GROUP_MYSQL_DSN", dbType: common.DatabaseTypeMySQL, dialector: func(dsn string) gorm.Dialector { return mysql.Open(dsn) }},
		{name: "postgres", env: "TEST_SERVICE_GROUP_POSTGRES_DSN", dbType: common.DatabaseTypePostgreSQL, dialector: func(dsn string) gorm.Dialector {
			return postgres.New(postgres.Config{DSN: dsn, PreferSimpleProtocol: true})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dsn := strings.TrimSpace(os.Getenv(tc.env))
			if dsn == "" {
				t.Skip(tc.env + " is not set")
			}
			runServiceGroupRevocationAndTOCTOUSuite(t, tc.name, tc.dialector(dsn), tc.dbType)
		})
	}
}
