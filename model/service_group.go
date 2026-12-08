package model

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/ratio_setting"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	ServiceGroupStatusEnabled  = 1
	ServiceGroupStatusDisabled = 2

	OptionKeyServiceGroupsBootstrapped    = "ServiceGroupsBootstrapped"
	OptionKeyServiceGroupsAutoSelectable  = "ServiceGroupsAutoSelectable"
	OptionKeyServiceGroupsAutoDescription = "ServiceGroupsAutoDescription"

	maxServiceGroupRateLimitCount int64 = math.MaxInt64 / (24 * 60 * 60)
)

var (
	ErrServiceGroupNotFound    = errors.New("group not found")
	ErrServiceGroupDuplicate   = errors.New("group name already exists")
	ErrServiceGroupInvalidName = errors.New("invalid group name")
	ErrServiceGroupInUse       = errors.New("group is still referenced")
	ErrServiceGroupProtected   = errors.New("default group cannot be deleted")
)

type ServiceGroup struct {
	Id                int     `json:"id" gorm:"primaryKey"`
	Name              string  `json:"name" gorm:"type:varchar(64);not null;index:idx_service_groups_name"`
	LowerName         string  `json:"-" gorm:"type:varchar(64);not null;uniqueIndex:idx_service_groups_lower_name"`
	Description       string  `json:"description" gorm:"type:varchar(255);default:''"`
	Status            int     `json:"status" gorm:"type:int;not null;default:1;index:idx_service_groups_status"`
	Ratio             float64 `json:"ratio" gorm:"not null;default:1"`
	HasTopupRatio     bool    `json:"has_topup_ratio"`
	TopupRatio        float64 `json:"topup_ratio" gorm:"not null;default:1"`
	UserSelectable    bool    `json:"user_selectable"`
	AutoOrder         int     `json:"auto_order" gorm:"type:int;not null;default:0"`
	RateLimitTotal    int     `json:"rate_limit_total" gorm:"type:int;not null;default:0"`
	RateLimitSuccess  int     `json:"rate_limit_success" gorm:"type:int;not null;default:0"`
	SpecialRatioJSON  string  `json:"-" gorm:"column:special_ratio_json;type:text"`
	SpecialUsableJSON string  `json:"-" gorm:"column:special_usable_json;type:text"`
	CreatedAt         int64   `json:"created_at" gorm:"bigint;autoCreateTime"`
	UpdatedAt         int64   `json:"updated_at" gorm:"bigint;autoUpdateTime"`
}

func (ServiceGroup) TableName() string {
	return "service_groups"
}

type ChannelGroup struct {
	Id        int `json:"id" gorm:"primaryKey"`
	ChannelId int `json:"channel_id" gorm:"not null;uniqueIndex:idx_channel_group_pair,priority:1;index:idx_channel_groups_channel_id"`
	GroupId   int `json:"group_id" gorm:"not null;uniqueIndex:idx_channel_group_pair,priority:2;index:idx_channel_groups_group_id"`
}

func (ChannelGroup) TableName() string {
	return "channel_groups"
}

type existingChannelGroupMigration struct {
	ChannelGroup `gorm:"embedded"`
	ChannelId    int `gorm:"-:migration"`
	GroupId      int `gorm:"-:migration"`
}

func (existingChannelGroupMigration) TableName() string {
	return "channel_groups"
}

func channelGroupAutoMigrationModel() any {
	if common.UsingMainDatabase(common.DatabaseTypeSQLite) && DB.Migrator().HasTable(&ChannelGroup{}) {
		return &existingChannelGroupMigration{}
	}
	return &ChannelGroup{}
}

func ensureChannelGroupIndexes() error {
	for _, indexName := range []string{"idx_channel_group_pair", "idx_channel_groups_channel_id", "idx_channel_groups_group_id"} {
		if DB.Migrator().HasIndex(&ChannelGroup{}, indexName) {
			continue
		}
		if err := DB.Migrator().CreateIndex(&ChannelGroup{}, indexName); err != nil {
			return fmt.Errorf("create channel_groups index %s: %w", indexName, err)
		}
	}
	return nil
}

type GroupAlias struct {
	Id           int    `json:"id" gorm:"primaryKey"`
	OldName      string `json:"old_name" gorm:"type:varchar(64);not null;index:idx_group_aliases_old_name"`
	LowerOldName string `json:"-" gorm:"type:varchar(64);not null;uniqueIndex:idx_group_aliases_lower_old_name"`
	GroupId      int    `json:"group_id" gorm:"not null;index:idx_group_aliases_group_id"`
	CreatedAt    int64  `json:"created_at" gorm:"bigint;autoCreateTime"`
}

func (GroupAlias) TableName() string {
	return "group_aliases"
}

type ServiceGroupRefCounts struct {
	EnabledTokenCount     int64 `json:"enabled_token_count"`
	DirectTokenCount      int64 `json:"direct_token_count"`
	AutoTokenCount        int64 `json:"auto_token_count"`
	TokenCount            int64 `json:"token_count"`
	EnabledChannelCount   int64 `json:"enabled_channel_count"`
	ChannelCount          int64 `json:"channel_count"`
	EnabledUserCount      int64 `json:"enabled_user_count"`
	UserCount             int64 `json:"user_count"`
	ManagerCount          int64 `json:"manager_count"`
	SubscriptionPlanCount int64 `json:"subscription_plan_count"`
}

func (c ServiceGroupRefCounts) Total() int64 {
	return c.TokenCount + c.ChannelCount + c.UserCount + c.ManagerCount + c.SubscriptionPlanCount
}

type ServiceGroupItem struct {
	Id               int                `json:"id"`
	Name             string             `json:"name"`
	Description      string             `json:"description"`
	Status           int                `json:"status"`
	Ratio            float64            `json:"ratio"`
	HasTopupRatio    bool               `json:"has_topup_ratio"`
	TopupRatio       float64            `json:"topup_ratio"`
	UserSelectable   bool               `json:"user_selectable"`
	AutoOrder        int                `json:"auto_order"`
	RateLimitTotal   int                `json:"rate_limit_total"`
	RateLimitSuccess int                `json:"rate_limit_success"`
	SpecialRatios    map[string]float64 `json:"special_ratios,omitempty"`
	SpecialUsable    map[string]string  `json:"special_usable,omitempty"`
	Aliases          []string           `json:"aliases,omitempty"`
	ServiceGroupRefCounts
	CreatedAt int64 `json:"created_at"`
	UpdatedAt int64 `json:"updated_at"`
}

type ServiceGroupOverview struct {
	Items               []ServiceGroupItem `json:"items"`
	AutoSelectable      bool               `json:"auto_selectable"`
	AutoDescription     string             `json:"auto_description"`
	DefaultUseAutoGroup bool               `json:"default_use_auto_group"`
	MaxTokenAutoGroups  int                `json:"max_token_auto_groups"`
}

type ServiceGroupUpsertInput struct {
	Name             string             `json:"name"`
	Description      string             `json:"description"`
	Status           int                `json:"status"`
	Ratio            float64            `json:"ratio"`
	HasTopupRatio    bool               `json:"has_topup_ratio"`
	TopupRatio       float64            `json:"topup_ratio"`
	UserSelectable   bool               `json:"user_selectable"`
	AutoOrder        int                `json:"auto_order"`
	RateLimitTotal   int                `json:"rate_limit_total"`
	RateLimitSuccess int                `json:"rate_limit_success"`
	SpecialRatios    map[string]float64 `json:"special_ratios"`
	SpecialUsable    map[string]string  `json:"special_usable"`
}

type ServiceGroupInUseError struct {
	GroupName string
	Counts    ServiceGroupRefCounts
}

func (e *ServiceGroupInUseError) Error() string {
	return fmt.Sprintf(
		"group %q is still referenced (keys=%d, channels=%d, users=%d, managers=%d, plans=%d)",
		e.GroupName,
		e.Counts.TokenCount,
		e.Counts.ChannelCount,
		e.Counts.UserCount,
		e.Counts.ManagerCount,
		e.Counts.SubscriptionPlanCount,
	)
}

func (e *ServiceGroupInUseError) Unwrap() error {
	return ErrServiceGroupInUse
}

func NormalizeAndValidateServiceGroupName(raw string) (string, string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || utf8.RuneCountInString(name) > 64 {
		return "", "", fmt.Errorf("%w: group name must be 1-64 characters", ErrServiceGroupInvalidName)
	}
	for _, r := range name {
		if r == ',' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", "", fmt.Errorf("%w: group name cannot contain spaces, commas, or control characters", ErrServiceGroupInvalidName)
		}
	}
	lower := strings.ToLower(name)
	switch lower {
	case "auto", "all", "null", "__default__":
		return "", "", fmt.Errorf("%w: %q is reserved", ErrServiceGroupInvalidName, name)
	}
	return name, lower, nil
}

func validateServiceGroupInput(input *ServiceGroupUpsertInput) (string, string, error) {
	name, lower, err := NormalizeAndValidateServiceGroupName(input.Name)
	if err != nil {
		return "", "", err
	}
	if utf8.RuneCountInString(input.Description) > 255 {
		return "", "", errors.New("group description cannot exceed 255 characters")
	}
	if input.Status == 0 {
		input.Status = ServiceGroupStatusEnabled
	}
	if input.Status != ServiceGroupStatusEnabled && input.Status != ServiceGroupStatusDisabled {
		return "", "", errors.New("invalid group status")
	}
	if math.IsNaN(input.Ratio) || math.IsInf(input.Ratio, 0) || input.Ratio < 0 {
		return "", "", errors.New("group ratio must be >= 0")
	}
	if input.HasTopupRatio {
		if math.IsNaN(input.TopupRatio) || math.IsInf(input.TopupRatio, 0) || input.TopupRatio < 0 {
			return "", "", errors.New("topup ratio must be >= 0")
		}
	} else {
		input.TopupRatio = 1
	}
	if input.AutoOrder < 0 {
		input.AutoOrder = 0
	}
	if input.RateLimitTotal < 0 || input.RateLimitSuccess < 0 {
		return "", "", errors.New("rate limits must be >= 0")
	}
	if input.RateLimitTotal > 0 && input.RateLimitSuccess < 1 {
		return "", "", errors.New("rate_limit_success must be >= 1 when rate_limit_total is set")
	}
	if int64(input.RateLimitTotal) > maxServiceGroupRateLimitCount || int64(input.RateLimitSuccess) > maxServiceGroupRateLimitCount {
		return "", "", errors.New("rate limit exceeds maximum allowed value")
	}
	for target, r := range input.SpecialRatios {
		if strings.TrimSpace(target) == "" || math.IsNaN(r) || math.IsInf(r, 0) || r < 0 {
			return "", "", errors.New("invalid special group ratio rule")
		}
	}
	return name, lower, nil
}

func decodeSpecialRatios(raw string) map[string]float64 {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out map[string]float64
	if err := common.UnmarshalJsonStr(raw, &out); err != nil || len(out) == 0 {
		return nil
	}
	return out
}

func encodeSpecialRatios(m map[string]float64) (string, error) {
	if len(m) == 0 {
		return "", nil
	}
	cleaned := make(map[string]float64, len(m))
	for k, v := range m {
		tk := strings.TrimSpace(k)
		if tk == "" {
			continue
		}
		cleaned[tk] = v
	}
	if len(cleaned) == 0 {
		return "", nil
	}
	b, err := common.Marshal(cleaned)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func decodeSpecialUsable(raw string) map[string]string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out map[string]string
	if err := common.UnmarshalJsonStr(raw, &out); err != nil || len(out) == 0 {
		return nil
	}
	return out
}

func encodeSpecialUsable(m map[string]string) (string, error) {
	if len(m) == 0 {
		return "", nil
	}
	cleaned := make(map[string]string, len(m))
	for k, v := range m {
		tk := strings.TrimSpace(k)
		if tk == "" {
			continue
		}
		cleaned[tk] = v
	}
	if len(cleaned) == 0 {
		return "", nil
	}
	b, err := common.Marshal(cleaned)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func splitChannelGroupCSV(csv string) []string {
	if strings.TrimSpace(csv) == "" {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	for part := range strings.SplitSeq(csv, ",") {
		g := strings.TrimSpace(part)
		if g == "" {
			continue
		}
		if _, ok := seen[g]; ok {
			continue
		}
		seen[g] = struct{}{}
		out = append(out, g)
	}
	return out
}

func upsertOptionTx(tx *gorm.DB, key, value string) error {
	opt := Option{Key: key, Value: value}
	return tx.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: commonKeyColName()}},
		DoUpdates: clause.AssignmentColumns([]string{"value"}),
	}).Create(&opt).Error
}

func commonKeyColName() string {
	return "key"
}

// BootstrapServiceGroupsIfNeeded migrates legacy option maps + operational
// group references into service_groups and channel_groups once, idempotently.
func BootstrapServiceGroupsIfNeeded() error {
	if DB == nil || !DB.Migrator().HasTable(&ServiceGroup{}) {
		return nil
	}
	var existingCount int64
	if err := DB.Model(&ServiceGroup{}).Count(&existingCount).Error; err != nil {
		return err
	}
	if existingCount == 0 {
		if err := bootstrapServiceGroupsFromLegacy(); err != nil {
			return err
		}
	} else if DB.Migrator().HasTable(&ChannelGroup{}) {
		var cgCount int64
		if err := DB.Model(&ChannelGroup{}).Count(&cgCount).Error; err == nil && cgCount == 0 {
			_ = RebuildAllChannelGroups()
		}
	}
	return SyncServiceGroupsFromDB()
}

func bootstrapServiceGroupsFromLegacy() error {
	ratioMap := ratio_setting.GetGroupRatioCopy()
	usableMap := setting.GetUserUsableGroupsCopy()
	topupMap := common.GetTopupGroupRatioCopy()
	autoList := setting.GetAutoGroups()

	var nestedRatioMap map[string]map[string]float64
	_ = common.UnmarshalJsonStr(ratio_setting.GroupGroupRatio2JSONString(), &nestedRatioMap)
	specialUsableMap := ratio_setting.GetGroupRatioSetting().GroupSpecialUsableGroup.ReadAll()

	var rateLimitMap map[string][2]int
	_ = common.UnmarshalJsonStr(setting.ModelRequestRateLimitGroup2JSONString(), &rateLimitMap)

	autoDesc, autoSelectable := usableMap["auto"]

	return DB.Transaction(func(tx *gorm.DB) error {
		var count int64
		if err := tx.Model(&ServiceGroup{}).Count(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			return nil
		}

		orderedNames := make([]string, 0, 32)
		seenLower := make(map[string]string, 32)
		configuredSet := make(map[string]bool, 32)

		registerName := func(raw string, configured bool) {
			name, lower, err := NormalizeAndValidateServiceGroupName(raw)
			if err != nil {
				return
			}
			if canonical, exists := seenLower[lower]; exists {
				if configured {
					configuredSet[canonical] = true
				}
				return
			}
			seenLower[lower] = name
			orderedNames = append(orderedNames, name)
			if configured {
				configuredSet[name] = true
			}
		}

		registerName("default", true)
		for _, g := range autoList {
			registerName(g, true)
		}
		sortedRatioKeys := make([]string, 0, len(ratioMap))
		for k := range ratioMap {
			sortedRatioKeys = append(sortedRatioKeys, k)
		}
		slices.Sort(sortedRatioKeys)
		for _, k := range sortedRatioKeys {
			registerName(k, true)
		}
		sortedUsableKeys := make([]string, 0, len(usableMap))
		for k := range usableMap {
			if strings.EqualFold(k, "auto") {
				continue
			}
			sortedUsableKeys = append(sortedUsableKeys, k)
		}
		slices.Sort(sortedUsableKeys)
		for _, k := range sortedUsableKeys {
			registerName(k, true)
		}
		for k := range topupMap {
			registerName(k, true)
		}
		for k := range rateLimitMap {
			registerName(k, true)
		}
		for k, inner := range nestedRatioMap {
			if k == "vip" && len(inner) == 1 {
				if _, isPlaceholder := inner["edit_this"]; isPlaceholder {
					continue
				}
			}
			registerName(k, true)
		}
		for k := range specialUsableMap {
			registerName(k, true)
		}

		// Discover orphan groups referenced by channels, tokens, users, managers, or plans.
		type channelRow struct {
			Id    int    `gorm:"column:id"`
			Group string `gorm:"column:group"`
		}
		var channelRows []channelRow
		if tx.Migrator().HasTable("channels") {
			_ = tx.Table("channels").Select("id, " + commonGroupCol + " AS " + quoteAlias("group")).Find(&channelRows).Error
			for _, ch := range channelRows {
				for _, g := range splitChannelGroupCSV(ch.Group) {
					registerName(g, false)
				}
			}
		}
		if tx.Migrator().HasTable("tokens") {
			var tokenGroups []string
			_ = tx.Table("tokens").Where("deleted_at IS NULL AND "+commonGroupCol+" <> ''").Distinct(commonGroupCol).Pluck(commonGroupCol, &tokenGroups).Error
			for _, g := range tokenGroups {
				registerName(g, false)
			}
			var autoJSONs []string
			_ = tx.Table("tokens").Where("deleted_at IS NULL AND auto_groups IS NOT NULL AND auto_groups <> ''").Pluck("auto_groups", &autoJSONs).Error
			for _, raw := range autoJSONs {
				var arr []string
				if err := common.UnmarshalJsonStr(raw, &arr); err == nil {
					for _, g := range arr {
						registerName(g, false)
					}
				}
			}
		}
		if tx.Migrator().HasTable("users") {
			var userGroups []string
			_ = tx.Table("users").Where("deleted_at IS NULL AND "+commonGroupCol+" <> ''").Distinct(commonGroupCol).Pluck(commonGroupCol, &userGroups).Error
			for _, g := range userGroups {
				registerName(g, false)
			}
		}
		if tx.Migrator().HasTable("group_manager_scopes") {
			var managerGroups []string
			_ = tx.Table("group_manager_scopes").Distinct("group_name").Pluck("group_name", &managerGroups).Error
			for _, g := range managerGroups {
				registerName(g, false)
			}
		}
		if tx.Migrator().HasTable("subscription_plans") {
			type planGroups struct {
				UpgradeGroup   string `gorm:"column:upgrade_group"`
				DowngradeGroup string `gorm:"column:downgrade_group"`
			}
			var plans []planGroups
			_ = tx.Table("subscription_plans").Select("upgrade_group, downgrade_group").Find(&plans).Error
			for _, p := range plans {
				registerName(p.UpgradeGroup, false)
				registerName(p.DowngradeGroup, false)
			}
		}

		autoOrderByName := make(map[string]int, len(autoList))
		nextAutoOrder := 1
		for _, g := range autoList {
			trimmed := strings.TrimSpace(g)
			if canonical, ok := seenLower[strings.ToLower(trimmed)]; ok {
				if _, exists := autoOrderByName[canonical]; !exists {
					autoOrderByName[canonical] = nextAutoOrder
					nextAutoOrder++
				}
			}
		}

		groupsToInsert := make([]ServiceGroup, 0, len(orderedNames))
		for _, name := range orderedNames {
			ratio := 1.0
			if r, ok := ratioMap[name]; ok {
				ratio = r
			}
			desc, selectable := usableMap[name]
			if !configuredSet[name] {
				selectable = false
			}
			topupVal, hasTopup := topupMap[name]
			if !hasTopup {
				topupVal = 1
			}
			rlTotal, rlSuccess := 0, 0
			if rl, ok := rateLimitMap[name]; ok && rl[1] > 0 {
				rlTotal = rl[0]
				rlSuccess = rl[1]
			}
			cleanNested := make(map[string]float64)
			for target, val := range nestedRatioMap[name] {
				if name == "vip" && target == "edit_this" {
					continue
				}
				cleanNested[target] = val
			}
			specRatioStr, err := encodeSpecialRatios(cleanNested)
			if err != nil {
				return err
			}
			specUsableStr, err := encodeSpecialUsable(specialUsableMap[name])
			if err != nil {
				return err
			}
			groupsToInsert = append(groupsToInsert, ServiceGroup{
				Name:              name,
				LowerName:         strings.ToLower(name),
				Description:       desc,
				Status:            ServiceGroupStatusEnabled,
				Ratio:             ratio,
				HasTopupRatio:     hasTopup,
				TopupRatio:        topupVal,
				UserSelectable:    selectable,
				AutoOrder:         autoOrderByName[name],
				RateLimitTotal:    rlTotal,
				RateLimitSuccess:  rlSuccess,
				SpecialRatioJSON:  specRatioStr,
				SpecialUsableJSON: specUsableStr,
			})
		}

		if len(groupsToInsert) > 0 {
			if err := tx.Create(&groupsToInsert).Error; err != nil {
				return err
			}
		}

		if tx.Migrator().HasTable(&ChannelGroup{}) && len(channelRows) > 0 {
			idByLower := make(map[string]int, len(groupsToInsert))
			for _, g := range groupsToInsert {
				idByLower[g.LowerName] = g.Id
			}
			var cgRows []ChannelGroup
			for _, ch := range channelRows {
				seenGroupIDs := make(map[int]struct{})
				for _, gName := range splitChannelGroupCSV(ch.Group) {
					gid, ok := idByLower[strings.ToLower(gName)]
					if !ok {
						continue
					}
					if _, dup := seenGroupIDs[gid]; dup {
						continue
					}
					seenGroupIDs[gid] = struct{}{}
					cgRows = append(cgRows, ChannelGroup{
						ChannelId: ch.Id,
						GroupId:   gid,
					})
				}
			}
			for start := 0; start < len(cgRows); start += 100 {
				end := min(start+100, len(cgRows))
				batch := cgRows[start:end]
				if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&batch).Error; err != nil {
					return err
				}
			}
		}

		if tx.Migrator().HasTable(&Option{}) {
			if err := upsertOptionTx(tx, OptionKeyServiceGroupsBootstrapped, "true"); err != nil {
				return err
			}
			if err := upsertOptionTx(tx, OptionKeyServiceGroupsAutoSelectable, strconv.FormatBool(autoSelectable)); err != nil {
				return err
			}
			if err := upsertOptionTx(tx, OptionKeyServiceGroupsAutoDescription, autoDesc); err != nil {
				return err
			}
		}
		return nil
	})
}

func quoteAlias(ident string) string {
	if common.UsingMainDatabase(common.DatabaseTypePostgreSQL) {
		return `"` + ident + `"`
	}
	return "`" + ident + "`"
}

func readAutoGroupUsableOptions(db *gorm.DB) (selectable bool, desc string) {
	if db == nil || !db.Migrator().HasTable(&Option{}) {
		usable := setting.GetUserUsableGroupsCopy()
		d, ok := usable["auto"]
		return ok, d
	}
	var opts []Option
	if err := db.Where(commonKeyCol+" IN ?", []string{OptionKeyServiceGroupsAutoSelectable, OptionKeyServiceGroupsAutoDescription}).Find(&opts).Error; err != nil || len(opts) == 0 {
		usable := setting.GetUserUsableGroupsCopy()
		d, ok := usable["auto"]
		return ok, d
	}
	foundFlag := false
	for _, opt := range opts {
		switch opt.Key {
		case OptionKeyServiceGroupsAutoSelectable:
			selectable = opt.Value == "true"
			foundFlag = true
		case OptionKeyServiceGroupsAutoDescription:
			desc = opt.Value
		}
	}
	if !foundFlag {
		usable := setting.GetUserUsableGroupsCopy()
		d, ok := usable["auto"]
		return ok, d
	}
	return selectable, desc
}

// SyncServiceGroupsFromDB projects authoritative service_groups rows into all
// in-memory group registries and OptionMap so relay hot paths remain 0-DB-query.
func SyncServiceGroupsFromDB() error {
	if DB == nil || !DB.Migrator().HasTable(&ServiceGroup{}) {
		return nil
	}
	var groups []ServiceGroup
	if err := DB.Order("id ASC").Find(&groups).Error; err != nil {
		return err
	}
	if len(groups) == 0 {
		// Unbootstrapped test database; leave legacy option-backed maps untouched.
		return nil
	}

	autoSelectable, autoDesc := readAutoGroupUsableOptions(DB)
	projectServiceGroupsToMemory(groups, autoSelectable, autoDesc)
	return nil
}

func projectServiceGroupsToMemory(groups []ServiceGroup, autoSelectable bool, autoDesc string) {
	allNames := make([]string, 0, len(groups))
	disabledSet := make(map[string]struct{})
	allDescriptions := make(map[string]string, len(groups))
	baseRatios := make(map[string]float64, len(groups))
	nestedRatios := make(map[string]map[string]float64)
	specialUsable := make(map[string]map[string]string)
	usableGroups := make(map[string]string, len(groups)+1)
	topupRatios := make(map[string]float64)
	rateLimits := make(map[string][2]int)

	type autoCandidate struct {
		name  string
		order int
		id    int
	}
	var autoCandidates []autoCandidate

	for _, g := range groups {
		allNames = append(allNames, g.Name)
		if g.Description != "" {
			allDescriptions[g.Name] = g.Description
		}
		if g.Status == ServiceGroupStatusDisabled {
			disabledSet[g.Name] = struct{}{}
			continue
		}
		baseRatios[g.Name] = g.Ratio
		if g.UserSelectable {
			usableGroups[g.Name] = g.Description
		}
		if g.HasTopupRatio {
			topupRatios[g.Name] = g.TopupRatio
		}
		if g.RateLimitSuccess > 0 {
			rateLimits[g.Name] = [2]int{g.RateLimitTotal, g.RateLimitSuccess}
		}
		if sr := decodeSpecialRatios(g.SpecialRatioJSON); len(sr) > 0 {
			nestedRatios[g.Name] = sr
		}
		if su := decodeSpecialUsable(g.SpecialUsableJSON); len(su) > 0 {
			specialUsable[g.Name] = su
		}
		if g.AutoOrder > 0 {
			autoCandidates = append(autoCandidates, autoCandidate{
				name:  g.Name,
				order: g.AutoOrder,
				id:    g.Id,
			})
		}
	}
	if autoSelectable {
		usableGroups["auto"] = autoDesc
	}

	slices.SortFunc(autoCandidates, func(a, b autoCandidate) int {
		if c := cmp.Compare(a.order, b.order); c != 0 {
			return c
		}
		return cmp.Compare(a.id, b.id)
	})
	autoGroupNames := make([]string, 0, len(autoCandidates))
	for _, ac := range autoCandidates {
		autoGroupNames = append(autoGroupNames, ac.name)
	}

	ratio_setting.ReplaceAllGroupRatios(baseRatios, nestedRatios, specialUsable)
	setting.ReplaceUserUsableGroups(usableGroups)
	common.ReplaceTopupGroupRatio(topupRatios)
	setting.SetAutoGroups(autoGroupNames)
	setting.ReplaceModelRequestRateLimitGroup(rateLimits)
	setting.SetGroupStatusSnapshot(allNames, disabledSet, allDescriptions, autoSelectable, autoDesc)

	specJSON := "{}"
	if b, err := common.Marshal(specialUsable); err == nil {
		specJSON = string(b)
	}
	common.OptionMapRWMutex.Lock()
	if common.OptionMap == nil {
		common.OptionMap = make(map[string]string)
	}
	common.OptionMap["GroupRatio"] = ratio_setting.GroupRatio2JSONString()
	common.OptionMap["GroupGroupRatio"] = ratio_setting.GroupGroupRatio2JSONString()
	common.OptionMap["UserUsableGroups"] = setting.UserUsableGroups2JSONString()
	common.OptionMap["TopupGroupRatio"] = common.TopupGroupRatio2JSONString()
	common.OptionMap["AutoGroups"] = setting.AutoGroups2JsonString()
	common.OptionMap["ModelRequestRateLimitGroup"] = setting.ModelRequestRateLimitGroup2JSONString()
	common.OptionMap["group_ratio_setting.group_ratio"] = common.OptionMap["GroupRatio"]
	common.OptionMap["group_ratio_setting.group_group_ratio"] = common.OptionMap["GroupGroupRatio"]
	common.OptionMap["group_ratio_setting.group_special_usable_group"] = specJSON
	common.OptionMapRWMutex.Unlock()
}

func persistProjectedOptionsTx(tx *gorm.DB) error {
	if tx == nil || !tx.Migrator().HasTable(&Option{}) {
		return nil
	}
	var groups []ServiceGroup
	if err := tx.Order("id ASC").Find(&groups).Error; err != nil {
		return err
	}
	autoSelectable, autoDesc := readAutoGroupUsableOptions(tx)

	baseRatios := make(map[string]float64, len(groups))
	nestedRatios := make(map[string]map[string]float64)
	specialUsable := make(map[string]map[string]string)
	usableGroups := make(map[string]string, len(groups)+1)
	topupRatios := make(map[string]float64)
	rateLimits := make(map[string][2]int)

	type autoCandidate struct {
		name  string
		order int
		id    int
	}
	var autoCandidates []autoCandidate

	for _, g := range groups {
		if g.Status == ServiceGroupStatusDisabled {
			continue
		}
		baseRatios[g.Name] = g.Ratio
		if g.UserSelectable {
			usableGroups[g.Name] = g.Description
		}
		if g.HasTopupRatio {
			topupRatios[g.Name] = g.TopupRatio
		}
		if g.RateLimitSuccess > 0 {
			rateLimits[g.Name] = [2]int{g.RateLimitTotal, g.RateLimitSuccess}
		}
		if sr := decodeSpecialRatios(g.SpecialRatioJSON); len(sr) > 0 {
			nestedRatios[g.Name] = sr
		}
		if su := decodeSpecialUsable(g.SpecialUsableJSON); len(su) > 0 {
			specialUsable[g.Name] = su
		}
		if g.AutoOrder > 0 {
			autoCandidates = append(autoCandidates, autoCandidate{name: g.Name, order: g.AutoOrder, id: g.Id})
		}
	}
	if autoSelectable {
		usableGroups["auto"] = autoDesc
	}
	slices.SortFunc(autoCandidates, func(a, b autoCandidate) int {
		if c := cmp.Compare(a.order, b.order); c != 0 {
			return c
		}
		return cmp.Compare(a.id, b.id)
	})
	autoGroupNames := make([]string, 0, len(autoCandidates))
	for _, ac := range autoCandidates {
		autoGroupNames = append(autoGroupNames, ac.name)
	}

	marshalStr := func(v any) (string, error) {
		b, err := common.Marshal(v)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}

	groupRatioStr, err := marshalStr(baseRatios)
	if err != nil {
		return err
	}
	nestedRatioStr, err := marshalStr(nestedRatios)
	if err != nil {
		return err
	}
	specialUsableStr, err := marshalStr(specialUsable)
	if err != nil {
		return err
	}
	usableStr, err := marshalStr(usableGroups)
	if err != nil {
		return err
	}
	topupStr, err := marshalStr(topupRatios)
	if err != nil {
		return err
	}
	autoStr, err := marshalStr(autoGroupNames)
	if err != nil {
		return err
	}
	rateLimitStr, err := marshalStr(rateLimits)
	if err != nil {
		return err
	}

	pairs := [][2]string{
		{"GroupRatio", groupRatioStr},
		{"GroupGroupRatio", nestedRatioStr},
		{"UserUsableGroups", usableStr},
		{"TopupGroupRatio", topupStr},
		{"AutoGroups", autoStr},
		{"ModelRequestRateLimitGroup", rateLimitStr},
		{"group_ratio_setting.group_ratio", groupRatioStr},
		{"group_ratio_setting.group_group_ratio", nestedRatioStr},
		{"group_ratio_setting.group_special_usable_group", specialUsableStr},
	}
	for _, kv := range pairs {
		if err := upsertOptionTx(tx, kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

// SyncChannelGroupsForChannelTx maintains channel_groups for a single channel
// and auto-registers any previously unseen group names as non-public groups so
// channel writes never drop or orphan group associations.
func SyncChannelGroupsForChannelTx(tx *gorm.DB, channelId int, groupCSV string) error {
	if channelId <= 0 {
		return nil
	}
	useDB := DB
	if tx != nil {
		useDB = tx
	}
	if useDB == nil || !useDB.Migrator().HasTable(&ServiceGroup{}) || !useDB.Migrator().HasTable(&ChannelGroup{}) {
		return nil
	}
	var totalGroups int64
	if err := useDB.Model(&ServiceGroup{}).Count(&totalGroups).Error; err != nil || totalGroups == 0 {
		return nil
	}

	if err := useDB.Where("channel_id = ?", channelId).Delete(&ChannelGroup{}).Error; err != nil {
		return err
	}
	names := splitChannelGroupCSV(groupCSV)
	if len(names) == 0 {
		return nil
	}

	lowerNames := make([]string, 0, len(names))
	canonicalByLower := make(map[string]string, len(names))
	for _, raw := range names {
		name, lower, err := NormalizeAndValidateServiceGroupName(raw)
		if err != nil {
			continue
		}
		if _, dup := canonicalByLower[lower]; dup {
			continue
		}
		canonicalByLower[lower] = name
		lowerNames = append(lowerNames, lower)
	}
	if len(lowerNames) == 0 {
		return nil
	}

	var existing []ServiceGroup
	if err := useDB.Where("lower_name IN ?", lowerNames).Find(&existing).Error; err != nil {
		return err
	}
	idByLower := make(map[string]int, len(existing))
	for _, g := range existing {
		idByLower[g.LowerName] = g.Id
	}

	newGroupCreated := false
	for _, lower := range lowerNames {
		if _, ok := idByLower[lower]; ok {
			continue
		}
		g := ServiceGroup{
			Name:           canonicalByLower[lower],
			LowerName:      lower,
			Status:         ServiceGroupStatusEnabled,
			Ratio:          1,
			TopupRatio:     1,
			UserSelectable: false,
		}
		if err := useDB.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "lower_name"}},
			DoNothing: true,
		}).Create(&g).Error; err != nil {
			return err
		}
		if g.Id == 0 {
			var fetched ServiceGroup
			if err := useDB.Where("lower_name = ?", lower).First(&fetched).Error; err == nil {
				g.Id = fetched.Id
			}
		}
		if g.Id > 0 {
			idByLower[lower] = g.Id
			newGroupCreated = true
		}
	}

	cgRows := make([]ChannelGroup, 0, len(lowerNames))
	for _, lower := range lowerNames {
		if gid := idByLower[lower]; gid > 0 {
			cgRows = append(cgRows, ChannelGroup{
				ChannelId: channelId,
				GroupId:   gid,
			})
		}
	}
	if len(cgRows) > 0 {
		if err := useDB.Clauses(clause.OnConflict{DoNothing: true}).Create(&cgRows).Error; err != nil {
			return err
		}
	}
	if newGroupCreated && tx == nil {
		_ = SyncServiceGroupsFromDB()
	}
	return nil
}

func DeleteChannelGroupsByChannelIDsTx(tx *gorm.DB, ids []int) error {
	if len(ids) == 0 {
		return nil
	}
	useDB := DB
	if tx != nil {
		useDB = tx
	}
	if useDB == nil || !useDB.Migrator().HasTable(&ChannelGroup{}) {
		return nil
	}
	return useDB.Where("channel_id IN ?", ids).Delete(&ChannelGroup{}).Error
}

func RebuildAllChannelGroups() error {
	if DB == nil || !DB.Migrator().HasTable(&ServiceGroup{}) || !DB.Migrator().HasTable(&ChannelGroup{}) || !DB.Migrator().HasTable("channels") {
		return nil
	}
	type chRow struct {
		Id    int    `gorm:"column:id"`
		Group string `gorm:"column:group"`
	}
	var rows []chRow
	if err := DB.Table("channels").Select("id, " + commonGroupCol + " AS " + quoteAlias("group")).Find(&rows).Error; err != nil {
		return err
	}
	return DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&ChannelGroup{}).Error; err != nil {
			return err
		}
		for _, r := range rows {
			if err := SyncChannelGroupsForChannelTx(tx, r.Id, r.Group); err != nil {
				return err
			}
		}
		return nil
	})
}

func computeAllGroupRefCounts(db *gorm.DB) (map[string]*ServiceGroupRefCounts, error) {
	counts := make(map[string]*ServiceGroupRefCounts)
	ensure := func(name string) *ServiceGroupRefCounts {
		c := counts[name]
		if c == nil {
			c = &ServiceGroupRefCounts{}
			counts[name] = c
		}
		return c
	}

	type groupCountRow struct {
		Grp string `gorm:"column:grp"`
		Cnt int64  `gorm:"column:cnt"`
	}
	type groupStatusCountRow struct {
		Grp    string `gorm:"column:grp"`
		Status int    `gorm:"column:status"`
		Cnt    int64  `gorm:"column:cnt"`
	}

	if db.Migrator().HasTable("tokens") {
		var tokRows []groupStatusCountRow
		if err := db.Table("tokens").
			Select(commonGroupCol + " AS grp, status, COUNT(*) AS cnt").
			Where("deleted_at IS NULL AND " + commonGroupCol + " <> '' AND " + commonGroupCol + " <> 'auto'").
			Group(commonGroupCol + ", status").
			Scan(&tokRows).Error; err != nil {
			return nil, err
		}
		for _, r := range tokRows {
			c := ensure(r.Grp)
			c.DirectTokenCount += r.Cnt
			c.TokenCount += r.Cnt
			if r.Status == common.TokenStatusEnabled {
				c.EnabledTokenCount += r.Cnt
			}
		}

		type autoTokRow struct {
			Group      string `gorm:"column:grp"`
			AutoGroups string `gorm:"column:auto_groups"`
		}
		var autoRows []autoTokRow
		if err := db.Table("tokens").
			Select(commonGroupCol + " AS grp, auto_groups").
			Where("deleted_at IS NULL AND auto_groups IS NOT NULL AND auto_groups <> ''").
			Scan(&autoRows).Error; err == nil {
			for _, r := range autoRows {
				var arr []string
				if common.UnmarshalJsonStr(r.AutoGroups, &arr) != nil {
					continue
				}
				seen := make(map[string]struct{}, len(arr))
				for _, g := range arr {
					g = strings.TrimSpace(g)
					if g == "" || g == r.Group {
						continue
					}
					if _, dup := seen[g]; dup {
						continue
					}
					seen[g] = struct{}{}
					c := ensure(g)
					c.AutoTokenCount++
					c.TokenCount++
				}
			}
		}
	}

	if db.Migrator().HasTable("channels") {
		type chGroupRow struct {
			Group  string `gorm:"column:grp"`
			Status int    `gorm:"column:status"`
		}
		var chRows []chGroupRow
		if err := db.Table("channels").Select(commonGroupCol + " AS grp, status").Scan(&chRows).Error; err != nil {
			return nil, err
		}
		for _, r := range chRows {
			for _, g := range splitChannelGroupCSV(r.Group) {
				c := ensure(g)
				c.ChannelCount++
				if r.Status == common.ChannelStatusEnabled {
					c.EnabledChannelCount++
				}
			}
		}
	}

	if db.Migrator().HasTable("users") {
		var userRows []groupStatusCountRow
		if err := db.Table("users").
			Select(commonGroupCol + " AS grp, status, COUNT(*) AS cnt").
			Where("deleted_at IS NULL AND " + commonGroupCol + " <> ''").
			Group(commonGroupCol + ", status").
			Scan(&userRows).Error; err != nil {
			return nil, err
		}
		for _, r := range userRows {
			c := ensure(r.Grp)
			c.UserCount += r.Cnt
			if r.Status == common.UserStatusEnabled {
				c.EnabledUserCount += r.Cnt
			}
		}
	}

	if db.Migrator().HasTable("group_manager_scopes") {
		var mgrRows []groupCountRow
		if err := db.Table("group_manager_scopes").
			Select("group_name AS grp, COUNT(*) AS cnt").
			Group("group_name").
			Scan(&mgrRows).Error; err != nil {
			return nil, err
		}
		for _, r := range mgrRows {
			ensure(r.Grp).ManagerCount += r.Cnt
		}
	}

	if db.Migrator().HasTable("subscription_plans") {
		type planRow struct {
			UpgradeGroup   string `gorm:"column:upgrade_group"`
			DowngradeGroup string `gorm:"column:downgrade_group"`
		}
		var plans []planRow
		if err := db.Table("subscription_plans").Select("upgrade_group, downgrade_group").Scan(&plans).Error; err == nil {
			for _, p := range plans {
				up := strings.TrimSpace(p.UpgradeGroup)
				down := strings.TrimSpace(p.DowngradeGroup)
				if up != "" {
					ensure(up).SubscriptionPlanCount++
				}
				if down != "" && down != up {
					ensure(down).SubscriptionPlanCount++
				}
			}
		}
	}

	return counts, nil
}

func GetServiceGroupOverview() (*ServiceGroupOverview, error) {
	if err := BootstrapServiceGroupsIfNeeded(); err != nil {
		return nil, err
	}
	var groups []ServiceGroup
	if err := DB.Order("id ASC").Find(&groups).Error; err != nil {
		return nil, err
	}
	var aliases []GroupAlias
	if DB.Migrator().HasTable(&GroupAlias{}) {
		_ = DB.Order("id ASC").Find(&aliases).Error
	}
	aliasesByGroupID := make(map[int][]string)
	for _, a := range aliases {
		aliasesByGroupID[a.GroupId] = append(aliasesByGroupID[a.GroupId], a.OldName)
	}

	refCounts, err := computeAllGroupRefCounts(DB)
	if err != nil {
		return nil, err
	}

	items := make([]ServiceGroupItem, 0, len(groups))
	for _, g := range groups {
		var rc ServiceGroupRefCounts
		if c := refCounts[g.Name]; c != nil {
			rc = *c
		}
		items = append(items, ServiceGroupItem{
			Id:                    g.Id,
			Name:                  g.Name,
			Description:           g.Description,
			Status:                g.Status,
			Ratio:                 g.Ratio,
			HasTopupRatio:         g.HasTopupRatio,
			TopupRatio:            g.TopupRatio,
			UserSelectable:        g.UserSelectable,
			AutoOrder:             g.AutoOrder,
			RateLimitTotal:        g.RateLimitTotal,
			RateLimitSuccess:      g.RateLimitSuccess,
			SpecialRatios:         decodeSpecialRatios(g.SpecialRatioJSON),
			SpecialUsable:         decodeSpecialUsable(g.SpecialUsableJSON),
			Aliases:               aliasesByGroupID[g.Id],
			ServiceGroupRefCounts: rc,
			CreatedAt:             g.CreatedAt,
			UpdatedAt:             g.UpdatedAt,
		})
	}

	autoSelectable, autoDesc := readAutoGroupUsableOptions(DB)
	return &ServiceGroupOverview{
		Items:               items,
		AutoSelectable:      autoSelectable,
		AutoDescription:     autoDesc,
		DefaultUseAutoGroup: setting.DefaultUseAutoGroup,
		MaxTokenAutoGroups:  setting.GetMaxTokenAutoGroups(),
	}, nil
}

func CreateServiceGroup(input ServiceGroupUpsertInput) (*ServiceGroupItem, error) {
	if err := BootstrapServiceGroupsIfNeeded(); err != nil {
		return nil, err
	}
	name, lower, err := validateServiceGroupInput(&input)
	if err != nil {
		return nil, err
	}
	specRatioStr, err := encodeSpecialRatios(input.SpecialRatios)
	if err != nil {
		return nil, err
	}
	specUsableStr, err := encodeSpecialUsable(input.SpecialUsable)
	if err != nil {
		return nil, err
	}

	var created ServiceGroup
	err = DB.Transaction(func(tx *gorm.DB) error {
		var dupCount int64
		if err := tx.Model(&ServiceGroup{}).Where("lower_name = ?", lower).Count(&dupCount).Error; err != nil {
			return err
		}
		if dupCount > 0 {
			return ErrServiceGroupDuplicate
		}
		if tx.Migrator().HasTable(&GroupAlias{}) {
			if err := tx.Where("lower_old_name = ?", lower).Delete(&GroupAlias{}).Error; err != nil {
				return err
			}
		}
		created = ServiceGroup{
			Name:              name,
			LowerName:         lower,
			Description:       strings.TrimSpace(input.Description),
			Status:            input.Status,
			Ratio:             input.Ratio,
			HasTopupRatio:     input.HasTopupRatio,
			TopupRatio:        input.TopupRatio,
			UserSelectable:    input.UserSelectable,
			AutoOrder:         input.AutoOrder,
			RateLimitTotal:    input.RateLimitTotal,
			RateLimitSuccess:  input.RateLimitSuccess,
			SpecialRatioJSON:  specRatioStr,
			SpecialUsableJSON: specUsableStr,
		}
		if err := tx.Create(&created).Error; err != nil {
			return err
		}
		return persistProjectedOptionsTx(tx)
	})
	if err != nil {
		return nil, err
	}
	if err := SyncServiceGroupsFromDB(); err != nil {
		return nil, err
	}
	if common.MemoryCacheEnabled {
		InvalidatePricingCache()
	}
	return &ServiceGroupItem{
		Id:               created.Id,
		Name:             created.Name,
		Description:      created.Description,
		Status:           created.Status,
		Ratio:            created.Ratio,
		HasTopupRatio:    created.HasTopupRatio,
		TopupRatio:       created.TopupRatio,
		UserSelectable:   created.UserSelectable,
		AutoOrder:        created.AutoOrder,
		RateLimitTotal:   created.RateLimitTotal,
		RateLimitSuccess: created.RateLimitSuccess,
		SpecialRatios:    decodeSpecialRatios(created.SpecialRatioJSON),
		SpecialUsable:    decodeSpecialUsable(created.SpecialUsableJSON),
		CreatedAt:        created.CreatedAt,
		UpdatedAt:        created.UpdatedAt,
	}, nil
}

// cascadeReplaceGroupReferencesTx rewrites all operational references from
// oldName -> newName inside an active transaction, returning user IDs and
// whether any channel routing changed for post-commit cache invalidation.
func cascadeReplaceGroupReferencesTx(tx *gorm.DB, oldName, newName string) (affectedUserIDs []int, channelsTouched bool, err error) {
	if oldName == newName {
		return nil, false, nil
	}

	// 1. Users
	if tx.Migrator().HasTable("users") {
		type userRow struct {
			Id    int    `gorm:"column:id"`
			Group string `gorm:"column:grp"`
		}
		var users []userRow
		if err := tx.Table("users").
			Select("id, "+commonGroupCol+" AS grp").
			Where("deleted_at IS NULL AND "+commonGroupCol+" = ?", oldName).
			Scan(&users).Error; err != nil {
			return nil, false, err
		}
		exactUserIDs := make([]int, 0, len(users))
		for _, u := range users {
			if u.Group == oldName || strings.EqualFold(oldName, newName) {
				exactUserIDs = append(exactUserIDs, u.Id)
			}
		}
		if len(exactUserIDs) > 0 {
			if err := tx.Table("users").Where("id IN ?", exactUserIDs).Update(commonGroupCol, newName).Error; err != nil {
				return nil, false, err
			}
			affectedUserIDs = append(affectedUserIDs, exactUserIDs...)
		}
	}

	// 2. Tokens (both direct tokens.group and JSON tokens.auto_groups)
	if tx.Migrator().HasTable("tokens") {
		type tokRow struct {
			Id         int    `gorm:"column:id"`
			Key        string `gorm:"column:tok_key"`
			Group      string `gorm:"column:grp"`
			AutoGroups string `gorm:"column:auto_groups"`
		}
		var tokens []tokRow
		likePattern := "%" + strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(oldName) + "%"
		if err := tx.Table("tokens").
			Select("id, "+commonKeyCol+" AS tok_key, "+commonGroupCol+" AS grp, auto_groups").
			Where("deleted_at IS NULL AND ("+commonGroupCol+" = ? OR auto_groups LIKE ? ESCAPE '!')", oldName, likePattern).
			Scan(&tokens).Error; err != nil {
			return nil, false, err
		}
		for _, tok := range tokens {
			newGroup := tok.Group
			groupChanged := false
			if tok.Group == oldName || (strings.EqualFold(oldName, newName) && strings.EqualFold(tok.Group, oldName)) {
				newGroup = newName
				groupChanged = tok.Group != newName
			}

			newAutoStr := tok.AutoGroups
			autoChanged := false
			if tok.AutoGroups != "" {
				var arr []string
				if common.UnmarshalJsonStr(tok.AutoGroups, &arr) == nil && len(arr) > 0 {
					rewritten := make([]string, 0, len(arr))
					seen := make(map[string]struct{}, len(arr))
					for _, elem := range arr {
						target := elem
						if elem == oldName {
							target = newName
							autoChanged = true
						}
						if _, dup := seen[target]; dup {
							autoChanged = true
							continue
						}
						seen[target] = struct{}{}
						rewritten = append(rewritten, target)
					}
					if autoChanged {
						b, mErr := common.Marshal(rewritten)
						if mErr != nil {
							return nil, false, mErr
						}
						newAutoStr = string(b)
					}
				}
			}

			if !groupChanged && !autoChanged {
				continue
			}
			if err := invalidateTokenCacheForMutation(tok.Key); err != nil {
				return nil, false, err
			}
			updates := map[string]any{}
			if groupChanged {
				updates["group"] = newGroup
			}
			if autoChanged {
				updates["auto_groups"] = newAutoStr
			}
			if err := tx.Model(&Token{}).Where("id = ?", tok.Id).Updates(updates).Error; err != nil {
				return nil, false, err
			}
		}
	}

	// 3. Channels + channel_groups + abilities
	if tx.Migrator().HasTable("channels") {
		var allChannels []Channel
		if err := tx.Find(&allChannels).Error; err != nil {
			return nil, false, err
		}
		for i := range allChannels {
			ch := &allChannels[i]
			parts := splitChannelGroupCSV(ch.Group)
			changed := false
			nextParts := make([]string, 0, len(parts))
			seen := make(map[string]struct{}, len(parts))
			for _, p := range parts {
				target := p
				if p == oldName || (strings.EqualFold(oldName, newName) && strings.EqualFold(p, oldName)) {
					target = newName
					if p != newName {
						changed = true
					}
				}
				if _, dup := seen[target]; dup {
					changed = true
					continue
				}
				seen[target] = struct{}{}
				nextParts = append(nextParts, target)
			}
			if !changed {
				continue
			}
			channelsTouched = true
			ch.Group = strings.Join(nextParts, ",")
			if err := tx.Model(&Channel{}).Where("id = ?", ch.Id).Update(commonGroupCol, ch.Group).Error; err != nil {
				return nil, false, err
			}
			if err := SyncChannelGroupsForChannelTx(tx, ch.Id, ch.Group); err != nil {
				return nil, false, err
			}
			if tx.Migrator().HasTable(&Ability{}) {
				if err := ch.UpdateAbilities(tx); err != nil {
					return nil, false, err
				}
			}
		}
		if tx.Migrator().HasTable(&Ability{}) {
			if err := tx.Table("abilities").Where(commonGroupCol+" = ?", oldName).Delete(&Ability{}).Error; err != nil {
				return nil, false, err
			}
		}
	}

	// 4. Group manager scopes (deduplicating if manager already had newName)
	if tx.Migrator().HasTable("group_manager_scopes") {
		var oldScopes []GroupManagerScope
		if err := tx.Where("group_name = ?", oldName).Find(&oldScopes).Error; err != nil {
			return nil, false, err
		}
		for _, sc := range oldScopes {
			if sc.GroupName != oldName && !strings.EqualFold(oldName, newName) {
				continue
			}
			var targetExists int64
			if err := tx.Model(&GroupManagerScope{}).
				Where("user_id = ? AND group_name = ? AND id <> ?", sc.UserId, newName, sc.Id).
				Count(&targetExists).Error; err != nil {
				return nil, false, err
			}
			if targetExists > 0 {
				if err := tx.Where("id = ?", sc.Id).Delete(&GroupManagerScope{}).Error; err != nil {
					return nil, false, err
				}
			} else {
				if err := tx.Model(&GroupManagerScope{}).Where("id = ?", sc.Id).Update("group_name", newName).Error; err != nil {
					return nil, false, err
				}
			}
		}
	}

	// 5. Subscription plans, user subscriptions & unfinished async tasks
	if tx.Migrator().HasTable("subscription_plans") {
		if err := tx.Table("subscription_plans").Where("upgrade_group = ?", oldName).Update("upgrade_group", newName).Error; err != nil {
			return nil, false, err
		}
		if err := tx.Table("subscription_plans").Where("downgrade_group = ?", oldName).Update("downgrade_group", newName).Error; err != nil {
			return nil, false, err
		}
	}
	if tx.Migrator().HasTable("user_subscriptions") {
		if err := tx.Table("user_subscriptions").Where("prev_user_group = ?", oldName).Update("prev_user_group", newName).Error; err != nil {
			return nil, false, err
		}
	}
	if tx.Migrator().HasTable("tasks") {
		if err := tx.Table("tasks").
			Where(commonGroupCol+" = ? AND status NOT IN ?", oldName, []string{"SUCCESS", "FAILURE"}).
			Update(commonGroupCol, newName).Error; err != nil {
			return nil, false, err
		}
	}

	// 6. Cross-group special ratio & visibility rules inside all service_groups
	var allGroups []ServiceGroup
	if err := tx.Find(&allGroups).Error; err != nil {
		return nil, false, err
	}
	for _, g := range allGroups {
		rowChanged := false
		sr := decodeSpecialRatios(g.SpecialRatioJSON)
		if val, ok := sr[oldName]; ok {
			delete(sr, oldName)
			if _, exists := sr[newName]; !exists {
				sr[newName] = val
			}
			rowChanged = true
		}
		su := decodeSpecialUsable(g.SpecialUsableJSON)
		if len(su) > 0 {
			nextSU := make(map[string]string, len(su))
			for k, desc := range su {
				nk := k
				if k == oldName {
					nk = newName
					rowChanged = true
				} else if after, ok := strings.CutPrefix(k, "+:"); ok && after == oldName {
					nk = "+:" + newName
					rowChanged = true
				} else if after, ok := strings.CutPrefix(k, "-:"); ok && after == oldName {
					nk = "-:" + newName
					rowChanged = true
				}
				nextSU[nk] = desc
			}
			su = nextSU
		}
		if rowChanged {
			srStr, err := encodeSpecialRatios(sr)
			if err != nil {
				return nil, false, err
			}
			suStr, err := encodeSpecialUsable(su)
			if err != nil {
				return nil, false, err
			}
			if err := tx.Model(&ServiceGroup{}).Where("id = ?", g.Id).Updates(map[string]any{
				"special_ratio_json":  srStr,
				"special_usable_json": suStr,
			}).Error; err != nil {
				return nil, false, err
			}
		}
	}

	return affectedUserIDs, channelsTouched, nil
}

var (
	// Test-only concurrency barrier hooks invoked right after locking target
	// users rows inside UpdateServiceGroup / DeleteServiceGroup transactions.
	serviceGroupRenameAfterUserLockHook func(userIDs []int)
	serviceGroupMergeAfterUserLockHook  func(userIDs []int)
)

func lockUsersAscTx(tx *gorm.DB, userIDs []int) error {
	if len(userIDs) == 0 {
		return nil
	}
	slices.Sort(userIDs)
	userIDs = slices.Compact(userIDs)
	for _, uid := range userIDs {
		var u User
		if err := lockForUpdate(tx).Select("id", "auth_version").First(&u, uid).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				continue
			}
			return err
		}
	}
	return nil
}

func groupManagerUserIDsForGroupTx(tx *gorm.DB, groupName string) (map[int]struct{}, error) {
	result := make(map[int]struct{})
	if groupName == "" || !tx.Migrator().HasTable(&GroupManagerScope{}) {
		return result, nil
	}
	var ids []int
	if err := tx.Model(&GroupManagerScope{}).Where("group_name = ?", groupName).Distinct("user_id").Pluck("user_id", &ids).Error; err != nil {
		return nil, err
	}
	for _, id := range ids {
		if id > 0 {
			result[id] = struct{}{}
		}
	}
	return result, nil
}

func revokeServiceGroupUsersTx(tx *gorm.DB, userIDs []int, action string, detail map[string]any) (int64, error) {
	var totalRevoked int64
	for _, uid := range userIDs {
		_, revokedPATs, err := RevokeUserCredentialsInTx(tx, uid)
		if err != nil {
			return totalRevoked, err
		}
		totalRevoked += revokedPATs
		payloadMap := make(map[string]any, len(detail)+2)
		for k, v := range detail {
			payloadMap[k] = v
		}
		payloadMap["user_id"] = uid
		payloadMap["revoked_access_tokens"] = revokedPATs
		payloadJSON, _ := common.Marshal(payloadMap)
		if err := RecordSecurityAuditSync(tx, SecurityAuditEntry{
			Category:     AuditCategorySecurity,
			Action:       action,
			EntityType:   "user",
			EntityId:     uid,
			TargetUserId: uid,
			AuthMethod:   "system",
			Payload:      string(payloadJSON),
		}); err != nil {
			return totalRevoked, err
		}
	}
	return totalRevoked, nil
}

func postCommitRevokeUsers(userIDs []int, reason string) {
	for _, uid := range userIDs {
		_ = PublishUserAuthCache(uid)
		_, _ = RevokeAllUserSessions(uid, reason)
		_ = InvalidateUserTokensCache(uid)
	}
}

func UpdateServiceGroup(id int, input ServiceGroupUpsertInput) (*ServiceGroupItem, error) {
	if id <= 0 {
		return nil, ErrServiceGroupNotFound
	}
	if err := BootstrapServiceGroupsIfNeeded(); err != nil {
		return nil, err
	}
	name, lower, err := validateServiceGroupInput(&input)
	if err != nil {
		return nil, err
	}
	specRatioStr, err := encodeSpecialRatios(input.SpecialRatios)
	if err != nil {
		return nil, err
	}
	specUsableStr, err := encodeSpecialUsable(input.SpecialUsable)
	if err != nil {
		return nil, err
	}

	var affectedUserIDs []int
	var revokedUserIDs []int
	channelsTouched := false
	statusChanged := false
	extraLockGroupID := 0
	errRetryRenameLock := errors.New("retry service group rename lock")

	for range 5 {
		affectedUserIDs = nil
		revokedUserIDs = nil
		channelsTouched = false
		statusChanged = false

		err = DB.Transaction(func(tx *gorm.DB) error {
			var existing ServiceGroup
			var lockedConflictGroup *ServiceGroup
			if extraLockGroupID > 0 && extraLockGroupID != id {
				firstID, secondID := id, extraLockGroupID
				if firstID > secondID {
					firstID, secondID = secondID, firstID
				}
				var firstG, secondG ServiceGroup
				if err := lockForUpdate(tx).Where("id = ?", firstID).First(&firstG).Error; err != nil {
					if errors.Is(err, gorm.ErrRecordNotFound) {
						if firstID == id {
							return ErrServiceGroupNotFound
						}
					} else {
						return err
					}
				}
				if err := lockForUpdate(tx).Where("id = ?", secondID).First(&secondG).Error; err != nil {
					if errors.Is(err, gorm.ErrRecordNotFound) {
						if secondID == id {
							return ErrServiceGroupNotFound
						}
					} else {
						return err
					}
				}
				if firstID == id {
					existing = firstG
					if secondG.Id > 0 {
						lockedConflictGroup = &secondG
					}
				} else {
					existing = secondG
					if firstG.Id > 0 {
						lockedConflictGroup = &firstG
					}
				}
			} else {
				if err := lockForUpdate(tx).Where("id = ?", id).First(&existing).Error; err != nil {
					if errors.Is(err, gorm.ErrRecordNotFound) {
						return ErrServiceGroupNotFound
					}
					return err
				}
			}
			if existing.LowerName == "default" && lower != "default" {
				return ErrServiceGroupProtected
			}

			if existing.LowerName != lower {
				var dupCount int64
				if err := tx.Model(&ServiceGroup{}).Where("lower_name = ? AND id <> ?", lower, id).Count(&dupCount).Error; err != nil {
					return err
				}
				if dupCount > 0 {
					return ErrServiceGroupDuplicate
				}
			}

			oldName := existing.Name
			statusChanged = existing.Status != input.Status

			// Detect whether renaming oldName -> name steals/overwrites a historical
			// alias currently belonging to a DIFFERENT group (Appendix §3.2):
			// pure renames preserve exact effective coverage and do NOT revoke PATs;
			// alias-conflict renames alter effective historical coverage and MUST
			// lock both involved service_groups in id ASC order, then lock affected
			// users in id ASC order and revoke their credentials.
			if oldName != name && tx.Migrator().HasTable(&GroupAlias{}) && !strings.EqualFold(oldName, name) {
				var conflictAlias GroupAlias
				if err := tx.Where("lower_old_name = ? AND group_id <> ?", lower, id).First(&conflictAlias).Error; err == nil && conflictAlias.GroupId > 0 {
					if conflictAlias.GroupId != extraLockGroupID {
						extraLockGroupID = conflictAlias.GroupId
						return errRetryRenameLock
					}
					if lockedConflictGroup != nil && lockedConflictGroup.Id > 0 {
						mgrsRenamed, err := groupManagerUserIDsForGroupTx(tx, oldName)
						if err != nil {
							return err
						}
						mgrsConflict, err := groupManagerUserIDsForGroupTx(tx, lockedConflictGroup.Name)
						if err != nil {
							return err
						}
						for uid := range mgrsRenamed {
							if _, both := mgrsConflict[uid]; !both {
								revokedUserIDs = append(revokedUserIDs, uid)
							}
						}
						for uid := range mgrsConflict {
							if _, both := mgrsRenamed[uid]; !both {
								revokedUserIDs = append(revokedUserIDs, uid)
							}
						}
						slices.Sort(revokedUserIDs)
						revokedUserIDs = slices.Compact(revokedUserIDs)
						if err := lockUsersAscTx(tx, revokedUserIDs); err != nil {
							return err
						}
						if serviceGroupRenameAfterUserLockHook != nil && len(revokedUserIDs) > 0 {
							serviceGroupRenameAfterUserLockHook(revokedUserIDs)
						}
					}
				} else if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
					return err
				}
			}

			if err := tx.Model(&ServiceGroup{}).Where("id = ?", id).Updates(map[string]any{
				"name":                name,
				"lower_name":          lower,
				"description":         strings.TrimSpace(input.Description),
				"status":              input.Status,
				"ratio":               input.Ratio,
				"has_topup_ratio":     input.HasTopupRatio,
				"topup_ratio":         input.TopupRatio,
				"user_selectable":     input.UserSelectable,
				"auto_order":          input.AutoOrder,
				"rate_limit_total":    input.RateLimitTotal,
				"rate_limit_success":  input.RateLimitSuccess,
				"special_ratio_json":  specRatioStr,
				"special_usable_json": specUsableStr,
			}).Error; err != nil {
				return err
			}

			if oldName != name {
				var cascadeErr error
				affectedUserIDs, channelsTouched, cascadeErr = cascadeReplaceGroupReferencesTx(tx, oldName, name)
				if cascadeErr != nil {
					return cascadeErr
				}
				if tx.Migrator().HasTable(&GroupAlias{}) && !strings.EqualFold(oldName, name) {
					if err := tx.Where("lower_old_name = ?", lower).Delete(&GroupAlias{}).Error; err != nil {
						return err
					}
					alias := GroupAlias{
						OldName:      oldName,
						LowerOldName: strings.ToLower(oldName),
						GroupId:      id,
					}
					if err := tx.Clauses(clause.OnConflict{
						Columns:   []clause.Column{{Name: "lower_old_name"}},
						DoUpdates: clause.AssignmentColumns([]string{"old_name", "group_id"}),
					}).Create(&alias).Error; err != nil {
						return err
					}
				}
				if len(revokedUserIDs) > 0 {
					if _, err := revokeServiceGroupUsersTx(tx, revokedUserIDs, "service_group.rename_revoke", map[string]any{
						"group_id": id,
						"old_name": oldName,
						"new_name": name,
					}); err != nil {
						return err
					}
				}
			}

			return persistProjectedOptionsTx(tx)
		})
		if !errors.Is(err, errRetryRenameLock) {
			break
		}
	}
	if err != nil {
		return nil, err
	}

	if err := SyncServiceGroupsFromDB(); err != nil {
		return nil, err
	}
	for _, uid := range affectedUserIDs {
		_ = RefreshUserGroupCache(uid)
	}
	postCommitRevokeUsers(revokedUserIDs, "service_group_renamed")
	if common.MemoryCacheEnabled {
		if channelsTouched || statusChanged {
			InitChannelCache()
		} else {
			InvalidatePricingCache()
		}
	}

	overview, err := GetServiceGroupOverview()
	if err != nil {
		return nil, err
	}
	for i := range overview.Items {
		if overview.Items[i].Id == id {
			return &overview.Items[i], nil
		}
	}
	return nil, ErrServiceGroupNotFound
}

func DeleteServiceGroup(id int, migrateToGroupID *int) error {
	if id <= 0 {
		return ErrServiceGroupNotFound
	}
	if err := BootstrapServiceGroupsIfNeeded(); err != nil {
		return err
	}

	var affectedUserIDs []int
	var revokedUserIDs []int
	channelsTouched := false

	err := DB.Transaction(func(tx *gorm.DB) error {
		// Lock service groups in ascending id order when merging to avoid deadlocks.
		var group ServiceGroup
		var target ServiceGroup
		if migrateToGroupID != nil && *migrateToGroupID > 0 {
			if *migrateToGroupID == id {
				return errors.New("cannot migrate group to itself")
			}
			firstID, secondID := id, *migrateToGroupID
			if firstID > secondID {
				firstID, secondID = secondID, firstID
			}
			var firstG, secondG ServiceGroup
			if err := lockForUpdate(tx).Where("id = ?", firstID).First(&firstG).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					if firstID == id {
						return ErrServiceGroupNotFound
					}
					return errors.New("migration target group not found")
				}
				return err
			}
			if err := lockForUpdate(tx).Where("id = ?", secondID).First(&secondG).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					if secondID == id {
						return ErrServiceGroupNotFound
					}
					return errors.New("migration target group not found")
				}
				return err
			}
			if firstID == id {
				group, target = firstG, secondG
			} else {
				group, target = secondG, firstG
			}
		} else {
			if err := lockForUpdate(tx).Where("id = ?", id).First(&group).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return ErrServiceGroupNotFound
				}
				return err
			}
		}
		if group.LowerName == "default" {
			return ErrServiceGroupProtected
		}

		if migrateToGroupID != nil && *migrateToGroupID > 0 {
			// Compute users whose effective permission / data coverage actually
			// changes under merge A -> B (Appendix §3.2):
			// - manager of only A or only B: effective coverage expands -> REVOKE
			// - manager of BOTH A and B: effective coverage stays {A, B} -> KEEP
			// - user whose primary users.group moves from A to B -> REVOKE
			mgrsSource, err := groupManagerUserIDsForGroupTx(tx, group.Name)
			if err != nil {
				return err
			}
			mgrsTarget, err := groupManagerUserIDsForGroupTx(tx, target.Name)
			if err != nil {
				return err
			}
			var primaryUsers []int
			if err := tx.Model(&User{}).Where(commonGroupCol+" = ?", group.Name).Pluck("id", &primaryUsers).Error; err != nil {
				return err
			}
			for uid := range mgrsSource {
				if _, both := mgrsTarget[uid]; !both {
					revokedUserIDs = append(revokedUserIDs, uid)
				}
			}
			for uid := range mgrsTarget {
				if _, both := mgrsSource[uid]; !both {
					revokedUserIDs = append(revokedUserIDs, uid)
				}
			}
			for _, uid := range primaryUsers {
				if uid > 0 {
					revokedUserIDs = append(revokedUserIDs, uid)
				}
			}
			slices.Sort(revokedUserIDs)
			revokedUserIDs = slices.Compact(revokedUserIDs)
			if err := lockUsersAscTx(tx, revokedUserIDs); err != nil {
				return err
			}
			if serviceGroupMergeAfterUserLockHook != nil && len(revokedUserIDs) > 0 {
				serviceGroupMergeAfterUserLockHook(revokedUserIDs)
			}

			var cascadeErr error
			affectedUserIDs, channelsTouched, cascadeErr = cascadeReplaceGroupReferencesTx(tx, group.Name, target.Name)
			if cascadeErr != nil {
				return cascadeErr
			}
			if tx.Migrator().HasTable(&GroupAlias{}) {
				if err := tx.Model(&GroupAlias{}).Where("group_id = ?", group.Id).Update("group_id", target.Id).Error; err != nil {
					return err
				}
				if !strings.EqualFold(group.Name, target.Name) {
					alias := GroupAlias{
						OldName:      group.Name,
						LowerOldName: group.LowerName,
						GroupId:      target.Id,
					}
					if err := tx.Clauses(clause.OnConflict{
						Columns:   []clause.Column{{Name: "lower_old_name"}},
						DoUpdates: clause.AssignmentColumns([]string{"old_name", "group_id"}),
					}).Create(&alias).Error; err != nil {
						return err
					}
				}
			}
			if len(revokedUserIDs) > 0 {
				if _, err := revokeServiceGroupUsersTx(tx, revokedUserIDs, "service_group.merge_revoke", map[string]any{
					"source_group_id":   group.Id,
					"source_group_name": group.Name,
					"target_group_id":   target.Id,
					"target_group_name": target.Name,
				}); err != nil {
					return err
				}
			}
		} else {
			refMap, err := computeAllGroupRefCounts(tx)
			if err != nil {
				return err
			}
			var counts ServiceGroupRefCounts
			if c := refMap[group.Name]; c != nil {
				counts = *c
			}
			if counts.Total() > 0 {
				return &ServiceGroupInUseError{
					GroupName: group.Name,
					Counts:    counts,
				}
			}
			// Clean any dangling cross-group rules pointing to group.Name even when 0 entities reference it.
			var others []ServiceGroup
			if err := tx.Where("id <> ?", id).Find(&others).Error; err != nil {
				return err
			}
			for _, og := range others {
				changed := false
				sr := decodeSpecialRatios(og.SpecialRatioJSON)
				if _, ok := sr[group.Name]; ok {
					delete(sr, group.Name)
					changed = true
				}
				su := decodeSpecialUsable(og.SpecialUsableJSON)
				for _, k := range []string{group.Name, "+:" + group.Name, "-:" + group.Name} {
					if _, ok := su[k]; ok {
						delete(su, k)
						changed = true
					}
				}
				if changed {
					srStr, err := encodeSpecialRatios(sr)
					if err != nil {
						return err
					}
					suStr, err := encodeSpecialUsable(su)
					if err != nil {
						return err
					}
					if err := tx.Model(&ServiceGroup{}).Where("id = ?", og.Id).Updates(map[string]any{
						"special_ratio_json":  srStr,
						"special_usable_json": suStr,
					}).Error; err != nil {
						return err
					}
				}
			}
			if tx.Migrator().HasTable(&GroupAlias{}) {
				if err := tx.Where("group_id = ?", id).Delete(&GroupAlias{}).Error; err != nil {
					return err
				}
			}
		}

		if tx.Migrator().HasTable(&ChannelGroup{}) {
			if err := tx.Where("group_id = ?", id).Delete(&ChannelGroup{}).Error; err != nil {
				return err
			}
		}
		if err := tx.Where("id = ?", id).Delete(&ServiceGroup{}).Error; err != nil {
			return err
		}
		return persistProjectedOptionsTx(tx)
	})
	if err != nil {
		return err
	}

	if err := SyncServiceGroupsFromDB(); err != nil {
		return err
	}
	for _, uid := range affectedUserIDs {
		_ = RefreshUserGroupCache(uid)
	}
	postCommitRevokeUsers(revokedUserIDs, "service_group_merged")
	if common.MemoryCacheEnabled {
		if channelsTouched {
			InitChannelCache()
		} else {
			InvalidatePricingCache()
		}
	}
	return nil
}

type AutoGroupGlobalSettingsInput struct {
	OrderedGroupIDs     []int  `json:"ordered_group_ids"`
	AutoSelectable      bool   `json:"auto_selectable"`
	AutoDescription     string `json:"auto_description"`
	DefaultUseAutoGroup bool   `json:"default_use_auto_group"`
	MaxTokenAutoGroups  int    `json:"max_token_auto_groups"`
}

func UpdateAutoGroupSettings(input AutoGroupGlobalSettingsInput) (*ServiceGroupOverview, error) {
	if input.MaxTokenAutoGroups <= 0 {
		return nil, errors.New("max_token_auto_groups must be a positive integer")
	}
	if utf8.RuneCountInString(input.AutoDescription) > 255 {
		return nil, errors.New("auto_description cannot exceed 255 characters")
	}
	if err := BootstrapServiceGroupsIfNeeded(); err != nil {
		return nil, err
	}

	err := DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&ServiceGroup{}).Where("auto_order <> 0").Update("auto_order", 0).Error; err != nil {
			return err
		}
		seen := make(map[int]struct{}, len(input.OrderedGroupIDs))
		rank := 1
		for _, gid := range input.OrderedGroupIDs {
			if gid <= 0 {
				continue
			}
			if _, dup := seen[gid]; dup {
				continue
			}
			seen[gid] = struct{}{}
			res := tx.Model(&ServiceGroup{}).Where("id = ?", gid).Update("auto_order", rank)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected > 0 {
				rank++
			}
		}
		if tx.Migrator().HasTable(&Option{}) {
			if err := upsertOptionTx(tx, OptionKeyServiceGroupsAutoSelectable, strconv.FormatBool(input.AutoSelectable)); err != nil {
				return err
			}
			if err := upsertOptionTx(tx, OptionKeyServiceGroupsAutoDescription, strings.TrimSpace(input.AutoDescription)); err != nil {
				return err
			}
			if err := upsertOptionTx(tx, "DefaultUseAutoGroup", strconv.FormatBool(input.DefaultUseAutoGroup)); err != nil {
				return err
			}
			if err := upsertOptionTx(tx, "MaxTokenAutoGroups", strconv.Itoa(input.MaxTokenAutoGroups)); err != nil {
				return err
			}
		}
		return persistProjectedOptionsTx(tx)
	})
	if err != nil {
		return nil, err
	}

	setting.DefaultUseAutoGroup = input.DefaultUseAutoGroup
	_ = setting.UpdateMaxTokenAutoGroups(strconv.Itoa(input.MaxTokenAutoGroups))
	common.OptionMapRWMutex.Lock()
	if common.OptionMap == nil {
		common.OptionMap = make(map[string]string)
	}
	common.OptionMap["DefaultUseAutoGroup"] = strconv.FormatBool(input.DefaultUseAutoGroup)
	common.OptionMap["MaxTokenAutoGroups"] = strconv.Itoa(input.MaxTokenAutoGroups)
	common.OptionMapRWMutex.Unlock()

	if err := SyncServiceGroupsFromDB(); err != nil {
		return nil, err
	}
	if common.MemoryCacheEnabled {
		InvalidatePricingCache()
	}
	return GetServiceGroupOverview()
}

// SyncLegacyRateLimitOptionToServiceGroups keeps Request Limits' per-group rate
// limit editor compatible with service_groups when modified via PUT /api/option/.
func SyncLegacyRateLimitOptionToServiceGroups(jsonStr string) error {
	if DB == nil || !DB.Migrator().HasTable(&ServiceGroup{}) {
		return nil
	}
	var total int64
	if err := DB.Model(&ServiceGroup{}).Count(&total).Error; err != nil || total == 0 {
		return nil
	}
	var rlMap map[string][2]int
	if err := common.UnmarshalJsonStr(jsonStr, &rlMap); err != nil {
		return err
	}
	if err := DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&ServiceGroup{}).Where("rate_limit_total <> 0 OR rate_limit_success <> 0").Updates(map[string]any{
			"rate_limit_total":   0,
			"rate_limit_success": 0,
		}).Error; err != nil {
			return err
		}
		for gName, limits := range rlMap {
			if limits[1] <= 0 {
				continue
			}
			if err := tx.Model(&ServiceGroup{}).Where("lower_name = ?", strings.ToLower(strings.TrimSpace(gName))).Updates(map[string]any{
				"rate_limit_total":   limits[0],
				"rate_limit_success": limits[1],
			}).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return SyncServiceGroupsFromDB()
}

// ExpandGroupNamesWithAliases expands canonical group names with any historical
// group_aliases (from past renames) and returns expandedNames plus a lookup map
// mapping both canonical and historical names back to the canonical group name.
func ExpandGroupNamesWithAliases(canonicalGroups []string) (expanded []string, toCanonical map[string]string) {
	toCanonical = make(map[string]string, len(canonicalGroups))
	seen := make(map[string]struct{}, len(canonicalGroups))
	for _, g := range canonicalGroups {
		if g == "" {
			continue
		}
		if _, ok := seen[g]; ok {
			continue
		}
		seen[g] = struct{}{}
		expanded = append(expanded, g)
		toCanonical[g] = g
	}
	if len(expanded) == 0 || DB == nil || !DB.Migrator().HasTable(&ServiceGroup{}) || !DB.Migrator().HasTable(&GroupAlias{}) {
		return expanded, toCanonical
	}

	lowerToCanonical := make(map[string]string, len(expanded))
	lowers := make([]string, 0, len(expanded))
	for _, g := range expanded {
		lg := strings.ToLower(g)
		lowerToCanonical[lg] = g
		lowers = append(lowers, lg)
	}
	var sgRows []ServiceGroup
	if err := DB.Select("id, name, lower_name").Where("lower_name IN ?", lowers).Find(&sgRows).Error; err != nil || len(sgRows) == 0 {
		return expanded, toCanonical
	}
	idToCanonical := make(map[int]string, len(sgRows))
	ids := make([]int, 0, len(sgRows))
	for _, sg := range sgRows {
		if cName, ok := lowerToCanonical[sg.LowerName]; ok && cName == sg.Name {
			idToCanonical[sg.Id] = cName
			ids = append(ids, sg.Id)
		}
	}
	if len(ids) == 0 {
		return expanded, toCanonical
	}
	var aliasRows []GroupAlias
	if err := DB.Where("group_id IN ?", ids).Find(&aliasRows).Error; err != nil {
		return expanded, toCanonical
	}
	for _, a := range aliasRows {
		cName, ok := idToCanonical[a.GroupId]
		if !ok || a.OldName == "" {
			continue
		}
		if _, dup := seen[a.OldName]; dup {
			continue
		}
		seen[a.OldName] = struct{}{}
		expanded = append(expanded, a.OldName)
		toCanonical[a.OldName] = cName
	}
	return expanded, toCanonical
}

// ResolveAllGroupAliasMap returns a mapping from historical group_aliases.old_name
// to the current canonical service_groups.name for read-time aggregation.
func ResolveAllGroupAliasMap() map[string]string {
	if DB == nil || !DB.Migrator().HasTable(&ServiceGroup{}) || !DB.Migrator().HasTable(&GroupAlias{}) {
		return nil
	}
	var aliases []GroupAlias
	if err := DB.Find(&aliases).Error; err != nil || len(aliases) == 0 {
		return nil
	}
	groupIDs := make([]int, 0, len(aliases))
	seenID := make(map[int]struct{}, len(aliases))
	for _, a := range aliases {
		if _, ok := seenID[a.GroupId]; !ok {
			seenID[a.GroupId] = struct{}{}
			groupIDs = append(groupIDs, a.GroupId)
		}
	}
	var groups []ServiceGroup
	if err := DB.Select("id, name").Where("id IN ?", groupIDs).Find(&groups).Error; err != nil || len(groups) == 0 {
		return nil
	}
	nameByID := make(map[int]string, len(groups))
	for _, g := range groups {
		nameByID[g.Id] = g.Name
	}
	out := make(map[string]string, len(aliases))
	for _, a := range aliases {
		if cName := nameByID[a.GroupId]; cName != "" && a.OldName != "" && a.OldName != cName {
			out[a.OldName] = cName
		}
	}
	return out
}
