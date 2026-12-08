package model

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/dto"
	"gorm.io/gorm"
)

const (
	managedGroupUsageResultLimit = 5000
	beijingOffsetSeconds         = int64(8 * 3600)
	secondsPerDay                = int64(86400)
)

var (
	ErrManagedGroupUsageResultTooLarge = errors.New("managed group usage result is too large")
	beijingLocation                    = time.FixedZone(dto.ManagedGroupUsageTimezone, int(beijingOffsetSeconds))
)

type ManagedGroupUsageFilter struct {
	Group        string
	TokenID      int
	ModelName    string
	HasModelName bool
	Granularity  string // "" / "summary" / "daily"
}

type usageBreakdownAccumulator struct {
	requestCount        int64
	tokenUsed           int64
	quota               int64
	promptTokens        int64
	completionTokens    int64
	trackedCount        int64
	cacheReadTokens     int64
	cacheCreationTokens int64
	hasInFlightHour     bool
}

func (a *usageBreakdownAccumulator) add(reqCount, tokenUsed, quota, promptTokens, completionTokens, trackedCount, cacheRead, cacheCreate int64, inFlight bool) {
	a.requestCount += reqCount
	a.tokenUsed += tokenUsed
	a.quota += quota
	a.promptTokens += promptTokens
	a.completionTokens += completionTokens
	a.trackedCount += trackedCount
	a.cacheReadTokens += cacheRead
	a.cacheCreationTokens += cacheCreate
	if inFlight {
		a.hasInFlightHour = true
	}
}

// evaluateBreakdownTruthTable implements v4 §2.2 and Appendix §4.1 strictly:
// v1 never emits "verified" or "complete", and never fabricates 0 for missing
// or unverified prompt/completion breakdown counts.
func (a *usageBreakdownAccumulator) evaluate() (coverage string, completeness string, prompt *int64, completion *int64) {
	if a.requestCount <= 0 {
		return dto.BreakdownCoverageUnknown, dto.CompletenessStatusUnknown, nil, nil
	}
	if a.trackedCount <= 0 {
		return dto.BreakdownCoverageNone, dto.CompletenessStatusUnknown, nil, nil
	}
	if a.trackedCount < a.requestCount || a.hasInFlightHour {
		return dto.BreakdownCoveragePartial, dto.CompletenessStatusPartial, nil, nil
	}
	p := a.promptTokens
	c := a.completionTokens
	return dto.BreakdownCoverageUnverified, dto.CompletenessStatusUnknown, &p, &c
}

func beijingDayBounds(ts int64) (date string, start int64, end int64) {
	shifted := ts + beijingOffsetSeconds
	dayIndex := shifted / secondsPerDay
	if shifted < 0 && shifted%secondsPerDay != 0 {
		dayIndex--
	}
	start = dayIndex*secondsPerDay - beijingOffsetSeconds
	end = start + secondsPerDay - 1
	date = time.Unix(start, 0).In(beijingLocation).Format("2006-01-02")
	return date, start, end
}

func buildManagedGroupUsageWatermarks() dto.ManagedGroupUsageWatermarks {
	return dto.ManagedGroupUsageWatermarks{
		BreakdownCollectionStartedAt: GetQuotaBreakdownCollectionStartedAt(),
		LastSuccessfulFlushAt:        GetLastSuccessfulQuotaFlushAt(),
		FlushNote:                    dto.ManagedGroupUsageFlushNote,
		VerifiedCompleteCutoffAt:     nil, // Always nil in v1 (D2-A)
	}
}

func GetManagedGroupTokenUsage(groups []string, startTime int64, endTime int64, filter ManagedGroupUsageFilter) (*dto.ManagedGroupTokenUsage, error) {
	granularity := filter.Granularity
	if granularity == "" {
		granularity = dto.ManagedGroupGranularitySummary
	}
	result := &dto.ManagedGroupTokenUsage{
		Groups:               append([]string(nil), groups...),
		Granularity:          granularity,
		Timezone:             dto.ManagedGroupUsageTimezone,
		QuotaAccountingBasis: dto.ManagedGroupUsageAccountingBasis,
		Watermarks:           buildManagedGroupUsageWatermarks(),
		Summary: dto.ManagedGroupUsageSummary{
			BreakdownCoverage:  dto.BreakdownCoverageUnknown,
			CompletenessStatus: dto.CompletenessStatusUnknown,
		},
		Items:       make([]dto.ManagedGroupTokenUsageItem, 0),
		TokenStates: make(map[int]dto.ManagedGroupTokenState),
	}
	if granularity == dto.ManagedGroupGranularityDaily {
		result.DailyItems = make([]dto.ManagedGroupDailyTokenUsageItem, 0)
	}
	if len(groups) == 0 {
		return result, nil
	}

	now := quotaDataNowFunc()
	currentHourStart := now - (now % 3600)

	expandedGroups, toCanonical := ExpandGroupNamesWithAliases(groups)
	baseQuery := DB.Table("quota_data").
		Where("created_at >= ? AND created_at <= ?", startTime, endTime).
		Where("use_group <> ''").
		Where("use_group <> 'auto'").
		Where("use_group IN ?", expandedGroups).
		Where("token_id <> 0")
	if common.UsingMainDatabase(common.DatabaseTypeMySQL) {
		baseQuery = baseQuery.Where("BINARY use_group IN ?", expandedGroups)
	}
	if filter.Group != "" {
		filterNames, _ := ExpandGroupNamesWithAliases([]string{filter.Group})
		baseQuery = baseQuery.Where("use_group IN ?", filterNames)
		if common.UsingMainDatabase(common.DatabaseTypeMySQL) {
			baseQuery = baseQuery.Where("BINARY use_group IN ?", filterNames)
		}
	}
	if filter.TokenID > 0 {
		baseQuery = baseQuery.Where("token_id = ?", filter.TokenID)
	}
	if filter.HasModelName {
		baseQuery = baseQuery.Where("model_name = ?", filter.ModelName)
	}

	scopeSet := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		scopeSet[group] = struct{}{}
	}

	type summaryKey struct {
		tokenID   int
		modelName string
		useGroup  string
	}
	summaryAcc := &usageBreakdownAccumulator{}
	itemAccs := make(map[summaryKey]*usageBreakdownAccumulator)
	tokenIDs := make([]int, 0)
	seenTokenIDs := make(map[int]struct{})
	trackTokenID := func(id int) {
		if _, exists := seenTokenIDs[id]; !exists {
			seenTokenIDs[id] = struct{}{}
			tokenIDs = append(tokenIDs, id)
		}
	}

	if granularity == dto.ManagedGroupGranularityDaily {
		type hourlyAggRow struct {
			CreatedAt             int64  `gorm:"column:created_at"`
			TokenID               int    `gorm:"column:token_id"`
			ModelName             string `gorm:"column:model_name"`
			UseGroup              string `gorm:"column:use_group"`
			RequestCount          int64  `gorm:"column:request_count"`
			TokenUsed             int64  `gorm:"column:token_used"`
			Quota                 int64  `gorm:"column:quota"`
			PromptTokens          int64  `gorm:"column:prompt_tokens"`
			CompletionTokens      int64  `gorm:"column:completion_tokens"`
			BreakdownTrackedCount int64  `gorm:"column:breakdown_tracked_count"`
			CacheReadTokens       int64  `gorm:"column:cache_read_tokens"`
			CacheCreationTokens   int64  `gorm:"column:cache_creation_tokens"`
		}
		type dailyKey struct {
			date      string
			tokenID   int
			modelName string
			useGroup  string
		}
		type dailyAgg struct {
			key      dailyKey
			dayStart int64
			dayEnd   int64
			acc      usageBreakdownAccumulator
		}

		rows, err := baseQuery.
			Select("created_at, token_id, model_name, use_group, sum(count) as request_count, sum(token_used) as token_used, sum(quota) as quota, sum(prompt_tokens) as prompt_tokens, sum(completion_tokens) as completion_tokens, sum(breakdown_tracked_count) as breakdown_tracked_count, sum(cache_read_tokens) as cache_read_tokens, sum(cache_creation_tokens) as cache_creation_tokens").
			Group("created_at, token_id, model_name, use_group").
			Rows()
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()

		dailyMap := make(map[dailyKey]*dailyAgg)
		for rows.Next() {
			var r hourlyAggRow
			if err := DB.ScanRows(rows, &r); err != nil {
				return nil, err
			}
			useGroup := r.UseGroup
			if canonicalGroup, ok := toCanonical[useGroup]; ok && canonicalGroup != useGroup {
				useGroup = canonicalGroup
			}
			if _, ok := scopeSet[useGroup]; !ok {
				common.SysError(fmt.Sprintf("managed group usage returned out-of-scope group %q", useGroup))
				return nil, errors.New("managed group usage scope validation failed")
			}
			inFlight := r.CreatedAt >= currentHourStart
			dateStr, dayStart, dayEnd := beijingDayBounds(r.CreatedAt)
			dk := dailyKey{date: dateStr, tokenID: r.TokenID, modelName: r.ModelName, useGroup: useGroup}
			entry, exists := dailyMap[dk]
			if !exists {
				if len(dailyMap) >= managedGroupUsageResultLimit {
					return nil, ErrManagedGroupUsageResultTooLarge
				}
				entry = &dailyAgg{key: dk, dayStart: dayStart, dayEnd: dayEnd}
				dailyMap[dk] = entry
			}
			entry.acc.add(r.RequestCount, r.TokenUsed, r.Quota, r.PromptTokens, r.CompletionTokens, r.BreakdownTrackedCount, r.CacheReadTokens, r.CacheCreationTokens, inFlight)

			sk := summaryKey{tokenID: r.TokenID, modelName: r.ModelName, useGroup: useGroup}
			sEntry, sExists := itemAccs[sk]
			if !sExists {
				if len(itemAccs) >= managedGroupUsageResultLimit {
					return nil, ErrManagedGroupUsageResultTooLarge
				}
				sEntry = &usageBreakdownAccumulator{}
				itemAccs[sk] = sEntry
			}
			sEntry.add(r.RequestCount, r.TokenUsed, r.Quota, r.PromptTokens, r.CompletionTokens, r.BreakdownTrackedCount, r.CacheReadTokens, r.CacheCreationTokens, inFlight)
			summaryAcc.add(r.RequestCount, r.TokenUsed, r.Quota, r.PromptTokens, r.CompletionTokens, r.BreakdownTrackedCount, r.CacheReadTokens, r.CacheCreationTokens, inFlight)
			trackTokenID(r.TokenID)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}

		dailyItems := make([]dto.ManagedGroupDailyTokenUsageItem, 0, len(dailyMap))
		for _, entry := range dailyMap {
			cov, comp, promptPtr, completionPtr := entry.acc.evaluate()
			isPartialDay := startTime > entry.dayStart || endTime < entry.dayEnd || entry.dayEnd >= currentHourStart
			dailyItems = append(dailyItems, dto.ManagedGroupDailyTokenUsageItem{
				Date:                 entry.key.date,
				BucketStartTimestamp: entry.dayStart,
				BucketEndTimestamp:   entry.dayEnd,
				IsPartialDay:         isPartialDay,
				TokenID:              entry.key.tokenID,
				ModelName:            entry.key.modelName,
				UseGroup:             entry.key.useGroup,
				RequestCount:         entry.acc.requestCount,
				ConsumeRecordCount:   entry.acc.requestCount,
				TokenUsed:            entry.acc.tokenUsed,
				Quota:                entry.acc.quota,
				ConsumeQuota:         entry.acc.quota,
				PromptTokens:         promptPtr,
				CompletionTokens:     completionPtr,
				CacheReadTokens:      entry.acc.cacheReadTokens,
				CacheCreationTokens:  entry.acc.cacheCreationTokens,
				BreakdownCoverage:    cov,
				CompletenessStatus:   comp,
			})
		}
		slices.SortFunc(dailyItems, func(a, b dto.ManagedGroupDailyTokenUsageItem) int {
			if c := cmp.Compare(b.Date, a.Date); c != 0 {
				return c
			}
			if c := cmp.Compare(b.Quota, a.Quota); c != 0 {
				return c
			}
			if c := cmp.Compare(a.TokenID, b.TokenID); c != 0 {
				return c
			}
			if c := cmp.Compare(a.ModelName, b.ModelName); c != 0 {
				return c
			}
			return cmp.Compare(a.UseGroup, b.UseGroup)
		})
		result.DailyItems = dailyItems
	} else {
		type summaryAggRow struct {
			TokenID               int    `gorm:"column:token_id"`
			ModelName             string `gorm:"column:model_name"`
			UseGroup              string `gorm:"column:use_group"`
			RequestCount          int64  `gorm:"column:request_count"`
			TokenUsed             int64  `gorm:"column:token_used"`
			Quota                 int64  `gorm:"column:quota"`
			PromptTokens          int64  `gorm:"column:prompt_tokens"`
			CompletionTokens      int64  `gorm:"column:completion_tokens"`
			BreakdownTrackedCount int64  `gorm:"column:breakdown_tracked_count"`
			CacheReadTokens       int64  `gorm:"column:cache_read_tokens"`
			CacheCreationTokens   int64  `gorm:"column:cache_creation_tokens"`
			MaxCreatedAt          int64  `gorm:"column:max_created_at"`
		}
		var rows []summaryAggRow
		if err := baseQuery.
			Select("token_id, model_name, use_group, sum(count) as request_count, sum(token_used) as token_used, sum(quota) as quota, sum(prompt_tokens) as prompt_tokens, sum(completion_tokens) as completion_tokens, sum(breakdown_tracked_count) as breakdown_tracked_count, sum(cache_read_tokens) as cache_read_tokens, sum(cache_creation_tokens) as cache_creation_tokens, max(created_at) as max_created_at").
			Group("token_id, model_name, use_group").
			Order("quota DESC, token_id ASC, model_name ASC, use_group ASC").
			Limit(managedGroupUsageResultLimit + 1).
			Find(&rows).Error; err != nil {
			return nil, err
		}
		if len(rows) > managedGroupUsageResultLimit {
			return nil, ErrManagedGroupUsageResultTooLarge
		}
		for _, r := range rows {
			useGroup := r.UseGroup
			if canonicalGroup, ok := toCanonical[useGroup]; ok && canonicalGroup != useGroup {
				useGroup = canonicalGroup
			}
			if _, ok := scopeSet[useGroup]; !ok {
				common.SysError(fmt.Sprintf("managed group usage returned out-of-scope group %q", useGroup))
				return nil, errors.New("managed group usage scope validation failed")
			}
			inFlight := r.MaxCreatedAt >= currentHourStart
			sk := summaryKey{tokenID: r.TokenID, modelName: r.ModelName, useGroup: useGroup}
			entry, exists := itemAccs[sk]
			if !exists {
				entry = &usageBreakdownAccumulator{}
				itemAccs[sk] = entry
			}
			entry.add(r.RequestCount, r.TokenUsed, r.Quota, r.PromptTokens, r.CompletionTokens, r.BreakdownTrackedCount, r.CacheReadTokens, r.CacheCreationTokens, inFlight)
			summaryAcc.add(r.RequestCount, r.TokenUsed, r.Quota, r.PromptTokens, r.CompletionTokens, r.BreakdownTrackedCount, r.CacheReadTokens, r.CacheCreationTokens, inFlight)
			trackTokenID(r.TokenID)
		}
	}

	items := make([]dto.ManagedGroupTokenUsageItem, 0, len(itemAccs))
	for key, acc := range itemAccs {
		cov, comp, promptPtr, completionPtr := acc.evaluate()
		items = append(items, dto.ManagedGroupTokenUsageItem{
			TokenID:             key.tokenID,
			ModelName:           key.modelName,
			UseGroup:            key.useGroup,
			RequestCount:        acc.requestCount,
			ConsumeRecordCount:  acc.requestCount,
			TokenUsed:           acc.tokenUsed,
			Quota:               acc.quota,
			ConsumeQuota:        acc.quota,
			PromptTokens:        promptPtr,
			CompletionTokens:    completionPtr,
			CacheReadTokens:     acc.cacheReadTokens,
			CacheCreationTokens: acc.cacheCreationTokens,
			BreakdownCoverage:   cov,
			CompletenessStatus:  comp,
		})
	}
	slices.SortFunc(items, func(a, b dto.ManagedGroupTokenUsageItem) int {
		if c := cmp.Compare(b.Quota, a.Quota); c != 0 {
			return c
		}
		if c := cmp.Compare(a.TokenID, b.TokenID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ModelName, b.ModelName); c != 0 {
			return c
		}
		return cmp.Compare(a.UseGroup, b.UseGroup)
	})
	result.Items = items

	sumCov, sumComp, sumPrompt, sumCompletion := summaryAcc.evaluate()
	result.Summary = dto.ManagedGroupUsageSummary{
		RequestCount:        summaryAcc.requestCount,
		ConsumeRecordCount:  summaryAcc.requestCount,
		TokenUsed:           summaryAcc.tokenUsed,
		Quota:               summaryAcc.quota,
		ConsumeQuota:        summaryAcc.quota,
		PromptTokens:        sumPrompt,
		CompletionTokens:    sumCompletion,
		CacheReadTokens:     summaryAcc.cacheReadTokens,
		CacheCreationTokens: summaryAcc.cacheCreationTokens,
		BreakdownCoverage:   sumCov,
		CompletenessStatus:  sumComp,
	}

	if len(tokenIDs) == 0 {
		return result, nil
	}
	var tokens []struct {
		Id             int            `gorm:"column:id"`
		Name           string         `gorm:"column:name"`
		RemainQuota    int64          `gorm:"column:remain_quota"`
		UsedQuota      int64          `gorm:"column:used_quota"`
		UnlimitedQuota bool           `gorm:"column:unlimited_quota"`
		DeletedAt      gorm.DeletedAt `gorm:"column:deleted_at"`
	}
	if err := DB.Unscoped().Model(&Token{}).
		Select("id", "name", "remain_quota", "used_quota", "unlimited_quota", "deleted_at").
		Where("id IN ?", tokenIDs).Find(&tokens).Error; err != nil {
		return nil, err
	}
	names := make(map[int]string, len(tokens))
	for _, token := range tokens {
		names[token.Id] = token.Name
		result.TokenStates[token.Id] = dto.ManagedGroupTokenState{
			RemainQuota:    token.RemainQuota,
			UsedQuota:      token.UsedQuota,
			UnlimitedQuota: token.UnlimitedQuota,
			Deleted:        token.DeletedAt.Valid,
		}
	}
	for index := range result.Items {
		name := names[result.Items[index].TokenID]
		if name == "" {
			name = fmt.Sprintf("#%d", result.Items[index].TokenID)
		}
		result.Items[index].TokenName = name
	}
	for index := range result.DailyItems {
		name := names[result.DailyItems[index].TokenID]
		if name == "" {
			name = fmt.Sprintf("#%d", result.DailyItems[index].TokenID)
		}
		result.DailyItems[index].TokenName = name
	}
	return result, nil
}
