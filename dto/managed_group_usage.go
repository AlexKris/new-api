package dto

const (
	ManagedGroupUsageTimezone        = "Asia/Shanghai"
	ManagedGroupUsageAccountingBasis = "consume_logs_gross"
	ManagedGroupUsageFlushNote       = "flush_only_not_completeness_proof"
	ManagedGroupGranularitySummary   = "summary"
	ManagedGroupGranularityDaily     = "daily"

	BreakdownCoverageUnknown    = "unknown"
	BreakdownCoverageNone       = "none"
	BreakdownCoveragePartial    = "partial"
	BreakdownCoverageUnverified = "unverified"

	CompletenessStatusUnknown = "unknown"
	CompletenessStatusPartial = "partial"
)

type ManagedGroupUsageWatermarks struct {
	BreakdownCollectionStartedAt *int64 `json:"breakdown_collection_started_at"`
	LastSuccessfulFlushAt        *int64 `json:"last_successful_flush_at"`
	FlushNote                    string `json:"flush_note"`
	VerifiedCompleteCutoffAt     *int64 `json:"verified_complete_cutoff_at"`
}

type ManagedGroupTokenUsageItem struct {
	TokenID             int    `json:"token_id" gorm:"column:token_id"`
	TokenName           string `json:"token_name" gorm:"-"`
	ModelName           string `json:"model_name" gorm:"column:model_name"`
	UseGroup            string `json:"use_group" gorm:"column:use_group"`
	RequestCount        int64  `json:"request_count" gorm:"column:request_count"`
	ConsumeRecordCount  int64  `json:"consume_record_count" gorm:"-"`
	TokenUsed           int64  `json:"token_used" gorm:"column:token_used"`
	Quota               int64  `json:"quota" gorm:"column:quota"`
	ConsumeQuota        int64  `json:"consume_quota" gorm:"-"`
	PromptTokens        *int64 `json:"prompt_tokens" gorm:"-"`
	CompletionTokens    *int64 `json:"completion_tokens" gorm:"-"`
	CacheReadTokens     int64  `json:"cache_read_tokens" gorm:"column:cache_read_tokens"`
	CacheCreationTokens int64  `json:"cache_creation_tokens" gorm:"column:cache_creation_tokens"`
	BreakdownCoverage   string `json:"breakdown_coverage" gorm:"-"`
	CompletenessStatus  string `json:"completeness_status" gorm:"-"`
}

type ManagedGroupDailyTokenUsageItem struct {
	Date                 string `json:"date"`
	BucketStartTimestamp int64  `json:"bucket_start_timestamp"`
	BucketEndTimestamp   int64  `json:"bucket_end_timestamp"`
	IsPartialDay         bool   `json:"is_partial_day"`
	TokenID              int    `json:"token_id"`
	TokenName            string `json:"token_name"`
	ModelName            string `json:"model_name"`
	UseGroup             string `json:"use_group"`
	RequestCount         int64  `json:"request_count"`
	ConsumeRecordCount   int64  `json:"consume_record_count"`
	TokenUsed            int64  `json:"token_used"`
	Quota                int64  `json:"quota"`
	ConsumeQuota         int64  `json:"consume_quota"`
	PromptTokens         *int64 `json:"prompt_tokens"`
	CompletionTokens     *int64 `json:"completion_tokens"`
	CacheReadTokens      int64  `json:"cache_read_tokens"`
	CacheCreationTokens  int64  `json:"cache_creation_tokens"`
	BreakdownCoverage    string `json:"breakdown_coverage"`
	CompletenessStatus   string `json:"completeness_status"`
}

type ManagedGroupUsageSummary struct {
	RequestCount        int64  `json:"request_count"`
	ConsumeRecordCount  int64  `json:"consume_record_count"`
	TokenUsed           int64  `json:"token_used"`
	Quota               int64  `json:"quota"`
	ConsumeQuota        int64  `json:"consume_quota"`
	PromptTokens        *int64 `json:"prompt_tokens"`
	CompletionTokens    *int64 `json:"completion_tokens"`
	CacheReadTokens     int64  `json:"cache_read_tokens"`
	CacheCreationTokens int64  `json:"cache_creation_tokens"`
	BreakdownCoverage   string `json:"breakdown_coverage"`
	CompletenessStatus  string `json:"completeness_status"`
}

type ManagedGroupTokenState struct {
	RemainQuota    int64 `json:"remain_quota"`
	UsedQuota      int64 `json:"used_quota"`
	UnlimitedQuota bool  `json:"unlimited_quota"`
	Deleted        bool  `json:"deleted"`
}

type ManagedGroupTokenUsage struct {
	Groups               []string                          `json:"groups"`
	GroupDescriptions    map[string]string                 `json:"group_descriptions"`
	Granularity          string                            `json:"granularity"`
	Timezone             string                            `json:"timezone"`
	QuotaAccountingBasis string                            `json:"quota_accounting_basis"`
	Watermarks           ManagedGroupUsageWatermarks       `json:"watermarks"`
	Summary              ManagedGroupUsageSummary          `json:"summary"`
	Items                []ManagedGroupTokenUsageItem      `json:"items"`
	DailyItems           []ManagedGroupDailyTokenUsageItem `json:"daily_items,omitempty"`
	TokenStates          map[int]ManagedGroupTokenState    `json:"token_states,omitempty"`
}
