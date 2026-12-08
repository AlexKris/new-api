package dto

const (
	ManagedGroupLogConsistencyBestEffortKeyset = "best_effort_keyset"
	ManagedGroupLogConsistencyOffsetPagination = "offset_pagination"
)

type ManagedGroupLogItem struct {
	CreatedAt           int64  `json:"created_at"`
	Type                int    `json:"type"`
	TokenID             int    `json:"token_id"`
	TokenName           string `json:"token_name"`
	ModelName           string `json:"model_name"`
	UseGroup            string `json:"use_group"`
	PromptTokens        int    `json:"prompt_tokens"`
	CompletionTokens    int    `json:"completion_tokens"`
	CacheTokens         int    `json:"cache_tokens"`
	CacheCreationTokens int    `json:"cache_creation_tokens"`
	Quota               int    `json:"quota"`
	UseTime             int    `json:"use_time"`
	IsStream            bool   `json:"is_stream"`
	RequestID           string `json:"request_id"`
	StatusCode          int    `json:"status_code,omitempty"`
	ErrorType           string `json:"error_type,omitempty"`
	ErrorCode           string `json:"error_code,omitempty"`
}

type ManagedGroupLogPage struct {
	Page              int                   `json:"page"`
	PageSize          int                   `json:"page_size"`
	HasMore           bool                  `json:"has_more"`
	NextCursor        string                `json:"next_cursor,omitempty"`
	ConsistencyModel  string                `json:"consistency_model"`
	WindowClosed      bool                  `json:"window_closed"`
	SettledBeforeTs   int64                 `json:"settled_before_ts"`
	CleanupBeforeTs   *int64                `json:"cleanup_before_ts"`
	Groups            []string              `json:"groups"`
	GroupDescriptions map[string]string     `json:"group_descriptions"`
	Items             []ManagedGroupLogItem `json:"items"`
}
