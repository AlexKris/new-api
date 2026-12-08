package operation_setting

import (
	"fmt"
	"slices"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/service/datamask"
	"github.com/QuantumNous/new-api/setting/config"
)

const (
	DataMaskingModeOff     = "off"
	DataMaskingModeDetect  = "detect"
	DataMaskingModeReplace = "replace"
)

// DataMaskingSetting configures request-side data masking on channels that
// carry DataMaskingEnabled: count-only detection in detect mode, and
// deterministic single-way placeholder replacement for ReplaceCategories in
// replace mode. When AllTokens is false, only tokens with DataMaskingEnabled
// participate; when true, all tokens participate on enabled channels.
type DataMaskingSetting struct {
	Mode              string   `json:"mode"`               // off | detect | replace
	AllTokens         bool     `json:"all_tokens"`         // apply to all API keys instead of marked keys only
	Categories        []string `json:"categories"`         // datamask category keys to inspect
	ReplaceCategories []string `json:"replace_categories"` // subset of categories replaced when mode == replace
	MaxBodyBytes      int      `json:"max_body_bytes"`     // <= 0 falls back to datamask.DefaultMaxBodyBytes in detect mode
	Dictionary        []string `json:"dictionary"`         // words matched under the dictionary category
}

var dataMaskingSetting = DataMaskingSetting{
	Mode:              DataMaskingModeOff,
	AllTokens:         false,
	Categories:        datamask.DefaultReplaceCategories(),
	ReplaceCategories: datamask.DefaultReplaceCategories(),
	MaxBodyBytes:      datamask.DefaultMaxBodyBytes,
	Dictionary:        []string{},
}

func init() {
	config.GlobalConfig.Register("data_masking_setting", &dataMaskingSetting)
}

func GetDataMaskingSetting() *DataMaskingSetting {
	return &dataMaskingSetting
}

// ParseDataMaskingCategories decodes a category list option. Unknown names are
// rejected when strict (API writes) and dropped otherwise (startup load), so a
// renamed rule never invalidates the whole request policy snapshot.
func ParseDataMaskingCategories(value string, strict bool) ([]string, error) {
	var raw []string
	if err := common.UnmarshalJsonStr(value, &raw); err != nil {
		return nil, fmt.Errorf("invalid data masking categories: %w", err)
	}
	known := datamask.Categories()
	parsed := make([]string, 0, len(raw))
	for _, key := range raw {
		key = strings.TrimSpace(key)
		if key == "" || slices.Contains(parsed, key) {
			continue
		}
		if !slices.Contains(known, key) {
			if strict {
				return nil, fmt.Errorf("unknown data masking category: %s", key)
			}
			continue
		}
		parsed = append(parsed, key)
	}
	return parsed, nil
}
