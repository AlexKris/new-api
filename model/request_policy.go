package model

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/service/datamask"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/config"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const dataMaskingHMACOptionKey = "DataMaskingHMACSecret"

// RequestPolicySnapshot is the validated read model behind the request policy
// settings API. It is rebuilt from the option map on every option write, so
// the runtime globals updated by the same write never disagree with it.
type RequestPolicySnapshot struct {
	Version            uint64
	Affinity           operation_setting.ChannelAffinitySetting
	RetryTimes         int
	RetryCodes         []operation_setting.StatusCodeRange
	DisableCodes       []operation_setting.StatusCodeRange
	DisableKeywords    []string
	CheckText          bool
	TextKeywords       []string
	AutoDisable        bool
	DataMasking        operation_setting.DataMaskingSetting
	DataMaskingMatcher *datamask.Dictionary
	Options            map[string]string
}

var requestPolicySnapshot atomic.Pointer[RequestPolicySnapshot]
var requestPolicyVersion atomic.Uint64
var requestPolicyOptionMutex sync.Mutex
var requestPolicyDefaults = requestPolicyDefaultOptions()
var dataMaskingHMACMutex sync.Mutex
var fallbackDataMaskingHMACKey []byte

func requestPolicyDefaultOptions() map[string]string {
	defaults := make(map[string]string)
	for prefix, value := range map[string]any{
		"channel_affinity_setting.": operation_setting.GetChannelAffinitySetting(),
		"data_masking_setting.":     operation_setting.GetDataMaskingSetting(),
		"monitor_setting.":          operation_setting.GetMonitorSetting(),
	} {
		fields, err := config.ConfigToMap(value)
		if err != nil {
			panic(err)
		}
		for field, value := range fields {
			defaults[prefix+field] = value
		}
	}
	defaults["RetryTimes"] = strconv.Itoa(common.RetryTimes)
	defaults["AutomaticRetryStatusCodes"] = operation_setting.AutomaticRetryStatusCodesToString()
	defaults["AutomaticDisableStatusCodes"] = operation_setting.AutomaticDisableStatusCodesToString()
	defaults["AutomaticDisableKeywords"] = operation_setting.AutomaticDisableKeywordsToString()
	defaults["AutomaticDisableChannelEnabled"] = strconv.FormatBool(common.AutomaticDisableChannelEnabled)
	defaults["CheckSensitiveEnabled"] = strconv.FormatBool(setting.CheckSensitiveEnabled)
	defaults["CheckSensitiveOnPromptEnabled"] = strconv.FormatBool(setting.CheckSensitiveOnPromptEnabled)
	defaults["SensitiveWords"] = setting.SensitiveWordsToString()
	defaults["AutomaticEnableChannelEnabled"] = strconv.FormatBool(common.AutomaticEnableChannelEnabled)
	defaults["ChannelDisableThreshold"] = strconv.FormatFloat(common.ChannelDisableThreshold, 'f', -1, 64)
	return defaults
}

func IsRequestPolicyOption(key string) bool {
	if strings.HasPrefix(key, "channel_affinity_setting.") || strings.HasPrefix(key, "data_masking_setting.") {
		return true
	}
	switch key {
	case "CheckSensitiveEnabled", "CheckSensitiveOnPromptEnabled", "SensitiveWords", "AutomaticEnableChannelEnabled", "ChannelDisableThreshold", "monitor_setting.auto_test_channel_enabled", "monitor_setting.auto_test_channel_minutes", "monitor_setting.channel_test_concurrency", "monitor_setting.channel_test_mode", "RetryTimes", "AutomaticRetryStatusCodes", "AutomaticDisableChannelEnabled", "AutomaticDisableStatusCodes", "AutomaticDisableKeywords":
		return true
	}
	return false
}

func CurrentRequestPolicy() *RequestPolicySnapshot {
	if snapshot := requestPolicySnapshot.Load(); snapshot != nil {
		return snapshot
	}
	// Startup and test fixtures may not have loaded options yet.
	snapshot, err := BuildRequestPolicy(nil)
	if err != nil {
		return &RequestPolicySnapshot{Options: map[string]string{}}
	}
	return snapshot
}

// DataMaskingHMACKey returns the deployment key used to derive deterministic
// "[TYPE_8hex]" placeholders. DATA_MASKING_HMAC_KEY takes precedence; otherwise
// a 32-byte random secret is persisted once under DataMaskingHMACSecret (which
// GetOptions redacts automatically via the "Secret" suffix) so master and
// canary nodes share identical placeholders without editing Compose files.
func DataMaskingHMACKey() []byte {
	if envKey := strings.TrimSpace(os.Getenv("DATA_MASKING_HMAC_KEY")); envKey != "" {
		return decodeHMACSecret(envKey)
	}
	common.OptionMapRWMutex.RLock()
	stored := strings.TrimSpace(common.OptionMap[dataMaskingHMACOptionKey])
	common.OptionMapRWMutex.RUnlock()
	if stored != "" {
		return decodeHMACSecret(stored)
	}

	dataMaskingHMACMutex.Lock()
	defer dataMaskingHMACMutex.Unlock()

	common.OptionMapRWMutex.RLock()
	stored = strings.TrimSpace(common.OptionMap[dataMaskingHMACOptionKey])
	common.OptionMapRWMutex.RUnlock()
	if stored != "" {
		return decodeHMACSecret(stored)
	}

	var buf [32]byte
	if len(fallbackDataMaskingHMACKey) == 32 {
		copy(buf[:], fallbackDataMaskingHMACKey)
	} else {
		_, _ = rand.Read(buf[:])
	}
	generated := hex.EncodeToString(buf[:])

	if DB != nil {
		persisted := false
		if err := DB.Clauses(clause.OnConflict{DoNothing: true}).Create(&Option{Key: dataMaskingHMACOptionKey, Value: generated}).Error; err != nil {
			common.SysError(common.LogText("failed to persist data masking HMAC key: %s", err.Error()))
		} else {
			var opt Option
			if err := DB.Where(&Option{Key: dataMaskingHMACOptionKey}).First(&opt).Error; err != nil {
				common.SysError(common.LogText("failed to reload data masking HMAC key: %s", err.Error()))
			} else if strings.TrimSpace(opt.Value) != "" {
				generated = strings.TrimSpace(opt.Value)
				persisted = true
			}
		}
		if persisted {
			common.OptionMapRWMutex.Lock()
			if common.OptionMap != nil {
				common.OptionMap[dataMaskingHMACOptionKey] = generated
			}
			common.OptionMapRWMutex.Unlock()
			return decodeHMACSecret(generated)
		}
	}

	if len(fallbackDataMaskingHMACKey) == 0 {
		fallbackDataMaskingHMACKey = buf[:]
	}
	return fallbackDataMaskingHMACKey
}

func decodeHMACSecret(raw string) []byte {
	if len(raw) == 64 {
		if decoded, err := hex.DecodeString(raw); err == nil {
			return decoded
		}
	}
	return []byte(raw)
}

func BuildRequestPolicy(options map[string]string) (*RequestPolicySnapshot, error) {
	defaults := requestPolicyDefaults

	raw := make(map[string]string)
	for key, value := range defaults {
		if IsRequestPolicyOption(key) {
			raw[key] = value
		}
	}
	maps.Copy(raw, options)
	snapshot := &RequestPolicySnapshot{
		Version: requestPolicyVersion.Add(1),
		Options: raw,
	}
	affinityFields := map[string]string{}
	for key, value := range raw {
		if field, ok := strings.CutPrefix(key, "channel_affinity_setting."); ok {
			switch field {
			case "enabled", "session_mode", "switch_on_success", "keep_on_channel_disabled", "max_entries", "default_ttl_seconds", "rules":
			default:
				return nil, fmt.Errorf("unknown affinity option: %s", key)
			}
			affinityFields[field] = value
		}
	}
	// Decode through JSON so malformed scalar/array values cannot be silently ignored.
	affinityJSON := map[string]json.RawMessage{}
	for key, value := range affinityFields {
		if key == "session_mode" {
			encoded, _ := common.Marshal(value)
			affinityJSON[key] = encoded
		} else {
			affinityJSON[key] = json.RawMessage(value)
		}
	}
	encoded, err := common.Marshal(affinityJSON)
	if err != nil {
		return nil, err
	}
	if err := common.Unmarshal(encoded, &snapshot.Affinity); err != nil {
		return nil, err
	}
	snapshot.DataMasking, err = parseDataMaskingOptions(raw)
	if err != nil {
		return nil, err
	}
	snapshot.DataMaskingMatcher = datamask.CompileDictionaryMatcher(snapshot.DataMasking.Dictionary)
	snapshot.RetryTimes, err = strconv.Atoi(raw["RetryTimes"])
	if err != nil || snapshot.RetryTimes < 0 || snapshot.RetryTimes == math.MaxInt {
		return nil, fmt.Errorf("retry times must be a non-negative integer with room for the initial attempt")
	}
	snapshot.AutoDisable, err = strconv.ParseBool(raw["AutomaticDisableChannelEnabled"])
	if err != nil {
		return nil, err
	}
	snapshot.RetryCodes, err = operation_setting.ParseHTTPStatusCodeRanges(raw["AutomaticRetryStatusCodes"])
	if err != nil {
		return nil, err
	}
	snapshot.DisableCodes, err = operation_setting.ParseHTTPStatusCodeRanges(raw["AutomaticDisableStatusCodes"])
	if err != nil {
		return nil, err
	}
	snapshot.DisableKeywords = strings.Split(raw["AutomaticDisableKeywords"], "\n")
	for _, key := range []string{"CheckSensitiveEnabled", "CheckSensitiveOnPromptEnabled", "AutomaticEnableChannelEnabled", "monitor_setting.auto_test_channel_enabled"} {
		if _, err := strconv.ParseBool(raw[key]); err != nil {
			return nil, fmt.Errorf("invalid boolean: %s", key)
		}
	}
	snapshot.CheckText = raw["CheckSensitiveEnabled"] == "true" && raw["CheckSensitiveOnPromptEnabled"] == "true"
	for word := range strings.SplitSeq(raw["SensitiveWords"], "\n") {
		if word = strings.TrimSpace(word); word != "" {
			snapshot.TextKeywords = append(snapshot.TextKeywords, word)
		}
	}
	if err := operation_setting.ValidateChannelTestConcurrency(raw["monitor_setting.channel_test_concurrency"]); err != nil {
		return nil, err
	}
	for _, key := range []string{"ChannelDisableThreshold", "monitor_setting.auto_test_channel_minutes"} {
		if raw[key] == "" && key == "ChannelDisableThreshold" {
			continue
		}
		value, err := strconv.ParseFloat(raw[key], 64)
		if err != nil || value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
			return nil, fmt.Errorf("invalid numeric value: %s", key)
		}
	}
	switch raw["monitor_setting.channel_test_mode"] {
	case "scheduled_all", "auto_ban_only", "passive_recovery":
	default:
		return nil, fmt.Errorf("invalid channel test mode")
	}

	if snapshot.Affinity.MaxEntries < 0 || snapshot.Affinity.DefaultTTLSeconds < 0 {
		return nil, fmt.Errorf("invalid affinity cache limits")
	}
	switch snapshot.Affinity.SessionMode {
	case "", "off", "prefer", "strict":
	default:
		return nil, fmt.Errorf("invalid global session mode")
	}
	for _, rule := range snapshot.Affinity.Rules {
		switch rule.SessionMode {
		case "", "inherit", "off", "prefer", "strict":
		default:
			return nil, fmt.Errorf("invalid session mode for rule %q", rule.Name)
		}
		patterns := append(append([]string{}, rule.ModelRegex...), rule.PathRegex...)
		if rule.ValueRegex != "" {
			patterns = append(patterns, rule.ValueRegex)
		}
		for _, pattern := range patterns {
			if _, err := regexp.Compile(pattern); err != nil {
				return nil, fmt.Errorf("rule %q: %w", rule.Name, err)
			}
		}
		if rule.TTLSeconds < 0 {
			return nil, fmt.Errorf("negative affinity TTL")
		}
	}
	return snapshot, nil
}

// parseDataMaskingOptions validates the data_masking_setting group. Unknown
// category names are dropped here because this also runs at startup; the API
// write path rejects them in UpdateRequestPolicyOptions.
func parseDataMaskingOptions(raw map[string]string) (operation_setting.DataMaskingSetting, error) {
	var setting operation_setting.DataMaskingSetting
	for key, value := range raw {
		field, ok := strings.CutPrefix(key, "data_masking_setting.")
		if !ok {
			continue
		}
		var err error
		switch field {
		case "mode":
			switch value {
			case operation_setting.DataMaskingModeOff, operation_setting.DataMaskingModeDetect, operation_setting.DataMaskingModeReplace:
				setting.Mode = value
			default:
				return setting, fmt.Errorf("invalid data masking mode")
			}
		case "all_tokens":
			if setting.AllTokens, err = strconv.ParseBool(value); err != nil {
				err = fmt.Errorf("invalid data masking all_tokens")
			}
		case "categories":
			setting.Categories, err = operation_setting.ParseDataMaskingCategories(value, false)
		case "replace_categories":
			setting.ReplaceCategories, err = operation_setting.ParseDataMaskingCategories(value, false)
		case "max_body_bytes":
			if setting.MaxBodyBytes, err = strconv.Atoi(value); err != nil {
				err = fmt.Errorf("invalid data masking max body bytes")
			}
		case "dictionary":
			if err = common.UnmarshalJsonStr(value, &setting.Dictionary); err != nil {
				err = fmt.Errorf("invalid data masking dictionary: %w", err)
			}
		default:
			return setting, fmt.Errorf("unknown data masking option: %s", key)
		}
		if err != nil {
			return setting, err
		}
	}
	return setting, nil
}

func refreshRequestPolicySnapshot() error {
	common.OptionMapRWMutex.RLock()
	options := make(map[string]string)
	for key, value := range common.OptionMap {
		if IsRequestPolicyOption(key) {
			options[key] = value
		}
	}
	common.OptionMapRWMutex.RUnlock()
	if prev := requestPolicySnapshot.Load(); prev != nil {
		merged := make(map[string]string, len(requestPolicyDefaults))
		for key, value := range requestPolicyDefaults {
			if IsRequestPolicyOption(key) {
				merged[key] = value
			}
		}
		maps.Copy(merged, options)
		if maps.Equal(prev.Options, merged) {
			return nil
		}
	}
	snapshot, err := BuildRequestPolicy(options)
	if err == nil {
		requestPolicySnapshot.Store(snapshot)
	}
	return err
}

// UpdateRequestPolicyOptions validates the entire resulting policy before any
// write. Unknown JSON rule fields stay in the original option string.
func UpdateRequestPolicyOptions(values map[string]string) error {
	requestPolicyOptionMutex.Lock()
	defer requestPolicyOptionMutex.Unlock()
	options := maps.Clone(CurrentRequestPolicy().Options)
	for key, value := range values {
		if !IsRequestPolicyOption(key) {
			return fmt.Errorf("not a request policy option: %s", key)
		}
		if key == "data_masking_setting.categories" || key == "data_masking_setting.replace_categories" {
			if _, err := operation_setting.ParseDataMaskingCategories(value, true); err != nil {
				return err
			}
		}
		if key == "data_masking_setting.max_body_bytes" {
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 || n > (64<<20) {
				return fmt.Errorf("data_masking_setting.max_body_bytes must be between 0 and 67108864")
			}
		}
		if key == "data_masking_setting.dictionary" {
			var entries []string
			if err := common.UnmarshalJsonStr(value, &entries); err != nil {
				return fmt.Errorf("invalid data masking dictionary: %w", err)
			}
			if len(entries) > 10000 {
				return fmt.Errorf("data masking dictionary exceeds maximum of 10000 entries")
			}
			if err := datamask.ValidateDictionaryEntries(entries); err != nil {
				return err
			}
		}
		options[key] = value
	}
	snapshot, err := BuildRequestPolicy(options)
	if err != nil {
		return err
	}
	if err := DB.Transaction(func(tx *gorm.DB) error {
		for key, value := range values {
			option := Option{Key: key}
			if err := tx.FirstOrCreate(&option, Option{Key: key}).Error; err != nil {
				return err
			}
			if err := tx.Model(&option).Update("value", value).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for key, value := range values {
		if err := updateOptionMap(key, value); err != nil {
			return err
		}
	}
	requestPolicySnapshot.Store(snapshot)
	return nil
}
