package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service/datamask"
	"github.com/QuantumNous/new-api/tokenkit"

	"github.com/bytedance/gopkg/util/gopool"
	"github.com/gin-gonic/gin"
	"github.com/klauspost/compress/zstd"
)

const (
	relayCallArchiveContextKey         = "relay_call_archive_collector"
	defaultRelayCallArchiveBodyLimitKB = 8192
	defaultRelayCallArchiveDir         = "./data/call_archive"
	relayCallArchiveDateLayout         = "2006-01-02"
	relayCallArchiveFileSuffix         = ".json.zst"
	relayCallArchiveCleanupInterval    = 24 * time.Hour
	relayCallArchiveErrorLimitBytes    = 8192
)

var (
	relayCallArchiveEnabled         = common.GetEnvOrDefaultBool("CALL_ARCHIVE_ENABLED", false)
	relayCallArchiveRequestEnabled  = common.GetEnvOrDefaultBool("CALL_ARCHIVE_REQUEST_ENABLED", true)
	relayCallArchiveResponseEnabled = common.GetEnvOrDefaultBool("CALL_ARCHIVE_RESPONSE_ENABLED", true)
	relayCallArchiveDir             = common.GetEnvOrDefaultString("CALL_ARCHIVE_DIR", defaultRelayCallArchiveDir)
	relayCallArchiveBodyLimitBytes  = loadRelayCallArchiveBodyLimitBytes()
	ErrRelayCallArchiveBodyMissing  = errors.New("relay call archive body file missing")
)

var sensitiveArchiveKeys = []string{
	"authorization",
	"api_key",
	"apikey",
	"access_token",
	"refresh_token",
	"password",
	"secret",
	"token",
	"cookie",
}

var sensitiveArchiveKeySuffixes = []string{
	"_key",
	"_token",
	"_secret",
	"_password",
}

type RelayCallArchiveCollector struct {
	mu              sync.Mutex
	archive         model.RelayCallArchive
	requestBody     string
	responseBuilder strings.Builder
	flushed         bool
	disabled        bool
	suppressBodies  bool
}

// SuppressRelayCallArchiveBodies clears any buffered request/response body and
// prevents future body capture while still allowing safe metadata persistence.
// Used for rejected protected requests, single-token exempt requests, and
// trusted_plaintext requests under global replace mode.
func SuppressRelayCallArchiveBodies(c *gin.Context) {
	collector := GetRelayCallArchiveCollector(c)
	if collector == nil {
		return
	}
	collector.mu.Lock()
	defer collector.mu.Unlock()
	collector.suppressBodies = true
	collector.requestBody = ""
	collector.responseBuilder.Reset()
	collector.archive.RequestBodyBytes = 0
	collector.archive.ResponseBodyBytes = 0
	collector.archive.RequestTruncated = false
	collector.archive.ResponseTruncated = false
}

type RelayCallArchiveEnvelope struct {
	RequestBody  string `json:"request_body"`
	ResponseBody string `json:"response_body"`
}

func RelayCallArchiveEnabled() bool {
	return relayCallArchiveEnabled
}

func RelayCallArchiveRequestEnabled() bool {
	return relayCallArchiveRequestEnabled
}

func RelayCallArchiveResponseEnabled() bool {
	return relayCallArchiveResponseEnabled
}

func RelayCallArchiveBodyLimitBytes() int {
	return relayCallArchiveBodyLimitBytes
}

func loadRelayCallArchiveBodyLimitBytes() int {
	limitKB := common.GetEnvOrDefault("CALL_ARCHIVE_BODY_LIMIT_KB", defaultRelayCallArchiveBodyLimitKB)
	if limitKB <= 0 {
		return defaultRelayCallArchiveBodyLimitKB * 1024
	}
	return limitKB * 1024
}

func relayCallArchiveRetentionDays() int {
	retentionDays := common.GetEnvOrDefault("CALL_ARCHIVE_RETENTION_DAYS", 0)
	if retentionDays < 0 {
		return 0
	}
	return retentionDays
}

func StartRelayCallArchive(c *gin.Context, info *relaycommon.RelayInfo) *RelayCallArchiveCollector {
	if c == nil || info == nil || !RelayCallArchiveEnabled() {
		return nil
	}
	if common.GetContextKeyBool(c, constant.ContextKeyDisablePayloadRetention) {
		return nil
	}
	channelId := 0
	if info.ChannelMeta != nil {
		channelId = info.ChannelId
	}
	now := common.GetTimestamp()
	collector := &RelayCallArchiveCollector{
		archive: model.RelayCallArchive{
			RequestId:   info.RequestId,
			UserId:      info.UserId,
			TokenId:     info.TokenId,
			ChannelId:   channelId,
			ModelName:   info.OriginModelName,
			RelayMode:   info.RelayMode,
			RelayFormat: string(info.RelayFormat),
			IsStream:    info.IsStream,
			CreatedAt:   now,
			UpdatedAt:   now,
		},
	}
	c.Set(relayCallArchiveContextKey, collector)
	return collector
}

func RefreshRelayCallArchive(c *gin.Context, info *relaycommon.RelayInfo) {
	collector := GetRelayCallArchiveCollector(c)
	if collector == nil || info == nil {
		return
	}
	collector.mu.Lock()
	defer collector.mu.Unlock()
	collector.archive.UserId = info.UserId
	collector.archive.TokenId = info.TokenId
	if info.ChannelMeta != nil && info.ChannelId != 0 {
		collector.archive.ChannelId = info.ChannelId
	}
	collector.archive.ModelName = info.OriginModelName
	collector.archive.RelayMode = info.RelayMode
	collector.archive.RelayFormat = string(info.RelayFormat)
	collector.archive.IsStream = info.IsStream
	collector.archive.UpdatedAt = common.GetTimestamp()
}

func GetRelayCallArchiveCollector(c *gin.Context) *RelayCallArchiveCollector {
	if c == nil {
		return nil
	}
	value, ok := c.Get(relayCallArchiveContextKey)
	if !ok || value == nil {
		return nil
	}
	collector, _ := value.(*RelayCallArchiveCollector)
	return collector
}

func CaptureRelayCallRequest(c *gin.Context, data []byte) {
	collector := GetRelayCallArchiveCollector(c)
	if collector == nil || !RelayCallArchiveRequestEnabled() {
		return
	}
	collector.mu.Lock()
	defer collector.mu.Unlock()
	if collector.disabled || collector.suppressBodies {
		return
	}
	collector.requestBody, collector.archive.RequestTruncated = sanitizeArchiveBody(data, RelayCallArchiveBodyLimitBytes())
	collector.archive.UpdatedAt = common.GetTimestamp()
}

func CaptureRelayCallResponse(c *gin.Context, data []byte, statusCode int) {
	collector := GetRelayCallArchiveCollector(c)
	if collector == nil || !RelayCallArchiveResponseEnabled() {
		return
	}
	collector.mu.Lock()
	defer collector.mu.Unlock()
	if collector.disabled {
		return
	}
	if statusCode > 0 {
		collector.archive.StatusCode = statusCode
	}
	if collector.suppressBodies {
		collector.archive.UpdatedAt = common.GetTimestamp()
		return
	}
	limit := RelayCallArchiveBodyLimitBytes()
	if collector.responseBuilder.Len() < limit {
		sanitized, truncated := sanitizeArchiveBody(data, limit-collector.responseBuilder.Len())
		collector.responseBuilder.WriteString(sanitized)
		collector.archive.ResponseTruncated = collector.archive.ResponseTruncated || truncated
	} else if len(data) > 0 {
		collector.archive.ResponseTruncated = true
	}
	collector.archive.UpdatedAt = common.GetTimestamp()
}

func FinishRelayCallArchive(c *gin.Context, apiErr *types.NewAPIError) {
	collector := GetRelayCallArchiveCollector(c)
	if collector == nil {
		return
	}
	collector.mu.Lock()
	if collector.flushed || collector.disabled || collector.archive.RequestId == "" {
		collector.mu.Unlock()
		return
	}
	collector.flushed = true
	archive := collector.archive
	suppressPlaintext := ShouldSuppressPlaintextLogs(c)
	verifiedProtectedOK := false
	if apiErr == nil && !collector.suppressBodies && suppressPlaintext {
		if dec, ok := GetDataMaskingDecision(c); ok && dec != nil && dec.Mode == DataMaskingDecisionProtected {
			if rawRep, hasRep := common.GetContextKey(c, constant.ContextKeyDataMasking); hasRep && rawRep != nil {
				if rep, ok := rawRep.(datamask.Report); ok && rep.OutboundVerified {
					verifiedProtectedOK = true
				}
			}
		}
	}
	suppressBodies := collector.suppressBodies || (suppressPlaintext && !verifiedProtectedOK)
	requestBody := collector.requestBody
	responseBody := collector.responseBuilder.String()
	if suppressBodies {
		requestBody = ""
		responseBody = ""
		archive.RequestTruncated = false
		archive.ResponseTruncated = false
	}
	archive.RequestBodyBytes = len([]byte(requestBody))
	archive.ResponseBodyBytes = len([]byte(responseBody))
	if apiErr != nil {
		if apiErr.StatusCode > 0 {
			archive.StatusCode = apiErr.StatusCode
		}
		if collector.suppressBodies || suppressPlaintext {
			archive.ErrorMessage = SafeRelayErrorLogMetadata(apiErr)
		} else {
			archive.ErrorMessage = sanitizeArchiveErrorMessage(apiErr.Error())
		}
	}
	archive.UpdatedAt = common.GetTimestamp()
	collector.mu.Unlock()

	gopool.Go(func() {
		if err := persistRelayCallArchive(archive, RelayCallArchiveEnvelope{
			RequestBody:  requestBody,
			ResponseBody: responseBody,
		}); err != nil {
			common.SysError(fmt.Sprintf("failed to persist relay call archive request_id=%s: %v", archive.RequestId, err))
		}
	})
}

func persistRelayCallArchive(archive model.RelayCallArchive, envelope RelayCallArchiveEnvelope) error {
	filePath := RelayCallArchiveFilePath(archive.CreatedAt, archive.RequestId)
	if err := writeRelayCallArchiveEnvelope(filePath, envelope); err != nil {
		return fmt.Errorf("write body: %w", err)
	}
	if err := model.SaveRelayCallArchive(&archive); err != nil {
		archive.Id = 0
		if retryErr := model.SaveRelayCallArchive(&archive); retryErr != nil {
			if _, lookupErr := model.GetRelayCallArchiveByRequestId(archive.RequestId); lookupErr == nil {
				return nil
			}
			return fmt.Errorf("save metadata: %w; retry failed: %v", err, retryErr)
		}
	}
	return nil
}

func RelayCallArchiveFilePath(createdAt int64, requestId string) string {
	_, filePath := deriveRelayCallArchivePath(relayCallArchiveDir, time.Unix(createdAt, 0).UTC(), requestId)
	return filePath
}

func ReadRelayCallArchiveEnvelope(archive *model.RelayCallArchive) (*RelayCallArchiveEnvelope, error) {
	if archive == nil {
		return nil, ErrRelayCallArchiveBodyMissing
	}
	return readRelayCallArchiveEnvelope(RelayCallArchiveFilePath(archive.CreatedAt, archive.RequestId))
}

func CleanRelayCallArchivesLoop() {
	ticker := time.NewTicker(relayCallArchiveCleanupInterval)
	defer ticker.Stop()
	for {
		if err := cleanRelayCallArchives(time.Now().UTC()); err != nil {
			common.SysError(fmt.Sprintf("failed to clean relay call archives: %v", err))
		}
		<-ticker.C
	}
}

func cleanRelayCallArchives(now time.Time) error {
	retentionDays := relayCallArchiveRetentionDays()
	if retentionDays == 0 {
		return nil
	}

	utc := now.UTC()
	cutoff := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -retentionDays)
	entries, err := os.ReadDir(relayCallArchiveDir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			dirDate, err := time.ParseInLocation(relayCallArchiveDateLayout, entry.Name(), time.UTC)
			if err != nil {
				continue
			}
			if !dirDate.Before(cutoff) {
				continue
			}
			dateDir, _ := deriveRelayCallArchivePath(relayCallArchiveDir, dirDate, "")
			if err := os.RemoveAll(dateDir); err != nil {
				return err
			}
		}
	}

	return model.DeleteRelayCallArchivesBefore(cutoff.Unix())
}

func deriveRelayCallArchivePath(rootDir string, date time.Time, requestId string) (string, string) {
	dateDir := filepath.Join(rootDir, date.UTC().Format(relayCallArchiveDateLayout))
	if requestId == "" {
		return dateDir, ""
	}
	return dateDir, filepath.Join(dateDir, requestId+relayCallArchiveFileSuffix)
}

func writeRelayCallArchiveEnvelope(filePath string, envelope RelayCallArchiveEnvelope) error {
	payload, err := common.Marshal(envelope)
	if err != nil {
		return err
	}
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(3)))
	if err != nil {
		return err
	}
	compressed := encoder.EncodeAll(payload, nil)
	encoder.Close()

	dateDir := filepath.Dir(filePath)
	if err := os.MkdirAll(dateDir, 0700); err != nil {
		return err
	}
	rootDir := filepath.Dir(dateDir)
	if rootDir != "." && rootDir != string(os.PathSeparator) {
		if err := os.Chmod(rootDir, 0700); err != nil {
			return err
		}
	}
	if err := os.Chmod(dateDir, 0700); err != nil {
		return err
	}

	tmpFile, err := os.CreateTemp(dateDir, "."+filepath.Base(filePath)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(compressed); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, filePath); err != nil {
		return err
	}
	renamed = true
	return os.Chmod(filePath, 0600)
}

func readRelayCallArchiveEnvelope(filePath string) (*RelayCallArchiveEnvelope, error) {
	compressed, err := os.ReadFile(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrRelayCallArchiveBodyMissing, filePath)
		}
		return nil, err
	}

	decoder, err := zstd.NewReader(nil)
	if err != nil {
		return nil, err
	}
	defer decoder.Close()
	payload, err := decoder.DecodeAll(compressed, nil)
	if err != nil {
		return nil, err
	}

	envelope := RelayCallArchiveEnvelope{}
	if err := common.Unmarshal(payload, &envelope); err != nil {
		return nil, err
	}
	return &envelope, nil
}

func EstimateRelayCallArchiveCompletionTokens(c *gin.Context, modelName string) int {
	collector := GetRelayCallArchiveCollector(c)
	if collector == nil {
		return 0
	}

	collector.mu.Lock()
	responseBody := collector.responseBuilder.String()
	collector.mu.Unlock()

	responseText := extractRelayCallArchiveResponseText(responseBody)
	if responseText == "" {
		return 0
	}
	return tokenkit.Count(modelName, responseText)
}

func sanitizeArchiveBody(data []byte, limit int) (string, bool) {
	if len(data) == 0 {
		return "", false
	}
	if limit <= 0 {
		return "", true
	}
	var value any
	if err := common.Unmarshal(data, &value); err == nil {
		redactArchiveValue(value)
		if sanitized, err := common.Marshal(value); err == nil {
			return truncateArchiveBody(sanitized, limit)
		}
	}
	return truncateArchiveBody(data, limit)
}

func sanitizeArchiveErrorMessage(message string) string {
	message = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, message)
	sanitized, _ := truncateArchiveBody([]byte(strings.Join(strings.Fields(message), " ")), relayCallArchiveErrorLimitBytes)
	return sanitized
}

func truncateArchiveBody(data []byte, limit int) (string, bool) {
	if len(data) <= limit {
		return strings.ToValidUTF8(string(data), ""), false
	}
	limit = utf8SafeArchiveLimit(data, limit)
	return strings.ToValidUTF8(string(data[:limit]), ""), true
}

func utf8SafeArchiveLimit(data []byte, limit int) int {
	if limit >= len(data) {
		return len(data)
	}
	if limit <= 0 {
		return 0
	}
	for limit > 0 && !utf8.RuneStart(data[limit]) {
		limit--
	}
	return limit
}

func redactArchiveValue(value any) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if isSensitiveArchiveKey(key) {
				typed[key] = "[REDACTED]"
				continue
			}
			redactArchiveValue(child)
		}
	case []any:
		for _, child := range typed {
			redactArchiveValue(child)
		}
	}
}

func isSensitiveArchiveKey(key string) bool {
	normalized := strings.ToLower(strings.TrimSpace(key))
	normalized = strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(normalized)
	for _, sensitiveKey := range sensitiveArchiveKeys {
		if normalized == sensitiveKey {
			return true
		}
	}
	for _, suffix := range sensitiveArchiveKeySuffixes {
		if strings.HasSuffix(normalized, suffix) {
			return true
		}
	}
	return false
}

func extractRelayCallArchiveResponseText(responseBody string) string {
	responseBody = strings.TrimSpace(responseBody)
	if responseBody == "" {
		return ""
	}

	var builder strings.Builder
	lines := strings.Split(responseBody, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "data:") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		}
		if line == "" || line == "[DONE]" {
			continue
		}
		var value any
		if err := common.UnmarshalJsonStr(line, &value); err == nil {
			appendRelayCallArchiveResponseText(&builder, value, "")
		}
	}
	if builder.Len() > 0 {
		return builder.String()
	}

	var value any
	if err := common.UnmarshalJsonStr(responseBody, &value); err == nil {
		appendRelayCallArchiveResponseText(&builder, value, "")
	}
	return builder.String()
}

func appendRelayCallArchiveResponseText(builder *strings.Builder, value any, key string) {
	switch typed := value.(type) {
	case map[string]any:
		if eventType, ok := typed["type"].(string); ok && strings.HasPrefix(eventType, "response.") && !strings.HasSuffix(eventType, ".delta") {
			return
		}
		keys := make([]string, 0, len(typed))
		for childKey := range typed {
			keys = append(keys, childKey)
		}
		sort.Strings(keys)
		for _, childKey := range keys {
			if childKey == "usage" || childKey == "metadata" {
				continue
			}
			appendRelayCallArchiveResponseText(builder, typed[childKey], childKey)
		}
	case []any:
		for _, child := range typed {
			appendRelayCallArchiveResponseText(builder, child, key)
		}
	case string:
		switch key {
		case "content", "text", "output_text", "delta":
			builder.WriteString(typed)
		}
	}
}
