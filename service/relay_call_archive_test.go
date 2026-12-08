package service

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	relaydto "github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service/datamask"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestRelayCallArchiveSanitizesSensitiveFieldsWithoutRedactingTokenParameters(t *testing.T) {
	body := []byte(`{"api_key":"sk-test","x-api-key":"sk-header","max_tokens":128,"messages":[{"role":"user","content":"hello"}],"nested":{"refresh_token":"secret"}}`)

	sanitized, truncated := sanitizeArchiveBody(body, 1024)

	assert.False(t, truncated)
	assert.Contains(t, sanitized, `"api_key":"[REDACTED]"`)
	assert.Contains(t, sanitized, `"x-api-key":"[REDACTED]"`)
	assert.Contains(t, sanitized, `"refresh_token":"[REDACTED]"`)
	assert.Contains(t, sanitized, `"max_tokens":128`)
	assert.NotContains(t, sanitized, "sk-test")
	assert.NotContains(t, sanitized, "sk-header")
	assert.NotContains(t, sanitized, "secret")
}

func TestRelayCallArchiveTruncatesCapturedBodies(t *testing.T) {
	oldEnabled := relayCallArchiveEnabled
	oldLimitBytes := relayCallArchiveBodyLimitBytes
	relayCallArchiveEnabled = true
	relayCallArchiveBodyLimitBytes = 1024
	t.Cleanup(func() {
		relayCallArchiveEnabled = oldEnabled
		relayCallArchiveBodyLimitBytes = oldLimitBytes
	})

	gin.SetMode(gin.TestMode)
	c := &gin.Context{}
	info := &relaycommon.RelayInfo{
		RequestId:       "req-test",
		UserId:          1,
		TokenId:         2,
		OriginModelName: "gpt-test",
		RelayMode:       1,
		RelayFormat:     types.RelayFormatOpenAI,
		ChannelMeta:     &relaycommon.ChannelMeta{ChannelId: 3},
	}
	collector := StartRelayCallArchive(c, info)
	require.NotNil(t, collector)

	CaptureRelayCallRequest(c, []byte(strings.Repeat("a", 2048)))
	CaptureRelayCallResponse(c, []byte(strings.Repeat("b", 800)), http.StatusOK)
	CaptureRelayCallResponse(c, []byte(strings.Repeat("c", 800)), 0)

	assert.Len(t, collector.requestBody, 1024)
	assert.True(t, collector.archive.RequestTruncated)
	assert.Equal(t, http.StatusOK, collector.archive.StatusCode)
	assert.True(t, collector.archive.ResponseTruncated)
	assert.Len(t, collector.responseBuilder.String(), 1024)

	CaptureRelayCallResponse(c, []byte("ok"), 0)
	assert.True(t, collector.archive.ResponseTruncated)
}

func TestRelayCallArchiveSkipsCollectorForTokenRetentionPolicy(t *testing.T) {
	oldEnabled := relayCallArchiveEnabled
	relayCallArchiveEnabled = true
	t.Cleanup(func() {
		relayCallArchiveEnabled = oldEnabled
	})

	c := &gin.Context{}
	common.SetContextKey(c, constant.ContextKeyDisablePayloadRetention, true)
	collector := StartRelayCallArchive(c, &relaycommon.RelayInfo{RequestId: "req-retention-disabled"})

	assert.Nil(t, collector)
	assert.Nil(t, GetRelayCallArchiveCollector(c))
}

func TestRelayCallArchiveConcurrentResponseCaptureRespectsLimit(t *testing.T) {
	oldEnabled := relayCallArchiveEnabled
	oldLimitBytes := relayCallArchiveBodyLimitBytes
	relayCallArchiveEnabled = true
	relayCallArchiveBodyLimitBytes = 1024
	t.Cleanup(func() {
		relayCallArchiveEnabled = oldEnabled
		relayCallArchiveBodyLimitBytes = oldLimitBytes
	})

	c := &gin.Context{}
	collector := StartRelayCallArchive(c, &relaycommon.RelayInfo{RequestId: "req-concurrent"})
	require.NotNil(t, collector)

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			CaptureRelayCallResponse(c, []byte(strings.Repeat("x", 128)), http.StatusOK)
		}()
	}
	wg.Wait()

	assert.Len(t, collector.responseBuilder.String(), 1024)
	assert.True(t, collector.archive.ResponseTruncated)
}

func TestRelayCallArchiveTruncatesAtUTF8Boundary(t *testing.T) {
	body := []byte("你好世界")
	tests := []struct {
		name      string
		limit     int
		expected  string
		truncated bool
	}{
		{name: "inside first rune", limit: 1, expected: "", truncated: true},
		{name: "first rune boundary", limit: 3, expected: "你", truncated: true},
		{name: "inside second rune", limit: 4, expected: "你", truncated: true},
		{name: "second rune boundary", limit: 6, expected: "你好", truncated: true},
		{name: "no truncation", limit: 1024, expected: "你好世界", truncated: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sanitized, truncated := sanitizeArchiveBody(body, test.limit)

			assert.Equal(t, test.truncated, truncated)
			assert.Equal(t, test.expected, sanitized)
			assert.True(t, utf8.ValidString(sanitized))
		})
	}
}

func TestRelayCallArchiveSanitizesErrorMessage(t *testing.T) {
	message := "upstream\nerror\t" + strings.Repeat("界", relayCallArchiveErrorLimitBytes)

	sanitized := sanitizeArchiveErrorMessage(message)

	assert.NotContains(t, sanitized, "\n")
	assert.NotContains(t, sanitized, "\t")
	assert.LessOrEqual(t, len([]byte(sanitized)), relayCallArchiveErrorLimitBytes)
	assert.True(t, utf8.ValidString(sanitized))
}

func TestRelayCallArchiveEnvelopeRoundTrip(t *testing.T) {
	rootDir := t.TempDir()
	createdAt := time.Date(2026, 7, 6, 1, 2, 3, 0, time.UTC)
	_, filePath := deriveRelayCallArchivePath(rootDir, createdAt, "req-round-trip")
	original := RelayCallArchiveEnvelope{
		RequestBody:  `{"messages":[{"role":"user","content":"你好"}]}`,
		ResponseBody: strings.Repeat("响应", 128),
	}

	require.NoError(t, writeRelayCallArchiveEnvelope(filePath, original))
	recovered, err := readRelayCallArchiveEnvelope(filePath)
	require.NoError(t, err)

	assert.Equal(t, original.RequestBody, recovered.RequestBody)
	assert.Equal(t, original.ResponseBody, recovered.ResponseBody)

	fileInfo, err := os.Stat(filePath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), fileInfo.Mode().Perm())

	dateDirInfo, err := os.Stat(filepath.Dir(filePath))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0700), dateDirInfo.Mode().Perm())
}

func TestReadRelayCallArchiveEnvelopeReportsMissingAndCorruptFiles(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), "missing.json.zst")
	_, err := readRelayCallArchiveEnvelope(missingPath)
	assert.ErrorIs(t, err, ErrRelayCallArchiveBodyMissing)

	corruptPath := filepath.Join(t.TempDir(), "corrupt.json.zst")
	require.NoError(t, os.WriteFile(corruptPath, []byte("not-zstd"), 0600))
	_, err = readRelayCallArchiveEnvelope(corruptPath)
	assert.Error(t, err)
	assert.False(t, errors.Is(err, ErrRelayCallArchiveBodyMissing))
}

func TestPersistRelayCallArchiveWritesMetadataAndBodyIdempotently(t *testing.T) {
	db := useRelayCallArchiveTestDB(t)
	oldArchiveDir := relayCallArchiveDir
	relayCallArchiveDir = t.TempDir()
	t.Cleanup(func() { relayCallArchiveDir = oldArchiveDir })

	createdAt := time.Date(2026, 7, 6, 1, 2, 3, 0, time.UTC).Unix()
	archive := model.RelayCallArchive{
		RequestId: "req-persist",
		UserId:    1,
		CreatedAt: createdAt,
		UpdatedAt: createdAt,
	}
	envelope := RelayCallArchiveEnvelope{RequestBody: `{"input":"hello"}`, ResponseBody: `{"output":"world"}`}

	require.NoError(t, persistRelayCallArchive(archive, envelope))
	require.NoError(t, persistRelayCallArchive(archive, envelope))

	var count int64
	require.NoError(t, db.Model(&model.RelayCallArchive{}).Count(&count).Error)
	assert.Equal(t, int64(1), count)
	stored, err := model.GetRelayCallArchiveByRequestId(archive.RequestId)
	require.NoError(t, err)
	recovered, err := ReadRelayCallArchiveEnvelope(stored)
	require.NoError(t, err)
	assert.Equal(t, envelope, *recovered)
}

func TestCleanRelayCallArchivesRemovesExpiredDirectoriesAndRows(t *testing.T) {
	db := useRelayCallArchiveTestDB(t)
	oldArchiveDir := relayCallArchiveDir
	rootDir := t.TempDir()
	relayCallArchiveDir = rootDir
	t.Cleanup(func() { relayCallArchiveDir = oldArchiveDir })
	t.Setenv("CALL_ARCHIVE_RETENTION_DAYS", "2")

	now := time.Date(2026, 7, 6, 12, 0, 0, 0, time.UTC)
	cutoff := time.Date(2026, 7, 4, 0, 0, 0, 0, time.UTC)
	expiredDate := now.AddDate(0, 0, -3)
	freshDate := now.AddDate(0, 0, -1)
	expiredDir, _ := deriveRelayCallArchivePath(rootDir, expiredDate, "")
	cutoffDir, _ := deriveRelayCallArchivePath(rootDir, cutoff, "")
	freshDir, _ := deriveRelayCallArchivePath(rootDir, freshDate, "")
	require.NoError(t, os.MkdirAll(expiredDir, 0700))
	require.NoError(t, os.MkdirAll(cutoffDir, 0700))
	require.NoError(t, os.MkdirAll(freshDir, 0700))
	require.NoError(t, os.MkdirAll(filepath.Join(rootDir, "not-a-date"), 0700))

	rows := []model.RelayCallArchive{
		{RequestId: "req-expired", CreatedAt: expiredDate.Unix()},
		{RequestId: "req-expired-boundary", CreatedAt: cutoff.Add(-time.Second).Unix()},
		{RequestId: "req-cutoff-midnight", CreatedAt: cutoff.Unix()},
		{RequestId: "req-fresh", CreatedAt: cutoff.Add(time.Hour).Unix()},
	}
	require.NoError(t, db.Create(&rows).Error)

	require.NoError(t, cleanRelayCallArchives(now))

	_, err := os.Stat(expiredDir)
	assert.True(t, os.IsNotExist(err))
	_, err = os.Stat(cutoffDir)
	assert.NoError(t, err)
	_, err = os.Stat(freshDir)
	assert.NoError(t, err)
	_, err = os.Stat(filepath.Join(rootDir, "not-a-date"))
	assert.NoError(t, err)

	var remaining []model.RelayCallArchive
	require.NoError(t, db.Order("request_id").Find(&remaining).Error)
	require.Len(t, remaining, 2)
	assert.Equal(t, "req-cutoff-midnight", remaining[0].RequestId)
	assert.Equal(t, "req-fresh", remaining[1].RequestId)
	require.NoError(t, cleanRelayCallArchives(now), "cleanup is repeatable")
}

func TestCleanRelayCallArchivesDisabledRetentionDoesNothing(t *testing.T) {
	db := useRelayCallArchiveTestDB(t)
	t.Setenv("CALL_ARCHIVE_RETENTION_DAYS", "0")
	require.NoError(t, db.Create(&model.RelayCallArchive{RequestId: "req-keep", CreatedAt: 1}).Error)

	require.NoError(t, cleanRelayCallArchives(time.Now().UTC()))

	var count int64
	require.NoError(t, db.Model(&model.RelayCallArchive{}).Count(&count).Error)
	assert.Equal(t, int64(1), count)
}

func TestExtractRelayCallArchiveResponseTextFromJSON(t *testing.T) {
	body := `{"id":"chatcmpl-test","model":"gpt-test","choices":[{"message":{"role":"assistant","content":"hello world"}}],"usage":{"completion_tokens":2}}`

	assert.Equal(t, "hello world", extractRelayCallArchiveResponseText(body))
}

func TestExtractRelayCallArchiveResponseTextFromSSE(t *testing.T) {
	body := strings.Join([]string{
		`data: {"choices":[{"delta":{"content":"hello "}}]}`,
		`data: {"choices":[{"delta":{"content":"world"}}]}`,
		`data: [DONE]`,
	}, "\n")

	assert.Equal(t, "hello world", extractRelayCallArchiveResponseText(body))
}

func TestExtractRelayCallArchiveResponseTextSkipsResponsesSnapshots(t *testing.T) {
	body := strings.Join([]string{
		`data: {"type":"response.output_text.delta","delta":"hello "}`,
		`data: {"type":"response.output_text.delta","delta":"world"}`,
		`data: {"type":"response.output_item.done","item":{"type":"message","content":[{"type":"output_text","text":"hello world"}]}}`,
		`data: {"type":"response.completed","response":{"output":[{"type":"message","content":[{"type":"output_text","text":"hello world"}]}],"usage":{"output_tokens":2}}}`,
		`data: [DONE]`,
	}, "\n")

	assert.Equal(t, "hello world", extractRelayCallArchiveResponseText(body))
}

func useRelayCallArchiveTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	oldDB := model.DB
	oldLogDB := model.LOG_DB
	oldMainDatabaseType := common.MainDatabaseType()
	oldLogDatabaseType := common.LogDatabaseType()
	t.Cleanup(func() {
		model.DB = oldDB
		model.LOG_DB = oldLogDB
		common.SetDatabaseTypes(oldMainDatabaseType, oldLogDatabaseType)
	})

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.RelayCallArchive{}))
	model.DB = db
	model.LOG_DB = db
	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)
	return db
}

// DSNs must point at dedicated, empty test databases.
func TestDeleteRelayCallArchivesBeforeDatabaseMatrix(t *testing.T) {
	for _, dialect := range []string{"sqlite", "mysql", "postgres"} {
		t.Run(dialect, func(t *testing.T) {
			var driver gorm.Dialector = sqlite.Open(":memory:")
			if dialect != "sqlite" {
				dsn := os.Getenv("TEST_ARCHIVE_" + strings.ToUpper(dialect) + "_DSN")
				if dsn == "" {
					t.Skip("archive test DSN is not configured")
				}
				if dialect == "mysql" {
					driver = mysql.Open(dsn)
				} else {
					driver = postgres.New(postgres.Config{DSN: dsn, PreferSimpleProtocol: true})
				}
			}
			db, err := gorm.Open(driver, &gorm.Config{})
			require.NoError(t, err)
			sqlDB, err := db.DB()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, sqlDB.Close()) })
			oldDB := model.DB
			model.DB = db
			t.Cleanup(func() { model.DB = oldDB })
			require.NoError(t, db.AutoMigrate(&model.RelayCallArchive{}, &model.Log{}))
			versionQuery := "select version()"
			if dialect == "sqlite" {
				versionQuery = "select sqlite_version()"
			}
			var version string
			require.NoError(t, db.Raw(versionQuery).Scan(&version).Error)
			t.Logf("database version: %s", version)
			cutoff := int64(1783123200)
			// More than one delete batch, including identical timestamps.
			rows := make([]model.RelayCallArchive, 1005)
			for i := range rows {
				rows[i] = model.RelayCallArchive{RequestId: fmt.Sprintf("expired-%d", i), CreatedAt: cutoff - 1}
			}
			require.NoError(t, db.CreateInBatches(rows, 100).Error)
			require.NoError(t, db.Create(&model.RelayCallArchive{RequestId: "boundary", CreatedAt: cutoff}).Error)
			require.NoError(t, db.Create(&model.RelayCallArchive{RequestId: "recent", CreatedAt: cutoff + 1}).Error)
			require.NoError(t, db.Create(&model.Log{RequestId: "expired-0", CreatedAt: cutoff - 1, Type: model.LogTypeConsume}).Error)
			require.NoError(t, model.DeleteRelayCallArchivesBefore(cutoff))
			require.NoError(t, model.DeleteRelayCallArchivesBefore(cutoff))
			var remaining []string
			require.NoError(t, db.Model(&model.RelayCallArchive{}).Order("created_at").Pluck("request_id", &remaining).Error)
			assert.Equal(t, []string{"boundary", "recent"}, remaining)
			var count int64
			require.NoError(t, db.Model(&model.Log{}).Count(&count).Error)
			assert.Equal(t, int64(1), count, "billing logs are retained")
		})
	}
}

func TestRelayCallArchiveSuppressesErrorMessageUnderDataMasking(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:archive_dm_err_iso?mode=memory&cache=shared"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	require.NoError(t, db.AutoMigrate(&model.RelayCallArchive{}, &model.Option{}, &model.Token{}, &model.Channel{}, &model.Ability{}, &model.ChannelGroup{}))

	oldDB, oldLogDB := model.DB, model.LOG_DB
	oldRedis, oldMem := common.RedisEnabled, common.MemoryCacheEnabled
	oldEnabled, oldReqEnabled, oldRespEnabled := relayCallArchiveEnabled, relayCallArchiveRequestEnabled, relayCallArchiveResponseEnabled
	oldDir := relayCallArchiveDir
	common.OptionMapRWMutex.Lock()
	oldOptMap := common.OptionMap
	common.OptionMap = map[string]string{}
	common.OptionMapRWMutex.Unlock()

	model.DB, model.LOG_DB = db, db
	common.RedisEnabled = false
	common.MemoryCacheEnabled = false
	relayCallArchiveEnabled = true
	relayCallArchiveRequestEnabled = true
	relayCallArchiveResponseEnabled = true
	relayCallArchiveDir = t.TempDir()
	t.Cleanup(func() {
		_ = model.UpdateRequestPolicyOptions(map[string]string{
			"data_masking_setting.mode":       operation_setting.DataMaskingModeOff,
			"data_masking_setting.all_tokens": "false",
		})
		common.OptionMapRWMutex.Lock()
		common.OptionMap = oldOptMap
		common.OptionMapRWMutex.Unlock()
		relayCallArchiveEnabled = oldEnabled
		relayCallArchiveRequestEnabled = oldReqEnabled
		relayCallArchiveResponseEnabled = oldRespEnabled
		relayCallArchiveDir = oldDir
		common.RedisEnabled = oldRedis
		common.MemoryCacheEnabled = oldMem
		model.DB, model.LOG_DB = oldDB, oldLogDB
		_ = sqlDB.Close()
	})

	require.NoError(t, model.UpdateRequestPolicyOptions(map[string]string{
		"data_masking_setting.mode":               operation_setting.DataMaskingModeReplace,
		"data_masking_setting.all_tokens":         "true",
		"data_masking_setting.categories":         `["email","phone"]`,
		"data_masking_setting.replace_categories": `["email","phone"]`,
	}))

	reqSetting := `{"data_masking_policy":"required","data_masking_enabled":true}`
	trustSetting := `{"data_masking_policy":"trusted_plaintext","data_masking_enabled":false}`
	chProt := &model.Channel{Name: "arch-prot", Type: constant.ChannelTypeOpenAI, Key: "sk-ap", Group: "g-arch-prot", Models: "gpt-4o", Status: common.ChannelStatusEnabled, Setting: &reqSetting}
	chTrust := &model.Channel{Name: "arch-trust", Type: constant.ChannelTypeOpenAI, Key: "sk-at", Group: "g-arch-trust", Models: "gpt-4o", Status: common.ChannelStatusEnabled, Setting: &trustSetting}
	require.NoError(t, chProt.Insert())
	require.NoError(t, chTrust.Insert())

	tokProt := &model.Token{UserId: 1, Name: "tok-arch-prot", Key: "sk-tap", Status: common.TokenStatusEnabled, Group: "g-arch-prot", DataMaskingMode: model.TokenDataMaskingModeInherit}
	tokExempt := &model.Token{UserId: 1, Name: "tok-arch-exempt", Key: "sk-tae", Status: common.TokenStatusEnabled, Group: "g-arch-prot", DataMaskingMode: model.TokenDataMaskingModeExempt}
	tokTrust := &model.Token{UserId: 1, Name: "tok-arch-trust", Key: "sk-tat", Status: common.TokenStatusEnabled, Group: "g-arch-trust", DataMaskingMode: model.TokenDataMaskingModeInherit}
	require.NoError(t, db.Create(tokProt).Error)
	require.NoError(t, db.Create(tokExempt).Error)
	require.NoError(t, db.Create(tokTrust).Error)

	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name     string
		tok      *model.Token
		ch       *model.Channel
		group    string
		wantMode DataMaskingDecisionMode
	}{
		{"protected", tokProt, chProt, "g-arch-prot", DataMaskingDecisionProtected},
		{"exempt", tokExempt, chProt, "g-arch-prot", DataMaskingDecisionExempt},
		{"trusted_plaintext", tokTrust, chTrust, "g-arch-trust", DataMaskingDecisionTrustedPlaintext},
	} {
		t.Run(tc.name, func(t *testing.T) {
			marker := "SYNTH_ARCHIVE_ERR_" + tc.name
			reqID := "req-arch-" + tc.name
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
			common.SetContextKey(c, constant.ContextKeyTokenId, tc.tok.Id)
			common.SetContextKey(c, constant.ContextKeyDataMaskingMode, tc.tok.DataMaskingMode)
			common.SetContextKey(c, constant.ContextKeyUsingGroup, tc.group)
			common.SetContextKey(c, constant.ContextKeyUserGroup, tc.group)

			dec, decErr := ResolveAndLockDataMaskingDecision(c, "gpt-4o", tc.group, "/v1/chat/completions")
			require.Nil(t, decErr)
			require.Equal(t, tc.wantMode, dec.Mode)

			info := &relaycommon.RelayInfo{
				RequestId:       reqID,
				UserId:          1,
				TokenId:         tc.tok.Id,
				OriginModelName: "gpt-4o",
				RelayMode:       1,
				RelayFormat:     types.RelayFormatOpenAI,
				ChannelMeta:     &relaycommon.ChannelMeta{ChannelId: tc.ch.Id},
			}
			collector := StartRelayCallArchive(c, info)
			require.NotNil(t, collector)
			SuppressRelayCallArchiveBodies(c)
			CaptureRelayCallRequest(c, []byte(`{"prompt":"`+marker+`"}`))
			CaptureRelayCallResponse(c, []byte(`{"error":{"message":"echo `+marker+`"}}`), http.StatusBadRequest)

			apiErr := types.WithOpenAIError(types.OpenAIError{
				Message: "upstream echoed " + marker,
				Type:    "invalid_request_error",
				Code:    "code_" + marker,
			}, http.StatusBadRequest)
			FinishRelayCallArchive(c, apiErr)

			var persisted *model.RelayCallArchive
			require.Eventually(t, func() bool {
				got, err := model.GetRelayCallArchiveByRequestId(reqID)
				if err != nil || got == nil {
					return false
				}
				persisted = got
				return true
			}, 3*time.Second, 20*time.Millisecond, "archive row must be persisted for %s", tc.name)

			assert.Equal(t, http.StatusBadRequest, persisted.StatusCode, "status code must be preserved in %s", tc.name)
			assert.NotContains(t, persisted.ErrorMessage, marker, "persisted archive ErrorMessage must NOT contain upstream synthetic marker in %s", tc.name)
			assert.Equal(t, 0, persisted.RequestBodyBytes)
			assert.Equal(t, 0, persisted.ResponseBodyBytes)
			env, envErr := ReadRelayCallArchiveEnvelope(persisted)
			require.NoError(t, envErr)
			assert.Empty(t, env.RequestBody)
			assert.Empty(t, env.ResponseBody)
			_ = relaydto.ChannelSettings{}
		})
	}

	// Success paths under global replace mode:
	// - protected + OutboundVerified==true retains verified masked request & pre-unmask response + status 200;
	// - protected without OutboundVerified fails closed with 0-byte bodies + status 200;
	// - trusted_plaintext & exempt suppress bodies (0 bytes) while STILL recording status 200.
	for _, tc := range []struct {
		name             string
		tok              *model.Token
		ch               *model.Channel
		group            string
		wantMode         DataMaskingDecisionMode
		suppressBefore   bool
		outboundVerified bool
		wantBodies       bool
	}{
		{"protected_200_verified", tokProt, chProt, "g-arch-prot", DataMaskingDecisionProtected, false, true, true},
		{"protected_200_unverified", tokProt, chProt, "g-arch-prot", DataMaskingDecisionProtected, false, false, false},
		{"trusted_plaintext_200", tokTrust, chTrust, "g-arch-trust", DataMaskingDecisionTrustedPlaintext, true, false, false},
		{"exempt_200", tokExempt, chProt, "g-arch-prot", DataMaskingDecisionExempt, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reqID := "req-arch-ok-" + tc.name
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
			common.SetContextKey(c, constant.ContextKeyTokenId, tc.tok.Id)
			common.SetContextKey(c, constant.ContextKeyDataMaskingMode, tc.tok.DataMaskingMode)
			common.SetContextKey(c, constant.ContextKeyUsingGroup, tc.group)
			common.SetContextKey(c, constant.ContextKeyUserGroup, tc.group)

			dec, decErr := ResolveAndLockDataMaskingDecision(c, "gpt-4o", tc.group, "/v1/chat/completions")
			require.Nil(t, decErr)
			require.Equal(t, tc.wantMode, dec.Mode)

			info := &relaycommon.RelayInfo{
				RequestId:       reqID,
				UserId:          1,
				TokenId:         tc.tok.Id,
				OriginModelName: "gpt-4o",
				RelayMode:       1,
				RelayFormat:     types.RelayFormatOpenAI,
				ChannelMeta:     &relaycommon.ChannelMeta{ChannelId: tc.ch.Id},
			}
			collector := StartRelayCallArchive(c, info)
			require.NotNil(t, collector)
			if tc.suppressBefore {
				SuppressRelayCallArchiveBodies(c)
			}
			if tc.outboundVerified {
				common.SetContextKey(c, constant.ContextKeyDataMasking, datamask.Report{
					Mode:             operation_setting.DataMaskingModeReplace,
					InspectionStatus: datamask.InspectionStatusCompleteReplaced,
					Replaced:         1,
					OutboundVerified: true,
				})
			}
			reqJSON := `{"prompt":"masked [EMAIL_12345678]"}`
			respJSON := `{"reply":"echo [EMAIL_12345678]"}`
			CaptureRelayCallRequest(c, []byte(reqJSON))
			CaptureRelayCallResponse(c, []byte(respJSON), http.StatusOK)
			FinishRelayCallArchive(c, nil)

			var persisted *model.RelayCallArchive
			require.Eventually(t, func() bool {
				got, err := model.GetRelayCallArchiveByRequestId(reqID)
				if err != nil || got == nil {
					return false
				}
				persisted = got
				return true
			}, 3*time.Second, 20*time.Millisecond, "archive row must be persisted for %s", tc.name)

			assert.Equal(t, http.StatusOK, persisted.StatusCode, "HTTP 200 status_code must be recorded even when bodies are suppressed (%s)", tc.name)
			env, envErr := ReadRelayCallArchiveEnvelope(persisted)
			require.NoError(t, envErr)
			if tc.wantBodies {
				assert.Equal(t, len(reqJSON), persisted.RequestBodyBytes)
				assert.Equal(t, len(respJSON), persisted.ResponseBodyBytes)
				assert.Equal(t, reqJSON, env.RequestBody)
				assert.Equal(t, respJSON, env.ResponseBody)
			} else {
				assert.Equal(t, 0, persisted.RequestBodyBytes)
				assert.Equal(t, 0, persisted.ResponseBodyBytes)
				assert.Empty(t, env.RequestBody)
				assert.Empty(t, env.ResponseBody)
			}
		})
	}
}
