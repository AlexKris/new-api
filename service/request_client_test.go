package service

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAppendRequestClientInfo(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tests := []struct {
		name       string
		userAgent  string
		client     string
		version    string
		hasVersion bool
	}{
		{name: "codex cli", userAgent: "codex_cli_rs/0.134.0 (macOS)", client: "Codex CLI", version: "0.134.0", hasVersion: true},
		{name: "codex vscode", userAgent: "codex_vscode/0.119.0-alpha.28 (CentOS 3.0.0; x86_64)", client: "Codex VS Code", version: "0.119.0-alpha.28", hasVersion: true},
		{name: "codex app", userAgent: "Codex Desktop/0.142.5 (Mac OS 26.1.0; arm64) unknown (Codex Desktop; 26.623.101652)", client: "Codex App", version: "0.142.5", hasVersion: true},
		{name: "generic codex", userAgent: "codex/0.140.0", client: "Codex", version: "0.140.0", hasVersion: true},
		{name: "claude code", userAgent: "claude-code/2.1.3", client: "Claude Code", version: "2.1.3", hasVersion: true},
		{name: "copilot chat", userAgent: "GitHubCopilotChat/0.35.0", client: "GitHub Copilot Chat", version: "0.35.0", hasVersion: true},
		{name: "unknown", userAgent: "custom-client/1.0", client: "Unknown", hasVersion: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
			ctx.Request = httptest.NewRequest("POST", "/v1/responses", nil)
			ctx.Request.Header.Set("User-Agent", test.userAgent)
			logOther := model.NewLogOther()

			AppendRequestClientInfo(ctx, logOther)
			other := logOther.Snapshot()

			assert.Equal(t, test.userAgent, other["user_agent"])
			assert.Equal(t, test.client, other["client_name"])
			if test.hasVersion {
				assert.Equal(t, test.version, other["client_version"])
			} else {
				assert.NotContains(t, other, "client_version")
			}
		})
	}
}

func TestAppendRequestClientInfoSanitizesUserAgent(t *testing.T) {
	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest("POST", "/v1/responses", nil)
	ctx.Request.Header.Set("User-Agent", "custom\tclient "+strings.Repeat("界", 600))
	logOther := model.NewLogOther()

	AppendRequestClientInfo(ctx, logOther)
	other := logOther.Snapshot()

	userAgent, ok := other["user_agent"].(string)
	require.True(t, ok)
	assert.NotContains(t, userAgent, "\t")
	assert.LessOrEqual(t, len([]rune(userAgent)), maxLoggedUserAgentRunes)
}
