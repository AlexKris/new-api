package service

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
)

const maxLoggedUserAgentRunes = 512

var requestClientPatterns = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{name: "Codex App", pattern: regexp.MustCompile(`(?i)(?:^|[\s(;])codex[ _-]desktop(?:[/\s]+v?([0-9][0-9A-Za-z.+-]*))?`)},
	{name: "Codex VS Code", pattern: regexp.MustCompile(`(?i)(?:^|[\s(;])codex_vscode(?:[/\s]+v?([0-9][0-9A-Za-z.+-]*))?`)},
	{name: "Codex CLI", pattern: regexp.MustCompile(`(?i)(?:^|[\s(;])(?:codex_cli_rs|codex-cli)(?:[/\s]+v?([0-9][0-9A-Za-z.+-]*))?`)},
	{name: "Claude Code", pattern: regexp.MustCompile(`(?i)(?:^|[\s(;])claude(?:-code|_cli|-cli)(?:[/\s]+v?([0-9][0-9A-Za-z.+-]*))?`)},
	{name: "GitHub Copilot Chat", pattern: regexp.MustCompile(`(?i)(?:^|[\s(;])(?:github[-_ ]?)?copilot[-_ ]?chat(?:[/\s]+v?([0-9][0-9A-Za-z.+-]*))?`)},
	{name: "GitHub Copilot", pattern: regexp.MustCompile(`(?i)(?:^|[\s(;])(?:github[-_ ]?)?copilot(?:[/\s]+v?([0-9][0-9A-Za-z.+-]*))?`)},
	{name: "Codex", pattern: regexp.MustCompile(`(?i)(?:^|[\s(;])codex(?:[/\s]+v?([0-9][0-9A-Za-z.+-]*))?`)},
}

func AppendRequestClientInfo(c *gin.Context, other *model.LogOther) {
	if c == nil || c.Request == nil || other == nil {
		return
	}

	userAgent := sanitizeLoggedUserAgent(c.Request.UserAgent())
	if userAgent == "" {
		return
	}

	clientName, clientVersion := detectRequestClient(userAgent)
	other.SetPublic("user_agent", userAgent)
	other.SetPublic("client_name", clientName)
	if clientVersion != "" {
		other.SetPublic("client_version", clientVersion)
	}
}

func sanitizeLoggedUserAgent(userAgent string) string {
	userAgent = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, userAgent)
	userAgent = strings.Join(strings.Fields(userAgent), " ")
	runes := []rune(userAgent)
	if len(runes) > maxLoggedUserAgentRunes {
		userAgent = string(runes[:maxLoggedUserAgentRunes])
	}
	return userAgent
}

func detectRequestClient(userAgent string) (string, string) {
	for _, candidate := range requestClientPatterns {
		matches := candidate.pattern.FindStringSubmatch(userAgent)
		if len(matches) == 0 {
			continue
		}
		version := ""
		if len(matches) > 1 {
			version = matches[1]
		}
		return candidate.name, version
	}
	return "Unknown", ""
}
