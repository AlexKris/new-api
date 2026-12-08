package datamask

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func inspectAll(text string) Report {
	return Inspect(text, Options{Categories: Categories()})
}

func TestInspectCountsEachRule(t *testing.T) {
	cases := []struct {
		name string
		text string
		hits map[string]int
	}{
		// secret_prefix
		{"openai key", "sk-abcdefghijklmnopqrstuvwxyz0123", map[string]int{CategorySecretPrefix: 1}},
		{"anthropic key counts once", "sk-ant-api03-abcdefghijklmnopqrst", map[string]int{CategorySecretPrefix: 1}},
		{"github token", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", map[string]int{CategorySecretPrefix: 1}},
		{"aws access key id", "AKIAIOSFODNN7EXAMPLE", map[string]int{CategorySecretPrefix: 1}},
		{"slack bot token", "xoxb" + "-123456789012-abcdefghijklmnop", map[string]int{CategorySecretPrefix: 1}},
		{"google api key", "AIzaSyA-1234567890abcdefghijklmno", map[string]int{CategorySecretPrefix: 1}},
		{"short sk prefix", "sk-short", nil},
		{"adjacent JSON keys", `{"a":"sk-abcdefghijklmnopqrstuv","b":"sk-zyxwvutsrqponmlkjihgfe"}`, map[string]int{CategorySecretPrefix: 2}},
		// secret_keyword
		{"keyword assignment", `api_key = "abcdefghijklmnop"`, map[string]int{CategorySecretKeyword: 1}},
		{"env style keyword", "OPENAI_API_KEY=abcdefghijklmnop", map[string]int{CategorySecretKeyword: 1}},
		{"json bearer header", `"Authorization": "Bearer abcdefghijkl"`, map[string]int{CategorySecretKeyword: 1}},
		{"symbol-leading password", `"password":"!complex-password-123"`, map[string]int{CategoryPassword: 1}},
		{"quoted variable reference", `"password":"${LONG_PASSWORD}"`, nil},
		{"two compact passwords", `{"password":"!abcdefgh","token":"#ijklmnopqrst"}`, map[string]int{CategoryPassword: 1, CategorySecretKeyword: 1}},
		{"short 9-char token ignored as non-machine credential", `{"token":"#ijklmnop"}`, nil},
		{"wecom aesKey and appSecret caught", `wecom.aesKey=3wvhQgqf9H6mUcT6xWS1cVXcBzyhph9IFvY2SEfN6V3 appSecret="Zk8mN2pQr5sTv9wXy3aBc6dEf"`, map[string]int{CategorySecretKeyword: 2}},
		{"jvm field type descriptor ignored", `// Field token:Ljava/lang/String;`, nil},
		{"quoted js string concat ignored", `{"token":"` + "`+password+`" + `"}`, nil},
		{"empty password", `password=""`, nil},
		{"null token", "token: null", nil},
		{"variable reference", "api_key=${API_KEY}", nil},
		{"keyword inside identifier", "mysecret=abcdefghijkl", nil},
		// private_key
		{"rsa private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890abcdef\n-----END RSA PRIVATE KEY-----", map[string]int{CategoryPrivateKey: 1}},
		{"pkcs8 private key", "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----", map[string]int{CategoryPrivateKey: 1}},
		{"bare private key header literal ignored", "-----BEGIN RSA PRIVATE KEY-----", nil},
		{"ellipsis private key doc skeleton ignored", "-----BEGIN OPENSSH PRIVATE KEY-----\n...\n-----END OPENSSH PRIVATE KEY-----", nil},
		{"public key", "-----BEGIN PUBLIC KEY-----", nil},
		// jwt
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", map[string]int{CategoryJWT: 1}},
		{"two segments", "eyJabcdefgh.defghijkl", nil},
		// connection_string (public hosts only)
		{"public dsn with password", "postgres://app:p%40ss@db.corp.cn:5432/app", map[string]int{CategoryConnectionString: 1}},
		{"single-label container dsn skipped", "postgres://app:p%40ss@db:5432/app", nil},
		{"intranet ip dsn skipped", "postgres://app:p%40ss@10.0.1.18:5432/app", map[string]int{CategoryPrivateIP: 1}},
		{"internal domain dsn skipped without email leak", "postgres://app:P!ssw0rd@db.internal:5432/app", nil},
		{"url without password", "https://docs.internal/path", nil},
		// phone
		{"phone in chinese text", "联系 13812345678 谢谢", map[string]int{CategoryPhone: 1}},
		{"phone glued to cjk", "联系13812345678谢谢", map[string]int{CategoryPhone: 1}},
		{"two phones", "13812345678,13912345678", map[string]int{CategoryPhone: 2}},
		{"millisecond timestamp", "1699999999999", nil},
		{"phone after letter", "a13812345678", nil},
		// id_card
		{"id card", "11010519491231002X", map[string]int{CategoryIDCard: 1}},
		{"id card lowercase x", "11010519491231002x", map[string]int{CategoryIDCard: 1}},
		{"id card wrong check digit", "110105194912310021", nil},
		{"id card invalid date", "11010519491232002X", nil},
		{"id card invalid province code", "006628199001015717", nil},
		{"id card float64 fractional digits rejected", "0.006628199001015717", nil},
		{"id card decimal prefix valid province rejected", "0.110105194912310028", nil},
		// bank_card
		{"bank card", "4111111111111111", map[string]int{CategoryBankCard: 1}},
		{"bank card luhn failure", "4111111111111112", nil},
		{"bank card glued to digit", "14111111111111111", nil},
		{"bank card glued to letters", "a4111111111111111b", nil},
		{"bank card glued to cjk", "卡号4111111111111111请核实", map[string]int{CategoryBankCard: 1}},
		{"git sha with 16 decimal digits", "commit/52967056f9a6a4995d4431889903330543d0e9bc", nil},
		{"java serialVersionUID long literal", "private static final long serialVersionUID = 4831000000003468L;", nil},
		{"alphanumeric contract number", "VALUES ('HT5501202017128245')", nil},
		// email
		{"email", "alice@corp.com", map[string]int{CategoryEmail: 1}},
		{"example.com", "bob@example.com", nil},
		{"example.com subdomain", "svc@mail.example.com", nil},
		{"test.com", "x@test.com", nil},
		{"localhost", "root@localhost", nil},
		// uscc
		{"uscc", "91350100M000100Y43", map[string]int{CategoryUSCC: 1}},
		{"uscc wrong check", "91350100M000100Y44", nil},
		{"uscc redacted mask", `{"creditNo":"91310000XXXXXXXXXX"}`, nil},
		// private_ip
		{"ten net", "10.0.0.1", map[string]int{CategoryPrivateIP: 1}},
		{"home net", "192.168.1.100", map[string]int{CategoryPrivateIP: 1}},
		{"172.16", "172.16.5.4", map[string]int{CategoryPrivateIP: 1}},
		{"172.32 is public", "172.32.0.1", nil},
		{"public dns", "8.8.8.8", nil},
		{"five segments", "10.0.0.1.5", nil},
		{"long last octet", "10.0.0.1234", nil},
		{"octet out of range", "10.0.0.256", nil},
		// mixed
		{"mixed text", "contact alice@corp.com, key sk-abcdefghijklmnopqrstuvwxyz, phone 13812345678", map[string]int{CategoryEmail: 1, CategorySecretPrefix: 1, CategoryPhone: 1}},
		// anchor boundary and non-overlapping consumption regressions
		{"glued secret prefixes consume as one", "sk-1234567890123456_ghp_1234567890123456", map[string]int{CategorySecretPrefix: 1}},
		{"short sk-ant falls back to sk prefix", "sk-ant-1234567890123", map[string]int{CategorySecretPrefix: 1}},
		{"rejected identifier consumes following keyword", "mysecret=token=1234567890", nil},
		{"multiline keyword value", "password:\n  abcdefgh1234", map[string]int{CategoryPassword: 1}},
		{"vertical tab is not regex whitespace", "password:\vabcdefgh1234", map[string]int{CategoryPassword: 1}},
		{"dsn after uppercase word and dot", "aeyJshort.shortpostgres://app:p%40ss@db.corp.cn:5432/app", map[string]int{CategoryConnectionString: 1}},
		{"dsn preceded by underscore is rejected", "_http://app:pass@db/app", nil},
		{"chained emails do not reuse consumed domain", "alice@corp.com@bob.org", map[string]int{CategoryEmail: 1}},
		{"invalid short tld falls through to second at", "a@b.c@corp.com", map[string]int{CategoryEmail: 1}},
		{"private ip containing 10 octet", "192.168.10.1", map[string]int{CategoryPrivateIP: 1}},
		{"invalid 172 followed by dotted 10", "172.99.10.0.0.1", nil},
		// false-positive regressions from production traffic
		{"angle bracket redacted placeholder", `password = <redacted>`, nil},
		{"quoted angle bracket redacted", `"secret": "<REDACTED>"`, nil},
		{"python os.environ indexing", `token = os.environ["API_TOKEN"]`, nil},
		{"python os.environ.get call", `api_key = os.environ.get("API_KEY")`, nil},
		{"node process.env property", `const pwd = process.env.DB_PASSWORD;`, nil},
		{"powershell env reference", `$p = $env:DB_PASSWORD`, nil},
		{"unquoted snake_case variable", `{ "token": csrf_token, "ok": true }`, nil},
		{"unquoted function call", `password = load_remember_me(req)`, nil},
		{"unquoted camelCase type or prop", `token: authTokenValue`, nil},
		{"shell single-quoted db password", `MYSQL_USER=dev AFTLOAN_MYSQL_PASSWORD='demo_db@9023'`, map[string]int{CategoryPassword: 1}},
		{"escaped json secret keyword", `curl -d "{\"password\":\"!secret9876\"}"`, map[string]int{CategoryPassword: 1}},
		{"f-string connection template", `url = f"http://{s['user']}:{s['pass']}@127.0.0.1:8080"`, nil},
		{"placeholder connection string", `postgres://user:<password>@localhost:5432/app`, nil},
		{"env connection string", `postgres://user:${DB_PASS}@localhost:5432/app`, nil},
		{"unionpay bank card", "6222020000000007", map[string]int{CategoryBankCard: 1}},
		{"mastercard bank card", "5555555555554444", map[string]int{CategoryBankCard: 1}},
		{"amex bank card", "378282246310005", map[string]int{CategoryBankCard: 1}},
		{"non-bin luhn business id rejected", "7222020000000005", nil},
		{"decimal fraction luhn rejected", "0.4111111111111111", nil},
		{"git sha", "e83c5163316f89bfbde7d9ab23ca2e25604af290", nil},
		// Nov 20-23 live traffic calibration regressions
		{"sk- kebab slug rejected", "sk-hynix-buyout-deal-no-longer-under-active", nil},
		{"sk- kebab slug with year digits rejected", "sk-hynix-hbm-2026-dram-samsung", nil},
		{"sk-proj mixed case key preserved", "sk-proj-aBcDeFgHiJkLmNoPqRsTuVwXyZ", map[string]int{CategorySecretPrefix: 1}},
		{"sk-live long suffix key preserved", "sk-live-0123456789abcdef", map[string]int{CategorySecretPrefix: 1}},
		{"fastapi router decorator rejected", "@router.get(\"/items\")", nil},
		{"fastapi prefixed router decorator rejected", "+@router.post(\"/items\")", nil},
		{"pytest fixture decorator rejected", "@pytest.fixture(scope=\"module\")", nil},
		{"mcp tool decorator rejected", "@mcp.tool()", nil},
		{"retina 2x asset rejected", "loading@2x.gif", nil},
		{"retina 3x asset rejected", "loading@3x.gif", nil},
		{"git ssh url with port rejected", "ssh://git@gitlab.corp.com:2222/ai/repo.git", nil},
		{"git github user rejected", "git@github.com", nil},
		{"double dot invalid domain rejected", "user@mail..com", nil},
		{"leading hyphen domain rejected", "user@-example.com", nil},
		{"example second-level domain rejected", "user@mail.example.co.uk", nil},
		{"truncated log token rejected", "token=d-MBHpA0... user_id=1", nil},
		{"truncated bearer log token rejected", "Authorization: Bearer eyJhbGci...", nil},
		{"raw json escaped env newline boundary", `{"content":"OPENAI_API_KEY=RealSecret123\nWECOM_SECRET=\r\nWECOM_TIMEOUT=10"}`, map[string]int{CategorySecretKeyword: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := inspectAll(tc.text)
			if tc.hits == nil {
				assert.Empty(t, report.Hits)
			} else {
				assert.Equal(t, tc.hits, report.Hits)
			}
			assert.Empty(t, report.Errors)
			assert.False(t, report.Truncated)
		})
	}
}

func TestInspectDictionaryUsesInjectedCounter(t *testing.T) {
	words := []string{"projectx", "内部"}
	counter := func(text string) int {
		lower := strings.ToLower(text)
		count := 0
		for _, word := range words {
			count += strings.Count(lower, word)
		}
		return count
	}
	report := Inspect("ProjectX and projectx 内部资料", Options{Categories: Categories(), Dictionary: counter})
	assert.Equal(t, map[string]int{CategoryDictionary: 3}, report.Hits)

	report = Inspect("ProjectX", Options{Categories: Categories()})
	assert.Empty(t, report.Hits, "nil dictionary counter disables the category")
}

func TestInspectHonoursCategoriesAndMaxBodyBytes(t *testing.T) {
	text := "alice@corp.com 13812345678"
	report := Inspect(text, Options{Categories: []string{CategoryEmail, "not_a_rule"}})
	assert.Equal(t, map[string]int{CategoryEmail: 1}, report.Hits)
	assert.Empty(t, report.Errors)

	assert.Empty(t, Inspect(text, Options{}).Hits, "empty category list scans nothing")

	report = Inspect("aaaaaaaaaaaa alice@corp.com", Options{Categories: Categories(), MaxBodyBytes: 10})
	assert.True(t, report.Truncated)
	assert.Empty(t, report.Hits)

	report = Inspect(strings.Repeat("中", 20)+" alice@corp.com", Options{Categories: Categories(), MaxBodyBytes: 7})
	assert.True(t, report.Truncated, "cut inside a multi-byte rune must not panic")
	assert.Empty(t, report.Hits)

	report = Inspect(text, Options{Categories: Categories(), MaxBodyBytes: 0})
	assert.False(t, report.Truncated, "non-positive limit falls back to the default")
	assert.Equal(t, map[string]int{CategoryEmail: 1, CategoryPhone: 1}, report.Hits)
}

func TestInspectFailsOpenOnPanickingRule(t *testing.T) {
	original := rules
	rules = append(slices.Clone(rules), rule{key: "boom", count: func(string) int { panic("boom") }})
	t.Cleanup(func() { rules = original })

	report := Inspect("alice@corp.com", Options{Categories: append(Categories(), "boom")})
	assert.Equal(t, map[string]int{CategoryEmail: 1}, report.Hits)
	assert.Equal(t, map[string]int{"boom": 1}, report.Errors)
}

func TestReportJSONOmitsEmptyMaps(t *testing.T) {
	encoded, err := json.Marshal(Report{Mode: "detect"})
	require.NoError(t, err)
	assert.JSONEq(t, `{"mode":"detect","elapsed_ms":0,"truncated":false}`, string(encoded))
}

func TestCategoriesMatchRuleOrder(t *testing.T) {
	assert.Equal(t, []string{
		CategorySecretPrefix, CategorySecretKeyword, CategoryPassword, CategoryPrivateKey, CategoryJWT, CategoryConnectionString,
		CategoryPhone, CategoryIDCard, CategoryBankCard, CategoryEmail, CategoryUSCC, CategoryPrivateIP, CategoryDictionary,
	}, Categories())
	assert.NotContains(t, DefaultReplaceCategories(), CategoryPrivateIP)
	assert.NotContains(t, DefaultReplaceCategories(), CategoryPassword)
}

func TestCompileDictionary(t *testing.T) {
	assert.Nil(t, CompileDictionary(nil))
	assert.Nil(t, CompileDictionary([]string{"", "   ", "\t\n"}))

	counter := CompileDictionary([]string{"  星辰 ", "科技", "星辰科技", "ProjectX", "projectx", ""})
	require.NotNil(t, counter)
	assert.Equal(t, 0, counter(""))
	assert.Equal(t, 3, counter("星辰科技"), "overlapping words each count once while duplicate entries are deduplicated")
	assert.Equal(t, 2, counter("PROJECTX and projectX"), "ASCII case folding is insensitive")

	unicodeCounter := CompileDictionary([]string{"Проект"})
	require.NotNil(t, unicodeCounter)
	assert.Equal(t, 2, unicodeCounter("проект и ПРОЕКТ"))
}

func TestMaskTextReplacementAndIdempotency(t *testing.T) {
	hmacKey := []byte("0123456789abcdef0123456789abcdef")
	dict := CompileDictionaryMatcher([]string{"acme", "星辰科技", "gitlab.contoso.example.com"})
	opts := Options{
		Categories:         Categories(),
		ReplaceCategories:  DefaultReplaceCategories(),
		HMACKey:            hmacKey,
		CompiledDictionary: dict,
	}

	rawKey := "sk-abcdefghijklmnopqrstuvwxyz0123"
	expectedSecret := FormatPlaceholder(PlaceholderSecret, hmacKey, rawKey)
	expectedPhone := FormatPlaceholder(PlaceholderPhone, hmacKey, "13812345678")
	expectedID := FormatPlaceholder(PlaceholderIDCard, hmacKey, "11010519491231002x")
	expectedEntity := FormatPlaceholder(PlaceholderEntity, hmacKey, "星辰科技")
	expectedAcme := FormatPlaceholder(PlaceholderEntity, hmacKey, "acme")

	// 1. Key-value & standalone secret produce identical deterministic placeholder;
	// private IP stays detect-only under DefaultReplaceCategories.
	input := `OPENAI_API_KEY="` + rawKey + `" standalone=` + rawKey + ` ip=10.0.0.1 phone=13812345678 id=11010519491231002x`
	masked, rep := MaskText(input, opts)
	assert.Equal(t,
		`OPENAI_API_KEY="`+expectedSecret+`" standalone=`+expectedSecret+` ip=10.0.0.1 phone=`+expectedPhone+` id=`+expectedID,
		masked,
	)
	assert.Equal(t, 4, rep.Replaced)
	assert.Equal(t, 1, rep.Hits[CategoryPrivateIP], "private_ip is still counted when excluded from ReplaceCategories")

	// 2. Multi-turn idempotency: re-masking already masked text changes nothing and counts zero secrets.
	remasked, rep2 := MaskText(masked, opts)
	assert.Equal(t, masked, remasked)
	assert.Zero(t, rep2.Replaced)
	assert.Zero(t, rep2.Hits[CategorySecretKeyword])
	assert.Zero(t, rep2.Hits[CategoryConnectionString])

	// 3. Public connection string preserves scheme, user, and host while masking only password.
	dsnMasked, dsnRep := MaskText("postgres://app:p%40ssword@db.corp.cn:5432/prod", opts)
	assert.Equal(t, "postgres://app:"+FormatPlaceholder(PlaceholderSecret, hmacKey, "p%40ssword")+"@db.corp.cn:5432/prod", dsnMasked)
	assert.Equal(t, 1, dsnRep.Replaced)
	dsnAgain, dsnRep2 := MaskText(dsnMasked, opts)
	assert.Equal(t, dsnMasked, dsnAgain)
	assert.Zero(t, dsnRep2.Hits[CategoryConnectionString])

	// 4. Full PEM private key block is replaced as one placeholder without leaking key body.
	pem := "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890\n-----END RSA PRIVATE KEY-----\nafter"
	pemMasked, pemRep := MaskText(pem, opts)
	assert.NotContains(t, pemMasked, "MIIEpAIBAAKCAQEA")
	assert.Contains(t, pemMasked, "before\n[SECRET_")
	assert.Contains(t, pemMasked, "]\nafter")
	assert.Equal(t, 1, pemRep.Hits[CategoryPrivateKey])
	assert.Equal(t, 1, pemRep.Replaced)

	// 5. Dictionary skips code identifiers and file paths for ASCII words while replacing natural-language words and CJK entities.
	codeAndProse := "Read /Users/admin/project/acme-risk/main.go var acme_client = 1; 请 acme 团队联系星辰科技，仓库 https://gitlab.contoso.example.com/ai/new-api"
	dictMasked, dictRep := MaskText(codeAndProse, opts)
	assert.Contains(t, dictMasked, "/Users/admin/project/acme-risk/main.go", "file path must remain intact for agent tools")
	assert.Contains(t, dictMasked, "acme_client", "identifier must remain intact")
	assert.Contains(t, dictMasked, "请 "+expectedAcme+" 团队联系"+expectedEntity)
	assert.NotContains(t, dictMasked, "gitlab.contoso.example.com")
	assert.Equal(t, 3, dictRep.Replaced)
	assert.Contains(t, dictRep.Items, MatchItem{
		Category: CategoryDictionary,
		Preview:  "acme",
		Action:   MatchActionSkippedCode,
		Count:    2,
	})
	assert.Contains(t, dictRep.Items, MatchItem{
		Category:    CategoryDictionary,
		Preview:     "acme",
		Placeholder: expectedAcme,
		Action:      MatchActionReplaced,
		Count:       1,
	})
	assert.Contains(t, dictRep.Items, MatchItem{
		Category:    CategoryDictionary,
		Preview:     "星辰科技",
		Placeholder: expectedEntity,
		Action:      MatchActionReplaced,
		Count:       1,
	})

	// 6. Report JSON shows full matched values for administrator inspection while omitting Mappings.
	reportJSON, err := json.Marshal(rep)
	require.NoError(t, err)
	reportStr := string(reportJSON)
	assert.Contains(t, reportStr, rawKey)
	assert.Contains(t, reportStr, "13812345678")
	assert.Contains(t, reportStr, "11010519491231002x")
	assert.Contains(t, reportStr, "10.0.0.1")
	assert.NotContains(t, reportStr, `"mappings"`)
}

func TestRewriteRequestJSONProtocolsAndSignedBlocks(t *testing.T) {
	hmacKey := []byte("test-hmac-secret-key-32-bytes!!!")
	opts := Options{
		Categories:         Categories(),
		ReplaceCategories:  append(DefaultReplaceCategories(), CategoryPassword, CategorySecretKeyword),
		HMACKey:            hmacKey,
		CompiledDictionary: CompileDictionaryMatcher([]string{"星辰科技", "acme"}),
	}

	// OpenAI Chat: nested JSON tool arguments, escaped quotes, media untouched, schema key order preserved.
	chatRaw := []byte(`{"model":"gpt-6-sol","messages":[{"role":"user","content":[{"type":"text","text":"联系 alice@corp.com <tag>"},{"type":"image_url","image_url":{"url":"data:image/png;base64,c2stYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIz"}}]},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"acme_query","arguments":"{\"dsn\":\"postgres://u:secretpass@db.corp.cn:5432/db\",\"path\":\"/work/acme-risk\"}"}}]}],"tools":[{"type":"function","function":{"name":"acme_query","description":"查询星辰科技数据","parameters":{"type":"object","properties":{"z_first":{"type":"string"},"a_second":{"type":"number"}}}}}]}`)
	chatPatched, chatRep := RewriteRequestJSON(chatRaw, ProtocolOpenAIChat, opts)
	require.True(t, json.Valid(chatPatched), string(chatPatched))
	patchedStr := string(chatPatched)
	assert.NotContains(t, patchedStr, "alice@corp.com")
	assert.NotContains(t, patchedStr, "secretpass")
	assert.NotContains(t, patchedStr, "星辰科技")
	assert.Contains(t, patchedStr, `<tag>`, "HTML angle brackets must not be escaped to \\u003c")
	assert.Contains(t, patchedStr, `"data:image/png;base64,c2stYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIz"`, "base64 media must never be altered")
	assert.Contains(t, patchedStr, `"name":"acme_query"`, "tool function names must never be altered")
	assert.Contains(t, patchedStr, `/work/acme-risk`, "workspace paths inside tool JSON must remain intact")
	assert.Less(t, strings.Index(patchedStr, `"z_first"`), strings.Index(patchedStr, `"a_second"`), "JSON Schema property order must be preserved")
	assert.Equal(t, 3, chatRep.Replaced)
	assert.True(t, chatRep.Partial, "image_url sets scanner-owned Partial")

	// Claude Messages: signed thinking & redacted_thinking untouched, tool_use input masked without touching keys.
	claudeRaw := []byte(`{"model":"claude-sonnet","system":"管理员邮箱 admin@corp.com","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"phone 13812345678 in signed block","signature":"sig_exact_bytes"},{"type":"redacted_thinking","data":"13912345678"},{"type":"tool_use","id":"tu_1","name":"write_env","input":{"password":"!supersecret99","phone":"13812345678"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu_1","content":"OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz0123"}]}]}`)
	claudePatched, claudeRep := RewriteRequestJSON(claudeRaw, ProtocolClaudeMessages, opts)
	require.True(t, json.Valid(claudePatched), string(claudePatched))
	claudeStr := string(claudePatched)
	assert.Contains(t, claudeStr, `"thinking":"phone 13812345678 in signed block","signature":"sig_exact_bytes"`, "signed thinking block must be preserved byte-for-byte")
	assert.Contains(t, claudeStr, `"data":"13912345678"`, "redacted_thinking block must be preserved")
	assert.NotContains(t, claudeStr, "admin@corp.com")
	assert.NotContains(t, claudeStr, "!supersecret99")
	assert.NotContains(t, claudeStr, "sk-abcdefghijklmnopqrstuvwxyz0123")
	assert.Contains(t, claudeStr, `"password":"[SECRET_`, "JSON object key 'password' stays intact while its string value is masked")
	assert.Equal(t, 4, claudeRep.Replaced)
	assert.False(t, claudeRep.Partial)

	// OpenAI Responses: encrypted reasoning item untouched (and does not set Partial);
	// bare numeric 18-digit ID card is counted without mutating integer JSON types.
	respRaw := []byte(`{"model":"gpt-6-sol","instructions":"客服 13812345678","input":[{"type":"reasoning","encrypted_content":"13987654321","summary":[{"type":"summary_text","text":"13987654321"}]},{"type":"function_call_output","call_id":"c1","output":{"id":110105194912310011,"score":0.13812345678,"huge_seq":9007199254740993,"media":"data:image/png;base64,AAAA"}}]}`)
	respPatched, respRep := RewriteRequestJSON(respRaw, ProtocolOpenAIResponses, opts)
	require.True(t, json.Valid(respPatched), string(respPatched))
	respStr := string(respPatched)
	assert.Contains(t, respStr, `"encrypted_content":"13987654321"`, "encrypted reasoning must be untouched")
	assert.Contains(t, respStr, `"huge_seq":9007199254740993`, "unmatched large integers preserve exact precision")
	assert.Contains(t, respStr, `"id":110105194912310011`, "bare JSON integer keeps numeric type for strict tool schemas")
	assert.Contains(t, respStr, `"score":0.13812345678`, "decimal fractions are never split into phone placeholders")
	assert.Equal(t, 1, respRep.Hits[CategoryIDCard])
	assert.Equal(t, 1, respRep.Hits[CategoryPhone])
	assert.Equal(t, 1, respRep.Replaced)
	assert.True(t, respRep.Partial, "embedded data:image base64 sets Partial")
}

func TestCustomDictionaryMappingsAndInspectRequestJSONPreview(t *testing.T) {
	hmacKey := []byte("preview-and-custom-dict-hmac-key")
	require.NoError(t, ValidateDictionaryEntries([]string{
		"# comment",
		"星辰科技 => 甲方机构A",
		"contoso.example.cn -> internal.example.com",
		"acme",
	}))
	assert.Error(t, ValidateDictionaryEntries([]string{"=> 甲方机构A"}))
	assert.Error(t, ValidateDictionaryEntries([]string{"星辰科技 => "}))
	assert.Error(t, ValidateDictionaryEntries([]string{"星辰 => 星辰集团"}))
	assert.Error(t, ValidateDictionaryEntries([]string{"星河 => 某项目", "某项目 => 代号X"}), "chained mappings must be rejected")
	assert.Error(t, ValidateDictionaryEntries([]string{"甲 => 乙", "乙 => 甲"}), "cyclic mappings must be rejected")
	assert.Error(t, ValidateDictionaryEntries([]string{"星辰科技 => 甲", "星辰科技 => 乙"}), "conflicting duplicates must be rejected")

	dict := CompileDictionaryMatcher([]string{
		"星辰科技 => 甲方机构A",
		"contoso.example.cn -> internal.example.com",
		"acme",
	})
	opts := Options{
		Categories:         Categories(),
		ReplaceCategories:  append(DefaultReplaceCategories(), CategoryPassword, CategorySecretKeyword),
		HMACKey:            hmacKey,
		CompiledDictionary: dict,
	}

	raw := []byte(`{"model":"gpt-6-sol","messages":[{"role":"user","content":"星辰科技网关 https://ai-gateway.contoso.example.cn/v1 内网 10.0.3.4 路径 /work/acme-risk"},{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"db_exec","arguments":"{\"password\":\"demo_db@9023\",\"placeholder\":\"<redacted>\"}"}}]}]}`)

	// 1. Detect-only JSON inspection leaves payload untouched, skips <redacted>,
	// excludes skipped_code path tokens from Hits, and displays full matched values.
	detectRep, ok := InspectRequestJSON(raw, ProtocolOpenAIChat, opts)
	require.True(t, ok)
	assert.Zero(t, detectRep.Replaced)
	assert.Equal(t, map[string]int{
		CategoryDictionary: 2,
		CategoryPrivateIP:  1,
		CategoryPassword:   1,
	}, detectRep.Hits)
	expectedSecret := FormatPlaceholder(PlaceholderSecret, hmacKey, "demo_db@9023")
	assert.Contains(t, detectRep.Items, MatchItem{
		Category:    CategoryDictionary,
		Preview:     "星辰科技",
		Placeholder: "甲方机构A",
		Action:      MatchActionDetected,
		Count:       1,
	})
	assert.Contains(t, detectRep.Items, MatchItem{
		Category:    CategoryDictionary,
		Preview:     "contoso.example.cn",
		Placeholder: "internal.example.com",
		Action:      MatchActionDetected,
		Count:       1,
	})
	assert.Contains(t, detectRep.Items, MatchItem{
		Category: CategoryDictionary,
		Preview:  "acme",
		Action:   MatchActionSkippedCode,
		Count:    1,
	})
	assert.Contains(t, detectRep.Items, MatchItem{
		Category: CategoryPrivateIP,
		Preview:  "10.0.3.4",
		Action:   MatchActionDetected,
		Count:    1,
	})
	assert.Contains(t, detectRep.Items, MatchItem{
		Category:    CategoryPassword,
		Preview:     "demo_db@9023",
		Placeholder: expectedSecret,
		Action:      MatchActionDetected,
		Count:       1,
	})

	// 2. Replace mode applies custom replacement strings directly and stays idempotent on turn 2.
	patched, replaceRep := RewriteRequestJSON(raw, ProtocolOpenAIChat, opts)
	require.True(t, json.Valid(patched))
	patchedStr := string(patched)
	assert.Contains(t, patchedStr, "甲方机构A网关 https://ai-gateway.internal.example.com/v1")
	assert.Contains(t, patchedStr, "/work/acme-risk")
	assert.Contains(t, patchedStr, expectedSecret)
	assert.Equal(t, 3, replaceRep.Replaced)

	patchedTurn2, repTurn2 := RewriteRequestJSON(patched, ProtocolOpenAIChat, opts)
	assert.Equal(t, patchedStr, string(patchedTurn2))
	assert.Zero(t, repTurn2.Replaced)

	// 3. MaxBodyBytes bounds both InspectRequestJSON and RewriteRequestJSON while
	// scanning the newest tail message first so latest-turn secrets are caught.
	truncOpts := opts
	truncOpts.MaxBodyBytes = 64
	truncRep, truncOK := InspectRequestJSON(raw, ProtocolOpenAIChat, truncOpts)
	require.True(t, truncOK)
	assert.True(t, truncRep.Truncated)
	assert.Equal(t, 1, truncRep.Hits[CategoryPassword], "latest message at tail is scanned before older history exhausts budget")
	assert.Zero(t, truncRep.Hits[CategoryPrivateIP], "older head message is truncated once budget is exhausted")

	_, replaceTruncRep := RewriteRequestJSON(raw, ProtocolOpenAIChat, truncOpts)
	assert.True(t, replaceTruncRep.Truncated)
	assert.Equal(t, 1, replaceTruncRep.Replaced)

	// 4. Linux systemd parameterized units, decorators, git/ssh targets, and public noreply addresses do not trigger email hits.
	sysReport := Inspect("systemctl status user@10000.service sshd@1.socket user@offline.invalid git@github.com:org/repo.git ssh deploy@build.corp.internal \\n@pytest.mark.parametrize x@np.linalg.inv(a) noreply@anthropic.com bot@users.noreply.github.com real.user@corp.cn", Options{
		Categories:        []string{CategoryEmail},
		ReplaceCategories: []string{CategoryEmail},
		HMACKey:           opts.HMACKey,
	})
	assert.Equal(t, map[string]int{CategoryEmail: 1}, sysReport.Hits)
	require.Len(t, sysReport.Items, 1)
	assert.Equal(t, "real.user@corp.cn", sysReport.Items[0].Preview)
}

func TestDeeplyNestedJSONAndAuditRegressions(t *testing.T) {
	hmacKey := []byte("audit-regression-hmac-key-32byte")
	opts := Options{
		Categories:         Categories(),
		ReplaceCategories:  Categories(),
		HMACKey:            hmacKey,
		MaxBodyBytes:       2 << 20,
		CompiledDictionary: CompileDictionaryMatcher([]string{"星辰", "星河Ⅱ", "acme"}),
	}

	// 1. P0 regression: 100,000-deep nested brackets inside embedded JSON tool output
	// completes in O(N) without quadratic CPU blowup or stack overflow.
	inner := strings.Repeat("[", 100000) + strings.Repeat("]", 100000)
	deepBody := []byte(`{"model":"m","input":[{"type":"function_call_output","call_id":"c","output":"` + inner + `"}]}`)
	rep, ok := InspectRequestJSON(deepBody, ProtocolOpenAIResponses, opts)
	require.True(t, ok)
	assert.Empty(t, rep.Errors)

	_, rwRep := RewriteRequestJSON(deepBody, ProtocolOpenAIResponses, opts)
	assert.Empty(t, rwRep.Errors)

	// 2. False-positive & false-negative regressions across rules.
	// Path-only dictionary hit produces clean Hits map (no yellow false alarm).
	pathOnly := Inspect("/Users/admin/project/acme-service/main.go", opts)
	assert.Empty(t, pathOnly.Hits)
	require.Len(t, pathOnly.Items, 1)
	assert.Equal(t, MatchActionSkippedCode, pathOnly.Items[0].Action)

	// Working directory pwd, Chinese prose, snake/kebab-case identifiers, empty .env
	// keys before next-line assignments, public media UUID tokens, calendar dates,
	// DSN documentation templates, and OS memory byte counters are rejected.
	fpText := strings.Join([]string{
		`PWD=/Volumes/work/project-x {"pwd":"/Volumes/work/project-x"}`,
		`"token":"从本地环境变量读取" "token":"max_tokens_exceeded" "secret":"sync_secret"`,
		`"token":"glpat-replace-me-1234567890" password = hashedPassword`,
		"WECOM_CHAT_API_TOKEN=\nAGENT_C_BASE_URL=http://203.0.113.50:8644\nAGENT_C_API_KEY=",
		`WECOM_CHAT_API_TOKEN= AGENT_C_BASE_URL=http://203.0.113.50:8644`,
		"password:\nagent_base_url: http://203.0.113.50:8644",
		"secret:\n  name: app-config",
		`spring.ai.openai.api-key=not-used-for-network-checks`,
		`"secret":"cfg-secret" "secret":"secret-1" "password":"test-password" "token":"csrf-token"`,
		`DB_PASSWORD=your_database_password DJANGO_SECRET_KEY=replace-with-a-long-random-string`,
		`representative(token="20260325") token_script="refresh.sh"`,
		`https://cdn.gitbook.io/files/img.png?alt=media&token=00000000-0000-4000-8000-000000000001`,
		`mysql+pymysql://USER:PASSWORD@MYSQL_HOST:3306/db`,
		`mysql+pymysql://专用账号:URL编码密码@203.0.113.188:3306/db`,
		`mysql+pymysql://u:p@188:3306/db`,
		`https://user:secret@files.example/a.pdf`,
		"VirtualMemorySize64 : 14740987904\nWS                  : 14732165120\nnode_memory_MemTotal_bytes 16624467968",
	}, "\n")
	fpRep := Inspect(fpText, opts)
	assert.Empty(t, fpRep.Hits)

	// Real enterprise prefixes, Basic/Bearer auth, compound _pwd keys, semicolon/query boundaries,
	// empty-user Redis DSN, '@' in password, and +86/hyphenated phones are detected and masked.
	fnText := strings.Join([]string{
		"glpat" + "-abcdef1234567890ABCD",
		"LTAI5tAbCdEfGhIjKlMnOpQr",
		"nap_abcdef1234567890ABCDEF",
		"gho_abcdef1234567890ABCDEF",
		"hf_abcdef1234567890ABCDEF",
		"Password=MyProdPass123!;encrypt=true",
		"https://api.internal/v1?api_key=RealQueryKey1234&tz=UTC",
		"clientSecret=MyClientSec99",
		"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		`sender_pwd = "Abc123xyz9876543"`,
		`Authorization: Bearer 550e8400-e29b-41d4-a716-446655440000`,
		"redis://:RedisPass99@1.1.1.1:6379/0",
		"ip=10.0.3.4",
		"postgres://app:P@ssw0rd2024@db.corp.cn:5432/prod",
		"-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG\n\nmQINBF1234567890ABCDEF==\n-----END PGP PRIVATE KEY BLOCK-----",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n",
		"+8613812345678 138-1234-5678",
	}, "\n")
	maskedFN, fnRep := MaskText(fnText, opts)
	assert.Equal(t, 5, fnRep.Hits[CategorySecretPrefix])
	assert.Equal(t, 4, fnRep.Hits[CategorySecretKeyword])
	assert.Equal(t, 2, fnRep.Hits[CategoryPassword])
	assert.Equal(t, 2, fnRep.Hits[CategoryConnectionString])
	assert.Equal(t, 1, fnRep.Hits[CategoryPrivateIP])
	assert.Equal(t, 2, fnRep.Hits[CategoryPrivateKey])
	assert.Equal(t, 2, fnRep.Hits[CategoryPhone])
	assert.Contains(t, maskedFN, ";encrypt=true")
	assert.Contains(t, maskedFN, "&tz=UTC")
	assert.NotContains(t, maskedFN, "10.0.3.4", "guardEnd stops at '@' so following private IP is replaced")
	assert.NotContains(t, maskedFN, "P@ssw0rd2024")
	assert.NotContains(t, maskedFN, "RedisPass99")
	assert.NotContains(t, maskedFN, "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=", "truncated PEM body without END footer is redacted")
	expectedPlus86 := FormatPlaceholder(PlaceholderPhone, hmacKey, "+8613812345678")
	expectedHyphen := FormatPlaceholder(PlaceholderPhone, hmacKey, "138-1234-5678")
	assert.Contains(t, maskedFN, expectedPlus86)
	assert.Contains(t, maskedFN, expectedHyphen)
	assert.NotEqual(t, expectedPlus86, expectedHyphen, "distinct surface formats keep distinct placeholders so unmasking is byte-exact")

	// 3. Unicode case-folding offset precision (İstanbul & İ星辰Ⱥ).
	u1Masked, u1Rep := MaskText("星辰项目 İstanbul 进度 星河ⅱ", opts)
	assert.Equal(t, 2, u1Rep.Replaced)
	assert.NotContains(t, u1Masked, "星辰")
	assert.Contains(t, u1Masked, "İstanbul")

	u2Masked, u2Rep := MaskText("İ星辰Ⱥ", opts)
	assert.Equal(t, 1, u2Rep.Replaced)
	assert.True(t, strings.HasPrefix(u2Masked, "İ[ENTITY_") && strings.HasSuffix(u2Masked, "]Ⱥ"), u2Masked)

	// 4. Codex Responses newer item types, Basic JSON auth, out-of-order tool descriptions, and reasoning Partial=false.
	codexRaw := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"reasoning","encrypted_content":"enc_blob"},{"type":"local_shell_call","action":{"command":"export OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz0123"}},{"type":"local_shell_call_output","output":"星辰项目"},{"type":"apply_patch_call","operation":{"diff":"+ // 星辰\n"}},{"type":"mcp_call","arguments":"{\"Authorization\":\"Basic dXNlcjpwYXNzMTIzNA==\"}"}],"tools":[{"function":{"name":"f","description":"星辰工具"},"description":"星辰外层"}]}`)
	codexPatched, codexRep := RewriteRequestJSON(codexRaw, ProtocolOpenAIResponses, opts)
	require.True(t, json.Valid(codexPatched))
	assert.False(t, codexRep.Partial, "encrypted reasoning alone must not set Partial")
	assert.NotContains(t, string(codexPatched), "sk-abcdefghijklmnopqrstuvwxyz0123")
	assert.NotContains(t, string(codexPatched), "dXNlcjpwYXNzMTIzNA==")
	assert.NotContains(t, string(codexPatched), "星辰")
	assert.Equal(t, 6, codexRep.Replaced)

	// 5. Priority retention in maxReportItems=50: trailing secret is retained over 60 preceding emails.
	var manyEmails strings.Builder
	for i := range 60 {
		manyEmails.WriteString("user")
		manyEmails.WriteString(strings.Repeat("x", i%3))
		manyEmails.WriteString(string(rune('a' + i%26)))
		manyEmails.WriteString(string(rune('0' + i/26)))
		manyEmails.WriteString("@corp.cn ")
	}
	manyEmails.WriteString("sk-trailingsecretkey1234567890")
	prioRep := Inspect(manyEmails.String(), opts)
	assert.True(t, prioRep.ItemsTruncated)
	assert.True(t, slices.ContainsFunc(prioRep.Items, func(it MatchItem) bool {
		return it.Category == CategorySecretPrefix && it.Preview == "sk-trailingsecretkey1234567890"
	}), "high-priority trailing credential must not be evicted by preceding emails")
}

func TestBidirectionalResponseUnmaskingForCodingAgents(t *testing.T) {
	hmacKey := []byte("coding-agent-bidirectional-key!!")
	opts := Options{
		Categories:         Categories(),
		ReplaceCategories:  append(DefaultReplaceCategories(), CategoryPassword, CategorySecretKeyword),
		HMACKey:            hmacKey,
		CompiledDictionary: CompileDictionaryMatcher([]string{"星辰科技"}),
	}

	reqRaw := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"message","role":"user","content":"请修改星辰科技配置，密钥是 sk-abcdefghijklmnopqrstuvwxyz0123"},{"type":"function_call_output","call_id":"c1","output":{"password":"ab\"cd1234"}}]}`)
	patchedReq, rep := RewriteRequestJSON(reqRaw, ProtocolOpenAIResponses, opts)
	require.Equal(t, 3, rep.Replaced)
	assert.NotContains(t, string(patchedReq), "星辰科技")
	assert.NotContains(t, string(patchedReq), "sk-abcdefghijklmnopqrstuvwxyz0123")

	vault := NewPlaceholderVault(128, time.Hour)
	session := NewResponseUnmaskSession("tok:92", rep.Mappings, vault)

	entPH := FormatPlaceholder(PlaceholderEntity, hmacKey, "星辰科技")
	secPH := FormatPlaceholder(PlaceholderSecret, hmacKey, "sk-abcdefghijklmnopqrstuvwxyz0123")
	quotePH := FormatPlaceholder(PlaceholderSecret, hmacKey, `ab"cd1234`)
	require.Contains(t, rep.Mappings, entPH)
	require.Contains(t, rep.Mappings, secPH)
	require.Contains(t, rep.Mappings, quotePH)

	// 1. Byte-by-byte streaming delta unmasking across Responses output_text, apply_patch custom_tool_call_input, and double-escaped function_call_arguments.
	patchText := "*** Begin Patch\n*** Update File: app.go\n-// " + entPH + " key=" + secPH + "\n+// " + entPH + " v2\n*** End Patch"
	var gotPatch strings.Builder
	for i := range len(patchText) {
		ev, _ := json.Marshal(map[string]any{
			"type":         "response.custom_tool_call_input.delta",
			"item_id":      "ctc_1",
			"output_index": 1,
			"delta":        patchText[i : i+1],
		})
		outEv, _, _ := session.UnmaskStreamEventJSON(ev)
		var parsed struct {
			Delta string `json:"delta"`
		}
		require.NoError(t, json.Unmarshal(outEv, &parsed))
		gotPatch.WriteString(parsed.Delta)
	}
	assert.Equal(t, "*** Begin Patch\n*** Update File: app.go\n-// 星辰科技 key=sk-abcdefghijklmnopqrstuvwxyz0123\n+// 星辰科技 v2\n*** End Patch", gotPatch.String())

	// Function call arguments stream with embedded quote inside restored password stays valid JSON!
	argsStream := `{"title":"` + entPH + `","pwd":"` + quotePH + `"}`
	var gotArgs strings.Builder
	for i := 0; i < len(argsStream); i += 3 {
		chunk := argsStream[i:min(len(argsStream), i+3)]
		ev, _ := json.Marshal(map[string]any{
			"type":         "response.function_call_arguments.delta",
			"item_id":      "fc_1",
			"output_index": 2,
			"delta":        chunk,
		})
		outEv, _, _ := session.UnmaskStreamEventJSON(ev)
		var parsed struct {
			Delta string `json:"delta"`
		}
		require.NoError(t, json.Unmarshal(outEv, &parsed))
		gotArgs.WriteString(parsed.Delta)
	}
	var decodedArgs map[string]string
	require.NoError(t, json.Unmarshal([]byte(gotArgs.String()), &decodedArgs))
	assert.Equal(t, "星辰科技", decodedArgs["title"])
	assert.Equal(t, `ab"cd1234`, decodedArgs["pwd"])

	// Trailing unclosed '[' right before response.output_text.done emits a synthetic delta first.
	dPending, _, _ := session.UnmaskStreamEventJSON([]byte(`{"type":"response.output_text.delta","item_id":"msg_9","output_index":0,"content_index":0,"delta":"arr[ENTITY_"}`))
	assert.Contains(t, string(dPending), `"delta":"arr"`)
	donePatched, preType, preData := session.UnmaskStreamEventJSON([]byte(`{"type":"response.output_text.done","item_id":"msg_9","output_index":0,"content_index":0,"text":"arr[ENTITY_"}`))
	assert.Equal(t, "response.output_text.delta", preType)
	assert.Contains(t, preData, `"delta":"[ENTITY_"`)
	assert.Contains(t, string(donePatched), `"text":"arr[ENTITY_"`)

	// 2. Non-streaming / response.completed JSON restores text & tool calls while preserving encrypted_content and Claude thinking signature byte-for-byte.
	completedRaw := []byte(`{"type":"response.completed","response":{"id":"resp_1","output":[{"type":"reasoning","encrypted_content":"` + entPH + `"},{"type":"message","content":[{"type":"output_text","text":"已完成 ` + entPH + `"}]},{"type":"function_call","name":"exec","arguments":"{\"pwd\":\"` + quotePH + `\"}"}]}}`)
	unmaskedCompleted, _, _ := session.UnmaskStreamEventJSON(completedRaw)
	require.True(t, json.Valid(unmaskedCompleted))
	assert.Contains(t, string(unmaskedCompleted), `"encrypted_content":"`+entPH+`"`, "encrypted_content must stay byte-identical")
	assert.Contains(t, string(unmaskedCompleted), `"text":"已完成 星辰科技"`)
	assert.Contains(t, string(unmaskedCompleted), `"arguments":"{\"pwd\":\"ab\\\"cd1234\"}"`)

	// 3. Subsequent turn on same token session (e.g. WebSocket turn 2 without repeating prompt) still unmasks via Vault!
	turn2Session := NewResponseUnmaskSession("tok:92", nil, vault)
	claudeStopFlush1, _, _ := turn2Session.UnmaskStreamEventJSON([]byte(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"继续处理 ` + entPH[:6] + `"}}`))
	assert.Contains(t, string(claudeStopFlush1), `"text":"继续处理 "`)
	claudeStopFlush2, _, _ := turn2Session.UnmaskStreamEventJSON([]byte(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"` + entPH[6:] + `"}}`))
	assert.Contains(t, string(claudeStopFlush2), `"text":"星辰科技"`)
}

func TestRound2ReviewRegressions(t *testing.T) {
	hmacKey := []byte("round2-review-hmac-key-32-bytes!")
	dict := CompileDictionaryMatcher([]string{"Starlight", "星河X1", "ProjectX"})
	opts := Options{
		Categories:         Categories(),
		ReplaceCategories:  append(DefaultReplaceCategories(), CategoryPassword, CategorySecretKeyword),
		HMACKey:            hmacKey,
		CompiledDictionary: dict,
	}

	// 1. Exact byte-preserving round-trip without normalization loss (R2-P0-1 / GPT P0-2).
	exactCases := []string{
		`title = "STARLIGHT"; desc = "Starlight Auto"; note = "starlight"; sub = "ProjectX projectx"`,
		`项目 星河x1 与 星河X1 的差异`,
		`Author: John.Doe@Corp.com; user.email = john.doe@corp.com`,
		`13812345678 / +86-13812345678 / 138-1234-5678`,
		`11010519491231002X vs 11010519491231002x`,
	}
	for _, sample := range exactCases {
		masked, rep := MaskText(sample, opts)
		assert.NotEqual(t, sample, masked)
		sess := NewResponseUnmaskSession("tok:r2", rep.Mappings, NewPlaceholderVault(128, time.Hour))
		restored, changed := UnmaskText(masked, sess.Lookup, false)
		assert.True(t, changed)
		assert.Equal(t, sample, restored, "round-trip must preserve exact case and punctuation")
	}

	// 2. Protocol-envelope vs tool-payload separation (R2-P1-3 / GPT P0-1 / R2-P2 #4, #5).
	toolVault := NewPlaceholderVault(128, time.Hour)
	reqTool := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"function_call_output","call_id":"c1","output":{"users":[{"id":"13812345678","type":"alice@corp.cn","model":"ProjectX","args":"p@ss\"w\\ord"}]}}]}`)
	_, repTool := RewriteRequestJSON(reqTool, ProtocolOpenAIResponses, opts)
	// Also register password mapping explicitly.
	pwdVal := `p@ss"w\ord`
	pwdPH := FormatPlaceholder(PlaceholderSecret, hmacKey, pwdVal)
	repTool.RecordMapping(pwdPH, pwdVal)
	phonePH := FormatPlaceholder(PlaceholderPhone, hmacKey, "13812345678")
	emailPH := FormatPlaceholder(PlaceholderEmail, hmacKey, "alice@corp.cn")
	entPH := FormatPlaceholder(PlaceholderEntity, hmacKey, "ProjectX")
	toolSess := NewResponseUnmaskSession("tok:tool", repTool.Mappings, toolVault)

	innerArgsObj := `{"id":"` + phonePH + `","type":"` + emailPH + `","model":"` + entPH + `","role":"` + entPH + `","arguments":"` + pwdPH + `","` + entPH + `":"ok"}`
	encodedArgs, _ := json.Marshal(innerArgsObj)
	respDone := []byte(`{"type":"response.output_item.done","item":{"id":"` + entPH + `","call_id":"` + entPH + `","container_id":"` + entPH + `","type":"function_call","name":"get_user","arguments":` + string(encodedArgs) + `}}`)
	unmaskedDone, _, _ := toolSess.UnmaskStreamEventJSON(respDone)
	var parsedItem struct {
		Item struct {
			ID          string `json:"id"`
			CallID      string `json:"call_id"`
			ContainerID string `json:"container_id"`
			Arguments   string `json:"arguments"`
		} `json:"item"`
	}
	require.NoError(t, json.Unmarshal(unmaskedDone, &parsedItem))
	assert.Equal(t, entPH, parsedItem.Item.ID, "protocol item.id must remain untouched")
	assert.Equal(t, entPH, parsedItem.Item.CallID, "protocol call_id must remain untouched")
	assert.Equal(t, entPH, parsedItem.Item.ContainerID, "protocol container_id must remain untouched")
	var gotBusiness map[string]string
	require.NoError(t, json.Unmarshal([]byte(parsedItem.Item.Arguments), &gotBusiness))
	assert.Equal(t, "13812345678", gotBusiness["id"], "tool business 'id' must unmask in .done")
	assert.Equal(t, "alice@corp.cn", gotBusiness["type"], "tool business 'type' must unmask in .done")
	assert.Equal(t, "ProjectX", gotBusiness["model"], "tool business 'model' must unmask in .done")
	assert.Equal(t, "ProjectX", gotBusiness["role"], "tool business 'role' must unmask in .done")
	assert.Equal(t, pwdVal, gotBusiness["arguments"], "plain string named 'arguments' inside tool payload must not be double-escaped")
	assert.Equal(t, "ok", gotBusiness["ProjectX"], "placeholder in tool object key must unmask in non-streaming/.done")

	// Claude tool_use.input with business 'id' and 'type' also unmasks identically.
	claudeToolResp := []byte(`{"id":"` + entPH + `","type":"message","role":"assistant","content":[{"type":"tool_use","id":"` + entPH + `","name":"get_user","input":{"id":"` + phonePH + `","type":"` + emailPH + `"}}]}`)
	unmaskedClaude := toolSess.UnmaskResponseJSON(claudeToolResp)
	assert.Contains(t, string(unmaskedClaude), `"input":{"id":"13812345678","type":"alice@corp.cn"}`)
	assert.Contains(t, string(unmaskedClaude), `"id":"`+entPH+`"`)

	// 3. Nested serialized JSON document inside tool argument string across all 4 paths (GPT P0-3).
	complexSecret := "sec\"ret\\val\n\x01end"
	complexPH := FormatPlaceholder(PlaceholderSecret, hmacKey, complexSecret)
	nestedSess := NewResponseUnmaskSession("tok:nested", map[string]string{complexPH: complexSecret}, NewPlaceholderVault(64, time.Hour))

	innerLabelDoc, _ := json.Marshal(map[string]string{"name": complexPH})
	outerArgsDoc, _ := json.Marshal(map[string]string{"label": string(innerLabelDoc), "cmd": `echo "` + complexPH + `"`})
	outerArgsStr := string(outerArgsDoc)

	// 3a. Non-streaming / .done Responses function_call.
	fcBytes, _ := json.Marshal(map[string]any{
		"type":      "response.function_call_arguments.done",
		"item_id":   "fc_nested",
		"arguments": outerArgsStr,
	})
	fcOut, _, _ := nestedSess.UnmaskStreamEventJSON(fcBytes)
	var fcParsed struct {
		Arguments string `json:"arguments"`
	}
	require.NoError(t, json.Unmarshal(fcOut, &fcParsed))
	var outerDone map[string]string
	require.NoError(t, json.Unmarshal([]byte(fcParsed.Arguments), &outerDone))
	var innerDone map[string]string
	require.NoError(t, json.Unmarshal([]byte(outerDone["label"]), &innerDone))
	assert.Equal(t, complexSecret, innerDone["name"], ".done nested JSON document must decode to exact secret")
	assert.Equal(t, `echo "`+complexSecret+`"`, outerDone["cmd"], "adjacent shell string with quotes must use 1-layer escaping")

	// 3b. Responses function_call_arguments.delta streamed in 2-byte chunks.
	var respStreamArgs strings.Builder
	for i := 0; i < len(outerArgsStr); i += 2 {
		chunk := outerArgsStr[i:min(len(outerArgsStr), i+2)]
		ev, _ := json.Marshal(map[string]any{"type": "response.function_call_arguments.delta", "item_id": "fc_s", "output_index": 0, "delta": chunk})
		outEv, _, _ := nestedSess.UnmaskStreamEventJSON(ev)
		var d struct {
			Delta string `json:"delta"`
		}
		require.NoError(t, json.Unmarshal(outEv, &d))
		respStreamArgs.WriteString(d.Delta)
	}
	var outerRespStream, innerRespStream map[string]string
	require.NoError(t, json.Unmarshal([]byte(respStreamArgs.String()), &outerRespStream))
	require.NoError(t, json.Unmarshal([]byte(outerRespStream["label"]), &innerRespStream))
	assert.Equal(t, complexSecret, innerRespStream["name"], "Responses delta nested JSON document must decode to exact secret")
	assert.Equal(t, `echo "`+complexSecret+`"`, outerRespStream["cmd"])

	// 3c. Claude input_json_delta streamed in 3-byte chunks.
	var claudeStreamArgs strings.Builder
	for i := 0; i < len(outerArgsStr); i += 3 {
		chunk := outerArgsStr[i:min(len(outerArgsStr), i+3)]
		ev, _ := json.Marshal(map[string]any{"type": "content_block_delta", "index": 1, "delta": map[string]any{"type": "input_json_delta", "partial_json": chunk}})
		outEv, _, _ := nestedSess.UnmaskStreamEventJSON(ev)
		var d struct {
			Delta struct {
				PartialJSON string `json:"partial_json"`
			} `json:"delta"`
		}
		require.NoError(t, json.Unmarshal(outEv, &d))
		claudeStreamArgs.WriteString(d.Delta.PartialJSON)
	}
	var outerClaudeStream, innerClaudeStream map[string]string
	require.NoError(t, json.Unmarshal([]byte(claudeStreamArgs.String()), &outerClaudeStream))
	require.NoError(t, json.Unmarshal([]byte(outerClaudeStream["label"]), &innerClaudeStream))
	assert.Equal(t, complexSecret, innerClaudeStream["name"], "Claude input_json_delta nested JSON document must decode to exact secret")

	// 3d. OpenAI Chat tool_calls streamed in 2-byte chunks.
	var chatStreamArgs strings.Builder
	for i := 0; i < len(outerArgsStr); i += 2 {
		chunk := outerArgsStr[i:min(len(outerArgsStr), i+2)]
		ev, _ := json.Marshal(map[string]any{
			"object": "chat.completion.chunk",
			"choices": []any{map[string]any{
				"index": 0,
				"delta": map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": chunk}}}},
			}},
		})
		outEv, _, _ := nestedSess.UnmaskStreamEventJSON(ev)
		var parsedChunk struct {
			Choices []struct {
				Delta struct {
					ToolCalls []struct {
						Function struct {
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
		}
		require.NoError(t, json.Unmarshal(outEv, &parsedChunk))
		chatStreamArgs.WriteString(parsedChunk.Choices[0].Delta.ToolCalls[0].Function.Arguments)
	}
	var outerChatStream, innerChatStream map[string]string
	require.NoError(t, json.Unmarshal([]byte(chatStreamArgs.String()), &outerChatStream))
	require.NoError(t, json.Unmarshal([]byte(outerChatStream["label"]), &innerChatStream))
	assert.Equal(t, complexSecret, innerChatStream["name"], "Chat tool_calls delta nested JSON document must decode to exact secret")

	// 4. Multi-turn KnownSecrets re-masking across all 5 CLI usages + ALL-CAPS env vars (R2-P1-1).
	turnVault := NewPlaceholderVault(128, time.Hour)
	turn1Req := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"function_call_output","call_id":"c1","output":"DB_PASSWORD=Sup3rS3cret!x9\nPGPASSWORD=PgPass!987654\nREDISCLI_AUTH=RedisAuth!9876"}]}`)
	turn1Out, turn1Rep := RewriteRequestJSON(turn1Req, ProtocolOpenAIResponses, opts)
	assert.Equal(t, 3, turn1Rep.Replaced)
	assert.NotContains(t, string(turn1Out), "Sup3rS3cret!x9")
	assert.NotContains(t, string(turn1Out), "PgPass!987654")
	assert.NotContains(t, string(turn1Out), "RedisAuth!9876")
	_ = NewResponseUnmaskSession("tok:multi", turn1Rep.Mappings, turnVault)

	turn2Opts := opts
	turn2Opts.KnownSecrets = turnVault.KnownSecretsMatcher("tok:multi")
	require.NotNil(t, turn2Opts.KnownSecrets)
	turn2Cmds := strings.Join([]string{
		"mysql -h db.internal -uroot -pSup3rS3cret!x9 -e 'show tables'",
		"sshpass -p Sup3rS3cret!x9 ssh root@db.internal",
		"curl -u admin:Sup3rS3cret!x9 https://db.internal/api",
		"PGPASSWORD=Sup3rS3cret!x9 psql -h db.internal",
		"echo Sup3rS3cret!x9 | docker login --password-stdin",
	}, "\n")
	turn2Req, _ := json.Marshal(map[string]any{
		"model": "gpt-6.1-sol",
		"input": []any{map[string]any{"type": "local_shell_call", "action": map[string]any{"command": turn2Cmds}}},
	})
	turn2Out, turn2Rep := RewriteRequestJSON(turn2Req, ProtocolOpenAIResponses, turn2Opts)
	assert.NotContains(t, string(turn2Out), "Sup3rS3cret!x9", "known secret must be re-masked across all 5 CLI shapes on turn 2")
	assert.Equal(t, 5, turn2Rep.Replaced)

	// 5. Native apply_patch diff delta, \u005b JSON escape, incomplete stream drain, and Chat delta:null finish (GPT P1-1..P1-3, R2-P2 #2,#3).
	streamSess := NewResponseUnmaskSession("tok:stream", map[string]string{entPH: "ProjectX"}, NewPlaceholderVault(64, time.Hour))
	apDelta, _, _ := streamSess.UnmaskStreamEventJSON([]byte(`{"type":"response.apply_patch_call_operation_diff.delta","stream_id":"s_1","item_id":"ap_1","output_index":0,"delta":"+ \u005b` + entPH[1:] + `\n"}`))
	assert.Contains(t, string(apDelta), `"+ ProjectX\n"`, "apply_patch_call_operation_diff.delta and \\u005b escape must unmask")

	// Trailing '[' followed directly by response.incomplete preserves stream_id on synthetic delta.
	_, _, _ = streamSess.UnmaskStreamEventJSON([]byte(`{"type":"response.output_text.delta","stream_id":"s_99","item_id":"m_9","output_index":0,"content_index":0,"delta":"arr["}`))
	_, incPreType, incPreData := streamSess.UnmaskStreamEventJSON([]byte(`{"type":"response.incomplete","stream_id":"s_99","response":{"id":"r_9"}}`))
	assert.Equal(t, "response.output_text.delta", incPreType)
	assert.Contains(t, incPreData, `"stream_id":"s_99"`)
	assert.Contains(t, incPreData, `"delta":"["`)

	// Chat finish chunk with delta:null drains buffered '[' via preData before finish_reason.
	_, _, _ = streamSess.UnmaskStreamEventJSON([]byte(`{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"tail["}}]}`))
	_, chatPreType, chatPreData := streamSess.UnmaskStreamEventJSON([]byte(`{"object":"chat.completion.chunk","choices":[{"index":0,"delta":null,"finish_reason":"stop"}]}`))
	assert.Equal(t, "chat.completion.chunk", chatPreType)
	assert.Contains(t, chatPreData, `"content":"["`)

	// 6. Per-token vault isolation, hard entry cap, and unresolved placeholder telemetry (R2-P1-4 / GPT P1-5).
	isoVault := NewPlaceholderVault(5000, time.Hour)
	tokAMap := make(map[string]string, 50)
	for i := range 50 {
		val := "secret_tok_a_" + strings.Repeat("x", 8) + string(rune('a'+i%26)) + string(rune('0'+i/26))
		tokAMap[FormatPlaceholder(PlaceholderSecret, hmacKey, val)] = val
	}
	isoVault.Store("tok:A", tokAMap)

	tokBFlood := make(map[string]string, 3000)
	for i := range 3000 {
		val := "flood_tok_b_" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('0'+(i/676)%10)) + "123456"
		tokBFlood[FormatPlaceholder(PlaceholderHost, hmacKey, val)] = val
	}
	isoVault.Store("tok:B", tokBFlood)
	for ph, orig := range tokAMap {
		got, ok := isoVault.Lookup("tok:A", ph)
		require.True(t, ok, "tok:B flood must not evict tok:A active entry %s", ph)
		assert.Equal(t, orig, got)
	}

	tinyVault := NewPlaceholderVault(2, time.Hour)
	p1 := FormatPlaceholder(PlaceholderEntity, hmacKey, "val1")
	p2 := FormatPlaceholder(PlaceholderEntity, hmacKey, "val2")
	p3 := FormatPlaceholder(PlaceholderEntity, hmacKey, "val3")
	tinyVault.Store("tok:tiny", map[string]string{p1: "val1", p2: "val2", p3: "val3"})
	foundTiny := 0
	for _, p := range []string{p1, p2, p3} {
		if _, ok := tinyVault.Lookup("tok:tiny", p); ok {
			foundTiny++
		}
	}
	assert.Equal(t, 2, foundTiny, "vault must enforce hard maxEntries ceiling even on a single Store batch")

	unresOut := streamSess.UnmaskResponseJSON([]byte(`{"id":"r1","choices":[{"message":{"content":"missing [SECRET_deadbeef]"}}]}`))
	assert.Contains(t, string(unresOut), "[SECRET_deadbeef]")
	assert.Equal(t, 1, streamSess.TakeUnresolvedCount())
	assert.Equal(t, 0, streamSess.TakeUnresolvedCount())

	// 7. 300-deep outer JSON, tool schema defaults, file_search_call, Unicode password, single budget deduction, and 60-phone item priority.
	deepMeta := strings.Repeat(`{"a":`, 300) + `"ProjectX"` + strings.Repeat(`}`, 300)
	deep300Req := []byte(`{"model":"gpt-6.1-sol","metadata":` + deepMeta + `,"input":[{"type":"file_search_call","queries":["ProjectX"]},{"type":"function_call_output","call_id":"c2","output":{"password":"密码!123456"}}],"tools":[{"type":"function","function":{"name":"fn","parameters":{"type":"object","properties":{"env":{"type":"string","default":"ProjectX"}}}}}]}`)
	deep300Out, deep300Rep := RewriteRequestJSON(deep300Req, ProtocolOpenAIResponses, opts)
	assert.Empty(t, deep300Rep.Errors, "300-deep valid JSON must not fail with invalid_json")
	assert.Equal(t, 4, deep300Rep.Replaced)
	assert.NotContains(t, string(deep300Out), "ProjectX")
	assert.NotContains(t, string(deep300Out), "密码!123456")

	// Detect-only secret_keyword + replace secret_prefix at exact leaf budget (GPT P1-8).
	exactKey := "sk-1234567890abcdefghijklmnop" // 29 bytes
	exactBudgetOpts := Options{
		Categories:        []string{CategorySecretKeyword, CategorySecretPrefix},
		ReplaceCategories: []string{CategorySecretPrefix},
		MaxBodyBytes:      len(exactKey),
		HMACKey:           hmacKey,
	}
	exactReq := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"function_call_output","call_id":"c","output":{"api_key":"` + exactKey + `"}}]}`)
	exactOut, exactRep := RewriteRequestJSON(exactReq, ProtocolOpenAIResponses, exactBudgetOpts)
	assert.Equal(t, 1, exactRep.Replaced, "exact-budget keyed secret must not deduct scannedBytes twice")
	assert.NotContains(t, string(exactOut), exactKey)

	// 60 phones + 1 trailing secret retains the trailing secret in Items.
	var sixtyPhones strings.Builder
	for i := range 60 {
		sixtyPhones.WriteString("138")
		sixtyPhones.WriteString(strings.Repeat("0", 6))
		sixtyPhones.WriteByte(byte('0' + (i/10)%10))
		sixtyPhones.WriteByte(byte('0' + i%10))
		sixtyPhones.WriteByte(' ')
	}
	sixtyPhones.WriteString("sk-prioritysecretkey1234567890")
	phonePrioRep := Inspect(sixtyPhones.String(), opts)
	assert.True(t, slices.ContainsFunc(phonePrioRep.Items, func(it MatchItem) bool {
		return it.Category == CategorySecretPrefix && it.Preview == "sk-prioritysecretkey1234567890"
	}), "trailing credential must evict lower-tier phone items when maxReportItems=50 is full")

	// Unified diff '-'/'+' prefixes before emails must not be absorbed into the email placeholder.
	diffInput := "-alice@corp.com\n+bob@corp.com"
	diffMasked, diffRep := MaskText(diffInput, opts)
	assert.Equal(t, "-"+FormatPlaceholder(PlaceholderEmail, hmacKey, "alice@corp.com")+"\n+"+FormatPlaceholder(PlaceholderEmail, hmacKey, "bob@corp.com"), diffMasked)
	assert.Equal(t, 2, diffRep.Replaced)
}

func TestRound3ReviewRegressions(t *testing.T) {
	hmacKey := []byte("round3-review-hmac-key-32-bytes!")
	opts := Options{
		Categories:         Categories(),
		ReplaceCategories:  append(DefaultReplaceCategories(), CategoryPassword, CategorySecretKeyword),
		HMACKey:            hmacKey,
		CompiledDictionary: CompileDictionaryMatcher([]string{"ProjectX"}),
	}

	// 1. Claude P0-2: scanSecretKeyword stays O(N) on pathological repeated "token:".
	started := time.Now()
	assert.Zero(t, countSecretKeyword(strings.Repeat("token:", 40000)))
	assert.Less(t, time.Since(started), time.Second)

	// 2. Claude P0-1 / GPT P0-2 / P1-3: bounded KnownSecretsMatcher + brackets + longest match + same-request propagation.
	bigVault := NewPlaceholderVault(128, time.Hour)
	bigMap := make(map[string]string, 30)
	for i := range 30 {
		val := strings.Repeat(string(rune('A'+i%26)), 60*1024)
		bigMap[FormatPlaceholder(PlaceholderSecret, hmacKey, val)] = val
	}
	bigVault.Store("tok:big", bigMap)
	assert.Nil(t, bigVault.KnownSecretsMatcher("tok:big"), "oversized >4 KiB secrets must not blow up matcher compilation")

	boundedItems := make([]KnownSecret, 0, 100)
	for i := range 100 {
		boundedItems = append(boundedItems, KnownSecret{
			Value:    strings.Repeat("k", 3000) + string(rune('a'+i%26)) + string(rune('0'+i%10)),
			Category: CategorySecretKeyword,
		})
	}
	boundedMatcher := CompileKnownSecretsMatcher(boundedItems)
	require.NotNil(t, boundedMatcher)
	totalIndexed := 0
	for _, e := range boundedMatcher.entries {
		totalIndexed += len(e.value)
	}
	assert.LessOrEqual(t, totalIndexed, maxKnownSecretMatcherBytes)

	// [Room8!Demo93] and longest match roompass8XYZ over roompass8.
	km := CompileExactSecretsMatcher([]string{"[Room8!Demo93]", "roompass8", "roompass8XYZ"})
	kmOpts := opts
	kmOpts.KnownSecrets = km
	maskedKM, repKM := MaskText("connect [Room8!Demo93] pass=roompass8XYZ", kmOpts)
	assert.Contains(t, maskedKM, FormatPlaceholder(PlaceholderSecret, hmacKey, "[Room8!Demo93]"))
	assert.Contains(t, maskedKM, FormatPlaceholder(PlaceholderSecret, hmacKey, "roompass8XYZ"))
	assert.NotContains(t, maskedKM, "roompass8")
	assert.Equal(t, 2, repKM.Replaced)

	// Same-request propagation across JSON messages (secret defined in head, bare CLI usage in tail).
	sameReq := []byte(`{"model":"gpt-6.1-sol","messages":[{"role":"user","content":"DB_PASSWORD=S3cretTurn1Val!"},{"role":"assistant","content":"run mysql -pS3cretTurn1Val!"}]}`)
	sameOut, sameRep := RewriteRequestJSON(sameReq, ProtocolOpenAIChat, opts)
	assert.Equal(t, 2, sameRep.Replaced)
	assert.NotContains(t, string(sameOut), "S3cretTurn1Val!")

	// 3. Claude P0-3 / GPT P0-3 / GPT P0-4 calibration fixes + enum/const schema (GPT P0-6).
	calibrationReq := []byte(`{"model":"gpt-6.1-sol","input":[` +
		`{"type":"function_call_output","call_id":"c1","output":"{\"phone\":\"13800046592\",\"size\":65536}"},` +
		`{"type":"function_call_output","call_id":"c2","output":"KEYCLOAK_CLIENT_SECRET=550e8400-e29b-41d4-a716-446655440000\npostgres://u:RealPass9@db.corp.cn:5432/app\nsk-lf-550e8400-e29b-41d4-a716-446655440000\nsecret:\n  DB_PASSWORD=S3cretValue99"},` +
		`{"type":"function_call_output","call_id":"c3","output":{"password":"密码测试甲乙丙丁"}}` +
		`],"tools":[{"type":"function","function":{"name":"fn","parameters":{"type":"object","properties":{"env":{"type":"string","enum":["ProjectX"],"const":"ProjectX"}}}}}]}`)
	calOut, calRep := RewriteRequestJSON(calibrationReq, ProtocolOpenAIResponses, opts)
	assert.Equal(t, 8, calRep.Replaced)
	calStr := string(calOut)
	for _, leaked := range []string{"13800046592", "550e8400-e29b-41d4-a716-446655440000", "RealPass9", "S3cretValue99", "密码测试甲乙丙丁", "ProjectX"} {
		assert.NotContains(t, calStr, leaked, "secret %q must be masked", leaked)
	}

	// 4. GPT P0-1 / Claude P1-3 / GPT P1-1: streaming tool-arg equivalence vs .done + 70-deep Claude tool response.
	secVal := "sec\"ret\\val\n\x01end"
	secPH := FormatPlaceholder(PlaceholderSecret, hmacKey, secVal)
	sess := NewResponseUnmaskSession("tok:r3", map[string]string{secPH: secVal}, NewPlaceholderVault(64, time.Hour))

	arrDoc, _ := json.Marshal([]any{1, map[string]any{"k": secPH}})
	trickyArgsObj, _ := json.Marshal(map[string]any{
		"arr":     string(arrDoc),
		"esc":     `{"id":"\u005b` + secPH[1:] + `"}`,
		"badjson": `{"not-json ` + secPH,
		"gobytes": `[]byte("` + secPH + `")`,
	})
	trickyArgs := string(trickyArgsObj)

	doneEv, _ := json.Marshal(map[string]any{
		"type":      "response.function_call_arguments.done",
		"item_id":   "fc_r3",
		"arguments": trickyArgs,
	})
	doneOut, _, _ := sess.UnmaskStreamEventJSON(doneEv)
	var doneParsed struct {
		Arguments string `json:"arguments"`
	}
	require.NoError(t, json.Unmarshal(doneOut, &doneParsed))
	var checkArgs map[string]string
	require.NoError(t, json.Unmarshal([]byte(doneParsed.Arguments), &checkArgs))
	assert.Equal(t, `{"not-json `+secVal, checkArgs["badjson"])
	assert.Equal(t, `[]byte("`+secVal+`")`, checkArgs["gobytes"])

	var streamed strings.Builder
	for i := 0; i < len(trickyArgs); i += 2 {
		chunk := trickyArgs[i:min(len(trickyArgs), i+2)]
		ev, _ := json.Marshal(map[string]any{"type": "response.function_call_arguments.delta", "item_id": "fc_r3", "output_index": 0, "delta": chunk})
		outEv, _, _ := sess.UnmaskStreamEventJSON(ev)
		var d struct {
			Delta string `json:"delta"`
		}
		require.NoError(t, json.Unmarshal(outEv, &d))
		streamed.WriteString(d.Delta)
	}
	assert.Equal(t, doneParsed.Arguments, streamed.String(), "streamed tool args must match .done byte-for-byte")

	deep70Input := strings.Repeat(`{"a":`, 70) + `"` + secPH + `"` + strings.Repeat(`}`, 70)
	deepClaude := []byte(`{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"tool_use","id":"tu_1","name":"t","input":` + deep70Input + `}]}`)
	deepUnmasked := sess.UnmaskResponseJSON(deepClaude)
	assert.Contains(t, string(deepUnmasked), `"a":`)
	assert.NotContains(t, string(deepUnmasked), secPH, "70-deep tool_use.input must unmask")

	// 5. Production live calibration (6.5.1): exclude auth/schema keywords ("username"),
	// CLI flags ("-password", "--access-token"), and quoted camelCase code symbols
	// ("loginToken", "secretKey") without dropping real credentials or polluting KnownSecrets.
	prodCalReq := []byte(`{"model":"gpt-6.1-sol","input":[` +
		`{"type":"message","role":"user","content":"{\"password\":\"username\",\"token\":\"loginToken\",\"secret\":\"secretKey\",\"apiKey\":\"authorization\"}\ncmd: password: -password token=--access-token\nconst username = req.loginToken;\ndb_password=demoapp@902\napi_secret=\"aAaAAaAAa99aAAaaaaaA\"\npassphrase=\"SuperMonkeyPass\"\npostgres://root:tcm@1.1.1.1:5432/app"},` +
		`{"type":"function_call_output","call_id":"c_cal","output":{"password":"username","user_password":"-password","token":"loginToken","secret":"secretKey","apiKey":"authorization"}}` +
		`]}`)
	prodCalOut, prodCalRep := RewriteRequestJSON(prodCalReq, ProtocolOpenAIResponses, opts)
	prodCalStr := string(prodCalOut)
	for _, keep := range []string{`\"username\"`, `"password":"username"`, `"user_password":"-password"`, `"token":"loginToken"`, `"secret":"secretKey"`, `"apiKey":"authorization"`, `-password`, `--access-token`, `const username = req.loginToken;`} {
		assert.Contains(t, prodCalStr, keep, "code symbol %s must not be masked", keep)
	}
	for _, secret := range []string{"demoapp@902", "aAaAAaAAa99aAAaaaaaA", "SuperMonkeyPass", ":tcm@"} {
		assert.NotContains(t, prodCalStr, secret, "real credential %s must be masked", secret)
	}
	assert.Equal(t, 4, prodCalRep.Replaced)

	// 6. Magpie P1 vendor prefixes, coding-agent disambiguations, and CJK secret phrases (6.6.0).
	magpieCases := []struct {
		name string
		text string
		hits map[string]int
	}{
		// 14 new vendor prefixes + slug/boundary guards
		{"volcano ark key", "ark-20260315aB9cD2eF4gH6jK8", map[string]int{CategorySecretPrefix: 1}},
		{"volcano ark kebab slug rejected", "ark-survival-config", nil},
		{"volcano ark kebab slug with year rejected", "ark-survival-config-2026", nil},
		{"aws sts asia key", "ASIAIOSFODNN7EXAMPLE", map[string]int{CategorySecretPrefix: 1}},
		{"slack app token", "xoxa-2-1234567890-abcdef123456", map[string]int{CategorySecretPrefix: 1}},
		{"slack refresh token", "xoxr-1-abcdef1234567890", map[string]int{CategorySecretPrefix: 1}},
		{"slack session token", "xoxs-1234567890-abcdef123456", map[string]int{CategorySecretPrefix: 1}},
		{"stripe live secret key", "sk_" + "live_0123456789abcdefghijKLMN", map[string]int{CategorySecretPrefix: 1}},
		{"stripe live restricted key", "rk_" + "live_0123456789abcdefghijKLMN", map[string]int{CategorySecretPrefix: 1}},
		{"groq api key", "gsk_" + strings.Repeat("aB3", 14), map[string]int{CategorySecretPrefix: 1}},
		{"xai api key", "xai-" + strings.Repeat("xY9", 14), map[string]int{CategorySecretPrefix: 1}},
		{"npm access token", "npm_" + strings.Repeat("a1B2c3", 6), map[string]int{CategorySecretPrefix: 1}},
		{"npm overlong identifier rejected", "npm_" + strings.Repeat("a1B2c3", 7), nil},
		{"pypi upload token", "pypi-" + strings.Repeat("AgEIcHlwaS", 6), map[string]int{CategorySecretPrefix: 1}},
		{"digitalocean pat", "dop_v1_" + strings.Repeat("a1b2c3d4", 8), map[string]int{CategorySecretPrefix: 1}},
		{"sendgrid api key", "SG." + strings.Repeat("aB1_-", 4) + "cd." + strings.Repeat("xY9_-", 8) + "z01", map[string]int{CategorySecretPrefix: 1}},
		{"cloudflare user token", "cfut_" + strings.Repeat("0123456789abcdef", 3), map[string]int{CategorySecretPrefix: 1}},
		{"cloudflare origin ca key", "v1.0-0123456789abcdef-" + strings.Repeat("abcdef0123", 4), map[string]int{CategorySecretPrefix: 1}},
		{"cloudflare tunnel token", "eyJhIjoi" + strings.Repeat("QUJDREVGR0", 5) + "==", map[string]int{CategorySecretPrefix: 1}},

		// 6 Coding Agent secret_keyword disambiguations
		{"path-prefixed keyword with line range rejected", "check internal/auth/token:L643-669. for details", nil},
		{"bare keyword line range rejected", "token:L643-669", nil},
		{"semver range after token key rejected", `"auth-token": "^9.2.0-beta1"`, nil},
		{"rfc3339 expiry after token key rejected", `access_token: "2026-08-30T11:44:31.312645+08:00"`, nil},
		{"plugin skill colon slug rejected", "invoke client-secret:rotate-v2 and design-token:generate-v2", nil},
		{"go walrus function call rejected", "secretKey:=base64Encode(raw)", nil},
		{"go walrus variable rejected", "secretKey := rawsecret", nil},
		{"spaced function call rejected", "secret = getSecret (ctx)", nil},
		{"go walrus string literal masked", `password := "S3cretPass!"`, map[string]int{CategoryPassword: 1}},
		{"makefile walrus credential masked", `DB_PASSWORD := DemoApp@902`, map[string]int{CategoryPassword: 1}},
		{"snake secret symbol with version digits rejected", "access_token = get_access_token_v2", nil},
		{"camel secret symbol with trailing digit rejected", `token = "refreshToken2"`, nil},
		{"camel plural tokens symbol rejected", `token = "countTokens4o"`, nil},
		{"dotted screaming secret symbol rejected", `secret = "env.SECRET_V2"`, nil},
		{"single-word leet password preserved", `password = "Passw0rd123"`, map[string]int{CategoryPassword: 1}},
		{"pascal two-word real password preserved", `password = "SuperSecret2024"`, map[string]int{CategoryPassword: 1}},
		{"pure 8-digit password preserved", `password=12345678`, map[string]int{CategoryPassword: 1}},

		// CJK natural-language secret phrases + quantity-unit exemptions
		{"cjk password copula", "测试账号的密码是 786kih，请登录", map[string]int{CategoryPassword: 1}},
		{"cjk password colon digits", "数据库密码：123456", map[string]int{CategoryPassword: 1}},
		{"cjk key copula digits", "签名密钥为 122312419900", map[string]int{CategorySecretKeyword: 1}},
		{"cjk short 8-digit key ignored", "签名密钥为 12231241", nil},
		{"english keyword cjk copula", "线上 apikey 为 sk9912AbCdEf7788", map[string]int{CategorySecretKeyword: 1}},
		{"english spaced key cjk colon", "第三方 API Key：AbC123dEf456", map[string]int{CategorySecretKeyword: 1}},
		{"cjk key bit length exempted", "RSA 密钥为 2048 位，测试密钥为 1000000 位", nil},
		{"cjk token duration exempted", "缓存令牌 300000 毫秒，刷新令牌是 300000 毫秒", nil},
		{"cjk token status prose exempted", "当前 token 是 expired", nil},
		{"cjk private key path exempted", "服务器私钥：~/.ssh/id_ed25519", nil},
		{"cjk cipher and encoding terms exempted", "密码是 bcrypt 加密，密钥是 base64 或 sha256，密码是 string 类型，密码是 varchar(64)", nil},
		{"cjk url scheme before dsn not misread as password", "数据库密码：https://docs.internal/reset", nil},
	}
	for _, tc := range magpieCases {
		t.Run(tc.name, func(t *testing.T) {
			rep := inspectAll(tc.text)
			if tc.hits == nil {
				assert.Empty(t, rep.Hits)
			} else {
				assert.Equal(t, tc.hits, rep.Hits)
			}
		})
	}

	// Verify structured JSON rewrite also respects version/timestamp/symbol disambiguations and CJK masking.
	jsonCalReq := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"function_call_output","call_id":"c_m1","output":{"auth-token":"^9.2.0-beta1","access_token":"2026-08-30T11:44:31+08:00","password":"get_password_v2","real_password":"Passw0rd!2026"}},{"type":"message","role":"user","content":"登录密码是 786kih，密钥为 2048 位"}]}`)
	jsonCalOut, jsonCalRep := RewriteRequestJSON(jsonCalReq, ProtocolOpenAIResponses, opts)
	jsonCalStr := string(jsonCalOut)
	assert.Contains(t, jsonCalStr, `"^9.2.0-beta1"`)
	assert.Contains(t, jsonCalStr, `"2026-08-30T11:44:31+08:00"`)
	assert.Contains(t, jsonCalStr, `"get_password_v2"`)
	assert.Contains(t, jsonCalStr, `密钥为 2048 位`)
	assert.NotContains(t, jsonCalStr, `Passw0rd!2026`)
	assert.NotContains(t, jsonCalStr, `786kih`)
	assert.Equal(t, 2, jsonCalRep.Replaced)
}

type memVaultBackingStore struct {
	scopes map[string]map[string][]byte
}

func (m *memVaultBackingStore) SaveScopeEntries(scopeHash string, entries map[string][]byte, _ time.Duration) {
	bucket := m.scopes[scopeHash]
	if bucket == nil {
		bucket = make(map[string][]byte, len(entries))
		m.scopes[scopeHash] = bucket
	}
	for k, v := range entries {
		bucket[k] = slices.Clone(v)
	}
}

func (m *memVaultBackingStore) LoadScopeEntries(scopeHash string) (map[string][]byte, bool) {
	bucket := m.scopes[scopeHash]
	if len(bucket) == 0 {
		return nil, true
	}
	out := make(map[string][]byte, len(bucket))
	for k, v := range bucket {
		out[k] = slices.Clone(v)
	}
	return out, true
}

func TestTwoLayerGovernanceNoveltyAndOutboundVerification(t *testing.T) {
	hmacKey := []byte("governance-hmac-key-32-bytes!!!!")
	dict := CompileDictionaryMatcher([]string{"星辰科技"})
	defaultOpts := Options{
		Categories:         DefaultReplaceCategories(),
		ReplaceCategories:  DefaultReplaceCategories(),
		MaxBodyBytes:       DefaultMaxReplaceBodyBytes,
		HMACKey:            hmacKey,
		CompiledDictionary: dict,
	}
	assert.NotContains(t, DefaultReplaceCategories(), CategoryPrivateIP)
	assert.NotContains(t, DefaultReplaceCategories(), CategoryPassword)
	assert.NotContains(t, DefaultReplaceCategories(), CategorySecretKeyword)

	// 0. Under DefaultReplaceCategories, passwords, secret_keyword guesses, private IPs, and intranet/local DSNs stay untouched,
	// while platform API key prefixes, bare DER private keys, and public DSNs are caught and masked!
	barePKCS8 := "MIIBVAIBADANBgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEA64pyEJ4RwTlnjft/qiNGRWqpL8j7Do2L/Re5+KYXtJ9FqkRrdhRDbqKR/3KCbmrnNGf/wSlTUYBjncPp7afUnQIDAQABAkAqrcxbTHkFHQSximeoiXm7LEd5vB4ZlfZOptTwxA+5j2WBxIMaaDQorFkBdlMXSJeTEz/tBYNDc5L0AC0mo0jBAiEA/l8AejP29HE24ZGjg3rbPT7BgjiM7XK2de/zLytNTjECIQDtDJMbFRLMM2mKUZUJTsIGtXRpTnW3iEfL150CRU72LQIgUcedUayPQvt7F35JQaYoAkLA1+rydAyjWLtyRcH4MqECIQCJ/GjhOeogTckgyA6ORXcyOowSBKcHd9/7K35s5PVq3QIgXUJa+XaYBLwTPrsm9bp3fWPfwFhzx0pAr7EVPhxvfAs="
	bareSPKIPub := "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA8yVKG3y1xBekYBnkhYZOG8JwrstOH9A2IPVFMtYsuHQyOkSkmj2IFVvPE8rOsCAwEAAQ=="
	defaultSample := `{"password":"devuser@123","api_key":"RealApiSecretKey9912xx"} pub=` + bareSPKIPub + ` priv=` + barePKCS8 + ` sk-DemoTestKey0123456789abcdefghijklmnopqrstuvwxyz 密码：6R2Cya>m 10.0.1.18 postgresql://tcm:4kxB7r%7BQ@10.0.0.8:5432/core postgresql://app:PubPass!2026@8.8.8.8:5432/core`
	defMasked, defRep := MaskText(defaultSample, defaultOpts)
	assert.Equal(t, map[string]int{
		CategorySecretPrefix:     1,
		CategoryPrivateKey:       1,
		CategoryConnectionString: 1,
	}, defRep.Hits)
	assert.Contains(t, defMasked, "devuser@123")
	assert.Contains(t, defMasked, "RealApiSecretKey9912xx")
	assert.Contains(t, defMasked, bareSPKIPub)
	assert.Contains(t, defMasked, "6R2Cya>m")
	assert.Contains(t, defMasked, "4kxB7r%7BQ")
	assert.NotContains(t, defMasked, barePKCS8)
	assert.NotContains(t, defMasked, "sk-DemoTestKey0123456789abcdefghijklmnopqrstuvwxyz")
	assert.NotContains(t, defMasked, "PubPass!2026")
	var dsnPreview string
	for _, it := range defRep.Items {
		if it.Category == CategoryConnectionString {
			dsnPreview = it.Preview
		}
	}
	assert.Equal(t, "postgresql://app:PubPass!2026@8.8.8.8:5432/core", dsnPreview)

	opts := defaultOpts
	opts.Categories = append(slices.Clone(DefaultReplaceCategories()), CategoryPassword, CategorySecretKeyword)
	opts.ReplaceCategories = append(slices.Clone(DefaultReplaceCategories()), CategoryPassword, CategorySecretKeyword)

	// 1. Live-observed false positives stay clean while real credentials still match.
	fpCases := []struct {
		name string
		text string
		hits map[string]int
	}{
		{"change_me underscore", `DB_PASSWORD="change_me_in_prod" secret = change_me`, nil},
		{"test_only and for_tests", `API_SECRET="test-only-token" auth_token="for-tests-key"`, nil},
		{"synthetic numbered secret", `secret = "SECRET_10056434" token = "synthetic-token-12345"`, nil},
		{"sed regex pattern", `sed -E 's/password=.*#/password=***/'`, nil},
		{"weak token pure lowercase words", `{"token":"identifier","access_token":"decision","refresh_token":"salesadmin"}`, nil},
		{"placeholder dsn passwords", `postgres://postgres:change_me@localhost:5432/app redis://:test_123@127.0.0.1:6379/0`, nil},
		{"openssh cipher and mcp server", `Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com server plugin@openai-bundled.mcp`, nil},
		{"vue bound json stringify expression", `:token="JSON.stringify([user,permissionGate])" :auth-token="JSON.stringify(permissions)"`, nil},
		{"js comparison unary and ternary operators", `if (token===viewGeneration) { viewToken = ++viewGeneration; url = token ? ?configure : ""; }`, nil},
		{"python fstring brace placeholder and sed regex", `f'password="{password}"' sed 's/^DB_PASSWORD=.*/DB_PASSWORD=/'`, nil},
		{"csrf and chunk non-secret tokens", `auth = {'X-CSRF-Token': '0123456789abcdef0123456789abcdef0123456789abcdef'} CHUNK_TOKEN = "fea7c0defea7c0defea7c0defea7c0de"`, nil},
		{"multi-hyphen password slug and synthetic phone", `"password":"isolated-contract-password" "token":"synthetic" phone 19900000001 19900000009 1336-@typing.final`, nil},
		{"grep path line number with escaped backslash", `deployment/svc\\app-device-token:11:validator=/opt/example/bin/validate-runtime-env app-device-token:13:validator="$SCRIPT_ROOT"`, nil},
		{"ellipsized redacted key preview", "助手校验过服务端接受的 key 为 a1b2c3…90ef、64 位；配置示例 secret: a1b2c3...90ef", nil},
		{"query and scroll cursor tokens", `{"creditNo":"91310000XXXXXXXXXX","queryToken":"6f1c8f5b0d7e4a4f9d6c2f8e1a3b5c7d","scroll_token":"8a2d6c4e1f0b4e7a9c3d5f7b1e2a4c6d"}`, nil},
		{"fixture bearer and rg pipe alternation", `{"Authorization":"Bearer fixture-gf","tapd":"Bearer fixture-tapd"} rg -n "Bearer|Authorization: Bearer|Basic Auth|AGENTFLOW_TOKEN"`, nil},
		{"oss package metadata emails", `Author-email: dev@echarts.apache.org, distutils-sig@python.org`, nil},
		{"printf assignment and cjk cue logger format", `令牌 user_id=%s logger.info("查询数据表列表请求 owner_user_id=%s source_id=%s")`, nil},
		{"cjk directory prefix before chinese filename", `# key 是 config/模型应用特征清单.xlsx 密码 在 scripts/初始化脚本.sql`, nil},
		{"powershell cmdlets and vue empty attribute", `$dbPassword = New-RandomHex 24; $token = Get-ServiceToken; $sec = ConvertTo-SecureString; <el-input show-password= />`, nil},
		{"ui loading class repeated char and delimiter escapes", `class="change-password-loading" token=",\r\n\t\t" password="aaaaaaaaaaaa" X-Token: report-check-only-29a2f674 secret: report-check-session-secret-bbbbbbbbbbbbb`, nil},
		{"npm lockfile and cloud desktop kerberos realm", `cache claude-code@latest.json.download.lock session gws-demo000001@GWS.EXAMPLE`, nil},
		{"prose newline token colon and sentry dsn ignored", "QUOTING RULES\n  - Unquoted values match a single token:\n        spanName:ChatCompletion\ndsn https://0123456789abcdef0123456789abcdef@internal-api-sentry.example.com/12", nil},
		{"two-word lower slugs test-prefix dsn placeholder url snowflake and git/bot emails ignored", `{"token":"ssc-reviewer","secret":"lost-process"} APP_ACCESS_TOKEN = "test-app-token-123" redis://default:SensitiveSecret@127.0.0.1:6379/0 https://example.com/demo-policy-doc/122339488142234843/ git@codeup.aliyun.com npm-oidc-no-reply@github.com npm-cli+bot@github.com bot@pulumi.com`, nil},
		{"cjk closing quotes in python getpass and nested print ignored", "confirmation = getpass.getpass('再次输入 {} 登录密码：'.format(username))\nprint(\"请输入管理员密码\"))\nprint(\"done\")", nil},
		{"brace template makefile var go deref hidden path and sentry dsn expr ignored", "Authorization: Bearer {agent-service-token}\nAGENTFLOW_TEST_MYSQL_DSN=\"root:root@tcp(127.0.0.1:$(MYSQL_PORT))/$(MYSQL_TEST_DB)\"\ntoken := *mcpToken\nPASSWORD_FILE=\".local/admin-password\"\ndsn:e.dsn??processShim.env.SENTRY_DSN\nSENTRY_DSN=\"https://00112233445566778899aabbccddeeff@o10000.ingest.us.sentry.io/1000000000000000\"", nil},
		{"quoted dotted rpc keys colon namespaces sequential hex ssh fido2 crypto algos and package archives ignored", `{"api_key":"vendor.basicInfo.url","secret":"vendor.partners.url","client_secret":"sign.docApi.endpoint","token":"webapp:token:sessionToken","auth_token":"pcapp:token:sessionToken","secret_key":"0123456789abcdef0123456789abcdef","access_key":"abcdef0123456789abcdef0123456789","password":"profile-session-secret-0123456789abcdef","auth_token":"AWS4-HMAC-SHA256"} sk-ecdsa-sha2-nistp256 sk-ssh-ed25519-cert-v01 sk-ecdsa-sha2-nistp256-cert-v01 curve25519-sha256@libssh.org imi-code-desktop@1.5.1.zip acf8a6f01eabec8c681a47140910f1a36f89b5d37e96eecf4f97e321223c4f40--python@3.15-3.15.2.bottle`, nil},
		{"plain english words camel names and test fixture slugs ignored", `{"secret":"decision","api_key":"excluded","secret_key":"RightCode","token":"Zero-touch","password":"profile-password-1234","auth_token":"token-abc123","client_secret":"never-write-this","access_token":"never-log-me","refresh_token":"should-not-be-included","secret_key":"ticket-system-secret-key-must-be-at-least-256-bits-long-for-hs256","api_key":"acceptance-viewer-20261129","token":"read-only-check-27nov"}`, nil},
		{"three-segment h5 colon storage keys and cjk snake_case config key ignored", `ACCESS_TOKEN: "acme-workorder-h5:auth:access-token", REFRESH_TOKEN: "acme-workorder-h5:auth:refresh-token" // 校验配置表中,key是special_third的数据`, nil},
		{"vue v-bind attrs repeated sk-sp mask double-colon ident and duckdb tmp byte sizes ignored", "<el-form-item label=\"Access Token\" :required=\"!editingId\"><el-input v-model=\"form.token\" type=\"password\" :placeholder=\"editingId ? '留空不修改' : '请输入'\" /><el-input placeholder=\"例如：对象存储服务\" /></el-form-item>\nsk-sp-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n#示例api token::demoAuthToken\n#示例密钥::demoAuthToken\ntesting/slow_test_pipeline/duckdb_temp_199_0_storage_DEFAULT-4.tmp 16777216000 bytes\nduckdb_temp_199_0_storage_DEFAULT-5.tmp 19239522304\n19239522304\tduckdb_temp_199_0_storage_DEFAULT-5.tmp\nchrome  24692  14740987904  14732165120", nil},
		{"js crlf quote parity concat expr and sed screaming snake replacement flag ignored", `t.writeIceParameters=function(e){let t="a=ice-ufrag:"+e.usernameFragment+"\r\na=ice-pwd:"+e.password+"\r\n";return t}; sed -i "s/password: old/password: SIT_PASSWORD_FROM_RUNTIME/g" config.yml`, nil},
		{"customer collection phones alongside duckdb byte sizes still caught", "testing/slow_test_pipeline/duckdb_temp_199_0_storage_DEFAULT-4.tmp 16777216000 bytes\nduckdb_temp_199_0_storage_DEFAULT-5.tmp 19239522304\n【联系方式】手机号:13912345671\n2022-1-25 15812345672 不接\nDB_PASSWORD=\"Pr0d!RealSecretValue99\"", map[string]int{
			CategoryPassword: 1,
			CategoryPhone:    2,
		}},
		{"cjk password with greater-than masked whole alongside numeric sld email", "数据库密码：6R2Cya>m，联系邮箱 user_01@163.com", map[string]int{
			CategoryPassword: 1,
			CategoryEmail:    1,
		}},
		{"cjk password with brace masked whole without truncation and real shanghai uscc in url caught", "数据库用户：devuser，密码：4kxB7r{Q\nGET /api/enterprise/913100001234567870/credit", map[string]int{
			CategoryPassword: 1,
			CategoryUSCC:     1,
		}},
		{"yaml multiline secret colon password caught while jumpserver host ignored", "auth:\n  password:\n    KQb7:mNprT2z\nbastion 10.0.1.15@jumpserver.example.net\nssh -tt -p 3000 opsuser@bastion@10.0.1.15@jumpserver.example.net", map[string]int{
			CategoryPassword: 1,
		}},
		{"oa int64 primary keys and url video id ignored while quoted 19-digit unionpay card caught", "(-6857361185272017097, 4876275656065239523, -6554702306177337195, -6219271151561193700)\n(6219271151561193700, 'record_0001', None)\n{\"id\": 348214473741104}\nhttps://www.facebook.com/videos/slug/2675905746213586/\n('6217001234567890122', '张三')", map[string]int{
			CategoryBankCard: 1,
		}},
		{"grouped bank card and vip phone caught while miit 0000 hlr test phones and oss emails ignored", "卡号 6222 0200 0000 0007 手机 13912348888 测试空号 19900000127 13800138000 npm author i@izs.me doc easong@openai.com codeup demo@demo-cn-beijing.devops.aliyuncs.com", map[string]int{
			CategoryBankCard: 1,
			CategoryPhone:    1,
		}},
		{"pilot2 internal bearer token caught while intranet dsn password skipped", `Authorization: Bearer xK9mPzQrTvWy2nB4cF7hJ0kL3pS6uV8wY1zA5dE9gH2 postgresql://tcm:4kxB7r%7BQ@10.0.0.8:5432/core`, map[string]int{
			CategorySecretKeyword: 1,
		}},
		{"grep bare filename still catches real secret on matched line", `app-device-token:11:DB_PASSWORD="Pr0d!RealSecretValue99" postgres://app:r3al_p@ss@1.1.1.1:5432/core`, map[string]int{
			CategoryPassword:         1,
			CategoryConnectionString: 1,
		}},
		{"real credential alongside ellipsized preview caught cleanly", `服务端接受的 key 为 a1b2c3…90ef，完整值 key 为 a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e90ef postgres://app:r3al_p@ss@db.corp.cn:5432/core`, map[string]int{
			CategorySecretKeyword:    1,
			CategoryConnectionString: 1,
		}},
		{"real credential still caught", `DB_PASSWORD="Pr0d!RealSecretValue99" postgres://app:r3al_p@ss@db.corp.cn:5432/core`, map[string]int{
			CategoryPassword:         1,
			CategoryConnectionString: 1,
		}},
	}
	for _, tc := range fpCases {
		t.Run(tc.name, func(t *testing.T) {
			rep := Inspect(tc.text, opts)
			if tc.hits == nil {
				assert.Empty(t, rep.Hits)
				assert.Zero(t, rep.SevereHits)
			} else {
				assert.Equal(t, tc.hits, rep.Hits)
				assert.Equal(t, rep.CountSevereHits(), rep.SevereHits)
				assert.Positive(t, rep.SevereHits)
			}
		})
	}

	// 2. Routine privacy masking (dictionary, email, phone, uscc) produces SevereHits=0 & NovelSevereHits=0.
	backing := &memVaultBackingStore{scopes: make(map[string]map[string][]byte)}
	vault1 := NewPlaceholderVault(256, 24*time.Hour)
	vault1.SetBackingStore(backing, func() []byte { return hmacKey })

	routineReq := []byte(`{"model":"gpt-6.1-sol","messages":[{"role":"user","content":"星辰科技联系人 alice@corp.com 电话 13812345678 税号 91350100M000100Y43"}]}`)
	routineOut, routineRep := RewriteRequestJSON(routineReq, ProtocolOpenAIChat, opts)
	assert.Equal(t, 4, routineRep.Replaced)
	assert.Zero(t, routineRep.SevereHits)
	routineSess := NewResponseUnmaskSessionWithCategories("tok:77", routineRep.Mappings, routineRep.MappingCategories, vault1)
	assert.Equal(t, 4, routineSess.NovelTotalCount())
	assert.Zero(t, routineSess.NovelSevereCount())

	// Outbound verification proves zero raw UTF-8, JSON-escaped, or \uXXXX leaks on wire.
	verRoutine := routineSess.VerifyOutboundPayload(routineOut)
	assert.True(t, verRoutine.Verified)
	assert.Zero(t, verRoutine.ResidualCount)
	assert.Equal(t, len(routineOut), verRoutine.Bytes)
	assert.Len(t, verRoutine.SHA256, 64)

	// Injecting an ASCII \uXXXX escaped leak of "星辰科技" flips Verified to false.
	leakedUnicode := append(slices.Clone(routineOut), []byte(` "\u661f\u8fb0\u79d1\u6280"`)...)
	verLeaked := routineSess.VerifyOutboundPayload(leakedUnicode)
	assert.False(t, verLeaked.Verified)
	assert.Equal(t, 1, verLeaked.ResidualCount)

	// 3. Severe leak: Turn 1 records NovelSevereCount=2; Turn 2 (even on a restarted replica
	// hydrating from encrypted L2 backing!) records NovelSevereCount=0 while still masking!
	severeReq := []byte(`{"model":"gpt-6.1-sol","messages":[{"role":"user","content":"星辰科技工单 sk-abcdefghijklmnopqrstuvwxyz0123 身份证 110101199003077758"}]}`)
	severeOut1, severeRep1 := RewriteRequestJSON(severeReq, ProtocolOpenAIChat, opts)
	assert.Equal(t, 3, severeRep1.Replaced)
	assert.Equal(t, 2, severeRep1.SevereHits)
	sessTurn1 := NewResponseUnmaskSessionWithCategories("tok:77", severeRep1.Mappings, severeRep1.MappingCategories, vault1)
	assert.Equal(t, 2, sessTurn1.NovelSevereCount())
	assert.True(t, sessTurn1.VerifyOutboundPayload(severeOut1).Verified)

	// Simulate blue-green deployment onto fresh replica vault2 backed by the same encrypted L2 store.
	vault2 := NewPlaceholderVault(256, 24*time.Hour)
	vault2.SetBackingStore(backing, func() []byte { return hmacKey })
	severeOut2, severeRep2 := RewriteRequestJSON(severeReq, ProtocolOpenAIChat, opts)
	sessTurn2 := NewResponseUnmaskSessionWithCategories("tok:77", severeRep2.Mappings, severeRep2.MappingCategories, vault2)
	assert.Equal(t, 2, severeRep2.SevereHits)
	assert.Zero(t, sessTurn2.NovelSevereCount(), "re-sent severe values in multi-turn history must not re-trigger novel severe alert across replicas")
	assert.True(t, sessTurn2.VerifyOutboundPayload(severeOut2).Verified)

	// 4. Legacy polluted vault entries (e.g. "user_id=%s", "New-RandomHex") are filtered out of KnownSecrets.
	vault2.StoreWithCategories("tok:legacy", map[string]string{
		"[SECRET_deadbeef]": "user_id=%s",
		"[SECRET_cafebabe]": "New-RandomHex",
		"[SECRET_6b4a6858]": "placeholder=",
		"[SECRET_12468961]": "required=",
		"[SECRET_ccd9760e]": "sk-sp-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
		"[SECRET_aceca382]": ":demoAuthToken",
		"[SECRET_e1853635]": "+e.password+",
		"[SECRET_5aec274e]": "SIT_PASSWORD_FROM_RUNTIME/g",
		"[SECRET_3d052da3]": "ab44{",
		"[SECRET_f7e1cf63]": "ab44|",
		"[SECRET_11223344]": "xK9mPzQrTvWy2nB4cF7hJ0kL3pS6uV8wY1zA5dE9gH2",
	}, map[string]string{
		"[SECRET_deadbeef]": CategorySecretKeyword,
		"[SECRET_cafebabe]": CategorySecretKeyword,
		"[SECRET_6b4a6858]": CategorySecretKeyword,
		"[SECRET_12468961]": CategorySecretKeyword,
		"[SECRET_ccd9760e]": CategorySecretPrefix,
		"[SECRET_aceca382]": CategorySecretKeyword,
		"[SECRET_e1853635]": CategorySecretKeyword,
		"[SECRET_5aec274e]": CategorySecretKeyword,
		"[SECRET_3d052da3]": CategorySecretKeyword,
		"[SECRET_f7e1cf63]": CategorySecretKeyword,
		"[SECRET_11223344]": CategorySecretKeyword,
	})
	known := vault2.KnownSecretsMatcher("tok:legacy")
	require.NotNil(t, known)
	assert.False(t, known.ContainsValue("user_id=%s"))
	assert.False(t, known.ContainsValue("New-RandomHex"))
	assert.False(t, known.ContainsValue("placeholder="))
	assert.False(t, known.ContainsValue("required="))
	assert.False(t, known.ContainsValue("sk-sp-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"))
	assert.False(t, known.ContainsValue(":demoAuthToken"))
	assert.False(t, known.ContainsValue("+e.password+"))
	assert.False(t, known.ContainsValue("SIT_PASSWORD_FROM_RUNTIME/g"))
	assert.False(t, known.ContainsValue("ab44{"))
	assert.False(t, known.ContainsValue("ab44|"))
	assert.True(t, known.ContainsValue("xK9mPzQrTvWy2nB4cF7hJ0kL3pS6uV8wY1zA5dE9gH2"))

	// 5. CJK passwords containing '{', '>', Markdown trailing '\', or double-escaped '\\n' map to clean single placeholders
	// without swallowing backslashes or splitting '\n' escapes in subsequent write_stdin calls.
	cjkBraceReq := []byte(`{"model":"gpt-6.1-sol","messages":[{"role":"user","content":"数据库用户：devuser，密码：4kxB7r{Q\nSSHPASS='4kxB7r{Q'\n备用密码：6R2Cya>m\nSSHPASS='6R2Cya>m'\n登录密码：Admin135!\\\n登录密码：Admin135!\nGit 密码 dev@12345\\\\n\n[P0101] 访问密码：ab44{\n  \"images\": []\n}\n[P0101] 访问密码：ab44| 附条件审批时间 | dealTime |"},{"role":"assistant","tool_calls":[{"id":"tc_1","type":"function","function":{"name":"write_stdin","arguments":"{\"chars\":\"dev@12345\\n\"}"}}]}]}`)
	cjkBraceOut, cjkBraceRep := RewriteRequestJSON(cjkBraceReq, ProtocolOpenAIChat, opts)
	assert.Equal(t, 10, cjkBraceRep.Replaced)
	assert.Len(t, cjkBraceRep.Mappings, 5, "4kxB7r{Q, 6R2Cya>m, Admin135!, dev@12345, and ab44 must each map to one clean placeholder without swallowing '{', '|', or '\\'")
	assert.NotContains(t, string(cjkBraceOut), "{Q")
	assert.NotContains(t, string(cjkBraceOut), ">m")
	assert.NotContains(t, string(cjkBraceOut), "ab44")
	assert.Contains(t, string(cjkBraceOut), `{\n  \"images\": []`, "JSON '{' immediately after ab44 must remain intact")
	assert.Contains(t, string(cjkBraceOut), `| 附条件审批时间 |`, "Markdown table '|' immediately after ab44 must remain intact")
	assert.Contains(t, string(cjkBraceOut), `\\n\"}"`, "escaped newline inside write_stdin chars must remain intact after KnownSecrets replacement")

	weakWordPwdReq := []byte(`{"model":"gpt-6.1-sol","messages":[{"role":"user","content":"postgres://salesadmin:salesadmin@db.corp.cn:5432/crm\nSELECT * FROM salesadmin.orders WHERE owner = 'decision';"}]}`)
	weakWordOut, weakWordRep := RewriteRequestJSON(weakWordPwdReq, ProtocolOpenAIChat, opts)
	assert.Equal(t, 1, weakWordRep.Replaced, "plain lowercase word password masks only in DSN password slot without polluting KnownSecrets")
	assert.Contains(t, string(weakWordOut), "SELECT * FROM salesadmin.orders WHERE owner = 'decision';")
	_ = NewResponseUnmaskSessionWithCategories("tok:weakword", weakWordRep.Mappings, weakWordRep.MappingCategories, vault2)
	assert.Nil(t, vault2.KnownSecretsMatcher("tok:weakword"), "plain alpha word must never enter cross-turn KnownSecretsMatcher")

	// 6. Pre-masked strings, log/archive file byte sizes, and historical masked/4KiB-aligned phone previews.
	maskedAndFileSizeReq := []byte(`{"model":"gpt-6.1-sol","messages":[{"role":"user","content":"已脱敏邮箱 al***@acme.ai 与 al***x@acme.ai\napp.log 16777216000\nlimit=17179869184"}]}`)
	_, maskedAndFileSizeRep := RewriteRequestJSON(maskedAndFileSizeReq, ProtocolOpenAIChat, opts)
	assert.Zero(t, maskedAndFileSizeRep.Replaced, "already-masked emails, .log byte sizes, and 16GiB (2^34) constants must not match")

	assert.False(t, IsValidIndexedMatchItem(CategoryEmail, "al***@acme.ai", true))
	assert.False(t, IsValidIndexedMatchItem(CategoryPhone, "138****1234", true))
	assert.False(t, IsValidIndexedMatchItem(CategoryConnectionString, "glp****xyz", true))
	assert.False(t, IsValidIndexedMatchItem(CategoryPhone, "16777216000", true))
	assert.False(t, IsValidIndexedMatchItem(CategoryPhone, "19239522304", true))
	assert.False(t, IsValidIndexedMatchItem(CategoryPhone, "17179869184", false))
	assert.True(t, IsValidIndexedMatchItem(CategoryEmail, "alice@acme.ai", true))
	assert.True(t, IsValidIndexedMatchItem(CategoryPhone, "13912345678", true))
	assert.True(t, IsValidIndexedMatchItem(CategoryConnectionString, "TestPwd99xAbCdEf", true))
}

func makeSyntheticPNGDataURL(t *testing.T) (string, string) {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 12, G: 34, B: 56, A: 255})
	var buf bytes.Buffer
	require.NoError(t, png.Encode(&buf, img))
	b64 := base64.StdEncoding.EncodeToString(buf.Bytes())
	return "data:image/png;base64," + b64, b64
}

func makeSyntheticJPEGBytes(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 99, G: 88, B: 77, A: 255})
	var buf bytes.Buffer
	require.NoError(t, jpeg.Encode(&buf, img, nil))
	return buf.Bytes()
}

func TestEmailLayeredRecognitionAndDashboardDenoise(t *testing.T) {
	opts := Options{
		Categories:        []string{CategoryEmail},
		ReplaceCategories: []string{CategoryEmail},
		HMACKey:           []byte("unit-test-hmac-key"),
	}

	t.Run("complete valid ICANN emails and long gTLDs preserved", func(t *testing.T) {
		for _, sample := range []string{
			"alice@example-partner.com",
			"USER@CORP.COM",
			"dev@sub.github.io",
			"r@va.gg",
			"contact@team.company",
			"info@dept.berlin",
			"ops@group.network",
			"alice@studio.ai",
			"bob@acme.ai",
			"carol@example-corp.com",
		} {
			masked, rep := MaskText("contact "+sample+" done", opts)
			assert.Equal(t, 1, rep.Hits[CategoryEmail], sample)
			assert.Equal(t, 0, rep.AmbiguousEmailCount, sample)
			assert.NotContains(t, masked, sample, sample)
			assert.Contains(t, masked, "[EMAIL_", sample)
			assert.True(t, IsValidIndexedMatchItem(CategoryEmail, sample, false), sample)
		}
	})

	t.Run("controlled 6-suffix CamelCase split preserves trailing text", func(t *testing.T) {
		cases := []struct {
			input string
			email string
			tail  string
		}{
			{"alice@mail.acme-partner.comHometown", "alice@mail.acme-partner.com", "Hometown"},
			{"bob@corp.cnAddress", "bob@corp.cn", "Address"},
			{"carol@site.orgPhone", "carol@site.org", "Phone"},
			{"dave@uni.eduDept", "dave@uni.edu", "Dept"},
			{"erin@portal.netOffice", "erin@portal.net", "Office"},
			{"frank@agency.govBranch", "frank@agency.gov", "Branch"},
		}
		for _, tc := range cases {
			masked, rep := MaskText(tc.input, opts)
			assert.Equal(t, 1, rep.Hits[CategoryEmail], tc.input)
			assert.Equal(t, 0, rep.AmbiguousEmailCount, tc.input)
			assert.NotContains(t, masked, tc.email, tc.input)
			assert.True(t, strings.HasSuffix(masked, tc.tail), "expected %q to preserve suffix %q", masked, tc.tail)
		}
	})

	t.Run("code system and non-ICANN false positives ignored", func(t *testing.T) {
		for _, sample := range []string{
			"system@0000aaaa1111bbbb.journal",
			"sample@123.da",
			"x@obj.toString",
			"x@cfg.isValid",
			"@pytest.mark.parametrize",
			"user@app.py",
			"ssh ops@host.internal",
			"git@github.com:org/repo.git",
			"user@com.cn",
			"user@host.config",
			"user@host.component",
		} {
			masked, rep := MaskText(sample, opts)
			assert.Equal(t, 0, rep.Hits[CategoryEmail], sample)
			assert.Equal(t, 0, rep.AmbiguousEmailCount, sample)
			assert.Equal(t, sample, masked, sample)
		}
	})

	t.Run("dashboard-only denoise does not weaken outbound masking", func(t *testing.T) {
		for _, sample := range []string{
			"a@b.ba",
			"bot01@im.bot",
			"123+dev@users.noreply.gitee.com",
			"cursoragent@cursor.com",
		} {
			masked, rep := MaskText("from "+sample+" end", opts)
			assert.Equal(t, 1, rep.Hits[CategoryEmail], "outbound must still mask %s", sample)
			assert.NotContains(t, masked, sample, "outbound must replace %s", sample)
			assert.False(t, IsValidIndexedMatchItem(CategoryEmail, sample, false), "dashboard must denoise %s", sample)
		}
		// Valid .ba address that is NOT a 1@1.2 shortcode must remain indexed.
		assert.True(t, IsValidIndexedMatchItem(CategoryEmail, "alice@corp.ba", false))
	})

	t.Run("high-confidence ambiguous glued emails detected with zero plaintext", func(t *testing.T) {
		for _, sample := range []string{
			"alice@mail.qq.comhometown",
			"bob@studio.aiPhone",
			"carol@qq.com123",
			"dave@team.ioPhone",
		} {
			masked, rep := MaskText("send "+sample+" now", opts)
			assert.GreaterOrEqual(t, rep.AmbiguousEmailCount, 1, sample)
			assert.Equal(t, InspectionStatusRejectedAmbiguous, rep.InspectionStatus, sample)
			assert.Empty(t, rep.Items, "ambiguous hit must not record plaintext preview")
			assert.Equal(t, "send "+sample+" now", masked, "ambiguous hit must not silently mangle text")
		}
	})
}

func TestRasterImageProofAndFinalOutboundVerification(t *testing.T) {
	pngDataURL, pngB64 := makeSyntheticPNGDataURL(t)
	jpegB64 := base64.StdEncoding.EncodeToString(makeSyntheticJPEGBytes(t))
	svgDataURL := "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(`<svg><text>alice@corp.com</text></svg>`))
	fakePNGTextURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte("alice@corp.com plaintext"))
	fakePNGWithJPEGURL := "data:image/png;base64," + jpegB64

	opts := Options{
		Categories:        DefaultReplaceCategories(),
		ReplaceCategories: DefaultReplaceCategories(),
		HMACKey:           []byte("unit-test-final-key"),
	}

	t.Run("valid raster images pass with text masked across OpenAI Chat, Responses, and Claude", func(t *testing.T) {
		chatRaw := []byte(`{"model":"gpt-6","messages":[{"role":"user","content":[{"type":"text","text":"contact alice@acme-partner.com"},{"type":"image_url","image_url":{"url":"` + pngDataURL + `","detail":"auto"}}]}]}`)
		patched, rep := RewriteRequestJSON(chatRaw, ProtocolOpenAIChat, opts)
		assert.False(t, rep.Partial)
		assert.True(t, rep.HasUnscannedImage)
		assert.Equal(t, InspectionStatusCompleteReplaced, rep.InspectionStatus)
		assert.NotContains(t, string(patched), "alice@acme-partner.com")
		assert.Contains(t, string(patched), pngDataURL)

		sess := NewResponseUnmaskSession("tok:1", rep.Mappings, DefaultVault)
		ver := VerifyFinalOutboundPayload(patched, opts, sess)
		assert.True(t, ver.Verified)
		assert.Equal(t, FinalFailureNone, ver.FailureReason)

		respRaw := []byte(`{"model":"gpt-6","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"owner bob@acme-partner.com"},{"type":"input_image","image_url":"` + pngDataURL + `"}]}]}`)
		patchedResp, repResp := RewriteRequestJSON(respRaw, ProtocolOpenAIResponses, opts)
		assert.False(t, repResp.Partial)
		assert.True(t, repResp.HasUnscannedImage)
		assert.True(t, VerifyFinalOutboundPayload(patchedResp, opts, NewResponseUnmaskSession("tok:1", repResp.Mappings, DefaultVault)).Verified)

		claudeRaw := []byte(`{"model":"claude-4","messages":[{"role":"user","content":[{"type":"text","text":"owner carol@acme-partner.com"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + pngB64 + `"}}]}]}`)
		patchedClaude, repClaude := RewriteRequestJSON(claudeRaw, ProtocolClaudeMessages, opts)
		assert.False(t, repClaude.Partial)
		assert.True(t, repClaude.HasUnscannedImage)
		assert.True(t, VerifyFinalOutboundPayload(patchedClaude, opts, NewResponseUnmaskSession("tok:1", repClaude.Mappings, DefaultVault)).Verified)
	})

	t.Run("spoofed MIME, SVG, file_id, generic-field base64, and non-image attachments fail closed", func(t *testing.T) {
		cases := []struct {
			name     string
			protocol ProtocolFormat
			raw      string
		}{
			{"PNG MIME with plaintext", ProtocolOpenAIChat, `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + fakePNGTextURL + `"}}]}]}`},
			{"PNG MIME with JPEG bytes", ProtocolOpenAIChat, `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + fakePNGWithJPEGURL + `"}}]}]}`},
			{"SVG data URL", ProtocolOpenAIChat, `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + svgDataURL + `"}}]}]}`},
			{"Responses opaque file_id", ProtocolOpenAIResponses, `{"input":[{"type":"input_image","file_id":"file_abc123"}]}`},
			{"Responses input_file", ProtocolOpenAIResponses, `{"input":[{"type":"input_file","file_data":"` + pngDataURL + `"}]}`},
			{"Chat input_audio", ProtocolOpenAIChat, `{"messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"AAAA","format":"wav"}}]}]}`},
			{"Claude PDF document", ProtocolClaudeMessages, `{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQ="}}]}]}`},
			{"generic field data URL bypass", ProtocolOpenAIResponses, `{"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"` + pngDataURL + `"}]}]}`},
		}
		for _, tc := range cases {
			_, rep := RewriteRequestJSON([]byte(tc.raw), tc.protocol, opts)
			assert.True(t, rep.Partial, tc.name)
			assert.Equal(t, InspectionStatusIncomplete, rep.InspectionStatus, tc.name)
			ver := VerifyFinalOutboundPayload([]byte(tc.raw), opts, nil)
			assert.False(t, ver.Verified, tc.name)
			assert.Equal(t, FinalFailureIncomplete, ver.FailureReason, tc.name)
		}
	})

	t.Run("extra text field inside image block and http image URL are scanned", func(t *testing.T) {
		raw := []byte(`{"messages":[{"role":"user","content":[{"type":"image_url","extra_note":"secret alice@acme-partner.com","image_url":{"url":"https://media.acme.test/a.png?u=bob@acme-partner.com"}}]}]}`)
		patched, rep := RewriteRequestJSON(raw, ProtocolOpenAIChat, opts)
		assert.Equal(t, 2, rep.Replaced)
		assert.NotContains(t, string(patched), "alice@acme-partner.com")
		assert.NotContains(t, string(patched), "bob@acme-partner.com")
		require.Len(t, rep.ExternalImageURLs, 1)
		assert.Equal(t, "https://media.acme.test/a.png?u=bob@acme-partner.com", rep.ExternalImageURLs[0])
	})

	t.Run("final outbound verification catches zero-replace injection and missing email category", func(t *testing.T) {
		// Unmasked email present in converted/injected payload even when session is nil (Replaced == 0).
		injected := []byte(`{"model":"gpt-6","custom_injected":"leak alice@acme-partner.com"}`)
		ver := VerifyFinalOutboundPayload(injected, opts, nil)
		assert.False(t, ver.Verified)
		assert.Equal(t, FinalFailureUnhandledMatch, ver.FailureReason)

		// Missing CategoryEmail in replace options must fail closed even on clean text.
		noEmailOpts := Options{
			Categories:        []string{CategoryPhone},
			ReplaceCategories: []string{CategoryPhone},
		}
		verNoEmail := VerifyFinalOutboundPayload([]byte(`{"model":"gpt-6","input":"hello"}`), noEmailOpts, nil)
		assert.False(t, verNoEmail.Verified)
		assert.Equal(t, FinalFailureMissingEmailCategory, verNoEmail.FailureReason)
	})
}

func makeISOBMFFBox(boxType string, payload []byte) []byte {
	out := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(out)))
	copy(out[4:8], boxType)
	copy(out[8:], payload)
	return out
}

func TestFinalOutboundScanNarrowingAndISOBMFFValidation(t *testing.T) {
	opts := Options{
		Categories:        DefaultReplaceCategories(),
		ReplaceCategories: DefaultReplaceCategories(),
		HMACKey:           []byte("unit-test-narrow-key"),
	}
	validSig := "EqoBCkYIARgCKkBzaWduZWR0aGlua2luZ3NpZ25hdHVyZTAxMjM0NTY3ODlhYmNkZWZnaA=="

	t.Run("zero-hit empty session still passes clean payload and blocks injected text", func(t *testing.T) {
		emptySess := NewResponseUnmaskSession("tok:zero", nil, DefaultVault)
		require.False(t, emptySess.HasMappings())

		clean := []byte(`{"model":"gpt-6","messages":[{"role":"user","content":"summarize quarterly architecture notes"}]}`)
		verClean := VerifyFinalOutboundPayload(clean, opts, emptySess)
		assert.True(t, verClean.Verified)
		assert.Equal(t, FinalFailureNone, verClean.FailureReason)

		injected := []byte(`{"model":"gpt-6","messages":[{"role":"user","content":"summarize quarterly architecture notes"}],"extra":"synth.inject@acme-partner.com"}`)
		verInjected := VerifyFinalOutboundPayload(injected, opts, emptySess)
		assert.False(t, verInjected.Verified)
		assert.Equal(t, FinalFailureUnhandledMatch, verInjected.FailureReason)
	})

	t.Run("signed thinking/reasoning/redacted_thinking vs unverified plaintext, sibling fields, and non-protocol containers", func(t *testing.T) {
		// Genuine signed thinking block with clean/masked text passes and remains byte-identical.
		cleanThinking := []byte(`{"model":"claude-4","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"internal reasoning mentioning masked placeholder {{DM_EMAIL_1}}","signature":"` + validSig + `"}]}]}`)
		assert.True(t, VerifyFinalOutboundPayload(cleanThinking, opts, nil).Verified, "clean signed thinking block should pass byte-for-byte")

		// Unverified thinking block containing readable sensitive text MUST be blocked even with a base64-shaped signature!
		forgedSignedThinking := []byte(`{"model":"claude-4","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"internal thought mentioning synth.hidden@acme-partner.com","signature":"` + validSig + `"}]}]}`)
		verForged := VerifyFinalOutboundPayload(forgedSignedThinking, opts, nil)
		assert.False(t, verForged.Verified, "signature shape must NOT exempt readable sensitive thinking text")
		assert.Equal(t, FinalFailureUnhandledMatch, verForged.FailureReason)

		unsignedThinking := []byte(`{"model":"claude-4","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"unverified synth.unsigned@acme-partner.com"}]}]}`)
		verUnsigned := VerifyFinalOutboundPayload(unsignedThinking, opts, nil)
		assert.False(t, verUnsigned.Verified)
		assert.Equal(t, FinalFailureUnhandledMatch, verUnsigned.FailureReason)

		siblingThinking := []byte(`{"model":"claude-4","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"signed ok","signature":"` + validSig + `","extra_note":"synth.sibling@acme-partner.com"}]}]}`)
		verSibling := VerifyFinalOutboundPayload(siblingThinking, opts, nil)
		assert.False(t, verSibling.Verified, "extra sibling field inside signed thinking block MUST be scanned")
		assert.Equal(t, FinalFailureUnhandledMatch, verSibling.FailureReason)

		validReasoning := []byte(`{"model":"gpt-6","input":[{"type":"reasoning","encrypted_content":"` + validSig + `","summary":[{"type":"summary_text","text":"safe summary"}]}]}`)
		assert.True(t, VerifyFinalOutboundPayload(validReasoning, opts, nil).Verified)

		// Base64-smuggled sensitive plaintext inside encrypted_content / redacted_thinking.data MUST be blocked.
		smuggledB64 := base64.StdEncoding.EncodeToString([]byte("secret synth.smuggled@acme-partner.com payload"))
		smuggledReasoning := []byte(`{"model":"gpt-6","input":[{"type":"reasoning","encrypted_content":"` + smuggledB64 + `","summary":[{"type":"summary_text","text":"safe"}]}]}`)
		assert.False(t, VerifyFinalOutboundPayload(smuggledReasoning, opts, nil).Verified)

		reasoningSibling := []byte(`{"model":"gpt-6","input":[{"type":"reasoning","encrypted_content":"` + validSig + `","summary":[{"type":"summary_text","text":"safe"}],"injected_field":"synth.reason@acme-partner.com"}]}`)
		assert.False(t, VerifyFinalOutboundPayload(reasoningSibling, opts, nil).Verified)

		validRedacted := []byte(`{"model":"claude-4","messages":[{"role":"assistant","content":[{"type":"redacted_thinking","data":"` + validSig + `"}]}]}`)
		assert.True(t, VerifyFinalOutboundPayload(validRedacted, opts, nil).Verified)

		smuggledRedacted := []byte(`{"model":"claude-4","messages":[{"role":"assistant","content":[{"type":"redacted_thinking","data":"` + smuggledB64 + `"}]}]}`)
		assert.False(t, VerifyFinalOutboundPayload(smuggledRedacted, opts, nil).Verified)

		redactedSibling := []byte(`{"model":"claude-4","messages":[{"role":"assistant","content":[{"type":"redacted_thinking","data":"` + validSig + `","note":"synth.redacted@acme-partner.com"}]}]}`)
		assert.False(t, VerifyFinalOutboundPayload(redactedSibling, opts, nil).Verified)

		// Duplicate JSON keys inside exempted protocol blocks MUST fail closed (never skip unverified duplicate member).
		dupSigThinking := []byte(`{"model":"claude-4","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"clean thought","signature":"synth.dupsig@acme-partner.com","signature":"` + validSig + `"}]}]}`)
		assert.False(t, VerifyFinalOutboundPayload(dupSigThinking, opts, nil).Verified, "duplicate signature key must be rejected")

		dupRedacted := []byte(`{"model":"claude-4","messages":[{"role":"assistant","content":[{"type":"redacted_thinking","data":"synth.dupdata@acme-partner.com","data":"` + validSig + `"}]}]}`)
		assert.False(t, VerifyFinalOutboundPayload(dupRedacted, opts, nil).Verified, "duplicate redacted_thinking data key must be rejected")

		dupReasoning := []byte(`{"model":"gpt-6","input":[{"type":"reasoning","encrypted_content":"synth.dupenc@acme-partner.com","encrypted_content":"` + validSig + `"}]}`)
		assert.False(t, VerifyFinalOutboundPayload(dupReasoning, opts, nil).Verified, "duplicate encrypted_content key must be rejected")

		// Ordinary metadata fields named type/role/status MUST be scanned (including dictionary words!).
		dictOpts := opts
		dictOpts.Categories = append(slices.Clone(opts.Categories), CategoryDictionary)
		dictOpts.ReplaceCategories = append(slices.Clone(opts.ReplaceCategories), CategoryDictionary)
		dictOpts.CompiledDictionary = CompileDictionaryMatcher([]string{"SecretProjectAlpha"})
		for _, tc := range []struct {
			name string
			body string
		}{
			{"dictionary word in metadata.status", `{"model":"gpt-6","metadata":{"status":"SecretProjectAlpha"}}`},
			{"dictionary word in metadata.role", `{"model":"gpt-6","metadata":{"role":"SecretProjectAlpha"}}`},
			{"dictionary word in metadata.type", `{"model":"gpt-6","metadata":{"type":"SecretProjectAlpha"}}`},
		} {
			ver := VerifyFinalOutboundPayload([]byte(tc.body), dictOpts, nil)
			assert.False(t, ver.Verified, tc.name)
			assert.Equal(t, FinalFailureUnhandledMatch, ver.FailureReason, tc.name)
		}

		// Same-named ordinary fields and non-protocol containers named "content"/"input"
		// MUST NOT receive protocol block exemptions.
		for _, tc := range []struct {
			name string
			body string
		}{
			{"ordinary signature field", `{"model":"gpt-6","metadata":{"signature":"synth.sig@acme-partner.com"}}`},
			{"ordinary status field", `{"model":"gpt-6","metadata":{"status":"synth.status@acme-partner.com"}}`},
			{"ordinary id field", `{"model":"gpt-6","metadata":{"id":"synth.id@acme-partner.com"}}`},
			{"ordinary call_id field", `{"model":"gpt-6","metadata":{"call_id":"synth.call@acme-partner.com"}}`},
			{"ordinary encrypted_content field", `{"model":"gpt-6","metadata":{"encrypted_content":"synth.enc@acme-partner.com"}}`},
			{"fake thinking outside content", `{"model":"gpt-6","metadata":{"type":"thinking","thinking":"synth.meta@acme-partner.com","signature":"` + validSig + `"}}`},
			{"same-named nested content container outside messages", `{"model":"claude-4","metadata":{"content":[{"type":"thinking","thinking":"synth.nested@acme-partner.com","signature":"` + validSig + `"}]}}`},
			{"same-named nested input container outside root input", `{"model":"gpt-6","metadata":{"input":[{"type":"reasoning","encrypted_content":"synth.nestedenc@acme-partner.com"}]}}`},
			{"fake thinking in tool arguments", `{"model":"gpt-6","messages":[{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"f","arguments":"{\"type\":\"thinking\",\"thinking\":\"synth.arg@acme-partner.com\",\"signature\":\"` + validSig + `\"}"}}]}]}`},
		} {
			ver := VerifyFinalOutboundPayload([]byte(tc.body), opts, nil)
			assert.False(t, ver.Verified, tc.name)
			assert.Equal(t, FinalFailureUnhandledMatch, ver.FailureReason, tc.name)
		}
	})

	t.Run("Gemini fileData.fileUri rejected, Gemini inlineData verified, and InlineVerifiedExternalImages enforces pre-alloc budget", func(t *testing.T) {
		var realPNGBuf bytes.Buffer
		img := image.NewRGBA(image.Rect(0, 0, 2, 2))
		img.Set(0, 0, color.RGBA{R: 12, G: 34, B: 56, A: 255})
		require.NoError(t, png.Encode(&realPNGBuf, img))
		realPNGB64 := base64.StdEncoding.EncodeToString(realPNGBuf.Bytes())

		// Converted Gemini fileData.fileUri -> MUST fail closed (Incomplete / 422)!
		gemFileURI := []byte(`{"contents":[{"role":"user","parts":[{"fileData":{"mimeType":"image/png","fileUri":"https://cdn.acme-partner.com/pic.png"}}]}]}`)
		verGemURI := VerifyFinalOutboundPayload(gemFileURI, opts, nil)
		assert.False(t, verGemURI.Verified, "Gemini fileData.fileUri must be blocked in protected final check")
		assert.Equal(t, FinalFailureIncomplete, verGemURI.FailureReason)

		// Converted Gemini gs:// fileUri -> MUST fail closed!
		gemGS := []byte(`{"contents":[{"role":"user","parts":[{"fileData":{"mimeType":"image/png","fileUri":"gs://bucket/pic.png"}}]}]}`)
		assert.False(t, VerifyFinalOutboundPayload(gemGS, opts, nil).Verified)

		// Converted Gemini inlineData with real PNG -> passes!
		gemInlineOK := []byte(`{"contents":[{"role":"user","parts":[{"inlineData":{"mimeType":"image/png","data":"` + realPNGB64 + `"}}]}]}`)
		verGemOK := VerifyFinalOutboundPayload(gemInlineOK, opts, nil)
		assert.True(t, verGemOK.Verified, "verified Gemini inlineData PNG must pass")
		assert.True(t, verGemOK.Report.HasUnscannedImage)

		// Converted Gemini inlineData with fake bytes -> rejected!
		gemInlineBad := []byte(`{"contents":[{"role":"user","parts":[{"inlineData":{"mimeType":"image/png","data":"` + base64.StdEncoding.EncodeToString([]byte("not a png")) + `"}}]}]}`)
		assert.False(t, VerifyFinalOutboundPayload(gemInlineBad, opts, nil).Verified)

		// Multi-image InlineVerifiedExternalImages exceeding maxBytes -> stops before allocating oversized output!
		bigB64 := strings.Repeat("AAAA", 64) // 256 bytes per image
		multiRaw := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://img.example/1.png"}},{"type":"image_url","image_url":{"url":"https://img.example/2.png"}},{"type":"image_url","image_url":{"url":"https://img.example/3.png"}}]}]}`)
		verifiedImgs := map[string]VerifiedInlineImage{
			"https://img.example/1.png": {MIME: "image/png", Base64: bigB64},
			"https://img.example/2.png": {MIME: "image/png", Base64: bigB64},
			"https://img.example/3.png": {MIME: "image/png", Base64: bigB64},
		}
		outBudget, changedBudget, tooLargeBudget := InlineVerifiedExternalImages(multiRaw, ProtocolOpenAIChat, verifiedImgs, 512)
		assert.True(t, tooLargeBudget, "combined multi-image inline size exceeding budget must return tooLarge=true")
		assert.False(t, changedBudget)
		assert.Equal(t, multiRaw, outBudget, "oversized inline request must return raw without constructing oversized output")
	})

	t.Run("real decodable raster accepted; header-only corrupt PNG and container-only BMFF rejected", func(t *testing.T) {
		var realPNGBuf bytes.Buffer
		img := image.NewRGBA(image.Rect(0, 0, 2, 2))
		img.Set(0, 0, color.RGBA{R: 12, G: 34, B: 56, A: 255})
		require.NoError(t, png.Encode(&realPNGBuf, img))
		realPNG := realPNGBuf.Bytes()

		detected, ok := VerifyRasterImageBytes("image/png", realPNG)
		assert.True(t, ok, "genuine decodable PNG must pass")
		assert.Equal(t, "image/png", detected)

		// Corrupt/truncated PNG (valid PNG signature + IHDR so DecodeConfig passes,
		// but truncated IDAT so real image.Decode fails) MUST be rejected.
		headerOnlyPNG := append([]byte(nil), realPNG[:33]...)
		_, ok = VerifyRasterImageBytes("image/png", headerOnlyPNG)
		assert.False(t, ok, "header-only truncated PNG must be rejected by real decode")

		// ISO BMFF container-metadata-only AVIF (ftyp + meta(hdlr=pict + ispe) + arbitrary mdat)
		// has no bitstream image decoder and MUST fail closed (422) rather than passing on metadata alone.
		ftypAVIF := makeISOBMFFBox("ftyp", append([]byte("avif\x00\x00\x00\x00"), []byte("mif1")...))
		pictHdlr := makeISOBMFFBox("hdlr", append(make([]byte, 8), []byte("pict")...))
		ispePayload := make([]byte, 12)
		binary.BigEndian.PutUint32(ispePayload[4:8], 16)
		binary.BigEndian.PutUint32(ispePayload[8:12], 16)
		ispe := makeISOBMFFBox("ispe", ispePayload)
		ipco := makeISOBMFFBox("ipco", ispe)
		iprp := makeISOBMFFBox("iprp", ipco)
		metaContent := append(make([]byte, 4), pictHdlr...)
		metaContent = append(metaContent, iprp...)
		validMeta := makeISOBMFFBox("meta", metaContent)
		mdat := makeISOBMFFBox("mdat", []byte("corrupt non-av1 bytes"))
		containerOnlyAVIF := append(append(append([]byte(nil), ftypAVIF...), validMeta...), mdat...)

		_, ok = VerifyRasterImageBytes("image/avif", containerOnlyAVIF)
		assert.False(t, ok, "BMFF container metadata without bitstream decoding must fail closed")
	})

	t.Run("R4-#2 Responses image non-enum text scanned & Gemini dual mimeType/mime_type ambiguity rejected", func(t *testing.T) {
		var realPNGBuf bytes.Buffer
		img := image.NewRGBA(image.Rect(0, 0, 2, 2))
		img.Set(0, 0, color.RGBA{R: 12, G: 34, B: 56, A: 255})
		require.NoError(t, png.Encode(&realPNGBuf, img))
		pngB64 := base64.StdEncoding.EncodeToString(realPNGBuf.Bytes())

		dictOpts := Options{
			Categories:         append(Categories(), CategoryDictionary),
			ReplaceCategories:  append(DefaultReplaceCategories(), CategoryDictionary),
			HMACKey:            []byte("r4-p2-image-verify-hmac-key-32b!"),
			CompiledDictionary: CompileDictionaryMatcher([]string{"SecretProjectAlpha"}),
		}

		// 1. Valid Responses input_image with exact protocol enums passes both rewrite and final verify.
		validRespImg := []byte(`{"model":"gpt-4o","input":[{"type":"message","role":"user","status":"completed","content":[{"type":"input_image","image_url":"data:image/png;base64,` + pngB64 + `","detail":"high"}]}]}`)
		rwValid, repValid := RewriteRequestJSON(validRespImg, ProtocolOpenAIResponses, dictOpts)
		assert.Equal(t, InspectionStatusCompleteClean, repValid.InspectionStatus)
		verValid := VerifyFinalOutboundPayload(rwValid, dictOpts, nil)
		assert.True(t, verValid.Verified, "valid Responses input_image must pass final verify")

		// 2. Non-enum dictionary word in Responses image object status/role MUST be scanned & masked (and blocked if unmasked at final verify).
		dictInRespImg := []byte(`{"model":"gpt-4o","input":[{"type":"input_image","status":"SecretProjectAlpha","role":"SecretProjectAlpha","image_url":"data:image/png;base64,` + pngB64 + `","detail":"high"}]}`)
		rwDict, repDict := RewriteRequestJSON(dictInRespImg, ProtocolOpenAIResponses, dictOpts)
		assert.Equal(t, InspectionStatusCompleteReplaced, repDict.InspectionStatus)
		assert.NotContains(t, string(rwDict), "SecretProjectAlpha", "non-enum status/role inside Responses image object must be masked")
		verUnmasked := VerifyFinalOutboundPayload(dictInRespImg, dictOpts, nil)
		assert.False(t, verUnmasked.Verified, "unmasked dictionary hit in Responses image status/role must fail final verify")

		// 3. Valid Gemini inlineData (single mimeType) passes; dual mimeType + mime_type ambiguity MUST fail closed!
		validGem := []byte(`{"contents":[{"role":"user","parts":[{"inlineData":{"mimeType":"image/png","data":"` + pngB64 + `"}}]}]}`)
		verGemOK := VerifyFinalOutboundPayload(validGem, dictOpts, nil)
		assert.True(t, verGemOK.Verified, "valid Gemini inlineData must pass")

		ambigGem := []byte(`{"contents":[{"role":"user","parts":[{"inlineData":{"mimeType":"image/png","mime_type":"image/png","data":"` + pngB64 + `"}}]}]}`)
		verGemAmbig := VerifyFinalOutboundPayload(ambigGem, dictOpts, nil)
		assert.False(t, verGemAmbig.Verified, "Gemini inlineData with both mimeType and mime_type must be rejected")
		assert.Equal(t, FinalFailureIncomplete, verGemAmbig.FailureReason)
	})

	t.Run("Real Codex & Chat shapes: >16KB encrypted_content, output[] input_image, Chat reasoning, UnlimitedBodyBytes", func(t *testing.T) {
		var realPNGBuf bytes.Buffer
		img := image.NewRGBA(image.Rect(0, 0, 2, 2))
		img.Set(0, 0, color.RGBA{R: 7, G: 88, B: 99, A: 255})
		require.NoError(t, png.Encode(&realPNGBuf, img))
		pngB64 := base64.StdEncoding.EncodeToString(realPNGBuf.Bytes())

		// Deterministic pseudo-random opaque bytes (~36 KB raw -> ~48 KB URL-safe base64, well above old 16 KB cap).
		rawCipher := make([]byte, 36*1024)
		for i := range rawCipher {
			rawCipher[i] = byte((i*73 + 19) & 0xff)
		}
		largeEnc := "gAAAAABr" + base64.URLEncoding.EncodeToString(rawCipher)
		require.Greater(t, len(largeEnc), 48000)

		assert.Equal(t, UnlimitedBodyBytes, ResolveReplaceMaxBodyBytes(0))
		assert.Equal(t, UnlimitedBodyBytes, ResolveReplaceMaxBodyBytes(DefaultMaxBodyBytes))
		assert.Equal(t, 32<<20, ResolveReplaceMaxBodyBytes(32<<20))

		dictOpts := Options{
			Categories:         append(Categories(), CategoryDictionary),
			ReplaceCategories:  append(DefaultReplaceCategories(), CategoryDictionary),
			MaxBodyBytes:       ResolveReplaceMaxBodyBytes(0),
			HMACKey:            []byte("codex-real-shapes-hmac-key-32b!!"),
			CompiledDictionary: CompileDictionaryMatcher([]string{"星辰科技", "云帆科技"}),
		}

		// 1. Responses payload with >16KB encrypted_content + reasoning_text +
		// compaction item + function_call_output.output[] input_image.
		codexPayload := []byte(`{"model":"gpt-5.6-sol","input":[` +
			`{"type":"compaction","id":"cmp_1","encrypted_content":"` + largeEnc + `"},` +
			`{"type":"reasoning","id":"rs_1","summary":[],"content":[{"type":"reasoning_text","text":"checked status"}],"encrypted_content":"` + largeEnc + `"},` +
			`{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":"来自星辰科技的截图"},{"type":"input_image","image_url":"data:image/png;base64,` + pngB64 + `","detail":"original"}]}` +
			`]}`)
		rwCodex, repCodex := RewriteRequestJSON(codexPayload, ProtocolOpenAIResponses, dictOpts)
		assert.Equal(t, InspectionStatusCompleteReplaced, repCodex.InspectionStatus)
		assert.False(t, repCodex.Partial, "output[] input_image must not mark partial")
		assert.True(t, repCodex.HasUnscannedImage)
		assert.NotContains(t, string(rwCodex), "星辰科技")
		assert.Contains(t, string(rwCodex), largeEnc, "encrypted_content must stay byte-identical")
		sessCodex := NewResponseUnmaskSessionWithCategories("t-codex", repCodex.Mappings, repCodex.MappingCategories, nil)
		verCodex := VerifyFinalOutboundPayload(rwCodex, dictOpts, sessCodex)
		assert.True(t, verCodex.Verified, "real Codex payload (>16KB encrypted_content + output[] input_image) must pass final verify: reason=%s", verCodex.FailureReason)

		// 2. OpenAI Chat payload with sensitive data in content, reasoning/reasoning_content,
		// and custom client-attached message fields such as argumentsDisplayText.
		chatPayload := []byte(`{"model":"deepseek-v4","user":"owner.chat@acme-partner.com","messages":[` +
			`{"role":"user","content":"联系星辰科技 13912345678","argumentsDisplayText":"ops.alert@acme-partner.com"},` +
			`{"role":"assistant","reasoning":"思考星辰科技 13912345678","reasoning_content":"复核云帆科技 13912345678","content":"好的，已记录星辰科技"}` +
			`]}`)
		rwChat, repChat := RewriteRequestJSON(chatPayload, ProtocolOpenAIChat, dictOpts)
		assert.Equal(t, InspectionStatusCompleteReplaced, repChat.InspectionStatus)
		assert.NotContains(t, string(rwChat), "星辰科技")
		assert.NotContains(t, string(rwChat), "云帆科技")
		assert.NotContains(t, string(rwChat), "13912345678")
		assert.NotContains(t, string(rwChat), "ops.alert@acme-partner.com")
		assert.NotContains(t, string(rwChat), "owner.chat@acme-partner.com")
		sessChat := NewResponseUnmaskSessionWithCategories("t-chat", repChat.Mappings, repChat.MappingCategories, nil)
		verChat := VerifyFinalOutboundPayload(rwChat, dictOpts, sessChat)
		assert.True(t, verChat.Verified, "Chat payload with reasoning and custom fields must pass final verify: reason=%s residual=%d", verChat.FailureReason, verChat.ResidualCount)

		// 3. Contextual-slot short/plain-word DSN passwords must not trigger false
		// session_residual against unrelated SQL/prose, while unmasked DSN slots
		// and high-entropy secrets still fail closed.
		shortDSNPayload := []byte(`{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"postgres://salesadmin:dev@db.corp.cn:5432/crm\nSELECT dev FROM salesadmin.orders;"}]}`)
		rwDSN, repDSN := RewriteRequestJSON(shortDSNPayload, ProtocolOpenAIChat, dictOpts)
		assert.Equal(t, 1, repDSN.Replaced)
		assert.Contains(t, string(rwDSN), "SELECT dev FROM salesadmin.orders;")
		sessDSN := NewResponseUnmaskSessionWithCategories("t-dsn", repDSN.Mappings, repDSN.MappingCategories, nil)
		verDSN := VerifyFinalOutboundPayload(rwDSN, dictOpts, sessDSN)
		assert.True(t, verDSN.Verified, "short contextual DSN password must not cause false session_residual: reason=%s residual=%d", verDSN.FailureReason, verDSN.ResidualCount)
		verUnmaskedDSN := VerifyFinalOutboundPayload(shortDSNPayload, dictOpts, nil)
		assert.False(t, verUnmaskedDSN.Verified, "unmasked short DSN password must still fail final verify")
		assert.Equal(t, FinalFailureUnhandledMatch, verUnmaskedDSN.FailureReason)

		// 4. Claude unsigned thinking block with empty signature (e.g. non-Anthropic
		// thinking models) is scanned normally in Pass 1 and accepted in Pass 2.
		claudeEmptySig := []byte(`{"model":"kimi-k2.6","max_tokens":1024,"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"检查联系人 kimi.owner@acme-partner.com","signature":""},{"type":"text","text":"已完成"}]}]}`)
		rwClaudeEmpty, repClaudeEmpty := RewriteRequestJSON(claudeEmptySig, ProtocolClaudeMessages, dictOpts)
		assert.Equal(t, InspectionStatusCompleteReplaced, repClaudeEmpty.InspectionStatus)
		assert.NotContains(t, string(rwClaudeEmpty), "kimi.owner@acme-partner.com")
		sessClaudeEmpty := NewResponseUnmaskSessionWithCategories("t-kimi", repClaudeEmpty.Mappings, repClaudeEmpty.MappingCategories, nil)
		verClaudeEmpty := VerifyFinalOutboundPayload(rwClaudeEmpty, dictOpts, sessClaudeEmpty)
		assert.True(t, verClaudeEmpty.Verified, "unsigned thinking block with empty signature must pass final verify: reason=%s", verClaudeEmpty.FailureReason)

		// 5. Genuine binary ciphertext containing an accidental binary-surrounded
		// "a@b.io" byte sequence must pass, while binary-padded smuggled readable
		// plaintext (>= 24 printable bytes) must still fail closed.
		binaryWithCoincidentalEmail := append([]byte{0x80, 0x00, 0xff, 0xfe, 0x9f, 0xd3}, []byte("a@b.io")...)
		binaryWithCoincidentalEmail = append(binaryWithCoincidentalEmail, 0x01, 0x88, 0xee, 0x7f, 0x04, 0xc2)
		encCoincidental := base64.URLEncoding.EncodeToString(binaryWithCoincidentalEmail)
		verCoincidental := VerifyFinalOutboundPayload([]byte(`{"model":"gpt-5.6-sol","input":[{"type":"reasoning","encrypted_content":"`+encCoincidental+`"}]}`), dictOpts, nil)
		assert.True(t, verCoincidental.Verified, "random binary ciphertext with coincidental 6-byte email must pass: reason=%s", verCoincidental.FailureReason)

		binaryPaddedSmuggle := append([]byte{0x00, 0xff, 0xfe}, []byte("secret synth.smuggled@acme-partner.com payload")...)
		binaryPaddedSmuggle = append(binaryPaddedSmuggle, 0xff, 0xfe)
		encPaddedSmuggle := base64.URLEncoding.EncodeToString(binaryPaddedSmuggle)
		verPaddedSmuggle := VerifyFinalOutboundPayload([]byte(`{"model":"gpt-5.6-sol","input":[{"type":"reasoning","encrypted_content":"`+encPaddedSmuggle+`"}]}`), dictOpts, nil)
		assert.False(t, verPaddedSmuggle.Verified, "binary-padded readable sensitive plaintext inside encrypted_content must fail closed")
		assert.Equal(t, FinalFailureIncomplete, verPaddedSmuggle.FailureReason)

		// 6. Private IP sentence-ending period is masked; OID/list-prefix IP and
		// ASCII dictionary terms inside paths/packages do not cause false session_residual,
		// while genuine JSON-escaped leaks (\ncontoso\n) are still caught.
		allCatsOpts := Options{
			Categories:         Categories(),
			ReplaceCategories:  Categories(),
			MaxBodyBytes:       ResolveReplaceMaxBodyBytes(0),
			HMACKey:            []byte("boundary-regression-hmac-key-32!"),
			CompiledDictionary: CompileDictionaryMatcher([]string{"contoso", "星辰科技"}),
		}
		boundaryPayload := []byte(`{"model":"gpt-5.6-sol","messages":[` +
			`{"role":"user","content":"联系 contoso 网关 192.168.10.20. 代码在 /project/contoso-gateway/src/com.contoso.api\n1.192.168.10.20 中文与 OID 192.168.10.20.5"}` +
			`]}`)
		rwBound, repBound := RewriteRequestJSON(boundaryPayload, ProtocolOpenAIChat, allCatsOpts)
		assert.Equal(t, InspectionStatusCompleteReplaced, repBound.InspectionStatus)
		assert.Contains(t, string(rwBound), "/project/contoso-gateway/src/com.contoso.api")
		assert.Contains(t, string(rwBound), "1.192.168.10.20")
		assert.Contains(t, string(rwBound), "192.168.10.20.5")
		assert.NotContains(t, string(rwBound), "网关 192.168.10.20.")
		sessBound := NewResponseUnmaskSessionWithCategories("t-bound", repBound.Mappings, repBound.MappingCategories, nil)
		verBound := VerifyFinalOutboundPayload(rwBound, allCatsOpts, sessBound)
		assert.True(t, verBound.Verified, "path-protected ASCII dict and OID-prefixed IP must not cause false session_residual: reason=%s residual=%d", verBound.FailureReason, verBound.ResidualCount)

		// Injecting a real JSON-newline-bounded leak of "contoso" must still fail with session_residual!
		leakedDict := append(slices.Clone(rwBound[:len(rwBound)-1]), []byte(`,"extra":"line1\ncontoso\nline2"}`)...)
		verLeakedDict := VerifyFinalOutboundPayload(leakedDict, allCatsOpts, sessBound)
		assert.False(t, verLeakedDict.Verified, "newline-bounded JSON leak of ASCII dict term must fail")
		assert.Equal(t, FinalFailureSessionResidual, verLeakedDict.FailureReason)
	})
}

func BenchmarkInspect2MiB(b *testing.B) {
	chunk := "func handleRelay(ctx context.Context) { url := \"https://api.openai.com/v1/chat\" // 星辰网关检查 v1.10.2 @/components/ui sk-short }\n"
	text := strings.Repeat(chunk, DefaultMaxBodyBytes/len(chunk)+1)[:DefaultMaxBodyBytes]
	dict := CompileDictionary([]string{"星辰", "科技", "星辰科技", "contoso", "projectx"})
	opts := Options{
		Categories:   Categories(),
		MaxBodyBytes: DefaultMaxBodyBytes,
		Dictionary:   dict,
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for range b.N {
		_ = Inspect(text, opts)
	}
}
