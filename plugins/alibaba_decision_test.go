package plugins_test

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The decision plugin is installed by upload, so it lives outside the embedded
// plugins/tasks tree.
const alibabaDecisionSource = "custom/alibaba-decision/plugin.js"

const alibabaDecisionExample = `{"model":"decision-model-preview","state":{"ticket_id":"T-1001","content":"订单支付后超过 24 小时仍未到账，用户无法继续使用核心服务，要求立即处理。"},"questions":{"department":{"type":"choice","instructions":"应该由哪个团队处理？","criteria":{"billing":"支付、退款和账单问题","technical":"产品故障和集成问题"}},"escalate":{"type":"noul","instructions":"是否需要立即通知值班人员？"},"severity":{"type":"score","instructions":"这个问题有多严重？","criteria":["轻微问题，不影响功能","部分功能受影响，但存在替代方案","核心功能不可用，没有替代方案","造成严重业务或安全影响"]}}}`

func loadAlibabaDecisionPlugin(t *testing.T) *jsplugin.LoadedPlugin {
	t.Helper()
	source, err := os.ReadFile(alibabaDecisionSource)
	require.NoError(t, err)
	registry := jsplugin.NewRegistry()
	plugin, err := registry.Register(string(source), jsplugin.Options{})
	require.NoError(t, err)
	binding, found := registry.Generation().LookupDeclaredRoute("POST", "/alibaba-decision/v1/systemone")
	require.True(t, found)
	require.Same(t, plugin, binding.Plugin)
	return plugin
}

func decodeAlibabaDecision(t *testing.T, plugin *jsplugin.LoadedPlugin, body string) (map[string]any, error) {
	t.Helper()
	value, err := plugin.Engine.CallPath(t.Context(), "native", []string{"decodeSystemOne"}, map[string]any{"body": map[string]any{"kind": "json", "value": jsplugin.RawJSON(body)}})
	if err != nil {
		return nil, err
	}
	encoded, err := common.Marshal(value)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, common.Unmarshal(encoded, &decoded))
	return decoded, nil
}

func decisionQuestions(count int, question string) string {
	parts := make([]string, count)
	for i := range count {
		parts[i] = fmt.Sprintf(`"q%d":%s`, i, question)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func decisionChoiceCriteria(count int) string {
	parts := make([]string, count)
	for i := range count {
		parts[i] = fmt.Sprintf(`"o%d":"option %d"`, i, i)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func decisionScoreCriteria(count int) string {
	parts := make([]string, count)
	for i := range count {
		parts[i] = fmt.Sprintf(`"level %d"`, i)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func TestAlibabaDecisionDecodeEnforcesDocumentedLimits(t *testing.T) {
	plugin := loadAlibabaDecisionPlugin(t)
	assert.ElementsMatch(t, []string{"json-order@1", "usage-missing@1"}, plugin.Meta.RequiredCapabilities)

	decoded, err := decodeAlibabaDecision(t, plugin, alibabaDecisionExample)
	require.NoError(t, err)
	assert.Equal(t, "submit", decoded["kind"])
	assert.Equal(t, "decision-model-preview", decoded["model"])
	assert.Equal(t, "systemone", decoded["action"])
	requestBody := decoded["requestBody"].(map[string]any)
	assert.ElementsMatch(t, []string{"model", "state", "questions"}, mapKeys(requestBody))

	request := func(questions string) string {
		return `{"model":"decision-model-preview","state":"text","questions":` + questions + `}`
	}
	noul := `{"type":"noul"}`
	accepted := map[string]string{
		"text state":           `{"model":"decision-model-preview","state":"text","questions":{"q":{"type":"noul"}}}`,
		"array state":          `{"model":"decision-model-preview","state":[1,2],"questions":{"q":{"type":"noul"}}}`,
		"16 questions":         request(decisionQuestions(16, noul)),
		"255 choice options":   request(`{"q":{"type":"choice","criteria":` + decisionChoiceCriteria(255) + `}}`),
		"2 score levels":       request(`{"q":{"type":"score","criteria":` + decisionScoreCriteria(2) + `}}`),
		"255 score levels":     request(`{"q":{"type":"score","criteria":` + decisionScoreCriteria(255) + `}}`),
		"noul true and false":  request(`{"q":{"type":"noul","criteria":{"true":"yes","false":"no"}}}`),
		"channel-mapped alias": `{"model":"my-decision","state":"text","questions":{"q":{"type":"noul"}}}`,
	}
	for name, body := range accepted {
		t.Run("accepts "+name, func(t *testing.T) {
			_, err := decodeAlibabaDecision(t, plugin, body)
			assert.NoError(t, err)
		})
	}

	rejected := []struct {
		name, body, message string
	}{
		{"non-object body", `[]`, "Request body must be a JSON object"},
		{"streaming", `{"model":"decision-model-preview","state":"text","questions":{"q":{"type":"noul"}},"stream":true}`, "Unsupported request field: stream"},
		{"missing model", `{"state":"text","questions":{"q":{"type":"noul"}}}`, "model is required"},
		{"null state", `{"model":"decision-model-preview","state":null,"questions":{"q":{"type":"noul"}}}`, "state must be text, an object, or an array"},
		{"numeric state", `{"model":"decision-model-preview","state":1,"questions":{"q":{"type":"noul"}}}`, "state must be text, an object, or an array"},
		{"no questions", request(`{}`), "questions must be an object with 1 to 16 questions"},
		{"17 questions", request(decisionQuestions(17, noul)), "questions must be an object with 1 to 16 questions"},
		{"unknown type", request(`{"q":{"type":"rank"}}`), "Each question must have type choice, noul, or score"},
		{"unknown question field", request(`{"q":{"type":"noul","weight":2}}`), "Unsupported question field: weight"},
		{"structured instructions", request(`{"q":{"type":"noul","instructions":{"text":"x"}}}`), "Question instructions must be text"},
		{"choice without options", request(`{"q":{"type":"choice","criteria":{}}}`), "Choice criteria must be an object with 1 to 255 options"},
		{"256 choice options", request(`{"q":{"type":"choice","criteria":` + decisionChoiceCriteria(256) + `}}`), "Choice criteria must be an object with 1 to 255 options"},
		{"1 score level", request(`{"q":{"type":"score","criteria":` + decisionScoreCriteria(1) + `}}`), "Score criteria must be an array of 2 to 255 levels"},
		{"256 score levels", request(`{"q":{"type":"score","criteria":` + decisionScoreCriteria(256) + `}}`), "Score criteria must be an array of 2 to 255 levels"},
		{"noul extra criterion", request(`{"q":{"type":"noul","criteria":{"maybe":"x"}}}`), "Noul criteria may only describe true and false"},
		{"noul null criteria", request(`{"q":{"type":"noul","criteria":null}}`), "Noul criteria may only describe true and false"},
	}
	for _, tc := range rejected {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			_, err := decodeAlibabaDecision(t, plugin, tc.body)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.message)
		})
	}
}

func TestAlibabaDecisionTargetsEveryStandardWorkspaceEndpoint(t *testing.T) {
	plugin := loadAlibabaDecisionPlugin(t)
	requestBody := map[string]any{"model": "decision-model-preview", "state": "text", "questions": map[string]any{"q": map[string]any{"type": "noul"}}}
	build := func(baseURL, apiKey, upstreamModel string) (map[string]any, error) {
		value, err := plugin.Engine.Call(t.Context(), "buildSubmitRequest", map[string]any{
			"model": "decision-model-preview", "upstreamModel": upstreamModel, "baseUrl": baseURL, "apiKey": apiKey, "requestBody": requestBody,
		})
		if err != nil {
			return nil, err
		}
		encoded, marshalErr := common.Marshal(value)
		require.NoError(t, marshalErr)
		var descriptor map[string]any
		require.NoError(t, common.Unmarshal(encoded, &descriptor))
		return descriptor, nil
	}

	// https://help.aliyun.com/zh/model-studio/base-url
	origins := []string{
		"https://llm-ws.cn-beijing.maas.aliyuncs.com",
		"https://llm-ws.ap-southeast-1.maas.aliyuncs.com",
		"https://llm-ws.ap-northeast-1.maas.aliyuncs.com",
		"https://llm-ws.eu-central-1.maas.aliyuncs.com",
		"https://llm-ws.us-east-1.maas.aliyuncs.com",
		"https://llm-ws.cn-hongkong.maas.aliyuncs.com",
		"https://trial.cn-beijing.maas.aliyuncs.com",
		"https://trial.ap-southeast-1.maas.aliyuncs.com",
		"https://trial.cn-hongkong.maas.aliyuncs.com",
		"https://dashscope.aliyuncs.com",
		"https://dashscope-intl.aliyuncs.com",
		"https://dashscope-us.aliyuncs.com",
		"https://cn-hongkong.dashscope.aliyuncs.com",
	}
	for _, origin := range origins {
		for _, suffix := range []string{"", "/", "/compatible-mode", "/compatible-mode/v1", "/compatible-mode/v1/"} {
			t.Run(origin+suffix, func(t *testing.T) {
				descriptor, err := build(origin+suffix, "sk-standard", "decision-model-preview")
				require.NoError(t, err)
				assert.Equal(t, origin+"/compatible-mode/v1/systemone", descriptor["url"])
				assert.Equal(t, "POST", descriptor["method"])
				headers := descriptor["headers"].(map[string]any)
				assert.Equal(t, "Bearer sk-standard", headers["Authorization"])
				assert.NotContains(t, descriptor, "model", "the host owns the client-facing model")
			})
		}
	}

	t.Run("sends the channel-mapped upstream model", func(t *testing.T) {
		descriptor, err := build(origins[0], "sk-standard", "decision-model-2027")
		require.NoError(t, err)
		assert.Equal(t, "decision-model-2027", descriptor["body"].(map[string]any)["model"])
	})

	for name, tc := range map[string]struct{ baseURL, apiKey, message string }{
		"Token Plan domain":  {"https://token-plan.cn-beijing.maas.aliyuncs.com/compatible-mode/v1", "sk-standard", "Token Plan and Coding Plan endpoints are not supported"},
		"Coding Plan domain": {"https://coding.dashscope.aliyuncs.com/v1", "sk-standard", "Token Plan and Coding Plan endpoints are not supported"},
		"Token Plan key":     {origins[0], "sk-sp-plan", "Token Plan API keys are not supported"},
		"relative Base URL":  {"llm-ws.cn-beijing.maas.aliyuncs.com", "sk-standard", "Channel Base URL must be an absolute http(s) URL"},
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			_, err := build(tc.baseURL, tc.apiKey, "decision-model-preview")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.message)
			assert.NotContains(t, err.Error(), "sk-sp-plan")
		})
	}
}

func TestAlibabaDecisionUsageEstimateAndSettlementFacts(t *testing.T) {
	plugin := loadAlibabaDecisionPlugin(t)
	usage := func(purpose string, body map[string]any) any {
		value, err := plugin.Engine.Call(t.Context(), "extractUsage", map[string]any{"model": "decision-model-preview", "usagePurpose": purpose, "requestBody": body})
		require.NoError(t, err)
		return value
	}
	questions := map[string]any{"q": map[string]any{"type": "noul"}}

	// One token per UTF-16 code unit of JSON.stringify(state) + JSON.stringify(questions).
	small := usage("facts", map[string]any{"model": "decision-model-preview", "state": "abc", "questions": questions})
	assert.EqualValues(t, map[string]any{"input_tokens": int64(len(`"abc"`) + len(`{"q":{"type":"noul"}}`))}, small)
	huge := usage("facts", map[string]any{"model": "decision-model-preview", "state": strings.Repeat("x", 200000), "questions": questions})
	assert.EqualValues(t, map[string]any{"input_tokens": int64(65536)}, huge)
	assert.Nil(t, usage("billing_ratios", map[string]any{"model": "decision-model-preview", "state": "abc", "questions": questions}))

	complete := func(body any) map[string]any {
		value, err := plugin.Engine.Call(t.Context(), "extractUsageOnComplete", map[string]any{"model": "decision-model-preview"}, map[string]any{"status": "SUCCESS"}, body)
		require.NoError(t, err)
		encoded, err := common.Marshal(value)
		require.NoError(t, err)
		var facts map[string]any
		require.NoError(t, common.Unmarshal(encoded, &facts))
		return facts
	}
	assert.Equal(t, map[string]any{"input_tokens": float64(125)}, complete(map[string]any{"usage": map[string]any{"input_tokens": 125}}))
	assert.Equal(t, map[string]any{"input_tokens": float64(0)}, complete(map[string]any{"usage": map[string]any{"input_tokens": 0}}), "an explicit zero is a measurement")
	assert.Equal(t, map[string]any{"input_tokens": float64(65536)}, complete(map[string]any{"usage": map[string]any{"input_tokens": 65536}}))
	for name, body := range map[string]any{
		"no usage":           map[string]any{"answers": map[string]any{}},
		"no input tokens":    map[string]any{"usage": map[string]any{}},
		"fractional":         map[string]any{"usage": map[string]any{"input_tokens": 1.5}},
		"negative":           map[string]any{"usage": map[string]any{"input_tokens": -1}},
		"over context limit": map[string]any{"usage": map[string]any{"input_tokens": 65537}},
		"text count":         map[string]any{"usage": map[string]any{"input_tokens": "125"}},
	} {
		t.Run("reports missing usage for "+name, func(t *testing.T) {
			assert.Equal(t, map[string]any{"usageMissing": true}, complete(body))
		})
	}
}

func TestAlibabaDecisionRequiresAnAnswerForEveryQuestion(t *testing.T) {
	plugin := loadAlibabaDecisionPlugin(t)
	questions := map[string]any{"department": map[string]any{"type": "choice"}, "escalate": map[string]any{"type": "noul"}}
	parse := func(body map[string]any) (map[string]any, error) {
		value, err := plugin.Engine.Call(t.Context(), "parseSubmitResponse", map[string]any{
			"publicTaskId": "task_public", "requestBody": map[string]any{"questions": questions},
		}, map[string]any{"statusCode": 200, "headers": map[string]any{}, "body": body})
		if err != nil {
			return nil, err
		}
		encoded, marshalErr := common.Marshal(value)
		require.NoError(t, marshalErr)
		var parsed map[string]any
		require.NoError(t, common.Unmarshal(encoded, &parsed))
		return parsed, nil
	}
	answers := map[string]any{"department": map[string]any{"type": "choice", "choice": "billing"}, "escalate": map[string]any{"type": "noul", "noul": 0.99}}

	parsed, err := parse(map[string]any{"request_id": "vendor-request", "answers": answers})
	require.NoError(t, err)
	assert.Equal(t, "vendor-request", parsed["taskId"])
	assert.Equal(t, map[string]any{"status": "SUCCESS", "progress": "100%"}, parsed["immediate"])

	parsed, err = parse(map[string]any{"answers": answers})
	require.NoError(t, err)
	assert.Equal(t, "task_public", parsed["taskId"])

	for name, body := range map[string]map[string]any{
		"missing answers": {"request_id": "r"},
		"missing answer":  {"answers": map[string]any{"department": answers["department"]}},
		"wrong type":      {"answers": map[string]any{"department": answers["department"], "escalate": map[string]any{"type": "score"}}},
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			_, err := parse(body)
			assert.Error(t, err)
		})
	}
}

func mapKeys(value map[string]any) []string {
	keys := make([]string, 0, len(value))
	for key := range value {
		keys = append(keys, key)
	}
	return keys
}
