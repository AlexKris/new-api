package ratio_setting

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGPT56StandardPricing(t *testing.T) {
	InitRatioSettings()

	tests := []struct {
		model      string
		modelRatio float64
	}{
		{model: "gpt-5.6-sol", modelRatio: 2.5},
		{model: "gpt-5.6-terra", modelRatio: 1.25},
		{model: "gpt-5.6-luna", modelRatio: 0.5},
	}

	for _, tt := range tests {
		t.Run(tt.model, func(t *testing.T) {
			modelRatio, ok, _ := GetModelRatio(tt.model)
			require.True(t, ok)
			assert.Equal(t, tt.modelRatio, modelRatio)
			assert.Equal(t, 6.0, GetCompletionRatio(tt.model))

			cacheRatio, ok := GetCacheRatio(tt.model)
			require.True(t, ok)
			assert.Equal(t, 0.1, cacheRatio)

			createCacheRatio, ok := GetCreateCacheRatio(tt.model)
			require.True(t, ok)
			assert.Equal(t, 1.25, createCacheRatio)
		})
	}
}

func TestCompletionRatioConfigurationOverridesDefaults(t *testing.T) {
	InitRatioSettings()
	original := CompletionRatio2JSONString()
	t.Cleanup(func() { require.NoError(t, UpdateCompletionRatioByJSONString(original)) })

	require.NoError(t, UpdateCompletionRatioByJSONString(`{"gpt-5.6-sol":7,"claude-opus-4-8":9}`))
	assert.Equal(t, 7.0, GetCompletionRatio("gpt-5.6-sol"))
	assert.Equal(t, 9.0, GetCompletionRatio("claude-opus-4-8"))
	assert.Equal(t, CompletionRatioInfo{Ratio: 9, Locked: false}, GetCompletionRatioInfo("claude-opus-4-8"))

	require.NoError(t, UpdateCompletionRatioByJSONString(`{}`))
	assert.Equal(t, 6.0, GetCompletionRatio("gpt-5.6-sol"))
	assert.Equal(t, CompletionRatioInfo{Ratio: 5, Locked: true}, GetCompletionRatioInfo("claude-opus-4-8"))
}
