package ali

import "testing"

func TestSupportsAliAnthropicMessagesExactPattern(t *testing.T) {
	t.Setenv(aliAnthropicMessagesModelsEnv, "qwen,deepseek-v4,glm,minimax-m2.5,=kimi-k2.6")

	tests := []struct {
		name  string
		model string
		want  bool
	}{
		{name: "substring qwen", model: "qwen3-max", want: true},
		{name: "substring minimax direct", model: "MiniMax-M2.5", want: true},
		{name: "substring minimax namespaced miss", model: "MiniMax/MiniMax-M2.7", want: false},
		{name: "exact kimi direct", model: "kimi-k2.6", want: true},
		{name: "exact kimi namespaced miss", model: "kimi/kimi-k2.6", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := supportsAliAnthropicMessages(tt.model); got != tt.want {
				t.Fatalf("supportsAliAnthropicMessages(%q) = %v, want %v", tt.model, got, tt.want)
			}
		})
	}
}
