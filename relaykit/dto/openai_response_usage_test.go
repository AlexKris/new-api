package dto

import (
	"testing"

	kitutil "github.com/QuantumNous/new-api/relaykit/relayconvert/kitutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUsageGetReasoningTokens(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want int
	}{
		{
			name: "responses output details",
			raw:  `{"output_tokens_details":{"reasoning_tokens":7}}`,
			want: 7,
		},
		{
			name: "chat completion details",
			raw:  `{"completion_tokens_details":{"reasoning_tokens":5}}`,
			want: 5,
		},
		{
			name: "responses details take precedence",
			raw:  `{"output_tokens_details":{"reasoning_tokens":7},"completion_tokens_details":{"reasoning_tokens":5}}`,
			want: 7,
		},
		{
			name: "missing details",
			raw:  `{}`,
			want: 0,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var usage Usage
			require.NoError(t, kitutil.Unmarshal([]byte(test.raw), &usage))
			assert.Equal(t, test.want, usage.GetReasoningTokens())
		})
	}
}

func TestNilUsageGetReasoningTokens(t *testing.T) {
	var usage *Usage
	assert.Zero(t, usage.GetReasoningTokens())
}
