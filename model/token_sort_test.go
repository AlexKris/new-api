package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTokenOrderClause(t *testing.T) {
	originalGroupCol := commonGroupCol
	commonGroupCol = `"group"`
	t.Cleanup(func() { commonGroupCol = originalGroupCol })

	tests := []struct {
		name      string
		sortBy    string
		sortOrder string
		want      string
	}{
		{name: "quota ascending is stable", sortBy: "quota", sortOrder: "asc", want: "remain_quota asc, id desc"},
		{name: "created time descending", sortBy: "created_time", sortOrder: "desc", want: "created_time desc, id desc"},
		{name: "group column is quoted", sortBy: "group", sortOrder: "asc", want: `"group" asc, id desc`},
		{name: "id has no tiebreaker", sortBy: "id", sortOrder: "asc", want: "id asc"},
		{name: "invalid column cannot inject SQL", sortBy: "remain_quota;drop table tokens", sortOrder: "asc", want: "id desc"},
		{name: "invalid order falls back", sortBy: "quota", sortOrder: "invalid", want: "remain_quota desc, id desc"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tokenOrderClause(tt.sortBy, tt.sortOrder))
		})
	}
}
