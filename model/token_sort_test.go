package model

import "testing"

func TestTokenOrderClause(t *testing.T) {
	originalGroupCol := commonGroupCol
	commonGroupCol = `"group"`
	defer func() {
		commonGroupCol = originalGroupCol
	}()

	tests := []struct {
		name      string
		sortBy    string
		sortOrder string
		want      string
	}{
		{
			name:      "quota ascending uses stable id tiebreaker",
			sortBy:    "quota",
			sortOrder: "asc",
			want:      "remain_quota asc, id desc",
		},
		{
			name:      "created time descending",
			sortBy:    "created_time",
			sortOrder: "desc",
			want:      "created_time desc, id desc",
		},
		{
			name:      "group column is quoted",
			sortBy:    "group",
			sortOrder: "asc",
			want:      `"group" asc, id desc`,
		},
		{
			name:      "id has no tiebreaker",
			sortBy:    "id",
			sortOrder: "asc",
			want:      "id asc",
		},
		{
			name:      "invalid sort column falls back",
			sortBy:    "remain_quota;drop table tokens",
			sortOrder: "asc",
			want:      "id desc",
		},
		{
			name:      "invalid sort order falls back to desc",
			sortBy:    "quota",
			sortOrder: "invalid",
			want:      "remain_quota desc, id desc",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tokenOrderClause(tt.sortBy, tt.sortOrder); got != tt.want {
				t.Fatalf("tokenOrderClause(%q, %q) = %q, want %q", tt.sortBy, tt.sortOrder, got, tt.want)
			}
		})
	}
}
