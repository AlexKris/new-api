package service

import (
	"sort"
	"strings"

	"github.com/QuantumNous/new-api/model"
)

// GetManagedGroupScope returns the authoritative, normalized data boundary
// for a group manager. Empty and duplicate legacy rows never widen access.
func GetManagedGroupScope(userID int) ([]string, error) {
	storedGroups, err := model.GetGroupManagerScopes(userID)
	if err != nil {
		return nil, err
	}
	groups := make([]string, 0, len(storedGroups))
	seen := make(map[string]struct{}, len(storedGroups))
	for _, storedGroup := range storedGroups {
		group := strings.TrimSpace(storedGroup)
		if group == "" || strings.EqualFold(group, "auto") {
			continue
		}
		comparisonKey := strings.ToLower(group)
		if _, exists := seen[comparisonKey]; exists {
			continue
		}
		seen[comparisonKey] = struct{}{}
		groups = append(groups, group)
	}
	sort.Strings(groups)
	return groups, nil
}
