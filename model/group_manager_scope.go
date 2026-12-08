package model

import (
	"errors"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"gorm.io/gorm"
)

type GroupManagerScope struct {
	Id        int    `json:"id"`
	UserId    int    `json:"user_id" gorm:"not null;uniqueIndex:idx_group_manager_scope,priority:1"`
	GroupName string `json:"group_name" gorm:"type:varchar(64);not null;uniqueIndex:idx_group_manager_scope,priority:2;index:idx_group_manager_scope_group_name"`
	CreatedAt int64  `json:"created_at" gorm:"autoCreateTime"`
}

type GroupManagerBlockingToken struct {
	Id     int `json:"id"`
	Status int `json:"status"`
}

type GroupManagerScopeConflictError struct {
	Tokens []GroupManagerBlockingToken
}

func (err *GroupManagerScopeConflictError) Error() string {
	return "user still owns API tokens"
}

type GroupManagerScopeUpdateResult struct {
	Before              []string
	After               []string
	AuthVersion         int64
	RevokedAccessTokens int64
	Changed             bool
}

func GetGroupManagerScopes(userID int) ([]string, error) {
	if userID <= 0 {
		return nil, errors.New("invalid user id")
	}
	var scopes []GroupManagerScope
	if err := DB.Select("group_name").Where("user_id = ?", userID).Order("group_name").Find(&scopes).Error; err != nil {
		return nil, err
	}
	groups := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		groups = append(groups, scope.GroupName)
	}
	return groups, nil
}

func HasGroupManagerScopes(userID int) (bool, error) {
	return HasGroupManagerScopesWithTx(DB, userID)
}

func HasGroupManagerScopesWithTx(tx *gorm.DB, userID int) (bool, error) {
	if userID <= 0 {
		return false, errors.New("invalid user id")
	}
	if tx == nil {
		return false, errors.New("database unavailable")
	}
	var count int64
	err := tx.Model(&GroupManagerScope{}).Where("user_id = ?", userID).Limit(1).Count(&count).Error
	return count > 0, err
}

func DeleteGroupManagerScopesByUserID(tx *gorm.DB, userID int) error {
	if tx == nil || userID <= 0 {
		return errors.New("invalid group manager scope deletion")
	}
	return tx.Where("user_id = ?", userID).Delete(&GroupManagerScope{}).Error
}

var errRetryGroupManagerScopeLock = errors.New("retry group manager scope lock")

// Test hook fired after locking service_groups (id ASC) and before locking the
// target user row in ReplaceGroupManagerScopes.
var replaceGroupManagerScopesAfterGroupLockHook func(userID int, lockedGroupIDs []int)

func lockServiceGroupsByLowerNamesAscTx(tx *gorm.DB, lowerNames []string, hasTable bool) ([]int, map[string]ServiceGroup, error) {
	if len(lowerNames) == 0 || !hasTable {
		return nil, nil, nil
	}
	unique := make([]string, 0, len(lowerNames))
	seen := make(map[string]struct{}, len(lowerNames))
	for _, name := range lowerNames {
		trimmed := strings.ToLower(strings.TrimSpace(name))
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			unique = append(unique, trimmed)
		}
	}
	if len(unique) == 0 {
		return nil, nil, nil
	}
	// Resolve candidate primary keys first via a non-locking lookup, then acquire
	// row locks strictly in PRIMARY KEY (id ASC) order so InnoDB never deadlocks
	// on secondary-index (lower_name) vs primary-key (id) lock order against
	// DeleteServiceGroup / UpdateServiceGroup.
	var candidateIDs []int
	if err := tx.Model(&ServiceGroup{}).Where("lower_name IN ?", unique).Order("id ASC").Pluck("id", &candidateIDs).Error; err != nil {
		return nil, nil, err
	}
	if len(candidateIDs) == 0 {
		return nil, nil, nil
	}
	var groups []ServiceGroup
	if err := lockForUpdate(tx).Select("id", "name", "lower_name", "status").Where("id IN ?", candidateIDs).Order("id ASC").Find(&groups).Error; err != nil {
		return nil, nil, err
	}
	ids := make([]int, 0, len(groups))
	lockedByLower := make(map[string]ServiceGroup, len(groups))
	for _, g := range groups {
		ids = append(ids, g.Id)
		lockedByLower[strings.ToLower(strings.TrimSpace(g.LowerName))] = g
	}
	return ids, lockedByLower, nil
}

func ReplaceGroupManagerScopes(userID int, groups []string) (GroupManagerScopeUpdateResult, error) {
	normalized := make([]string, 0, len(groups))
	seen := make(map[string]struct{}, len(groups))
	for _, rawGroup := range groups {
		group := strings.TrimSpace(rawGroup)
		if group == "" || strings.EqualFold(group, "auto") || utf8.RuneCountInString(group) > 64 {
			return GroupManagerScopeUpdateResult{}, errors.New("invalid managed group")
		}
		comparisonKey := strings.ToLower(group)
		if _, exists := seen[comparisonKey]; exists {
			return GroupManagerScopeUpdateResult{}, errors.New("duplicate managed group")
		}
		seen[comparisonKey] = struct{}{}
		normalized = append(normalized, group)
	}
	result := GroupManagerScopeUpdateResult{After: normalized}
	sort.Strings(result.After)

	hasServiceGroupsTable := DB.Migrator().HasTable(&ServiceGroup{})
	var err error
	for range 5 {
		result.Before = nil
		result.Changed = false
		result.AuthVersion = 0
		result.RevokedAccessTokens = 0

		// Pre-read current scopes OUTSIDE DB.Transaction so MySQL REPEATABLE READ
		// does not open an MVCC snapshot before acquiring FOR UPDATE locks.
		var preExisting []GroupManagerScope
		if preErr := DB.Select("group_name").Where("user_id = ?", userID).Find(&preExisting).Error; preErr != nil {
			return GroupManagerScopeUpdateResult{}, preErr
		}
		requestedLower := make(map[string]struct{}, len(preExisting)+len(result.After))
		lowerNames := make([]string, 0, len(preExisting)+len(result.After))
		for _, g := range result.After {
			lower := strings.ToLower(strings.TrimSpace(g))
			if lower != "" {
				if _, ok := requestedLower[lower]; !ok {
					requestedLower[lower] = struct{}{}
					lowerNames = append(lowerNames, lower)
				}
			}
		}
		for _, sc := range preExisting {
			lower := strings.ToLower(strings.TrimSpace(sc.GroupName))
			if lower != "" {
				if _, ok := requestedLower[lower]; !ok {
					requestedLower[lower] = struct{}{}
					lowerNames = append(lowerNames, lower)
				}
			}
		}

		err = DB.Transaction(func(tx *gorm.DB) error {
			// Enforce global lock order across all group/scope/PAT mutations:
			//   1. Lock involved service_groups rows in id ASC order
			//   2. Lock target users row
			//   3. Perform locking current reads (FOR UPDATE) on child rows so
			//      MySQL REPEATABLE READ always observes post-lock committed state.
			lockedGroupIDs, lockedLower, lockErr := lockServiceGroupsByLowerNamesAscTx(tx, lowerNames, hasServiceGroupsTable)
			if lockErr != nil {
				return lockErr
			}
			if replaceGroupManagerScopesAfterGroupLockHook != nil {
				replaceGroupManagerScopesAfterGroupLockHook(userID, lockedGroupIDs)
			}

			var user User
			if err := lockForUpdate(tx).Select("id", "role", "auth_version").Where("id = ?", userID).First(&user).Error; err != nil {
				return err
			}
			if user.Role != common.RoleCommonUser {
				return errors.New("group manager must be a common user")
			}

			var existing []GroupManagerScope
			if err := lockForUpdate(tx).Select("group_name").Where("user_id = ?", userID).Order("group_name").Find(&existing).Error; err != nil {
				return err
			}
			// If a concurrent scope change introduced a group that was not in our
			// pre-locked service_groups set, roll back and retry so lock order
			// remains strictly service_groups(id ASC) -> users(id ASC).
			for _, scope := range existing {
				lower := strings.ToLower(strings.TrimSpace(scope.GroupName))
				if lower != "" {
					if _, covered := requestedLower[lower]; !covered {
						return errRetryGroupManagerScopeLock
					}
				}
			}
			// Verify every currently existing group among requestedLower was
			// actually locked at step 1 (handles a group created concurrently
			// between step 1 and step 2 without inverting lock order).
			if hasServiceGroupsTable && len(lockedLower) < len(lowerNames) {
				var currentGroups []ServiceGroup
				if err := tx.Select("lower_name").Where("lower_name IN ?", lowerNames).Find(&currentGroups).Error; err != nil {
					return err
				}
				for _, g := range currentGroups {
					if _, ok := lockedLower[strings.ToLower(strings.TrimSpace(g.LowerName))]; !ok {
						return errRetryGroupManagerScopeLock
					}
				}
			}

			result.Before = make([]string, 0, len(existing))
			existingNormalized := true
			beforeSeen := make(map[string]struct{}, len(existing))
			for _, scope := range existing {
				group := strings.TrimSpace(scope.GroupName)
				if group == "" || strings.EqualFold(group, "auto") || group != scope.GroupName {
					existingNormalized = false
					continue
				}
				comparisonKey := strings.ToLower(group)
				if _, duplicate := beforeSeen[comparisonKey]; duplicate {
					existingNormalized = false
					continue
				}
				beforeSeen[comparisonKey] = struct{}{}
				result.Before = append(result.Before, group)
			}
			sort.Strings(result.Before)
			if len(result.Before) != len(existing) {
				existingNormalized = false
			}
			if existingNormalized && slices.Equal(result.Before, result.After) {
				return nil
			}

			// Verify every NEWLY ADDED target group still exists and is enabled
			// in our locked service_groups rows (prevents binding a group that
			// was merged/deleted right before we acquired the lock, while
			// preserving backward compatibility for already-bound legacy names).
			if hasServiceGroupsTable && len(result.After) > 0 {
				var anyGroup ServiceGroup
				hasPopulatedGroups := tx.Select("id").Limit(1).Take(&anyGroup).Error == nil
				if hasPopulatedGroups {
					for _, group := range result.After {
						lower := strings.ToLower(strings.TrimSpace(group))
						if _, alreadyBound := beforeSeen[lower]; alreadyBound {
							continue
						}
						sg, exists := lockedLower[lower]
						if !exists || sg.Status != ServiceGroupStatusEnabled || sg.Name != group {
							return common.NewMessage("Invalid parameters")
						}
					}
				}
			}

			if len(result.Before) == 0 && len(result.After) > 0 {
				var tokens []GroupManagerBlockingToken
				if err := lockForUpdate(tx).Model(&Token{}).Select("id", "status").Where("user_id = ?", userID).Order("id").Find(&tokens).Error; err != nil {
					return err
				}
				if len(tokens) > 0 {
					return &GroupManagerScopeConflictError{Tokens: tokens}
				}
			}

			if err := DeleteGroupManagerScopesByUserID(tx, userID); err != nil {
				return err
			}
			if len(result.After) > 0 {
				records := make([]GroupManagerScope, 0, len(result.After))
				for _, group := range result.After {
					records = append(records, GroupManagerScope{UserId: userID, GroupName: group})
				}
				if err := tx.Create(&records).Error; err != nil {
					return err
				}
			}
			var revErr error
			result.AuthVersion, result.RevokedAccessTokens, revErr = RevokeUserCredentialsInTx(tx, userID)
			if revErr != nil {
				return revErr
			}
			result.Changed = true
			return nil
		})
		if !errors.Is(err, errRetryGroupManagerScopeLock) {
			break
		}
	}
	return result, err
}
