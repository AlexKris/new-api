package setting

import (
	"maps"
	"slices"
	"sync/atomic"
)

type groupStatusSnapshot struct {
	managed        bool
	allNames       []string
	disabled       map[string]struct{}
	descriptions   map[string]string
	autoSelectable bool
	autoDesc       string
}

var currentGroupStatus atomic.Pointer[groupStatusSnapshot]

func init() {
	currentGroupStatus.Store(&groupStatusSnapshot{})
}

func SetGroupStatusSnapshot(allNames []string, disabled map[string]struct{}, descriptions map[string]string, autoSelectable bool, autoDesc string) {
	namesCopy := slices.Clone(allNames)
	disabledCopy := make(map[string]struct{}, len(disabled))
	maps.Copy(disabledCopy, disabled)
	descCopy := make(map[string]string, len(descriptions))
	maps.Copy(descCopy, descriptions)
	currentGroupStatus.Store(&groupStatusSnapshot{
		managed:        true,
		allNames:       namesCopy,
		disabled:       disabledCopy,
		descriptions:   descCopy,
		autoSelectable: autoSelectable,
		autoDesc:       autoDesc,
	})
}

func GetGroupDescription(name string) string {
	if name == "" {
		return ""
	}
	if name == "auto" {
		_, desc := GetAutoGroupUsableConfig()
		if desc != "" {
			return desc
		}
		return GetUsableGroupDescription("auto")
	}
	snap := currentGroupStatus.Load()
	if snap != nil && snap.managed {
		if desc, ok := snap.descriptions[name]; ok && desc != "" {
			return desc
		}
	}
	return GetUsableGroupDescription(name)
}

func ResetGroupStatusSnapshot() {
	currentGroupStatus.Store(&groupStatusSnapshot{})
}

func IsServiceGroupSnapshotActive() bool {
	snap := currentGroupStatus.Load()
	return snap != nil && snap.managed
}

func GetAllRegisteredGroupNames() []string {
	snap := currentGroupStatus.Load()
	if snap == nil || !snap.managed {
		return nil
	}
	return slices.Clone(snap.allNames)
}

func IsGroupDisabled(name string) bool {
	if name == "" || name == "auto" {
		return false
	}
	snap := currentGroupStatus.Load()
	if snap == nil || !snap.managed {
		return false
	}
	_, ok := snap.disabled[name]
	return ok
}

func GetAutoGroupUsableConfig() (selectable bool, desc string) {
	snap := currentGroupStatus.Load()
	if snap == nil || !snap.managed {
		return false, ""
	}
	return snap.autoSelectable, snap.autoDesc
}
