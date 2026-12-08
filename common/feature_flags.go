package common

import "sync/atomic"

var (
	managedGroupPATEnabled             atomic.Bool
	dataMaskingExplicitExemptionEnable atomic.Bool
)

func init() {
	managedGroupPATEnabled.Store(true)
	dataMaskingExplicitExemptionEnable.Store(false)
}

func initFeatureFlagsFromEnv() {
	managedGroupPATEnabled.Store(GetEnvOrDefaultBool("MANAGED_GROUP_PAT_ENABLED", true))
	dataMaskingExplicitExemptionEnable.Store(GetEnvOrDefaultBool("DATA_MASKING_EXPLICIT_EXEMPTION_ENABLED", false))
}

func IsManagedGroupPATEnabled() bool {
	return managedGroupPATEnabled.Load()
}

func SetManagedGroupPATEnabled(enabled bool) {
	managedGroupPATEnabled.Store(enabled)
}

func IsDataMaskingExplicitExemptionEnabled() bool {
	return dataMaskingExplicitExemptionEnable.Load()
}

func SetDataMaskingExplicitExemptionEnabled(enabled bool) {
	dataMaskingExplicitExemptionEnable.Store(enabled)
}
