package model

import (
	"fmt"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/dto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestTokenPayloadRetentionPolicyRoundTripsThroughRedisHashCache(t *testing.T) {
	truncateTables(t)
	server := useUserCacheMiniRedis(t)
	token := Token{
		UserId:                  7,
		Key:                     "token-payload-retention-cache-key",
		Name:                    "payload-retention-cache",
		Status:                  common.TokenStatusEnabled,
		ExpiredTime:             -1,
		RemainQuota:             500,
		DisablePayloadRetention: true,
		DataMaskingEnabled:      true,
	}
	require.NoError(t, token.Insert())

	require.NoError(t, cacheSetTokenForTest(token))
	cached, err := cacheGetTokenByKey(token.Key)
	require.NoError(t, err)
	assert.True(t, cached.DisablePayloadRetention)
	assert.True(t, cached.DataMaskingEnabled)

	hashKey := fmt.Sprintf("token:%s", common.GenerateHMAC(token.Key))
	assert.Positive(t, server.TTL(hashKey), "the hash must carry the TTL argument after every ARGV renumbering")
	require.NoError(t, common.RDB.HDel(t.Context(), hashKey, "DisablePayloadRetention").Err())
	cached, err = cacheGetTokenByKey(token.Key)
	require.NoError(t, err)
	assert.False(t, cached.DisablePayloadRetention)

	// Simulate a rolling-upgrade hash written by an older node without DataMaskingEnabled
	// while live Redis RemainQuota has already advanced ahead of the DB snapshot.
	require.NoError(t, common.RDB.HSet(t.Context(), hashKey, "RemainQuota", 420).Err())
	require.NoError(t, common.RDB.HDel(t.Context(), hashKey, "DataMaskingEnabled").Err())
	_, err = cacheGetTokenByKey(token.Key)
	require.Error(t, err, "incomplete hash missing DataMaskingEnabled must fall back to DB")

	reloaded, err := GetTokenByKey(token.Key, false)
	require.NoError(t, err)
	assert.True(t, reloaded.DataMaskingEnabled)

	backfilled, err := cacheGetTokenByKey(token.Key)
	require.NoError(t, err)
	assert.True(t, backfilled.DataMaskingEnabled, "DB fallback must backfill DataMaskingEnabled into live hash")
	assert.Equal(t, 420, backfilled.RemainQuota, "backfill must not overwrite live Redis RemainQuota")
}

func TestTokenUpdateInvalidatesPayloadRetentionPolicyCache(t *testing.T) {
	truncateTables(t)
	useUserCacheMiniRedis(t)
	token := Token{
		UserId:         7,
		Key:            "token-payload-retention-update-key",
		Name:           "payload-retention-update",
		Status:         common.TokenStatusEnabled,
		ExpiredTime:    -1,
		UnlimitedQuota: true,
	}
	require.NoError(t, token.Insert())
	require.NoError(t, cacheSetTokenForTest(token))

	token.DisablePayloadRetention = true
	_, _, err := token.UpdateWithDataMaskingPolicy(TokenDataMaskingModeEnabled, SecurityAuditContext{})
	require.NoError(t, err)
	// Update invalidates the cached snapshot with a fence; the next read must
	// come from the database and see the tightened policy.
	_, cacheErr := cacheGetTokenByKey(token.Key)
	require.Error(t, cacheErr, "the pre-update cache entry must be invalidated")
	reloaded, err := GetTokenByKey(token.Key, false)
	require.NoError(t, err)
	assert.True(t, reloaded.DisablePayloadRetention)
	assert.True(t, reloaded.DataMaskingEnabled)
	assert.Equal(t, TokenDataMaskingModeEnabled, reloaded.EffectiveDataMaskingMode())
}

func TestTokenSelectUpdateInvalidatesInsteadOfRebuildingPayloadRetentionCache(t *testing.T) {
	truncateTables(t)
	server := useUserCacheMiniRedis(t)
	token := Token{
		UserId:                  7,
		Key:                     "token-select-update-cache-key",
		Name:                    "select-update-cache",
		Status:                  common.TokenStatusEnabled,
		ExpiredTime:             -1,
		UnlimitedQuota:          true,
		DisablePayloadRetention: true,
		DataMaskingEnabled:      true,
	}
	require.NoError(t, token.Insert())
	require.NoError(t, cacheSetTokenForTest(token))

	stale := token
	stale.DisablePayloadRetention = false
	stale.DataMaskingEnabled = false
	stale.AccessedTime = 123
	require.NoError(t, stale.SelectUpdate())

	hashKey := fmt.Sprintf("token:%s", common.GenerateHMAC(token.Key))
	assert.False(t, server.Exists(hashKey))
	var persisted Token
	require.NoError(t, DB.First(&persisted, token.Id).Error)
	assert.True(t, persisted.DisablePayloadRetention)
	assert.True(t, persisted.DataMaskingEnabled)
}

func TestTokenRevocationImmediateAcrossStaleRedisCacheAndFailClosedChannelDB(t *testing.T) {
	truncateTables(t)
	server := useUserCacheMiniRedis(t)
	token := Token{
		UserId:             7,
		Key:                "token-exempt-revoke-cache-key",
		Name:               "exempt-revoke",
		Status:             common.TokenStatusEnabled,
		ExpiredTime:        -1,
		RemainQuota:        900,
		DataMaskingMode:    TokenDataMaskingModeExempt,
		DataMaskingEnabled: false,
	}
	require.NoError(t, token.Insert())
	require.NoError(t, cacheSetTokenForTest(token))

	// 1. Missing DataMaskingMode (old-node hash) backfills mode without clobbering live RemainQuota.
	hashKey := fmt.Sprintf("token:%s", common.GenerateHMAC(token.Key))
	require.NoError(t, common.RDB.HSet(t.Context(), hashKey, "RemainQuota", 615).Err())
	require.NoError(t, common.RDB.HDel(t.Context(), hashKey, "DataMaskingMode").Err())
	_, err := cacheGetTokenByKey(token.Key)
	require.Error(t, err, "hash missing DataMaskingMode must fall back to DB")
	reloaded, err := GetTokenByKey(token.Key, false)
	require.NoError(t, err)
	assert.Equal(t, TokenDataMaskingModeExempt, reloaded.EffectiveDataMaskingMode())
	backfilled, err := cacheGetTokenByKey(token.Key)
	require.NoError(t, err)
	assert.Equal(t, TokenDataMaskingModeExempt, backfilled.DataMaskingMode)
	assert.Equal(t, 615, backfilled.RemainQuota, "field-level backfill must preserve live Redis RemainQuota")

	// 2. Revoke exempt -> inherit in primary DB; even if a stale complete exempt
	// hash remains or a delayed reader re-populates it after the 10s fence expires,
	// authoritative primary-DB check immediately returns inherit.
	changed, beforeMode, err := token.UpdateWithDataMaskingPolicy(TokenDataMaskingModeInherit, SecurityAuditContext{
		ActorUserId: 1,
		ActorRole:   common.RoleRootUser,
		AuthMethod:  "session",
	})
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, TokenDataMaskingModeExempt, beforeMode)

	// Fast-forward controllable miniredis clock beyond the 10s fence (no time.Sleep)
	// and inject a complete stale exempt hash simulating a delayed reader or failed invalidation.
	server.FastForward(12 * time.Second)
	staleSnapshot := token
	staleSnapshot.DataMaskingMode = TokenDataMaskingModeExempt
	staleSnapshot.DataMaskingEnabled = false
	require.NoError(t, cacheSetTokenForTest(staleSnapshot))

	staleCached, err := cacheGetTokenByKey(token.Key)
	require.NoError(t, err)
	assert.Equal(t, TokenDataMaskingModeExempt, staleCached.DataMaskingMode)

	authMode, err := GetTokenAuthoritativeDataMaskingMode(token.Id)
	require.NoError(t, err)
	assert.Equal(t, TokenDataMaskingModeInherit, authMode, "authoritative primary-DB lookup must immediately see revoked mode")

	// 3. Corrupted token mode resolves to corrupted (fail-closed), legacy false/NULL resolves to inherit.
	assert.Equal(t, TokenDataMaskingModeInherit, ResolveTokenDataMaskingMode("", false))
	assert.Equal(t, TokenDataMaskingModeEnabled, ResolveTokenDataMaskingMode("", true))
	assert.Equal(t, TokenDataMaskingModeCorrupted, ResolveTokenDataMaskingMode("bogus_mode", false))

	// 4. Corrupted channel setting JSON fails closed via ParseSetting WITHOUT clearing channels.setting in DB.
	brokenJSON := "{invalid-json"
	ch := &Channel{
		Name:    "broken-setting-ch",
		Type:    1,
		Key:     "sk-test",
		Group:   "default",
		Models:  "gpt-4o",
		Status:  common.ChannelStatusEnabled,
		Setting: &brokenJSON,
	}
	require.NoError(t, DB.Create(ch).Error)
	_, parseErr := ch.ParseSetting()
	require.Error(t, parseErr)
	policy, policyErr := GetChannelAuthoritativeDataMaskingPolicy(ch.Id)
	require.Error(t, policyErr)
	assert.Equal(t, "corrupted", policy)
	var persistedCh Channel
	require.NoError(t, DB.First(&persistedCh, ch.Id).Error)
	require.NotNil(t, persistedCh.Setting)
	assert.Equal(t, brokenJSON, *persistedCh.Setting, "ParseSetting must never wipe corrupted channel settings in DB")

	// 5. filterAbilitiesByConstraints fails closed (returns nil) on DB error when FilterDataMaskingPolicy is present.
	cbName := "test:fail_channel_masking_query"
	require.NoError(t, DB.Callback().Query().Before("gorm:query").Register(cbName, func(tx *gorm.DB) {
		if tx.Statement != nil && tx.Statement.Table == "channels" {
			_ = tx.AddError(fmt.Errorf("injected channels DB failure"))
		}
	}))
	t.Cleanup(func() { _ = DB.Callback().Query().Remove(cbName) })

	abilities := []Ability{{Group: "default", Model: "gpt-4o", ChannelId: ch.Id, Enabled: true}}
	filtered := filterAbilitiesByConstraints(abilities, "gpt-4o", []dto.ChannelFilter{
		{Kind: dto.FilterDataMaskingPolicy, DataMaskingConstraint: dto.DataMaskingConstraintProtected},
	})
	assert.Nil(t, filtered, "DB query error under FilterDataMaskingPolicy must fail closed instead of returning unfiltered abilities")
}
