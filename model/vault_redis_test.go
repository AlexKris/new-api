package model

import (
	"strings"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/service/datamask"
	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedisDataMaskVaultEncryptedRoundTripAndTamperRejection(t *testing.T) {
	mr := miniredis.RunT(t)
	prevRDB := common.RDB
	prevRedisEnabled := common.RedisEnabled
	common.RDB = redis.NewClient(&redis.Options{Addr: mr.Addr()})
	common.RedisEnabled = true
	t.Cleanup(func() {
		_ = common.RDB.Close()
		common.RDB = prevRDB
		common.RedisEnabled = prevRedisEnabled
	})

	hmacKey := []byte("0123456789abcdef0123456789abcdef")
	keyProvider := func() []byte { return hmacKey }

	rawSecret := "db_prod_S3cret#2026"
	rawEntity := "星辰科技"
	secPH := datamask.FormatPlaceholder(datamask.PlaceholderSecret, hmacKey, rawSecret)
	entPH := datamask.FormatPlaceholder(datamask.PlaceholderEntity, hmacKey, rawEntity)

	// Node A writes mappings to L1 + encrypted Redis L2.
	nodeA := datamask.NewPlaceholderVault(128, time.Hour)
	nodeA.SetBackingStore(redisDataMaskVaultStore{}, keyProvider)
	nodeA.StoreWithCategories(
		"tok:42",
		map[string]string{secPH: rawSecret, entPH: rawEntity},
		map[string]string{secPH: datamask.CategorySecretKeyword, entPH: datamask.CategoryDictionary},
	)

	// Verify Redis contains only opaque keys and ciphertext (zero plaintext leakage).
	keys := mr.Keys()
	require.Len(t, keys, 1)
	assert.True(t, strings.HasPrefix(keys[0], redisDataMaskVaultPrefix))
	assert.NotContains(t, keys[0], "42", "scope key in Redis must be HMAC-hashed")
	storedSec, err := common.RDB.HGet(t.Context(), keys[0], secPH).Result()
	require.NoError(t, err)
	assert.NotContains(t, storedSec, rawSecret, "Redis payload must be encrypted")
	storedEnt, err := common.RDB.HGet(t.Context(), keys[0], entPH).Result()
	require.NoError(t, err)
	assert.NotContains(t, storedEnt, rawEntity, "Redis payload must be encrypted")
	assert.Greater(t, mr.TTL(keys[0]), 30*time.Minute)

	// Node B (fresh restart / canary instance) hydrates lazily from Redis L2.
	nodeB := datamask.NewPlaceholderVault(128, time.Hour)
	nodeB.SetBackingStore(redisDataMaskVaultStore{}, keyProvider)

	// 1. KnownSecretsMatcher hydrates L2 secrets for cross-restart bare CLI re-masking.
	km := nodeB.KnownSecretsMatcher("tok:42")
	require.NotNil(t, km)
	rep := datamask.Inspect("mysql -p"+rawSecret, datamask.Options{
		Categories:   datamask.Categories(),
		HMACKey:      hmacKey,
		KnownSecrets: km,
	})
	assert.Equal(t, 1, rep.Hits[datamask.CategorySecretKeyword])

	// 2. Lookup on another fresh Node C hydrates on demand during response unmasking.
	nodeC := datamask.NewPlaceholderVault(128, time.Hour)
	nodeC.SetBackingStore(redisDataMaskVaultStore{}, keyProvider)
	gotSec, okSec := nodeC.Lookup("tok:42", secPH)
	require.True(t, okSec)
	assert.Equal(t, rawSecret, gotSec)
	gotEnt, okEnt := nodeC.Lookup("tok:42", entPH)
	require.True(t, okEnt)
	assert.Equal(t, rawEntity, gotEnt)

	// 3. Cross-placeholder / cross-scope ciphertext swapping in Redis is rejected by GCM AAD.
	require.NoError(t, common.RDB.HSet(t.Context(), keys[0], entPH, storedSec).Err())
	nodeTampered := datamask.NewPlaceholderVault(128, time.Hour)
	nodeTampered.SetBackingStore(redisDataMaskVaultStore{}, keyProvider)
	_, okSwapped := nodeTampered.Lookup("tok:42", entPH)
	assert.False(t, okSwapped, "swapped ciphertext under wrong placeholder must fail GCM AAD verification")

	// 4. Redis outage degrades gracefully without failing L1 operations.
	mr.Close()
	nodeOffline := datamask.NewPlaceholderVault(128, time.Hour)
	nodeOffline.SetBackingStore(redisDataMaskVaultStore{}, keyProvider)
	nodeOffline.Store("tok:99", map[string]string{secPH: rawSecret})
	gotOffline, okOffline := nodeOffline.Lookup("tok:99", secPH)
	require.True(t, okOffline)
	assert.Equal(t, rawSecret, gotOffline)
}
