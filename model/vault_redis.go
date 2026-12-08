package model

import (
	"context"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/service/datamask"
)

const (
	redisDataMaskVaultPrefix  = "new-api:datamask:vault:v1:"
	redisDataMaskVaultTimeout = 150 * time.Millisecond
	redisDataMaskVaultMaxLoad = 2048
)

type redisDataMaskVaultStore struct{}

func (redisDataMaskVaultStore) SaveScopeEntries(scopeHash string, entries map[string][]byte, ttl time.Duration) {
	if !common.RedisEnabled || common.RDB == nil || scopeHash == "" || len(entries) == 0 {
		return
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	key := redisDataMaskVaultPrefix + scopeHash
	fields := make([]any, 0, len(entries)*2)
	for placeholder, ciphertext := range entries {
		if placeholder == "" || len(ciphertext) == 0 {
			continue
		}
		fields = append(fields, placeholder, ciphertext)
	}
	if len(fields) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), redisDataMaskVaultTimeout)
	defer cancel()
	pipe := common.RDB.Pipeline()
	pipe.HSet(ctx, key, fields...)
	pipe.Expire(ctx, key, ttl)
	if _, err := pipe.Exec(ctx); err != nil {
		common.SysError(common.LogText("failed to persist data masking vault entries to redis: %s", err.Error()))
	}
}

func (redisDataMaskVaultStore) LoadScopeEntries(scopeHash string) (map[string][]byte, bool) {
	if !common.RedisEnabled || common.RDB == nil || strings.TrimSpace(scopeHash) == "" {
		return nil, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), redisDataMaskVaultTimeout)
	defer cancel()
	rawMap, err := common.RDB.HGetAll(ctx, redisDataMaskVaultPrefix+scopeHash).Result()
	if err != nil {
		common.SysError(common.LogText("failed to load data masking vault entries from redis: %s", err.Error()))
		return nil, false
	}
	if len(rawMap) == 0 {
		return nil, true
	}
	out := make(map[string][]byte, min(len(rawMap), redisDataMaskVaultMaxLoad))
	for placeholder, encoded := range rawMap {
		if len(out) >= redisDataMaskVaultMaxLoad {
			break
		}
		if placeholder == "" || len(encoded) == 0 {
			continue
		}
		out[placeholder] = []byte(encoded)
	}
	return out, true
}

// InitDataMaskingVaultBacking attaches the encrypted Redis L2 store to
// datamask.DefaultVault when Redis is enabled. Plaintext originals are encrypted
// with AES-256-GCM inside service/datamask before reaching Redis.
func InitDataMaskingVaultBacking() {
	if !common.RedisEnabled || common.RDB == nil {
		datamask.DefaultVault.SetBackingStore(nil, nil)
		return
	}
	datamask.DefaultVault.SetBackingStore(redisDataMaskVaultStore{}, DataMaskingHMACKey)
}
