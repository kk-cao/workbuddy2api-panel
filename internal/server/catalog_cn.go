package server

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
	"github.com/linguo2625469/workbuddy2api-panel/internal/upstream"
)

// The admin list and the client list share a single read-through directory.
// Public visibility filters remain in modelList, outside this cache.
var catalogFetch sync.Mutex

// Filter locally before any I/O. A real upstream refusal never causes rotation.
func catalogAccount(p *pool.Pool, c *upstream.Client, ids []string) *auth.Auth {
	for _, id := range ids {
		if a := p.AuthByUID(id); c.CanFetchCatalog(a) {
			return a
		}
	}
	return nil
}

func CNModels(p *pool.Pool, c *upstream.Client, refresh bool) ([]upstream.ModelInfo, upstream.CatalogStatus) {
	catalogFetch.Lock()
	defer catalogFetch.Unlock()
	ids := p.AvailableUIDsForRealm("cn")
	if len(ids) == 0 {
		_, healthy, _, _, busy := p.CountsDetailedForRealm("cn")
		if healthy == 0 || healthy != busy {
			return nil, upstream.CatalogStatus{Source: "unavailable"}
		}
		return cnSnapshot("busy")
	}
	dynamicModelsCache.RLock()
	fresh := len(dynamicModelsCache.ids) > 0 && time.Since(dynamicModelsCache.fetched) < dynamicModelsTTL
	cooldown := time.Since(dynamicModelsCache.lastFail) < modelsFetchFailCooldown
	// Coalesce repeated manual refreshes without bypassing the failure cooldown.
	canRefresh := refresh && time.Since(dynamicModelsCache.fetched) >= 30*time.Second
	dynamicModelsCache.RUnlock()
	if cooldown {
		return cnSnapshot("fallback")
	}
	if fresh && !canRefresh {
		return cnSnapshot("cache")
	}
	a := catalogAccount(p, c, ids)
	if a == nil {
		return cnSnapshot("busy")
	}
	infos, err := c.FetchModels(a)
	if errors.Is(err, upstream.ErrMaintenancePaused) {
		return cnSnapshot("busy")
	}
	if err != nil || len(infos) == 0 {
		if err == nil {
			err = fmt.Errorf("models api returned empty list")
		}
		dynamicModelsCache.Lock()
		dynamicModelsCache.lastFail = time.Now()
		dynamicModelsCache.Unlock()
		out, status := cnSnapshot("fallback")
		log.Printf("WARN: [server] /v1/models: CN 模型目录拉取失败（%s 后重试，沿用 %d 个目录条目）: %v", modelsFetchFailCooldown, len(out), err)
		return out, status
	}
	dynamicModelsCache.Lock()
	dynamicModelsCache.ids = infos
	dynamicModelsCache.fetched = time.Now()
	dynamicModelsCache.lastFail = time.Time{}
	dynamicModelsCache.Unlock()
	return cnSnapshot("upstream")
}

func cnSnapshot(source string) ([]upstream.ModelInfo, upstream.CatalogStatus) {
	dynamicModelsCache.RLock()
	defer dynamicModelsCache.RUnlock()
	result := upstream.CatalogStatus{Source: source}
	if !dynamicModelsCache.fetched.IsZero() {
		updated := dynamicModelsCache.fetched
		result.UpdatedAt = &updated
		result.Stale = time.Since(updated) >= dynamicModelsTTL
		result.Expired = time.Since(updated) >= modelsMaxAge
	}
	if !dynamicModelsCache.lastFail.IsZero() {
		retry := dynamicModelsCache.lastFail.Add(modelsFetchFailCooldown)
		if retry.After(time.Now()) {
			result.RetryAt = &retry
		}
	}
	return catalogSnapshotLocked(), result
}
