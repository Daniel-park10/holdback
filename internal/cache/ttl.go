// Package cache is a small bounded in-memory cache with expiry.
package cache

import (
	"sync"
	"time"
)

// TTL keeps at most Max entries for at most Age each. When full, the oldest
// entry is dropped.
type TTL[V any] struct {
	Age time.Duration
	Max int

	mu    sync.Mutex
	items map[string]item[V]
}

type item[V any] struct {
	v  V
	at time.Time
}

// NewTTL returns an empty cache.
func NewTTL[V any](age time.Duration, max int) *TTL[V] {
	return &TTL[V]{Age: age, Max: max, items: map[string]item[V]{}}
}

// Get returns a fresh value for key.
func (c *TTL[V]) Get(key string) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	it, ok := c.items[key]
	if !ok || time.Since(it.at) > c.Age {
		var zero V
		return zero, false
	}
	return it.v, true
}

// Put stores value for key.
func (c *TTL[V]) Put(key string, v V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) >= c.Max {
		oldestKey, oldest := "", time.Now()
		for k, it := range c.items {
			if it.at.Before(oldest) {
				oldestKey, oldest = k, it.at
			}
		}
		delete(c.items, oldestKey)
	}
	c.items[key] = item[V]{v: v, at: time.Now()}
}
