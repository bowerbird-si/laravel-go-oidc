// Package cache coalesces provider metadata requests and caches successful results.
package cache

import (
	"context"
	"sync"
	"time"
)

type flight[T any] struct {
	done      chan struct{}
	value     T
	err       error
	abandoned bool
}

// Cache stores one value and coordinates at most one fetch at a time.
type Cache[T any] struct {
	TTL       time.Duration
	Cooldown  time.Duration
	mu        sync.Mutex
	value     T
	expires   time.Time
	retryAt   time.Time
	lastError error
	pending   *flight[T]
}

// Get returns a fresh acceptable value or joins or starts a fetch. A fresh value
// can still be examined by the caller when a new fetch is cooling down.
func (c *Cache[T]) Get(ctx context.Context, acceptable func(T) bool, fetch func(context.Context) (T, error)) (T, error) {
	var zero T
	for {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		c.mu.Lock()
		now := time.Now()
		fresh := now.Before(c.expires)
		if fresh && acceptable(c.value) {
			value := c.value
			c.mu.Unlock()
			return value, nil
		}
		if current := c.pending; current != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return zero, ctx.Err()
			case <-current.done:
				if current.abandoned {
					continue
				}
				return current.value, current.err
			}
		}
		if now.Before(c.retryAt) && (fresh || c.lastError != nil) {
			value, err := c.value, c.lastError
			c.mu.Unlock()
			if fresh {
				return value, nil
			}
			return zero, err
		}
		current := &flight[T]{done: make(chan struct{})}
		c.pending = current
		c.mu.Unlock()
		return c.runFetch(ctx, current, fetch)
	}
}

func (c *Cache[T]) runFetch(ctx context.Context, current *flight[T], fetch func(context.Context) (T, error)) (T, error) {
	current.value, current.err = fetch(ctx)
	ctxErr := ctx.Err()
	current.abandoned = ctxErr != nil && current.err != nil

	c.mu.Lock()
	now := time.Now()
	if !current.abandoned {
		c.lastError = current.err
		c.retryAt = now.Add(c.Cooldown)
		if current.err == nil {
			c.value = current.value
			c.expires = now.Add(c.TTL)
		}
	}
	c.pending = nil
	close(current.done)
	c.mu.Unlock()

	if ctxErr != nil {
		var zero T
		return zero, ctxErr
	}
	return current.value, current.err
}
