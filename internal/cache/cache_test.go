package cache

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

func TestCallerCancellationDoesNotPoisonFetchOrCooldown(t *testing.T) {
	c := Cache[string]{TTL: time.Hour, Cooldown: time.Hour}
	started := make(chan struct{})
	var calls atomic.Int32
	fetch := func(ctx context.Context) (string, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-ctx.Done()
			return "", fmt.Errorf("fetch stopped: %w", ctx.Err())
		}
		return "healthy", nil
	}
	accept := func(string) bool { return true }
	leader, cancel := context.WithCancel(t.Context())
	defer cancel()
	leaderResult := make(chan error, 1)
	go func() {
		_, err := c.Get(leader, accept, fetch)
		leaderResult <- err
	}()
	<-started
	waiter, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	waiting := make(chan struct{})
	healthyResult := make(chan error, 1)
	go func() {
		got, err := c.Get(waitSignal{Context: waiter, waiting: waiting}, accept, fetch)
		if err == nil && got != "healthy" {
			err = fmt.Errorf("waiter got %q", got)
		}
		healthyResult <- err
	}()
	<-waiting
	cancel()
	if err := <-leaderResult; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader error = %v", err)
	}
	if err := <-healthyResult; err != nil {
		t.Fatalf("healthy waiter error = %v", err)
	}
	if got, err := c.Get(t.Context(), accept, fetch); err != nil || got != "healthy" || calls.Load() != 2 {
		t.Fatalf("cached result = %q, %v after %d calls", got, err, calls.Load())
	}
}

type waitSignal struct {
	context.Context
	waiting chan struct{}
}

func (ctx waitSignal) Done() <-chan struct{} {
	close(ctx.waiting)
	return ctx.Context.Done()
}
