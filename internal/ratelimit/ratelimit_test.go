package ratelimit

import (
	"context"
	"testing"
	"time"
)

func TestWaitBurstAndCancel(t *testing.T) {
	lim := New(1000, 2)
	ctx := context.Background()
	start := time.Now()
	if err := lim.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	if err := lim.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("burst waits took too long: %s", time.Since(start))
	}

	slow := New(1, 1)
	if err := slow.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	cancelCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err := slow.Wait(cancelCtx); err == nil {
		t.Fatal("expected cancellation while waiting for a token")
	}
}
