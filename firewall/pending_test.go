// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

package firewall

import (
	"context"
	"testing"
	"time"
)

func TestConversationLimitCountsOnlyBackgroundWork(t *testing.T) {
	p := newPendingVerdicts(2, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hold := make(chan struct{})
	p.submit(ctx, "same", false, func(ctx context.Context) (BlockResult, error) {
		select {
		case <-hold:
		case <-ctx.Done():
		}
		return BlockResult{}, nil
	})
	calls := make(chan string, 2)
	for _, label := range []string{"first", "second"} {
		p.submit(ctx, "same", true, func(context.Context) (BlockResult, error) {
			calls <- label
			return BlockResult{}, nil
		})
	}
	close(hold)
	if err := p.drain(ctx); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || <-calls != "first" {
		t.Fatal("expected only the first background call to run")
	}
}
