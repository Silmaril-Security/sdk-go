// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

package firewall

import (
	"context"
	"errors"
	"slices"
	"sync"
)

const backgroundRetries = 1

type retryLimitKey struct{}
type queuedObserverKey struct{}

// withBackgroundRetries bounds retries for a classification nobody waits on.
func withBackgroundRetries(ctx context.Context) context.Context {
	return context.WithValue(ctx, retryLimitKey{}, backgroundRetries)
}

func (f *Firewall) retryBudget(ctx context.Context) int {
	if limit, ok := ctx.Value(retryLimitKey{}).(int); ok && limit < f.maxRetries {
		return limit
	}
	return f.maxRetries
}

// verdict is one classification started beside the caller's flow.
type verdict struct {
	// done closes once result and err are set.
	done chan struct{}
	// released closes once the verdict has left its conversation's queue. A
	// canceled verdict is done before it is released, so its successor still
	// waits for every earlier classification.
	released chan struct{}
	result   BlockResult
	err      error
}

// pendingVerdicts runs classifications beside the caller. Those that share a
// conversation are sent in the order they were started, and at most
// maxConcurrent are in flight at once.
type pendingVerdicts struct {
	slots         chan struct{}
	maxQueued     int
	maxBackground int

	mu          sync.Mutex
	tails       map[string]*verdict
	depths      map[string]int
	background  int
	outstanding int
	idle        []chan struct{}
	flushes     []*flushWaiter
}

type flushWaiter struct {
	unevaluated *OutcomesCompatibilityError
}

func (p *pendingVerdicts) enterFlush() *flushWaiter {
	p.mu.Lock()
	defer p.mu.Unlock()
	waiter := &flushWaiter{}
	p.flushes = append(p.flushes, waiter)
	return waiter
}

func (p *pendingVerdicts) leaveFlush(waiter *flushWaiter) *OutcomesCompatibilityError {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.flushes = slices.DeleteFunc(p.flushes, func(registered *flushWaiter) bool { return registered == waiter })
	return waiter.unevaluated
}

func newPendingVerdicts(maxConcurrent, maxQueued int) *pendingVerdicts {
	return &pendingVerdicts{
		slots:         make(chan struct{}, maxConcurrent),
		maxQueued:     maxQueued,
		maxBackground: maxConcurrent * maxQueued,
		tails:         make(map[string]*verdict),
		depths:        make(map[string]int),
	}
}

// submit starts a classification. A background one is never joined by its
// caller, so it is dropped once its conversation holds maxQueued or the
// client holds maxBackground of them. A joined one stops waiting for its turn
// when ctx is done.
func (p *pendingVerdicts) submit(
	ctx context.Context,
	conversation string,
	background bool,
	call func(context.Context) (BlockResult, error),
) *verdict {
	started := &verdict{done: make(chan struct{}), released: make(chan struct{})}
	p.mu.Lock()
	if background && (p.background >= p.maxBackground ||
		(conversation != "" && p.depths[conversation] >= p.maxQueued)) {
		p.mu.Unlock()
		close(started.done)
		close(started.released)
		return started
	}
	var previous *verdict
	if conversation != "" {
		previous = p.tails[conversation]
		p.tails[conversation] = started
		if background {
			p.depths[conversation]++
		}
	}
	if background {
		p.background++
	}
	p.outstanding++
	p.mu.Unlock()

	go p.run(ctx, conversation, background, previous, started, call)
	return started
}

// A caller may cancel with a custom cause. Keep errors.Is compatible with
// the context error as well as the caller's reason for cancellation.
func queuedCancellation(ctx context.Context) error {
	cause := context.Cause(ctx)
	if errors.Is(cause, ctx.Err()) {
		return cause
	}
	return errors.Join(ctx.Err(), cause)
}

func (p *pendingVerdicts) run(
	ctx context.Context,
	conversation string,
	background bool,
	previous *verdict,
	started *verdict,
	call func(context.Context) (BlockResult, error),
) {
	// A verdict observer can flush this client. Deliver it after releasing
	// the classification slot and removing the verdict from the drain.
	var observer func()
	var classified bool
	defer func() {
		p.finish(conversation, started, background)
		close(started.released)
		if classified {
			// An observer may end this goroutine with runtime.Goexit.
			// Always wake the caller after the observer finishes.
			defer close(started.done)
			if observer != nil {
				observer()
			}
		}
	}()
	if previous != nil {
		select {
		case <-previous.released:
		case <-ctx.Done():
			started.err = queuedCancellation(ctx)
			close(started.done)
			<-previous.released
			return
		}
	}
	select {
	case p.slots <- struct{}{}:
	case <-ctx.Done():
		started.err = queuedCancellation(ctx)
		close(started.done)
		return
	}
	// When cancellation and capacity are both ready, select may grant the slot.
	if ctx.Err() != nil {
		<-p.slots
		started.err = queuedCancellation(ctx)
		close(started.done)
		return
	}
	started.result, started.err = call(context.WithValue(ctx, queuedObserverKey{}, &observer))
	<-p.slots
	classified = true
	var unevaluated *OutcomesCompatibilityError
	if background && errors.As(started.err, &unevaluated) {
		p.mu.Lock()
		for _, waiter := range p.flushes {
			if waiter.unevaluated == nil {
				waiter.unevaluated = unevaluated
			}
		}
		p.mu.Unlock()
	}
}

func (p *pendingVerdicts) finish(conversation string, finished *verdict, background bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if background {
		p.background--
	}
	if conversation != "" {
		if background {
			if p.depths[conversation]--; p.depths[conversation] == 0 {
				delete(p.depths, conversation)
			}
		}
		if p.tails[conversation] == finished {
			delete(p.tails, conversation)
		}
	}
	if p.outstanding--; p.outstanding == 0 {
		for _, waiter := range p.idle {
			close(waiter)
		}
		p.idle = nil
	}
}

// drain waits until no classification is outstanding or ctx is done.
func (p *pendingVerdicts) drain(ctx context.Context) error {
	p.mu.Lock()
	if p.outstanding == 0 {
		p.mu.Unlock()
		return nil
	}
	waiter := make(chan struct{})
	p.idle = append(p.idle, waiter)
	p.mu.Unlock()
	select {
	case <-waiter:
		return nil
	case <-ctx.Done():
		p.forget(waiter)
		return ctx.Err()
	}
}

// forget removes a canceled drain registration. When the last classification
// finished first, finish already closed and cleared it, so nothing is left to
// remove.
func (p *pendingVerdicts) forget(waiter chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if i := slices.Index(p.idle, waiter); i >= 0 {
		p.idle = slices.Delete(p.idle, i, i+1)
	}
	if len(p.idle) == 0 {
		p.idle = nil
	}
}
