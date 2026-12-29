// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
)

// Protect runs operation while text is classified, instead of waiting for
// the verdict first. It accepts the same options as Classify.
//
// In Block mode, including the Block default when no mode is set, the result
// is withheld until the verdict arrives. An operation that fails before the
// verdict arrives returns its error once the verdict is in, or the block when
// the verdict blocks, and no outcome handler runs. A blocking decision returns
// FirewallBlockedError and cancels the context passed to operation, so an
// operation that honors its context stops early. Protect waits for operation
// to return before it reports the block. When ctx is done, Protect stops
// waiting for its turn in the queue and returns the context's error. In Shadow and Warn the result is
// returned as soon as operation finishes and the classification completes in
// the background; call Flush to wait for it.
//
// In Block mode a triggered outcome no rule declares blocks before any
// handler runs. Otherwise each triggered outcome's handler runs: the client's
// OutcomeRule handlers and the call's WithOutcomes handlers, rules without a
// prompt first and then custom outcomes, each in declared order. A rule
// without a handler blocks at its place. The operation keeps running while
// they do; a handler that does not continue,
// or that fails, cancels the operation's context the same way a block does.
// A handler's panic is raised again on the caller's goroutine. The context
// Protect gives the first handler derives from ctx and ends when Protect
// returns; a later handler gets the context the one before passed to next.
//
// Use Protect only for an operation whose effect can be discarded. Classify
// the arguments of a tool that writes with Classify before running it.
func Protect[T any](
	ctx context.Context,
	f *Firewall,
	text string,
	operation func(context.Context) (T, error),
	opts ...ClassifyOption,
) (T, error) {
	return ProtectWithOutput(ctx, f, text, operation, nil, opts...)
}

// ProtectWithOutput is Protect with a second check: output extracts the text
// of a successful result before return. Block waits for the HookLLMOutput
// verdict. Shadow and Warn queue the check. A nil output skips it.
func ProtectWithOutput[T any](
	ctx context.Context,
	f *Firewall,
	text string,
	operation func(context.Context) (T, error),
	output func(T) string,
	opts ...ClassifyOption,
) (T, error) {
	var zero T
	input, err := snapshotClassifyConfig(newClassifyConfig(opts))
	if err != nil {
		return zero, err
	}
	mode, err := f.effectiveMode(input.mode, input.shadowMode)
	if err != nil {
		return zero, err
	}
	conversation := conversationID(input.metadata)
	generated := classifyConfig{
		hook:       HookLLMOutput,
		metadata:   input.metadata,
		mode:       input.mode,
		shadowMode: input.shadowMode,
		review:     input.review,
		outcomes:   input.outcomes,
	}
	inputRules, err := f.rules(input)
	if err != nil {
		return zero, err
	}
	outputRules, err := f.rules(generated)
	if err != nil {
		return zero, err
	}

	if mode == ModeShadow || mode == ModeWarn {
		background := withBackgroundRetries(context.WithoutCancel(ctx))
		f.pending.submit(background, conversation, true, func(ctx context.Context) (BlockResult, error) {
			return f.classifyConfigured(ctx, text, input)
		})
		result, err := operation(ctx)
		if err != nil {
			return zero, err
		}
		if output != nil {
			generatedText := output(result)
			f.pending.submit(background, conversation, true, func(ctx context.Context) (BlockResult, error) {
				return f.classifyConfigured(ctx, generatedText, generated)
			})
		}
		return result, nil
	}
	checkedRules := [][]outcomeRule{inputRules}
	if output != nil {
		checkedRules = append(checkedRules, outputRules)
	}
	if err := matchResultType[T](checkedRules...); err != nil {
		return zero, err
	}

	operationCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	handlersCtx, stopHandlers := context.WithCancelCause(ctx)
	defer stopHandlers(nil)
	verdictOf := func(text string, cfg classifyConfig) *verdict {
		return f.pending.submit(ctx, conversation, false, func(ctx context.Context) (BlockResult, error) {
			event, err := f.classified(ctx, text, cfg)
			return event.Result, err
		})
	}
	pending := verdictOf(text, input)
	var (
		operated    = make(chan struct{})
		operationT  T
		operationEr error
		decided     = make(chan struct{})
		result      T
		resultErr   error
		joined      bool
		panicked    any
		enforcing   bool
	)
	var stage atomic.Int32
	go func() {
		defer close(decided)
		defer func() {
			if recovered := recover(); recovered != nil {
				panicked = recovered
				cancel(errHandlerPanicked)
			} else if enforcing {
				resultErr = errHandlerExited
				cancel(errHandlerExited)
			}
		}()
		<-pending.done
		if f.verdictArrived != nil {
			f.verdictArrived()
		}
		if !stage.CompareAndSwap(awaitingVerdict, deciding) {
			return
		}
		if pending.err != nil {
			resultErr = pending.err
			cancel(pending.err)
			return
		}
		enforcing = true
		result, resultErr = enforceOutcomes(handlersCtx, inputRules, outcomeEvent(pending.result, text, input), cancel,
			func(ctx context.Context) (T, error) {
				select {
				case <-operated:
				case <-ctx.Done():
					cancel(context.Cause(ctx))
					<-operated
				}
				joined = true
				return operationT, operationEr
			})
		enforcing = false
		switch {
		case resultErr != nil:
			cancel(resultErr)
		case !joined:
			cancel(errResultReplaced)
		}
	}()
	func() {
		returned := false
		defer func() {
			verdictTaken := false
			if !returned {
				operationEr = errOperationDidNotReturn
				verdictTaken = !stage.CompareAndSwap(awaitingVerdict, abandoned)
			}
			close(operated)
			if verdictTaken {
				cancel(errOperationDidNotReturn)
				stopHandlers(errOperationDidNotReturn)
				<-decided
			}
		}()
		operationT, operationEr = operation(operationCtx)
		returned = true
	}()
	if operationEr != nil && abandon(pending, &stage) {
		<-pending.done
		switch {
		case pending.err != nil:
			return zero, pending.err
		case blocks(pending.result):
			return zero, outcomeEvent(pending.result, text, input).blocked()
		}
		return zero, operationEr
	}
	<-decided
	if panicked != nil {
		panic(panicked)
	}
	if resultErr != nil {
		return zero, resultErr
	}
	if !joined || output == nil {
		return result, nil
	}
	generatedText := output(result)
	checked := verdictOf(generatedText, generated)
	<-checked.done
	if checked.err != nil {
		return zero, checked.err
	}
	return enforceOutcomes(handlersCtx, outputRules, outcomeEvent(checked.result, generatedText, generated), cancel,
		func(context.Context) (T, error) { return result, nil })
}

var (
	errResultReplaced        = errors.New("firewall: an outcome handler replaced the result")
	errHandlerPanicked       = errors.New("firewall: an outcome handler panicked")
	errHandlerExited         = errors.New("firewall: an outcome handler exited its goroutine without returning")
	errOperationDidNotReturn = errors.New("firewall: the protected operation did not return")
)

const (
	awaitingVerdict int32 = iota
	deciding
	abandoned
)

func abandon(pending *verdict, stage *atomic.Int32) bool {
	select {
	case <-pending.done:
		return false
	default:
		return stage.CompareAndSwap(awaitingVerdict, abandoned)
	}
}

func outcomeEvent(result BlockResult, text string, cfg classifyConfig) OutcomeContext {
	hook := cfg.hook
	if hook == "" {
		hook = HookUnknown
	}
	event := OutcomeContext{Result: result, Hook: hook, Text: sanitizeText(text), ToolName: cfg.toolName}
	if cfg.metadata != nil {
		event.Metadata = *cfg.metadata
	}
	return event
}

func (e OutcomeContext) blocked() *FirewallBlockedError {
	return &FirewallBlockedError{PromptText: e.Text, Hook: e.Hook, ToolName: e.ToolName, Result: e.Result}
}

func copyGovernanceDecision(decision *GovernanceDecision) *GovernanceDecision {
	if decision == nil {
		return nil
	}
	copied := *decision
	if decision.Resource != nil {
		resource := *decision.Resource
		copied.Resource = &resource
	}
	return &copied
}

func blocks(result BlockResult) bool {
	return result.Action != ActionAllow && (result.Mode == "" || result.Mode == ModeBlock)
}

// snapshotClassifyConfig detaches a request from caller-owned metadata and
// governance values, so a classification that outlives Protect never reads
// data its caller may reuse.
func snapshotClassifyConfig(cfg classifyConfig) (classifyConfig, error) {
	if cfg.metadata != nil {
		metadata, err := copyMetadata(*cfg.metadata)
		if err != nil {
			return classifyConfig{}, err
		}
		cfg.metadata = &metadata
	}
	if cfg.governance != nil {
		governance := *cfg.governance
		if governance.Resource != nil {
			resource := *governance.Resource
			governance.Resource = &resource
		}
		cfg.governance = &governance
	}
	return cfg, nil
}

// Flush waits for every check that Protect submitted on the client and that
// has not finished, foreground or background, or until ctx is done. Classify
// and ClassifyBatch calls are not tracked, and Flush does not wait for the
// operation that Protect runs. Queued OnClassify callbacks run after their
// checks leave the queue, so callbacks may call Flush themselves.
//
// Flush returns an OutcomesCompatibilityError when a background check's
// custom outcomes were not evaluated: to every Flush waiting when the check
// failed, joined with ctx's error when ctx ended first. A later Flush does
// not return it.
func (f *Firewall) Flush(ctx context.Context) error {
	waiter := f.pending.enterFlush()
	err := f.pending.drain(ctx)
	if unevaluated := f.pending.leaveFlush(waiter); unevaluated != nil {
		if err == nil {
			return unevaluated
		}
		return errors.Join(unevaluated, err)
	}
	return err
}

func copyMetadata(metadata ClassificationMetadata) (ClassificationMetadata, error) {
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return nil, fmt.Errorf("firewall: marshal metadata: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var copied ClassificationMetadata
	if err := decoder.Decode(&copied); err != nil {
		return nil, fmt.Errorf("firewall: copy metadata: %w", err)
	}
	return copied, nil
}

func conversationID(metadata *ClassificationMetadata) string {
	if metadata == nil {
		return ""
	}
	id, _ := (*metadata)["conversationId"].(string)
	return id
}
