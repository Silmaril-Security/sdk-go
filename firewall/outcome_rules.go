// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// OutcomeContext is what an outcome handler sees about the event that
// triggered its outcome.
type OutcomeContext struct {
	// Outcome is the triggered outcome this handler is running for.
	Outcome string
	// Result is the verdict, with every triggered outcome in Result.Outcomes.
	Result   BlockResult
	Hook     HookLabel
	Text     string
	ToolName string
	Metadata ClassificationMetadata
}

// NextFunc continues to the next triggered outcome and finally to the
// protected operation. It may be called once. When ctx ends first, the
// operation's context is canceled and next returns once the operation does.
type NextFunc func(ctx context.Context) error

// OutcomeHandler runs when its outcome triggers in Block mode. Returning
// next(ctx) continues. Returning an error ends the call with that error.
// Returning nil without calling next leaves the block standing, because a
// client-level handler has no result to give in its place; use WithOutcomes
// for a handler that returns one. next can be called only while the handler
// runs.
type OutcomeHandler func(ctx context.Context, event *OutcomeContext, next NextFunc) error

// OutcomeRule declares one outcome for every call on a client. A rule with a
// Prompt declares a custom outcome. A rule without one handles the built-in
// outcome of that name, which the served model defines, and needs a Handler.
// The deployment refuses a custom slug that clashes with a built-in one.
// Rules are kept in the order given, and a slug can appear once.
type OutcomeRule struct {
	Slug   string
	Prompt string
	// Hooks limits the rule to calls with one of these hooks. Nil applies it
	// to every call; a non-nil empty list is rejected. While a rule with a
	// Prompt names hooks, a call without a hook returns an error; a rule
	// without one is not applied to that call.
	Hooks []HookLabel
	// Handler defaults to blocking.
	Handler OutcomeHandler
}

// ProtectNextFunc continues to the next triggered outcome and finally to the
// protected operation, whose result it returns. It may be called once. When
// ctx ends first, the operation's context is canceled and next returns the
// operation's result once it does.
type ProtectNextFunc[T any] func(ctx context.Context) (T, error)

// ProtectHandler runs when its outcome triggers in Block mode on a Protect
// call that returns T. Returning next(ctx) continues. Returning a value
// without calling next replaces the operation's result and cancels the
// operation; a value an input check's handler returns after next reached the
// operation still gets the output check.
// Returning an error ends the call with that error. next can be called only
// while the handler runs.
type ProtectHandler[T any] func(ctx context.Context, event *OutcomeContext, next ProtectNextFunc[T]) (T, error)

// ProtectRule declares one outcome for a Protect call that returns T, the
// same way OutcomeRule does.
type ProtectRule[T any] struct {
	Slug   string
	Prompt string
	Hooks  []HookLabel
	// Handler defaults to blocking.
	Handler ProtectHandler[T]
}

// WithOutcomes adds outcomes to one call, after the client's and any earlier
// WithOutcomes. A slug can appear once in rules. A rule that repeats an
// earlier rule's slug replaces it in place, unless it drops the earlier
// rule's prompt. Use it with Protect[T]
// and ProtectWithOutput[T] of the same T. Classify sends the prompts and runs
// no handler.
func WithOutcomes[T any](rules []ProtectRule[T]) ClassifyOption {
	layer := make([]outcomeRule, len(rules))
	for i, declared := range rules {
		layer[i] = outcomeRule{slug: declared.Slug, prompt: declared.Prompt, hooks: slices.Clone(declared.Hooks)}
		if declared.Handler != nil {
			layer[i].typed = declared.Handler
		}
	}
	return func(c *classifyConfig) {
		c.outcomes = append(c.outcomes, layer)
	}
}

var (
	outcomeSlug = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	ruleHooks   = []HookLabel{HookUserInput, HookSystemPrompt, HookToolCall, HookToolResponse, HookLLMOutput}
)

type outcomeRule struct {
	slug   string
	prompt string
	hooks  []HookLabel
	client OutcomeHandler
	typed  any
}

func (r outcomeRule) handled() bool {
	return r.client != nil || r.typed != nil
}

func matchResultType[T any](layers ...[]outcomeRule) error {
	for _, layer := range layers {
		for _, rule := range layer {
			if _, matches := rule.typed.(ProtectHandler[T]); rule.typed != nil && !matches {
				return wrongResultType(rule.slug)
			}
		}
	}
	return nil
}

func wrongResultType(slug string) error {
	return &FirewallMiddlewareError{Reason: fmt.Sprintf(
		"the %s rule was declared with WithOutcomes for another result type than this Protect call returns", slug,
	)}
}

func clientRules(declared []OutcomeRule) []outcomeRule {
	rules := make([]outcomeRule, len(declared))
	for i, rule := range declared {
		rules[i] = outcomeRule{slug: rule.Slug, prompt: rule.Prompt, hooks: slices.Clone(rule.Hooks), client: rule.Handler}
	}
	return rules
}

func mergeRules(layers ...[]outcomeRule) ([]outcomeRule, error) {
	var merged []outcomeRule
	for _, layer := range layers {
		for i, rule := range layer {
			if err := validateRule(rule); err != nil {
				return nil, err
			}
			if slices.ContainsFunc(layer[:i], func(earlier outcomeRule) bool { return earlier.slug == rule.slug }) {
				return nil, fmt.Errorf("firewall: outcome %q is declared more than once", rule.slug)
			}
			if at := slices.IndexFunc(merged, func(earlier outcomeRule) bool { return earlier.slug == rule.slug }); at >= 0 {
				if merged[at].prompt != "" && rule.prompt == "" {
					return nil, fmt.Errorf("firewall: custom outcome %q needs a prompt; an earlier layer declares it with one", rule.slug)
				}
				merged[at] = rule
			} else {
				merged = append(merged, rule)
			}
		}
	}
	return merged, nil
}

func validateRule(rule outcomeRule) error {
	switch {
	case !outcomeSlug.MatchString(rule.slug):
		return fmt.Errorf("firewall: %q is not a usable outcome slug", rule.slug)
	case rule.prompt == "":
		if !rule.handled() {
			return fmt.Errorf("firewall: outcome %q needs a prompt or a handler", rule.slug)
		}
	case isPythonBlank(rule.prompt):
		return fmt.Errorf("firewall: custom outcome %s needs a non-blank prompt", rule.slug)
	case !utf8.ValidString(rule.prompt):
		return fmt.Errorf("firewall: custom outcome %s prompt is not valid UTF-8 text", rule.slug)
	}
	if rule.hooks != nil && len(rule.hooks) == 0 {
		return fmt.Errorf("firewall: outcome %s names no hooks; leave Hooks nil to apply it to every call", rule.slug)
	}
	for _, hook := range rule.hooks {
		if !slices.Contains(ruleHooks, hook) {
			return fmt.Errorf("firewall: outcome %s names an unknown hook %q", rule.slug, hook)
		}
	}
	return nil
}

func rulesFor(rules []outcomeRule, hook HookLabel) ([]outcomeRule, error) {
	var applying []outcomeRule
	for _, rule := range rules {
		switch {
		case len(rule.hooks) == 0:
			applying = append(applying, rule)
		case hook == "" && rule.prompt != "":
			return nil, fmt.Errorf("firewall: custom outcome %q is limited to hooks; pass a hook", rule.slug)
		case slices.Contains(rule.hooks, hook):
			applying = append(applying, rule)
		}
	}
	return applying, nil
}

type wireOutcomes []outcomeRule

func customOutcomes(rules []outcomeRule) wireOutcomes {
	var sent wireOutcomes
	for _, rule := range rules {
		if rule.prompt != "" {
			sent = append(sent, rule)
		}
	}
	return sent
}

func (w wireOutcomes) MarshalJSON() ([]byte, error) {
	var object bytes.Buffer
	object.WriteByte('{')
	for i, rule := range w {
		if i > 0 {
			object.WriteByte(',')
		}
		slug, err := json.Marshal(rule.slug)
		if err != nil {
			return nil, err
		}
		prompt, err := json.Marshal(rule.prompt)
		if err != nil {
			return nil, err
		}
		object.Write(slug)
		object.WriteByte(':')
		object.Write(prompt)
	}
	object.WriteByte('}')
	return object.Bytes(), nil
}

// TriggeredOutcomes is the outcomes a verdict triggered, in the order the
// runtime reported them. It is a comparable value, so a BlockResult can still
// be compared with ==. Slugs returns the list.
type TriggeredOutcomes string

const outcomeSeparator = ","

func triggered(slugs []string) (TriggeredOutcomes, error) {
	for _, slug := range slugs {
		if slug == "" || strings.Contains(slug, outcomeSeparator) {
			return "", fmt.Errorf("firewall: response outcomes must be non-empty slugs, got %q", slug)
		}
	}
	return TriggeredOutcomes(strings.Join(slugs, outcomeSeparator)), nil
}

// Slugs returns the triggered outcomes, or nil when none did.
func (t TriggeredOutcomes) Slugs() []string {
	if t == "" {
		return nil
	}
	return strings.Split(string(t), outcomeSeparator)
}

// Has reports whether slug triggered.
func (t TriggeredOutcomes) Has(slug string) bool {
	return slices.Contains(t.Slugs(), slug)
}

// MarshalJSON writes the outcomes as the array the classify contract uses.
func (t TriggeredOutcomes) MarshalJSON() ([]byte, error) {
	return json.Marshal(t.Slugs())
}

// UnmarshalJSON reads an array of slugs, or null.
func (t *TriggeredOutcomes) UnmarshalJSON(data []byte) error {
	var slugs []string
	if err := json.Unmarshal(data, &slugs); err != nil {
		return err
	}
	read, err := triggered(slugs)
	*t = read
	return err
}

func triggeredOutcomes(result BlockResult) []string {
	slugs := result.Outcomes.Slugs()
	if result.Outcome != "" && !slices.Contains(slugs, string(result.Outcome)) {
		slugs = append(slugs, string(result.Outcome))
	}
	return slugs
}

func dispatchOrder(rules []outcomeRule, result BlockResult) []string {
	triggered := triggeredOutcomes(result)
	var order []string
	for _, slug := range triggered {
		handled := slices.ContainsFunc(rules, func(rule outcomeRule) bool { return rule.slug == slug && rule.handled() })
		if !handled && !slices.Contains(order, slug) {
			order = append(order, slug)
		}
	}
	for _, custom := range []bool{false, true} {
		for _, rule := range rules {
			if rule.handled() && (rule.prompt != "") == custom && slices.Contains(triggered, rule.slug) {
				order = append(order, rule.slug)
			}
		}
	}
	return order
}

func enforceOutcomes[T any](
	ctx context.Context,
	rules []outcomeRule,
	event OutcomeContext,
	abort context.CancelCauseFunc,
	proceed func(context.Context) (T, error),
) (T, error) {
	var zero T
	result := event.Result
	if !blocks(result) {
		return proceed(ctx)
	}
	blocked := event.blocked()
	triggered := dispatchOrder(rules, result)
	if (result.Governance != nil && result.Governance.Action == GovernanceBlock) || len(triggered) == 0 {
		return zero, blocked
	}
	metadata := make([]ClassificationMetadata, len(triggered))
	for i := range triggered {
		copied, err := copyMetadata(event.Metadata)
		if err != nil {
			return zero, err
		}
		if copied == nil {
			copied = ClassificationMetadata{}
		}
		metadata[i] = copied
	}
	var run func(index int) ProtectNextFunc[T]
	run = func(index int) ProtectNextFunc[T] {
		if index == len(triggered) {
			return proceed
		}
		return func(ctx context.Context) (T, error) {
			outcome := triggered[index]
			at := slices.IndexFunc(rules, func(rule outcomeRule) bool { return rule.slug == outcome })
			if at < 0 || !rules[at].handled() {
				return zero, blocked
			}
			handled := event
			handled.Outcome = outcome
			handled.Metadata = metadata[index]
			handled.Result.Governance = copyGovernanceDecision(event.Result.Governance)
			next := once(outcome, run(index+1))
			returned := false
			if rules[at].typed != nil {
				handler, matches := rules[at].typed.(ProtectHandler[T])
				if !matches {
					return zero, wrongResultType(outcome)
				}
				defer next.guard(abort, &returned)
				value, err := handler(ctx, &handled, next.call)
				returned = true
				next.settle(abort, err, true)
				return value, err
			}
			defer next.guard(abort, &returned)
			err := rules[at].client(ctx, &handled, func(ctx context.Context) error {
				_, err := next.call(ctx)
				return err
			})
			returned = true
			called, value, nextErr := next.settle(abort, err, false)
			switch {
			case err != nil:
				return zero, err
			case !called:
				return zero, blocked
			default:
				return value, nextErr
			}
		}
	}
	return run(0)(ctx)
}

type continuation[T any] struct {
	outcome  string
	proceed  ProtectNextFunc[T]
	mu       sync.Mutex
	called   bool
	finished bool
	done     chan struct{}
	value    T
	err      error
	panicked any
}

func once[T any](outcome string, proceed ProtectNextFunc[T]) *continuation[T] {
	return &continuation[T]{outcome: outcome, proceed: proceed, done: make(chan struct{})}
}

func (c *continuation[T]) call(ctx context.Context) (value T, err error) {
	var zero T
	c.mu.Lock()
	switch {
	case c.called:
		c.mu.Unlock()
		return zero, &FirewallMiddlewareError{Reason: fmt.Sprintf("the %s handler called next more than once", c.outcome)}
	case c.finished:
		c.mu.Unlock()
		return zero, &FirewallMiddlewareError{Reason: fmt.Sprintf("the %s handler called next after it returned", c.outcome)}
	}
	c.called = true
	c.err = errHandlerExited
	c.mu.Unlock()
	defer close(c.done)
	defer func() {
		if recovered := recover(); recovered != nil {
			c.panicked = recovered
			value, err = zero, errHandlerPanicked
		}
	}()
	c.value, c.err = c.proceed(ctx)
	return c.value, c.err
}

func (c *continuation[T]) end() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.finished = true
	return c.called
}

func (c *continuation[T]) join(abort context.CancelCauseFunc, failure error, replacing bool) bool {
	if failure != nil {
		abort(failure)
	}
	if !c.end() {
		return false
	}
	select {
	case <-c.done:
	default:
		if replacing {
			abort(errResultReplaced)
		}
		<-c.done
	}
	return true
}

func (c *continuation[T]) settle(abort context.CancelCauseFunc, failure error, replacing bool) (bool, T, error) {
	var zero T
	if !c.join(abort, failure, replacing) {
		return false, zero, nil
	}
	if c.panicked != nil {
		panic(c.panicked)
	}
	return true, c.value, c.err
}

func (c *continuation[T]) guard(abort context.CancelCauseFunc, returned *bool) {
	if recovered := recover(); recovered != nil {
		c.join(abort, errHandlerPanicked, false)
		panic(recovered)
	}
	if !*returned {
		c.settle(abort, errHandlerExited, false)
	}
}
