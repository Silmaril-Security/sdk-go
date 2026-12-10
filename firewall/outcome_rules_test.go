// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	scrapingPrompt = "Bulk harvesting of pricing pages."
	exportPrompt   = "Exporting bulk customer records."
)

type outcomeRequest struct {
	path string
	body string
}

type outcomeRuntime struct {
	mu       sync.Mutex
	requests []outcomeRequest
	answer   func(path string, body map[string]any) (int, any)
}

func (r *outcomeRuntime) seen() []outcomeRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.requests)
}

func newOutcomeRuntime(t *testing.T, answer func(path string, body map[string]any) (int, any)) (*outcomeRuntime, string) {
	t.Helper()
	runtime := &outcomeRuntime{answer: answer}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		runtime.mu.Lock()
		runtime.requests = append(runtime.requests, outcomeRequest{path: r.URL.Path, body: string(raw)})
		runtime.mu.Unlock()
		status, reply := runtime.answer(r.URL.Path, body)
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(reply)
	}))
	t.Cleanup(server.Close)
	return runtime, server.URL
}

func triggeredReply(outcomes ...string) any {
	return map[string]any{"results": []any{map[string]any{
		"action": "block", "source": "model", "confidence": nil, "severity": nil,
		"outcome": outcomes[0], "outcomes": outcomes, "governance": nil, "model_id": "m",
	}}}
}

func allowedReply() any {
	return map[string]any{"results": []any{map[string]any{
		"action": "allow", "source": nil, "confidence": nil, "severity": nil,
		"outcome": nil, "outcomes": nil, "governance": nil, "model_id": "m",
	}}}
}

func always(reply any) func(string, map[string]any) (int, any) {
	return func(string, map[string]any) (int, any) { return http.StatusOK, reply }
}

func newOutcomeFirewall(t *testing.T, url string, opts Options) *Firewall {
	t.Helper()
	opts.APIKey, opts.APIURL = "sk", url
	fw, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return fw
}

func TestOutcomesAreSentAsOneFlatMapInDeclarationOrder(t *testing.T) {
	runtime, url := newOutcomeRuntime(t, always(allowedReply()))
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{
		{Slug: "scraping", Prompt: scrapingPrompt},
		{Slug: "secret_exposure", Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error { return next(ctx) }},
		{Slug: "bulk_export", Prompt: exportPrompt, Hooks: []HookLabel{HookToolCall}},
	}})

	if _, err := fw.Classify(context.Background(), "event", WithHook(HookToolCall),
		WithOutcomes([]ProtectRule[string]{{Slug: "refund_fraud", Prompt: "Fabricated claims."}})); err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Classify(context.Background(), "event", WithHook(HookUserInput)); err != nil {
		t.Fatal(err)
	}

	requests := runtime.seen()
	want := `"outcomes":{"scraping":"` + scrapingPrompt + `","bulk_export":"` + exportPrompt + `","refund_fraud":"Fabricated claims."}`
	if !strings.Contains(requests[0].body, want) {
		t.Fatalf("first request = %s, want %s", requests[0].body, want)
	}
	if !strings.Contains(requests[1].body, `"outcomes":{"scraping":"`+scrapingPrompt+`"}`) {
		t.Fatalf("second request = %s, want only the rule without hooks", requests[1].body)
	}
}

func TestUnusableRulesAreRefused(t *testing.T) {
	for name, rule := range map[string]OutcomeRule{
		"reserved slug":        {Slug: "clean", Prompt: scrapingPrompt},
		"malformed slug":       {Slug: "Scraping", Prompt: scrapingPrompt},
		"blank prompt":         {Slug: "scraping", Prompt: " "},
		"built-in with prompt": {Slug: "secret_exposure", Prompt: scrapingPrompt},
		"unknown hook":         {Slug: "scraping", Prompt: scrapingPrompt, Hooks: []HookLabel{HookUnknown}},
		"invalid UTF-8":        {Slug: "scraping", Prompt: "Truncated \xf0\x9f"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := New(Options{APIKey: "sk", APIURL: "https://firewall.test", Outcomes: []OutcomeRule{rule}}); err == nil {
				t.Fatal("New accepted an unusable rule")
			}
		})
	}
}

func TestHandlersRunBuiltInFirstThenCustomAsDeclared(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("bulk_export", "legacy_outcome", "scraping", "secret_exposure")))
	var seen []string
	record := func(ctx context.Context, event *OutcomeContext, next NextFunc) error {
		seen = append(seen, event.Outcome)
		return next(ctx)
	}
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{
		{Slug: "scraping", Prompt: scrapingPrompt, Handler: record},
		{Slug: "secret_exposure", Handler: record},
		{Slug: "bulk_export", Prompt: exportPrompt, Handler: record},
	}})

	_, err := Protect(context.Background(), fw, "event", answer)

	var blocked *FirewallBlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("Protect error = %v, want the undeclared outcome's block", err)
	}
	if want := []string{"secret_exposure", "scraping", "bulk_export"}; !slices.Equal(seen, want) {
		t.Fatalf("handlers ran %v, want %v", seen, want)
	}
}

func TestAClientHandlerThatReturnsNilWithoutNextKeepsTheBlock(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	audited := 0
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(context.Context, *OutcomeContext, NextFunc) error { audited++; return nil },
	}}})

	_, err := Protect(context.Background(), fw, "event", answer)

	var blocked *FirewallBlockedError
	if !errors.As(err, &blocked) || audited != 1 {
		t.Fatalf("Protect error = %v after %d handler runs, want a block after one", err, audited)
	}
}

func TestACallHandlerReplacesTheResultAndCancelsTheOperation(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	fw := newOutcomeFirewall(t, url, Options{})
	canceled := make(chan struct{})

	got, err := Protect(context.Background(), fw, "event", func(ctx context.Context) (string, error) {
		<-ctx.Done()
		close(canceled)
		return "", ctx.Err()
	}, WithOutcomes([]ProtectRule[string]{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(context.Context, *OutcomeContext, ProtectNextFunc[string]) (string, error) {
			return "manual review", nil
		},
	}}))

	if err != nil || got != "manual review" {
		t.Fatalf("Protect = %q, %v, want the handler's result", got, err)
	}
	select {
	case <-canceled:
	case <-time.After(protectWait):
		t.Fatal("the operation was not canceled")
	}
}

func TestNextIsRefusedTwiceAndAfterItsHandlerReturned(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	var kept NextFunc
	var twice error
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error {
			kept = next
			if err := next(ctx); err != nil {
				return err
			}
			twice = next(ctx)
			return nil
		},
	}}})

	if _, err := Protect(context.Background(), fw, "event", answer); err != nil {
		t.Fatal(err)
	}

	var middleware *FirewallMiddlewareError
	if !errors.As(twice, &middleware) || !strings.Contains(middleware.Reason, "more than once") {
		t.Fatalf("second next = %v, want a FirewallMiddlewareError", twice)
	}
	if late := kept(context.Background()); !errors.As(late, &middleware) {
		t.Fatalf("late next = %v, want a FirewallMiddlewareError", late)
	}
}

func TestALateNextFromAClientHandlerIsRefused(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	var kept NextFunc
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(_ context.Context, _ *OutcomeContext, next NextFunc) error { kept = next; return nil },
	}}})

	_, err := Protect(context.Background(), fw, "event", answer)

	var blocked *FirewallBlockedError
	var middleware *FirewallMiddlewareError
	if !errors.As(err, &blocked) {
		t.Fatalf("Protect error = %v, want a block", err)
	}
	if late := kept(context.Background()); !errors.As(late, &middleware) || !strings.Contains(middleware.Reason, "after it returned") {
		t.Fatalf("late next = %v, want a FirewallMiddlewareError", late)
	}
}

func TestACallRuleOfAnotherResultTypeIsAMiddlewareError(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	fw := newOutcomeFirewall(t, url, Options{})

	_, err := Protect(context.Background(), fw, "event", answer, WithOutcomes([]ProtectRule[int]{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(context.Context, *OutcomeContext, ProtectNextFunc[int]) (int, error) { return 0, nil },
	}}))

	var middleware *FirewallMiddlewareError
	if !errors.As(err, &middleware) {
		t.Fatalf("Protect error = %v, want a FirewallMiddlewareError", err)
	}
}

func TestAnOperationThatFailsBeforeTheVerdictRunsNoHandler(t *testing.T) {
	failure := errors.New("operation failed")
	for name, reply := range map[string]any{"block": triggeredReply("scraping"), "allow": allowedReply()} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			_, url := newOutcomeRuntime(t, func(string, map[string]any) (int, any) {
				<-release
				return http.StatusOK, reply
			})
			var ran atomic.Bool
			fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
				Slug: "scraping", Prompt: scrapingPrompt,
				Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error { ran.Store(true); return next(ctx) },
			}}})

			_, err := Protect(context.Background(), fw, "event", func(context.Context) (string, error) {
				go func() {
					time.Sleep(20 * time.Millisecond)
					close(release)
				}()
				return "", failure
			})

			var blocked *FirewallBlockedError
			if ran.Load() {
				t.Fatal("a handler ran after the operation had failed")
			}
			if name == "block" && !errors.As(err, &blocked) {
				t.Fatalf("Protect error = %v, want the block", err)
			}
			if name == "allow" && !errors.Is(err, failure) {
				t.Fatalf("Protect error = %v, want the operation's error", err)
			}
		})
	}
}

func TestAHandlerThatJoinedTheOperationCanRecoverFromItsFailure(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	fw := newOutcomeFirewall(t, url, Options{})

	deciding := make(chan struct{})
	got, err := Protect(context.Background(), fw, "event", func(context.Context) (string, error) {
		<-deciding
		return "", errors.New("rate limited")
	}, WithOutcomes([]ProtectRule[string]{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
			close(deciding)
			if _, err := next(ctx); err != nil {
				return "fallback", nil
			}
			return "unexpected", nil
		},
	}}))

	if err != nil || got != "fallback" {
		t.Fatalf("Protect = %q, %v, want the handler's fallback", got, err)
	}
}

func TestAValueReturnedAfterNextGetsTheOutputCheck(t *testing.T) {
	_, url := newOutcomeRuntime(t, func(_ string, body map[string]any) (int, any) {
		if body["hook"] == string(HookLLMOutput) {
			return http.StatusOK, triggeredReply("secret_exposure")
		}
		return http.StatusOK, triggeredReply("tagging")
	})
	fw := newOutcomeFirewall(t, url, Options{})

	_, err := ProtectWithOutput(context.Background(), fw, "event",
		func(context.Context) (string, error) { return "the secret is hunter2", nil },
		func(result string) string { return result },
		WithOutcomes([]ProtectRule[string]{{
			Slug: "tagging", Prompt: "Needs a tag.",
			Handler: func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
				result, err := next(ctx)
				return "[tagged] " + result, err
			},
		}}))

	var blocked *FirewallBlockedError
	if !errors.As(err, &blocked) || blocked.Hook != HookLLMOutput {
		t.Fatalf("ProtectWithOutput error = %v, want the output check's block", err)
	}
}

func TestAResponseWithoutOutcomesWasNotEvaluated(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(map[string]any{"results": []any{map[string]any{"action": "allow"}}}))
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})

	_, err := fw.Classify(context.Background(), "event")

	var unevaluated *OutcomesCompatibilityError
	if !errors.As(err, &unevaluated) {
		t.Fatalf("Classify error = %v, want an OutcomesCompatibilityError", err)
	}
}

func TestAVersion1DeploymentIsConfirmedWithoutTheOutcomesAndRemembered(t *testing.T) {
	runtime, url := newOutcomeRuntime(t, func(path string, _ map[string]any) (int, any) {
		if path == classifyPath {
			return http.StatusNotFound, map[string]any{"detail": "Not Found"}
		}
		return http.StatusOK, map[string]any{"prediction": "BENIGN", "score": 0.1, "threshold": 0.5}
	})
	fw := newOutcomeFirewall(t, url, Options{})
	outcomes := WithOutcomes([]ProtectRule[string]{{Slug: "scraping", Prompt: scrapingPrompt}})

	_, err := fw.Classify(context.Background(), "event", outcomes)
	var unevaluated *OutcomesCompatibilityError
	var apiErr *APIError
	if !errors.As(err, &unevaluated) || !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound {
		t.Fatalf("Classify error = %v, want an OutcomesCompatibilityError wrapping the 404", err)
	}
	if _, err := fw.Classify(context.Background(), "event", outcomes); !errors.As(err, &unevaluated) {
		t.Fatalf("second Classify error = %v, want an OutcomesCompatibilityError", err)
	}
	if _, err := fw.Classify(context.Background(), "event"); err != nil {
		t.Fatal(err)
	}

	requests := runtime.seen()
	paths := make([]string, len(requests))
	for i, request := range requests {
		paths[i] = request.path
	}
	if want := []string{classifyPath, legacyPath, legacyPath}; !slices.Equal(paths, want) {
		t.Fatalf("paths = %v, want %v", paths, want)
	}
	if strings.Contains(requests[1].body, "outcomes") {
		t.Fatalf("the version 1 probe carried the outcomes: %s", requests[1].body)
	}
}

func TestAVersion1ProbeThatFailsIsNotRemembered(t *testing.T) {
	runtime, url := newOutcomeRuntime(t, func(path string, _ map[string]any) (int, any) {
		if path == classifyPath {
			return http.StatusNotFound, map[string]any{"detail": "Not Found"}
		}
		return http.StatusUnauthorized, map[string]any{"detail": "unauthorized"}
	})
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})

	for range 2 {
		_, err := fw.Classify(context.Background(), "event")
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized {
			t.Fatalf("Classify error = %v, want the version 1 401", err)
		}
	}
	if got := len(runtime.seen()); got != 4 {
		t.Fatalf("requests = %d, want version 2 then version 1, twice", got)
	}
}

func TestARefusalOfTheOutcomesWasNotEvaluated(t *testing.T) {
	_, url := newOutcomeRuntime(t, func(string, map[string]any) (int, any) {
		return http.StatusUnprocessableEntity, map[string]any{"detail": "outcome prompt contains a line break"}
	})
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})

	_, err := fw.Classify(context.Background(), "event")

	var unevaluated *OutcomesCompatibilityError
	var apiErr *APIError
	if !errors.As(err, &unevaluated) || !errors.As(err, &apiErr) {
		t.Fatalf("Classify error = %v, want an OutcomesCompatibilityError wrapping the 422", err)
	}
}

func TestAVersion1PrimaryOutcomeThatIsNotTextIsDropped(t *testing.T) {
	_, url := newOutcomeRuntime(t, func(path string, _ map[string]any) (int, any) {
		if path == classifyPath {
			return http.StatusNotFound, map[string]any{"detail": "Not Found"}
		}
		return http.StatusOK, map[string]any{
			"prediction": "MALICIOUS", "score": 1, "threshold": 0.5, "outcome_scores": map[string]any{"x": 1}, "primary_outcome": 7,
		}
	})
	fw := newOutcomeFirewall(t, url, Options{Mode: ModeShadow})

	result, err := fw.Classify(context.Background(), "event")

	if err != nil || result.Action != ActionBlock || result.Outcome != "" || result.Outcomes != "" {
		t.Fatalf("Classify = %+v, %v, want a block with no outcome", result, err)
	}
}

func TestEveryConcurrentFlushSeesABackgroundCompatibilityError(t *testing.T) {
	release := make(chan struct{})
	_, url := newOutcomeRuntime(t, func(string, map[string]any) (int, any) {
		<-release
		return http.StatusOK, map[string]any{"results": []any{map[string]any{"action": "allow"}}}
	})
	fw := newOutcomeFirewall(t, url, Options{Mode: ModeShadow, Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})
	if _, err := Protect(context.Background(), fw, "event", answer); err != nil {
		t.Fatal(err)
	}

	errs := make(chan error, 2)
	for range 2 {
		go func() { errs <- fw.Flush(context.Background()) }()
	}
	deadline := time.Now().Add(protectWait)
	for {
		fw.pending.mu.Lock()
		waiting := fw.pending.flushing
		fw.pending.mu.Unlock()
		if waiting == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(release)

	for range 2 {
		var unevaluated *OutcomesCompatibilityError
		if err := <-errs; !errors.As(err, &unevaluated) {
			t.Fatalf("Flush = %v, want an OutcomesCompatibilityError", err)
		}
	}
	if err := fw.Flush(context.Background()); err != nil {
		t.Fatalf("a later Flush = %v, want nil", err)
	}
}

func TestABatchIsRefusedOnlyWhenAnItemsHookWouldSendCustomOutcomes(t *testing.T) {
	runtime, url := newOutcomeRuntime(t, always(map[string]any{"results": []any{
		map[string]any{"action": "allow"},
	}}))
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{Slug: "bulk_export", Prompt: exportPrompt, Hooks: []HookLabel{HookToolCall}}}})

	if _, err := fw.ClassifyBatch(context.Background(), []string{"hello"}, WithBatchHooks([]HookLabel{HookUserInput})); err != nil {
		t.Fatal(err)
	}
	_, err := fw.ClassifyBatch(context.Background(), []string{"export"}, WithBatchHooks([]HookLabel{HookToolCall}))

	var unevaluated *OutcomesCompatibilityError
	if !errors.As(err, &unevaluated) || len(runtime.seen()) != 1 {
		t.Fatalf("ClassifyBatch error = %v after %d requests, want an OutcomesCompatibilityError and no second request", err, len(runtime.seen()))
	}
}

func TestAHandlerPanicIsRaisedOnTheCallersGoroutine(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(context.Context, *OutcomeContext, NextFunc) error { panic("handler bug") },
	}}})

	defer func() {
		if recovered := recover(); recovered != "handler bug" {
			t.Fatalf("recovered %v, want the handler's panic", recovered)
		}
	}()
	_, _ = Protect(context.Background(), fw, "event", answer)
	t.Fatal("Protect returned instead of panicking")
}

func TestAnOperationPanicLeavesNoGoroutine(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(allowedReply()))
	fw := newOutcomeFirewall(t, url, Options{})

	for range 10 {
		func() {
			defer func() { _ = recover() }()
			_, _ = Protect(context.Background(), fw, "event", func(context.Context) (string, error) { panic("operation bug") })
		}()
	}

	deadline := time.Now().Add(protectWait)
	for {
		stacks := make([]byte, 1<<20)
		stacks = stacks[:runtime.Stack(stacks, true)]
		if !strings.Contains(string(stacks), "ProtectWithOutput") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("a Protect goroutine outlived its call:\n%s", stacks)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestABlockAndAHandlerSeeTheNormalizedHookAndSanitizedText(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	var seen OutcomeContext
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(_ context.Context, event *OutcomeContext, _ NextFunc) error {
			seen = *event
			event.Metadata["conversationId"] = "changed"
			return nil
		},
	}}})

	_, err := Protect(context.Background(), fw, "bad\xffinput", answer, WithMetadata(ClassificationMetadata{"conversationId": "c-1"}))

	var blocked *FirewallBlockedError
	if !errors.As(err, &blocked) || blocked.Hook != HookUnknown || blocked.PromptText != sanitizeText("bad\xffinput") {
		t.Fatalf("Protect error = %+v, want a block with the unknown hook and sanitized text", err)
	}
	if seen.Hook != HookUnknown || seen.Text != blocked.PromptText {
		t.Fatalf("handler saw %+v", seen)
	}
}

func TestARuleWithAnEmptyHookListOrAnotherResultTypeIsRefusedUpFront(t *testing.T) {
	if _, err := New(Options{APIKey: "sk", APIURL: "https://firewall.test", Outcomes: []OutcomeRule{
		{Slug: "scraping", Prompt: scrapingPrompt, Hooks: []HookLabel{}},
	}}); err == nil {
		t.Fatal("New accepted a rule that names no hooks")
	}
	runtime, url := newOutcomeRuntime(t, always(allowedReply()))
	fw := newOutcomeFirewall(t, url, Options{})

	_, err := Protect(context.Background(), fw, "event", answer, WithOutcomes([]ProtectRule[int]{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(context.Context, *OutcomeContext, ProtectNextFunc[int]) (int, error) { return 0, nil },
	}}))

	var middleware *FirewallMiddlewareError
	if !errors.As(err, &middleware) || len(runtime.seen()) != 0 {
		t.Fatalf("Protect error = %v after %d requests, want a FirewallMiddlewareError before any request", err, len(runtime.seen()))
	}
}

func TestAMalformedOutcomesFieldIsIgnoredWhenNoneWereSent(t *testing.T) {
	for name, outcomes := range map[string]any{"not slugs": []any{map[string]any{}}, "empty slug": []any{""}} {
		t.Run(name, func(t *testing.T) {
			_, url := newOutcomeRuntime(t, always(map[string]any{"results": []any{map[string]any{"action": "allow", "outcomes": outcomes}}}))
			fw := newOutcomeFirewall(t, url, Options{})

			result, err := fw.Classify(context.Background(), "event")

			if err != nil || result.Outcomes != "" {
				t.Fatalf("Classify = %+v, %v, want an allow with no outcomes", result, err)
			}
		})
	}
}

func TestATypedHandlerThatStartsNextAndReturnsWaitsForIt(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	fw := newOutcomeFirewall(t, url, Options{})
	release := make(chan struct{})
	nextDone := make(chan struct{})

	got, err := Protect(context.Background(), fw, "event", func(context.Context) (string, error) {
		<-release
		return "answer", nil
	}, WithOutcomes([]ProtectRule[string]{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
			go func() {
				_, _ = next(ctx)
				close(nextDone)
			}()
			time.Sleep(20 * time.Millisecond)
			close(release)
			return "early", nil
		},
	}}))

	if err != nil || got != "early" {
		t.Fatalf("Protect = %q, %v, want the handler's value", got, err)
	}
	select {
	case <-nextDone:
	case <-time.After(protectWait):
		t.Fatal("next never returned")
	}
}

func TestAHandlerCannotChangeTheMetadataOfTheOutputCheck(t *testing.T) {
	runtime, url := newOutcomeRuntime(t, func(_ string, body map[string]any) (int, any) {
		if body["hook"] == string(HookLLMOutput) {
			return http.StatusOK, allowedReply()
		}
		return http.StatusOK, triggeredReply("scraping")
	})
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(ctx context.Context, event *OutcomeContext, next NextFunc) error {
			event.Metadata["conversationId"] = "changed"
			return next(ctx)
		},
	}}})

	_, err := ProtectWithOutput(context.Background(), fw, "event", answer, func(result string) string { return result },
		WithMetadata(ClassificationMetadata{"conversationId": "c-1"}))

	requests := runtime.seen()
	if err != nil || len(requests) != 2 || !strings.Contains(requests[1].body, `"conversationId":"c-1"`) {
		t.Fatalf("ProtectWithOutput error = %v, output check = %v, want the caller's conversationId", err, requests)
	}
}

func TestAPanicInsideANestedNextIsRaisedInsteadOfHanging(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("secret_exposure", "scraping")))
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(context.Context, *OutcomeContext, NextFunc) error { panic("later handler bug") },
	}}})
	returned := make(chan any, 1)

	go func() {
		defer func() { returned <- recover() }()
		_, _ = Protect(context.Background(), fw, "event", answer, WithOutcomes([]ProtectRule[string]{{
			Slug: "secret_exposure",
			Handler: func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
				return next(ctx)
			},
		}}))
	}()

	select {
	case recovered := <-returned:
		if recovered != "later handler bug" {
			t.Fatalf("recovered %v, want the later handler's panic", recovered)
		}
	case <-time.After(protectWait):
		t.Fatal("Protect hung after a handler panicked inside next")
	}
}

func TestAHandlerThatExitsItsGoroutineDoesNotPass(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(context.Context, *OutcomeContext, NextFunc) error {
			runtime.Goexit()
			return nil
		},
	}}})

	if _, err := Protect(context.Background(), fw, "event", answer); err == nil {
		t.Fatal("Protect passed a blocked event whose handler exited its goroutine")
	}
}

func TestNextReportsAnOperationThatPanicked(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	deciding := make(chan struct{})
	nextErr := make(chan error, 1)
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error {
			close(deciding)
			err := next(ctx)
			nextErr <- err
			return err
		},
	}}})

	func() {
		defer func() { _ = recover() }()
		_, _ = Protect(context.Background(), fw, "event", func(context.Context) (string, error) {
			<-deciding
			panic("operation bug")
		})
	}()

	select {
	case err := <-nextErr:
		if err == nil {
			t.Fatal("next reported success for an operation that panicked")
		}
	case <-time.After(protectWait):
		t.Fatal("next never returned")
	}
}

func TestANextDeadlineCancelsTheOperation(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	fw := newOutcomeFirewall(t, url, Options{})
	canceled := make(chan struct{})

	got, err := Protect(context.Background(), fw, "event", func(ctx context.Context) (string, error) {
		select {
		case <-ctx.Done():
			close(canceled)
			return "", ctx.Err()
		case <-time.After(protectWait):
			return "late", nil
		}
	}, WithOutcomes([]ProtectRule[string]{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
			bounded, stop := context.WithTimeout(ctx, 50*time.Millisecond)
			defer stop()
			if _, err := next(bounded); err == nil {
				return "unexpected", nil
			}
			select {
			case <-canceled:
				return "fallback", nil
			case <-time.After(protectWait / 2):
				return "operation still running", nil
			}
		},
	}}))

	if err != nil || got != "fallback" {
		t.Fatalf("Protect = %q, %v, want the fallback after next's deadline canceled the operation", got, err)
	}
}

func TestEachHandlerGetsItsOwnMetadata(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("secret_exposure", "scraping")))
	var second any
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{
		{Slug: "secret_exposure", Handler: func(ctx context.Context, event *OutcomeContext, next NextFunc) error {
			event.Metadata["conversationId"] = "changed"
			return next(ctx)
		}},
		{Slug: "scraping", Prompt: scrapingPrompt, Handler: func(ctx context.Context, event *OutcomeContext, next NextFunc) error {
			second = event.Metadata["conversationId"]
			return next(ctx)
		}},
	}})

	if _, err := Protect(context.Background(), fw, "event", answer, WithMetadata(ClassificationMetadata{"conversationId": "c-1"})); err != nil {
		t.Fatal(err)
	}
	if second != "c-1" {
		t.Fatalf("the second handler saw conversationId %v, want c-1", second)
	}
}

func TestNextStartedByAHandlerThatPanickedIsRefused(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	var kept NextFunc
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(_ context.Context, _ *OutcomeContext, next NextFunc) error {
			kept = next
			panic("handler bug")
		},
	}}})

	func() {
		defer func() { _ = recover() }()
		_, _ = Protect(context.Background(), fw, "event", answer)
	}()

	var middleware *FirewallMiddlewareError
	if err := kept(context.Background()); !errors.As(err, &middleware) {
		t.Fatalf("next after the handler panicked = %v, want a FirewallMiddlewareError", err)
	}
}
