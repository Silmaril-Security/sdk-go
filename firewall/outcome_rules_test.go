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
	"unicode/utf8"
)

const (
	scrapingPrompt = "Bulk harvesting of pricing pages."
	exportPrompt   = "Exporting bulk customer records."
)

type outcomeRequest struct {
	path string
	body string
}

type rawReply []byte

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
		if raw, ok := reply.(rawReply); ok {
			_, _ = w.Write(raw)
			return
		}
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
		"malformed slug":             {Slug: "Scraping", Prompt: scrapingPrompt},
		"blank prompt":               {Slug: "scraping", Prompt: " "},
		"neither prompt nor handler": {Slug: "scraping"},
		"unknown hook":               {Slug: "scraping", Prompt: scrapingPrompt, Hooks: []HookLabel{HookUnknown}},
		"invalid UTF-8":              {Slug: "scraping", Prompt: "Truncated \xf0\x9f"},
		"separator-only prompt":      {Slug: "scraping", Prompt: "\x1c"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := New(Options{APIKey: "sk", APIURL: "https://firewall.test", Outcomes: []OutcomeRule{rule}}); err == nil {
				t.Fatal("New accepted an unusable rule")
			}
		})
	}
}

func TestAnyWellFormedSlugIsLeftToTheDeployment(t *testing.T) {
	handle := func(ctx context.Context, _ *OutcomeContext, next NextFunc) error { return next(ctx) }
	runtime, url := newOutcomeRuntime(t, always(allowedReply()))
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{
		{Slug: "information_disclosure", Prompt: scrapingPrompt},
		{Slug: "constructor", Prompt: exportPrompt},
		{Slug: "prompt_attack", Handler: handle},
		{Slug: "traditional_ai_abuse", Handler: handle},
	}})

	if _, err := fw.Classify(context.Background(), "event"); err != nil {
		t.Fatal(err)
	}
	want := `"outcomes":{"information_disclosure":"` + scrapingPrompt + `","constructor":"` + exportPrompt + `"}`
	if body := runtime.seen()[0].body; !strings.Contains(body, want) {
		t.Fatalf("request = %s, want %s", body, want)
	}
}
func TestHandlersRunRulesWithoutAPromptFirstThenCustomAsDeclared(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("bulk_export", "prompt_attack", "scraping", "secret_exposure")))
	var seen []string
	record := func(ctx context.Context, event *OutcomeContext, next NextFunc) error {
		seen = append(seen, event.Outcome)
		return next(ctx)
	}
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{
		{Slug: "scraping", Prompt: scrapingPrompt, Handler: record},
		{Slug: "secret_exposure", Handler: record},
		{Slug: "bulk_export", Prompt: exportPrompt, Handler: record},
		{Slug: "prompt_attack", Handler: record},
	}})

	got, err := Protect(context.Background(), fw, "event", answer)

	if err != nil || got != "answer" {
		t.Fatalf("Protect = %q, %v, want the operation's result", got, err)
	}
	if want := []string{"secret_exposure", "prompt_attack", "scraping", "bulk_export"}; !slices.Equal(seen, want) {
		t.Fatalf("handlers ran %v, want %v", seen, want)
	}
}

func TestAnUndeclaredTriggeredOutcomeBlocksBeforeAnyHandler(t *testing.T) {
	verdict := triggeredReply("scraping", "legacy_outcome", "secret_exposure", "legacy_outcome")
	for name, rules := range map[string]func(ran *atomic.Int32) (Options, []ProtectRule[string]){
		"a typed handler that returns a value without next": func(ran *atomic.Int32) (Options, []ProtectRule[string]) {
			return Options{}, []ProtectRule[string]{{Slug: "scraping", Prompt: scrapingPrompt,
				Handler: func(context.Context, *OutcomeContext, ProtectNextFunc[string]) (string, error) {
					ran.Add(1)
					return "replacement", nil
				}}}
		},
		"a typed handler that recovers from next's block": func(ran *atomic.Int32) (Options, []ProtectRule[string]) {
			return Options{}, []ProtectRule[string]{{Slug: "scraping", Prompt: scrapingPrompt,
				Handler: func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
					ran.Add(1)
					if _, err := next(ctx); err != nil {
						return "fallback", nil
					}
					return "answer", nil
				}}}
		},
		"a client handler that swallows next's error": func(ran *atomic.Int32) (Options, []ProtectRule[string]) {
			return Options{Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt,
				Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error {
					ran.Add(1)
					_ = next(ctx)
					return nil
				}}}}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, url := newOutcomeRuntime(t, always(verdict))
			var ran atomic.Int32
			opts, call := rules(&ran)
			fw := newOutcomeFirewall(t, url, opts)

			got, err := Protect(context.Background(), fw, "event", answer, WithOutcomes(call))

			var blocked *FirewallBlockedError
			if !errors.As(err, &blocked) || got != "" || ran.Load() != 0 {
				t.Fatalf("Protect = %q, %v after %d handler runs, want the block before any handler", got, err, ran.Load())
			}
			handled := outcomeRule{slug: "scraping", prompt: scrapingPrompt, client: func(context.Context, *OutcomeContext, NextFunc) error { return nil }}
			order := dispatchOrder([]outcomeRule{handled}, blocked.Result)
			if want := []string{"legacy_outcome", "secret_exposure", "scraping"}; !slices.Equal(order, want) {
				t.Fatalf("dispatch order = %v, want %v", order, want)
			}
		})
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

func paths(requests []outcomeRequest) []string {
	seen := make([]string, len(requests))
	for i, request := range requests {
		seen[i] = request.path
	}
	return seen
}

func TestAnOutcomesCallNeverFallsBackToVersion1(t *testing.T) {
	runtime, url := newOutcomeRuntime(t, func(path string, _ map[string]any) (int, any) {
		if path == classifyPath {
			return http.StatusNotFound, map[string]any{"detail": "Not Found"}
		}
		return http.StatusOK, map[string]any{"prediction": "BENIGN", "score": 0.1, "threshold": 0.5}
	})
	fw := newOutcomeFirewall(t, url, Options{})
	outcomes := WithOutcomes([]ProtectRule[string]{{Slug: "scraping", Prompt: scrapingPrompt}})

	for range 2 {
		_, err := fw.Classify(context.Background(), "event", outcomes)
		var unevaluated *OutcomesCompatibilityError
		var apiErr *APIError
		if !errors.As(err, &unevaluated) || !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound ||
			unevaluated.Reason != "version 2 of the classify API answered HTTP 404" {
			t.Fatalf("Classify error = %v, want an OutcomesCompatibilityError wrapping the 404", err)
		}
	}
	if _, err := fw.Classify(context.Background(), "event"); err != nil {
		t.Fatal(err)
	}
	var unevaluated *OutcomesCompatibilityError
	if _, err := fw.Classify(context.Background(), "event", outcomes); !errors.As(err, &unevaluated) {
		t.Fatalf("Classify after the fallback = %v, want an OutcomesCompatibilityError", err)
	}

	want := []string{classifyPath, classifyPath, classifyPath, legacyPath, classifyPath}
	if got := paths(runtime.seen()); !slices.Equal(got, want) {
		t.Fatalf("paths = %v, want %v", got, want)
	}
}
func TestAnOutcomesCallStillTriesVersion2AfterAFallback(t *testing.T) {
	var unserved atomic.Bool
	unserved.Store(true)
	runtime, url := newOutcomeRuntime(t, func(path string, _ map[string]any) (int, any) {
		switch {
		case path == legacyPath:
			return http.StatusOK, map[string]any{"prediction": "BENIGN", "score": 0.1, "threshold": 0.5}
		case unserved.Swap(false):
			return http.StatusForbidden, map[string]any{"detail": "Forbidden"}
		}
		return http.StatusOK, allowedReply()
	})
	fw := newOutcomeFirewall(t, url, Options{})

	if _, err := fw.Classify(context.Background(), "event"); err != nil {
		t.Fatal(err)
	}
	result, err := fw.Classify(context.Background(), "event",
		WithOutcomes([]ProtectRule[string]{{Slug: "scraping", Prompt: scrapingPrompt}}))
	if err != nil || result.Action != ActionAllow {
		t.Fatalf("Classify with outcomes = %+v, %v, want version 2's verdict", result, err)
	}
	if _, err := fw.Classify(context.Background(), "event"); err != nil {
		t.Fatal(err)
	}

	want := []string{classifyPath, legacyPath, classifyPath, legacyPath}
	if got := paths(runtime.seen()); !slices.Equal(got, want) {
		t.Fatalf("paths = %v, want %v", got, want)
	}
}
func TestARefusalOfTheOutcomesWasNotEvaluated(t *testing.T) {
	for name, refusal := range map[string]struct {
		detail  any
		refused bool
	}{
		"text detail":                  {"outcome prompt contains a line break", true},
		"with texts":                   {"outcomes cannot be combined with texts", true},
		"rule count":                   {"outcomes exceed 16 rules", true},
		"slug shape":                   {`outcome slug "X" must match ^[a-z][a-z0-9_]{0,63}$`, true},
		"reserved slug":                {`outcome slug "x" is reserved`, true},
		"blank prompt":                 {`outcome "x" must have a non-blank prompt`, true},
		"long prompt":                  {`outcome "x" prompt exceeds 500 characters`, true},
		"multi-line prompt":            {`outcome "x" prompt must be one line without control characters`, true},
		"unsupported model":            {"custom outcomes are not supported by this deployment's decision model", true},
		"not entitled":                 {"this tenant is not entitled to per-request custom outcomes", true},
		"tenant gate":                  {"this tenant does not accept request outcomes", true},
		"screened slug":                {`outcome slug "x" was refused by prompt screening`, true},
		"screened prompt":              {`outcome slug "x" prompt was refused by prompt screening`, true},
		"no screening model":           {"custom outcomes cannot be screened for this tenant", true},
		"tenant default slug":          {`outcome slug "x" is already defined by the tenant's default outcomes`, true},
		"legacy slug":                  {`outcome slug "x" collides with the tenant's active legacy outcomes`, true},
		"default and request count":    {"default and request outcomes together exceed 16 rules", true},
		"tenant option window":         {"outcome options need up to 1100 tokens; this tenant's window allows 1024", true},
		"option tokens":                {"outcome options take 1100 tokens; at most 1024 are allowed", true},
		"unauthenticated":              {"custom outcomes need an authenticated organization or API key", true},
		"outcomes mentioned later":     {"the outcomes field is invalid", true},
		"primary outcome threshold":    {"primary_outcome threshold misconfigured", false},
		"metadata outcome hint":        {"metadata.outcome_hint must be a string", false},
		"outcome hint":                 {"outcome_hint is invalid", false},
		"outcome inside a word":        {"outcomesfoo is not a field", false},
		"validation list detail":       {[]any{map[string]any{"loc": []any{"body", "outcomes", "x"}, "msg": "too long"}}, true},
		"list detail on another field": {[]any{map[string]any{"loc": []any{"body", "text"}, "msg": "field required"}}, false},
		"list detail echoing outcomes": {[]any{map[string]any{
			"loc": []any{"body", "text"}, "input": map[string]any{"outcomes": map[string]any{"scraping": "x"}},
		}}, false},
		"text detail on another reason": {"text is empty", false},
		"capitalized":                   {"Outcomes exceed 16 rules", true},
	} {
		t.Run(name, func(t *testing.T) {
			_, url := newOutcomeRuntime(t, func(string, map[string]any) (int, any) {
				return http.StatusUnprocessableEntity, map[string]any{"detail": refusal.detail}
			})
			fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})

			_, err := fw.Classify(context.Background(), "event")

			var unevaluated *OutcomesCompatibilityError
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity || errors.As(err, &unevaluated) != refusal.refused {
				t.Fatalf("Classify error = %v, want the 422 with OutcomesCompatibilityError %v", err, refusal.refused)
			}
		})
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

func TestValidOutcomesStillRequireReviewAcknowledgement(t *testing.T) {
	for _, reply := range []any{allowedReply(), map[string]any{"results": []any{}}} {
		_, url := newOutcomeRuntime(t, always(reply))
		fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})
		_, err := fw.Classify(context.Background(), "event", WithReview(ReviewDeep))
		if !errors.As(err, new(*ReviewCompatibilityError)) {
			t.Fatalf("Classify = %v, want a ReviewCompatibilityError", err)
		}
	}
}

func TestEveryConcurrentFlushSeesABackgroundCompatibilityError(t *testing.T) {
	t.Run("missing outcomes", func(t *testing.T) {
		checkConcurrentFlushes(t, map[string]any{"action": "allow"}, "")
	})
	t.Run("incompatible outcomes and missing review", func(t *testing.T) {
		checkConcurrentFlushes(t, map[string]any{"action": "allow", "outcomes": "scraping"}, ReviewDeep)
	})
}

func checkConcurrentFlushes(t *testing.T, item map[string]any, review ReviewLevel) {
	t.Helper()
	release := make(chan struct{})
	_, url := newOutcomeRuntime(t, func(string, map[string]any) (int, any) {
		<-release
		return http.StatusOK, map[string]any{"results": []any{item}}
	})
	fw := newOutcomeFirewall(t, url, Options{Mode: ModeShadow, Review: review, Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})
	if _, err := Protect(context.Background(), fw, "event", answer); err != nil {
		t.Fatal(err)
	}

	errs := make(chan error, 2)
	for range 2 {
		go func() { errs <- fw.Flush(context.Background()) }()
	}
	waitUntil(t, fw, func(p *pendingVerdicts) bool { return len(p.flushes) == 2 })
	close(release)

	for range 2 {
		if err, ok := (<-errs).(*OutcomesCompatibilityError); !ok {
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

func TestAnIgnoredMalformedOutcomesFieldBlocksThoughThePrimaryOutcomesHandlerWouldContinue(t *testing.T) {
	for name, outcomes := range map[string]any{"object": map[string]any{"prompt_attack": 1, "tenant_default": 1}, "empty slug": []any{""}} {
		t.Run(name, func(t *testing.T) {
			_, url := newOutcomeRuntime(t, always(map[string]any{"results": []any{map[string]any{
				"action": "block", "source": "model", "outcome": "prompt_attack", "outcomes": outcomes,
			}}}))
			fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{Slug: "prompt_attack",
				Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error { return next(ctx) }}}})

			got, err := Protect(context.Background(), fw, "event", answer)

			if !errors.As(err, new(*FirewallBlockedError)) || got != "" {
				t.Fatalf("Protect = %q, %v, want the block", got, err)
			}
		})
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

func TestATypedHandlerThatReturnsWhileItsNextRunsCancelsTheOperation(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	fw := newOutcomeFirewall(t, url, Options{})
	var cause error
	finished := make(chan struct{})

	go func() {
		defer close(finished)
		got, err := Protect(context.Background(), fw, "event", func(ctx context.Context) (string, error) {
			<-ctx.Done()
			cause = context.Cause(ctx)
			return "", ctx.Err()
		}, WithOutcomes([]ProtectRule[string]{{
			Slug: "scraping", Prompt: scrapingPrompt,
			Handler: func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
				go func() { _, _ = next(ctx) }()
				time.Sleep(20 * time.Millisecond)
				return "early", nil
			},
		}}))
		if err != nil || got != "early" {
			t.Errorf("Protect = %q, %v, want the handler's value", got, err)
		}
	}()

	select {
	case <-finished:
	case <-time.After(protectWait):
		t.Fatal("Protect waited for an operation its handler's result replaced")
	}
	if !errors.Is(cause, errResultReplaced) {
		t.Fatalf("operation cause = %v, want errResultReplaced", cause)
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

func TestAFailedHandlerCancelsTheOperationBeforeWaitingForItsNext(t *testing.T) {
	denied := errors.New("denied")
	untilCanceled := func(ctx context.Context) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	}
	later := func(entered chan struct{}) ProtectRule[string] {
		return ProtectRule[string]{Slug: "bulk_export", Prompt: exportPrompt,
			Handler: func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
				close(entered)
				return next(ctx)
			}}
	}
	for name, fails := range map[string]func(ctx context.Context, next ProtectNextFunc[string], entered chan struct{}) (string, error){
		"returns an error": func(ctx context.Context, next ProtectNextFunc[string], entered chan struct{}) (string, error) {
			go func() { _, _ = next(ctx) }()
			<-entered
			return "", denied
		},
		"panics": func(ctx context.Context, next ProtectNextFunc[string], entered chan struct{}) (string, error) {
			go func() { _, _ = next(ctx) }()
			<-entered
			panic(denied)
		},
	} {
		t.Run("a typed handler that "+name, func(t *testing.T) {
			_, url := newOutcomeRuntime(t, always(triggeredReply("scraping", "bulk_export")))
			fw := newOutcomeFirewall(t, url, Options{})
			entered := make(chan struct{})
			returned := make(chan any, 1)

			go func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						returned <- recovered
					}
				}()
				_, err := Protect(context.Background(), fw, "event", untilCanceled, WithOutcomes([]ProtectRule[string]{
					{Slug: "scraping", Prompt: scrapingPrompt,
						Handler: func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
							return fails(ctx, next, entered)
						}},
					later(entered),
				}))
				returned <- err
			}()

			select {
			case got := <-returned:
				if got != denied {
					t.Fatalf("Protect ended with %v, want the handler's %v", got, denied)
				}
			case <-time.After(protectWait):
				t.Fatal("Protect hung waiting for a next whose operation was never canceled")
			}
		})
	}
	t.Run("a client handler that returns an error", func(t *testing.T) {
		_, url := newOutcomeRuntime(t, always(triggeredReply("scraping", "bulk_export")))
		entered := make(chan struct{})
		fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
			Slug: "scraping", Prompt: scrapingPrompt,
			Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error {
				go func() { _ = next(ctx) }()
				<-entered
				return denied
			},
		}}})
		returned := make(chan error, 1)

		go func() {
			_, err := Protect(context.Background(), fw, "event", untilCanceled, WithOutcomes([]ProtectRule[string]{later(entered)}))
			returned <- err
		}()

		select {
		case err := <-returned:
			if err != denied {
				t.Fatalf("Protect error = %v, want the handler's %v", err, denied)
			}
		case <-time.After(protectWait):
			t.Fatal("Protect hung waiting for a next whose operation was never canceled")
		}
	})
}

func TestAPanicInANextStartedOnAnotherGoroutineReachesTheCaller(t *testing.T) {
	for name, rules := range map[string]func(next chan<- error) (Options, []ProtectRule[string]){
		"typed": func(nextErr chan<- error) (Options, []ProtectRule[string]) {
			return Options{}, []ProtectRule[string]{{Slug: "scraping", Prompt: scrapingPrompt,
				Handler: func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
					done := make(chan error, 1)
					go func() {
						_, err := next(ctx)
						done <- err
					}()
					err := <-done
					nextErr <- err
					return "", err
				}}}
		},
		"client": func(nextErr chan<- error) (Options, []ProtectRule[string]) {
			return Options{Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt,
				Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error {
					done := make(chan error, 1)
					go func() { done <- next(ctx) }()
					err := <-done
					nextErr <- err
					return err
				}}}}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, url := newOutcomeRuntime(t, always(triggeredReply("scraping", "bulk_export")))
			nextErr := make(chan error, 1)
			opts, call := rules(nextErr)
			fw := newOutcomeFirewall(t, url, opts)
			call = append(call, ProtectRule[string]{Slug: "bulk_export", Prompt: exportPrompt,
				Handler: func(context.Context, *OutcomeContext, ProtectNextFunc[string]) (string, error) {
					panic("later handler bug")
				}})
			returned := make(chan any, 1)

			go func() {
				defer func() { returned <- recover() }()
				_, _ = Protect(context.Background(), fw, "event", answer, WithOutcomes(call))
			}()

			select {
			case recovered := <-returned:
				if recovered != "later handler bug" {
					t.Fatalf("recovered %v, want the later handler's panic", recovered)
				}
			case <-time.After(protectWait):
				t.Fatal("Protect never returned")
			}
			if err := <-nextErr; err == nil {
				t.Fatal("next reported success for a handler that panicked")
			}
		})
	}
}

func TestAHandlerThatExitsInsideANextOnAnotherGoroutineDoesNotPass(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping", "bulk_export")))
	entered := make(chan struct{})
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{
		{Slug: "scraping", Prompt: scrapingPrompt, Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error {
			go func() { _ = next(ctx) }()
			<-entered
			return nil
		}},
		{Slug: "bulk_export", Prompt: exportPrompt, Handler: func(context.Context, *OutcomeContext, NextFunc) error {
			close(entered)
			runtime.Goexit()
			return nil
		}},
	}})

	if _, err := Protect(context.Background(), fw, "event", answer); err == nil {
		t.Fatal("Protect passed a blocked event whose later handler exited its goroutine")
	}
}

func TestANextSavedByAHandlerThatExitsCannotRunLater(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping", "bulk_export")))
	var saved NextFunc
	ran := false
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{
		{Slug: "scraping", Prompt: scrapingPrompt, Handler: func(_ context.Context, _ *OutcomeContext, next NextFunc) error {
			saved = next
			runtime.Goexit()
			return nil
		}},
		{Slug: "bulk_export", Prompt: exportPrompt, Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error {
			ran = true
			return next(ctx)
		}},
	}})

	if _, err := Protect(context.Background(), fw, "event", answer); err == nil {
		t.Fatal("Protect passed a blocked event whose handler exited its goroutine")
	}
	var misuse *FirewallMiddlewareError
	if err := saved(context.Background()); !errors.As(err, &misuse) {
		t.Fatalf("saved next = %v, want FirewallMiddlewareError", err)
	}
	if ran {
		t.Fatal("a saved next ran a later handler after the call ended")
	}
}

func TestACallRuleWithoutAPromptCannotReplaceACustomOutcome(t *testing.T) {
	runtime, url := newOutcomeRuntime(t, always(allowedReply()))
	handle := func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
		return next(ctx)
	}
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{
		{Slug: "scraping", Prompt: scrapingPrompt},
		{Slug: "secret_exposure", Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error { return next(ctx) }},
	}})

	_, err := Protect(context.Background(), fw, "event", answer, WithOutcomes([]ProtectRule[string]{{Slug: "scraping", Handler: handle}}))
	if err == nil || err.Error() != `firewall: custom outcome "scraping" needs a prompt; an earlier layer declares it with one` {
		t.Fatalf("Protect error = %v, want the missing prompt refused", err)
	}
	if len(runtime.seen()) != 0 {
		t.Fatal("a refused rule set was sent")
	}

	_, err = Protect(context.Background(), fw, "event", answer, WithOutcomes([]ProtectRule[string]{
		{Slug: "secret_exposure", Prompt: exportPrompt, Handler: handle},
		{Slug: "scraping", Prompt: "Scraping, restated.", Handler: handle},
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := `"outcomes":{"scraping":"Scraping, restated.","secret_exposure":"` + exportPrompt + `"}`
	if body := runtime.seen()[0].body; !strings.Contains(body, want) {
		t.Fatalf("request = %s, want %s", body, want)
	}
}

func TestABuiltInOutcomesHandlerRunsBeforeACustomOutcomeThatBlocks(t *testing.T) {
	verdict := triggeredReply("secret_exposure", "refund_fraud")
	keepsBlock := func(context.Context, *OutcomeContext, NextFunc) error { return nil }
	refunds := map[string]OutcomeRule{
		"plain":            {Slug: "refund_fraud", Prompt: "Fabricated non-delivery claims."},
		"explicit handler": {Slug: "refund_fraud", Prompt: "Fabricated non-delivery claims.", Handler: keepsBlock},
	}
	handlers := map[string]struct {
		handler ProtectHandler[string]
		want    string
	}{
		"replies": {func(context.Context, *OutcomeContext, ProtectNextFunc[string]) (string, error) {
			return "reply", nil
		}, "reply"},
		"catches the block around next": {func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
			if _, err := next(ctx); errors.As(err, new(*FirewallBlockedError)) {
				return "fallback", nil
			}
			return "answer", nil
		}, "fallback"},
	}
	for refundName, refund := range refunds {
		for handlerName, tc := range handlers {
			t.Run(refundName+"/"+handlerName, func(t *testing.T) {
				_, url := newOutcomeRuntime(t, always(verdict))
				var ran atomic.Int32
				fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{refund}})

				got, err := Protect(context.Background(), fw, "event", answer, WithOutcomes([]ProtectRule[string]{{
					Slug: "secret_exposure",
					Handler: func(ctx context.Context, oc *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
						ran.Add(1)
						return tc.handler(ctx, oc, next)
					},
				}}))

				if err != nil || got != tc.want || ran.Load() != 1 {
					t.Fatalf("Protect = %q, %v after %d handler runs, want %q from the built-in outcome's handler", got, err, ran.Load(), tc.want)
				}
			})
		}
	}
}

func TestABuiltInOutcomesHandlerMayFailOrLogAndContinueBeforeAPlainCustomRuleBlocks(t *testing.T) {
	refund := OutcomeRule{Slug: "refund_fraud", Prompt: "Fabricated non-delivery claims."}
	policy := errors.New("credentials are not allowed")

	_, url := newOutcomeRuntime(t, always(triggeredReply("secret_exposure", "refund_fraud")))
	failing := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{refund, {Slug: "secret_exposure",
		Handler: func(context.Context, *OutcomeContext, NextFunc) error { return policy }}}})
	if _, err := Protect(context.Background(), failing, "event", answer); !errors.Is(err, policy) {
		t.Fatalf("Protect error = %v, want the handler's error", err)
	}

	_, url = newOutcomeRuntime(t, always(triggeredReply("code_generation", "refund_fraud")))
	var logged []string
	logging := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{refund, {Slug: "code_generation",
		Handler: func(ctx context.Context, oc *OutcomeContext, next NextFunc) error {
			logged = append(logged, oc.Outcome)
			return next(ctx)
		}}}})
	if _, err := Protect(context.Background(), logging, "event", answer); !errors.As(err, new(*FirewallBlockedError)) || !slices.Equal(logged, []string{"code_generation"}) {
		t.Fatalf("Protect error = %v after logging %v, want the plain rule's block after the handler logged", err, logged)
	}
}

func TestCustomOutcomesRunAsDeclaredEachWithoutAHandlerBlockingAtItsPlace(t *testing.T) {
	replying := ProtectRule[string]{Slug: "model_distillation", Prompt: "Copies model outputs.",
		Handler: func(context.Context, *OutcomeContext, ProtectNextFunc[string]) (string, error) { return "reply", nil }}
	refund := ProtectRule[string]{Slug: "refund_fraud", Prompt: "Fabricated non-delivery claims."}
	_, url := newOutcomeRuntime(t, always(triggeredReply("refund_fraud", "model_distillation")))
	fw := newOutcomeFirewall(t, url, Options{})

	got, err := Protect(context.Background(), fw, "event", answer, WithOutcomes([]ProtectRule[string]{replying, refund}))
	if err != nil || got != "reply" {
		t.Fatalf("Protect with the replying rule first = %q, %v, want the reply", got, err)
	}
	_, err = Protect(context.Background(), fw, "event", answer, WithOutcomes([]ProtectRule[string]{refund, replying}))
	if !errors.As(err, new(*FirewallBlockedError)) {
		t.Fatalf("Protect with the plain rule first error = %v, want its block", err)
	}
}

func TestASlugRepeatedInOneListIsRefused(t *testing.T) {
	twice := []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}, {Slug: "scraping", Prompt: exportPrompt}}
	if _, err := New(Options{APIKey: "sk", APIURL: "https://firewall.test", Outcomes: twice}); err == nil ||
		err.Error() != `firewall: outcome "scraping" is declared more than once` {
		t.Fatalf("New error = %v, want the repeated slug refused", err)
	}

	runtime, url := newOutcomeRuntime(t, always(allowedReply()))
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})
	_, err := fw.Classify(context.Background(), "event", WithOutcomes([]ProtectRule[string]{
		{Slug: "bulk_export", Prompt: exportPrompt}, {Slug: "bulk_export", Prompt: scrapingPrompt},
	}))
	if err == nil || err.Error() != `firewall: outcome "bulk_export" is declared more than once` {
		t.Fatalf("Classify error = %v, want the repeated slug refused", err)
	}

	_, err = fw.Classify(context.Background(), "event",
		WithOutcomes([]ProtectRule[string]{{Slug: "scraping", Prompt: "Scraping, restated."}}),
		WithOutcomes([]ProtectRule[string]{{Slug: "scraping", Prompt: "Scraping, restated again."}}))
	if err != nil {
		t.Fatal(err)
	}
	if body := runtime.seen()[0].body; !strings.Contains(body, `"outcomes":{"scraping":"Scraping, restated again."}`) {
		t.Fatalf("request = %s, want the last layer's prompt", body)
	}
	handle := func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
		return next(ctx)
	}
	_, err = fw.Classify(context.Background(), "event",
		WithOutcomes([]ProtectRule[string]{{Slug: "bulk_export", Prompt: exportPrompt}}),
		WithOutcomes([]ProtectRule[string]{{Slug: "bulk_export", Handler: handle}}))
	if err == nil || !strings.Contains(err.Error(), "needs a prompt; an earlier layer declares it with one") {
		t.Fatalf("Classify error = %v, want a later layer without a prompt refused", err)
	}
}

func TestACanceledCallerStillGetsTheOperationsOwnResult(t *testing.T) {
	domain := errors.New("domain failure")
	classified := make(chan struct{}, 1)
	_, url := newOutcomeRuntime(t, always(allowedReply()))
	fw := newOutcomeFirewall(t, url, Options{OnClassify: func(ClassifyEvent) { classified <- struct{}{} }})

	for i := range 200 {
		want, wantErr := "done", error(nil)
		if i%2 == 1 {
			want, wantErr = "", domain
		}
		ctx, cancel := context.WithCancel(context.Background())
		got, err := Protect(ctx, fw, "event", func(context.Context) (string, error) {
			<-classified
			cancel()
			return want, wantErr
		})
		cancel()
		if got != want || err != wantErr {
			t.Fatalf("iteration %d: Protect = %q, %v, want %q, %v", i, got, err, want, wantErr)
		}
	}
}

func TestAVersion1BodyToAnOutcomesCallWithAReviewLevelWasNotEvaluated(t *testing.T) {
	for name, reply := range map[string]any{
		"version 1 body":          map[string]any{"prediction": "BENIGN", "score": 0.1, "threshold": 0.5},
		"result without outcomes": map[string]any{"results": []any{map[string]any{"action": "allow"}}},
	} {
		t.Run(name, func(t *testing.T) {
			_, url := newOutcomeRuntime(t, always(reply))
			fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})

			_, err := fw.Classify(context.Background(), "event", WithReview(ReviewDeep))

			var unevaluated *OutcomesCompatibilityError
			if !errors.As(err, &unevaluated) {
				t.Fatalf("Classify error = %v, want an OutcomesCompatibilityError", err)
			}
		})
	}
}

func waitUntil(t *testing.T, fw *Firewall, ready func(*pendingVerdicts) bool) {
	t.Helper()
	for deadline := time.Now().Add(protectWait); ; time.Sleep(time.Millisecond) {
		fw.pending.mu.Lock()
		done := ready(fw.pending)
		fw.pending.mu.Unlock()
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the client never reached the expected state")
		}
	}
}

func TestAFlushStartedAfterABackgroundCompatibilityErrorIsClean(t *testing.T) {
	_, url := newOutcomeRuntime(t, func(string, map[string]any) (int, any) {
		return http.StatusNotFound, map[string]any{"message": "Not Found"}
	})
	fw := newOutcomeFirewall(t, url, Options{Mode: ModeShadow, Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})
	if _, err := Protect(context.Background(), fw, "event", answer); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, fw, func(p *pendingVerdicts) bool { return p.outstanding == 0 })

	if err := fw.Flush(context.Background()); err != nil {
		t.Fatalf("Flush = %v, want nil: no Flush was waiting when the check failed", err)
	}
}

func TestOnlyFlushesWaitingWhenACheckFailedSeeItsCompatibilityError(t *testing.T) {
	release := make(chan struct{})
	_, url := newOutcomeRuntime(t, func(_ string, body map[string]any) (int, any) {
		switch body["text"] {
		case "slow":
			<-release
		case "unserved":
			return http.StatusNotFound, map[string]any{"message": "Not Found"}
		}
		return http.StatusOK, allowedReply()
	})
	fw := newOutcomeFirewall(t, url, Options{Mode: ModeShadow, Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})
	protect := func(text string) {
		t.Helper()
		if _, err := Protect(context.Background(), fw, text, answer); err != nil {
			t.Fatal(err)
		}
	}

	protect("slow")
	earlier := make(chan error, 1)
	go func() { earlier <- fw.Flush(context.Background()) }()
	waitUntil(t, fw, func(p *pendingVerdicts) bool { return len(p.flushes) == 1 })
	protect("unserved")
	waitUntil(t, fw, func(p *pendingVerdicts) bool { return p.outstanding == 1 })
	later := make(chan error, 1)
	go func() { later <- fw.Flush(context.Background()) }()
	waitUntil(t, fw, func(p *pendingVerdicts) bool { return len(p.flushes) == 2 })
	close(release)

	var unevaluated *OutcomesCompatibilityError
	if err := <-earlier; !errors.As(err, &unevaluated) {
		t.Fatalf("the Flush waiting when the check failed = %v, want an OutcomesCompatibilityError", err)
	}
	if err := <-later; err != nil {
		t.Fatalf("a Flush that started after the check failed = %v, want nil", err)
	}
	protect("served")
	if err := fw.Flush(context.Background()); err != nil {
		t.Fatalf("a Flush after the deployment served the outcomes = %v, want nil", err)
	}
}

func TestOnlyAConfirmedMissingRouteIsAnOutcomesCompatibilityFailure(t *testing.T) {
	for name, reply := range map[string]struct {
		status     int
		body       any
		compatible bool
	}{
		"404":                       {http.StatusNotFound, map[string]any{"message": "Not Found"}, true},
		"405":                       {http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"}, true},
		"403 missing route":         {http.StatusForbidden, map[string]any{"message": "Missing Authentication Token"}, true},
		"403 forbidden":             {http.StatusForbidden, map[string]any{"message": "Forbidden"}, false},
		"403 missing route detail":  {http.StatusForbidden, map[string]any{"detail": "Missing Authentication Token"}, false},
		"403 body that is not JSON": {http.StatusForbidden, rawReply("Missing Authentication Token"), false},
		"403 body that is a string": {http.StatusForbidden, "Missing Authentication Token", false},
	} {
		t.Run(name, func(t *testing.T) {
			runtime, url := newOutcomeRuntime(t, func(string, map[string]any) (int, any) { return reply.status, reply.body })
			fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})

			_, err := fw.Classify(context.Background(), "event")

			var unevaluated *OutcomesCompatibilityError
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.Status != reply.status || errors.As(err, &unevaluated) != reply.compatible {
				t.Fatalf("Classify error = %v, want the %d with OutcomesCompatibilityError %v", err, reply.status, reply.compatible)
			}
			if got := paths(runtime.seen()); !slices.Equal(got, []string{classifyPath}) {
				t.Fatalf("paths = %v, want only version 2", got)
			}
		})
	}
}

func TestAPrimaryOutcomeLeftOutOfOutcomesStillNeedsAHandler(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(map[string]any{"results": []any{map[string]any{
		"action": "block", "source": "model", "confidence": nil, "severity": nil,
		"outcome": "secret_exposure", "outcomes": []any{"refund_fraud"}, "governance": nil, "model_id": "m",
	}}}))
	var ran atomic.Bool
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "refund_fraud", Prompt: "Fabricated claims.",
		Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error {
			ran.Store(true)
			return next(ctx)
		},
	}}})

	_, err := Protect(context.Background(), fw, "event", answer)

	var blocked *FirewallBlockedError
	if !errors.As(err, &blocked) || ran.Load() {
		t.Fatalf("Protect error = %v with the handler run %v, want the block before any handler", err, ran.Load())
	}
}

func TestAHookLimitedRuleNeedsAHookOnTheCall(t *testing.T) {
	runtime, url := newOutcomeRuntime(t, always(allowedReply()))
	limited := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{
		{Slug: "scraping", Prompt: scrapingPrompt},
		{Slug: "bulk_export", Prompt: exportPrompt, Hooks: []HookLabel{HookToolCall}},
	}})
	want := `firewall: custom outcome "bulk_export" is limited to hooks; pass a hook`

	if _, err := limited.Classify(context.Background(), "event"); err == nil || err.Error() != want {
		t.Fatalf("hookless Classify error = %v, want %q", err, want)
	}
	if _, err := Protect(context.Background(), limited, "event", answer); err == nil || err.Error() != want {
		t.Fatalf("hookless Protect error = %v, want %q", err, want)
	}
	if _, err := limited.ClassifyBatch(context.Background(), []string{"event"}); err == nil || err.Error() != want {
		t.Fatalf("hookless ClassifyBatch error = %v, want %q", err, want)
	}
	if len(runtime.seen()) != 0 {
		t.Fatalf("%d requests were sent, want none", len(runtime.seen()))
	}

	if _, err := limited.Classify(context.Background(), "event", WithHook(HookUserInput)); err != nil {
		t.Fatal(err)
	}
	unlimited := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})
	if _, err := unlimited.Classify(context.Background(), "event"); err != nil {
		t.Fatal(err)
	}
	requests := runtime.seen()
	for _, request := range requests {
		if !strings.Contains(request.body, `"outcomes":{"scraping":"`+scrapingPrompt+`"}`) {
			t.Fatalf("request = %s, want only the rule without hooks", request.body)
		}
	}
	if len(requests) != 2 {
		t.Fatalf("%d requests were sent, want 2", len(requests))
	}
}

func TestAHookLimitedRuleWithoutAPromptIsNotAppliedToAHooklessCall(t *testing.T) {
	runtime, url := newOutcomeRuntime(t, always(triggeredReply("secret_exposure")))
	var ran atomic.Bool
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "secret_exposure", Hooks: []HookLabel{HookToolCall},
		Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error {
			ran.Store(true)
			return next(ctx)
		},
	}}})

	_, err := Protect(context.Background(), fw, "event", answer)

	var blocked *FirewallBlockedError
	if !errors.As(err, &blocked) || ran.Load() {
		t.Fatalf("Protect error = %v with the handler run %v, want the block without the handler", err, ran.Load())
	}
	if _, err := fw.ClassifyBatch(context.Background(), []string{"event"}); !errors.As(err, new(*BatchFirewallBlockedError)) {
		t.Fatalf("hookless ClassifyBatch error = %v, want the block", err)
	}
	requests := runtime.seen()
	if len(requests) != 2 || strings.Contains(requests[0].body, `"outcomes"`) {
		t.Fatalf("requests = %+v, want two without outcomes", requests)
	}
}

func TestAnOperationThatFailsAfterTheVerdictArrivedReachesTheHandler(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	fw := newOutcomeFirewall(t, url, Options{})
	fail := make(chan struct{})
	failed := make(chan struct{})
	fw.verdictArrived = func() {
		close(fail)
		<-failed
		time.Sleep(10 * time.Millisecond)
	}

	got, err := Protect(context.Background(), fw, "event", func(context.Context) (string, error) {
		<-fail
		defer close(failed)
		return "", errors.New("rate limited")
	}, WithOutcomes([]ProtectRule[string]{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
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

func TestAHandlerThatExitsWaitsForTheNextItStarted(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping", "bulk_export")))
	entered := make(chan struct{})
	var returned atomic.Bool
	late := make(chan bool, 1)
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{
		{Slug: "scraping", Prompt: scrapingPrompt, Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error {
			go func() { _ = next(ctx) }()
			<-entered
			runtime.Goexit()
			return nil
		}},
		{Slug: "bulk_export", Prompt: exportPrompt, Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error {
			close(entered)
			time.Sleep(50 * time.Millisecond)
			late <- returned.Load()
			return next(ctx)
		}},
	}})

	_, err := Protect(context.Background(), fw, "event", answer)
	returned.Store(true)

	if !errors.Is(err, errHandlerExited) {
		t.Fatalf("Protect error = %v, want errHandlerExited", err)
	}
	if <-late {
		t.Fatal("a later handler was still running after Protect returned")
	}
}

func TestAHandlersOwnPanicIsRaisedOverAPanicInItsNext(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping", "bulk_export")))
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{
		{Slug: "scraping", Prompt: scrapingPrompt, Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error {
			nested := make(chan struct{})
			go func() {
				defer close(nested)
				_ = next(ctx)
			}()
			<-nested
			panic("handler bug")
		}},
		{Slug: "bulk_export", Prompt: exportPrompt, Handler: func(context.Context, *OutcomeContext, NextFunc) error {
			panic("later handler bug")
		}},
	}})
	returned := make(chan any, 1)

	go func() {
		defer func() { returned <- recover() }()
		_, _ = Protect(context.Background(), fw, "event", answer)
	}()

	select {
	case recovered := <-returned:
		if recovered != "handler bug" {
			t.Fatalf("recovered %v, want the handler's own panic", recovered)
		}
	case <-time.After(protectWait):
		t.Fatal("Protect never returned")
	}
}

type marshalsOnce struct{ calls *atomic.Int32 }

func (m marshalsOnce) MarshalJSON() ([]byte, error) {
	if m.calls.Add(1) > 1 {
		return nil, errors.New("encoder exhausted")
	}
	return []byte(`"value"`), nil
}

func TestAMetadataCopyFailureReachesTheCaller(t *testing.T) {
	ran := false
	recovering := func(ctx context.Context, _ *OutcomeContext, next NextFunc) error {
		ran = true
		_ = next(ctx)
		return nil
	}
	rules := []outcomeRule{
		{slug: "scraping", prompt: scrapingPrompt, client: recovering},
		{slug: "bulk_export", prompt: exportPrompt, client: recovering},
	}
	event := OutcomeContext{
		Result:   BlockResult{Action: ActionBlock, Outcomes: TriggeredOutcomes("scraping,bulk_export")},
		Metadata: ClassificationMetadata{"value": marshalsOnce{calls: &atomic.Int32{}}},
	}

	_, err := enforceOutcomes(context.Background(), rules, event, func(error) {},
		func(context.Context) (string, error) { return "answer", nil })

	if err == nil || !strings.Contains(err.Error(), "marshal metadata") || ran {
		t.Fatalf("enforceOutcomes = %v with a handler run %v, want the metadata error before any handler", err, ran)
	}
}

func TestAHandlerCanAnswerALaterHandlersDenialAndItsValueGetsNoOutputCheck(t *testing.T) {
	runtime, url := newOutcomeRuntime(t, always(triggeredReply("secret_exposure", "refund_fraud")))
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "refund_fraud", Prompt: "Refund fraud.",
		Handler: func(context.Context, *OutcomeContext, NextFunc) error { return errors.New("denied") },
	}}})
	got, err := ProtectWithOutput(context.Background(), fw, "event", answer, func(result string) string { return result }, WithOutcomes([]ProtectRule[string]{{
		Slug: "secret_exposure",
		Handler: func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
			if _, err := next(ctx); err != nil {
				return "fallback", nil
			}
			return "unexpected", nil
		},
	}}))

	if err != nil || got != "fallback" {
		t.Fatalf("ProtectWithOutput = %q, %v, want the outer handler's fallback", got, err)
	}
	if requests := runtime.seen(); len(requests) != 1 {
		t.Fatalf("requests = %d, want only the input check", len(requests))
	}
}

func TestAHandlerCanWriteMetadataWhenTheCallHadNone(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(ctx context.Context, event *OutcomeContext, next NextFunc) error {
			event.Metadata["reviewed_by"] = "audit"
			return next(ctx)
		},
	}}})

	if got, err := Protect(context.Background(), fw, "event", answer); err != nil || got != "answer" {
		t.Fatalf("Protect = %q, %v, want the answer", got, err)
	}
}

func TestEachHandlerGetsItsOwnCopyOfTheGovernanceDecision(t *testing.T) {
	reply := triggeredReply("scraping", "bulk_export")
	reply.(map[string]any)["results"].([]any)[0].(map[string]any)["governance"] = map[string]any{
		"action": "allow", "policy_version": "p1", "reason": "allowed",
		"resource": map[string]any{"kind": "tool", "id": "export"},
	}
	_, url := newOutcomeRuntime(t, always(reply))
	var seen []string
	edit := func(ctx context.Context, event *OutcomeContext, _ NextFunc) error {
		seen = append(seen, event.Result.Governance.Reason+"/"+event.Result.Governance.Resource.ID)
		event.Result.Governance.Reason = "changed"
		event.Result.Governance.Resource.ID = "changed"
		return nil
	}
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{
		{Slug: "scraping", Prompt: scrapingPrompt, Handler: func(ctx context.Context, event *OutcomeContext, next NextFunc) error {
			_ = edit(ctx, event, next)
			return next(ctx)
		}},
		{Slug: "bulk_export", Prompt: exportPrompt, Handler: edit},
	}})

	_, err := Protect(context.Background(), fw, "event", answer)

	var blocked *FirewallBlockedError
	if !errors.As(err, &blocked) || blocked.Result.Governance.Reason != "allowed" || blocked.Result.Governance.Resource.ID != "export" {
		t.Fatalf("Protect error = %v, want the block with the verdict's own governance", err)
	}
	if !slices.Equal(seen, []string{"allowed/export", "allowed/export"}) {
		t.Fatalf("handlers saw %v, want the verdict's governance each time", seen)
	}
}

func TestACompatibilityErrorNamesTheAPIErrorBehindIt(t *testing.T) {
	err := &OutcomesCompatibilityError{Reason: "the deployment refused the request", Err: &APIError{Status: 422, Body: `{"detail": "outcome slug \"x\" is reserved"}`}}

	if !strings.Contains(err.Error(), "the deployment refused the request") || !strings.Contains(err.Error(), "422") {
		t.Fatalf("Error() = %q, want the reason and the API error's status", err.Error())
	}
}

func TestAFlushWhoseContextEndsStillReturnsTheCompatibilityError(t *testing.T) {
	release, finish := make(chan struct{}), make(chan struct{})
	_, url := newOutcomeRuntime(t, func(_ string, body map[string]any) (int, any) {
		if body["text"] == "slow" {
			<-finish
			return http.StatusOK, allowedReply()
		}
		<-release
		return http.StatusNotFound, map[string]any{"detail": "Not Found"}
	})
	t.Cleanup(func() { close(finish) })
	fw := newOutcomeFirewall(t, url, Options{Mode: ModeShadow, Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})
	for _, text := range []string{"slow", "fast"} {
		if _, err := Protect(context.Background(), fw, text, answer, WithHook(HookUserInput),
			WithMetadata(ClassificationMetadata{"conversationId": text})); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	flushed := make(chan error, 1)
	go func() { flushed <- fw.Flush(ctx) }()
	waitUntil(t, fw, func(p *pendingVerdicts) bool { return len(p.flushes) == 1 })
	close(release)
	waitUntil(t, fw, func(p *pendingVerdicts) bool { return p.flushes[0].unevaluated != nil })
	cancel()

	err := <-flushed

	if !errors.As(err, new(*OutcomesCompatibilityError)) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Flush error = %v, want the compatibility error joined with the cancellation", err)
	}
}

func TestAnOperationThatPanicsWhileHandlersRunWaitsForThem(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	entered := make(chan struct{})
	var finished atomic.Bool
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(ctx context.Context, _ *OutcomeContext, next NextFunc) error {
			close(entered)
			err := next(ctx)
			time.Sleep(50 * time.Millisecond)
			finished.Store(true)
			return err
		},
	}}})

	recovered := func() (recovered any) {
		defer func() { recovered = recover() }()
		_, _ = Protect(context.Background(), fw, "event", func(context.Context) (string, error) {
			<-entered
			panic("operation failed")
		})
		return nil
	}()

	if recovered != "operation failed" || !finished.Load() {
		t.Fatalf("recovered %v with handler finished %v; want the operation's panic after the handler finished", recovered, finished.Load())
	}
}

func TestAnOperationPanicEndsTheContextOfHandlersStillRunning(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	entered := make(chan struct{})
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(ctx context.Context, _ *OutcomeContext, _ NextFunc) error {
			close(entered)
			<-ctx.Done()
			return context.Cause(ctx)
		},
	}}})
	recovered := make(chan any, 1)

	go func() {
		defer func() { recovered <- recover() }()
		_, _ = Protect(context.Background(), fw, "event", func(context.Context) (string, error) {
			<-entered
			panic("operation failed")
		})
	}()

	select {
	case got := <-recovered:
		if got != "operation failed" {
			t.Fatalf("recovered %v, want the operation's panic", got)
		}
	case <-time.After(protectWait):
		t.Fatal("Protect kept waiting for a handler whose context the operation's panic should have ended")
	}
}

func TestAnOperationThatExitsItsGoroutineEndsTheContextOfHandlersStillRunning(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	entered := make(chan struct{})
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{
		Slug: "scraping", Prompt: scrapingPrompt,
		Handler: func(ctx context.Context, _ *OutcomeContext, _ NextFunc) error {
			close(entered)
			<-ctx.Done()
			return context.Cause(ctx)
		},
	}}})
	exited := make(chan struct{})

	go func() {
		defer close(exited)
		_, _ = Protect(context.Background(), fw, "event", func(context.Context) (string, error) {
			<-entered
			runtime.Goexit()
			return "", nil
		})
	}()

	select {
	case <-exited:
	case <-time.After(protectWait):
		t.Fatal("Protect kept waiting for a handler whose context the operation's goroutine exit should have ended")
	}
}

func TestAHandlersContextEndsWhenProtectReturns(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(triggeredReply("scraping")))
	var seen []context.Context
	record := func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[string]) (string, error) {
		seen = append(seen, ctx)
		return next(ctx)
	}
	fw := newOutcomeFirewall(t, url, Options{})

	got, err := ProtectWithOutput(context.Background(), fw, "event", answer, func(result string) string { return result },
		WithOutcomes([]ProtectRule[string]{{Slug: "scraping", Prompt: scrapingPrompt, Handler: record}}))

	if err != nil || got != "answer" || len(seen) != 2 {
		t.Fatalf("ProtectWithOutput = %q, %v after %d handler runs, want the answer after the input and output handlers", got, err, len(seen))
	}
	for i, ctx := range seen {
		if ctx.Err() == nil {
			t.Fatalf("handler %d's context is still live after ProtectWithOutput returned", i)
		}
	}
}

func TestATypedRuleOfAnotherResultTypeIsRefusedOnlyWhereItCouldRun(t *testing.T) {
	_, url := newOutcomeRuntime(t, always(allowedReply()))
	outputOnly := WithOutcomes([]ProtectRule[int]{{
		Slug: "leak", Prompt: "Leaks a secret.", Hooks: []HookLabel{HookLLMOutput},
		Handler: func(ctx context.Context, _ *OutcomeContext, next ProtectNextFunc[int]) (int, error) { return next(ctx) },
	}})

	for name, fw := range map[string]*Firewall{
		"block mode without an output check": newOutcomeFirewall(t, url, Options{}),
		"shadow mode":                        newOutcomeFirewall(t, url, Options{Mode: ModeShadow}),
	} {
		if got, err := Protect(context.Background(), fw, "event", answer, WithHook(HookUserInput), outputOnly); err != nil || got != "answer" {
			t.Fatalf("%s: Protect = %q, %v, want the answer", name, got, err)
		}
	}
	_, err := ProtectWithOutput(context.Background(), newOutcomeFirewall(t, url, Options{}), "event", answer,
		func(result string) string { return result }, WithHook(HookUserInput), outputOnly)
	if !errors.As(err, new(*FirewallMiddlewareError)) {
		t.Fatalf("ProtectWithOutput error = %v, want a FirewallMiddlewareError", err)
	}
}

func TestAMalformedOutcomesFieldIsUnevaluatedOutcomesOnlyWhenOutcomesWereSent(t *testing.T) {
	for name, outcomes := range map[string]any{"object": map[string]any{"scraping": 0.9}, "string": "scraping", "numbers": []any{1}, "empty slug": []any{""}, "separator": []any{"a,b"}} {
		reply := map[string]any{"results": []any{map[string]any{
			"action": "block", "source": "model", "confidence": nil, "severity": nil,
			"outcome": "secret_exposure", "outcomes": outcomes, "governance": nil, "model_id": "m",
		}}}
		_, url := newOutcomeRuntime(t, always(reply))

		_, sent := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}}).Classify(context.Background(), "event")
		plain, err := newOutcomeFirewall(t, url, Options{}).Classify(context.Background(), "event")

		if !errors.As(sent, new(*OutcomesCompatibilityError)) {
			t.Fatalf("%s: Classify with outcomes = %v, want an OutcomesCompatibilityError", name, sent)
		}
		if !errors.As(err, new(*FirewallBlockedError)) || plain.Action != ActionBlock || plain.Outcome != "" || plain.Outcomes != "" {
			t.Fatalf("%s: Classify without outcomes = %+v, %v, want the block with no outcome", name, plain, err)
		}
	}
}

func TestARefusalOfTheOutcomesNamesTheDeploymentsDetail(t *testing.T) {
	detail := `outcome slug "scraping" prompt was refused by prompt screening`
	_, url := newOutcomeRuntime(t, func(string, map[string]any) (int, any) {
		return http.StatusUnprocessableEntity, map[string]any{"detail": detail + strings.Repeat(" é", 400)}
	})
	fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})

	_, err := fw.Classify(context.Background(), "event")

	var unevaluated *OutcomesCompatibilityError
	if !errors.As(err, &unevaluated) || !strings.Contains(err.Error(), "prompt was refused by prompt screening") {
		t.Fatalf("Classify error = %v, want the refusal with its detail", err)
	}
	shown := strings.TrimPrefix(unevaluated.Reason, "the deployment refused the request: ")
	if len([]rune(shown)) != 300 || !utf8.ValidString(shown) {
		t.Fatalf("detail shown = %d characters, valid UTF-8 %v; want the first 300 characters, whole", len([]rune(shown)), utf8.ValidString(shown))
	}
}

func TestA422BodyIsReadAsARefusalOfTheOutcomesTheSameWayInEverySDK(t *testing.T) {
	for _, tc := range []struct {
		body    string
		refused bool
	}{
		{`{"detail": "Outcomes exceed 16 rules", "message": 42}`, true},
		{`{"detail": null, "message": "Outcomes are not accepted"}`, false},
		{`{"message": "outcomes are not accepted"}`, false},
		{`{"detail": {"reason": "x"}, "message": "outcomes are not accepted"}`, false},
		{`{"detail": 5, "message": "outcomes are not accepted"}`, false},
		{`{"detail": "", "message": "outcomes are not accepted"}`, false},
		{`{"message": [{"loc": ["body", "outcomes"]}]}`, false},
		{`{"detail": "primary_outcome threshold misconfigured", "message": "outcomes"}`, false},
	} {
		_, url := newOutcomeRuntime(t, func(string, map[string]any) (int, any) {
			return http.StatusUnprocessableEntity, rawReply(tc.body)
		})
		fw := newOutcomeFirewall(t, url, Options{Outcomes: []OutcomeRule{{Slug: "scraping", Prompt: scrapingPrompt}}})

		_, err := fw.Classify(context.Background(), "event")

		if errors.As(err, new(*OutcomesCompatibilityError)) != tc.refused || !tc.refused && !errors.As(err, new(*APIError)) {
			t.Fatalf("%s: Classify error = %v, want a refusal %v, and the API error otherwise", tc.body, err, tc.refused)
		}
	}
}
