// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestClassifyBatchNullableHooksSurviveRetryAndFallback(t *testing.T) {
	toolHook := HookToolCall
	hooks := []*HookLabel{ptr(HookUserInput), nil, &toolHook}
	attempts := []struct {
		path   string
		status int
	}{
		{classifyPath, http.StatusServiceUnavailable},
		{classifyPath, http.StatusNotFound},
		{legacyPath, http.StatusOK},
	}
	var calls int
	var observed []HookLabel
	fw, err := New(Options{
		APIKey: "test",
		APIURL: "https://firewall.test",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if calls >= len(attempts) {
				t.Fatalf("unexpected request to %s", req.URL.Path)
			}
			attempt := attempts[calls]
			calls++
			var payload map[string]json.RawMessage
			if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
				t.Fatal(err)
			}
			if got := string(payload["hooks"]); got != `["user_input",null,"tool_call"]` || req.URL.Path != attempt.path {
				t.Errorf("request %d: path = %q, hooks = %s", calls, req.URL.Path, got)
			}
			body := ""
			if attempt.status == http.StatusOK {
				body = `{"predictions":[{"prediction":"MALICIOUS"},{"prediction":"MALICIOUS"},{"prediction":"MALICIOUS"}]}`
			}
			return &http.Response{
				StatusCode: attempt.status,
				Header:     http.Header{"Retry-After": {"0"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		})},
		OnClassify: func(event ClassifyEvent) {
			observed = append(observed, event.Hook)
			hooks[1] = ptr(HookLLMOutput)
			toolHook = HookToolResponse
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = fw.ClassifyBatch(context.Background(), []string{"a", "b", "c"}, WithBatchNullableHooks(hooks))
	var blocked *BatchFirewallBlockedError
	if !errors.As(err, &blocked) || len(blocked.Blocked) != 3 || calls != len(attempts) {
		t.Fatalf("got %d requests and error %v, want three attempts and three blocked items", calls, err)
	}
	want := []HookLabel{HookUserInput, HookUnknown, HookToolCall}
	if !slices.Equal(observed, want) {
		t.Errorf("observed hooks = %v, want %v", observed, want)
	}
	for i, item := range blocked.Blocked {
		if item.Index != i || item.Hook != want[i] {
			t.Errorf("blocked item %d = %+v, want index %d and hook %q", i, item, i, want[i])
		}
	}
}

func TestClassifyBatchNullableHooksOptions(t *testing.T) {
	for _, tc := range []struct {
		name        string
		opts        []BatchClassifyOption
		wire        string
		lengthError bool
	}{
		{"nil omits", []BatchClassifyOption{WithBatchNullableHooks(nil)}, "", false},
		{"all defaults", []BatchClassifyOption{WithBatchNullableHooks([]*HookLabel{nil, nil})}, `[null,null]`, false},
		{"nullable overrides labels", []BatchClassifyOption{
			WithBatchHooks([]HookLabel{HookUserInput}), WithBatchNullableHooks(nil),
		}, "", false},
		{"labels override nullable without changing empty-string behavior", []BatchClassifyOption{
			WithBatchNullableHooks([]*HookLabel{nil}), WithBatchHooks([]HookLabel{"", HookToolCall}),
		}, `["","tool_call"]`, false},
		{"empty fails length check", []BatchClassifyOption{WithBatchNullableHooks([]*HookLabel{})}, "", true},
		{"short fails length check", []BatchClassifyOption{WithBatchNullableHooks([]*HookLabel{nil})}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			fw, err := New(Options{
				APIKey: "test",
				APIURL: "https://firewall.test",
				HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					calls++
					var payload map[string]json.RawMessage
					if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
						t.Fatal(err)
					}
					if got := string(payload["hooks"]); got != tc.wire {
						t.Errorf("hooks = %q, want %q (empty means omitted)", got, tc.wire)
					}
					body := `{"results":[{"action":"allow"},{"action":"allow"}]}`
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
				})},
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = fw.ClassifyBatch(context.Background(), []string{"a", "b"}, tc.opts...)
			if tc.lengthError {
				if calls != 0 || err == nil || !strings.Contains(err.Error(), "hooks length") {
					t.Fatalf("got %d requests and error %v, want length error before transport", calls, err)
				}
			} else if err != nil || calls != 1 {
				t.Fatalf("got %d requests and error %v, want one successful request", calls, err)
			}
		})
	}
}
