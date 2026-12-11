// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

package firewall

import (
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"
)

const (
	defaultMaxRetries    = 5
	defaultTimeout       = 10 * time.Second
	defaultMaxConcurrent = 32
	defaultMaxQueued     = 64
)

// Firewall is a client for the Silmaril Firewall classify endpoints. It calls
// /v2/classify and, when the runtime answers 403, 404, or 405, calls /classify
// and adapts that response; a successful fallback is remembered for the life
// of the client.
//
// One Firewall may be shared by many goroutines. Classify and ClassifyBatch
// keep request payloads, retries, and response decoding on the call stack, so
// overlapping calls do not share mutable request state. Canceling one call's
// context aborts only that call (including in-flight HTTP and retry sleep).
// Supply a distinct context per call when goroutines need independent
// deadlines. Callers remain responsible for making OnClassify, caller-owned
// metadata maps, and any custom HTTP transport safe for concurrent use.
type Firewall struct {
	apiKey           string
	classifyURL      string
	legacyURL        string
	legacyOnly       atomic.Bool
	httpClient       *http.Client
	mode             FirewallMode
	shadowMode       bool
	onClassify       func(ClassifyEvent)
	maxRetries       int
	retryBaseBackoff time.Duration
	retryMaxBackoff  time.Duration
	retryJitter      func(time.Duration) time.Duration
	review           ReviewLevel
	pending          *pendingVerdicts
	outcomes         []outcomeRule
	verdictArrived   func()
}

// New constructs a Firewall from Options. Returns an error when APIKey or
// APIURL is empty.
func New(opts Options) (*Firewall, error) {
	if opts.APIKey == "" {
		return nil, errors.New("firewall: APIKey is required")
	}
	if opts.APIURL == "" {
		return nil, errors.New("firewall: APIURL is required")
	}
	classifyURL, legacyURL, err := classifyEndpoints(opts.APIURL)
	if err != nil {
		return nil, err
	}
	mode := opts.Mode
	if mode == "" && opts.ShadowMode {
		mode = ModeShadow
	}
	if err := validateMode(mode); err != nil {
		return nil, err
	}
	if opts.Review != "" {
		if err := validateReview(opts.Review); err != nil {
			return nil, err
		}
	}
	maxConcurrent, err := limitOrDefault("MaxConcurrent", opts.MaxConcurrent, defaultMaxConcurrent)
	if err != nil {
		return nil, err
	}
	maxQueued, err := limitOrDefault("MaxQueued", opts.MaxQueued, defaultMaxQueued)
	if err != nil {
		return nil, err
	}
	outcomes, err := mergeRules(clientRules(opts.Outcomes))
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout < 0 {
		return nil, fmt.Errorf("firewall: Timeout must be non-negative, got %v", timeout)
	}
	var httpClient *http.Client
	if opts.HTTPClient == nil {
		if timeout == 0 {
			timeout = defaultTimeout
		}
		httpClient = &http.Client{Timeout: timeout}
	} else {
		clone := *opts.HTTPClient
		if timeout != 0 {
			clone.Timeout = timeout
		}
		httpClient = &clone
	}
	if httpClient.CheckRedirect == nil {
		httpClient.CheckRedirect = useLastResponseOnRedirect
	}
	return &Firewall{
		apiKey:           opts.APIKey,
		classifyURL:      classifyURL,
		legacyURL:        legacyURL,
		httpClient:       httpClient,
		mode:             mode,
		shadowMode:       mode == ModeShadow,
		onClassify:       opts.OnClassify,
		maxRetries:       defaultMaxRetries,
		retryBaseBackoff: time.Second,
		retryMaxBackoff:  30 * time.Second,
		retryJitter:      fullJitter,
		review:           opts.Review,
		pending:          newPendingVerdicts(maxConcurrent, maxQueued),
		outcomes:         outcomes,
	}, nil
}

func limitOrDefault(name string, value, fallback int) (int, error) {
	if value < 0 {
		return 0, fmt.Errorf("firewall: %s must be non-negative, got %d", name, value)
	}
	if value == 0 {
		return fallback, nil
	}
	return value, nil
}

func useLastResponseOnRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}
