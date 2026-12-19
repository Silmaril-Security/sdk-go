// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxErrorBodyBytes = 1 << 16
	classifyPath      = "/v2/classify"
	legacyPath        = "/classify"
)

func classifyEndpoints(apiURL string) (current string, legacy string, err error) {
	parsed, err := url.Parse(apiURL)
	if err != nil {
		return "", "", fmt.Errorf("firewall: parse APIURL: %w", err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return "", "", errors.New("firewall: parse APIURL: expected an HTTP or HTTPS URL with a hostname")
	}
	if strings.HasSuffix(parsed.Host, ":") {
		return "", "", errors.New("firewall: parse APIURL: port must not be empty")
	}
	if port := parsed.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "", "", fmt.Errorf("firewall: parse APIURL: port %q must be between 1 and 65535", port)
		}
	}
	escapedBase, versioned := strings.CutSuffix(strings.TrimSuffix(parsed.EscapedPath(), "/"), classifyPath)
	if !versioned {
		escapedBase = strings.TrimSuffix(escapedBase, legacyPath)
	}
	base, err := url.PathUnescape(escapedBase)
	if err != nil {
		return "", "", fmt.Errorf("firewall: parse APIURL: %w", err)
	}
	endpoint := func(path string) string {
		target := *parsed
		target.Path, target.RawPath = base+path, escapedBase+path
		return target.String()
	}
	return endpoint(classifyPath), endpoint(legacyPath), nil
}

var outcomeRefusal = regexp.MustCompile(`(?i)\boutcomes?\b`)

func predatesClassifyV2(status int) bool {
	return status == http.StatusForbidden || status == http.StatusNotFound || status == http.StatusMethodNotAllowed
}

func missingRoute(apiErr *APIError) bool {
	switch apiErr.Status {
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return true
	case http.StatusForbidden:
		var answer struct {
			Message string `json:"message"`
		}
		return json.Unmarshal([]byte(apiErr.Body), &answer) == nil && answer.Message == "Missing Authentication Token"
	}
	return false
}

func (f *Firewall) decide(
	ctx context.Context,
	payload any,
	batch bool,
	inputs int,
	requestedMode FirewallMode,
	review *ReviewLevel,
	outcomesSent bool,
) ([]BlockResult, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("firewall: marshal request: %w", err)
	}
	decideAt := func(endpoint string) ([]BlockResult, error) {
		resp, err := f.postDecisions(ctx, endpoint, body, batch)
		if err != nil {
			return nil, err
		}
		return blockResults(resp, inputs, requestedMode, review, outcomesSent)
	}
	decision := review != nil && *review == ReviewDecision
	if outcomesSent || decision {
		results, err := decideAt(f.classifyURL)
		return results, unservedOnVersion2(err, outcomesSent, decision)
	}
	if !f.legacyOnly.Load() {
		results, err := decideAt(f.classifyURL)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || !predatesClassifyV2(apiErr.Status) {
			return results, err
		}
	}
	results, err := decideAt(f.legacyURL)
	if err != nil {
		return nil, err
	}
	f.legacyOnly.Store(true)
	return results, nil
}

func unservedOnVersion2(err error, outcomesSent bool, decision bool) error {
	var apiErr *APIError
	switch {
	case !errors.As(err, &apiErr):
		return err
	case outcomesSent && missingRoute(apiErr):
		return &OutcomesCompatibilityError{Reason: fmt.Sprintf("version 2 of the classify API answered HTTP %d", apiErr.Status), Err: apiErr}
	case outcomesSent && refusesOutcomes(apiErr):
		return &OutcomesCompatibilityError{Reason: "the deployment refused the request: " + leading(apiErr.Body, refusalDetailRunes), Err: apiErr}
	case decision && predatesClassifyV2(apiErr.Status):
		return &ReviewCompatibilityError{Requested: ReviewDecision}
	}
	return err
}

const refusalDetailRunes = 300

func leading(text string, runes int) string {
	for i := range text {
		if runes == 0 {
			return text[:i]
		}
		runes--
	}
	return text
}

func refusesOutcomes(apiErr *APIError) bool {
	if apiErr.Status != http.StatusUnprocessableEntity {
		return false
	}
	var refusal struct {
		Detail json.RawMessage `json:"detail"`
	}
	if json.Unmarshal([]byte(apiErr.Body), &refusal) != nil || len(refusal.Detail) == 0 {
		return false
	}
	var reason string
	if json.Unmarshal(refusal.Detail, &reason) == nil {
		return outcomeRefusal.MatchString(reason)
	}
	var located []json.RawMessage
	if json.Unmarshal(refusal.Detail, &located) != nil {
		return false
	}
	for _, entry := range located {
		var validation struct {
			Loc []any `json:"loc"`
		}
		if json.Unmarshal(entry, &validation) == nil && slices.Contains(validation.Loc, any("outcomes")) {
			return true
		}
	}
	return false
}

func (f *Firewall) postDecisions(ctx context.Context, endpoint string, body []byte, batch bool) (decisionResponse, error) {
	var resp classifyResponse
	if err := f.postJSON(ctx, endpoint, body, &resp); err != nil {
		return decisionResponse{}, err
	}
	return resp.decisions(batch)
}

func (f *Firewall) postJSON(ctx context.Context, endpoint string, body []byte, out *classifyResponse) error {
	maxRetries := f.retryBudget(ctx)
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("firewall: build request: %w", err)
		}
		req.Header.Set("x-api-key", f.apiKey)
		req.Header.Set("content-type", "application/json")
		resp, err := f.httpClient.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if attempt < maxRetries {
				if err := waitBeforeRetry(ctx, f.retryDelay(attempt, nil)); err != nil {
					return err
				}
				continue
			}
			return fmt.Errorf("firewall: request failed: %w", err)
		}
		if isRetryableStatus(resp.StatusCode) && attempt < maxRetries {
			wait := f.retryDelay(attempt, resp)
			_ = resp.Body.Close()
			if err := waitBeforeRetry(ctx, wait); err != nil {
				return err
			}
			continue
		}
		if resp.StatusCode >= 300 {
			return apiErrorFromResponse(ctx, resp)
		}
		observed := &observedBody{body: resp.Body}
		decoder := json.NewDecoder(observed)
		var candidate classifyResponse
		decodeErr := decoder.Decode(&candidate)
		if decodeErr == nil {
			decodeErr = checkResponseTail(decoder.Buffered(), observed, resp.ContentLength)
		}
		_ = resp.Body.Close()
		if decodeErr == nil {
			*out = candidate
			return nil
		}
		if observed.err == nil || !errors.Is(decodeErr, observed.err) {
			return fmt.Errorf("firewall: decode response: %w", decodeErr)
		}
		// The body was interrupted before its response framing was complete.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt < maxRetries {
			if err := waitBeforeRetry(ctx, f.retryDelay(attempt, nil)); err != nil {
				return err
			}
			continue
		}
		return fmt.Errorf("firewall: read response: %w", observed.err)
	}
}

// A declared Content-Length bounds the document. For an open-ended stream,
// check the bytes already buffered and preserve completion on the first verdict.
func checkResponseTail(buffered io.Reader, body *observedBody, contentLength int64) error {
	if err := checkJSONWhitespace(buffered); err != nil || contentLength <= 0 {
		return err
	}
	if body.err != nil {
		return body.err
	}
	return checkJSONWhitespace(body)
}

func checkJSONWhitespace(reader io.Reader) error {
	var buffer [512]byte
	for {
		n, err := reader.Read(buffer[:])
		if len(bytes.Trim(buffer[:n], " \t\r\n")) != 0 {
			return errors.New("unexpected data after JSON document")
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// observedBody records the first real error its body returns from Read, so a
// failed decode can be told apart from a transport interruption. io.EOF is a
// clean end of body and is not recorded.
type observedBody struct {
	body io.Reader
	err  error
}

func (o *observedBody) Read(p []byte) (int, error) {
	n, err := o.body.Read(p)
	if err != nil && err != io.EOF && o.err == nil {
		o.err = err
	}
	return n, err
}

func apiErrorFromResponse(ctx context.Context, resp *http.Response) error {
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	_ = resp.Body.Close()
	if ctxErr := ctx.Err(); readErr != nil && ctxErr != nil {
		return ctxErr
	}
	apiErr := &APIError{
		Status:     resp.StatusCode,
		StatusText: http.StatusText(resp.StatusCode),
		Body:       string(bodyBytes),
	}
	var parsed struct {
		Details *MalformedInputDetails `json:"details"`
	}
	if err := json.Unmarshal(bodyBytes, &parsed); err == nil {
		apiErr.Details = parsed.Details
	}
	return apiErr
}

func isRetryableStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout,
		http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func (f *Firewall) retryDelay(attempt int, resp *http.Response) time.Duration {
	if resp != nil {
		if delay, ok := retryAfter(resp.Header.Get("Retry-After")); ok {
			return delay
		}
	}
	delay := cappedExponentialBackoff(f.retryBaseBackoff, f.retryMaxBackoff, attempt)
	if f.retryJitter == nil {
		return delay
	}
	return f.retryJitter(delay)
}

func cappedExponentialBackoff(base, max time.Duration, attempt int) time.Duration {
	if base <= 0 {
		return 0
	}
	if max <= 0 {
		return base
	}
	delay := base
	for i := 0; i < attempt; i++ {
		if delay >= max/2 {
			return max
		}
		delay *= 2
	}
	if delay > max {
		return max
	}
	return delay
}

func fullJitter(delay time.Duration) time.Duration {
	if delay <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(delay)))
}

func retryAfter(value string) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds < 0 {
			return 0, false
		}
		return time.Duration(seconds) * time.Second, true
	}
	when, err := http.ParseTime(value)
	if err != nil {
		return 0, false
	}
	delay := time.Until(when)
	if delay < 0 {
		delay = 0
	}
	return delay, true
}

func waitBeforeRetry(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
