// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

package firewall

import "fmt"

// MalformedInputDetails carries a prompt-minimal diagnostic returned by the API
// when malformed text still reaches tokenization.
type MalformedInputDetails struct {
	Field          string `json:"field,omitempty"`
	InputIndex     *int   `json:"inputIndex,omitempty"`
	CharOffset     *int   `json:"charOffset,omitempty"`
	MalformedToken string `json:"malformedToken,omitempty"`
	CodePoint      string `json:"codePoint,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// APIError is returned when the firewall API responds with a non-2xx status
// after any retryable response has been exhausted.
type APIError struct {
	Status     int
	StatusText string
	Body       string
	Details    *MalformedInputDetails
}

func (e *APIError) Error() string {
	if e.StatusText == "" {
		return fmt.Sprintf("Silmaril API error %d", e.Status)
	}
	return fmt.Sprintf("Silmaril API error %d %s", e.Status, e.StatusText)
}

// FirewallBlockedError is returned by Classify when a classified request is
// blocked by the Firewall and shadow mode is not enabled.
type FirewallBlockedError struct {
	PromptText string
	Hook       HookLabel
	ToolName   string
	Result     BlockResult
}

func (e *FirewallBlockedError) Error() string {
	return "firewall: request blocked"
}

// PromptBlockedError is the old name for FirewallBlockedError.
//
// Deprecated: use FirewallBlockedError.
type PromptBlockedError = FirewallBlockedError

// BlockedBatchItem describes one blocked item in a ClassifyBatch call.
type BlockedBatchItem struct {
	Index    int
	Text     string
	Hook     HookLabel
	ToolName string
	Result   BlockResult
}

// BatchFirewallBlockedError is returned by ClassifyBatch when one or more
// classified texts are blocked by the Firewall and shadow mode is not enabled.
type BatchFirewallBlockedError struct {
	Blocked []BlockedBatchItem
}

func (e *BatchFirewallBlockedError) Error() string {
	if len(e.Blocked) == 1 {
		return fmt.Sprintf("firewall: batch request blocked at index %d", e.Blocked[0].Index)
	}
	return fmt.Sprintf("firewall: batch requests blocked (%d items)", len(e.Blocked))
}

// BatchPromptBlockedError is the old name for BatchFirewallBlockedError.
//
// Deprecated: use BatchFirewallBlockedError.
type BatchPromptBlockedError = BatchFirewallBlockedError

// ReviewCompatibilityError is returned when an explicit review selection is
// not acknowledged with the same top-level string, or when version 2 of the
// classify API answers a "decision" review with 403, 404, or 405, so the
// deployment does not offer decision review. It is not retryable.
type ReviewCompatibilityError struct {
	Requested    ReviewLevel
	Acknowledged ReviewLevel
}

func (e *ReviewCompatibilityError) Error() string {
	if e.Acknowledged == "" {
		return fmt.Sprintf("firewall: review %q was not acknowledged", e.Requested)
	}
	return fmt.Sprintf("firewall: review acknowledgement %q does not match requested %q", e.Acknowledged, e.Requested)
}

// OutcomesCompatibilityError is returned when a call sent custom outcomes and
// the deployment did not evaluate them: the response carries no outcomes
// field or a malformed one, version 2 of the classify API answered 404 or 405, or 403 with API
// Gateway's missing-route answer, or the deployment refused the outcomes as
// invalid, such as a custom slug that clashes with a
// built-in outcome. It is never a pass, and such a call never falls back to
// version 1.
type OutcomesCompatibilityError struct {
	Reason string
	// Err is the API error behind a refusal or behind version 2's 404, 405 or
	// missing-route 403, when there is one.
	Err error
}

func (e *OutcomesCompatibilityError) Error() string {
	if e.Err != nil {
		return "firewall: custom outcomes were not evaluated: " + e.Reason + ": " + e.Err.Error()
	}
	return "firewall: custom outcomes were not evaluated: " + e.Reason
}

func (e *OutcomesCompatibilityError) Unwrap() error {
	return e.Err
}

// FirewallMiddlewareError is returned when an outcome handler misuses its
// continuation, or when a WithOutcomes rule whose handler is of another
// result type than the Protect call returns applies to one of its checks in
// Block mode.
type FirewallMiddlewareError struct {
	Reason string
}

func (e *FirewallMiddlewareError) Error() string {
	return "firewall: " + e.Reason
}
