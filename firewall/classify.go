// Copyright (c) 2024-2026 Silmaril Security Inc. All rights reserved.

package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type singleRequestPayload struct {
	Resource *GovernanceResource     `json:"resource,omitempty"`
	Text     string                  `json:"text"`
	Mode     FirewallMode            `json:"mode,omitempty"`
	Hook     HookLabel               `json:"hook,omitempty"`
	ToolName string                  `json:"tool_name,omitempty"`
	Metadata *ClassificationMetadata `json:"metadata,omitempty"`
	Review   *ReviewLevel            `json:"review,omitempty"`
}

type batchRequestPayload struct {
	Resources []*GovernanceResource     `json:"resources,omitempty"`
	Texts     []string                  `json:"texts"`
	Mode      FirewallMode              `json:"mode,omitempty"`
	Hooks     []HookLabel               `json:"hooks,omitempty"`
	ToolNames []*string                 `json:"tool_names,omitempty"`
	Metadata  []*ClassificationMetadata `json:"metadata,omitempty"`
	Review    *ReviewLevel              `json:"review,omitempty"`
}

type singleResponse struct {
	Prediction     Prediction          `json:"prediction"`
	Score          float64             `json:"score"`
	Threshold      float64             `json:"threshold"`
	Mode           FirewallMode        `json:"mode"`
	PrimaryOutcome *string             `json:"primary_outcome"`
	OutcomeScores  outcomeScoreMap     `json:"outcome_scores"`
	DetectorScores detectorScoreMap    `json:"detector_scores"`
	DetectorCounts detectorCountMap    `json:"detector_counts"`
	Governance     *GovernanceDecision `json:"governance"`
	// Review stays loosely typed. Explicit selections require an exact string
	// acknowledgement; any other JSON value is a compatibility error. Omitted
	// selections ignore the field, including unexpected types.
	Review any `json:"review,omitempty"`
}

// UnmarshalJSON distinguishes absent or null diagnostics from valid zero
// values and validates response-only governance wire constraints without
// changing the public governance types.
func (r *singleResponse) UnmarshalJSON(data []byte) error {
	type responseFields singleResponse
	var wire struct {
		responseFields
		Score      json.RawMessage `json:"score"`
		Threshold  json.RawMessage `json:"threshold"`
		Governance json.RawMessage `json:"governance"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	governance, err := decodeResponseGovernance(wire.Governance)
	if err != nil {
		return err
	}
	score, err := decodeVerdictNumber("score", wire.Score)
	if err != nil {
		return err
	}
	threshold, err := decodeVerdictNumber("threshold", wire.Threshold)
	if err != nil {
		return err
	}
	*r = singleResponse(wire.responseFields)
	r.Score = score
	r.Threshold = threshold
	r.Governance = governance
	return nil
}

type responseGovernanceDecision struct {
	Action           GovernanceAction            `json:"action"`
	PolicyVersion    string                      `json:"policy_version"`
	RuleID           string                      `json:"rule_id,omitempty"`
	Resource         *responseGovernanceResource `json:"resource"`
	IdentityRevision *string                     `json:"identity_revision"`
	Reason           *string                     `json:"reason"`
}

type responseGovernanceResource struct {
	Kind     GovernanceResourceKind `json:"kind"`
	ID       string                 `json:"id,omitempty"`
	ParentID *string                `json:"parent_id"`
}

func decodeResponseGovernance(encoded json.RawMessage) (*GovernanceDecision, error) {
	if len(encoded) == 0 {
		return nil, nil
	}
	var wire *responseGovernanceDecision
	if err := json.Unmarshal(encoded, &wire); err != nil {
		return nil, err
	}
	if wire == nil {
		return nil, nil
	}
	if wire.IdentityRevision != nil && isPythonBlank(*wire.IdentityRevision) {
		return nil, fmt.Errorf("firewall: response governance identity_revision must be null, omitted, or a non-blank string")
	}
	if wire.Reason != nil && isPythonBlank(*wire.Reason) {
		return nil, fmt.Errorf("firewall: response governance reason must be null, omitted, or a non-blank string")
	}
	decision := &GovernanceDecision{
		Action:        wire.Action,
		PolicyVersion: wire.PolicyVersion,
		RuleID:        wire.RuleID,
	}
	if wire.IdentityRevision != nil {
		decision.IdentityRevision = *wire.IdentityRevision
	}
	if wire.Reason != nil {
		decision.Reason = *wire.Reason
	}
	if wire.Resource != nil {
		resource := &GovernanceResource{
			Kind: wire.Resource.Kind,
			ID:   wire.Resource.ID,
		}
		if wire.Resource.ParentID != nil {
			resource.ParentID = *wire.Resource.ParentID
			if resource.Kind != GovernanceMCPTool && resource.ParentID == "" {
				return nil, fmt.Errorf("firewall: response governance resource parent_id must be null or omitted for non-mcp_tool")
			}
		}
		decision.Resource = resource
	}
	return decision, nil
}

func decodeVerdictNumber(field string, encoded json.RawMessage) (float64, error) {
	var value *float64
	if err := json.Unmarshal(encoded, &value); err != nil || value == nil || *value < 0 || *value > 1 {
		return 0, fmt.Errorf("firewall: response %s must be a number between 0 and 1", field)
	}
	return *value, nil
}

type batchResponse struct {
	Predictions []singleResponse `json:"predictions"`
	Review      any              `json:"review,omitempty"`
}

// Classify classifies one complete logical event in a single request.
func (f *Firewall) Classify(ctx context.Context, text string, opts ...ClassifyOption) (BlockResult, error) {
	return f.classifyConfigured(ctx, text, newClassifyConfig(opts))
}

func newClassifyConfig(opts []ClassifyOption) classifyConfig {
	var cfg classifyConfig
	for _, opt := range opts {
		opt(&cfg)
	}
	return cfg
}

func (f *Firewall) classifyConfigured(ctx context.Context, text string, cfg classifyConfig) (BlockResult, error) {
	if cfg.requestID == "" {
		cfg.requestID = newRequestID()
	}
	text = sanitizeText(text)
	mode, err := f.effectiveMode(cfg.mode, cfg.shadowMode)
	if err != nil {
		return BlockResult{}, err
	}
	cfg.mode = &mode
	review, err := f.effectiveReview(cfg.review)
	if err != nil {
		return BlockResult{}, err
	}
	cfg.review = review
	result, err := f.classifySingleRaw(ctx, text, cfg)
	if err != nil {
		return BlockResult{}, err
	}
	event := f.newClassifyEvent(text, cfg.hook, cfg.toolName, result)
	if observer, queued := ctx.Value(queuedObserverKey{}).(*func()); queued {
		if f.onClassify != nil {
			*observer = func() { f.fireClassifyEvent(event) }
		}
	} else {
		f.fireClassifyEvent(event)
	}
	if event.Blocked && event.Mode == ModeBlock {
		return result, firewallBlockedErrorFromEvent(event)
	}
	return result, nil
}

func requestGovernanceResource(context *GovernanceContext) (*GovernanceResource, error) {
	if context == nil || context.Resource == nil {
		return nil, nil
	}
	resource := *context.Resource
	if err := validateGovernanceResource(resource); err != nil {
		return nil, fmt.Errorf("firewall: %w", err)
	}
	return &resource, nil
}

func validateGovernanceResource(resource GovernanceResource) error {
	switch resource.Kind {
	case GovernanceAgent, GovernanceTool, GovernanceMCPServer, GovernanceMCPTool, GovernancePlugin, GovernanceSkill, GovernanceExtension:
	default:
		return errors.New("invalid governance resource kind")
	}
	if strings.TrimSpace(resource.ID) == "" {
		return errors.New("governance resource id must be non-empty")
	}
	if resource.Kind == GovernanceMCPTool {
		if strings.TrimSpace(resource.ParentID) == "" {
			return errors.New("mcp_tool requires a non-empty parent_id")
		}
	} else if resource.ParentID != "" {
		return errors.New("parent_id is valid only for mcp_tool")
	}
	return nil
}

func (f *Firewall) classifySingleRaw(ctx context.Context, text string, cfg classifyConfig) (BlockResult, error) {
	metadata, err := sdkMetadata(cfg.metadata, cfg.requestID, nil)
	if err != nil {
		return BlockResult{}, err
	}
	resource, err := requestGovernanceResource(cfg.governance)
	if err != nil {
		return BlockResult{}, err
	}
	setGovernanceMetadata(metadata, cfg.governance)
	payload := singleRequestPayload{
		Resource: resource,
		Text:     text,
		Metadata: metadata,
	}
	if cfg.mode != nil {
		payload.Mode = *cfg.mode
	}
	if cfg.hook != "" {
		payload.Hook = cfg.hook
	}
	if cfg.toolName != "" {
		payload.ToolName = cfg.toolName
	}
	payload.Review = cfg.review
	var resp singleResponse
	if err := f.postJSON(ctx, payload, &resp); err != nil {
		return BlockResult{}, err
	}
	if err := verifyReviewAcknowledgement(cfg.review, resp.Review); err != nil {
		return BlockResult{}, err
	}
	result, err := blockResultFromResponse(resp, payload.Mode)
	if err != nil {
		return BlockResult{}, err
	}
	if cfg.review != nil {
		result.Review = *cfg.review
	}
	return result, nil
}

// ClassifyBatch classifies multiple independent texts in a single request.
// When hooks or toolNames are provided, their length must equal len(texts).
func (f *Firewall) ClassifyBatch(ctx context.Context, texts []string, opts ...BatchClassifyOption) ([]BlockResult, error) {
	var cfg batchClassifyConfig
	for _, opt := range opts {
		opt(&cfg)
	}
	if cfg.requestID == "" {
		cfg.requestID = newRequestID()
	}
	texts = sanitizeTexts(texts)
	mode, err := f.effectiveMode(cfg.mode, cfg.shadowMode)
	if err != nil {
		return nil, err
	}
	cfg.mode = &mode
	review, err := f.effectiveReview(cfg.review)
	if err != nil {
		return nil, err
	}
	cfg.review = review
	results, err := f.classifyBatchRaw(ctx, texts, cfg)
	if err != nil {
		return nil, err
	}
	blocked := make([]BlockedBatchItem, 0)
	for i, result := range results {
		event := f.newClassifyEvent(texts[i], batchHookAt(cfg, i), batchToolNameAt(cfg, i), result)
		f.fireClassifyEvent(event)
		if event.Blocked && event.Mode == ModeBlock {
			blocked = append(blocked, BlockedBatchItem{
				Index:    i,
				Text:     texts[i],
				Hook:     event.Hook,
				ToolName: event.ToolName,
				Result:   result,
			})
		}
	}
	if len(blocked) > 0 {
		return results, &BatchFirewallBlockedError{Blocked: blocked}
	}
	return results, nil
}

func (f *Firewall) classifyBatchRaw(ctx context.Context, texts []string, cfg batchClassifyConfig) ([]BlockResult, error) {
	if len(texts) == 0 {
		return nil, errors.New("firewall: texts must not be empty")
	}
	if len(cfg.hooks) != 0 && len(cfg.hooks) != len(texts) {
		return nil, fmt.Errorf("firewall: hooks length %d does not match texts length %d", len(cfg.hooks), len(texts))
	}
	if len(cfg.toolNames) != 0 && len(cfg.toolNames) != len(texts) {
		return nil, fmt.Errorf("firewall: toolNames length %d does not match texts length %d", len(cfg.toolNames), len(texts))
	}
	if cfg.metadataSet && len(cfg.metadata) != len(texts) {
		return nil, fmt.Errorf("firewall: metadata length %d does not match texts length %d", len(cfg.metadata), len(texts))
	}
	if cfg.governance != nil && len(cfg.governance) != len(texts) {
		return nil, fmt.Errorf("firewall: governance length %d does not match texts length %d", len(cfg.governance), len(texts))
	}
	payload := batchRequestPayload{
		Texts: texts,
	}
	if cfg.mode != nil {
		payload.Mode = *cfg.mode
	}
	if len(cfg.hooks) > 0 {
		payload.Hooks = cfg.hooks
	}
	if len(cfg.toolNames) > 0 {
		payload.ToolNames = batchToolNames(cfg.toolNames)
	}
	metadata, err := batchMetadata(cfg, len(texts))
	if err != nil {
		return nil, err
	}
	payload.Metadata = metadata
	payload.Review = cfg.review
	if cfg.governance != nil {
		payload.Resources = make([]*GovernanceResource, len(texts))
		for i, context := range cfg.governance {
			resource, err := requestGovernanceResource(context)
			if err != nil {
				return nil, err
			}
			payload.Resources[i] = resource
		}
	}
	var resp batchResponse
	if err := f.postJSON(ctx, payload, &resp); err != nil {
		return nil, err
	}
	if err := verifyReviewAcknowledgement(cfg.review, resp.Review); err != nil {
		return nil, err
	}
	if len(resp.Predictions) != len(texts) {
		return nil, fmt.Errorf("firewall: predictions length %d does not match texts length %d", len(resp.Predictions), len(texts))
	}
	results := make([]BlockResult, len(resp.Predictions))
	for i, p := range resp.Predictions {
		result, err := blockResultFromResponse(p, payload.Mode)
		if err != nil {
			return nil, err
		}
		if cfg.review != nil {
			result.Review = *cfg.review
		}
		results[i] = result
	}
	return results, nil
}

func (f *Firewall) newClassifyEvent(text string, hook HookLabel, toolName string, result BlockResult) ClassifyEvent {
	if hook == "" {
		hook = HookUnknown
	}
	effectiveMode := result.Mode
	if effectiveMode == "" {
		// Preserve the pre-0.6 direct-SDK default without claiming that a
		// mode-less legacy response was a backend Block decision.
		effectiveMode = ModeBlock
	}
	return ClassifyEvent{
		Hook:       hook,
		ToolName:   toolName,
		Text:       text,
		Result:     result,
		Blocked:    result.Prediction == PredictionMalicious || (result.Governance != nil && result.Governance.Action == GovernanceBlock),
		Mode:       effectiveMode,
		ShadowMode: effectiveMode == ModeShadow,
	}
}

func validateMode(mode FirewallMode) error {
	switch mode {
	case "", ModeShadow, ModeWarn, ModeBlock:
		return nil
	default:
		return fmt.Errorf("firewall: mode must be shadow, warn, or block, got %q", mode)
	}
}

func validateReview(review ReviewLevel) error {
	switch review {
	case ReviewStandard, ReviewDeep:
		return nil
	default:
		return fmt.Errorf("firewall: review must be standard or deep, got %q", review)
	}
}

func (f *Firewall) effectiveReview(review *ReviewLevel) (*ReviewLevel, error) {
	if review != nil {
		if err := validateReview(*review); err != nil {
			return nil, err
		}
		selected := *review
		return &selected, nil
	}
	if f.review == "" {
		return nil, nil
	}
	selected := f.review
	return &selected, nil
}

func verifyReviewAcknowledgement(requested *ReviewLevel, acknowledged any) error {
	if requested == nil {
		return nil
	}
	got, ok := acknowledged.(string)
	if ok && ReviewLevel(got) == *requested {
		return nil
	}
	var echoed ReviewLevel
	if ok {
		echoed = ReviewLevel(got)
	}
	return &ReviewCompatibilityError{Requested: *requested, Acknowledged: echoed}
}

func legacyMode(shadowMode bool) FirewallMode {
	if shadowMode {
		return ModeShadow
	}
	return ModeBlock
}

func (f *Firewall) effectiveMode(mode *FirewallMode, shadowMode *bool) (FirewallMode, error) {
	if mode != nil {
		if err := validateMode(*mode); err != nil {
			return "", err
		}
		return *mode, nil
	}
	if shadowMode != nil {
		return legacyMode(*shadowMode), nil
	}
	return f.mode, nil
}

func (f *Firewall) fireClassifyEvent(event ClassifyEvent) {
	if f.onClassify != nil {
		safeClassifyCallback(f.onClassify, event)
	}
}

func safeClassifyCallback(fn func(ClassifyEvent), event ClassifyEvent) {
	defer func() {
		_ = recover()
	}()
	fn(event)
}

func firewallBlockedErrorFromEvent(event ClassifyEvent) *FirewallBlockedError {
	return &FirewallBlockedError{
		Score:      event.Result.Score,
		Threshold:  event.Result.Threshold,
		PromptText: event.Text,
		Hook:       event.Hook,
		ToolName:   event.ToolName,
		Result:     event.Result,
	}
}

func batchHookAt(cfg batchClassifyConfig, index int) HookLabel {
	if len(cfg.hooks) == 0 {
		return HookUnknown
	}
	if cfg.hooks[index] == "" {
		return HookUnknown
	}
	return cfg.hooks[index]
}

func batchToolNameAt(cfg batchClassifyConfig, index int) string {
	if len(cfg.toolNames) == 0 {
		return ""
	}
	return cfg.toolNames[index]
}

func repeatHooks(hook HookLabel, n int) []HookLabel {
	hooks := make([]HookLabel, n)
	for i := range hooks {
		hooks[i] = hook
	}
	return hooks
}

func repeatToolNames(toolName string, n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = toolName
	}
	return names
}

func batchToolNames(names []string) []*string {
	out := make([]*string, len(names))
	for i, name := range names {
		if name == "" {
			continue
		}
		name := name
		out[i] = &name
	}
	return out
}

func batchMetadata(cfg batchClassifyConfig, length int) ([]*ClassificationMetadata, error) {
	out := make([]*ClassificationMetadata, length)
	for i := 0; i < length; i++ {
		var item *ClassificationMetadata
		if cfg.metadataSet && cfg.metadata[i] != nil {
			item = &cfg.metadata[i]
		}
		metadata, err := sdkMetadata(item, cfg.requestID, &i)
		if err != nil {
			return nil, err
		}
		if cfg.governance != nil {
			setGovernanceMetadata(metadata, cfg.governance[i])
		}
		out[i] = metadata
	}
	return out, nil
}

func blockResultFromResponse(resp singleResponse, requestedMode ...FirewallMode) (BlockResult, error) {
	switch resp.Prediction {
	case PredictionBenign, PredictionMalicious:
	default:
		return BlockResult{}, fmt.Errorf("firewall: invalid prediction %q", resp.Prediction)
	}
	if resp.Mode != "" {
		if err := validateMode(resp.Mode); err != nil {
			return BlockResult{}, fmt.Errorf("firewall: invalid backend mode %q", resp.Mode)
		}
	}
	if resp.Governance != nil {
		if resp.Governance.Action != GovernanceAllow && resp.Governance.Action != GovernanceBlock {
			return BlockResult{}, fmt.Errorf("firewall: response governance action must be allow or block")
		}
		if resp.Governance.PolicyVersion == "" {
			return BlockResult{}, fmt.Errorf("firewall: response governance policy_version must be non-empty")
		}
		if resp.Governance.Resource != nil {
			if err := validateGovernanceResource(*resp.Governance.Resource); err != nil {
				return BlockResult{}, fmt.Errorf("firewall: response %w", err)
			}
		}
	}
	mode := resp.Mode
	if len(requestedMode) > 0 && requestedMode[0] != "" {
		// A supplied mode is the per-request override contract. Prefer it
		// during rolling upgrades so a missing or stale response field cannot
		// strengthen enforcement beyond what the caller requested.
		mode = requestedMode[0]
	}
	var primary PrimaryOutcome
	if resp.PrimaryOutcome != nil {
		normalized, err := normalizePrimaryOutcome(*resp.PrimaryOutcome, "primary_outcome")
		if err != nil {
			return BlockResult{}, err
		}
		primary = normalized
	}
	outcomeScores, err := normalizeHarmfulOutcomeFloatMap(map[string]float64(resp.OutcomeScores), "outcome_scores")
	if err != nil {
		return BlockResult{}, err
	}
	detectorScores, err := normalizeHarmfulOutcomeFloatMap(map[string]float64(resp.DetectorScores), "detector_scores")
	if err != nil {
		return BlockResult{}, err
	}
	detectorCounts, err := normalizeHarmfulOutcomeIntMap(map[string]int(resp.DetectorCounts), "detector_counts")
	if err != nil {
		return BlockResult{}, err
	}
	return BlockResult{
		Prediction:     resp.Prediction,
		Score:          resp.Score,
		Threshold:      resp.Threshold,
		Mode:           mode,
		PrimaryOutcome: primary,
		OutcomeScores:  outcomeScores,
		DetectorScores: detectorScores,
		DetectorCounts: detectorCounts,
		Governance:     resp.Governance,
	}, nil
}
