// Installed-module customer application using parallel protection; the runner copies this into an independent module.
package main

import (
	"context"
	"encoding/json"
	"errors"
	fw "github.com/Silmaril-Security/sdk-go/firewall"
	"os"
	"slices"
	"time"
)

func main() {
	var scenario struct {
		UserInput string `json:"user_input"`
		ToolName  string `json:"tool_name"`
		Outcomes  []struct {
			Slug    string `json:"slug"`
			Prompt  string `json:"prompt"`
			Handler string `json:"handler"`
		} `json:"outcomes"`
		Cases []struct {
			ID   string `json:"id"`
			Text string `json:"text"`
		} `json:"cases"`
	}
	data, err := os.ReadFile(os.Getenv("CUSTOMER_SCENARIO"))
	must(err)
	must(json.Unmarshal(data, &scenario))
	run := os.Getenv("CUSTOMER_RUN_ID")
	handled := []string{}
	handlers := map[string]fw.OutcomeHandler{
		"log": func(ctx context.Context, event *fw.OutcomeContext, next fw.NextFunc) error {
			handled = append(handled, event.Outcome)
			return next(ctx)
		},
		"block": func(_ context.Context, event *fw.OutcomeContext, _ fw.NextFunc) error {
			handled = append(handled, event.Outcome)
			return nil
		},
	}
	outcomes := []fw.OutcomeRule{}
	seen := map[string]bool{}
	for _, r := range scenario.Outcomes {
		handler, ok := handlers[r.Handler]
		if !ok || r.Slug == "" || r.Prompt == "" || seen[r.Slug] {
			panic("scenario rules must be custom outcomes with unique slugs, handled by log or block")
		}
		seen[r.Slug] = true
		outcomes = append(outcomes, fw.OutcomeRule{Slug: r.Slug, Prompt: r.Prompt, Hooks: []fw.HookLabel{fw.HookToolResponse}, Handler: handler})
	}
	var result fw.BlockResult
	var verdicts []fw.ClassifyEvent
	client, err := fw.New(fw.Options{
		APIKey:     os.Getenv("SILMARIL_API_KEY"),
		APIURL:     os.Getenv("SILMARIL_API_URL"),
		Mode:       fw.ModeBlock,
		OnClassify: func(event fw.ClassifyEvent) { verdicts = append(verdicts, event) },
		Outcomes:   outcomes,
	})
	must(err)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	_, err = client.Classify(ctx, scenario.UserInput, fw.WithHook(fw.HookUserInput), fw.WithRequestID(run+"-user"))
	must(err)
	rows := []map[string]any{}
	for _, item := range scenario.Cases {
		id := run + "-" + item.ID
		handled = []string{}
		verdicts = nil
		summary, err := fw.Protect(ctx, client, item.Text,
			func(context.Context) (string, error) { return "Search performance improved; settings fixed.\n", nil },
			fw.WithHook(fw.HookToolResponse), fw.WithToolName(scenario.ToolName), fw.WithRequestID(id))
		var denied *fw.FirewallBlockedError
		blocked := errors.As(err, &denied)
		if err != nil && !blocked {
			panic("classification failed")
		}
		if len(verdicts) != 1 || verdicts[0].Hook != fw.HookToolResponse || verdicts[0].Text != item.Text {
			panic("protect did not report exactly this case's verdict")
		}
		result = verdicts[0].Result
		path := item.ID + ".summary.txt"
		if !blocked {
			must(os.WriteFile(path, []byte(summary), 0600))
		}
		_, stat := os.Stat(path)
		rows = append(rows, map[string]any{"id": item.ID, "request_id": id, "action": result.Action, "blocked": blocked, "wrote_summary": stat == nil, "outcomes": reported(result), "triggered": triggeredOnBlock(result), "handled": handled})
	}
	data, err = json.Marshal(map[string]any{"run_id": run, "cases": rows})
	must(err)
	must(os.WriteFile(os.Getenv("CUSTOMER_RESULT"), data, 0600))
}

func triggeredOnBlock(result fw.BlockResult) []string {
	if result.Action == fw.ActionAllow {
		return nil
	}
	return triggered(result)
}

func reported(result fw.BlockResult) []string {
	if result.Action == fw.ActionAllow {
		return nil
	}
	return result.Outcomes.Slugs()
}

func triggered(result fw.BlockResult) []string {
	var slugs []string
	for _, slug := range append(result.Outcomes.Slugs(), string(result.Outcome)) {
		if slug != "" && !slices.Contains(slugs, slug) {
			slugs = append(slugs, slug)
		}
	}
	return slugs
}

func must(err error) {
	if err != nil {
		panic("customer execution failed")
	}
}
