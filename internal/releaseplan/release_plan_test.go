package releaseplan

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const testVersion = "1.2.3"

type gitFixture struct {
	bashPath      string
	env           []string
	gitPath       string
	origin        string
	plannerPath   string
	releaseStatus string
	work          string
	sha           string
}

func TestReleasePlanner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("release workflow integration tests require POSIX Bash and Git")
	}

	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skipf("release workflow integration tests require Bash: %v", err)
	}
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skipf("release workflow integration tests require Git: %v", err)
	}
	plannerPath, err := filepath.Abs(filepath.Join("..", "..", "scripts", "plan-release.sh"))
	if err != nil {
		t.Fatalf("resolve release planner path: %v", err)
	}

	t.Run("new tag", func(t *testing.T) {
		fixture := newGitFixture(t, bashPath, gitPath, plannerPath)
		fixture.releaseStatus = ""

		outputs := fixture.plan(t, fixture.sha)

		assertOutputs(t, outputs, true, true, fixture.sha)
		fixture.assertQualification(t, fixture.sha, outputs, fixture.sha)
	})

	for _, tagType := range []string{"lightweight", "annotated"} {
		t.Run("matching "+tagType+" tag", func(t *testing.T) {
			fixture := newGitFixture(t, bashPath, gitPath, plannerPath)
			fixture.publishTag(t, tagType, fixture.sha)

			outputs := fixture.plan(t, fixture.sha)

			assertOutputs(t, outputs, true, false, fixture.sha)
			fixture.releaseStatus = "200"
			assertOutputs(t, fixture.plan(t, fixture.sha), false, false, fixture.sha)
		})
	}

	t.Run("recover an earlier main tag with unchanged VERSION", func(t *testing.T) {
		fixture := newGitFixture(t, bashPath, gitPath, plannerPath)
		// The tagged candidate needs a formatting fix and predates both
		// orchestration scripts. Main fixes the formatting at the same VERSION.
		fixture.write(t, "candidate.go", "package candidate\nfunc F(){}\n")
		fixture.git(t, "add", "candidate.go")
		taggedSHA := fixture.commitMain(t, "unformatted candidate")
		fixture.publishTag(t, "annotated", taggedSHA)
		ref := "refs/tags/v" + testVersion
		tagBefore := fixture.git(t, "ls-remote", "--refs", "origin", ref)
		fixture.write(t, "CHANGELOG.md", "## v"+testVersion+"\n\nEdited notes on main.\n")
		fixture.write(t, "candidate.go", "package candidate\n\nfunc F() {}\n")
		fixture.write(t, "go.mod", "module example.com/renamed-sdk\n\ngo 1.22\n")
		if err := os.Mkdir(filepath.Join(fixture.work, "scripts"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"plan-release.sh", "extract-release-notes.sh"} {
			data, err := os.ReadFile(filepath.Join(filepath.Dir(plannerPath), name))
			if err != nil {
				t.Fatal(err)
			}
			fixture.write(t, filepath.Join("scripts", name), string(data))
		}
		fixture.git(t, "add", "scripts")
		laterSHA := fixture.commitMain(t, "later main commit")
		fixture.plannerPath = filepath.Join(fixture.work, "scripts", "plan-release.sh")

		if output, err := fixture.runWorkflowStep(t, "Format check"); err != nil {
			t.Fatalf("format check did not pass on later main: %v\n%s", err, output)
		}
		outputs := fixture.plan(t, laterSHA)
		assertOutputs(t, outputs, true, false, taggedSHA)
		if got := outputs["module_path"]; got != "example.com/sdk-go" {
			t.Errorf("release module path = %q, want the tagged commit module path", got)
		}
		fixture.assertQualification(t, laterSHA, outputs, taggedSHA)
		if output, err := fixture.runWorkflowStep(t, "Format check"); err == nil {
			t.Fatalf("later main's formatting fix qualified the tagged candidate:\n%s", output)
		}
		for _, name := range []string{"plan-release.sh", "extract-release-notes.sh"} {
			if _, err := os.Stat(filepath.Join(fixture.work, "scripts", name)); !os.IsNotExist(err) {
				t.Fatalf("expected no %s in the qualification checkout, stat returned %v", name, err)
			}
		}
		outputDir := t.TempDir()
		outputFile := filepath.Join(outputDir, "output")
		fixture.runSuccessfulWorkflowStep(t, "Extract changelog notes",
			"GITHUB_SHA="+laterSHA, "GITHUB_OUTPUT="+outputFile, "RUNNER_TEMP="+outputDir,
			"TAG="+outputs["tag"], "RELEASE_COMMIT="+outputs["release_commit"])
		notes, err := os.ReadFile(readOutputs(t, outputFile)["notes_file"])
		if err != nil {
			t.Fatal(err)
		}
		if got := string(notes); strings.TrimSpace(got) != "Original release notes." {
			t.Errorf("notes = %q, want original notes from the tagged commit", got)
		}
		fixture.assertBlockedEvidence(t, taggedSHA)
		if got := fixture.git(t, "ls-remote", "--refs", "origin", ref); got != tagBefore {
			t.Errorf("remote tag changed: before %q, after %q", tagBefore, got)
		}

		fixture.git(t, "switch", "main")
		fixture.releaseStatus = "200"
		outputs = fixture.plan(t, laterSHA)
		assertOutputs(t, outputs, false, false, taggedSHA)
		fixture.assertQualification(t, laterSHA, outputs, laterSHA)
		if output, err := fixture.runWorkflowStep(t, "Format check"); err != nil {
			t.Fatalf("format check after published-release skip did not use main: %v\n%s", err, output)
		}
	})

	t.Run("reject tag outside remote main even at the run SHA", func(t *testing.T) {
		fixture := newGitFixture(t, bashPath, gitPath, plannerPath)
		fixture.git(t, "switch", "-c", "off-main")
		fixture.write(t, "content.txt", "not on main\n")
		fixture.git(t, "commit", "-am", "off-main commit")
		offMain := strings.TrimSpace(fixture.git(t, "rev-parse", "HEAD"))
		fixture.publishTag(t, "lightweight", offMain)
		fixture.assertPlanFailure(t, offMain, "does not point to a commit on origin/main")
	})

	t.Run("reject tag with a different tagged VERSION", func(t *testing.T) {
		fixture := newGitFixture(t, bashPath, gitPath, plannerPath)
		fixture.write(t, "VERSION", "1.2.2\n")
		earlier := fixture.commitMain(t, "different version")
		fixture.publishTag(t, "lightweight", earlier)
		fixture.write(t, "VERSION", testVersion+"\n")
		later := fixture.commitMain(t, "restore release version")
		fixture.assertPlanFailure(t, later, "does not match the VERSION")
	})

	t.Run("release lookup failure is not a missing release", func(t *testing.T) {
		fixture := newGitFixture(t, bashPath, gitPath, plannerPath)
		fixture.publishTag(t, "lightweight", fixture.sha)
		fixture.releaseStatus = "503"
		fixture.assertPlanFailure(t, fixture.sha, "Unable to determine whether GitHub release")
	})

	t.Run("major release requires matching module path", func(t *testing.T) {
		fixture := newGitFixture(t, bashPath, gitPath, plannerPath)
		fixture.write(t, "VERSION", "2.0.0-rc.1\n")
		sha := fixture.commitMain(t, "choose v2 prerelease")
		fixture.assertPlanFailure(t, sha, "requires the /v2 module path suffix")
		fixture.write(t, "go.mod", "module example.com/sdk-go/v2\n\ngo 1.22\n")
		sha = fixture.commitMain(t, "match v2 module")
		outputs := fixture.plan(t, sha)
		if outputs["module_path"] != "example.com/sdk-go/v2" || outputs["prerelease"] != "true" || outputs["tag"] != "v2.0.0-rc.1" {
			t.Errorf("unexpected v2 prerelease plan: %v", outputs)
		}
	})

	t.Run("create release with the planned prerelease status", func(t *testing.T) {
		fixture := newGitFixture(t, bashPath, gitPath, plannerPath)
		for _, prerelease := range []string{"true", "false"} {
			fixture.runSuccessfulWorkflowStep(t, "Create GitHub release",
				"TAG=v1.2.3", "NOTES_FILE=notes.md", "PRERELEASE="+prerelease, "EXPECTED_PRERELEASE="+prerelease)
		}
	})

	t.Run("remote lookup failure", func(t *testing.T) {
		fixture := newGitFixture(t, bashPath, gitPath, plannerPath)
		missingOrigin := filepath.Join(t.TempDir(), "missing.git")
		fixture.git(t, "remote", "set-url", "origin", missingOrigin)
		fixture.assertPlanFailure(t, fixture.sha, "Unable to inspect remote tag")
	})
}

func newGitFixture(t *testing.T, bashPath, gitPath, plannerPath string) *gitFixture {
	t.Helper()

	root := t.TempDir()
	bin := t.TempDir()
	// All GitHub requests are handled by this local stub; Git may use
	// only the disposable filesystem remote below.
	ghStub := `#!/bin/sh
set -eu
if [ "$1" = release ]; then
  case "$2" in
    view) exit 1 ;;
    create) test "$*" = "release create v1.2.3 --verify-tag --title v1.2.3 --notes-file notes.md --prerelease=$EXPECTED_PRERELEASE"; exit ;;
  esac
fi
test "$#" = 3
test "$1" = api
test "$2" = --include
test "$3" = repos/example/sdk-go/releases/tags/v1.2.3
case "$RELEASE_HTTP_STATUS" in
  200) printf 'HTTP/2.0 200 OK\n\n{"tag_name":"v1.2.3"}\n' ;;
  404) printf 'HTTP/2.0 404 Not Found\n\n'; exit 1 ;;
  503) printf 'HTTP/2.0 503 Service Unavailable\n\n'; exit 1 ;;
  *) echo "unexpected GitHub lookup" >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(ghStub), 0o700); err != nil {
		t.Fatal(err)
	}
	fixture := &gitFixture{
		bashPath:      bashPath,
		env:           isolatedGitEnvironment(t.TempDir(), bin),
		gitPath:       gitPath,
		origin:        filepath.Join(root, "origin.git"),
		plannerPath:   plannerPath,
		releaseStatus: "404",
		work:          filepath.Join(root, "work"),
	}

	fixture.command(t, root, fixture.gitPath, "init", "--bare", fixture.origin)
	fixture.command(t, root, fixture.gitPath, "init", "--initial-branch=main", fixture.work)
	fixture.git(t, "config", "user.name", "Release Plan Test")
	fixture.git(t, "config", "user.email", "release-plan@example.invalid")
	fixture.git(t, "config", "commit.gpgSign", "false")
	fixture.git(t, "config", "tag.gpgSign", "false")
	fixture.git(t, "remote", "add", "origin", fixture.origin)

	fixture.write(t, "go.mod", "module example.com/sdk-go\n\ngo 1.22\n")
	fixture.write(t, "VERSION", testVersion+"\n")
	fixture.write(t, "content.txt", "release content\n")
	fixture.write(t, "CHANGELOG.md", "## v"+testVersion+"\n\nOriginal release notes.\n\n## v1.2.2\n\nOlder notes.\n")
	fixture.git(t, "add", "VERSION", "go.mod", "content.txt", "CHANGELOG.md")
	fixture.git(t, "commit", "-m", "release commit")
	fixture.sha = strings.TrimSpace(fixture.git(t, "rev-parse", "HEAD"))
	fixture.git(t, "push", "--set-upstream", "origin", "main")

	return fixture
}

func (f *gitFixture) publishTag(t *testing.T, tagType, sha string) {
	t.Helper()

	tag := "v" + testVersion
	switch tagType {
	case "lightweight":
		f.git(t, "tag", tag, sha)
	case "annotated":
		f.git(t, "tag", "-a", "-m", "release "+tag, tag, sha)
	default:
		t.Fatalf("unsupported tag type %q", tagType)
	}
	f.git(t, "push", "origin", "refs/tags/"+tag)
	f.git(t, "tag", "--delete", tag)
}

func (f *gitFixture) write(t *testing.T, name, contents string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.work, name), []byte(contents), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func (f *gitFixture) commitMain(t *testing.T, message string) string {
	t.Helper()
	f.git(t, "commit", "-am", message)
	f.git(t, "push", "origin", "main")
	return strings.TrimSpace(f.git(t, "rev-parse", "HEAD"))
}

func (f *gitFixture) plan(t *testing.T, sha string) map[string]string {
	t.Helper()

	outputFile := filepath.Join(t.TempDir(), "github-output")
	output, err := f.runPlanner(sha, outputFile)
	if err != nil {
		t.Fatalf("planner failed: %v\n%s", err, output)
	}

	return readOutputs(t, outputFile)
}

func (f *gitFixture) assertPlanFailure(t *testing.T, sha, diagnostic string) {
	t.Helper()
	outputFile := filepath.Join(t.TempDir(), "github-output")
	output, err := f.runPlanner(sha, outputFile)
	if err == nil || !strings.Contains(output, diagnostic) {
		t.Fatalf("planner = %v, output:\n%s\nwant failure with %q", err, output, diagnostic)
	}
	if data, err := os.ReadFile(outputFile); err == nil && len(data) != 0 {
		t.Fatalf("planner wrote outputs after a failure:\n%s", data)
	} else if err != nil && !os.IsNotExist(err) {
		t.Fatalf("read planner output: %v", err)
	}
}

func (f *gitFixture) assertQualification(t *testing.T, runSHA string, plan map[string]string, wantSHA string) {
	t.Helper()
	outputFile := filepath.Join(t.TempDir(), "output")
	f.runSuccessfulWorkflowStep(t, "Select qualification checkout",
		"GITHUB_SHA="+runSHA, "GITHUB_OUTPUT="+outputFile,
		"SHOULD_RELEASE="+plan["should_release"], "RELEASE_COMMIT="+plan["release_commit"])
	if outputs := readOutputs(t, outputFile); outputs["source_sha"] != wantSHA {
		t.Errorf("qualification outputs = %v, want source_sha=%s", outputs, wantSHA)
	}
	if head := strings.TrimSpace(f.git(t, "rev-parse", "HEAD")); head != wantSHA {
		t.Errorf("qualification HEAD = %s, want %s", head, wantSHA)
	}
}

func (f *gitFixture) assertBlockedEvidence(t *testing.T, wantSHA string) {
	t.Helper()
	for _, step := range []string{"Customer journey", "Customer journey with parallel protection"} {
		if !strings.Contains(workflowStep(t, step), "\n          source-sha: ${{ steps.qualification.outputs.source_sha }}\n") {
			t.Errorf("%s must record the qualification SHA", step)
		}
	}
	const step = "Check shared runner configuration"
	if !strings.Contains(workflowStep(t, step), "\n          SOURCE_SHA: ${{ steps.qualification.outputs.source_sha }}\n") {
		t.Fatalf("%s must use the qualification SHA for blocked evidence", step)
	}
	artifacts := t.TempDir()
	output, err := f.runWorkflowStep(t, step,
		"APP_KEY=", "APP_ID=", "SOURCE_SHA="+wantSHA,
		"GITHUB_OUTPUT="+filepath.Join(artifacts, "output"),
		"GITHUB_STEP_SUMMARY="+filepath.Join(artifacts, "summary"))
	if err == nil {
		t.Fatalf("unconfigured qualification did not fail:\n%s", output)
	}
	data, err := os.ReadFile(filepath.Join(f.work, "results", "result.json"))
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Status    string `json:"status"`
		SourceSHA string `json:"source_sha"`
	}
	if err := json.Unmarshal(data, &result); err != nil || result.Status != "BLOCKED" || result.SourceSHA != wantSHA {
		t.Errorf("blocked evidence = %s (error: %v), want BLOCKED at %s", data, err, wantSHA)
	}
}

func workflowStep(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	// Scope this to the release workflow's step indentation; no YAML
	// dependency is needed to exercise its inline shell in a local fixture.
	_, after, ok := strings.Cut(string(data), "\n      - name: "+name+"\n")
	if !ok {
		t.Fatalf("workflow step %q not found", name)
	}
	step, _, _ := strings.Cut(after, "\n      - ")
	return step + "\n"
}

func (f *gitFixture) runWorkflowStep(t *testing.T, name string, env ...string) (string, error) {
	t.Helper()
	_, script, ok := strings.Cut("\n"+workflowStep(t, name), "\n        run: ")
	if !ok {
		t.Fatalf("workflow step %q has no run script", name)
	}
	if block, ok := strings.CutPrefix(script, "|\n"); ok {
		lines := strings.Split(block, "\n")
		for i, line := range lines {
			lines[i] = strings.TrimPrefix(line, "          ")
		}
		script = strings.Join(lines, "\n")
	}
	cmd := exec.Command(f.bashPath, "-e", "-o", "pipefail", "-c", script)
	cmd.Dir = f.work
	cmd.Env = append(append([]string{}, f.env...), env...)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func (f *gitFixture) runSuccessfulWorkflowStep(t *testing.T, name string, env ...string) {
	t.Helper()
	if output, err := f.runWorkflowStep(t, name, env...); err != nil {
		t.Fatalf("workflow step %q failed: %v\n%s", name, err, output)
	}
}

func (f *gitFixture) runPlanner(sha, outputFile string) (string, error) {
	cmd := exec.Command(f.bashPath, f.plannerPath)
	cmd.Dir = f.work
	cmd.Env = append(append([]string{}, f.env...),
		"GITHUB_SHA="+sha,
		"GITHUB_OUTPUT="+outputFile,
		"GITHUB_REPOSITORY=example/sdk-go",
		"RELEASE_HTTP_STATUS="+f.releaseStatus,
	)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func (f *gitFixture) git(t *testing.T, args ...string) string {
	t.Helper()
	return f.command(t, f.work, f.gitPath, args...)
}

func (f *gitFixture) command(t *testing.T, dir, name string, args ...string) string {
	t.Helper()

	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = f.env
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s failed: %v\n%s", name, strings.Join(args, " "), err, output)
	}
	return string(output)
}

func isolatedGitEnvironment(home, bin string) []string {
	return []string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ALLOW_PROTOCOL=file",
	}
}

func readOutputs(t *testing.T, path string) map[string]string {
	t.Helper()

	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("open planner output: %v", err)
	}
	defer file.Close()

	outputs := make(map[string]string)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			t.Fatalf("invalid planner output line %q", scanner.Text())
		}
		outputs[key] = value
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read planner output: %v", err)
	}
	return outputs
}

func assertOutputs(t *testing.T, outputs map[string]string, shouldRelease, createTag bool, releaseCommit string) {
	t.Helper()

	want := map[string]string{
		"should_release": fmt.Sprint(shouldRelease),
		"create_tag":     fmt.Sprint(createTag),
		"version":        testVersion,
		"tag":            "v" + testVersion,
		"prerelease":     "false",
		"module_path":    "example.com/sdk-go",
		"release_commit": releaseCommit,
	}
	if len(outputs) != len(want) {
		t.Fatalf("planner outputs = %v, want %v", outputs, want)
	}
	for key, wantValue := range want {
		if got := outputs[key]; got != wantValue {
			t.Errorf("output %s = %q, want %q", key, got, wantValue)
		}
	}
}
