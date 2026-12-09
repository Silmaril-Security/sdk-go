package releaseplan

import (
	"bufio"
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
		fixture.publishTag(t, "annotated", fixture.sha)
		ref := "refs/tags/v" + testVersion
		tagBefore := fixture.git(t, "ls-remote", "--refs", "origin", ref)
		fixture.write(t, "CHANGELOG.md", "## v"+testVersion+"\n\nEdited notes on main.\n")
		laterSHA := fixture.commitMain(t, "later main commit")

		outputs := fixture.plan(t, laterSHA)
		assertOutputs(t, outputs, true, false, fixture.sha)
		if got := fixture.notes(t, outputs["tag"], outputs["release_commit"]); strings.TrimSpace(got) != "Original release notes." {
			t.Errorf("notes = %q, want original notes from the tagged commit", got)
		}
		if got := fixture.git(t, "ls-remote", "--refs", "origin", ref); got != tagBefore {
			t.Errorf("remote tag changed: before %q, after %q", tagBefore, got)
		}

		fixture.releaseStatus = "200"
		assertOutputs(t, fixture.plan(t, laterSHA), false, false, fixture.sha)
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

	fixture.write(t, "VERSION", testVersion+"\n")
	fixture.write(t, "content.txt", "release content\n")
	fixture.write(t, "CHANGELOG.md", "## v"+testVersion+"\n\nOriginal release notes.\n\n## v1.2.2\n\nOlder notes.\n")
	fixture.git(t, "add", "VERSION", "content.txt", "CHANGELOG.md")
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

func (f *gitFixture) notes(t *testing.T, tag, sha string) string {
	t.Helper()
	path := filepath.Join(filepath.Dir(f.plannerPath), "extract-release-notes.sh")
	return f.command(t, f.work, f.bashPath, path, tag, sha)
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
