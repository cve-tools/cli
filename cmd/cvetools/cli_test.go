package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// The tests run the real program: the test binary calls main() when this
// variable is set, so exit codes and both output streams are what a user gets.
const runMainEnv = "CVETOOLS_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type runResult struct {
	stdout, stderr string
	code           int
}

type runOpts struct {
	home  string // default: an empty directory, so no ~/.cvetools.yaml
	env   []string
	stdin string
}

func runCLI(t *testing.T, o runOpts, args ...string) runResult {
	t.Helper()
	if o.home == "" {
		o.home = t.TempDir()
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Dir = o.home
	cmd.Env = append([]string{runMainEnv + "=1", "HOME=" + o.home, "USERPROFILE=" + o.home, "PATH=" + os.Getenv("PATH")}, o.env...)
	cmd.Stdin = strings.NewReader(o.stdin)
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if _, isExit := err.(*exec.ExitError); err != nil && !isExit {
		t.Fatal(err)
	}
	return runResult{stdout.String(), stderr.String(), cmd.ProcessState.ExitCode()}
}

// server answers the key exchange with these scopes and everything else with
// one status and body.
func server(t *testing.T, scopes string, status int, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/cli/auth" {
			_, _ = io.WriteString(w, `{"token":"t","expires_in":86400,"scopes":`+scopes+`}`)
			return
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func withServer(url string) []string {
	return []string{"--api-key", "cve_live_x", "--api-url", url}
}

const stackBody = `{"count":1,"revision":4,
 "entries":[{"id":"a1","vendor":"openbsd","product":"openssh","version":"9.6","source":"os-scan","resolved":true}],
 "unmatched":[{"id":"b1","vendor":"libfoo-tools","raw_name":"libfoo-tools","version":"1.2","source":"os-scan","resolved":false},
              {"id":"b2","vendor":"libbar","raw_name":"libbar","source":"os-scan","resolved":false}]}`

// Packages the server could not match are in the stack too: they must be seen.
func TestStackListShowsUnmatched(t *testing.T) {
	url := server(t, `["read"]`, 200, stackBody)
	r := runCLI(t, runOpts{}, append(withServer(url), "stack", "list")...)
	for _, want := range []string{"a1", "b1", "libfoo-tools", "b2", "libbar"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.stdout)
		}
	}
	if want := "3 entries: 1 matched, 2 not matched"; !strings.Contains(r.stderr, want) {
		t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
	}
}

func TestStackListJSONKeepsUnmatched(t *testing.T) {
	url := server(t, `["read"]`, 200, stackBody)
	r := runCLI(t, runOpts{}, append(withServer(url), "stack", "list", "--json")...)
	var got struct {
		Entries   []map[string]any `json:"entries"`
		Unmatched []map[string]any `json:"unmatched"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
		t.Fatalf("%v in %q", err, r.stdout)
	}
	if len(got.Entries) != 1 || len(got.Unmatched) != 2 || got.Unmatched[0]["raw_name"] != "libfoo-tools" {
		t.Errorf("got %+v", got)
	}
}

func TestStackListOnlyUnmatchedIsNotEmpty(t *testing.T) {
	url := server(t, `["read"]`, 200, `{"count":0,"entries":[],"unmatched":[{"id":"b1","vendor":"libfoo","raw_name":"libfoo","source":"os-scan"}]}`)
	r := runCLI(t, runOpts{}, append(withServer(url), "stack", "list")...)
	if strings.Contains(r.stderr, "empty") || !strings.Contains(r.stdout, "libfoo") {
		t.Errorf("stdout %q, stderr %q", r.stdout, r.stderr)
	}
}

// CI has no ~/.cvetools.yaml, only the environment.
func TestEnvironmentWorksWithoutConfigFile(t *testing.T) {
	url := server(t, `["read"]`, 200, stackBody)
	r := runCLI(t, runOpts{env: []string{"CVETOOLS_API_KEY=cve_live_x", "CVETOOLS_BASE_URL=" + url}}, "stack", "list")
	if r.code != 0 || !strings.Contains(r.stdout, "openssh") {
		t.Errorf("exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
}

func TestEPSSPercentile(t *testing.T) {
	for in, want := range map[string]string{
		"1": "99th percentile", "0.97345": "97th percentile", "0.29": "29th percentile",
		"0.913": "91st percentile", "0.52": "52nd percentile", "0.63": "63rd percentile",
		"0.11": "11th percentile", "0.12": "12th percentile", "0.13": "13th percentile",
	} {
		url := server(t, `["read"]`, 200, `{"id":"CVE-2021-44228","epss_score":0.97,"epss_percentile":`+in+`}`)
		r := runCLI(t, runOpts{}, append(withServer(url), "cve", "show", "CVE-2021-44228")...)
		if !strings.Contains(r.stdout, "("+want+")") {
			t.Errorf("percentile %s: want %q in\n%s", in, want, r.stdout)
		}
	}
}

// A read-only key gets the sentence that says what to do, and a failure.
func TestReadOnlyKeySaysWhatToDo(t *testing.T) {
	url := server(t, `["read"]`, 403, `{"success":false,"error":"Access denied","details":"no"}`)
	for _, args := range [][]string{
		{"stack", "add", "nginx"}, {"stack", "rm", "x"}, {"stack", "clear", "--yes"}, {"stack", "import", "--sbom", sbomFile(t)},
	} {
		r := runCLI(t, runOpts{}, append(withServer(url), args...)...)
		if r.code == 0 || !strings.Contains(r.stderr, "this key is read-only — make a key with write rights") ||
			!strings.Contains(r.stderr, "https://cve.tools/profile#keys") {
			t.Errorf("%v: exit %d, stderr %q", args, r.code, r.stderr)
		}
	}
}

// apiCommands has a call of every command that talks to the server.
// TestEveryCommandIsCovered is red when a new command is not added here.
func apiCommands(t *testing.T) map[string][]string {
	return map[string][]string{
		"auth login":       {"auth", "login"},
		"auth whoami":      {"auth", "whoami"},
		"auth keys list":   {"auth", "keys", "list"},
		"auth keys create": {"auth", "keys", "create", "ci"},
		"auth keys revoke": {"auth", "keys", "revoke", "junk"},
		"auth keys rename": {"auth", "keys", "rename", "junk", "new"},
		"cve list":         {"cve", "list"},
		"cve show":         {"cve", "show", "CVE-1999-99999"},
		"cve search":       {"cve", "search", "x"},
		"stats":            {"stats"},
		"stack list":       {"stack", "list"},
		"stack add":        {"stack", "add", "nginx"},
		"stack rm":         {"stack", "rm", "junk"},
		"stack clear":      {"stack", "clear", "--yes"},
		"stack import":     {"stack", "import", "--sbom", sbomFile(t)},
		"stack scan":       {"stack", "scan", "--all"},
		"stack vulns":      {"stack", "vulns"},
	}
}

func TestEveryCommandIsCovered(t *testing.T) {
	covered := apiCommands(t)
	covered["auth logout"] = nil // only removes the local file
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		name := strings.TrimPrefix(c.CommandPath(), "cvetools ")
		if _, ok := covered[name]; c.Runnable() && !ok {
			t.Errorf("command %q is not in apiCommands", name)
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(newRoot())
}

func sbomFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bom.json")
	if err := os.WriteFile(p, []byte(`{"bomFormat":"CycloneDX","components":[{"type":"library","name":"nginx","version":"1.24.0"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A script must see from the exit code that the server refused.
func TestAPIErrorFailsEveryCommand(t *testing.T) {
	url := server(t, `["read","write"]`, 400, `{"error":"server says no"}`)
	for name, args := range apiCommands(t) {
		t.Run(name, func(t *testing.T) {
			r := runCLI(t, runOpts{stdin: "cve_live_x\n"}, append(withServer(url), args...)...)
			if name == "stack scan" && strings.Contains(r.stderr, "no supported package manager") {
				t.Skip("no package manager here")
			}
			if r.code != 1 {
				t.Errorf("exit %d, want 1", r.code)
			}
			if n := strings.Count(r.stderr, "server says no"); n != 1 {
				t.Errorf("error shown %d times: %q", n, r.stderr)
			}
			if strings.Contains(r.stdout+r.stderr, "Usage:") {
				t.Errorf("usage printed for a server error:\n%s%s", r.stdout, r.stderr)
			}
		})
	}
}

func TestLocalErrorsFail(t *testing.T) {
	for name, args := range map[string][]string{
		"no key":           {"stack", "list"},
		"no sbom flag":     {"stack", "import"},
		"no such file":     {"stack", "import", "--sbom", "/no/such/file"},
		"unknown flag":     {"stack", "list", "--nope"},
		"missing argument": {"stack", "rm"},
	} {
		if r := runCLI(t, runOpts{}, args...); r.code != 1 || !strings.Contains(r.stderr, "Error: ") {
			t.Errorf("%s: exit %d, stderr %q", name, r.code, r.stderr)
		}
	}
}
