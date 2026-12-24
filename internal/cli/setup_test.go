package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/engine"
	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
)

type setupReport struct {
	Partial bool
	Results []struct {
		Error   *struct{ Code, Hint string }
		Note    string
		Records []map[string]any
	}
}

// fresh is a machine with the fake AWS CLI and without a config.
func fresh(t *testing.T) string {
	t.Helper()
	path := filepath.Join(filepath.Dir(fixturetest.Install(t)), "new", "config.json")
	t.Setenv("BORNAGE_CONFIG", path)
	return path
}

func parsed(t *testing.T, out string) (r setupReport) {
	t.Helper()
	validate(t, out)
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestConfigProfiles(t *testing.T) {
	path := fresh(t)
	r := parsed(t, invoke(t, engine.Execute, 0, "config", "profiles"))
	var got []string
	for _, rec := range r.Results[0].Records {
		got = append(got, rec["profile"].(string))
	}
	if want := []string{"demo", "denied", "expired", "lab", "no-region", "person"}; !slices.Equal(got, want) || !strings.Contains(r.Results[0].Note, "1 name") {
		t.Fatal(got, r.Results[0].Note)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("listing wrote a config")
	}
}

func TestConfigInitFromProfiles(t *testing.T) {
	path := fresh(t)
	r := parsed(t, invoke(t, engine.Execute, 0, "config", "init", "--profile", "lab", "--profile", "west=demo"))
	if len(r.Results) != 1 || len(r.Results[0].Records) != 2 || !strings.Contains(r.Results[0].Note, path) {
		t.Fatalf("%+v", r)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []config.Target{{Name: "lab", Profile: "lab", Account: "111111111111", Region: "us-east-1", Role: "BornageReadOnly"},
		{Name: "west", Profile: "demo", Account: "222222222222", Region: "us-west-2", Role: "BornageReadOnly"}}
	if !slices.Equal(cfg.Targets, want) {
		t.Fatal(cfg.Targets)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(info, err)
	}
	invoke(t, engine.Execute, 0, "doctor", "--live", "-t", "west")
}

func TestConfigInitTakesARegion(t *testing.T) {
	path := fresh(t)
	invoke(t, engine.Execute, 0, "config", "init", "--profile", "no-region", "--region", "sa-east-1")
	if cfg, err := config.Load(path); err != nil || cfg.Targets[0].Region != "sa-east-1" {
		t.Fatal(cfg, err)
	}
}

// One profile that is not ready is enough to write nothing, and the report
// names each profile with what it lacks.
func TestConfigInitIsAllOrNothing(t *testing.T) {
	path := fresh(t)
	args := []string{"config", "init"}
	want := []struct{ profile, code, hint string }{
		{"lab", "", ""}, {"expired", "session_expired", "aws sso login --profile expired"}, {"nope", "profile_not_found", "bornage config profiles"},
		{"no-region", "region_missing", "--region"}, {"person", "not_a_role", "IAM user"},
	}
	for _, w := range want {
		args = append(args, "--profile", w.profile)
	}
	r := parsed(t, invoke(t, engine.Execute, 1, args...))
	if len(r.Results) != len(want)+1 || !r.Partial || !strings.Contains(r.Results[len(want)].Note, "Nothing was written") {
		t.Fatalf("%+v", r)
	}
	for i, w := range want {
		got := r.Results[i]
		if got.Records[0]["profile"] != w.profile || (got.Error == nil) != (w.code == "") ||
			(got.Error != nil && (got.Error.Code != w.code || !strings.Contains(got.Error.Hint, w.hint))) {
			t.Errorf("%s: %+v", w.profile, got)
		}
	}
	if _, err := os.Stat(filepath.Dir(path)); err == nil {
		t.Fatal("something was written")
	}
}

func TestConfigInitStopsBeforeTheAWSCLI(t *testing.T) {
	deny := func(context.Context, string, ...string) ([]byte, string) {
		t.Error("an adapter started")
		return nil, "adapter_failed"
	}
	fresh(t)
	many := []string{"config", "init"}
	for _, c := range "abcdefghijklmnopq" {
		many = append(many, "--profile", string(c))
	}
	for _, tc := range []struct {
		want string
		args []string
	}{
		{"--profile", many},
		{"--profile", []string{"config", "init", "--profile", ""}},
		{"--profile", []string{"config", "init", "--profile", "--debug"}},
		{"--profile", []string{"config", "init", "--profile", "DO_NOT_PRINT;x"}},
		{"NAME=PROFILE", []string{"config", "init", "--profile", "team/lab.admin"}},
		{"NAME=PROFILE", []string{"config", "init", "--profile", "DO NOT=lab"}},
		{"NAME=PROFILE", []string{"config", "init", "--profile", "=lab"}},
		{"NAME=PROFILE", []string{"config", "init", "--profile", "lab", "--profile", "lab=demo"}},
		{"--region", []string{"config", "init", "--region", "us-east-1"}},
		{"--region", []string{"config", "init", "--profile", "lab", "--region", "DO_NOT_PRINT"}},
		{"--region", []string{"config", "init", "--profile", "lab", "--region", ""}},
		{"concurrency", []string{"config", "init", "--profile", "lab", "--concurrency", "9"}},
		{"", []string{"config", "init", "--profile", "lab", "--format", "yaml"}},
		{"", []string{"config", "init", "lab"}}, {"", []string{"config", "profiles", "lab"}},
	} {
		var out, errs bytes.Buffer
		if code := runTest(t.Context(), deny, &out, &errs, tc.args); code != 2 || out.Len() > 0 || !strings.Contains(errs.String(), tc.want) || strings.Contains(errs.String(), "DO_NOT_PRINT") {
			t.Error(tc.args, code, out.String(), errs.String())
		}
	}
	if _, err := os.Stat(config.Path()); err == nil {
		t.Fatal("a config was written")
	}
	// An existing config stays as it is, even one that does not load.
	path := fixturetest.Install(t)
	if err := os.WriteFile(path, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	invoke(t, deny, 2, "config", "init", "--profile", "lab")
	link := filepath.Join(t.TempDir(), "config.json")
	if err := os.Symlink("nowhere", link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BORNAGE_CONFIG", link)
	invoke(t, deny, 2, "config", "init", "--profile", "lab")
	if data, err := os.ReadFile(path); err != nil || string(data) != "mine" {
		t.Fatal(string(data), err)
	}
}

// A command that fails leaves no config behind, or the next try would too.
func TestConfigInitFailsBeforeItWrites(t *testing.T) {
	path := fresh(t)
	invoke(t, engine.Execute, 2, "config", "init", "--profile", "lab", "--bytes", "256")
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a config was written")
	}
	invoke(t, engine.Execute, 0, "config", "init", "--profile", "lab", "--profile", "west=demo", "--limit", "1")
	if cfg, err := config.Load(path); err != nil || len(cfg.Targets) != 2 {
		t.Fatal(cfg, err)
	}
}

// A config that appears while AWS answers is not overwritten.
func TestConfigInitLosesARace(t *testing.T) {
	path := fresh(t)
	late := func(ctx context.Context, tool string, args ...string) ([]byte, string) {
		if slices.Contains(args, "sts") {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Error(err)
			}
			if err := os.WriteFile(path, []byte("mine"), 0o600); err != nil {
				t.Error(err)
			}
		}
		return engine.Execute(ctx, tool, args...)
	}
	invoke(t, late, 2, "config", "init", "--profile", "lab")
	if data, _ := os.ReadFile(path); string(data) != "mine" {
		t.Fatal(string(data))
	}
}
