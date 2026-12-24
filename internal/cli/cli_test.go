package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/caiolombello/bornage/internal/engine"
	"github.com/caiolombello/bornage/internal/fixture"
	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
	"github.com/caiolombello/bornage/schema"
)

// invoke also enforces the output contract shared by every command: nothing
// sensitive anywhere, errors only on stderr, and no output on a usage error.
// What the verify tests ask about, in the fixture target lab-east.
const (
	rule    = "no-internet-gateway-path"
	public  = "subnet-019e219cfbe4e14bc" // public-a
	private = "subnet-ad29ae06b7f5bdace" // app-a
)

func invoke(t *testing.T, run engine.Runner, want int, args ...string) string {
	t.Helper()
	var out, errs bytes.Buffer
	code := runTest(t.Context(), run, &out, &errs, args)
	if code != want || strings.Contains(out.String()+errs.String(), "DO_NOT_PRINT") ||
		(code == 2) != (errs.Len() > 0) || (code == 2 && out.Len() > 0) {
		t.Fatalf("%q: exit %d, want %d\nstdout %s\nstderr %s", args, code, want, out.String(), errs.String())
	}
	return out.String()
}

func runTest(ctx context.Context, r engine.Runner, out, errs *bytes.Buffer, args []string) int {
	return run(ctx, args, &app{run: r, in: strings.NewReader(""), out: out}, errs)
}

func TestDeniedBeforeAnythingStarts(t *testing.T) {
	fixturetest.Install(t)
	deny := func(context.Context, string, ...string) ([]byte, string) {
		t.Error("an adapter started")
		return nil, "adapter_failed"
	}
	base := []string{"aws", "-t", "lab-east", "ec2", "describe-instances"}
	for _, extra := range []string{"--endpoint-url=https://x.invalid", "--profile=x", "--region=x", "--debug", "--no-sign-request", "--no-verify-ssl",
		"--query=DO_NOT_PRINT", "--output=text", "--cli-input-json=file://x", "--ca-bundle=x", "--filters=x", "--limit=0", "--limit=1001", "--bytes=0",
		"--timeout=0s", "--timeout=6m", "--concurrency=0", "--concurrency=9", "--format=yaml", "--target=lab-east", "--target=*", "--group=nope",
		"--fields=DO_NOT_PRINT", "--where=DO_NOT_PRINT", "--count-by=DO_NOT_PRINT", "DO_NOT_PRINT"} {
		invoke(t, deny, 2, append(append([]string{}, base...), extra)...)
	}
	for _, args := range [][]string{
		{"aws", "ec2", "describe-instances"}, {"aws", "-t", "lab-east", "ec2", "terminate-instances"}, {"aws", "-t", "lab-east", "secretsmanager", "get-secret-value"},
		{"aws", "-t", "lab-east", "ec2", "describe-instances;DO_NOT_PRINT"}, {"aws", "-t", "lab-east", "ec2", "describe-instances", "--", "--debug"},
		{"query", "select * from aws_vpc"}, {"query", "-t", "expired", "select * from aws_vpc"}, {"query", "-t", "lab-east", "DO_NOT_PRINT"},
		{"trace", "orders"}, {"trace", "-g", "sandbox", "orders"}, {"trace", "-t", "lab-east", "orders", "--depth", "7"},
		{"doctor", "--live"}, {"doctor", "-t", "lab-east"}, {"policy", "--operation", "DO_NOT_PRINT"}, {"ops", "DO_NOT_PRINT"}, {"ops", "ec2", "describe-vpcs", "x"}, {"mcp"},
		{"kube", "pods"}, {"kube", "-c", "platform"}, {"kube", "-c", "platform", "secrets"}, {"kube", "-c", "DO_NOT_PRINT", "pods"}, {"kube", "-c", "platform", "-c", "platform", "pods"},
		{"kube", "-t", "lab-east", "pods"}, {"kube", "-c", "platform", "pods", "--fields", "DO_NOT_PRINT"}, {"kube", "-c", "platform", "pods", "--context", "x"}, {"kube", "-c", "platform", "pods", "--limit", "0"},
		{"trace", "-c", "platform", "-t", "lab-east", "orders"}, {"trace", "-c", "platform", "-c", "plain", "pod/a/b"}, {"exposed", "-c", "platform", "-g", "sandbox"}, {"exposed", "-c", "platform", "bucket"},
		{"exposed", "-t", "lab-east", "kube_admin"}, {"exposed", "-c", "platform", "--save", "x.json"}, {"exposed", "-c", "platform", "--since", "x.json"}, {"exposed", "-c", "DO_NOT_PRINT"},
		{"doctor", "-c", "platform"}, {"doctor", "--live", "-c", "DO_NOT_PRINT"}, {"mcp", "-c", "DO_NOT_PRINT"}, {"policy", "--kubernetes", "--trace"}, {"policy", "--kubernetes", "-t", "lab-east"},
		{"unused", "-c", "platform"}, {"expiring", "-c", "platform"}, {"snapshot", "-c", "platform", "x.json"},
		{"vulnerable"}, {"vulnerable", "-t", "lab-east", "-c", "platform"}, {"vulnerable", "-t", "lab-east", "--scan"}, {"vulnerable", "-t", "lab-east", "--scan", "CVE-2026-1"}, {"vulnerable", "-t", "lab-east", "a b"}, {"vulnerable", "-t", "DO_NOT_PRINT"}, {"vulnerable", "-c", "platform", "--scan=DO_NOT_PRINT"}, {"vulnerable", "-c", "platform", "--severity=high"}, {"vulnerable", "-c", "platform", "a b"},
		{"vulnerable", "-c", "platform", "nginx", "redis"}, {"vulnerable", "-c", "platform", "--", "--privileged"}, {"vulnerable", "-c", "platform", "--scan", "--timeout", "6m"}, {"vulnerable", "-c", "DO_NOT_PRINT"},
		{"outdated"}, {"outdated", "-c", "platform"}, {"outdated", "-t", "lab-east", "bucket"}, {"policy", "--kubernetes", "--vulnerable"}, {"policy", "--kubernetes", "--outdated"},
		{"DO_NOT_PRINT"}, {"--DO_NOT_PRINT"}, {"config", "init"},
	} {
		invoke(t, deny, 2, args...)
	}
}

func TestFieldErrorsNameWhatExists(t *testing.T) {
	fixturetest.Install(t)
	for want, extra := range map[string]string{"instance_id, instance_state": "--fields=DO_NOT_PRINT", "subnet_id, vpc_id": "--where=DO_NOT_PRINT=1",
		"Values of instance_state: pending, running": "--where=instance_state=DO_NOT_PRINT", "launch_time": "--count-by=DO_NOT_PRINT"} {
		var out, errs bytes.Buffer
		if code := runTest(t.Context(), nil, &out, &errs, []string{"aws", "-t", "lab-east", "ec2", "describe-instances", extra}); code != 2 || !strings.Contains(errs.String(), want) || strings.Contains(errs.String(), "DO_NOT_PRINT") {
			t.Error(extra, code, errs.String())
		}
	}
}

func TestScopeAndTypeErrorsNameWhatExists(t *testing.T) {
	fixturetest.Install(t)
	for _, tc := range []struct {
		want string
		args []string
	}{
		{"Targets: lab-east, ", []string{"aws", "ec2", "describe-vpcs"}}, {"Groups: sandbox", []string{"aws", "-t", "DO_NOT_PRINT", "ec2", "describe-vpcs"}},
		{"Targets: lab-east, ", []string{"unused", "-g", "DO_NOT_PRINT"}}, {"Types: volume, elastic_ip", []string{"unused", "-t", "lab-east", "DO_NOT_PRINT"}},
		{"db_instance, ", []string{"trace", "-t", "lab-east", "orders", "--type", "DO_NOT_PRINT"}},
		{"Clusters: platform, ", []string{"kube", "-c", "DO_NOT_PRINT", "pods"}}, {"Types: kube_service, ", []string{"exposed", "-c", "platform", "DO_NOT_PRINT"}},
		{"kube_pod, ", []string{"trace", "-c", "platform", "pod/a/b", "--type", "DO_NOT_PRINT"}}, {"beyond_baseline, ", []string{"kube", "-c", "platform", "pods", "--fields", "DO_NOT_PRINT"}},
		{"in quotes", []string{"aws", "-t", "lab-east", "acm", "list-certificates", "-w", "not_after"}}, // what is left of not_after>2027 without quotes
		{"Fields: size, create_time", []string{"aws", "-t", "lab-east", "ec2", "describe-volumes", "-w", "state<DO_NOT_PRINT"}},
	} {
		var out, errs bytes.Buffer
		if code := runTest(t.Context(), nil, &out, &errs, tc.args); code != 2 || !strings.Contains(errs.String(), tc.want) || strings.Contains(errs.String(), "DO_NOT_PRINT") {
			t.Error(tc.args, code, errs.String())
		}
	}
}

// validate checks one report, or one on each line, against the schema.
func validate(t *testing.T, out string, args ...string) {
	t.Helper()
	var s jsonschema.Schema
	if err := json.Unmarshal(schema.Report, &s); err != nil {
		t.Fatal(err)
	}
	resolved, err := s.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	for d := json.NewDecoder(strings.NewReader(out)); d.More(); {
		var v any
		if err := d.Decode(&v); err != nil {
			t.Fatal(err)
		}
		if err := resolved.Validate(v); err != nil {
			t.Fatal(args, err)
		}
	}
}

func TestReportsMatchTheirSchema(t *testing.T) {
	fixturetest.Install(t)
	for _, tc := range []struct {
		exit int
		args []string
	}{
		{0, []string{"doctor"}}, {0, []string{"doctor", "--live", "-g", "sandbox"}}, {1, []string{"doctor", "--live", "-t", "expired"}},
		{0, []string{"target", "list"}}, {0, []string{"profile", "list"}}, {0, []string{"context", "list"}},
		{0, []string{"ops"}}, {0, []string{"ops", "ec2"}}, {0, []string{"ops", "ec2", "describe-instances"}},
		{0, []string{"aws", "-g", "sandbox", "ec2", "describe-instances", "--limit", "120"}},
		{0, []string{"aws", "-t", "lab-east", "ec2", "describe-volumes", "--count-by", "encrypted", "-w", "state=available"}},
		{1, []string{"aws", "-t", "denied", "-t", "lab-east", "rds", "describe-db-instances", "--fields", "*"}},
		{0, []string{"query", "-t", "lab-east", "select name from aws_vpc"}},
		{0, []string{"diff", "BEFORE", "-t", "lab-east"}}, {1, []string{"diff", "DENIED", "-t", "denied"}},
		{0, []string{"trace", "-t", "lab-east", "orders"}}, {1, []string{"trace", "-t", "denied", "orders"}},
		{0, []string{"trace", "-t", "lab-east", "vpc-2eaab44b18419b310", "--depth", "2"}}, {0, []string{"trace", "-t", "lab-east", "orders", "--type", "subnet"}},
		{0, []string{"unused", "-g", "sandbox"}}, {1, []string{"unused", "-t", "denied"}}, {1, []string{"unused", "-t", "expired", "-t", "lab-east", "volume"}},
		{0, []string{"verify", rule, private, "-t", "lab-east"}}, {1, []string{"verify", rule, private, public, "vpc-2eaab44b18419b310", "-t", "lab-east"}},
		{0, []string{"verify", rule, private, "--snapshot", "BEFORE"}}, {1, []string{"verify", rule, public, "--snapshot", "BEFORE"}},
		{1, []string{"verify", rule, private, "--snapshot", "DENIED"}}, {1, []string{"verify", rule, private, "-t", "denied"}}, {1, []string{"verify", rule, private, "-t", "wrong-role"}},
		{0, []string{"exposed", "-g", "sandbox"}}, {1, []string{"exposed", "-t", "denied"}}, {0, []string{"exposed", "-t", "lab-east", "bucket", "security_group"}},
		{0, []string{"ops", "kube"}}, {0, []string{"ops", "kube", "pods"}}, {0, []string{"doctor", "--live", "-c", "platform", "-t", "lab-east"}}, {1, []string{"doctor", "--live", "-c", "wrong-uid"}},
		{0, []string{"kube", "-c", "platform", "-c", "plain", "pods", "--fields", "*"}}, {0, []string{"kube", "-c", "platform", "pods", "--count-by", "images"}}, {1, []string{"kube", "-c", "forbidden", "pods"}},
		{0, []string{"trace", "-c", "platform", "deployment/shop/web"}}, {1, []string{"trace", "-c", "no-aws", "pod/shop/debug"}}, {1, []string{"trace", "-c", "wrong-uid", "pod/shop/debug"}},
		{0, []string{"exposed", "-c", "platform"}}, {0, []string{"exposed", "-c", "plain"}}, {1, []string{"exposed", "-c", "no-aws"}},
		{0, []string{"vulnerable", "-c", "platform"}}, {0, []string{"vulnerable", "-c", "platform", "--scan"}}, {0, []string{"vulnerable", "-c", "plain", "registry.example/shop/web"}}, {0, []string{"vulnerable", "-c", "platform", "CVE-2026-4444"}},
		{1, []string{"vulnerable", "-c", "platform", "nginx:1.29"}}, {1, []string{"vulnerable", "-c", "wrong-uid"}}, {1, []string{"vulnerable", "-c", "forbidden"}}, {1, []string{"vulnerable", "-c", "no-aws"}},
		{0, []string{"kube", "-c", "platform", "vulnerabilityreports", "--fields", "*"}}, {0, []string{"outdated", "-g", "sandbox"}}, {1, []string{"outdated", "-t", "expired", "-t", "lab-east", "eks_addon"}},
		{0, []string{"expiring", "-g", "sandbox"}}, {1, []string{"expiring", "-t", "denied", "--within", "3650"}},
		{0, []string{"aws", "-t", "lab-east", "acm", "list-certificates", "-w", "not_after<2026-04-30", "-w", "type!=PRIVATE"}},
	} {
		for i, arg := range tc.args {
			if target := map[string]string{"BEFORE": "lab-east", "DENIED": "denied"}[arg]; target != "" {
				tc.args[i] = filepath.Join(t.TempDir(), "snapshot.json")
				invoke(t, engine.Execute, map[string]int{"denied": 1}[target], "snapshot", "-t", target, tc.args[i])
			}
		}
		for _, format := range []string{"compact", "json", "jsonl"} {
			validate(t, invoke(t, engine.Execute, tc.exit, append(tc.args, "-o", format)...), tc.args...)
		}
		if out := invoke(t, engine.Execute, tc.exit, append(tc.args, "-o", "table")...); strings.HasPrefix(out, "{") {
			t.Fatal("table printed JSON")
		}
	}
}

func TestSnapshotAndDiff(t *testing.T) {
	dir := filepath.Dir(fixturetest.Install(t))
	before, after := filepath.Join(dir, "before.json"), filepath.Join(dir, "after.json")
	invoke(t, engine.Execute, 0, "snapshot", "-t", "lab-east", before)
	if info, err := os.Stat(before); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(info, err)
	}
	invoke(t, nil, 2, "snapshot", "-t", "lab-east", before) // never overwritten
	if out := invoke(t, engine.Execute, 0, "diff", before, "-t", "lab-east"); !strings.Contains(out, `"matched":0`) || !strings.Contains(out, `"live"`) {
		t.Fatal(out)
	}
	data, err := os.ReadFile(before)
	if err != nil || bytes.Contains(data, []byte("DO_NOT_PRINT")) {
		t.Fatal("snapshot holds a dropped field", err)
	}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(after, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(strings.Replace(string(data), `"instance_state":"running"`, `"instance_state":"stopped"`, 1))
	if out := invoke(t, nil, 0, "diff", before, after); !strings.Contains(out, `"field":"instance_state","before":"running","after":"stopped"`) || !strings.Contains(out, `"matched":1`) {
		t.Fatal(out)
	}
	// A saved file is no more trusted than an adapter.
	for _, bad := range []string{"", "{}", string(data) + "{}", strings.Replace(string(data), "bornage-snapshot/v1", "x", 1),
		strings.Replace(string(data), `"instance_state":"running"`, `"instance_state":"DO_NOT_PRINT; x"`, 1)} {
		write(bad)
		invoke(t, nil, 2, "diff", before, after)
	}
	invoke(t, nil, 2, "diff", before)
	invoke(t, nil, 2, "diff", before, "-t", "demo-west")
	invoke(t, nil, 2, "diff", before, before, "-t", "lab-east")
	invoke(t, nil, 2, "diff", before, filepath.Join(dir, "DO_NOT_PRINT"))
	invoke(t, nil, 2, "snapshot", "-g", "sandbox", filepath.Join(dir, "two.json"))
	// Nothing was read, so nothing is left behind.
	invoke(t, engine.Execute, 1, "snapshot", "-t", "wrong-role", filepath.Join(dir, "none.json"))
	for _, name := range []string{"two.json", "none.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Error(name, "was left behind")
		}
	}
	var out, errs bytes.Buffer
	if code := runTest(t.Context(), engine.Execute, &out, &errs, []string{"snapshot", "-t", "demo-west", "--operation", "ec2 describe-vpcs", "-"}); code != 0 || !strings.HasPrefix(out.String(), `{"schema":"bornage-snapshot/v1"`) {
		t.Fatal(code, errs.String())
	}
	errs.Reset()
	piped := &app{run: engine.Execute, in: &out, out: &bytes.Buffer{}}
	if code := run(t.Context(), []string{"diff", "-", "-t", "demo-west"}, piped, &errs); code != 0 {
		t.Fatal(code, errs.String())
	}
}

func TestVerify(t *testing.T) {
	dir := filepath.Dir(fixturetest.Install(t))
	before, after := filepath.Join(dir, "before.json"), filepath.Join(dir, "after.json")
	invoke(t, engine.Execute, 0, "snapshot", "-t", "lab-east", before)
	args := []string{"verify", rule, private, "--snapshot"}
	// A file is enough: nothing runs, and the report says that the answer is not from now.
	if out := invoke(t, nil, 0, append(args, before)...); !strings.Contains(out, `"status":"satisfied"`) || !strings.Contains(out, `"freshness":"local"`) {
		t.Fatal(out)
	}
	// The change check: the same question, before and after. Someone puts the subnet in the public table.
	data, err := os.ReadFile(before)
	if err != nil {
		t.Fatal(err)
	}
	moved := strings.ReplaceAll(string(data), `,"`+private+`"]`, `]`)
	moved = strings.ReplaceAll(moved, `["`+public+`"]`, `["`+public+`","`+private+`"]`)
	if err := os.WriteFile(after, []byte(moved), 0o600); err != nil {
		t.Fatal(err)
	}
	out := invoke(t, nil, 1, append(args, after)...)
	if !strings.Contains(out, `"status":"violated"`) || !strings.Contains(out, `"path":["internet","igw-`) {
		t.Fatal(out)
	}
	// A short report shows what is wrong first, and what it cuts still counts.
	if out := invoke(t, nil, 1, "verify", rule, private, public, "--snapshot", before, "--limit", "1"); !strings.Contains(out, `"id":"`+public+`","status":"violated"`) || !strings.Contains(out, `"truncated":["records"]`) {
		t.Fatal(out)
	}
	// A pipe keeps the file off the disk.
	var piped, errs bytes.Buffer
	if code := run(t.Context(), append(args, "-"), &app{in: bytes.NewReader(data), out: &piped}, &errs); code != 0 {
		t.Fatal(code, errs.String())
	}
	// What the snapshot does not hold is not a pass.
	short := filepath.Join(dir, "short.json")
	invoke(t, engine.Execute, 0, "snapshot", "-t", "lab-east", "--operation", "ec2 describe-subnets", short)
	if out := invoke(t, nil, 1, append(args, short)...); !strings.Contains(out, `"status":"inconclusive"`) || !strings.Contains(out, `"not_in_snapshot"`) {
		t.Fatal(out)
	}
	for _, bad := range [][]string{
		{"verify"}, {"verify", rule}, {"verify", rule, private}, {"verify", rule, "-t", "lab-east"},
		{"verify", "DO_NOT_PRINT", private, "-t", "lab-east"}, {"verify", rule, "DO_NOT_PRINT", "-t", "lab-east"},
		{"verify", rule, private, private, "-t", "lab-east"}, {"verify", rule, private, "-g", "sandbox"},
		{"verify", rule, private, "-t", "lab-east", "--snapshot", before}, {"verify", rule, private, "--snapshot", filepath.Join(dir, "DO_NOT_PRINT")},
		{"policy", "--verify", "--kubernetes"},
	} {
		invoke(t, nil, 2, bad...)
	}
}

func TestLocalCommands(t *testing.T) {
	path := fixturetest.Install(t)
	for want, args := range map[string][]string{
		"bornage ":                                   {"version"},
		"Read-only AWS inventory":                    {"--help"},
		"--count-by":                                 {"help", "aws"},
		"urn:bornage:report:v1":                      {"schema"},
		"us-west-2":                                  {"policy", "-g", "sandbox"},
		"rds:DescribeDBInstances":                    {"policy", "--trace"},
		"eks:DescribeClusterVersions":                {"policy", "--expiring"},
		"eks:DescribeAddonVersions":                  {"policy", "--outdated"},
		`"eks:ListInsights"`:                         {"policy", "-t", "lab-east"},
		"ecr:DescribeImageScanFindings":              {"policy", "--vulnerable"},
		"inspector2:ListFindingAggregations":         {"policy", "--vulnerable"},
		"ecr:DescribeRepositories":                   {"policy", "--vulnerable"},
		`"vulnerabilityreports"`:                     {"policy", "--kubernetes"},
		"vulnerabilityreports":                       {"__complete", "kube", ""},
		"ec2:DescribeVpcBlockPublicAccessOptions":    {"policy", "--verify"},
		"no-internet-gateway-path":                   {"__complete", "verify", ""},
		"iam:GetAccountAuthorizationDetails":         {"policy", "--exposed", "--optional"},
		"compute-optimizer:GetIdleRecommendations":   {"policy", "--trace", "--optional"},
		`"compute-optimizer:GetIdleRecommendations"`: {"policy", "--optional", "-t", "lab-east"},
		`"BornageReadGlobal"`:                        {"policy", "--operation", "iam get-account-authorization-details"},
		`"serviceaccounts"`:                          {"policy", "--kubernetes"},
		"platform":                                   {"__complete", "kube", "--cluster", ""},
		"networkpolicies":                            {"__complete", "kube", ""},
		"wrong-uid":                                  {"target", "list"},
		"bash completion":                            {"completion", "bash"},
		"lab-east":                                   {"__complete", "aws", "--target", ""},
	} {
		var out, errs bytes.Buffer
		if code := runTest(t.Context(), nil, &out, &errs, args); code != 0 || !strings.Contains(out.String(), want) {
			t.Errorf("%v: exit %d %s", args, code, errs.String())
		}
	}
	// Nobody gets the optional permissions without asking for them.
	for _, args := range [][]string{{"policy"}, {"policy", "--trace", "--exposed", "--expiring"}, {"policy", "--operation", "ec2 describe-vpcs", "--optional"}} {
		var out, errs bytes.Buffer
		if code := runTest(t.Context(), nil, &out, &errs, args); code != 0 || strings.Contains(out.String(), "iam:") || strings.Contains(out.String(), "compute-optimizer:") || strings.Contains(out.String(), "ecr:DescribeImageScanFindings") || strings.Contains(out.String(), "ecr:BatchGetImage") || strings.Contains(out.String(), "inspector2:") || !strings.Contains(out.String(), "ec2:") {
			t.Errorf("%v: exit %d %s", args, code, out.String())
		}
	}
	t.Setenv("BORNAGE_CONFIG", filepath.Join(t.TempDir(), "sub", "config.json"))
	invoke(t, nil, 2, "target", "list")
	invoke(t, nil, 0, "config", "init")
	invoke(t, nil, 0, "target", "list")
	t.Setenv("BORNAGE_CONFIG", path)
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	invoke(t, nil, 2, "aws", "-t", "lab-east", "ec2", "describe-vpcs")
	invoke(t, nil, 1, "doctor")
}

// The hint of doctor leads to what is wrong with the config, and the other
// commands say the same.
func TestDoctorSaysWhatIsWrongWithTheConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("BORNAGE_CONFIG", path)
	check := func(hint string) {
		t.Helper()
		var rep struct {
			Results []struct {
				Error struct{ Code, Hint string }
			}
		}
		out := invoke(t, nil, 1, "doctor")
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		if got := rep.Results[0].Error; got.Code != "config_invalid" || got.Hint != hint {
			t.Errorf("want %q, got %+v", hint, got)
		}
		var errs bytes.Buffer
		if code := runTest(t.Context(), nil, new(bytes.Buffer), &errs, []string{"target", "list"}); code != 2 || errs.String() != "bornage: "+hint+"\n" {
			t.Errorf("want %q, got %d %s", hint, code, errs.String())
		}
	}
	check("config not found, run: bornage config init")
	if err := os.WriteFile(path, []byte(`{"version":1,"targets":[{"name":"DO_NOT_PRINT"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	check("config is invalid: targets[0].profile must be the name of an AWS CLI profile, without spaces")
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	check("config must not be writable by group or others, run: chmod 600 ~/.config/bornage/config.json (or the path in BORNAGE_CONFIG)")
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, errors.New("DO_NOT_PRINT") }

func TestWriteFailureIsAnError(t *testing.T) {
	fixturetest.Install(t)
	var errs bytes.Buffer
	if code := run(t.Context(), []string{"ops"}, &app{out: broken{}}, &errs); code != 2 || errs.String() != "bornage: cannot write output\n" {
		t.Fatal(code, errs.String())
	}
}

func TestExposedSaveAndSince(t *testing.T) {
	fixturetest.Install(t)
	dir := t.TempDir()
	monday, tuesday := filepath.Join(dir, "monday.json"), filepath.Join(dir, "tuesday.json")
	invoke(t, engine.Execute, 0, "exposed", "-t", "lab-east", "--save", monday, "--limit", "1")
	if info, err := os.Stat(monday); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(monday)
	if strings.Contains(string(data), fixture.Secret) || strings.Count(string(data), `"type":`) < 5 {
		t.Fatal("the file must hold everything, whatever --limit says, and no dropped field")
	}
	invoke(t, nil, 2, "exposed", "-t", "lab-east", "--save", monday) // never overwritten
	if after, _ := os.ReadFile(monday); string(after) != string(data) {
		t.Fatal("changed an existing file")
	}
	if out := invoke(t, engine.Execute, 0, "exposed", "-t", "lab-east", "--since", monday, "--save", tuesday, "-o", "compact"); !strings.Contains(out, `"matched":0`) || !strings.Contains(out, `"compared":{`) {
		t.Fatal(out)
	}
	if _, err := os.Stat(tuesday); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"-g", "sandbox"}, {"-t", "demo-west", "--since", monday}, {"-t", "lab-east", "--since", monday, "bucket"}, {"-t", "lab-east", "nonsense"}} {
		path := filepath.Join(dir, "none.json")
		invoke(t, nil, 2, append([]string{"exposed", "--save", path}, args...)...)
		if _, err := os.Stat(path); err == nil {
			t.Fatal("left a useless file behind", args)
		}
	}
	path := filepath.Join(dir, "none.json")
	invoke(t, engine.Execute, 1, "exposed", "-t", "wrong-role", "--save", path)
	if _, err := os.Stat(path); err == nil {
		t.Fatal("saved a target whose identity did not match")
	}
	invoke(t, nil, 2, "exposed", "-t", "lab-east", "--since", filepath.Join(dir, "missing.json"))
}
