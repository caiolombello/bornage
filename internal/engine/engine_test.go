package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/fixture"
	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
	"github.com/caiolombello/bornage/internal/report"
)

const caller = `{"Account":"111111111111","Arn":"arn:aws:sts::111111111111:assumed-role/BornageReadOnly/x"}`

func setup(t *testing.T, run Runner) *Engine {
	t.Helper()
	c, err := config.Parse([]byte(fixturetest.Config))
	if err != nil {
		t.Fatal(err)
	}
	return New(c, run, "test")
}

func pick(t *testing.T, e *Engine, names ...string) []config.Target {
	t.Helper()
	targets, err := e.cfg.Select(names, nil)
	if err != nil {
		t.Fatal(err)
	}
	return targets
}

func code(r report.Result) string {
	if r.Error == nil {
		return ""
	}
	return r.Error.Code
}

// Every catalog operation, with every field, against raw-shaped responses.
func TestEveryOperationEndToEnd(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	for i := range catalog.Ops {
		op := &catalog.Ops[i]
		rep, err := e.Inventory(t.Context(), pick(t, e, "lab-east", "demo-west"), Inventory{Operation: op.Name(), Fields: []string{"*"}})
		if err != nil {
			t.Fatal(op.Name(), err)
		}
		for _, res := range rep.Results {
			if res.Error != nil || res.Observed == 0 || len(res.Records[0]) != len(op.Fields) {
				t.Fatal(op.Name(), code(res), res.Observed)
			}
		}
		if data, _ := json.Marshal(rep); bytes.Contains(data, []byte(fixture.Secret)) {
			t.Fatal(op.Name(), "leaked a dropped field")
		}
		if op.Table == "" {
			continue
		}
		// SQL and AWS CLI must agree on every field both offer.
		sql, err := e.Query(t.Context(), pick(t, e, "lab-east"), "SELECT * FROM "+op.Table)
		if err != nil || sql.Results[0].Error != nil {
			t.Fatal(op.Table, err, code(sql.Results[0]))
		}
		if sql.Results[0].Observed != rep.Results[0].Observed {
			t.Fatal(op.Table, "row counts differ")
		}
		for n, row := range sql.Results[0].Records {
			for _, cell := range row {
				if want := rep.Results[0].Records[n].Get(cell.Name); fmt.Sprint(want) != fmt.Sprint(cell.Value) {
					t.Fatalf("%s.%s: SQL %v, CLI %v", op.Table, cell.Name, cell.Value, want)
				}
			}
		}
	}
}

func TestFiltersAndCounts(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	lab := pick(t, e, "lab-east")
	get := func(in Inventory) report.Result {
		t.Helper()
		rep, err := e.Inventory(t.Context(), lab, in)
		if err != nil || rep.Results[0].Error != nil {
			t.Fatal(in, err, code(rep.Results[0]))
		}
		return rep.Results[0]
	}
	counts := get(Inventory{Operation: "ec2 describe-instances", CountBy: "instance_state"})
	if data, _ := json.Marshal(counts.Records); string(data) != `[{"instance_state":"running","count":89},{"instance_state":"stopped","count":11}]` {
		t.Fatal(string(data))
	}
	// A filter on a field that was not requested must not leak into records.
	app := fixture.ID(fixture.Accounts["lab"], "sg-", "app")
	got := get(Inventory{Operation: "ec2 describe-instances", Where: []string{"security_group_ids=" + app, "instance_type=c7g.xlarge"}, Fields: []string{"name"}})
	if got.Observed != 100 || got.Matched != 38 || len(got.Records[0]) != 2 {
		t.Fatal(got.Observed, got.Matched, got.Records[0])
	}
	got = get(Inventory{Operation: "ec2 describe-instances", Fields: []string{"name"}, Where: []string{"instance_type=t3.micro"}})
	if got.Records[0].Get("name") != catalog.Withheld {
		t.Fatal("hostile label was not withheld")
	}
	for in, want := range map[*Inventory]error{
		{Operation: "ec2 terminate-instances"}:                                                ErrOperation,
		{Operation: "ec2 describe-instances", Fields: []string{"user_data"}}:                  ErrFields,
		{Operation: "ec2 describe-instances", CountBy: "instance_id"}:                         ErrFields,
		{Operation: "ec2 describe-instances", CountBy: "name", Fields: []string{"name"}}:      ErrFields,
		{Operation: "ec2 describe-instances", Where: []string{"instance_state"}}:              ErrFilter,
		{Operation: "ec2 describe-instances", Where: []string{"instance_state==running"}}:     ErrFilter,
		{Operation: "ec2 describe-instances", Where: []string{"instance_state<running"}}:      ErrOrder,
		{Operation: "ec2 describe-instances", Where: []string{"security_group_ids>sg-1"}}:     ErrOrder,
		{Operation: "ec2 describe-instances", Where: []string{"launch_time<"}}:                ErrFilter,
		{Operation: "ec2 describe-instances", Where: []string{"launch_time<yesterday"}}:       ErrFilter,
		{Operation: "ec2 describe-instances", Where: []string{"launch_time<9999-12-31"}}:      ErrFilter,
		{Operation: "ec2 describe-instances", Where: []string{"instance_state=runing"}}:       ErrFilter,
		{Operation: "ec2 describe-instances", Where: []string{"instance_id=x'||'"}}:           ErrFilter,
		{Operation: "ec2 describe-security-groups", Where: []string{"world_open_rules=lots"}}: ErrFilter,
	} {
		if _, err := e.Inventory(t.Context(), lab, *in); !errors.Is(err, want) || strings.Contains(err.Error(), "lots") {
			t.Errorf("%+v: %v", *in, err)
		}
	}
}

func TestFailuresStayInTheirScope(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	names := []string{"expired", "wrong-role", "wrong-account", "unknown-profile", "denied", "lab-east"}
	rep, err := e.Inventory(t.Context(), pick(t, e, names...), Inventory{Operation: "rds describe-db-instances"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"session_expired", "identity_mismatch", "identity_mismatch", "profile_not_found", "access_denied", ""}
	for i, res := range rep.Results {
		if res.Scope.Target != names[i] || code(res) != want[i] || (want[i] != "" && len(res.Records) > 0) {
			t.Errorf("%s: %q, want %q", names[i], code(res), want[i])
		}
	}
	if !rep.Failed() {
		t.Error("partial failure reported as success")
	}
	if data, _ := json.Marshal(rep); bytes.Contains(data, []byte(fixture.Secret)) {
		t.Error("adapter diagnostics leaked")
	}
}

func TestIdentityIsCheckedBeforeReading(t *testing.T) {
	for _, reply := range []string{
		strings.ReplaceAll(caller, "111111111111", "333333333333"),
		strings.Replace(caller, "BornageReadOnly", "Other", 1),
		strings.Replace(caller, "111111111111", "333333333333", 1), // Account and Arn disagree
		strings.Replace(caller, "assumed-role/BornageReadOnly/x", "user/BornageReadOnly", 1),
		`{"Account":"111111111111","Arn":"arn:aws:iam::111111111111:root"}`, `{}`, `null`,
	} {
		e := setup(t, func(_ context.Context, _ string, a ...string) ([]byte, string) {
			if !slices.Contains(a, "sts") {
				t.Error("read before the identity matched")
			}
			return []byte(reply), ""
		})
		for _, call := range []func() (report.Report, error){
			func() (report.Report, error) {
				return e.Inventory(t.Context(), pick(t, e, "lab-east"), Inventory{Operation: "ec2 describe-vpcs"})
			},
			func() (report.Report, error) {
				return e.Trace(t.Context(), pick(t, e, "lab-east"), Trace{ID: "vpc-00000000", Depth: 1})
			},
		} {
			rep, err := call()
			if err != nil || code(rep.Results[0]) != "identity_mismatch" {
				t.Fatal(reply, err, code(rep.Results[0]))
			}
		}
	}
}

func TestRejectsUntrustedReplies(t *testing.T) {
	instance := `{"instance_id":"i-00000001","instance_state":"running","instance_type":"t3.micro"}`
	row := `{"account_id":"111111111111","region":"us-east-1","instance_id":"i-00000001","instance_state":"running","instance_type":"t3.micro"}`
	for _, tc := range []struct{ tool, reply, want string }{
		{"aws", `{"rows":[{"_owner":"111111111111","_items":[` + instance + `]}],"more":false}`, ""},
		{"aws", `{"rows":[{"_owner":"222222222222","_items":[]}],"more":false}`, "scope_mismatch"},
		{"aws", `{"rows":[{"_owner":"111111111111","_items":null}],"more":false}`, "invalid_response"},
		{"aws", `{"rows":[]}`, "invalid_response"},
		{"aws", `{"rows":null,"more":false}`, "invalid_response"},
		{"aws", `{"rows":[],"more":false} {}`, "invalid_response"},
		{"aws", `{"rows":[{"_owner":"111111111111","_items":[{"instance_id":null,"instance_state":null,"instance_type":null}]}],"more":false}`, "invalid_response"},
		{"aws", `{"rows":[{"_owner":"111111111111","_items":[{"instance_id":"i-00000001"}]}],"more":false}`, "invalid_response"},
		{"steampipe", `[` + row + `]`, ""},
		{"steampipe", `{"columns":[],"rows":[` + row + `],"metadata":{}}`, ""},
		{"steampipe", `{"rows":[` + strings.Replace(row, "us-east-1", "us-west-2", 1) + `]}`, "scope_mismatch"},
		{"steampipe", `{"rows":[` + strings.Replace(row, "111111111111", "222222222222", 1) + `]}`, "scope_mismatch"},
		{"steampipe", `{"rows":[` + strings.Replace(row, "i-00000001", "DO_NOT_PRINT", 1) + `]}`, "invalid_response"},
		{"steampipe", `{"rows":[` + strings.Replace(row, "running", "stopped", 1) + `]}`, "invalid_response"}, // ignores the predicate
		{"steampipe", `null`, "invalid_response"},
		{"steampipe", `{}`, "invalid_response"},
	} {
		e := setup(t, func(_ context.Context, _ string, a ...string) ([]byte, string) {
			if slices.Contains(a, "sts") {
				return []byte(caller), ""
			}
			return []byte(tc.reply), ""
		})
		var rep report.Report
		var err error
		if tc.tool == "aws" {
			rep, err = e.Inventory(t.Context(), pick(t, e, "lab-east"), Inventory{Operation: "ec2 describe-instances"})
		} else {
			rep, err = e.Query(t.Context(), pick(t, e, "lab-east"), "select * from aws_ec2_instance where instance_state = 'running'")
		}
		if err != nil || code(rep.Results[0]) != tc.want || (tc.want != "" && len(rep.Results[0].Records) > 0) {
			t.Errorf("%s: got %q %v, want %q", tc.reply, code(rep.Results[0]), err, tc.want)
		}
	}
}

func TestSourceLimitIsReported(t *testing.T) {
	var rows []string
	for i := range 10001 {
		rows = append(rows, fmt.Sprintf(`{"account_id":"111111111111","region":"us-east-1","volume_id":"vol-%017x"}`, i))
	}
	e := setup(t, func(_ context.Context, _ string, a ...string) ([]byte, string) {
		if !strings.HasSuffix(a[1], " ORDER BY volume_id LIMIT 10001") {
			t.Error(a)
		}
		return []byte(`{"rows":[` + strings.Join(rows, ",") + `]}`), ""
	})
	rep, err := e.Query(t.Context(), pick(t, e, "lab-east"), "select volume_id from aws_ebs_volume limit 5")
	res := rep.Results[0]
	if err != nil || res.Observed != 10000 || len(res.Records) != 5 || !slices.Equal(res.Truncated, []string{"source", "records"}) {
		t.Fatal(err, res.Observed, len(res.Records), res.Truncated)
	}
}

// An operation without a paginator can return more than one read should.
func TestUnpagedOperationIsCapped(t *testing.T) {
	var rows []string
	for i := range 10001 {
		rows = append(rows, fmt.Sprintf(`{"allocation_id":"eipalloc-%017x","public_ip":null,"associated":false}`, 10000-i))
	}
	e := setup(t, func(_ context.Context, _ string, a ...string) ([]byte, string) {
		if slices.Contains(a, "sts") {
			return []byte(caller), ""
		}
		if slices.Contains(a, "--max-items") || slices.Contains(a, "--page-size") {
			t.Error("paging options sent", a)
		}
		return []byte(`{"rows":[` + strings.Join(rows, ",") + `],"more":false}`), ""
	})
	rep, err := e.Inventory(t.Context(), pick(t, e, "lab-east"), Inventory{Operation: "ec2 describe-addresses"})
	res := rep.Results[0]
	if err != nil || res.Observed != 10000 || !slices.Equal(res.Truncated, []string{"source"}) || res.Records[0].Get("allocation_id") != "eipalloc-00000000000000000" {
		t.Fatal(err, res.Observed, res.Truncated)
	}
}

func TestSQLGrammar(t *testing.T) {
	for _, bad := range []string{
		"", "select", "select *", "select * from", "select * from pg_catalog", "select * from aws_iam_user",
		"select * from aws_vpc; drop table x", "select * from aws_vpc -- x", "select * from aws_vpc /* x */",
		"select user_data from aws_ec2_instance", "select security_group_ids from aws_ec2_instance",
		"select pg_sleep(5) from aws_vpc", "select vpc_id, vpc_id from aws_vpc", "select vpc_id as x from aws_vpc",
		"select * from other.aws_vpc", `select * from "aws_vpc"`, "select * from aws_vpc, aws_ebs_volume",
		"select * from aws_vpc where is_default", "select * from aws_vpc where is_default = 'yes'", "select * from aws_vpc where is_default = true or true",
		"select * from aws_vpc where vpc_id = 'x'' or 1=1'", "select * from aws_vpc where vpc_id <> 'vpc-00000000'",
		"select * from aws_vpc where", "select * from aws_vpc limit 0", "select * from aws_vpc limit 1001", "select * from aws_vpc limit 1 1",
		"select * from aws_vpc union select * from aws_vpc", "insert into aws_vpc", strings.Repeat(" ", 3000) + "x",
	} {
		if _, _, ok := parseSQL(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	r, limit, ok := parseSQL("SELECT name, Size FROM AWS_EBS_VOLUME WHERE encrypted = false AND name = 'a b' LIMIT 7")
	if !ok || limit != 7 {
		t.Fatal(ok, limit)
	}
	got := scopedSQL(config.Target{Account: "111111111111", Region: "us-east-1", Connection: "lab"}, r)
	want := `SELECT account_id, region, volume_id, tags ->> 'Name' AS name, size, encrypted FROM "lab".aws_ebs_volume` +
		` WHERE account_id = '111111111111' AND region = 'us-east-1' AND encrypted = false AND tags ->> 'Name' = 'a b' ORDER BY volume_id LIMIT 10001`
	if got != want {
		t.Fatal(got)
	}
}

// Whatever the caller types, the generated statement stays inside one shape.
func FuzzSQL(f *testing.F) {
	for _, s := range []string{"select * from aws_vpc", "select name from aws_ebs_volume where size = 5 limit 3", "select * from aws_vpc where is_default = true", "select '", "select * from aws_vpc where name = 'x' and vpc_id = 'vpc-00000000'"} {
		f.Add(s)
	}
	shape := regexp.MustCompile(`^SELECT account_id, region(, [a-z_]+|, (tags ->> 'Name'|host\([a-z_]+\)|[a-z_]+::(int|text)) AS [a-z_]+)+ FROM "c"\.aws_[a-z0-9_]+ WHERE account_id = '111111111111' AND region = 'us-east-1'( AND (tags ->> 'Name'|host\([a-z_]+\)|[a-z_]+(::(int|text))?) = ('[A-Za-z0-9 ._:/@+=,-]+'|-?[0-9.]+|true|false))* ORDER BY [a-z_]+ LIMIT 10001$`)
	f.Fuzz(func(t *testing.T, s string) {
		r, _, ok := parseSQL(s)
		if !ok {
			return
		}
		if sql := scopedSQL(config.Target{Account: "111111111111", Region: "us-east-1", Connection: "c"}, r); !shape.MatchString(sql) {
			t.Fatalf("%q became %q", s, sql)
		}
	})
}

func TestTrace(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	lab := fixture.Accounts["lab"]
	run := func(target, id string, depth int) report.Result {
		t.Helper()
		rep, err := e.Trace(t.Context(), pick(t, e, target), Trace{ID: id, Depth: depth})
		if err != nil {
			t.Fatal(err)
		}
		return rep.Results[0]
	}
	has := func(r report.Result, direction, kind, id string) bool {
		return slices.ContainsFunc(r.Records, func(rec report.Record) bool {
			return rec.Get("direction") == direction && rec.Get("type") == kind && rec.Get("id") == id
		})
	}
	data := run("lab-east", fixture.ID(lab, "sg-", "data"), 3)
	if data.Error != nil || !has(data, "referenced_by", "db_instance", "orders") || !has(data, "references", "security_group", fixture.ID(lab, "sg-", "edge")) {
		t.Fatal(data.Records)
	}
	if got := run("lab-east", fixture.ID(lab, "sg-", "data"), 1); has(got, "references", "security_group", fixture.ID(lab, "sg-", "edge")) {
		t.Fatal("depth ignored")
	}
	if got := run("lab-east", fixture.ID(lab, "sg-", "legacy"), 3); got.Error != nil || slices.ContainsFunc(got.Records, func(r report.Record) bool { return r.Get("direction") == "referenced_by" }) {
		t.Fatal("unused group has users", got.Records)
	}
	host := run("lab-east", "instance/"+fixture.ID(lab, "i-", "checkout-01"), 1)
	if !has(host, "referenced_by", "auto_scaling_group", "checkout") || !has(host, "referenced_by", "volume", fixture.ID(lab, "vol-", "checkout-01")) {
		t.Fatal(host.Records)
	}
	// A private subnet reaches the internet through its route table, the NAT
	// gateway and the Elastic IP behind it.
	egress := run("lab-east", fixture.ID(lab, "eipalloc-", "egress"), 3)
	if !has(egress, "referenced_by", "nat_gateway", fixture.ID(lab, "nat-", "main")) || !has(egress, "referenced_by", "route_table", fixture.ID(lab, "rtb-", "private")) {
		t.Fatal(egress.Records)
	}
	// ARNs meet named resources on their name.
	if got := run("lab-east", "load_balancer/storefront", 2); !has(got, "referenced_by", "target_group", "checkout-web") || !has(got, "referenced_by", "auto_scaling_group", "checkout") {
		t.Fatal(got.Records)
	}
	if got := run("lab-east", "ledger-1", 1); !has(got, "referenced_by", "db_cluster", "ledger") {
		t.Fatal(got.Records)
	}
	// A subnet without its own route table uses the main one of its VPC.
	if got := run("lab-east", fixture.ID(lab, "subnet-", "data-a"), 1); !has(got, "referenced_by", "route_table", fixture.ID(lab, "rtb-", "main")) ||
		slices.ContainsFunc(got.Records, func(r report.Record) bool { return r.Get("direction") == "to_internet" }) {
		t.Fatal(got.Records)
	}
	if got := run("lab-east", "sg-00000000", 3); code(got) != "not_found" {
		t.Fatal(code(got))
	}
	// A denied read must not turn into a claim of absence.
	if got := run("denied", "orders", 3); code(got) != "search_incomplete" {
		t.Fatal(code(got))
	}
	for _, bad := range []string{"", "a b", "../x", "--debug", "x;y"} {
		if _, err := e.Trace(t.Context(), pick(t, e, "lab-east"), Trace{ID: bad, Depth: 3}); err != ErrTrace {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := e.Trace(t.Context(), pick(t, e, "lab-east", "demo-west"), Trace{ID: "orders", Depth: 3}); err != ErrTrace {
		t.Error("two targets accepted")
	}
}

func TestConcurrencyIsBoundedAndOrdered(t *testing.T) {
	var now, peak atomic.Int32
	e := setup(t, func(_ context.Context, _ string, a ...string) ([]byte, string) {
		n := now.Add(1)
		defer now.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		time.Sleep(5 * time.Millisecond)
		return nil, "adapter_failed"
	})
	e.Workers = 2
	var targets []config.Target
	for i := range 10 {
		targets = append(targets, config.Target{Name: fmt.Sprint(i), Connection: "x"})
	}
	rep, err := e.Query(t.Context(), targets, "select * from aws_vpc")
	if err != nil || peak.Load() != 2 {
		t.Fatal(err, peak.Load())
	}
	for i, res := range rep.Results {
		if res.Scope.Target != fmt.Sprint(i) {
			t.Fatal("order depends on completion")
		}
	}
	e.Workers = 9
	if _, err := e.Query(t.Context(), targets, "select * from aws_vpc"); err != ErrLimits {
		t.Fatal(err)
	}
}

func TestProcessFailures(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("PATH", dir)
	if _, got := Execute(t.Context(), "aws"); got != "missing_tool" {
		t.Error(got)
	}
	for _, tc := range []struct{ script, want string }{
		{"echo DO_NOT_PRINT >&2; exit 1", "adapter_failed"},
		{"echo 'An error occurred (ThrottlingException)' >&2; exit 254", "throttled"},
		{"echo 'An error occurred (SlowDown) when calling the ListBuckets operation' >&2; exit 254", "throttled"},
		{"echo 'An error occurred (ClusterNotFoundException)' >&2; exit 254", "gone"},
		{"echo 'Unknown options: --bucket-region, us-east-1' >&2; exit 252", "unsupported_tool"},
		{"echo 'Unable to locate credentials' >&2; exit 253", "credentials_missing"},
		{"echo 'An error occurred (OptInRequiredException) when calling the GetIdleRecommendations operation: Aws account 111111111111 is not registered for recommendation.' >&2; exit 254", "not_enabled"},
		{"echo 'Could not connect to the endpoint URL' >&2; exit 255", "network_unreachable"},
		{"/bin/sleep 30 & wait", "deadline_or_cancelled"},
		{"exec /usr/bin/yes DO_NOT_PRINT", "adapter_output_limit"},
	} {
		if err := os.WriteFile(filepath.Join(dir, "aws"), []byte("#!/bin/sh\n"+tc.script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		limit := 10 * time.Second
		if tc.want == "deadline_or_cancelled" {
			limit = 100 * time.Millisecond
		}
		ctx, cancel := context.WithTimeout(t.Context(), limit)
		started := time.Now()
		data, got := Execute(ctx, "aws")
		cancel()
		if got != tc.want || data != nil || time.Since(started) > 5*time.Second {
			t.Errorf("%s: got %q after %v", tc.script, got, time.Since(started))
		}
	}
}

// A child that still holds the output for a moment, as on a busy machine, does
// not turn a good answer into a failure.
func TestOutputMayEndAfterTheProcess(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "aws"), []byte("#!/bin/sh\n(sleep 1; printf late) &\nprintf early-\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, code := Execute(t.Context(), "aws"); string(out) != "early-late" || code != "" {
		t.Fatalf("%q %s", out, code)
	}
}

// Credential helpers run as grandchildren. Cancelling must reach them too.
func TestCancelStopsGrandchildren(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("PATH", dir)
	script := "#!/bin/sh\n/bin/sleep 30 &\necho $! > " + dir + "/pid.tmp\n/bin/mv " + dir + "/pid.tmp " + dir + "/pid\nwait\n"
	if err := os.WriteFile(filepath.Join(dir, "aws"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan string)
	go func() { _, code := Execute(ctx, "aws"); done <- code }()
	var pid int
	for deadline := time.Now().Add(5 * time.Second); pid == 0; time.Sleep(5 * time.Millisecond) {
		if data, err := os.ReadFile(filepath.Join(dir, "pid")); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		}
		if time.Now().After(deadline) {
			t.Fatal("helper did not start")
		}
	}
	cancel()
	if got := <-done; got != "deadline_or_cancelled" {
		t.Fatal(got)
	}
	for deadline := time.Now().Add(5 * time.Second); alive(pid); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("grandchild survived")
		}
	}
}

// alive treats a zombie as dead, since only its parent can reap it.
func alive(pid int) bool {
	out, err := exec.Command("/bin/ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
	return err == nil && !strings.HasPrefix(strings.TrimSpace(string(out)), "Z")
}

func TestEveryCodeHasAHint(t *testing.T) {
	source, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range source {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`problem\("([a-z_0-9]+)"\)|return (?:nil, |false, )*"([a-z_]+)"\n|code = "([a-z_]+)"|\{"([a-z_]+)", \[\]string`).FindAllStringSubmatch(string(data), -1) {
			if c := m[1] + m[2] + m[3] + m[4]; problems[c].Hint == "" {
				t.Errorf("%s: %q has no hint", name, c)
			}
		}
	}
}

func TestAudit(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	e.cfg.AuditLog = path
	if _, err := e.Inventory(t.Context(), pick(t, e, "lab-east", "expired"), Inventory{Operation: "ec2 describe-vpcs", Where: []string{"name=main"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Trace(t.Context(), pick(t, e, "lab-east"), Trace{ID: "orders", Depth: 1}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Count(data, []byte("\n")) != 2 || bytes.Contains(data, []byte("name=main")) || bytes.Contains(data, []byte("vpc-")) || !bytes.Contains(data, []byte("session_expired")) {
		t.Fatal(err, string(data))
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatal(info.Mode())
	}
	started := false
	e.run = func(context.Context, string, ...string) ([]byte, string) {
		started = true
		return nil, "adapter_failed"
	}
	e.cfg.AuditLog = filepath.Join(t.TempDir(), "missing", "audit.jsonl")
	if _, err := e.Inventory(t.Context(), pick(t, e, "lab-east"), Inventory{Operation: "ec2 describe-vpcs"}); err != ErrAudit || started {
		t.Fatal("ran without an audit log", err)
	}
}
