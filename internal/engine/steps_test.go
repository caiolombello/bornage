package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caiolombello/bornage/internal/fixture"
	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
	"github.com/caiolombello/bornage/internal/report"
)

const ecsARN = "arn:aws:ecs:us-east-1:111111111111:"

// fakeECS answers the three calls behind "ecs describe-services".
type fakeECS struct {
	clusters []string
	services map[string][]string // by cluster
	broken   map[string]string   // error code by command, or by command and cluster
	more     string              // command whose answer says there is more
	mu       sync.Mutex
	calls    []string
	now, top atomic.Int32
}

func (f *fakeECS) run(_ context.Context, _ string, a ...string) ([]byte, string) {
	n := f.now.Add(1)
	defer f.now.Add(-1)
	for old := f.top.Load(); n > old && !f.top.CompareAndSwap(old, n); old = f.top.Load() {
	}
	time.Sleep(time.Millisecond)
	if slices.Contains(a, "sts") {
		return []byte(caller), ""
	}
	command, cluster := a[slices.Index(a, "ecs")+1], ""
	if i := slices.Index(a, "--cluster"); i > 0 {
		cluster = strings.TrimPrefix(a[i+1], ecsARN+"cluster/")
	}
	f.mu.Lock()
	f.calls = append(f.calls, command)
	f.mu.Unlock()
	if code := f.broken[command] + f.broken[command+" "+cluster]; code != "" {
		return nil, code
	}
	quoted := func(prefix string, names []string) string {
		var out []string
		for _, n := range names {
			out = append(out, `"`+prefix+n+`"`)
		}
		return strings.Join(out, ",")
	}
	more := fmt.Sprint(f.more == command)
	switch command {
	case "list-clusters":
		return []byte(`{"ids":[` + quoted(ecsARN+"cluster/", f.clusters) + `],"more":` + more + `}`), ""
	case "list-services":
		return []byte(`{"ids":[` + quoted(ecsARN+"service/"+cluster+"/", f.services[cluster]) + `],"more":` + more + `}`), ""
	}
	var rows []string
	for i := slices.Index(a, "--services") + 1; strings.HasPrefix(a[i], ecsARN); i++ {
		rows = append(rows, `{"_owner":"`+a[i]+`","name":"`+a[i]+`","status":"ACTIVE","desired_count":1,"running_count":1,"launch_type":null}`)
	}
	return []byte(`{"rows":[` + strings.Join(rows, ",") + `],"more":false}`), ""
}

func (f *fakeECS) read(t *testing.T) report.Result {
	t.Helper()
	e := setup(t, f.run)
	rep, err := e.Inventory(t.Context(), pick(t, e, "lab-east"), Inventory{Operation: "ecs describe-services"})
	if err != nil {
		t.Fatal(err)
	}
	return rep.Results[0]
}

func (f *fakeECS) count(command string) (n int) {
	for _, c := range f.calls {
		if c == command {
			n++
		}
	}
	return n
}

func many(prefix string, n int) (out []string) {
	for i := range n {
		out = append(out, fmt.Sprintf("%s%03d", prefix, i))
	}
	return out
}

func TestSteps(t *testing.T) {
	f := &fakeECS{clusters: []string{"b", "a"}, services: map[string][]string{"a": many("x", 25), "b": {"x000"}}}
	res := f.read(t)
	if res.Error != nil || res.Observed != 26 || res.Records[0].Get("name") != "a/x000" || res.Records[25].Get("name") != "b/x000" || len(res.Truncated) > 0 {
		t.Fatal(code(res), res.Observed, res.Truncated)
	}
	if f.count("describe-services") != 4 || f.top.Load() > 8 { // batches of ten: three for a, one for b
		t.Error(f.calls, f.top.Load())
	}
	// Without a parent the last call would answer for something else.
	f = &fakeECS{}
	if res := f.read(t); res.Error != nil || res.Observed != 0 || !slices.Equal(f.calls, []string{"list-clusters"}) {
		t.Error(code(res), f.calls)
	}
	// A cluster deleted between two calls is skipped, any other failure is not.
	f = &fakeECS{clusters: []string{"a", "b"}, services: map[string][]string{"a": {"x"}}, broken: map[string]string{"list-services b": "gone"}}
	if res := f.read(t); res.Error != nil || res.Observed != 1 {
		t.Error(code(res), res.Observed)
	}
	for _, step := range []string{"list-clusters", "list-services b", "describe-services a"} {
		f = &fakeECS{clusters: []string{"a", "b"}, services: map[string][]string{"a": {"x"}, "b": {"x"}}, broken: map[string]string{step: "access_denied"}}
		if res := f.read(t); code(res) != "access_denied" || res.Records != nil {
			t.Error(step, code(res), res.Records)
		}
	}
	// Any list that stopped early makes the whole read incomplete.
	for _, step := range []string{"list-clusters", "list-services"} {
		f = &fakeECS{clusters: []string{"a"}, services: map[string][]string{"a": {"x"}}, more: step}
		if res := f.read(t); !slices.Equal(res.Truncated, []string{"source"}) || res.Observed != 1 {
			t.Error(step, res.Truncated)
		}
	}
	f = &fakeECS{clusters: many("c", callLimit+5), services: map[string][]string{"c000": {"x"}}}
	if res := f.read(t); !slices.Equal(res.Truncated, []string{"source"}) || f.count("list-services") != callLimit {
		t.Error(res.Truncated, f.count("list-services"))
	}
	// A name from an answer must not become an option of the next call.
	f = &fakeECS{clusters: []string{"a --endpoint-url=x"}}
	if res := f.read(t); code(res) != "invalid_response" || len(f.calls) != 1 {
		t.Error(code(res), f.calls)
	}
}

// Reads run in parallel and split into calls. The process limit covers both,
// and operations that start from the same list ask for it once.
func TestStepsShareListsAndSlots(t *testing.T) {
	f := &fakeECS{clusters: many("c", 20), services: map[string][]string{"c001": {"x"}}}
	run := func(ctx context.Context, name string, a ...string) ([]byte, string) {
		if slices.Contains(a, "ecs") && !slices.Contains(a, "describe-clusters") || slices.Contains(a, "sts") {
			return f.run(ctx, name, a...)
		}
		n := f.now.Add(1)
		defer f.now.Add(-1)
		for old := f.top.Load(); n > old && !f.top.CompareAndSwap(old, n); old = f.top.Load() {
		}
		time.Sleep(time.Millisecond)
		return []byte(`{"rows":[],"ids":[],"more":false}`), ""
	}
	e := setup(t, run)
	e.Workers = 3
	if _, _, err := e.Snapshot(t.Context(), pick(t, e, "lab-east"), nil); err != nil {
		t.Fatal(err)
	}
	if f.count("list-clusters") != 1 || f.count("list-services") != 20 || f.top.Load() != 3 {
		t.Error(f.count("list-clusters"), f.count("list-services"), f.top.Load())
	}
}

func TestTraceCrossesTheNewServices(t *testing.T) {
	trace := func(id string) []string {
		res := traceLab(t, Trace{ID: id, Depth: 2})
		var out []string
		for _, r := range res.Records {
			out = append(out, fmt.Sprintf("%v %v %v", r.Get("direction"), r.Get("type"), r.Get("id")))
		}
		return out
	}
	cert := "arn:aws:acm:us-east-1:111111111111:certificate/00000000-0000-4000-8000-000000000001"
	for _, tc := range []struct{ id, want string }{
		{cert, "referenced_by listener arn:aws:elasticloadbalancing:us-east-1:111111111111:listener/app/storefront/50dc6c495c0c9188/f2f7dc8efc522ab2"},
		{cert, "referenced_by load_balancer storefront"},
		{"load_balancer/storefront", "references certificate " + cert},
		{"load_balancer/storefront", "references listener arn:aws:elasticloadbalancing:us-east-1:111111111111:listener/app/storefront/50dc6c495c0c9188/a1f7dc8efc522ab2"},
		{"target_group/checkout-web", "referenced_by ecs_service shop/cart"},
		{"load_balancer/storefront", "referenced_by target_group checkout-web"},
		{"target_group/checkout-web", "references instance " + fixture.ID(fixture.Accounts["lab"], "i-", "checkout-01")},
		{"instance/" + fixture.ID(fixture.Accounts["lab"], "i-", "checkout-02"), "referenced_by target_group checkout-web"},
		{"ecs_cluster/shop", "referenced_by ecs_service shop/search"},
		{"eks_cluster/platform", "referenced_by eks_nodegroup platform/general"},
		{"auto_scaling_group/worker", "referenced_by eks_nodegroup platform/general"},
		{"ecs_service/shop/cart", "to_internet public_ip 203.0.113.10"},
	} {
		if got := trace(tc.id); !slices.Contains(got, tc.want) {
			t.Errorf("%s: %v", tc.id, got)
		}
	}
}

func traceLab(t *testing.T, in Trace) report.Result {
	t.Helper()
	fixturetest.Install(t)
	e := setup(t, Execute)
	rep, err := e.Trace(t.Context(), pick(t, e, "lab-east"), in)
	if err != nil || rep.Results[0].Error != nil {
		t.Fatal(in, err, code(rep.Results[0]))
	}
	return rep.Results[0]
}
