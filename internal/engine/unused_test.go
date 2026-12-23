package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/fixture"
	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
	"github.com/caiolombello/bornage/internal/report"
)

func listed(res report.Result) map[string][]string {
	out := map[string][]string{}
	for _, r := range res.Records {
		kind := r.Get("type").(string)
		out[kind] = append(out[kind], r.Get("id").(string))
	}
	return out
}

func TestUnused(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	lab := fixture.Accounts["lab"]
	rep, err := e.Unused(t.Context(), pick(t, e, "lab-east", "demo-west"), nil)
	if err != nil || len(rep.Results) != 2 || rep.Results[1].Matched != rep.Results[0].Matched {
		t.Fatal(err, len(rep.Results))
	}
	got := listed(rep.Results[0])
	if len(got["volume"]) != 6 || len(got["stopped_instance"]) != 11 {
		t.Error(got["volume"], got["stopped_instance"])
	}
	delete(got, "volume")
	delete(got, "stopped_instance")
	// The volume that AWS also calls idle is not listed twice.
	want := map[string][]string{"stopped_database": {"archive"}, "idle": {"arn:aws:ecs:us-east-1:111111111111:service/shop/search"}, "elastic_ip": {fixture.ID(lab, "eipalloc-", "forgotten")}, "load_balancer": {"ingest"}, "target_group": {"checkout-old"},
		"certificate": {"arn:aws:acm:us-east-1:111111111111:certificate/00000000-0000-4000-8000-000000000003"}, "internet_gateway": {fixture.ID(lab, "igw-", "spare")}, "security_group": {fixture.ID(lab, "sg-", "legacy")}}
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(want)
	if string(a) != string(b) {
		t.Errorf("got %s\nwant %s", a, b)
	}
	if rep.Results[0].Note == "" || len(rep.Results[0].NotChecked) > 0 {
		t.Error(rep.Results[0].NotChecked)
	}
	for _, bad := range [][]string{{"subnet"}, {"volume", "volume"}, {""}} {
		if _, err := e.Unused(t.Context(), pick(t, e, "lab-east"), bad); !errors.Is(err, ErrType) {
			t.Error("accepted", bad, err)
		}
	}
}

// A reference may sit in any read. Losing one must silence the types that
// depend on it and leave the others alone.
func TestUnusedNeedsEveryRead(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	rep, err := e.Unused(t.Context(), pick(t, e, "denied"), nil) // no RDS access
	if err != nil {
		t.Fatal(err)
	}
	res := rep.Results[0]
	if !slices.Equal(res.NotChecked, []string{"stopped_database", "security_group"}) || len(listed(res)["security_group"]) != 0 || len(listed(res)["volume"]) != 6 || !rep.Failed() {
		t.Fatal(res.NotChecked, listed(res))
	}
	// Types that do not need the denied read are complete, and read nothing else.
	reads := 0
	e.run = func(ctx context.Context, name string, args ...string) ([]byte, string) {
		reads++
		return Execute(ctx, name, args...)
	}
	e.Workers = 1
	rep, err = e.Unused(t.Context(), pick(t, e, "denied"), []string{"volume", "nat_gateway"})
	if err != nil || rep.Failed() || reads != 4 || rep.Results[0].Reads != 3 { // identity, volumes, NAT gateways, route tables
		t.Fatal(err, reads, rep.Results[0].Reads)
	}
	// A list that stopped early proves presence, never absence.
	e.run = func(ctx context.Context, name string, args ...string) ([]byte, string) {
		data, code := Execute(ctx, name, args...)
		if slices.Contains(args, "describe-network-interfaces") || slices.Contains(args, "describe-volumes") {
			i := strings.LastIndex(string(data), "false")
			data = []byte(string(data[:i]) + "true" + string(data[i+5:]))
		}
		return data, code
	}
	rep, err = e.Unused(t.Context(), pick(t, e, "lab-east"), nil)
	res = rep.Results[0]
	if err != nil || !slices.Equal(res.NotChecked, []string{"security_group"}) || len(listed(res)["volume"]) != 6 || !slices.Equal(res.Truncated, []string{"source"}) {
		t.Fatal(err, res.NotChecked, res.Truncated, listed(res))
	}
}

func TestDefaultGroupsAndSharedResourcesAreLeftOut(t *testing.T) {
	e := setup(t, func(_ context.Context, _ string, a ...string) ([]byte, string) {
		switch {
		case slices.Contains(a, "sts"):
			return []byte(caller), ""
		case slices.Contains(a, "describe-security-groups"):
			row := func(id, name, owner, out string) string {
				return `{"group_id":"` + id + `","group_name":"` + name + `","vpc_id":null,"owner_id":"` + owner + `","ingress_group_ids":null,"egress_group_ids":` + out + `}`
			}
			return []byte(`{"rows":[` + strings.Join([]string{row("sg-00000001", "default", "111111111111", "null"), row("sg-00000002", "shared", "222222222222", "null"),
				row("sg-00000003", "sender", "111111111111", `["sg-00000004"]`), row("sg-00000004", "receiver", "111111111111", "null")}, ",") + `],"more":false}`), ""
		}
		return []byte(`{"rows":[],"ids":[],"more":false}`), ""
	})
	rep, err := e.Unused(t.Context(), pick(t, e, "lab-east"), nil)
	if got := listed(rep.Results[0])["security_group"]; err != nil || !slices.Equal(got, []string{"sg-00000003"}) {
		t.Fatal(err, got)
	}
}

func TestDigest(t *testing.T) {
	var records []report.Record
	for i := range 50 {
		kind := []string{"instance", "volume"}[min(i/45, 1)]
		records = append(records, report.Record{{Name: "type", Value: kind}, {Name: "id", Value: i}})
	}
	var res report.Result
	digest(&res, slices.Clone(records), nil, "type")
	if data, _ := json.Marshal(res.ByType); string(data) != `[{"type":"instance","count":45},{"type":"volume","count":5}]` {
		t.Error(string(data))
	}
	if res.Matched != 50 || len(res.Records) != 25 || !slices.Equal(res.Truncated, []string{"records"}) {
		t.Error(res.Matched, len(res.Records), res.Truncated)
	}
	res = report.Result{}
	digest(&res, slices.Clone(records), []string{"instance"}, "type")
	if res.Matched != 45 || len(res.Records) != 45 || len(res.Truncated) > 0 {
		t.Error(res.Matched, len(res.Records), res.Truncated)
	}
	res = report.Result{}
	digest(&res, records[40:], nil, "type")
	if len(res.Records) != 10 || res.ByType != nil {
		t.Error(res)
	}
}

func TestToInternet(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	lab := fixture.Accounts["lab"]
	path := func(in Trace) (out []string) {
		t.Helper()
		rep, err := e.Trace(t.Context(), pick(t, e, "lab-east"), in)
		if err != nil || rep.Results[0].Error != nil {
			t.Fatal(err, code(rep.Results[0]))
		}
		for i, r := range rep.Results[0].Records {
			if r.Get("direction") == "to_internet" {
				if i != len(out) {
					t.Error("the path does not come first")
				}
				out = append(out, r.Get("type").(string)+" "+r.Get("id").(string))
			}
		}
		return out
	}
	private := []string{"route_table " + fixture.ID(lab, "rtb-", "private"), "nat_gateway " + fixture.ID(lab, "nat-", "main"), "public_ip 203.0.113.10"}
	if got := path(Trace{ID: fixture.ID(lab, "subnet-", "app-a"), Depth: 1}); !slices.Equal(got, private) {
		t.Error(got)
	}
	if got := path(Trace{ID: "instance/" + fixture.ID(lab, "i-", "checkout-02"), Depth: 1}); !slices.Equal(got[1:], private) || !strings.HasPrefix(got[0], "subnet ") {
		t.Error(got)
	}
	if got := path(Trace{ID: fixture.ID(lab, "subnet-", "public-a"), Depth: 1}); len(got) != 2 || got[1] != "internet_gateway "+fixture.ID(lab, "igw-", "main") {
		t.Error(got)
	}
	for _, id := range []string{"db_instance/orders", fixture.ID(lab, "vpc-", "main"), fixture.ID(lab, "rtb-", "public")} {
		if got := path(Trace{ID: id, Depth: 1}); len(got) != 0 {
			t.Error(id, got)
		}
	}
	// Naming a type lists all of it and only it.
	rep, err := e.Trace(t.Context(), pick(t, e, "lab-east"), Trace{ID: fixture.ID(lab, "subnet-", "app-a"), Depth: 1, Types: []string{"instance"}})
	if err != nil || len(rep.Results[0].Records) != 50 || len(rep.Results[0].Truncated) > 0 || !slices.Equal(rep.Filter, []string{"type=instance"}) {
		t.Error(err, len(rep.Results[0].Records), rep.Filter)
	}
	if _, err := e.Trace(t.Context(), pick(t, e, "lab-east"), Trace{ID: "orders", Depth: 1, Types: []string{"bucket"}}); !errors.Is(err, ErrType) {
		t.Error(err)
	}
}

// Gateways that are gone, and tables read in part, must not look like a path.
func TestExitNeedsALiveGateway(t *testing.T) {
	build := func(state string, truncated bool, target string) *graph {
		g := &graph{known: map[node]bool{}, in: map[node][]edge{}, out: map[node][]edge{},
			sources: map[string]report.Source{"route_table": {Truncated: truncated}},
			rows: map[string][]report.Record{
				"subnet":      {{{Name: "subnet_id", Value: "subnet-00000001"}, {Name: "vpc_id", Value: "vpc-00000001"}}},
				"route_table": {{{Name: "route_table_id", Value: "rtb-00000001"}, {Name: "vpc_id", Value: "vpc-00000001"}, {Name: "main", Value: true}, {Name: "default_route_target", Value: target}}},
				"nat_gateway": {{{Name: "nat_gateway_id", Value: "nat-00000001"}, {Name: "state", Value: state}, {Name: "public_ips", Value: []string{"203.0.113.9", "203.0.113.10"}}}},
			}}
		if g.complete("route_table") {
			g.linkMainRouteTables()
		}
		return g
	}
	for _, tc := range []struct {
		g    *graph
		want int
	}{
		{build("available", false, "nat-00000001"), 4}, {build("deleted", false, "nat-00000001"), 0}, {build("available", true, "nat-00000001"), 0},
		{build("available", false, "igw-00000001"), 0}, {build("available", false, "tgw-00000001"), 2}, {build("available", false, "vpce-00000001"), 0},
	} {
		if got := tc.g.toInternet(node{"subnet", "subnet-00000001"}); len(got) != tc.want {
			t.Errorf("got %v, want %d records", got, tc.want)
		}
	}
	got := build("available", false, "nat-00000001").toInternet(node{"subnet", "subnet-00000001"})
	if got[0].Get("via") != "main" || got[2].Get("depth") != 3 || got[3].Get("depth") != 3 {
		t.Error(got)
	}
}

func TestUnusedReadsNothingTraceDoesNot(t *testing.T) {
	for _, r := range unusedRules {
		if !slices.ContainsFunc(TraceOperations(), func(op *catalog.Op) bool { return op.Node == r.node }) {
			t.Error(r.node, "is not covered by policy --trace")
		}
	}
}

func TestUnusedPrices(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	rep, err := e.Unused(t.Context(), pick(t, e, "lab-east"), nil)
	if err != nil {
		t.Fatal(err)
	}
	res, got := rep.Results[0], map[string]float64{}
	for _, r := range res.Records {
		got[r.Get("type").(string)] += r.Get("monthly_usd").(float64)
	}
	// Six gp2 volumes of 200 GB, an idle address, a network load balancer, 11
	// instances with 40 GB of gp3, and 100 GB of a database in two zones. The
	// estimate for the idle service is not part of the total.
	if got["volume"] != 120 || got["elastic_ip"] != 3.65 || got["load_balancer"] != 16.43 || got["security_group"] != 0 || math.Round(got["stopped_instance"]*100) != 3520 || got["stopped_database"] != 23 ||
		got["idle"] != 41.24 || *res.MonthlyUSD != 198.28 || !strings.Contains(res.Note, "estimates $41.24.") {
		t.Error(got, *res.MonthlyUSD)
	}
	if !strings.Contains(res.Note, prices.AsOf) || strings.Contains(res.Note, "No price") {
		t.Error(res.Note)
	}
	rep, err = e.Unused(t.Context(), pick(t, e, "lab-east"), []string{"elastic_ip"})
	if err != nil || *rep.Results[0].MonthlyUSD != 3.65 {
		t.Error(err, *rep.Results[0].MonthlyUSD)
	}
}

func TestPricesOfOneTarget(t *testing.T) {
	volumes := `{"rows":[`
	for i := range 30 { // more than one type lists by default
		volumes += fmt.Sprintf(`{"volume_id":"vol-000000%02d","name":null,"volume_type":"gp3","size":%d,"attached_instance_ids":null},`, i, i+1)
	}
	volumes += `{"volume_id":"vol-00000098","name":null,"volume_type":"gp9","size":5,"attached_instance_ids":null},` +
		`{"volume_id":"vol-00000099","name":null,"volume_type":"gp3","size":null,"attached_instance_ids":null}],"more":false}`
	e := setup(t, func(_ context.Context, _ string, a ...string) ([]byte, string) {
		switch {
		case slices.Contains(a, "sts"):
			return []byte(caller), ""
		case slices.Contains(a, "describe-volumes"):
			return []byte(volumes), ""
		case slices.Contains(a, "describe-load-balancers"):
			return []byte(`{"rows":[{"_owner":"arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/gwy/gate/1","name":"gate","type":"gateway","vpc_id":null,"subnet_ids":null,"security_group_ids":null}],"ids":[],"more":false}`), ""
		}
		return []byte(`{"rows":[],"ids":[],"more":false}`), ""
	})
	rep, err := e.Unused(t.Context(), pick(t, e, "lab-east"), nil)
	if err != nil {
		t.Fatal(err)
	}
	res := rep.Results[0]
	// The total covers all 30 known volume prices, 465 GB at 0.08, not only
	// the listed ones, and a gateway load balancer at 9.13.
	if len(res.Records) != perType+1 || *res.MonthlyUSD != 46.33 || !strings.Contains(res.Note, "No price is known for 2 of them.") {
		t.Error(len(res.Records), *res.MonthlyUSD, res.Note)
	}
	if res.Records[1].Get("monthly_usd") != nil || res.Records[2].Get("monthly_usd") != 2.4 || res.Records[3].Get("monthly_usd") != 2.32 {
		t.Error("not the dearest first", res.Records[:4])
	}
	// A Region without prices still says what is free.
	targets := pick(t, e, "lab-east")
	targets[0].Region = "cn-north-1"
	rep, _ = e.Unused(t.Context(), targets, []string{"volume"})
	if res := rep.Results[0]; res.Error != nil || *res.MonthlyUSD != 0 || !strings.Contains(res.Note, "for 32 of them") {
		t.Error(res.Error, res.Note)
	}
}

// Every rule must name an entry the price table has, in every Region.
func TestPriceTable(t *testing.T) {
	want := []string{"elastic_ip", "nat_gateway", "load_balancer/application", "load_balancer/network", "load_balancer/gateway"}
	for _, kind := range []string{"standard", "gp2", "gp3", "io1", "io2", "st1", "sc1"} {
		want = append(want, "volume/"+kind)
	}
	for _, kind := range []string{"standard", "gp2", "gp3", "io1", "io2"} {
		want = append(want, "database/single/"+kind, "database/multi/"+kind)
	}
	for region, table := range prices.Regions {
		for _, name := range want {
			usd, known := table[name]
			if !known && region == "sa-west-1" && name == "nat_gateway" {
				continue // not on the list yet
			}
			if !known && strings.HasPrefix(name, "database/") && strings.HasSuffix(name, "/standard") {
				continue // the old kind, which new Regions do not offer
			}
			if kind, multi := strings.CutPrefix(name, "database/multi/"); multi && known {
				if single := table["database/single/"+kind]; usd < single*1.5 || usd > single*2.5 {
					t.Error(region, name, usd, "is not about twice", single)
				}
			}
			if low, high := 0.005, 100.0; !known || usd < low || usd > high {
				t.Error(region, name, usd)
			}
		}
		if len(table) > len(want) {
			t.Error(region, "has entries no rule uses")
		}
	}
	if len(prices.Regions) < 30 || prices.AsOf == "" {
		t.Error(len(prices.Regions), prices.AsOf)
	}
}

// A machine registered behind a group that nothing uses is not in use itself.
func TestTargetsAreNoProofOfUse(t *testing.T) {
	op := catalog.Find(targetHealth)
	for _, r := range unusedRules {
		if r.uses(op) {
			t.Error(r.node)
		}
	}
	if !refers(op, "load_balancer") {
		t.Error("the operation no longer refers to a load balancer, so this test proves nothing")
	}
}
