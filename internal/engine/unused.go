package engine

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

// unusedRule says when a resource of one type counts as unused.
type unusedRule struct {
	node string
	kind string // the type to report, when it is not the node
	name string // field shown next to the ID, when the ID is not a name
	why  string
	// reason replaces why when it depends on the resource.
	reason func(report.Record) string
	// idle judges the resource by its own fields. nil means it always passes.
	idle func(report.Record) bool
	// references also requires that no other resource points at it or is a part of it, so every
	// read that could hold such a reference must be complete.
	references bool
	// price names the entry of prices.json and how many of its units the
	// resource holds. nil means AWS does not charge for the resource itself.
	price func(report.Record) (string, int)
	// cost replaces price when it takes other resources to know. They come
	// from the reads that helps names, by node type.
	cost  func(*graph, string, report.Record) any
	helps []string
}

func (r unusedRule) label() string { return cmp.Or(r.kind, r.node) }

func empty(field string) func(report.Record) bool {
	return func(r report.Record) bool { return len(texts(r.Get(field))) == 0 }
}

func is(field string, value any) func(report.Record) bool {
	return func(r report.Record) bool { return r.Get(field) == value }
}

// The types that cost money while idle come first.
var unusedRules = []unusedRule{
	{node: "volume", name: "name", why: "not attached to an instance", idle: empty("attached_instance_ids"),
		price: disk},
	{node: "elastic_ip", name: "public_ip", why: "not associated", idle: is("associated", false), price: one("elastic_ip")},
	{node: "instance", kind: "stopped_instance", name: "name", reason: stoppedSince, idle: is("instance_state", "stopped"), cost: disksAndAddresses, helps: []string{"volume", "elastic_ip"}},
	// An instance that belongs to a cluster is stopped with it.
	{node: "db_cluster", kind: "stopped_database", name: "engine", why: "stopped cluster, AWS starts it again after 7 days", idle: is("status", "stopped"),
		cost: func(*graph, string, report.Record) any { return nil }},
	{node: "db_instance", kind: "stopped_database", name: "engine", why: "stopped, AWS starts it again after 7 days",
		idle: func(r report.Record) bool {
			return r.Get("status") == "stopped" && r.Get("db_cluster_identifier") == nil
		},
		price: databaseStorage},
	{node: "nat_gateway", name: "name", why: "no route table uses it", idle: is("state", "available"), references: true, price: one("nat_gateway")},
	{node: "load_balancer", why: "no listener", references: true,
		price: func(r report.Record) (string, int) {
			kind, _ := r.Get("type").(string)
			return "load_balancer/" + kind, 1
		}},
	{node: "classic_load_balancer", why: "no registered instance", idle: empty("instance_ids"),
		cost: func(*graph, string, report.Record) any { return nil }},
	{node: "target_group", why: "no load balancer, Auto Scaling group or ECS service", idle: empty("load_balancer_names"), references: true},
	{node: "network_interface", why: "not attached", idle: is("status", "available")},
	{node: "internet_gateway", name: "name", why: "not attached to a VPC", idle: empty("vpc_ids")},
	{node: "certificate", name: "domain_name", why: "AWS reports it as not in use", idle: is("in_use", false)},
	// AWS creates a default group in every VPC and does not let anyone delete it.
	{node: "security_group", name: "group_name", why: "no resource or other group refers to it", references: true,
		idle: func(r report.Record) bool { return r.Get("group_name") != "default" }},
	// Last, because it leaves out what the rules above already found.
	{node: "idle_resource", kind: idleKind, name: "resource_type", reason: idleReason,
		cost: func(_ *graph, _ string, r report.Record) any { return usd(r.Get("monthly_savings_usd")) }},
}

const idleKind = "idle"

// sameResource tells whether an ARN names the resource of a record. Names are
// only unique within a type.
func sameResource(arn string, r report.Record) bool {
	kind := map[any]string{"volume": ":volume/", "stopped_instance": ":instance/", "nat_gateway": ":natgateway/", "stopped_database": ":db:"}[r.Get("type")]
	return kind != "" && strings.HasSuffix(arn, kind+r.Get("id").(string))
}

func stoppedSince(r report.Record) string {
	why := "stopped"
	if at, known := r.Get("state_changed_at").(string); known {
		why += " since " + at[:len(time.DateOnly)]
	}
	return why
}

func idleReason(r report.Record) string {
	why := "AWS Compute Optimizer found it idle"
	if days := usd(r.Get("look_back_days")); days != nil {
		why += fmt.Sprintf(" over %.0f days", days)
	}
	return why
}

// usd reads an amount. nil means it was not given.
func usd(v any) any {
	n, _ := v.(json.Number)
	if amount, err := n.Float64(); err == nil {
		return amount
	}
	return nil
}

// disksAndAddresses is what a stopped instance still costs.
func disksAndAddresses(g *graph, region string, row report.Record) any {
	if !g.complete("volume") || !g.complete("elastic_ip") {
		return nil
	}
	total := 0.0
	for _, ed := range g.in[node{"instance", row[0].Value.(string)}] {
		var price any
		switch held := g.row(ed.from); ed.from.kind {
		case "volume":
			if len(texts(held.Get("attached_instance_ids"))) == 1 { // else another instance needs it too
				name, size := disk(held)
				price = listPrice(region, name, size)
			}
		case "elastic_ip":
			price = listPrice(region, "elastic_ip", 1)
		default:
			continue
		}
		amount, known := price.(float64)
		if !known {
			return nil
		}
		total += amount
	}
	return cents(total)
}

func disk(r report.Record) (string, int) {
	kind, _ := r.Get("volume_type").(string)
	size, _ := number(r.Get("size"))
	return "volume/" + kind, size
}

func databaseStorage(r report.Record) (string, int) {
	kind, _ := r.Get("storage_type").(string)
	size, _ := number(r.Get("allocated_storage"))
	if r.Get("multi_az") == true {
		return "database/multi/" + kind, size
	}
	return "database/single/" + kind, size
}

func one(name string) func(report.Record) (string, int) {
	return func(report.Record) (string, int) { return name, 1 }
}

const unusedNote = "Unused by what bornage reads. It does not see launch templates, other accounts or other Regions. Check before you delete."

// The pricing API needs a permission of its own and answers the same to
// everyone, so the prices ship with bornage. scripts/prices.py reads them.
//
//go:embed prices.json
var pricesJSON []byte

var prices = func() (table struct {
	AsOf    string                        `json:"as_of"`
	Regions map[string]map[string]float64 `json:"regions"`
}) {
	if err := json.Unmarshal(pricesJSON, &table); err != nil {
		panic(err) // the file is part of the build
	}
	return table
}()

func cents(usd float64) float64 { return math.Round(usd*100) / 100 }

// monthly returns the list price of one resource for a month, or nil when it
// is not known. Zero is only for what AWS does not charge for.
func (r unusedRule) monthly(g *graph, region string, row report.Record) any {
	if r.cost != nil {
		return r.cost(g, region, row)
	}
	if r.price == nil {
		return 0.0
	}
	name, units := r.price(row)
	return listPrice(region, name, units)
}

func listPrice(region, name string, units int) any {
	usd, known := prices.Regions[region][name]
	if !known || units < 1 {
		return nil
	}
	return cents(usd * float64(units))
}

// dearest puts records without a known price first, then the highest price,
// so that a limit cuts the cheapest.
func dearest(a, b report.Record) int {
	usd := func(r report.Record) float64 {
		if v, known := r.Get("monthly_usd").(float64); known {
			return v
		}
		return math.Inf(1)
	}
	return cmp.Compare(usd(b), usd(a))
}

func value(res *report.Result, records []report.Record) {
	total, unknown, saving := 0.0, 0, 0.0
	halted := false
	for _, r := range records {
		kind := r.Get("type").(string)
		halted = halted || strings.HasPrefix(kind, "stopped_")
		if usd, known := r.Get("monthly_usd").(float64); kind == idleKind {
			if known {
				saving += usd
			}
			continue // not a list price, so it does not add up with the others
		} else if known {
			total += usd
		} else {
			unknown++
		}
	}
	total = cents(total)
	res.MonthlyUSD = &total
	if total > 0 || unknown > 0 {
		res.Note += " Prices are the AWS list prices of " + prices.AsOf + " for the resource alone, without IOPS, throughput, traffic, discounts or tax."
	}
	if halted {
		res.Note += " For a stopped instance that is its volumes and Elastic IPs, for a stopped database its storage."
	}
	if unknown > 0 {
		res.Note += fmt.Sprintf(" No price is known for %d of them.", unknown)
	}
	if saving > 0 {
		res.Note += fmt.Sprintf(" The total leaves out the idle ones, for which AWS Compute Optimizer estimates $%.2f.", saving)
	}
}

// UnusedTypes returns the resource types unused can judge.
func UnusedTypes() []string {
	var kinds []string
	for _, r := range unusedRules {
		if !slices.Contains(kinds, r.label()) {
			kinds = append(kinds, r.label())
		}
	}
	return kinds
}

// Unused lists resources that nothing in the inventory uses. A type is only
// judged when every read it depends on was complete.
func (e *Engine) Unused(ctx context.Context, targets []config.Target, types []string) (report.Report, error) {
	var rules []unusedRule
	for _, r := range unusedRules {
		if len(types) == 0 || slices.Contains(types, r.label()) {
			rules = append(rules, r)
		}
	}
	ops := unusedOps(rules)
	return e.survey(ctx, "unused", targets, types, UnusedTypes(), func(ctx context.Context, t config.Target) report.Result {
		return e.unused(ctx, t, ops, rules, types)
	})
}

func unusedOps(rules []unusedRule) []*catalog.Op {
	var ops []*catalog.Op
	for i := range catalog.Ops {
		op := &catalog.Ops[i]
		if slices.ContainsFunc(rules, func(r unusedRule) bool { return op.Node == r.node || slices.Contains(r.helps, op.Node) || r.uses(op) }) {
			ops = append(ops, op)
		}
	}
	return ops
}

// uses tells whether an operation can show that a resource is in use. Being
// registered as a target does not count, because it says nothing about traffic.
func (r unusedRule) uses(op *catalog.Op) bool {
	return r.references && op.Extends == "" && refers(op, r.node)
}

func (e *Engine) unused(ctx context.Context, t config.Target, ops []*catalog.Op, rules []unusedRule, types []string) report.Result {
	res := report.Result{Scope: scope(t)}
	if code := e.attest(ctx, t); code != "" {
		res.Error = problem(code)
		return res
	}
	g := e.graph(ctx, t, ops)
	res.Note = unusedNote
	g.account(&res)
	var records []report.Record
	for _, r := range rules {
		judged := g.sources[r.node].Error == nil
		for _, op := range ops {
			judged = judged && (!r.uses(op) || g.complete(op.Node))
		}
		if !judged {
			// What was never granted is in the note. Without being asked for, it
			// must not make every report look incomplete.
			if len(types) == 0 && declined(g.sources[r.node]) {
				continue
			}
			if !slices.Contains(res.NotChecked, r.label()) {
				res.NotChecked = append(res.NotChecked, r.label())
			}
			continue
		}
		var found []report.Record
		for _, row := range g.rows[r.node] {
			n := node{r.node, row[0].Value.(string)}
			if owner, shared := row.Get("owner_id").(string); shared && owner != t.Account {
				continue // its users are in an account this read does not cover
			}
			if (r.idle != nil && !r.idle(row)) || (r.references && g.used(n)) {
				continue
			}
			if r.kind == idleKind && (strings.Split(n.id+":::", ":")[3] != t.Region || slices.ContainsFunc(records, func(r report.Record) bool { return sameResource(n.id, r) })) {
				continue
			}
			why := r.why
			if r.reason != nil {
				why = r.reason(row)
			}
			var name any
			if r.name != "" {
				name = row.Get(r.name)
			}
			found = append(found, report.Record{{Name: "type", Value: r.label()}, {Name: "id", Value: n.id}, {Name: "name", Value: name}, {Name: "why", Value: why},
				{Name: "monthly_usd", Value: r.monthly(g, t.Region, row)}})
		}
		slices.SortStableFunc(found, dearest)
		records = append(records, found...)
	}
	value(&res, records)
	digest(&res, records, types, "type")
	return res
}
