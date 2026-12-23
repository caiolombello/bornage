package engine

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"math"
	"slices"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

// unusedRule says when a resource of one type counts as unused.
type unusedRule struct {
	node string
	name string // field shown next to the ID, when the ID is not a name
	why  string
	// idle judges the resource by its own fields. nil means it always passes.
	idle func(report.Record) bool
	// references also requires that no other resource points at it or is a part of it, so every
	// read that could hold such a reference must be complete.
	references bool
	// price names the entry of prices.json and how many of its units the
	// resource holds. nil means AWS does not charge for the resource itself.
	price func(report.Record) (string, int)
}

func empty(field string) func(report.Record) bool {
	return func(r report.Record) bool { return len(texts(r.Get(field))) == 0 }
}

func is(field string, value any) func(report.Record) bool {
	return func(r report.Record) bool { return r.Get(field) == value }
}

// The types that cost money while idle come first.
var unusedRules = []unusedRule{
	{node: "volume", name: "name", why: "not attached to an instance", idle: empty("attached_instance_ids"),
		price: func(r report.Record) (string, int) {
			kind, _ := r.Get("volume_type").(string)
			size, _ := r.Get("size").(json.Number)
			gb, _ := size.Int64()
			return "volume/" + kind, int(gb)
		}},
	{node: "elastic_ip", name: "public_ip", why: "not associated", idle: is("associated", false), price: one("elastic_ip")},
	{node: "nat_gateway", name: "name", why: "no route table uses it", idle: is("state", "available"), references: true, price: one("nat_gateway")},
	{node: "load_balancer", why: "no listener", references: true,
		price: func(r report.Record) (string, int) {
			kind, _ := r.Get("type").(string)
			return "load_balancer/" + kind, 1
		}},
	{node: "target_group", why: "no load balancer, Auto Scaling group or ECS service", idle: empty("load_balancer_names"), references: true},
	{node: "network_interface", why: "not attached", idle: is("status", "available")},
	{node: "internet_gateway", name: "name", why: "not attached to a VPC", idle: empty("vpc_ids")},
	{node: "certificate", name: "domain_name", why: "AWS reports it as not in use", idle: is("in_use", false)},
	// AWS creates a default group in every VPC and does not let anyone delete it.
	{node: "security_group", name: "group_name", why: "no resource or other group refers to it", references: true,
		idle: func(r report.Record) bool { return r.Get("group_name") != "default" }},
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
func (r unusedRule) monthly(region string, row report.Record) any {
	if r.price == nil {
		return 0.0
	}
	name, units := r.price(row)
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
	total, unknown := 0.0, 0
	for _, r := range records {
		if usd, known := r.Get("monthly_usd").(float64); known {
			total += usd
		} else {
			unknown++
		}
	}
	total = cents(total)
	res.MonthlyUSD = &total
	if total == 0 && unknown == 0 {
		return
	}
	res.Note += " Prices are the AWS list prices of " + prices.AsOf + " for the resource alone, without IOPS, throughput, traffic, discounts or tax."
	if unknown > 0 {
		res.Note += fmt.Sprintf(" No price is known for %d of them.", unknown)
	}
}

// UnusedTypes returns the resource types unused can judge.
func UnusedTypes() []string {
	var kinds []string
	for _, r := range unusedRules {
		kinds = append(kinds, r.node)
	}
	return kinds
}

// Unused lists resources that nothing in the inventory uses. A type is only
// judged when every read it depends on was complete.
func (e *Engine) Unused(ctx context.Context, targets []config.Target, types []string) (report.Report, error) {
	var rules []unusedRule
	for _, r := range unusedRules {
		if len(types) == 0 || slices.Contains(types, r.node) {
			rules = append(rules, r)
		}
	}
	var ops []*catalog.Op
	for _, op := range graphOps() {
		if slices.ContainsFunc(rules, func(r unusedRule) bool { return r.needs(op) }) {
			ops = append(ops, op)
		}
	}
	return e.survey(ctx, "unused", targets, types, UnusedTypes(), func(ctx context.Context, t config.Target) report.Result {
		return e.unused(ctx, t, ops, rules, types)
	})
}

func (r unusedRule) needs(op *catalog.Op) bool {
	return op.Node == r.node || r.uses(op)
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
	g.account(&res)
	var records []report.Record
	for _, r := range rules {
		judged := g.sources[r.node].Error == nil
		for _, op := range ops {
			judged = judged && (!r.uses(op) || g.complete(op.Node))
		}
		if !judged {
			res.NotChecked = append(res.NotChecked, r.node)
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
			var name any
			if r.name != "" {
				name = row.Get(r.name)
			}
			found = append(found, report.Record{{Name: "type", Value: r.node}, {Name: "id", Value: n.id}, {Name: "name", Value: name}, {Name: "why", Value: r.why},
				{Name: "monthly_usd", Value: r.monthly(t.Region, row)}})
		}
		slices.SortStableFunc(found, dearest)
		records = append(records, found...)
	}
	res.Note = unusedNote
	value(&res, records)
	digest(&res, records, types, "type")
	return res
}
