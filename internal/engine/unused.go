package engine

import (
	"context"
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
}

func empty(field string) func(report.Record) bool {
	return func(r report.Record) bool { return len(texts(r.Get(field))) == 0 }
}

func is(field string, value any) func(report.Record) bool {
	return func(r report.Record) bool { return r.Get(field) == value }
}

// The types that cost money while idle come first.
var unusedRules = []unusedRule{
	{node: "volume", name: "name", why: "not attached to an instance", idle: empty("attached_instance_ids")},
	{node: "elastic_ip", name: "public_ip", why: "not associated", idle: is("associated", false)},
	{node: "nat_gateway", name: "name", why: "no route table uses it", idle: is("state", "available"), references: true},
	{node: "load_balancer", why: "no listener", references: true},
	{node: "target_group", why: "no load balancer, Auto Scaling group or ECS service", idle: empty("load_balancer_names"), references: true},
	{node: "network_interface", why: "not attached", idle: is("status", "available")},
	{node: "internet_gateway", name: "name", why: "not attached to a VPC", idle: empty("vpc_ids")},
	{node: "certificate", name: "domain_name", why: "AWS reports it as not in use", idle: is("in_use", false)},
	// AWS creates a default group in every VPC and does not let anyone delete it.
	{node: "security_group", name: "group_name", why: "no resource or other group refers to it", references: true,
		idle: func(r report.Record) bool { return r.Get("group_name") != "default" }},
}

const unusedNote = "Unused by what bornage reads. It does not see launch templates, other accounts or other Regions. Check before you delete."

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
	if err := checkTypes(types, UnusedTypes()); err != nil {
		return report.Report{}, err
	}
	if err := e.limits(); err != nil {
		return report.Report{}, err
	}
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
	audit, err := e.audit("unused", targets)
	if err != nil {
		return report.Report{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, e.Timeout)
	defer cancel()
	rep := report.Report{Operation: "unused", Freshness: "live"}
	for _, kind := range types {
		rep.Filter = append(rep.Filter, "type="+kind)
	}
	for _, t := range targets { // one at a time, each already reads in parallel
		rep.Results = append(rep.Results, e.unused(ctx, t, ops, rules, types))
	}
	return rep, audit(rep)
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
	code := "deadline_or_cancelled"
	if ctx.Err() == nil {
		code = e.attest(ctx, t)
	}
	if code != "" {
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
			records = append(records, report.Record{{Name: "type", Value: r.node}, {Name: "id", Value: n.id}, {Name: "name", Value: name}, {Name: "why", Value: r.why}})
		}
	}
	res.Note = unusedNote
	digest(&res, records, types, "type")
	return res
}
