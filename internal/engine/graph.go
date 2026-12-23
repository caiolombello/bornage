package engine

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

type node struct{ kind, id string }

type edge struct {
	from, to node
	via      string
	part     bool // to is a part of from
}

// graph holds the resources of one target and the references between them.
type graph struct {
	rows    map[string][]report.Record // by node type
	sources map[string]report.Source   // by node type
	reads   []report.Source            // in catalog order
	known   map[node]bool
	out, in map[node][]edge
	faces   map[address]string // interfaces by private address
	block   func() *blockade   // reads VPC Block Public Access, may be nil
}

// address is only unique inside its VPC.
type address struct{ vpc, ip string }

// graphExtra names fields that carry no reference but are needed to judge one.
var graphExtra = map[string][]string{
	"volume": {"name", "volume_type", "size"}, "load_balancer": {"type"},
	"instance": {"name", "instance_state", "state_changed_at", "iam_instance_profile_arn"}, "role": {"instance_profile_arns"},
	"db_instance": {"status", "db_cluster_identifier", "engine", "multi_az", "storage_type", "allocated_storage"}, "db_cluster": {"status", "engine"},
	"idle_resource": {"resource_type", "finding", "look_back_days", "monthly_savings_usd"}, "elastic_ip": {"public_ip", "associated"}, "network_interface": {"status", "owner_id", "private_ip_addresses", "ipv6_addresses"},
	"security_group": {"group_name", "owner_id"}, "internet_gateway": {"name", "owner_id"},
	"subnet": {"owner_id"}, "nat_gateway": {"name", "state", "public_ips"}, "route_table": {"main", "default_route_target"}, "certificate": {"domain_name", "in_use"},
	"target_health": {"ip_addresses"},
}

// graphFields returns the key, every reference and the extra fields.
func graphFields(op *catalog.Op) []*catalog.Field {
	fields := []*catalog.Field{op.Key()}
	for i := range op.Fields {
		if f := &op.Fields[i]; f.Ref != "" || slices.Contains(graphExtra[op.Node], f.Name) {
			fields = append(fields, f)
		}
	}
	return fields
}

func refers(op *catalog.Op, to string) bool {
	return slices.ContainsFunc(op.Fields, func(f catalog.Field) bool { return f.Ref != "" && (to == "" || f.Ref == to) })
}

// graphOps returns the operations that hold or receive a reference.
func graphOps() []*catalog.Op {
	var ops []*catalog.Op
	for i := range catalog.Ops {
		op := &catalog.Ops[i]
		if refers(op, "") || slices.ContainsFunc(catalog.Ops, func(o catalog.Op) bool { return refers(&o, op.Node) }) {
			ops = append(ops, op)
		}
	}
	return ops
}

// TraceOperations returns what trace and unused read, for policy generation.
// It includes the optional read that a linked cluster adds.
func TraceOperations() []*catalog.Op {
	ops := append(graphOps(), catalog.Find(podIdentity), catalog.Find(vpcBlock), catalog.Find(vpcExclusions))
	for _, op := range unusedOps(unusedRules) {
		if !slices.Contains(ops, op) {
			ops = append(ops, op)
		}
	}
	return ops
}

func (e *Engine) graph(ctx context.Context, t config.Target, ops []*catalog.Op) *graph {
	rows, sources := e.readAll(ctx, t, ops, graphFields)
	return newGraph(ops, rows, sources)
}

func newGraph(ops []*catalog.Op, rows [][]report.Record, sources []report.Source) *graph {
	g := &graph{rows: map[string][]report.Record{}, sources: map[string]report.Source{}, known: map[node]bool{},
		out: map[node][]edge{}, in: map[node][]edge{}}
	g.reads = sources
	for i, op := range ops {
		g.rows[op.Node], g.sources[op.Node] = rows[i], sources[i]
		for _, row := range rows[i] {
			from := node{cmp.Or(op.Extends, op.Node), row.Get(op.Key().Name).(string)}
			if from.id == catalog.Withheld {
				continue // it could be any of several
			}
			g.known[from] = true
			for j := range op.Fields {
				if f := &op.Fields[j]; f.Ref != "" {
					for _, id := range texts(row.Get(f.Name)) {
						if id == catalog.Withheld {
							continue
						}
						if to := (node{f.Ref, id}); f.Part {
							g.link(edge{to, from, f.Name, true})
						} else {
							g.link(edge{from, to, f.Name, false})
						}
					}
				}
			}
		}
	}
	if g.complete("route_table") {
		g.linkMainRouteTables()
	}
	g.linkAddressTargets()
	g.linkInstanceProfiles()
	return g
}

// linkInstanceProfiles connects an instance to the role in its instance
// profile, which often has the same name but does not have to.
func (g *graph) linkInstanceProfiles() {
	roles := map[string]node{}
	for _, row := range g.rows["role"] {
		for _, arn := range texts(row.Get("instance_profile_arns")) {
			roles[arn] = node{"role", row[0].Value.(string)}
		}
	}
	for _, row := range g.rows["instance"] {
		arn, _ := row.Get("iam_instance_profile_arn").(string)
		if role, ok := roles[arn]; ok {
			g.link(edge{node{"instance", row[0].Value.(string)}, role, "iam_instance_profile_arn", false})
		}
	}
}

// linkAddressTargets finds the interface behind a target that is registered
// by address, such as a Fargate task.
func (g *graph) linkAddressTargets() {
	g.faces = map[address]string{}
	for _, row := range g.rows["network_interface"] {
		vpc, _ := row.Get("vpc_id").(string)
		for _, field := range []string{"private_ip_addresses", "ipv6_addresses"} {
			for _, ip := range texts(row.Get(field)) {
				g.faces[address{vpc, ip}] = row[0].Value.(string)
			}
		}
	}
	for _, row := range g.rows["target_health"] {
		group := node{"target_group", row[0].Value.(string)}
		vpc, _ := g.row(group).Get("vpc_id").(string)
		for _, ip := range texts(row.Get("ip_addresses")) {
			if face := g.faces[address{vpc, ip}]; face != "" {
				g.link(edge{group, node{"network_interface", face}, "ip_addresses", false})
			}
		}
	}
}

// linkMainRouteTables adds the association AWS does not list: a subnet that
// names no route table uses the main one of its VPC.
func (g *graph) linkMainRouteTables() {
	main := map[string]node{}
	for _, row := range g.rows["route_table"] {
		if vpc, ok := row.Get("vpc_id").(string); ok && row.Get("main") == true {
			main[vpc] = node{"route_table", row.Get("route_table_id").(string)}
		}
	}
	for _, row := range g.rows["subnet"] {
		subnet := node{"subnet", row.Get("subnet_id").(string)}
		vpc, _ := row.Get("vpc_id").(string)
		table, ok := main[vpc]
		if ok && !slices.ContainsFunc(g.in[subnet], func(ed edge) bool { return ed.from.kind == "route_table" }) {
			g.link(edge{table, subnet, "main", false})
		}
	}
}

func (g *graph) link(ed edge) {
	if ed.from == ed.to {
		return
	}
	g.out[ed.from] = append(g.out[ed.from], ed)
	g.in[ed.to] = append(g.in[ed.to], ed)
	g.known[ed.from], g.known[ed.to] = true, true
}

// used tells whether anything refers to a resource or is a part of it.
func (g *graph) used(n node) bool {
	return len(g.in[n]) > 0 || slices.ContainsFunc(g.out[n], func(ed edge) bool { return ed.part })
}

// complete tells whether an absence in this read means anything.
func (g *graph) complete(kind string) bool {
	s, read := g.sources[kind]
	return read && s.Error == nil && !s.Truncated
}

func (g *graph) row(n node) report.Record {
	for _, row := range g.rows[n.kind] {
		if row[0].Value == n.id {
			return row
		}
	}
	return nil
}

func texts(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []string:
		return v
	}
	return nil
}

// perType is how many records of one type trace and unused list, unless the
// caller asks for that type.
const perType = 20

// digest counts records by type and keeps the first few of each. An agent
// that wants to know what a busy subnet holds needs the counts, not a hundred
// instances that push everything else out of the report.
func digest(res *report.Result, records []report.Record, types []string, keys ...string) {
	if len(types) > 0 {
		records = slices.DeleteFunc(records, func(r report.Record) bool {
			kind, _ := r.Get("type").(string)
			return !slices.Contains(types, kind)
		})
	}
	res.Matched, res.Records = len(records), records
	if len(records) <= perType {
		return
	}
	label := func(r report.Record) string {
		var parts []string
		for _, k := range keys {
			s, _ := r.Get(k).(string)
			parts = append(parts, s)
		}
		return strings.Join(parts, "\x00")
	}
	seen := map[string]int{}
	var kept []report.Record
	for _, r := range records {
		l := label(r)
		if seen[l] == 0 {
			group := report.Record{}
			for _, k := range keys {
				group = append(group, report.Cell{Name: k, Value: r.Get(k)})
			}
			res.ByType = append(res.ByType, append(group, report.Cell{Name: "count", Value: 0}))
		}
		if seen[l]++; len(types) > 0 || seen[l] <= perType {
			kept = append(kept, r)
		}
	}
	for _, group := range res.ByType {
		group[len(group)-1].Value = seen[label(group)]
	}
	if len(kept) < len(records) {
		res.Truncated = append(res.Truncated, "records")
	}
	res.Records = kept
}

// survey runs one question about several resource types against each target.
func (e *Engine) survey(ctx context.Context, name string, targets []config.Target, types, valid []string, one func(context.Context, config.Target) report.Result) (report.Report, error) {
	return surveyOf(ctx, e, name, targets, func(t config.Target) report.Result { return report.Result{Scope: scope(t)} }, types, valid, one)
}

func surveyOf[T any](ctx context.Context, e *Engine, name string, items []T, blank func(T) report.Result, types, valid []string, one func(context.Context, T) report.Result) (report.Report, error) {
	if err := cmp.Or(checkTypes(types, valid), e.limits()); err != nil {
		return report.Report{}, err
	}
	audit, err := e.audit(name)
	if err != nil {
		return report.Report{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, e.Timeout)
	defer cancel()
	rep := report.Report{Operation: name, Freshness: "live"}
	for _, kind := range types {
		rep.Filter = append(rep.Filter, "type="+kind)
	}
	for _, item := range items { // one at a time, each already reads in parallel
		if ctx.Err() != nil {
			res := blank(item)
			res.Error = problem("deadline_or_cancelled")
			rep.Results = append(rep.Results, res)
			continue
		}
		rep.Results = append(rep.Results, one(ctx, item))
	}
	return rep, audit(rep)
}

// checkTypes validates type names against the ones a command can report.
func checkTypes(types, valid []string) error {
	for i, kind := range types {
		if !slices.Contains(valid, kind) || slices.Contains(types[:i], kind) {
			return &NameError{ErrType, "Types", valid}
		}
	}
	return nil
}

// notable keeps the reads that failed or stopped early. Naming each complete
// read would cost an agent more than the answer.
func notable(sources []report.Source) []report.Source {
	return slices.DeleteFunc(sources, func(s report.Source) bool { return s.Error == nil && !s.Truncated })
}

// declined tells whether an optional read is missing because the operator did
// not grant it or did not turn on the service. That is a choice, not a failure.
func declined(s report.Source) bool {
	op := cmp.Or(catalog.Find(s.Operation), catalog.FindKube(s.Operation))
	if s.Operation == imageFindings {
		op = catalog.Lookup("inspector_finding")
	}
	return op != nil && op.Optional && s.Error != nil && slices.Contains([]string{"access_denied", "cluster_denied", "not_enabled"}, s.Error.Code)
}

// walk is a breadth-first search, so each resource appears once per
// direction at its shortest distance.
func walk(start node, edges map[node][]edge, direction string, depth int) []report.Record {
	seen := map[node]bool{start: true}
	level := []node{start}
	var records []report.Record
	for d := 1; d <= depth && len(level) > 0; d++ {
		type hop struct {
			to, from node
			via      string
		}
		var hops []hop
		for _, n := range level {
			for _, ed := range edges[n] {
				to := ed.to
				if direction == "referenced_by" {
					to = ed.from
				}
				hops = append(hops, hop{to, n, ed.via})
			}
		}
		slices.SortFunc(hops, func(a, b hop) int {
			return cmp.Or(strings.Compare(a.to.kind, b.to.kind), strings.Compare(a.to.id, b.to.id),
				strings.Compare(a.from.id, b.from.id), strings.Compare(a.via, b.via))
		})
		level = nil
		for _, h := range hops {
			if seen[h.to] {
				continue
			}
			seen[h.to] = true
			level = append(level, h.to)
			records = append(records, step(direction, d, h.to, h.via, h.from))
		}
	}
	return records
}

func step(direction string, depth int, to node, via string, from node) report.Record {
	return report.Record{{Name: "direction", Value: direction}, {Name: "depth", Value: depth},
		{Name: "type", Value: to.kind}, {Name: "id", Value: to.id}, {Name: "via", Value: via}, {Name: "from", Value: from.id}}
}
