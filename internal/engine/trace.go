package engine

import (
	"cmp"
	"context"
	"regexp"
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
}

var traceInput = regexp.MustCompile(`^(?:([a-z_]{2,24})/)?([A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,127})$`)

// Trace reads every operation that takes part in the reference graph and
// walks outwards from one resource, in both directions.
func (e *Engine) Trace(ctx context.Context, targets []config.Target, input string, depth int) (report.Report, error) {
	m := traceInput.FindStringSubmatch(input)
	if m == nil || len(targets) != 1 || depth < 1 || depth > 6 {
		return report.Report{}, ErrTrace
	}
	if err := e.limits(); err != nil {
		return report.Report{}, err
	}
	t := targets[0]
	audit, err := e.audit("trace", targets)
	if err != nil {
		return report.Report{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, e.Timeout)
	defer cancel()
	res := report.Result{Scope: scope(t)}
	rep := report.Report{Operation: "trace", Freshness: "live"}
	finish := func() (report.Report, error) {
		res.Sources = notable(res.Sources)
		rep.Results = []report.Result{res}
		return rep, audit(rep)
	}
	if code := e.attest(ctx, t); code != "" {
		res.Error = problem(code)
		return finish()
	}
	ops := graphOps()
	var rows [][]report.Record
	rows, res.Sources = e.readAll(ctx, t, ops, graphFields)
	res.Reads = len(ops)
	known := map[node]bool{}
	out, in := map[node][]edge{}, map[node][]edge{}
	for i, op := range ops {
		if res.Sources[i].Truncated {
			res.Truncated = []string{"source"}
		}
		res.Observed += len(rows[i])
		for _, row := range rows[i] {
			from := node{op.Node, row.Get(op.Key().Name).(string)}
			known[from] = true
			for _, f := range graphFields(op)[1:] {
				var ids []string
				switch v := row.Get(f.Name).(type) {
				case string:
					ids = []string{v}
				case []string:
					ids = v
				}
				for _, id := range ids {
					ed := edge{from, node{f.Ref, id}, f.Name}
					if ed.from == ed.to {
						continue
					}
					out[from] = append(out[from], ed)
					in[ed.to] = append(in[ed.to], ed)
				}
			}
		}
	}
	var starts []node
	for _, set := range []map[node][]edge{in, out} {
		for n := range set {
			known[n] = true
		}
	}
	for n := range known {
		if n.id == m[2] && (m[1] == "" || m[1] == n.kind) {
			starts = append(starts, n)
		}
	}
	if len(starts) > 1 {
		res.Error = problem("ambiguous_id")
		return finish()
	}
	if len(starts) == 0 {
		// Absence only means something when every read was complete.
		res.Error = problem("not_found")
		if len(res.Truncated) > 0 || slices.ContainsFunc(res.Sources, func(s report.Source) bool { return s.Error != nil }) {
			res.Error = problem("search_incomplete")
		}
		return finish()
	}
	res.Records = append(walk(starts[0], out, "references", depth), walk(starts[0], in, "referenced_by", depth)...)
	res.Matched = len(res.Records)
	return finish()
}

// notable keeps the reads that failed or stopped early. Naming each complete
// read would cost an agent more than the answer.
func notable(sources []report.Source) []report.Source {
	return slices.DeleteFunc(sources, func(s report.Source) bool { return s.Error == nil && !s.Truncated })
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
			records = append(records, report.Record{{Name: "direction", Value: direction}, {Name: "depth", Value: d},
				{Name: "type", Value: h.to.kind}, {Name: "id", Value: h.to.id}, {Name: "via", Value: h.via}, {Name: "from", Value: h.from.id}})
		}
	}
	return records
}

// graphOps returns the operations that hold or receive a reference.
func graphOps() []*catalog.Op {
	var ops []*catalog.Op
	for i := range catalog.Ops {
		op := &catalog.Ops[i]
		if len(graphFields(op)) > 1 || catalog.Prefix(op.Node) != "" {
			ops = append(ops, op)
		}
	}
	return ops
}

func graphFields(op *catalog.Op) []*catalog.Field {
	fields := []*catalog.Field{op.Key()}
	for i := range op.Fields {
		if op.Fields[i].Ref != "" {
			fields = append(fields, &op.Fields[i])
		}
	}
	return fields
}

// TraceOperations returns what a trace reads, for policy generation.
func TraceOperations() []*catalog.Op { return graphOps() }
