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

type Trace struct {
	ID    string // or type/name
	Depth int
	Types []string // only list these, and all of them
}

var traceInput = regexp.MustCompile(`^(?:([a-z_]{2,24})/)?([A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,255})$`)

// TraceTypes returns the resource types a trace can list.
func TraceTypes() []string {
	kinds := []string{"public_ip"}
	for _, op := range graphOps() {
		if op.Extends == "" {
			kinds = append(kinds, op.Node)
		}
	}
	for _, kind := range outside {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	return kinds
}

// Trace reads every operation that takes part in the reference graph and
// walks outwards from one resource, in both directions.
func (e *Engine) Trace(ctx context.Context, targets []config.Target, in Trace) (report.Report, error) {
	m := traceInput.FindStringSubmatch(in.ID)
	if m == nil || len(targets) != 1 || in.Depth < 1 || in.Depth > 6 {
		return report.Report{}, ErrTrace
	}
	if err := cmp.Or(checkTypes(in.Types, TraceTypes()), e.limits()); err != nil {
		return report.Report{}, err
	}
	t := targets[0]
	return e.traced(ctx, in, report.Result{Scope: scope(t)}, func(ctx context.Context, res *report.Result) *graph {
		if code := e.attest(ctx, t); code != "" {
			res.Error = problem(code)
			return nil
		}
		g := e.graph(ctx, t, graphOps())
		g.block = func() *blockade { return e.blockade(ctx, t) }
		return g
	}, func(n node) bool { return n.id == m[2] && (m[1] == "" || m[1] == n.kind) },
		// An ID of EC2 or a type that is named cannot be a role that was not read.
		m[1] == "role" || (m[1] == "" && !catalog.IsID(m[2])))
}

// traced walks the graph that load returns from the one node that is meant.
// maybeRole tells whether that could be a role.
func (e *Engine) traced(ctx context.Context, in Trace, res report.Result, load func(context.Context, *report.Result) *graph, meant func(node) bool, maybeRole bool) (report.Report, error) {
	audit, err := e.audit("trace")
	if err != nil {
		return report.Report{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, e.Timeout)
	defer cancel()
	rep := report.Report{Operation: "trace", Freshness: "live"}
	for _, kind := range in.Types {
		rep.Filter = append(rep.Filter, "type="+kind)
	}
	finish := func() (report.Report, error) {
		rep.Results = []report.Result{res}
		return rep, audit(rep)
	}
	g := load(ctx, &res)
	if g == nil {
		return finish()
	}
	g.account(&res)
	var starts []node
	for n := range g.known {
		if meant(n) {
			starts = append(starts, n)
		}
	}
	if len(starts) > 1 { // a role is often named after the function that uses it
		starts = slices.DeleteFunc(starts, func(n node) bool { return n.kind == "role" })
	}
	if len(starts) > 1 {
		res.Error = problem("ambiguous_id")
		return finish()
	}
	if len(starts) == 0 {
		// Absence only means something when every read was complete.
		res.Error = problem("not_found")
		if len(res.Sources) > 0 || (maybeRole && slices.ContainsFunc(g.reads, declined)) {
			res.Error = problem("search_incomplete")
		}
		return finish()
	}
	records := g.toInternet(starts[0])
	if g.block != nil && len(records) > 0 {
		res.Note = strings.TrimSpace(res.Note + " " + g.blocked(starts[0], g.block()))
	}
	records = append(records, walk(starts[0], g.out, "references", in.Depth)...)
	records = append(records, walk(starts[0], g.in, "referenced_by", in.Depth)...)
	digest(&res, records, in.Types, "direction", "type")
	return finish()
}

// account copies what the reads behind a graph say about completeness.
func (g *graph) account(res *report.Result) {
	res.Reads = len(g.reads)
	for _, s := range g.reads {
		res.Observed += s.Observed
		if s.Truncated {
			res.Truncated = []string{"source"}
		}
	}
	res.Sources = notable(slices.DeleteFunc(slices.Clone(g.reads), declined))
	for _, s := range g.reads {
		if !declined(s) {
			continue
		}
		if note := optionalNotes[s.Operation+" "+s.Error.Code]; !strings.Contains(res.Note, note) {
			res.Note = strings.TrimSpace(res.Note + " " + note)
		}
	}
}

const (
	roleDetails = "iam get-account-authorization-details"
	idleReads   = "compute-optimizer get-idle-recommendations"
)

var optionalNotes = map[string]string{
	roleDetails + " access_denied":      "What IAM roles allow was not read, because that needs iam:GetAccountAuthorizationDetails. bornage policy --optional includes it.",
	idleReads + " access_denied":        "What AWS Compute Optimizer calls idle was not read, because that needs compute-optimizer:GetIdleRecommendations. bornage policy --optional includes it.",
	podIdentity + " access_denied":      "Roles from EKS Pod Identity were not read, because that needs eks:ListPodIdentityAssociations and eks:DescribePodIdentityAssociation. bornage policy --optional includes them.",
	catalog.Reports + " cluster_denied": "Reports of the Trivy Operator were not read, because the ClusterRole does not include them. If it runs in this cluster, apply bornage policy --kubernetes again.",
	imageFindings + " access_denied":    "What Amazon ECR and Amazon Inspector found was not read, because that needs ecr:DescribeImageScanFindings. bornage policy --vulnerable prints it.",
	listCoverage + " access_denied":     inspectorNote,
	imageCounts + " access_denied":      inspectorNote,
	listFindings + " access_denied":     inspectorNote,
	readIndex + " access_denied":        "Lists of images for several platforms were not read, because that needs ecr:BatchGetImage. Their images are shown without a tag. bornage policy --vulnerable prints it.",
	idleReads + " not_enabled":          "What AWS Compute Optimizer calls idle was not read, because this account has not turned it on. AWS does not charge for it.",
}

// outside maps ID prefixes of default route targets that bornage does not
// read. The path is known to leave through them and nothing more.
var outside = map[string]string{"tgw-": "transit_gateway", "pcx-": "vpc_peering", "vgw-": "vpn_gateway"}

// way is one way out: a subnet, its route table and the target of the default
// route there.
type wayOut struct {
	subnet, exit node
	via          string // how the start refers to the subnet
	table        edge
	addresses    []string
}

// ways lists the usable IPv4 default routes of the subnets a resource sits in.
func (g *graph) ways(start node) []wayOut {
	type entry struct {
		subnet node
		via    string
	}
	subnets := []entry{{subnet: start}}
	if start.kind != "subnet" {
		subnets = nil
		for _, ed := range g.out[start] {
			// A route table points at the subnets that use it, not the reverse.
			if ed.to.kind == "subnet" && start.kind != "route_table" {
				subnets = append(subnets, entry{ed.to, ed.via})
			}
		}
	}
	slices.SortFunc(subnets, func(a, b entry) int { return strings.Compare(a.subnet.id, b.subnet.id) })
	var out []wayOut
	for _, s := range subnets {
		for _, ed := range g.in[s.subnet] {
			if ed.from.kind != "route_table" {
				continue
			}
			target, _ := g.row(ed.from).Get("default_route_target").(string)
			if exit, addresses := g.exit(target); exit.id != "" {
				out = append(out, wayOut{s.subnet, exit, s.via, ed, addresses})
			}
		}
	}
	return out
}

// toInternet follows the IPv4 default route of each subnet the resource sits
// in: subnet, route table, gateway, public address. It returns nothing for a
// subnet without a usable default route. A route is not reachability, since
// security groups, network ACLs and firewalls are not evaluated.
func (g *graph) toInternet(start node) []report.Record {
	var records []report.Record
	seen := map[[2]node]bool{}
	for _, w := range g.ways(start) {
		depth := 1
		add := func(to, from node, via string) {
			if !seen[[2]node{from, to}] {
				seen[[2]node{from, to}] = true
				records = append(records, step("to_internet", depth, to, via, from))
			}
		}
		if w.subnet != start {
			add(w.subnet, start, w.via)
			depth++
		}
		add(w.table.from, w.subnet, w.table.via)
		depth++
		add(w.exit, w.table.from, "default_route_target")
		depth++
		for _, ip := range w.addresses {
			add(node{"public_ip", ip}, w.exit, "public_ips")
		}
	}
	return records
}

// exit resolves the target of a default route. A gateway that is gone leaves
// the route behind, so it must be in the inventory to count.
func (g *graph) exit(id string) (node, []string) {
	for prefix, kind := range outside {
		if strings.HasPrefix(id, prefix) {
			return node{kind, id}, nil
		}
	}
	switch {
	case strings.HasPrefix(id, "igw-"):
		if n := (node{"internet_gateway", id}); g.row(n) != nil {
			return n, nil
		}
	case strings.HasPrefix(id, "nat-"):
		n := node{"nat_gateway", id}
		if row := g.row(n); row != nil && row.Get("state") == "available" {
			return n, texts(row.Get("public_ips"))
		}
	case strings.HasPrefix(id, "eni-"):
		if n := (node{"network_interface", id}); g.row(n) != nil {
			return n, nil
		}
	}
	return node{}, nil
}
