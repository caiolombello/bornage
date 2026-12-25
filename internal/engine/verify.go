package engine

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/judge"
	"github.com/caiolombello/bornage/internal/report"
)

// NoInternetGatewayPath is the one invariant that verify knows so far: the
// internet has no way into a subnet through an internet gateway of its VPC,
// whatever addresses and security groups are there.
const NoInternetGatewayPath = "no-internet-gateway-path"

// The three verdicts. Violated needs every hop of the path observed, satisfied
// needs every fact it rests on observed, and all the rest is inconclusive.
const (
	violated     = "violated"
	satisfied    = "satisfied"
	inconclusive = "inconclusive"
)

const verifyNote = "Satisfied means: in this model no route leads from the subnet to an internet gateway of its VPC that lets the internet in. Not modelled: load balancers and other proxies, transit gateways, peering, VPN, CloudFront VPC origins, carrier and local gateways, one-way packets, security groups and network ACLs."

var (
	ErrInvariant = errors.New("unknown invariant")
	ErrVerify    = errors.New("verify takes one target or one snapshot, and the IDs of subnets or VPCs, each once")

	verdicts = []string{violated, inconclusive, satisfied} // in the order of a report

	verifyReads = []verifyRead{
		{"ec2 describe-subnets", []string{"subnet_id", "vpc_id", "owner_id"}},
		{"ec2 describe-route-tables", []string{"route_table_id", "vpc_id", "main", "subnet_ids", "default_route_target", "internet_gateway_ids", "vpc_endpoint_ids", "network_interface_ids"}},
		{"ec2 describe-internet-gateways", []string{"internet_gateway_id", "vpc_ids"}},
		{"ec2 describe-vpc-endpoints", []string{"vpc_endpoint_id", "vpc_endpoint_type"}},
		{vpcBlock, []string{"internet_gateway_block_mode", "state"}},
		{vpcExclusions, []string{"resource_arn", "internet_gateway_exclusion_mode", "state"}},
	}
)

// verifyRead is one operation with the fields that a verdict rests on.
type verifyRead struct {
	operation string
	needs     []string
}

// VerifyOperations lists what verify reads.
func VerifyOperations() []*catalog.Op {
	return named(verifyReads, func(r verifyRead) []string { return []string{r.operation} })
}

// VerifySubject tells whether verify can judge this ID.
func VerifySubject(id string) bool {
	return catalog.IsID(id) && (strings.HasPrefix(id, "subnet-") || strings.HasPrefix(id, "vpc-"))
}

func verifiable(subjects []string) bool {
	for i, id := range subjects {
		if !VerifySubject(id) || slices.Contains(subjects[:i], id) {
			return false
		}
	}
	return len(subjects) > 0
}

// Verify judges subnets and VPCs of one target from live reads.
func (e *Engine) Verify(ctx context.Context, targets []config.Target, subjects []string) (report.Report, error) {
	if len(targets) != 1 || !verifiable(subjects) {
		return report.Report{}, ErrVerify
	}
	rep, err := e.survey(ctx, "verify", targets, nil, nil, func(ctx context.Context, t config.Target) report.Result {
		if code := e.attest(ctx, t); code != "" {
			return report.Result{Scope: scope(t), Error: problem(code)}
		}
		ops := VerifyOperations()
		rows, sources := e.readAll(ctx, t, ops, allFields)
		return verify(ctx, judge.Ask, *scope(t), ops, rows, sources, saved(rows, sources), subjects)
	})
	rep.Filter = verifyFilter(subjects)
	return rep, err
}

// VerifySnapshot judges them as a saved snapshot shows them, with no call to AWS.
func VerifySnapshot(ctx context.Context, snap *Snapshot, subjects []string) (report.Report, error) {
	if !verifiable(subjects) {
		return report.Report{}, ErrVerify
	}
	ops, rows, sources := snap.verifyRows()
	res := verify(ctx, judge.Ask, snap.Scope, ops, rows, sources, snap.Operations, subjects)
	res.Note = "From a snapshot taken at " + snap.Taken + ". " + res.Note
	return report.Report{Operation: "verify", Freshness: "local", Filter: verifyFilter(subjects), Results: []report.Result{res}}, nil
}

// verifyRows takes from a snapshot what verify would read. A read without a
// field that a verdict needs does not count.
func (s *Snapshot) verifyRows() ([]*catalog.Op, [][]report.Record, []report.Source) {
	ops := VerifyOperations()
	rows, sources := make([][]report.Record, len(ops)), make([]report.Source, len(ops))
	for i, op := range ops {
		sources[i] = report.Source{Operation: op.Name()}
		at := slices.IndexFunc(verifyReads, func(r verifyRead) bool { return r.operation == op.Name() })
		part := s.find(op.Name())
		lacks := func(r report.Record) bool {
			return slices.ContainsFunc(verifyReads[at].needs, func(f string) bool { return !has(r, f) })
		}
		switch {
		case part == nil || slices.ContainsFunc(part.Records, lacks):
			sources[i].Error = problem("not_in_snapshot")
		case part.Error != "":
			sources[i].Error = problem(part.Error)
		default:
			rows[i], sources[i].Observed, sources[i].Truncated = part.Records, len(part.Records), part.Truncated
		}
	}
	return ops, rows, sources
}

func verifyFilter(subjects []string) []string {
	out := []string{"invariant=" + NoInternetGatewayPath}
	for _, id := range subjects {
		out = append(out, "subject="+id)
	}
	return out
}

// Satisfied tells whether a report of verify proves the invariant for every
// subject. Anything short of that is no.
func Satisfied(rep report.Report) bool {
	proven := false
	for _, res := range rep.Results {
		for _, r := range res.Records {
			if r.Get("status") != satisfied {
				return false
			}
			proven = true
		}
	}
	return proven && !rep.Failed()
}

// verifier judges with what was read. It shares the graph with trace and the
// blockade with exposed, but not their defaults: those list what may be open,
// so doubt counts as open there. Here doubt is a verdict of its own.
type verifier struct {
	g       *graph
	account string
	block   *blockade
}

// ruling is what verify found out about one subject.
type ruling struct {
	status      string
	because     []string // code, or code:id
	path        []string // from the internet to the subnet, for a violation
	association string   // explicit, or main when the subnet names no table
	target      any      // of the default route
	evidence    []string // operation, resource and field to read again
}

// verify judges twice: here, and by the same rules written a second time.
func verify(ctx context.Context, ask secondJudge, sc report.Scope, ops []*catalog.Op, rows [][]report.Record, sources []report.Source, parts []snapshotRead, subjects []string) report.Result {
	g := newGraph(ops, rows, sources)
	res := report.Result{Scope: &sc, Note: verifyNote, Records: firstJudge(sc, g, subjects)}
	reconcile(ctx, ask, sc, parts, res.Records)
	// --limit and --bytes cut the end, and what is wrong must not be there.
	slices.SortStableFunc(res.Records, func(a, b report.Record) int {
		return slices.Index(verdicts, a.Get("status").(string)) - slices.Index(verdicts, b.Get("status").(string))
	})
	res.Matched = len(res.Records)
	g.account(&res)
	return res
}

func firstJudge(sc report.Scope, g *graph, subjects []string) []report.Record {
	v := &verifier{g: g, account: sc.Account}
	v.block = newBlockade(sc.Account, g.rows["vpc_access_block"], g.rows["vpc_access_exclusion"], g.complete("vpc_access_block") && g.complete("vpc_access_exclusion"))
	var out []report.Record
	for _, id := range subjects {
		if strings.HasPrefix(id, "vpc-") {
			out = append(out, v.vpc(id))
		} else {
			out = append(out, v.subnet(id).record("subnet", id))
		}
	}
	return out
}

func (d ruling) record(kind, id string, more ...report.Cell) report.Record {
	r := report.Record{{Name: "type", Value: kind}, {Name: "id", Value: id}, {Name: "status", Value: d.status}, {Name: "because", Value: d.because}}
	r = append(r, more...)
	if len(d.path) > 0 {
		r = append(r, report.Cell{Name: "path", Value: d.path})
	}
	if d.association != "" {
		r = append(r, report.Cell{Name: "association", Value: d.association}, report.Cell{Name: "default_route_target", Value: d.target})
	}
	if len(d.evidence) > 0 {
		r = append(r, report.Cell{Name: "evidence", Value: d.evidence})
	}
	return r
}

// vpc holds when it holds for every subnet, and all subnets are known. The
// path and evidence are those of the first subnet that breaks it.
func (v *verifier) vpc(id string) report.Record {
	var out ruling
	var broken, open []string
	count, all := 0, v.g.complete("subnet")
	for _, row := range v.g.rows["subnet"] {
		subnet, _ := row.Get("subnet_id").(string)
		switch vpc, _ := row.Get("vpc_id").(string); {
		case vpc == "":
			all = false // it could be in this VPC
			continue
		case vpc != id:
			continue
		}
		count++
		switch d := v.subnet(subnet); d.status {
		case violated:
			if len(broken) == 0 {
				out = d
			}
			broken = add(broken, subnet)
		case inconclusive:
			open = add(open, subnet)
			if len(broken) == 0 {
				for _, why := range d.because {
					out.because = add(out.because, why)
				}
			}
		}
	}
	switch {
	case len(broken) > 0:
		out.status = violated
	case count == 0 && all:
		out.status, out.because = inconclusive, []string{"no_subnets_observed"}
	case !all:
		out.status, out.because = inconclusive, add(out.because, "subnets_incomplete")
	case len(open) > 0:
		out.status = inconclusive
	default:
		out.status, out.because = satisfied, []string{"every_subnet_satisfied"}
	}
	return out.record("vpc", id, report.Cell{Name: "subnets", Value: count},
		report.Cell{Name: "violated", Value: append([]string{}, broken...)}, report.Cell{Name: "inconclusive", Value: append([]string{}, open...)})
}

func (v *verifier) subnet(id string) ruling {
	row := v.g.row(node{"subnet", id})
	if row == nil {
		if v.g.complete("subnet") {
			return ruling{status: inconclusive, because: []string{"not_found"}}
		}
		return ruling{status: inconclusive, because: []string{"subnets_incomplete"}}
	}
	// The owner of a shared subnet has its routes and its settings.
	if row.Get("owner_id") != v.account {
		return ruling{status: inconclusive, because: []string{"owned_by_another_account"}}
	}
	table, association := v.table(row)
	if table == nil {
		return ruling{status: inconclusive, because: []string{"route_table_not_visible"}}
	}
	return v.routes(row, table, association)
}

// table finds the route table of a subnet. That a subnet uses the main table
// follows only from seeing every table of the VPC and what each is linked to.
func (v *verifier) table(subnet report.Record) (report.Record, string) {
	id, _ := subnet.Get("subnet_id").(string)
	var found []report.Record
	association := "explicit"
	for _, ed := range v.g.in[node{"subnet", id}] {
		if ed.from.kind == "route_table" {
			found = append(found, v.g.row(ed.from))
			if ed.via == "main" {
				association = "main"
			}
		}
	}
	// Two VPCs that are not known are not the same VPC.
	if len(found) != 1 || found[0] == nil || subnet.Get("vpc_id") == nil || found[0].Get("vpc_id") != subnet.Get("vpc_id") {
		return nil, ""
	}
	if association == "main" {
		mains := 0
		for _, row := range v.g.rows["route_table"] {
			switch vpc := row.Get("vpc_id"); {
			case vpc != nil && vpc != subnet.Get("vpc_id"):
			case vpc == nil || row.Get("main") == nil:
				return nil, ""
			case row.Get("main") == true:
				mains++
			}
		}
		if mains != 1 {
			return nil, ""
		}
	}
	return found[0], association
}

// routes judges a subnet by its route table.
func (v *verifier) routes(subnet, table report.Record, association string) ruling {
	id, tableID := subnet.Get("subnet_id").(string), table.Get("route_table_id").(string)
	vpc, _ := subnet.Get("vpc_id").(string)
	out := ruling{association: association, target: table.Get("default_route_target")}
	link := "ec2 describe-route-tables " + tableID + " subnet_ids has " + id
	if association == "main" {
		link = "ec2 describe-route-tables " + tableID + " main=true, and no table of " + vpc + " names " + id
	}
	out.evidence = []string{link}

	var doubt, closed []string
	for _, gateway := range texts(table.Get("internet_gateway_ids")) {
		out.evidence = append(out.evidence, "ec2 describe-route-tables "+tableID+" internet_gateway_ids has "+gateway)
		row := v.g.row(node{"internet_gateway", gateway})
		if row == nil {
			doubt = add(doubt, "gateway_not_visible:"+gateway)
			continue
		}
		if !slices.Contains(texts(row.Get("vpc_ids")), vpc) {
			closed = add(closed, "gateway_not_attached:"+gateway)
			out.evidence = append(out.evidence, "ec2 describe-internet-gateways "+gateway+" vpc_ids lacks "+vpc)
			continue
		}
		out.evidence = append(out.evidence, "ec2 describe-internet-gateways "+gateway+" vpc_ids has "+vpc)
		switch v.block.at(subnet) {
		case gateOpen:
			out.evidence = append(out.evidence, vpcBlock+" internet_gateway_block_mode="+v.block.mode)
			if v.block.mode != "off" {
				out.evidence = append(out.evidence, vpcExclusions+" allow-bidirectional for "+id+" or "+vpc)
			}
			out.status, out.because = violated, []string{"route_to_internet_gateway"}
			out.path = []string{"internet", gateway, tableID, id}
			return out
		case gateUnknown:
			doubt = add(doubt, "vpc_block_not_known")
		default:
			closed = add(closed, "vpc_block:"+v.block.mode)
			out.evidence = append(out.evidence, vpcBlock+" internet_gateway_block_mode="+v.block.mode)
		}
	}
	// A firewall endpoint or an appliance can pass on what a gateway sends it.
	for _, endpoint := range texts(table.Get("vpc_endpoint_ids")) {
		switch kind, _ := v.g.row(node{"vpc_endpoint", endpoint}).Get("vpc_endpoint_type").(string); kind {
		case "Gateway": // only to S3 or DynamoDB
		case "":
			doubt = add(doubt, "endpoint_not_visible:"+endpoint)
		default:
			doubt = add(doubt, "route_to_endpoint:"+endpoint)
		}
	}
	for _, face := range texts(table.Get("network_interface_ids")) {
		doubt = add(doubt, "route_to_interface:"+face)
	}
	switch {
	case len(doubt) > 0:
		out.status, out.because = inconclusive, doubt
	case len(closed) > 0:
		out.status, out.because = satisfied, closed
	default:
		out.status, out.because = satisfied, []string{"no_gateway_route"}
		out.evidence = append(out.evidence, "ec2 describe-route-tables "+tableID+" internet_gateway_ids is empty")
	}
	return out
}
