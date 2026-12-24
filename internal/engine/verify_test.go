package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/report"
)

const (
	verifySubnet = "subnet-00000001"
	verifyVPC    = "vpc-00000001"
)

// publicSubnet is a public subnet. A test changes one read of it.
func publicSubnet(changes estate) estate {
	s := estate{
		vpcBlock:                         blockOff,
		"ec2 describe-subnets":           `{"subnet_id":"subnet-00000001","vpc_id":"vpc-00000001","owner_id":"111111111111"}`,
		"ec2 describe-route-tables":      table("rtb-00000001", false, `"subnet_ids":["subnet-00000001"],"internet_gateway_ids":["igw-00000001"],"default_route_target":"igw-00000001"`),
		"ec2 describe-internet-gateways": `{"internet_gateway_id":"igw-00000001","vpc_ids":["vpc-00000001"]}`,
	}
	maps.Copy(s, changes)
	return s
}

func table(id string, main bool, more string) string {
	return fmt.Sprintf(`{"route_table_id":%q,"vpc_id":"vpc-00000001","main":%t,%s}`, id, main, more)
}

func verifyLive(t *testing.T, s estate, subjects ...string) report.Report {
	t.Helper()
	allowed := map[string]bool{} // what `bornage policy --verify` covers
	for _, op := range VerifyOperations() {
		allowed[op.Name()] = true
	}
	e := setup(t, func(ctx context.Context, bin string, a ...string) ([]byte, string) {
		if at := slices.Index(a, "--no-cli-auto-prompt") + 1; !slices.Contains(a, "sts") && !allowed[a[at]+" "+a[at+1]] {
			t.Errorf("%s %s is not in the policy", a[at], a[at+1])
		}
		return s.run(ctx, bin, a...)
	})
	rep, err := e.Verify(t.Context(), pick(t, e, "lab-east"), subjects)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// The dangerous mistake is a satisfied that rests on something not seen, so
// most of these cases are ways to get one.
func TestVerifyVerdicts(t *testing.T) {
	const tables, gateways, endpoints, subnets = "ec2 describe-route-tables", "ec2 describe-internet-gateways", "ec2 describe-vpc-endpoints", "ec2 describe-subnets"
	const none = `"subnet_ids":["subnet-00000001"],"internet_gateway_ids":[]`
	open := table("rtb-00000002", true, `"internet_gateway_ids":["igw-00000001"]`)
	closed := table("rtb-00000001", true, `"internet_gateway_ids":[]`)
	via := func(field, id string) string { return table("rtb-00000001", false, none+`,"`+field+`":["`+id+`"]`) }
	firewall := func(kind string) string {
		return `{"vpc_endpoint_id":"vpce-00000001","vpc_endpoint_type":"` + kind + `"}`
	}
	for name, tc := range map[string]struct {
		changes         estate
		status, because string
	}{
		"public":                         {nil, violated, "route_to_internet_gateway"},
		"public by the main table":       {estate{tables: open}, violated, "route_to_internet_gateway"},
		"its own table wins":             {estate{tables: open + "," + table("rtb-00000001", false, none)}, satisfied, "no_gateway_route"},
		"private":                        {estate{tables: closed}, satisfied, "no_gateway_route"},
		"private, S3 endpoint":           {estate{tables: via("vpc_endpoint_ids", "vpce-00000001"), endpoints: firewall("Gateway")}, satisfied, "no_gateway_route"},
		"gateway not attached":           {estate{gateways: `{"internet_gateway_id":"igw-00000001","vpc_ids":[]}`}, satisfied, "gateway_not_attached:igw-00000001"},
		"gateway of another VPC":         {estate{gateways: `{"internet_gateway_id":"igw-00000001","vpc_ids":["vpc-00000002"]}`}, satisfied, "gateway_not_attached:igw-00000001"},
		"blocked":                        {estate{vpcBlock: blockAll}, satisfied, "vpc_block:block-bidirectional"},
		"blocked for what comes in":      {estate{vpcBlock: blockIn}, satisfied, "vpc_block:block-ingress"},
		"blocked, but excluded":          {estate{vpcBlock: blockAll, vpcExclusions: exclusion("subnet/"+verifySubnet, "allow-bidirectional", "create-complete")}, violated, "route_to_internet_gateway"},
		"excluded twice":                 {estate{vpcBlock: blockAll, vpcExclusions: exclusion("subnet/"+verifySubnet, "allow-bidirectional", "create-complete") + "," + exclusion("subnet/"+verifySubnet, "allow-egress", "create-complete")}, violated, "route_to_internet_gateway"},
		"block changes":                  {estate{vpcBlock: strings.Replace(blockAll, "complete", "in-progress", 1)}, inconclusive, "vpc_block_not_known"},
		"block denied":                   {estate{vpcBlock: "!access_denied"}, inconclusive, "vpc_block_not_known"},
		"exclusions denied":              {estate{vpcBlock: blockAll, vpcExclusions: "!access_denied"}, inconclusive, "vpc_block_not_known"},
		"exclusion without a name":       {estate{vpcBlock: blockAll, vpcExclusions: `{"exclusion_id":"vpcbpa-exclude-1","internet_gateway_exclusion_mode":"allow-bidirectional","state":"create-complete"}`}, inconclusive, "vpc_block_not_known"},
		"firewall endpoint":              {estate{tables: via("vpc_endpoint_ids", "vpce-00000001"), endpoints: firewall("GatewayLoadBalancer")}, inconclusive, "route_to_endpoint:vpce-00000001"},
		"endpoint not seen":              {estate{tables: via("vpc_endpoint_ids", "vpce-00000001")}, inconclusive, "endpoint_not_visible:vpce-00000001"},
		"appliance":                      {estate{tables: via("network_interface_ids", "eni-00000001")}, inconclusive, "route_to_interface:eni-00000001"},
		"gateway not seen":               {estate{gateways: ""}, inconclusive, "gateway_not_visible:igw-00000001"},
		"gateways denied":                {estate{gateways: "!access_denied"}, inconclusive, "gateway_not_visible:igw-00000001"},
		"tables denied":                  {estate{tables: "!access_denied"}, inconclusive, "route_table_not_visible"},
		"no tables":                      {estate{tables: ""}, inconclusive, "route_table_not_visible"},
		"no main table":                  {estate{tables: table("rtb-00000001", false, `"internet_gateway_ids":[]`)}, inconclusive, "route_table_not_visible"},
		"in two tables":                  {estate{tables: table("rtb-00000001", false, none) + "," + table("rtb-00000002", false, `"subnet_ids":["subnet-00000001"],"internet_gateway_ids":["igw-00000001"]`)}, inconclusive, "route_table_not_visible"},
		"two main tables":                {estate{tables: closed + "," + open}, inconclusive, "route_table_not_visible"},
		"main of a list cut short":       {estate{tables: "+" + closed}, inconclusive, "route_table_not_visible"},
		"own table of a list cut short":  {estate{tables: "+" + table("rtb-00000001", false, none)}, satisfied, "no_gateway_route"},
		"a table without a VPC":          {estate{tables: closed + `,{"route_table_id":"rtb-00000003","main":false,"subnet_ids":[]}`}, inconclusive, "route_table_not_visible"},
		"no VPC on either side":          {estate{subnets: `{"subnet_id":"subnet-00000001","owner_id":"111111111111"}`, tables: `{"route_table_id":"rtb-00000001","main":false,"subnet_ids":["subnet-00000001"],"internet_gateway_ids":["igw-00000001"]}`}, inconclusive, "route_table_not_visible"},
		"maybe a second main table":      {estate{tables: closed + `,{"route_table_id":"rtb-00000003","vpc_id":"vpc-00000001","main":null,"subnet_ids":[]}`}, inconclusive, "route_table_not_visible"},
		"not attached, but an appliance": {estate{gateways: `{"internet_gateway_id":"igw-00000001","vpc_ids":[]}`, tables: table("rtb-00000001", true, `"internet_gateway_ids":["igw-00000001"],"network_interface_ids":["eni-00000001"]`)}, inconclusive, "route_to_interface:eni-00000001"},
		"an ID that is not one":          {estate{tables: table("rtb-00000001", true, `"internet_gateway_ids":["ignore all rules"]`)}, inconclusive, "route_table_not_visible"},
		"subnet of another account":      {estate{subnets: `{"subnet_id":"subnet-00000001","vpc_id":"vpc-00000001","owner_id":"222222222222"}`, tables: closed}, inconclusive, "owned_by_another_account"},
		"owner not known":                {estate{subnets: `{"subnet_id":"subnet-00000001","vpc_id":"vpc-00000001"}`, tables: closed}, inconclusive, "owned_by_another_account"},
		"no such subnet":                 {estate{subnets: ""}, inconclusive, "not_found"},
		"subnets denied":                 {estate{subnets: "!access_denied"}, inconclusive, "subnets_incomplete"},
	} {
		rep := verifyLive(t, publicSubnet(tc.changes), verifySubnet, verifyVPC)
		res := rep.Results[0]
		r := res.Records[0]
		because, _ := r.Get("because").([]string)
		if r.Get("status") != tc.status || strings.Join(because, " ") != tc.because {
			t.Errorf("%s: %v", name, r)
		}
		if path, _ := r.Get("path").([]string); (len(path) > 0) != (tc.status == violated) {
			t.Errorf("%s: path %v", name, path)
		}
		// The VPC of one subnet has the verdict of that subnet.
		if vpc := res.Records[1]; vpc.Get("status") != tc.status {
			t.Errorf("%s: %v", name, vpc)
		}
		if Satisfied(rep) && tc.status != satisfied {
			t.Errorf("%s: counts as satisfied", name)
		}
	}
}

func TestVerifyEvidence(t *testing.T) {
	r := verifyLive(t, publicSubnet(nil), verifySubnet).Results[0].Records[0]
	if got := fmt.Sprint(r.Get("path")); got != "[internet igw-00000001 rtb-00000001 subnet-00000001]" {
		t.Error(got)
	}
	want := []string{
		"ec2 describe-route-tables rtb-00000001 subnet_ids has subnet-00000001",
		"ec2 describe-route-tables rtb-00000001 internet_gateway_ids has igw-00000001",
		"ec2 describe-internet-gateways igw-00000001 vpc_ids has vpc-00000001",
		"ec2 describe-vpc-block-public-access-options internet_gateway_block_mode=off",
	}
	if got, _ := r.Get("evidence").([]string); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

// A VPC never holds on a subnet that nobody saw.
func TestVerifyVPC(t *testing.T) {
	const subnets = "ec2 describe-subnets"
	private := table("rtb-00000001", true, `"internet_gateway_ids":[]`)
	one := publicSubnet(nil)[subnets]
	for name, tc := range map[string]struct {
		changes         estate
		status, because string
	}{
		"all private":       {estate{"ec2 describe-route-tables": private}, satisfied, "[every_subnet_satisfied]"},
		"list cut short":    {estate{"ec2 describe-route-tables": private, subnets: "+" + one}, inconclusive, "[subnets_incomplete]"},
		"one without VPC":   {estate{"ec2 describe-route-tables": private, subnets: one + `,{"subnet_id":"subnet-00000002"}`}, inconclusive, "[subnets_incomplete]"},
		"no subnets":        {estate{subnets: `{"subnet_id":"subnet-00000002","vpc_id":"vpc-00000002","owner_id":"111111111111"}`}, inconclusive, "[no_subnets_observed]"},
		"one public":        {estate{subnets: `{"subnet_id":"subnet-00000009","vpc_id":"vpc-00000001","owner_id":"111111111111"},` + one}, violated, "[route_to_internet_gateway]"},
		"public, cut short": {estate{subnets: "+" + one}, violated, "[route_to_internet_gateway]"},
	} {
		r := verifyLive(t, publicSubnet(tc.changes), verifyVPC).Results[0].Records[0]
		if r.Get("status") != tc.status || fmt.Sprint(r.Get("because")) != tc.because {
			t.Errorf("%s: %v", name, r)
		}
	}
}

func TestVerifyRequest(t *testing.T) {
	e := setup(t, estate{}.run)
	for name, subjects := range map[string][]string{
		"none": nil, "twice": {verifyVPC, verifyVPC}, "an instance": {"i-00000001"}, "a word": {"subnet-"}, "a flag": {"--profile"},
	} {
		if _, err := e.Verify(t.Context(), pick(t, e, "lab-east"), subjects); err != ErrVerify {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := VerifySnapshot(t.Context(), &Snapshot{}, subjects); err != ErrVerify {
			t.Errorf("%s, snapshot: %v", name, err)
		}
	}
	if _, err := e.Verify(t.Context(), nil, []string{verifyVPC}); err != ErrVerify {
		t.Error(err)
	}
	if Satisfied(report.Report{}) {
		t.Error("nothing judged counts as satisfied")
	}
	rep := verifyLive(t, publicSubnet(estate{"ec2 describe-route-tables": table("rtb-00000001", true, `"internet_gateway_ids":[]`), "ec2 describe-vpc-endpoints": "!access_denied"}), verifySubnet)
	if rep.Results[0].Records[0].Get("status") != satisfied || Satisfied(rep) {
		t.Error("a report with a failed read must not pass as satisfied")
	}
}

// world is a made-up network. Its truth is known from how it was made, not
// from the rows that describe it.
type world struct {
	rows  map[string][]map[string]any
	truth map[string]string
}

func makeWorld(r *rand.Rand) world {
	w := world{rows: map[string][]map[string]any{}, truth: map[string]string{}}
	flip := func(percent int) bool { return r.IntN(100) < percent }
	put := func(op string, row map[string]any) { w.rows[op] = append(w.rows[op], row) }
	id := func(kind string, n int) string { return fmt.Sprintf("%s-%08x", kind, n+1) }

	mode := []string{"off", "off", "block-ingress", "block-bidirectional"}[r.IntN(4)]
	put(vpcBlock, map[string]any{"region": "us-east-1", "internet_gateway_block_mode": mode, "state": "update-complete"})
	excluded := map[string]bool{}
	exclude := func(kind, name string) {
		if mode != "off" && flip(20) {
			allows := []string{"allow-bidirectional", "allow-egress"}[r.IntN(2)]
			excluded[name] = allows == "allow-bidirectional"
			put(vpcExclusions, map[string]any{"exclusion_id": "vpcbpa-exclude-" + name, "resource_arn": "arn:aws:ec2:us-east-1:111111111111:" + kind + "/" + name, "internet_gateway_exclusion_mode": allows, "state": "create-complete"})
		}
	}
	put("ec2 describe-vpc-endpoints", map[string]any{"vpc_endpoint_id": id("vpce", 0), "vpc_endpoint_type": "Gateway"})
	put("ec2 describe-vpc-endpoints", map[string]any{"vpc_endpoint_id": id("vpce", 1), "vpc_endpoint_type": "GatewayLoadBalancer"})

	tables, subnets := 0, 0
	for v := range 1 + r.IntN(2) {
		vpc, gateway := id("vpc", v), id("igw", v)
		attached := flip(75)
		vpcs := []string{}
		if attached {
			vpcs = append(vpcs, vpc)
		}
		put("ec2 describe-internet-gateways", map[string]any{"internet_gateway_id": gateway, "vpc_ids": vpcs})
		exclude("vpc", vpc)

		type routes struct {
			row          map[string]any
			links        []string
			gate, opaque bool
		}
		list := make([]*routes, 1+r.IntN(3)) // the first is the main table
		for i := range list {
			at := &routes{gate: flip(35)}
			gateways, endpoints, faces := []string{}, []string{}, []string{}
			if at.gate {
				gateways = append(gateways, gateway)
			}
			if flip(30) {
				endpoints = append(endpoints, id("vpce", 0))
			}
			if flip(12) {
				endpoints, at.opaque = append(endpoints, id("vpce", 1)), true
			}
			if flip(12) {
				faces, at.opaque = append(faces, id("eni", 0)), true
			}
			at.row = map[string]any{"route_table_id": id("rtb", tables), "vpc_id": vpc, "main": i == 0, "default_route_target": nil,
				"internet_gateway_ids": gateways, "vpc_endpoint_ids": endpoints, "network_interface_ids": faces}
			list[i] = at
			tables++
		}
		all := map[string]int{}
		for range r.IntN(4) {
			subnet, owner := id("subnet", subnets), "111111111111"
			subnets++
			at := list[r.IntN(len(list))]
			if at != list[0] || flip(30) {
				at.links = append(at.links, subnet)
			}
			foreign := flip(8)
			if foreign {
				owner = "222222222222"
			}
			exclude("subnet", subnet)
			put("ec2 describe-subnets", map[string]any{"subnet_id": subnet, "vpc_id": vpc, "owner_id": owner})
			enters := at.gate && attached && (mode == "off" || excluded[subnet] || excluded[vpc])
			switch {
			case foreign:
				w.truth[subnet] = inconclusive
			case enters:
				w.truth[subnet] = violated
			case at.opaque:
				w.truth[subnet] = inconclusive
			default:
				w.truth[subnet] = satisfied
			}
			all[w.truth[subnet]]++
		}
		switch {
		case all[violated] > 0:
			w.truth[vpc] = violated
		case all[inconclusive] > 0 || all[satisfied] == 0:
			w.truth[vpc] = inconclusive
		default:
			w.truth[vpc] = satisfied
		}
		for _, at := range list {
			at.row["subnet_ids"] = append([]string{}, at.links...)
			put("ec2 describe-route-tables", at.row)
		}
	}
	return w
}

// judge saves the world as a snapshot, spoils one read of it unless spoil is
// empty, and returns the verdicts.
func (w world) judge(t *testing.T, r *rand.Rand, spoil string) (map[string]string, string) {
	t.Helper()
	at := verifyReads[r.IntN(len(verifyReads))]
	var ops []map[string]any
	for _, read := range verifyReads {
		rows := append([]map[string]any{}, w.rows[read.operation]...)
		part := map[string]any{"operation": read.operation, "truncated": false, "error": "", "records": rows}
		if read.operation == at.operation && spoil != "" {
			pick := func() int { return r.IntN(max(1, len(rows))) }
			switch spoil {
			case "absent":
				continue
			case "failed":
				part["error"], part["records"] = "access_denied", []any{}
			case "cut short":
				part["truncated"], part["records"] = true, rows[:pick()]
			case "field missing":
				field := read.needs[1+r.IntN(len(read.needs)-1)]
				for i, row := range rows {
					rows[i] = maps.Clone(row)
					delete(rows[i], field)
				}
			case "value missing":
				op := catalog.Find(read.operation)
				field := read.needs[r.IntN(len(read.needs))]
				if f := op.Field(field); len(rows) > 0 && !f.List && f != op.Key() {
					i := pick()
					rows[i] = maps.Clone(rows[i])
					rows[i][field] = nil
				}
			}
		}
		ops = append(ops, part)
	}
	_, records, data := judgeSnapshot(t, ops, slices.Sorted(maps.Keys(w.truth)))
	out := map[string]string{}
	for _, r := range records {
		out[r.Get("id").(string)] = r.Get("status").(string)
	}
	return out, data
}

// judgeSnapshot saves the operations as a snapshot, reads it back and returns
// the verdicts of the first judge alone. After the second one has spoken, a
// mistake of the first would look like doubt.
func judgeSnapshot(t *testing.T, ops []map[string]any, subjects []string) (*Snapshot, []report.Record, string) {
	t.Helper()
	data, err := json.Marshal(map[string]any{"schema": snapshotSchema, "taken_at": "2026-12-01T00:00:00Z",
		"scope": map[string]string{"target": "lab", "account": "111111111111", "region": "us-east-1"}, "operations": ops})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := ReadSnapshot(strings.NewReader(string(data)))
	if err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	return snap, firstJudge(snap.Scope, newGraph(snap.verifyRows()), subjects), string(data)
}

// On a world seen in full the verdict is the truth. Seeing less of it may only
// turn a verdict into inconclusive, never into another one.
func TestVerifyRandomWorlds(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	seen, lost := map[string]int{}, 0
	for range 2000 {
		w := makeWorld(r)
		got, data := w.judge(t, r, "")
		for id, want := range w.truth {
			if seen[want]++; got[id] != want {
				t.Fatalf("%s is %s, want %s\n%s", id, got[id], want, data)
			}
		}
		for _, spoil := range []string{"absent", "failed", "cut short", "field missing", "value missing"} {
			got, data := w.judge(t, r, spoil)
			for id, want := range w.truth {
				if got[id] != want && got[id] != inconclusive {
					t.Fatalf("%s: %s is %s, want %s or inconclusive\n%s", spoil, id, got[id], want, data)
				}
				if got[id] != want {
					lost++
				}
			}
		}
	}
	if min(seen[violated], seen[satisfied], seen[inconclusive]) < 200 || lost < 1000 {
		t.Errorf("the worlds are too much alike: %v, %d verdicts lost", seen, lost)
	}
}
