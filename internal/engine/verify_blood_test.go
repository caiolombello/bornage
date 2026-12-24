package engine

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/caiolombello/bornage/internal/report"
)

// upset changes some facts of a world at random, into what AWS may answer, what
// it should not, and what a snapshot may lack. Nobody knows the right verdict
// from how it was made. That is what the second judge is for.
func (w world) upset(r *rand.Rand) []map[string]any {
	flip := func(percent int) bool { return r.IntN(100) < percent }
	row := func(op string) map[string]any {
		if len(w.rows[op]) == 0 {
			return map[string]any{} // a change to it is lost
		}
		return w.rows[op][r.IntN(len(w.rows[op]))]
	}
	drop := func(op string) {
		if n := len(w.rows[op]); n > 0 {
			w.rows[op] = slices.Delete(w.rows[op], r.IntN(n), n)
		}
	}
	const subnets, tables, gateways, endpoints = "ec2 describe-subnets", "ec2 describe-route-tables", "ec2 describe-internet-gateways", "ec2 describe-vpc-endpoints"
	vpcs := []any{nil, "vpc-00000001", "vpc-00000002"}
	states := []any{nil, "default-state", "update-complete", "update-in-progress", "create-complete", "create-in-progress", "create-failed", "delete-in-progress", "delete-complete", "disable-complete"}
	allows := []any{nil, "allow-bidirectional", "allow-egress"}
	any1 := func(list []any) any { return list[r.IntN(len(list))] }
	changes := []func(){
		func() { row(subnets)["vpc_id"] = any1(vpcs) },
		func() { row(subnets)["owner_id"] = any1([]any{nil, "222222222222"}) },
		func() { drop(subnets) },
		func() { row(tables)["vpc_id"] = any1(vpcs) },
		func() { row(tables)["main"] = any1([]any{nil, true, false}) },
		func() { drop(tables) },
		func() {
			if at, id := row(tables), row(subnets)["subnet_id"]; id != nil && len(at) > 0 && !slices.Contains(at["subnet_ids"].([]string), id.(string)) {
				at["subnet_ids"] = append(at["subnet_ids"].([]string), id.(string))
			}
		},
		func() {
			if at := row(tables); len(at) > 0 {
				at["internet_gateway_ids"] = []string{"igw-00000001", "igw-00000002"}
			}
		},
		func() { row(gateways)["vpc_ids"] = []string{"vpc-00000001"} },
		func() { drop(gateways) },
		func() { row(endpoints)["vpc_endpoint_type"] = any1([]any{nil, "Interface", "Gateway"}) },
		func() { drop(endpoints) },
		func() { row(vpcBlock)["state"] = any1(states) },
		func() {
			row(vpcBlock)["internet_gateway_block_mode"] = any1([]any{nil, "off", "block-ingress", "block-bidirectional", "something-new"})
		},
		func() { drop(vpcBlock) },
		func() { w.rows[vpcBlock] = append(w.rows[vpcBlock], w.rows[vpcBlock]...) },
		func() { row(vpcExclusions)["state"] = any1(states) },
		func() { row(vpcExclusions)["resource_arn"] = nil },
		func() {
			name := any1([]any{"vpc/vpc-00000001", "subnet/subnet-00000001", "subnet/subnet-00000002"}).(string)
			w.rows[vpcExclusions] = append(w.rows[vpcExclusions], map[string]any{"exclusion_id": fmt.Sprintf("vpcbpa-exclude-%d", r.IntN(1e6)),
				"resource_arn": "arn:aws:ec2:us-east-1:111111111111:" + name, "internet_gateway_exclusion_mode": any1(allows), "state": any1(states)})
		},
	}
	for range r.IntN(5) {
		changes[r.IntN(len(changes))]()
	}
	var ops []map[string]any
	for _, read := range verifyReads {
		rows := append([]map[string]any{}, w.rows[read.operation]...)
		part := map[string]any{"operation": read.operation, "truncated": flip(4), "error": "", "records": rows}
		switch {
		case flip(3):
			continue
		case flip(3):
			part["error"], part["records"] = "access_denied", []any{}
		case flip(3):
			field := read.needs[1+r.IntN(len(read.needs)-1)]
			for i := range rows {
				rows[i] = maps.Clone(rows[i])
				delete(rows[i], field)
			}
		}
		ops = append(ops, part)
	}
	return ops
}

// ruled writes a verdict the way the second judge does.
func ruled(r report.Record) string {
	list := func(field string) string {
		values, _ := r.Get(field).([]string)
		return strings.Join(values, ",")
	}
	association, _ := r.Get("association").(string)
	return fmt.Sprintf("%s %s because=%s path=%s association=%s", r.Get("id"), r.Get("status"), list("because"), list("path"), association)
}

// The same rules, written a second time in another language and without this
// code. BORNAGE_JUDGE names that program; scripts/blood_check.sh builds it.
func TestVerifyAgainstBlood(t *testing.T) {
	judge := os.Getenv("BORNAGE_JUDGE")
	if judge == "" {
		t.Skip("BORNAGE_JUDGE is not set")
	}
	r := rand.New(rand.NewPCG(3, 4))
	var tasks strings.Builder
	var want, input []string
	reasons := map[string]int{}
	for range 20000 {
		w := makeWorld(r)
		subjects := append(slices.Sorted(maps.Keys(w.truth)), "subnet-000000ff", "vpc-000000ff")
		records, data := judgeSnapshot(t, w.upset(r), subjects)
		for _, record := range records {
			want, input = append(want, ruled(record)), append(input, data)
			for _, why := range record.Get("because").([]string) {
				code, _, _ := strings.Cut(why, ":")
				reasons[record.Get("status").(string)+" "+code]++
			}
		}
		ids := make([]string, len(records)) // in the order of the report
		for i, record := range records {
			ids[i] = fmt.Sprintf("%q", record.Get("id"))
		}
		fmt.Fprintf(&tasks, `{"subjects":[%s],"snapshot":%s}`+"\n", strings.Join(ids, ","), data)
	}
	file := filepath.Join(t.TempDir(), "tasks")
	if err := os.WriteFile(file, []byte(tasks.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), judge, file)
	cmd.Env = []string{} // it needs nothing
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != len(want) {
		t.Fatalf("%d verdicts, want %d", len(got), len(want))
	}
	differ := 0
	for i := range want {
		if got[i] != want[i] {
			if differ++; differ <= 5 {
				t.Errorf("Blood: %s\n   Go: %s\n%s", got[i], want[i], input[i])
			}
		}
	}
	t.Logf("%d verdicts, %d differ: %v", len(want), differ, reasons)
	for _, reason := range []string{
		"violated route_to_internet_gateway", "satisfied no_gateway_route", "satisfied gateway_not_attached", "satisfied vpc_block", "satisfied every_subnet_satisfied",
		"inconclusive not_found", "inconclusive subnets_incomplete", "inconclusive no_subnets_observed", "inconclusive owned_by_another_account", "inconclusive route_table_not_visible",
		"inconclusive gateway_not_visible", "inconclusive vpc_block_not_known", "inconclusive endpoint_not_visible", "inconclusive route_to_endpoint", "inconclusive route_to_interface",
	} {
		if reasons[reason] < 100 {
			t.Errorf("only %d verdicts are %s", reasons[reason], reason)
		}
	}
}
