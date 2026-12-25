package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/caiolombello/bornage/internal/judge"
	"github.com/caiolombello/bornage/internal/report"
)

// With the other judge wrong, silent or confused, no verdict stands. And
// nothing it says makes one.
func TestVerifyJudgesDiffer(t *testing.T) {
	const tables = "ec2 describe-route-tables"
	estates := map[string]estate{
		violated:     publicSubnet(nil),
		satisfied:    publicSubnet(estate{tables: table("rtb-00000001", true, `"internet_gateway_ids":[]`)}),
		inconclusive: publicSubnet(estate{tables: "!access_denied"}),
	}
	edit := func(change func(string) string) secondJudge {
		return func(ctx context.Context, task []byte) (string, error) {
			answer, err := judge.Ask(ctx, task)
			return change(answer), err
		}
	}
	first := func(line string) func(string) string { // replaces the first line
		return func(answer string) string {
			_, rest, _ := strings.Cut(answer, "\n")
			return line + "\n" + rest
		}
	}
	const failed = "judge_failed"
	for name, tc := range map[string]struct {
		ask secondJudge
		// what becomes of a subnet that is violated, satisfied, inconclusive
		violated, satisfied, inconclusive string
	}{
		"agrees": {judge.Ask, "", "", ""},
		"violated": {edit(first(verifySubnet + " violated because=route_to_internet_gateway path=internet,igw-00000001,rtb-00000009," + verifySubnet + " association=main")),
			"judges_disagree:violated/violated", "judges_disagree:satisfied/violated", "judges_disagree:inconclusive/violated"},
		"satisfied": {edit(first(verifySubnet + " satisfied because=no_gateway_route path= association=explicit")),
			"judges_disagree:violated/satisfied", "judges_disagree:satisfied/satisfied", "judges_disagree:inconclusive/satisfied"},
		"inconclusive": {edit(first(verifySubnet + " inconclusive because=not_found path= association=")),
			"judges_disagree:violated/inconclusive", "judges_disagree:satisfied/inconclusive", "judges_disagree:inconclusive/inconclusive"},
		"error": {func(context.Context, []byte) (string, error) { return "", judge.ErrJudge }, failed, failed, "route_table_not_visible " + failed},
		"error and text": {func(ctx context.Context, task []byte) (string, error) {
			a, _ := judge.Ask(ctx, task)
			return a, errors.New("x")
		}, failed, failed, "route_table_not_visible " + failed},
		"nothing":        {edit(func(string) string { return "" }), failed, failed, "route_table_not_visible " + failed},
		"a line short":   {edit(func(s string) string { return s[:strings.Index(s, "\n")+1] }), failed, failed, "route_table_not_visible " + failed},
		"a line more":    {edit(func(s string) string { return s + s }), failed, failed, "route_table_not_visible " + failed},
		"other subject":  {edit(first("subnet-00000002 satisfied because=no_gateway_route path= association=main")), failed, failed, "route_table_not_visible " + failed},
		"other verdict":  {edit(first(verifySubnet + " probably because= path= association=")), failed, failed, "route_table_not_visible " + failed},
		"only a verdict": {edit(first(verifySubnet + " satisfied")), failed, failed, "route_table_not_visible " + failed},
	} {
		for status, want := range map[string]string{violated: tc.violated, satisfied: tc.satisfied, inconclusive: tc.inconclusive} {
			rep := verifyWith(t, tc.ask, estates[status])
			r := rep.Results[0].Records[0]
			for _, each := range rep.Results[0].Records {
				if each.Get("id") == verifySubnet {
					r = each
				}
			}
			why := strings.Join(r.Get("because").([]string), " ")
			if name == "agrees" {
				if r.Get("status") != status || Satisfied(rep) != (status == satisfied) {
					t.Errorf("%s, %s: %v", name, status, r)
				}
				continue
			}
			if r.Get("status") != inconclusive || why != want || Satisfied(rep) {
				t.Errorf("%s, %s: %v", name, status, r)
			}
			if has(r, "path") || (status == violated && !has(r, "evidence")) {
				t.Errorf("%s, %s: path or evidence: %v", name, status, r)
			}
		}
	}
}

// The verdict on a VPC names no subnets when it does not stand.
func TestVerifyDoubtedVPC(t *testing.T) {
	silent := func(context.Context, []byte) (string, error) { return "", judge.ErrJudge }
	for _, r := range verifyWith(t, silent, publicSubnet(nil)).Results[0].Records {
		if r.Get("type") == "vpc" && (has(r, "violated") || has(r, "inconclusive") || has(r, "path") || r.Get("subnets") != 1) {
			t.Error(r)
		}
	}
}

// A judge that is told to stop gives no verdict.
func TestVerifyCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	snap := estateSnapshot(t, publicSubnet(nil))
	rep, err := VerifySnapshot(ctx, snap, []string{verifySubnet})
	if err != nil {
		t.Fatal(err)
	}
	if r := rep.Results[0].Records[0]; fmt.Sprintf("%v %v", r.Get("status"), r.Get("because")) != "inconclusive [judge_failed]" {
		t.Error(r)
	}
}

// The second judge reads the answers themselves, and no more of them than a
// verdict needs.
func TestJudgeTask(t *testing.T) {
	snap := estateSnapshot(t, publicSubnet(nil))
	at := snap.find("ec2 describe-subnets")
	at.Records = []report.Record{{{Name: "subnet_id", Value: verifySubnet}, {Name: "name", Value: "secret"}, {Name: "vpc_id", Value: nil}}}
	snap.Operations = []snapshotRead{{Operation: "s3api list-buckets"}, *at}
	task, err := judgeTask(snap.Scope, snap.Operations, []report.Record{{{Name: "id", Value: verifySubnet}}})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Subjects []string
		Snapshot struct {
			Operations []struct {
				Operation string
				Records   []map[string]any
			}
		}
	}
	if err := json.Unmarshal(task, &got); err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprint(got.Subjects, got.Snapshot.Operations); s != "[subnet-00000001] [{ec2 describe-subnets [map[subnet_id:subnet-00000001 vpc_id:<nil>]]}]" {
		t.Errorf("%s\n%s", s, task)
	}
	if len(snap.Operations[1].Records[0]) != 3 {
		t.Error("the snapshot itself was changed")
	}
}

// estateSnapshot takes a snapshot of what verify reads.
func estateSnapshot(t *testing.T, s estate) *Snapshot {
	t.Helper()
	e := setup(t, s.run)
	var names []string
	for _, op := range VerifyOperations() {
		names = append(names, op.Name())
	}
	snap, _, err := e.Snapshot(t.Context(), pick(t, e, "lab-east"), names)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func verifyWith(t *testing.T, ask secondJudge, s estate) report.Report {
	t.Helper()
	snap := estateSnapshot(t, s)
	ops, rows, sources := snap.verifyRows()
	// The error of a read fails a report by itself, and is not the point here.
	res := verify(t.Context(), ask, snap.Scope, ops, rows, sources, snap.Operations, []string{verifySubnet, verifyVPC})
	res.Sources = nil
	return report.Report{Results: []report.Result{res}}
}
