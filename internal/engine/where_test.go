package engine

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
	"github.com/caiolombello/bornage/internal/report"
)

func matches(t *testing.T, op, where string, v any) bool {
	t.Helper()
	r := read{op: catalog.Find(op)}
	if err := r.filter(where); err != nil {
		t.Fatal(where, err)
	}
	return r.match(report.Record{{Name: r.where[0].field.Name, Value: v}})
}

func TestConditions(t *testing.T) {
	n := func(s string) any { return json.Number(s) }
	const vol, inst, cert, addr = "ec2 describe-volumes", "ec2 describe-instances", "acm list-certificates", "ec2 describe-addresses"
	for _, tc := range []struct {
		op, where string
		value     any
		want      bool
	}{
		// Numbers compare by value, not as text.
		{vol, "size<10", n("9"), true}, {vol, "size>9", n("10"), true}, {vol, "size<10", n("10"), false}, {vol, "size<=10", n("10"), true},
		{vol, "size>10", n("10"), false}, {vol, "size>=10", n("10"), true}, {vol, "size=40", n("40.0"), true}, {vol, "size!=40", n("40.0"), false},
		// A date covers its whole day in UTC.
		{cert, "not_after<2026-03-26", "2026-03-25T23:59:59Z", true}, {cert, "not_after<2026-03-26", "2026-03-26T00:00:00Z", false},
		{cert, "not_after<=2026-03-26", "2026-03-26T23:59:59Z", true}, {cert, "not_after<=2026-03-26", "2026-03-27T00:00:00Z", false},
		{cert, "not_after>2026-03-26", "2026-03-26T23:59:59Z", false}, {cert, "not_after>2026-03-26", "2026-03-27T00:00:00Z", true},
		{cert, "not_after>=2026-03-26", "2026-03-26T00:00:00Z", true}, {cert, "not_after=2026-03-26", "2026-03-26T09:00:00Z", true},
		{cert, "not_after!=2026-03-26", "2026-03-27T09:00:00Z", true},
		// A timestamp covers its second, whatever offset it was typed with.
		{cert, "not_after=2026-03-26T06:00:00-03:00", "2026-03-26T09:00:00Z", true}, {cert, "not_after<2026-03-26T06:00:01-03:00", "2026-03-26T09:00:00Z", true},
		{cert, "not_after>2026-03-26T09:00:00Z", "2026-03-26T09:00:00Z", false},
		// A missing value has no order, and is not equal to anything.
		{cert, "not_after<2026-03-26", nil, false}, {cert, "not_after>=2026-03-26", nil, false}, {cert, "not_after!=2026-03-26", nil, true},
		{cert, "not_after=", nil, true}, {cert, "not_after!=", nil, false}, {cert, "not_after!=", "2026-03-26T09:00:00Z", true},
		{addr, "instance_id=", nil, true}, {addr, "instance_id=", "i-00000001", false},
		// Lists.
		{vol, "attached_instance_ids=", []string{}, true}, {vol, "attached_instance_ids!=", []string{}, false}, {vol, "attached_instance_ids!=", []string{"i-00000001"}, true},
		{vol, "attached_instance_ids=i-00000001", []string{"i-00000001", "i-00000002"}, true}, {vol, "attached_instance_ids!=i-00000001", []string{"i-00000001", "i-00000002"}, false},
		{vol, "attached_instance_ids!=i-00000001", []string{}, true},
		{vol, "state!=in-use", "available", true}, {vol, "state!=in-use", "in-use", false},
		{vol, "encrypted!=true", false, true}, {vol, "encrypted!=true", true, false},
		// Only the first operator splits. A withheld name is not the one asked for.
		{inst, "name=a=b", "a=b", true}, {inst, "name!=web", catalog.Withheld, true}, {inst, "name=", catalog.Withheld, false},
	} {
		if got := matches(t, tc.op, tc.where, tc.value); got != tc.want {
			t.Errorf("%s with %v: got %v", tc.where, tc.value, got)
		}
	}
}

// Every value in the synthetic estate is on exactly one side of "=" and "!=".
func TestNotEqualIsTheComplement(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	for i := range catalog.Ops {
		op := &catalog.Ops[i]
		all, err := e.Inventory(t.Context(), pick(t, e, "lab-east"), Inventory{Operation: op.Name(), Fields: []string{"*"}})
		if err != nil {
			t.Fatal(err)
		}
		rows := all.Results[0].Records
		for _, f := range op.Fields {
			values := []string{""}
			for _, row := range rows {
				switch v := row.Get(f.Name).(type) {
				case nil:
				case []string:
					values = append(values, v...)
				default:
					values = append(values, fmt.Sprint(v))
				}
			}
			slices.Sort(values)
			for _, v := range slices.Compact(values) {
				if v == catalog.Withheld {
					continue
				}
				equal, different := read{op: op}, read{op: op}
				if err := equal.filter(f.Name + "=" + v); err != nil {
					t.Fatal(op.Name(), f.Name, v, err)
				}
				if err := different.filter(f.Name + "!=" + v); err != nil {
					t.Fatal(op.Name(), f.Name, v, err)
				}
				hits := 0
				for _, row := range rows {
					if equal.match(row) == different.match(row) {
						t.Fatal(op.Name(), f.Name, v, row)
					}
					if equal.match(row) {
						hits++
					}
				}
				if v != "" && hits == 0 {
					t.Fatal(op.Name(), f.Name, v, "matches nothing")
				}
			}
		}
	}
}

// scopedSQL writes "=" for every condition, so nothing else may reach it.
func TestSQLTakesEqualityOnly(t *testing.T) {
	r := read{sql: true, op: catalog.FindTable("aws_ebs_volume")}
	for _, bad := range [][3]string{{"size", "!=", "5"}, {"size", "<", "5"}, {"size", ">=", "5"}, {"name", "=", ""}, {"name", "!=", ""}, {"create_time", "=", "2026-01-01"}} {
		if r.addWhere(bad[0], bad[1], bad[2]) || len(r.where) != 0 {
			t.Error("accepted", bad)
		}
	}
	for _, bad := range []string{"size != 5", "size < 5", "size >= 5", "name = ''", "create_time = '2026-01-01'"} {
		if _, _, ok := parseSQL("select volume_id from aws_ebs_volume where " + bad); ok {
			t.Error("accepted", bad)
		}
	}
	if !r.addWhere("size", "=", "5") {
		t.Error("refused equality")
	}
}
