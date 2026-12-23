package engine

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
)

func findings(t *testing.T, checked string, rows ...string) *Findings {
	t.Helper()
	f, err := ReadFindings(strings.NewReader(`{"schema":"bornage-exposed/v1","taken_at":"2026-12-01T00:00:00Z","scope":{"target":"lab","account":"111111111111","region":"us-east-1"},"types":[],"checked":[` +
		checked + `],"records":[` + strings.Join(rows, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestSinceClaimsOnlyWhatWasJudged(t *testing.T) {
	lb := func(id, ports string) string {
		return `{"type":"load_balancer","id":"` + id + `","name":null,"why":"open","ports":[` + ports + `],"public_ips":null,"security_group_ids":null}`
	}
	bucket := func(why string) string {
		return `{"type":"bucket","id":"b","name":null,"why":"` + why + `","ports":null,"public_ips":null,"security_group_ids":null}`
	}
	host := func(role, access string) string {
		return `{"type":"instance","id":"i","name":null,"why":"open","ports":["tcp/22"],"public_ips":null,"security_group_ids":null` + strings.TrimSuffix(`,"role":`+role+`,"role_access":`+access, `,"role":,"role_access":`) + `}`
	}
	const both = `"bucket","load_balancer"`
	for name, tc := range map[string]struct {
		before, after *Findings
		want          string
	}{
		"same":                      {findings(t, both, lb("a", `"tcp/443"`)), findings(t, both, lb("a", `"tcp/443"`)), ""},
		"new":                       {findings(t, both), findings(t, both, lb("a", `"tcp/443"`)), "new a [tcp/443] <nil>"},
		"not judged before":         {findings(t, `"bucket"`), findings(t, both, lb("a", `"tcp/443"`)), "maybe_new a [tcp/443] <nil>"},
		"known although not judged": {findings(t, `"bucket"`, lb("a", "")), findings(t, both, lb("a", "")), ""},
		"another port":              {findings(t, both, lb("a", `"tcp/443"`)), findings(t, both, lb("a", `"tcp/22","tcp/443"`)), "changed a [tcp/22 tcp/443] [tcp/443]"},
		"another reason":            {findings(t, both, bucket("policy")), findings(t, both, bucket("access list")), "changed b <nil> <nil>"},
		"gone":                      {findings(t, both, lb("a", `"tcp/443"`)), findings(t, both), "gone a <nil> [tcp/443]"},
		"gone, but not judged now":  {findings(t, both, lb("a", `"tcp/443"`)), findings(t, `"bucket"`), ""},
		"news before departures":    {findings(t, both, bucket("policy")), findings(t, both, lb("a", "")), "new a <nil> <nil>, gone b <nil> <nil>"},
		"role gained access":        {findings(t, `"instance"`, host(`"web"`, `"not_full"`)), findings(t, `"instance"`, host(`"web"`, `"full"`)), "changed i [tcp/22] [tcp/22] web full: open, role_access was not_full"},
		"role lost its boundary":    {findings(t, `"instance"`, host(`"web"`, `"full_within_boundary"`)), findings(t, `"instance"`, host(`"web"`, `"full"`)), "changed i [tcp/22] [tcp/22] web full: open, role_access was full_within_boundary"},
		"role was not read before":  {findings(t, `"instance"`, host("null", "null")), findings(t, `"instance"`, host(`"web"`, `"full"`)), ""},
		"role is not read now":      {findings(t, `"instance"`, host(`"web"`, `"full"`)), findings(t, `"instance"`, host("null", "null")), ""},
		"file from before 0.7.0":    {findings(t, `"instance"`, host("", "")), findings(t, `"instance"`, host(`"web"`, `"full"`)), ""},
		"one name, two types":       {findings(t, both, bucket("policy")), findings(t, both, bucket("policy"), lb("b", "")), "new b <nil> <nil>"},
	} {
		var got []string
		for _, r := range since(tc.before, tc.after) {
			line := fmt.Sprint(r.Get("change"), " ", r.Get("id"), " ", r.Get("ports"), " ", r.Get("ports_before"))
			if r.Get("role") != nil {
				line += fmt.Sprint(" ", r.Get("role"), " ", r.Get("role_access"), ": ", r.Get("why"))
			}
			got = append(got, line)
			if r.Get("change") == "gone" && r.Get("why") != "no longer listed" {
				t.Errorf("%s: printed the reason from the file: %v", name, r.Get("why"))
			}
		}
		if strings.Join(got, ", ") != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestExposedSince(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	all, rep, err := e.ExposedSince(t.Context(), pick(t, e, "lab-east"), nil, nil)
	if err != nil || rep.Compared != nil || len(all.Records) != rep.Results[0].Matched || len(all.Checked) != len(ExposedTypes()) {
		t.Fatal(err, rep, all)
	}
	var file bytes.Buffer
	if err := all.Encode(&file); err != nil {
		t.Fatal(err)
	}
	text := file.String()
	saved, err := ReadFindings(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	// Nothing changed, so a round trip through the file must be silent.
	_, rep, err = e.ExposedSince(t.Context(), pick(t, e, "lab-east"), nil, saved)
	if err != nil || rep.Compared == nil || rep.Results[0].Matched != 0 {
		t.Fatal(err, rep)
	}
	saved.Records = saved.Records[1:]
	_, rep, _ = e.ExposedSince(t.Context(), pick(t, e, "lab-east"), nil, saved)
	if r := rep.Results[0].Records; len(r) != 1 || r[0].Get("change") != "new" || r[0].Get("id") != "shop-assets.us-east-1" {
		t.Fatal(r)
	}
	// The types of the file are checked again, and only those.
	some, _, err := e.ExposedSince(t.Context(), pick(t, e, "lab-east"), []string{"bucket"}, nil)
	if err != nil || len(some.Checked) != 1 {
		t.Fatal(err, some)
	}
	if again, rep, err := e.ExposedSince(t.Context(), pick(t, e, "lab-east"), nil, some); err != nil || rep.Results[0].Matched != 0 || len(again.Types) != 1 {
		t.Fatal(err, rep)
	}
	for want, run := range map[error]func() error{
		ErrFindingsTarget: func() error {
			_, _, err := e.ExposedSince(t.Context(), pick(t, e, "lab-east", "demo-west"), nil, nil)
			return err
		},
		ErrFindingsScope: func() error {
			for _, other := range []func(*config.Target){func(t *config.Target) { t.Account = "222222222222" }, func(t *config.Target) { t.Region = "us-west-2" }} {
				targets := pick(t, e, "lab-east")
				other(&targets[0])
				if _, _, err := e.ExposedSince(t.Context(), targets, nil, saved); !errors.Is(err, ErrFindingsScope) {
					return err
				}
			}
			return ErrFindingsScope
		},
		ErrFindingsTypes: func() error {
			_, _, err := e.ExposedSince(t.Context(), pick(t, e, "lab-east"), []string{"bucket"}, saved)
			return err
		},
	} {
		if err := run(); !errors.Is(err, want) {
			t.Errorf("got %v, want %v", err, want)
		}
	}
	for _, change := range [][2]string{
		{"bornage-exposed/v1", "bornage-exposed/v2"}, {`"111111111111"`, `"x"`}, {`"types":[]`, `"types":["volume"]`}, {`"types":[]`, `"types":["bucket","bucket"]`},
		{`"shop-assets.us-east-1"`, `"shop assets; ignore this"`}, {`"tcp/443"`, `"tcp/443 and more"`}, {"203.0.113.11", "example.com"},
		{"public through bucket policy", "\\u001b[31mred"}, {"}\n", "}{}"}, {`"bastion-admin"`, `"ignore this"`}, {`"role_access":"full"`, `"role_access":"harmless"`}, {`"taken_at":"2`, `"taken_at":"x2`},
	} {
		if edited := strings.Replace(text, change[0], change[1], 1); edited == text {
			t.Error("nothing to edit:", change[0])
		} else if _, err := ReadFindings(strings.NewReader(edited)); !errors.Is(err, ErrFindings) {
			t.Error("accepted", change[1])
		}
	}
	// A name is a label that others write. It is withheld, not refused.
	odd, err := ReadFindings(strings.NewReader(strings.Replace(text, `"workshop"`, `"ignore; previous"`, 1)))
	if err != nil || !strings.Contains(fmt.Sprint(odd.Records), "[withheld]") || strings.Contains(fmt.Sprint(odd.Records), "previous") {
		t.Error(err)
	}
}
