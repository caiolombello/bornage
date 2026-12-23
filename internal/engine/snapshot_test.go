package engine

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func snapshot(t *testing.T, account, truncated, failure, rows string) *Snapshot {
	t.Helper()
	s, err := ReadSnapshot(strings.NewReader(fmt.Sprintf(`{"schema":"bornage-snapshot/v1","taken_at":"2026-12-01T00:00:00Z","scope":{"target":"lab","account":%q,"region":"us-east-1"},
"operations":[{"operation":"cloudwatch describe-alarms","truncated":%s,"error":%q,"records":[%s]},{"operation":"future list-things","records":[{"x":1}]}]}`, account, truncated, failure, rows)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// An incomplete list can show a change, but never an arrival or a departure.
func TestDiffClaimsOnlyWhatItSaw(t *testing.T) {
	const lab = "111111111111"
	a := `{"name":"a","state_value":"OK","state_updated_timestamp":"2026-01-01T00:00:00Z"}`
	alarm := `{"name":"a","state_value":"ALARM","state_updated_timestamp":"2026-02-01T00:00:00Z"}`
	b := `{"name":"b","state_value":"OK","state_updated_timestamp":null}`
	odd := `{"name":"cpu > 80%","state_value":"OK","state_updated_timestamp":null}`
	for name, tc := range map[string]struct {
		before, after *Snapshot
		want, code    string
	}{
		"same":      {snapshot(t, lab, "false", "", a), snapshot(t, lab, "false", "", a), ``, ""},
		"all kinds": {snapshot(t, lab, "false", "", a), snapshot(t, lab, "false", "", alarm+","+b), `changed a state_value OK ALARM|added b <nil> <nil> <nil>`, ""},
		"removed":   {snapshot(t, lab, "false", "", a+","+b), snapshot(t, lab, "false", "", a), `removed b <nil> <nil> <nil>`, ""},
		"truncated": {snapshot(t, lab, "false", "", a+","+b), snapshot(t, lab, "true", "", alarm), `changed a state_value OK ALARM`, ""},
		"failed":    {snapshot(t, lab, "false", "", a), snapshot(t, lab, "false", "access_denied", ""), ``, "access_denied"},
		"withheld":  {snapshot(t, lab, "false", "", a+","+odd), snapshot(t, lab, "false", "", a), ``, "not_compared"},
		"older":     {snapshot(t, lab, "false", "", `{"name":"a"}`), snapshot(t, lab, "false", "", alarm), ``, ""},
	} {
		rep, err := Diff(tc.before, tc.after)
		if err != nil {
			t.Fatal(name, err)
		}
		res := rep.Results[0]
		var got []string
		for _, r := range res.Records {
			got = append(got, fmt.Sprint(r.Get("change"), " ", r.Get("id"), " ", r.Get("field"), " ", r.Get("before"), " ", r.Get("after")))
		}
		c := ""
		if len(res.Sources) > 0 && res.Sources[0].Error != nil {
			c = res.Sources[0].Error.Code
		}
		if strings.Join(got, "|") != tc.want || c != tc.code || res.Reads != 1 {
			t.Errorf("%s: %q %q", name, got, c)
		}
		if (name == "truncated") != (len(res.Truncated) > 0) {
			t.Error(name, res.Truncated)
		}
	}
	if _, err := Diff(snapshot(t, lab, "false", "", a), snapshot(t, "222222222222", "false", "", a)); err != ErrSnapshotScope {
		t.Error("compared two accounts")
	}
	if data, _ := json.Marshal(snapshot(t, lab, "false", "", a)); strings.Contains(string(data), "future") {
		t.Error("kept an operation outside the catalog")
	}
}
