package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func rows(n int) []Record {
	out := make([]Record, n)
	for i := range out {
		out[i] = Record{{Name: "id", Value: fmt.Sprintf("i-%017x", i)}, {Name: "state", Value: "running"}}
	}
	return out
}

func TestBudgets(t *testing.T) {
	for _, format := range []string{"json", "compact", "jsonl", "table"} {
		r := Report{Operation: "test", Results: []Result{{Matched: 25, Records: rows(25)}, {Matched: 25, Records: rows(25)}}}
		o := Options{Format: format, Limit: 30, Bytes: 1200}
		data, err := Render(r, o)
		if err != nil || len(data) > o.Bytes || !bytes.HasSuffix(data, []byte("\n")) {
			t.Fatal(format, err, len(data))
		}
		if format == "table" {
			if !strings.Contains(string(data), "incomplete") {
				t.Fatal("table hides truncation")
			}
			continue
		}
		var got []Result
		d := json.NewDecoder(bytes.NewReader(data))
		for d.More() {
			var line struct {
				Partial bool
				Results []struct {
					Returned, Matched int
					Truncated         []string
					Records           []map[string]any
				}
			}
			if err := d.Decode(&line); err != nil || !line.Partial {
				t.Fatal(format, err)
			}
			for _, item := range line.Results {
				if item.Returned != len(item.Records) || item.Matched != 25 {
					t.Fatal(format, item)
				}
				for i, rec := range item.Records {
					if rec["id"] != fmt.Sprintf("i-%017x", i) {
						t.Fatal("not a prefix")
					}
				}
				got = append(got, Result{Returned: item.Returned, Truncated: item.Truncated})
			}
		}
		if len(got) != 2 || got[0].Returned < 1 || got[1].Returned != 0 || !slices.Equal(got[1].Truncated, []string{"records", "bytes"}) {
			t.Fatal(format, got)
		}
		o.Bytes = 10
		if data, err := Render(r, o); err != ErrBudget || data != nil {
			t.Fatal("metadata exceeded the budget")
		}
	}
}

func TestPartialAndFailed(t *testing.T) {
	r := Report{Results: []Result{{Sources: []Source{{Operation: "x", Error: &Problem{Code: "access_denied"}}}}}}
	data, err := Render(r, Options{Format: "compact", Limit: 1, Bytes: 4096})
	if err != nil || !r.Failed() || !strings.Contains(string(data), `"partial":true`) {
		t.Fatal(string(data), err)
	}
}

func TestOptions(t *testing.T) {
	for _, o := range []Options{{"yaml", 1, 1}, {"json", 0, 1}, {"json", 1001, 1}, {"json", 1, 0}, {"json", 1, 5 << 20}} {
		if o.Validate() == nil {
			t.Error(o)
		}
	}
}
