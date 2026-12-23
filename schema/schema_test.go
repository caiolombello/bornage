package schema

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// breaks lists what a client written against the old schema could no longer
// rely on. Within v1 a property may be added and an optional one may become
// guaranteed. Everything else needs v2. See docs/adr/0005-v1-is-frozen.md.
func breaks(path string, old, now any) (out []string) {
	was, isMap := old.(map[string]any)
	is, stillMap := now.(map[string]any)
	if !isMap || !stillMap {
		if !reflect.DeepEqual(old, now) {
			out = append(out, path+" changed")
		}
		return out
	}
	open := path == "/$defs" || strings.HasSuffix(path, "/properties")
	for k, v := range was {
		p := path + "/" + k
		have, ok := is[k]
		switch {
		case !open && (k == "description" || k == "title"):
		case !ok:
			out = append(out, p+" removed")
		case !open && k == "required":
			for _, name := range v.([]any) {
				if !slices.Contains(have.([]any), name) {
					out = append(out, fmt.Sprintf("%s: %v is no longer guaranteed", p, name))
				}
			}
		default:
			out = append(out, breaks(p, v, have)...)
		}
	}
	for k := range is {
		// A new constraint on an old value, such as an enum, is not an addition.
		if _, ok := was[k]; !ok && !open && k != "description" && k != "title" && k != "required" {
			out = append(out, path+"/"+k+" added")
		}
	}
	return out
}

func load(t *testing.T, data []byte) (v any) {
	t.Helper()
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestV1IsFrozen(t *testing.T) {
	frozen, err := os.ReadFile("testdata/report.v1.frozen.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range breaks("", load(t, frozen), load(t, Report)) {
		t.Error("this needs a new schema version:", b)
	}
}

func TestBreaksFindsIncompatibleChanges(t *testing.T) {
	old := `{"required":["a"],"properties":{"a":{"type":"string","description":"x"},"title":{"enum":["one"]}},"$defs":{"d":{"type":"object"}}}`
	for now, want := range map[string]int{
		old: 0,
		`{"required":["a","b"],"properties":{"a":{"type":"string","description":"y"},"title":{"enum":["one"]},"b":{"type":"integer"}},"$defs":{"d":{"type":"object"},"e":{}}}`: 0,
		`{"required":[],"properties":{"a":{"type":"string"},"title":{"enum":["one"]}},"$defs":{"d":{"type":"object"}}}`:                                                         1,
		`{"required":["a"],"properties":{"a":{"type":"integer"},"title":{"enum":["one","two"]}},"$defs":{"d":{"type":"object"}}}`:                                               2,
		`{"required":["a"],"properties":{"a":{"type":"string","maxLength":3}},"$defs":{}}`:                                                                                      3,
	} {
		if got := breaks("", load(t, []byte(old)), load(t, []byte(now))); len(got) != want {
			t.Errorf("%s: %v", now, got)
		}
	}
}
