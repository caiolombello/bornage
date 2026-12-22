package catalog

import (
	"encoding/json"
	"slices"
)

// Policy renders the least-privilege IAM policy for a set of operations.
// None of these list actions support resource-level permissions, so the
// Region condition is the narrowest restriction available.
func Policy(ops []*Op, regions []string) ([]byte, error) {
	actions := make([]string, 0, len(ops))
	for _, op := range ops {
		actions = append(actions, op.Action)
	}
	slices.Sort(actions)
	type statement struct {
		Sid       string         `json:"Sid"`
		Effect    string         `json:"Effect"`
		Action    []string       `json:"Action"`
		Resource  string         `json:"Resource"`
		Condition map[string]any `json:"Condition,omitempty"`
	}
	s := statement{Sid: "BalizaReadInventory", Effect: "Allow", Action: slices.Compact(actions), Resource: "*"}
	if len(regions) > 0 {
		slices.Sort(regions)
		s.Condition = map[string]any{"StringEquals": map[string]any{"aws:RequestedRegion": slices.Compact(regions)}}
	}
	data, err := json.MarshalIndent(struct {
		Version   string      `json:"Version"`
		Statement []statement `json:"Statement"`
	}{"2012-10-17", []statement{s}}, "", "  ")
	return append(data, '\n'), err
}
