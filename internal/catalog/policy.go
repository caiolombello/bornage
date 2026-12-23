package catalog

import (
	"encoding/json"
	"slices"
)

// Policy renders the least-privilege IAM policy for a set of operations.
// Most of these actions support no resource-level permissions, and the others
// must cover every bucket, function and snapshot. The Region condition is the
// narrowest restriction that holds for all of them.
//
// Lambda decrypts environment variables for anyone who may list functions,
// unless the caller is denied kms:Decrypt. bornage drops them, but the role
// should not be able to read them by other means either.
func Policy(ops []*Op, regions []string) ([]byte, error) {
	actions := make([]string, 0, len(ops))
	for _, op := range ops {
		actions = append(actions, op.Actions()...)
	}
	slices.Sort(actions)
	type statement struct {
		Sid       string         `json:"Sid"`
		Effect    string         `json:"Effect"`
		Action    []string       `json:"Action"`
		Resource  string         `json:"Resource"`
		Condition map[string]any `json:"Condition,omitempty"`
	}
	s := statement{Sid: "BornageReadInventory", Effect: "Allow", Action: slices.Compact(actions), Resource: "*"}
	if len(regions) > 0 {
		slices.Sort(regions)
		s.Condition = map[string]any{"StringEquals": map[string]any{"aws:RequestedRegion": slices.Compact(regions)}}
	}
	statements := []statement{s}
	if slices.ContainsFunc(ops, func(op *Op) bool { return op.Service == "lambda" }) {
		statements = append(statements, statement{Sid: "BornageHideLambdaVariables", Effect: "Deny", Action: []string{"kms:Decrypt"}, Resource: "*"})
	}
	data, err := json.MarshalIndent(struct {
		Version   string      `json:"Version"`
		Statement []statement `json:"Statement"`
	}{"2012-10-17", statements}, "", "  ")
	return append(data, '\n'), err
}
