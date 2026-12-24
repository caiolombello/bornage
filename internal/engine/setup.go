package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

// plainOutput are the options of every AWS CLI call that has no Region.
var plainOutput = []string{"--output", "json", "--no-cli-pager", "--no-cli-auto-prompt"}

// Profiles lists the names in the AWS config of the user. The AWS CLI reads
// it, contacts nothing and prints names only.
func (e *Engine) Profiles(ctx context.Context) (report.Report, error) {
	if err := e.limits(); err != nil {
		return report.Report{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, e.Timeout)
	defer cancel()
	res := report.Result{}
	data, code := e.start(ctx, "aws", append(slices.Clone(plainOutput), "configure", "list-profiles")...)
	if code != "" {
		res.Error = problem(code)
		return report.Report{Operation: "config profiles", Freshness: "local", Results: []report.Result{res}}, nil
	}
	left := 0
	names := strings.FieldsFunc(string(data), func(r rune) bool { return r == '\n' || r == '\r' })
	slices.Sort(names)
	for _, name := range names {
		if !config.ValidProfile(name) {
			left++
			continue
		}
		res.Records = append(res.Records, report.Record{{Name: "profile", Value: name}})
	}
	res.Observed, res.Matched = len(names), len(res.Records)
	switch {
	case len(names) == 0:
		res.Note = "the AWS CLI knows no profile, add one with: aws configure sso"
	case len(res.Records) > 0:
		res.Note = "the operator chooses which of them bornage may read, with: bornage config init --profile NAME=PROFILE"
	}
	if left > 0 {
		res.Note = strings.TrimPrefix(res.Note+fmt.Sprintf(". %d %s left out, with spaces or other characters that bornage does not take", left, map[bool]string{true: "name", false: "names"}[left == 1]), ". ")
	}
	return report.Report{Operation: "config profiles", Freshness: "local", Results: []report.Result{res}}, nil
}

// Setup completes targets that only have a name and a profile: the Region
// comes from the caller or the profile, account and role from AWS. It returns
// no targets unless every one is complete.
func (e *Engine) Setup(ctx context.Context, targets []config.Target, region string) ([]config.Target, report.Report, error) {
	if err := e.limits(); err != nil {
		return nil, report.Report{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, e.Timeout)
	defer cancel()
	targets = slices.Clone(targets)
	results := make([]report.Result, len(targets))
	each(len(targets), e.Workers, func(i int) {
		t := &targets[i]
		t.Region = region
		results[i] = report.Result{Error: e.complete(ctx, t), Observed: 1, Matched: 1}
		results[i].Records = []report.Record{setupRecord(*t)}
	})
	rep := report.Report{Operation: "config init", Freshness: "live"}
	if slices.ContainsFunc(results, func(r report.Result) bool { return r.Error != nil }) {
		rep.Results = append(results, report.Result{Note: "Nothing was written. Solve what is listed for each profile and run the same command again"})
		return nil, rep, nil
	}
	all := report.Result{Observed: len(targets), Matched: len(targets)}
	for _, r := range results {
		all.Records = append(all.Records, r.Records...)
	}
	rep.Results = []report.Result{all}
	return targets, rep, nil
}

func (e *Engine) complete(ctx context.Context, t *config.Target) *report.Problem {
	if t.Region == "" {
		data, code := e.start(ctx, "aws", slices.Concat([]string{"--profile", t.Profile}, plainOutput, []string{"configure", "get", "region"})...)
		region := strings.TrimSpace(string(data))
		// Without a Region the AWS CLI fails and says nothing.
		if code == "adapter_failed" || (code == "" && !config.ValidRegion(region)) {
			code = "region_missing"
		}
		if code != "" {
			return setupProblem(code, t.Profile)
		}
		t.Region = region
	}
	account, role, code := e.identity(ctx, *t)
	if code == "" && role == "" {
		code = "not_a_role"
	}
	if code != "" {
		return setupProblem(code, t.Profile)
	}
	found := *t
	found.Account, found.Role = account, role
	if _, err := config.Encode([]config.Target{found}); err != nil {
		return problem("invalid_response")
	}
	*t = found
	return nil
}

// setupProblem puts the profile in the hints, because no target has it yet.
func setupProblem(code, profile string) *report.Problem {
	p := problem(code)
	switch code {
	case "session_expired":
		p.Hint = "sign in to this profile yourself, for SSO with: aws sso login --profile " + profile
	case "profile_not_found":
		p.Hint = "the AWS config has no such profile, list them with: bornage config profiles"
	}
	return p
}

func setupRecord(t config.Target) report.Record {
	known := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	return report.Record{{Name: "target", Value: t.Name}, {Name: "profile", Value: t.Profile}, {Name: "account", Value: known(t.Account)},
		{Name: "region", Value: known(t.Region)}, {Name: "role", Value: known(t.Role)}}
}
