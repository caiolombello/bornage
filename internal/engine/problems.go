package engine

import "github.com/caiolombello/bornage/internal/report"

var problems = map[string]report.Problem{
	"missing_tool":          {Hint: "install the adapter and make it available on PATH"},
	"unsupported_tool":      {Hint: "a recent AWS CLI v2 is required"},
	"invalid_home":          {Hint: "HOME must be an absolute path"},
	"session_expired":       {Hint: "sign in again for this profile outside bornage, then retry", Retryable: true},
	"access_denied":         {Hint: "the role lacks this read action, compare it with: bornage policy"},
	"not_enabled":           {Hint: "this service or Region is not turned on for the account"},
	"throttled":             {Hint: "AWS is limiting requests, wait and use fewer targets", Retryable: true},
	"gone":                  {Hint: "the resource disappeared during the read, run it again", Retryable: true},
	"unset":                 {Hint: "nothing is configured for this resource"},
	"profile_not_found":     {Hint: "the profile in the bornage config does not exist in the AWS config"},
	"credentials_missing":   {Hint: "the profile has no usable credentials, sign in outside bornage"},
	"credentials_rejected":  {Hint: "AWS rejected these credentials, check the profile outside bornage"},
	"network_unreachable":   {Hint: "the endpoint could not be reached, check network and Region", Retryable: true},
	"identity_mismatch":     {Hint: "the profile resolved to another account or role, nothing was read. SSO roles are named AWSReservedSSO_NAME_SUFFIX, compare with: aws sts get-caller-identity"},
	"scope_mismatch":        {Hint: "a row belonged to another account or Region, all rows were discarded"},
	"invalid_response":      {Hint: "the adapter returned an unexpected shape, all rows were discarded"},
	"adapter_output_limit":  {Hint: "the adapter returned more than 32 MiB"},
	"adapter_failed":        {Hint: "the adapter failed, run the same read by hand to see its diagnostics"},
	"deadline_or_cancelled": {Hint: "raise --timeout or select fewer targets", Retryable: true},
	"not_found":             {Hint: "no resource with this ID in the observed inventory"},
	"search_incomplete":     {Hint: "the ID was not seen, but some reads failed or stopped early, so it may exist"},
	"ambiguous_id":          {Hint: "several resource types share this name, use type/name"},
	"not_compared":          {Hint: "one side lacks this read, or some names were withheld, so changes here may be missing"},
	"config_invalid":        {Hint: "run: bornage target list"},
}

func problem(code string) *report.Problem {
	if code == "" {
		return nil
	}
	p, ok := problems[code]
	if !ok {
		code, p = "adapter_failed", problems["adapter_failed"]
	}
	p.Code = code
	return &p
}
