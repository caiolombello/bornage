package engine

import "github.com/caiolombello/bornage/internal/report"

var problems = map[string]report.Problem{
	"missing_tool":          {Hint: "install the adapter and make it available on PATH"},
	"unsupported_tool":      {Hint: "a recent AWS CLI v2 is required"},
	"invalid_home":          {Hint: "HOME must be an absolute path"},
	"session_expired":       {Hint: "sign in again for this profile outside bornage, then retry", Retryable: true},
	"access_denied":         {Hint: "the role lacks this read action, compare it with: bornage policy"},
	"not_enabled":           {Hint: "this service or Region is not turned on for the account"},
	"throttled":             {Hint: "AWS or the cluster is limiting requests, wait and use fewer targets", Retryable: true},
	"gone":                  {Hint: "the resource disappeared during the read, run it again", Retryable: true},
	"unset":                 {Hint: "nothing is configured for this resource"},
	"profile_not_found":     {Hint: "the profile in the bornage config does not exist in the AWS config"},
	"region_missing":        {Hint: "the AWS CLI found no usable Region in this profile, name one with --region"},
	"not_a_role":            {Hint: "bornage only reads with an assumed role, and this profile is an IAM user, root or something else"},
	"aws_config_invalid":    {Hint: "the AWS CLI cannot parse the files in ~/.aws, run: aws configure list-profiles"},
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
	"not_in_snapshot":       {Hint: "the snapshot lacks this read or some of its fields, take a new one with: bornage snapshot"},
	"context_not_found":     {Hint: "the kubeconfig or the context in the bornage config does not exist, or cannot be read"},
	"cluster_mismatch":      {Hint: "the context leads to another cluster than the one in the bornage config, nothing was read. Compare the uid of its kube-system namespace"},
	"cluster_denied":        {Hint: "the user of this context may not list this, compare it with: bornage policy --kubernetes"},
	"cluster_credentials":   {Hint: "the cluster did not accept this context, sign in again outside bornage. AWS_PROFILE is not passed on, so for EKS the kubeconfig must name the profile: aws eks update-kubeconfig --profile"},
	"cluster_certificate":   {Hint: "the certificate of the cluster does not match the kubeconfig"},
	"cluster_unreachable":   {Hint: "the cluster could not be reached, check network and VPN", Retryable: true},
	"not_installed":         {Hint: "the cluster does not know this kind of object"},
	"list_expired":          {Hint: "the cluster changed while a long list was read, run it again", Retryable: true},
	"not_scanned":           {Hint: "the registry has not scanned this image"},
	"unsupported_scanner":   {Hint: "Trivy 0.72 or later is required, from https://github.com/aquasecurity/trivy/releases. Releases 0.69.4 to 0.69.6 were malicious"},
	"scanner_database":      {Hint: "Trivy has no vulnerability database and could not download one, check the network", Retryable: true},
	"scanner_busy":          {Hint: "another Trivy uses the same cache, wait for it to end", Retryable: true},
	"platform_missing":      {Hint: "the registry has no image for the platform of the node"},
	"image_not_found":       {Hint: "the registry no longer has this image, or not under this name"},
	"registry_denied":       {Hint: "the registry asks for a sign-in. Trivy uses the one that docker login left, or podman login on Linux, and the profile of the linked target for Amazon ECR in its own account and Region and for the add-ons of EKS"},
	"registry_unreachable":  {Hint: "the registry could not be reached from this machine", Retryable: true},
	"no_space":              {Hint: "the disk is full. Trivy needs a few GB in its cache, and room for the layers in TMPDIR"},
	"config_invalid":        {Hint: "compare it with config.example.json"},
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
