package catalog

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Image is a reference to a container image, taken apart.
type Image struct {
	Registry, Path string // without defaults, docker.io/library/redis is spelled out
	Tag, Digest    string
	name           string // as written, without tag and digest
}

var (
	imagePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,400}$`)
	tagPattern    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	ecrPattern    = regexp.MustCompile(`^([0-9]{12})\.dkr[.-]ecr(?:-fips)?\.([a-z0-9-]+)\.(?:amazonaws\.com(?:\.cn)?|on\.aws)$`)
)

// ParseImage takes a reference apart. What it cannot read has no Path.
func ParseImage(ref string) Image {
	name, digest, pinned := strings.Cut(ref, "@")
	at, tag := strings.LastIndex(name, "/"), ""
	if colon := strings.LastIndex(name, ":"); colon > at {
		name, tag = name[:colon], name[colon+1:]
	}
	if !imagePattern.MatchString(name) || (tag != "" && !tagPattern.MatchString(tag)) || (pinned && !digestPattern.MatchString(digest)) {
		return Image{}
	}
	i := Image{Registry: "docker.io", Path: name, Tag: tag, Digest: digest, name: name}
	// The first part is a host when it could not be a name on Docker Hub.
	if host, path, ok := strings.Cut(name, "/"); ok && (strings.ContainsAny(host, ".:") || host == "localhost") {
		i.Registry, i.Path = strings.ToLower(host), path
	}
	if i.Registry == "index.docker.io" || i.Registry == "registry-1.docker.io" {
		i.Registry = "docker.io"
	}
	if i.Registry == "docker.io" && !strings.Contains(i.Path, "/") {
		i.Path = "library/" + i.Path
	}
	return i
}

// IsDigest tells whether a text is the digest of an image.
func IsDigest(s string) bool { return digestPattern.MatchString(s) }

// Repository names where the image is kept, the same for every way to write it.
func (i Image) Repository() string {
	if i.Path == "" {
		return ""
	}
	return i.Registry + "/" + i.Path
}

// Tagged is the repository with the tag, which is latest when none is written.
func (i Image) Tagged() string {
	if i.Tag == "" {
		return i.Repository() + ":latest"
	}
	return i.Repository() + ":" + i.Tag
}

// Written is the reference without the digest.
func (i Image) Written() string {
	if i.Tag == "" {
		return i.name
	}
	return i.name + ":" + i.Tag
}

// Pull is the argument that gets exactly this image, or the tag when the
// digest is not known.
func (i Image) Pull() string {
	if i.Digest == "" {
		return i.Written()
	}
	return i.name + "@" + i.Digest
}

// ECR tells which private registry of AWS an image comes from.
func (i Image) ECR() (account, region string, ok bool) {
	m := ecrPattern.FindStringSubmatch(i.Registry)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// Where EKS keeps the images of its add-ons, for every Region of the page
// https://docs.aws.amazon.com/eks/latest/userguide/add-ons-images.html as of
// 2026-12-23. A Region that is missing here only means one sign-in less.
var eksRegistries = map[string]string{
	"af-south-1": "877085696533", "ap-east-1": "800184023465", "ap-east-2": "533267051163",
	"ap-south-2": "900889452093", "ap-southeast-3": "296578399912", "ap-southeast-4": "491585149902",
	"ap-southeast-5": "151610086707", "ap-southeast-6": "333609536671", "ap-southeast-7": "121268973566",
	"ca-west-1": "761377655185", "cn-north-1": "918309763551", "cn-northwest-1": "961992271922",
	"eu-central-2": "900612956339", "eu-south-1": "590381155156", "eu-south-2": "455263428931",
	"il-central-1": "066635153087", "me-central-1": "759879836304", "me-south-1": "558608220178",
	"mx-central-1": "730335286997", "us-gov-east-1": "151742754352", "us-gov-west-1": "013241004608",
}

func init() {
	for _, region := range []string{"ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-south-1", "ap-southeast-1", "ap-southeast-2", "ca-central-1", "eu-central-1", "eu-north-1", "eu-west-1", "eu-west-2", "eu-west-3", "sa-east-1", "us-east-1", "us-east-2", "us-west-1", "us-west-2"} {
		eksRegistries[region] = "602401143452"
	}
}

// FromEKS tells whether an image is one that AWS publishes for clusters, such
// as the network plugin. Any identity of AWS that may pull can read those.
func (i Image) FromEKS() bool {
	account, region, ok := i.ECR()
	return ok && eksRegistries[region] == account
}

// Vulnerability is one known vulnerability in one package of an image.
type Vulnerability struct {
	ID, Severity, Package, Installed, Fixed string
	// Aliases are other names of the same one, such as GHSA next to CVE.
	Aliases []string
}

// Is tells whether a name means this vulnerability.
func (v Vulnerability) Is(id string) bool { return v.ID == id || slices.Contains(v.Aliases, id) }

// Severities are ordered from worst to least known.
var Severities = []string{"critical", "high", "medium", "low", "unknown"}

var (
	advisoryPattern = regexp.MustCompile(`^[A-Z][A-Za-z0-9]{1,15}-[A-Za-z0-9][A-Za-z0-9:._-]{1,60}$`)
	packagePattern  = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9._:/@+~=-]{0,255}$`)
	versionPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+~,<>= -]{0,255}$`)
)

// IsAdvisory tells whether a text names a vulnerability and not an image.
func IsAdvisory(s string) bool { return advisoryPattern.MatchString(s) }

// Clean normalizes a vulnerability. The names of packages and their versions
// come out of the image, so whoever built it chose them.
func (v Vulnerability) Clean() Vulnerability {
	keep := func(s *string, p *regexp.Regexp) {
		if *s = strings.TrimSpace(*s); *s != "" && !p.MatchString(*s) {
			*s = Withheld
		}
	}
	keep(&v.ID, advisoryPattern)
	var aliases []string
	for _, name := range v.Aliases {
		if advisoryPattern.MatchString(name) && name != v.ID && !slices.Contains(aliases, name) {
			aliases = append(aliases, name)
		}
	}
	v.Aliases = aliases
	keep(&v.Package, packagePattern)
	keep(&v.Installed, versionPattern)
	keep(&v.Fixed, versionPattern)
	switch s := strings.ToLower(v.Severity); s {
	case "critical", "high", "medium", "low":
		v.Severity = s
	case "negligible", "informational", "none":
		v.Severity = "low"
	default:
		v.Severity = "unknown"
	}
	return v
}

// Report is what the Trivy Operator found in one image.
type Report struct {
	Image           Image
	At              string // when it was written, empty when it does not say
	OS              string // empty when no operating system was recognized
	Ended           bool   // the operating system gets no more fixes
	Vulnerabilities []Vulnerability
}

type operatorReport struct {
	Meta   meta `json:"metadata"`
	Report struct {
		Updated string `json:"updateTimestamp"`
		Scanner struct {
			Version string `json:"version"`
		} `json:"scanner"`
		Registry struct {
			Server string `json:"server"`
		} `json:"registry"`
		Artifact struct {
			Repository string `json:"repository"`
			Tag        string `json:"tag"`
			Digest     string `json:"digest"`
		} `json:"artifact"`
		OS struct {
			Family string `json:"family"`
			Name   string `json:"name"`
			Ended  bool   `json:"eosl"`
		} `json:"os"`
		Summary struct {
			Critical int `json:"criticalCount"`
			High     int `json:"highCount"`
			Medium   int `json:"mediumCount"`
			Low      int `json:"lowCount"`
			Unknown  int `json:"unknownCount"`
		} `json:"summary"`
		Vulnerabilities []struct {
			ID        string `json:"vulnerabilityID"`
			Package   string `json:"resource"`
			Installed string `json:"installedVersion"`
			Fixed     string `json:"fixedVersion"`
			Severity  string `json:"severity"`
		} `json:"vulnerabilities"`
	} `json:"report"`
}

// image puts the reference together from the parts that the report keeps.
func (o operatorReport) image() string {
	a := o.Report.Artifact
	ref := a.Repository
	if o.Report.Registry.Server != "" {
		ref = o.Report.Registry.Server + "/" + ref
	}
	if a.Tag != "" {
		ref += ":" + a.Tag
	}
	if a.Digest != "" {
		ref += "@" + a.Digest
	}
	return ref
}

// ReadReport decodes one report with everything it found.
func ReadReport(object json.RawMessage) (Report, bool) {
	var o operatorReport
	if json.Unmarshal(object, &o) != nil {
		return Report{}, false
	}
	r := Report{Image: ParseImage(o.image()), At: Instant(o.Report.Updated), OS: strings.TrimSpace(o.Report.OS.Family), Ended: o.Report.OS.Ended}
	if r.OS == "none" {
		r.OS = ""
	}
	for _, v := range o.Report.Vulnerabilities {
		r.Vulnerabilities = append(r.Vulnerabilities, Vulnerability{ID: v.ID, Severity: v.Severity, Package: v.Package, Installed: v.Installed, Fixed: v.Fixed}.Clean())
	}
	return r, true
}

// Instant normalizes a time, and is empty for anything else.
func Instant(s string) string {
	if v, ok := (&Field{Kind: Time}).Check(s); ok && v != nil && !strings.HasPrefix(v.(string), "0001-") {
		return v.(string)
	}
	return ""
}

// Fresh tells whether a normalized time is within some days before now.
func Fresh(at string, now time.Time, days int) bool {
	t, err := time.Parse(time.RFC3339, at)
	return err == nil && now.Sub(t) <= time.Duration(days)*24*time.Hour
}

// reports lists what the Trivy Operator wrote, without the vulnerabilities.
var reports = Op{
	Service: "kube", Command: "vulnerabilityreports", Node: "kube_vulnerability_report", OnRequest: true, Optional: true,
	Fields: []Field{
		{Name: "name", Kind: Label, Default: true},
		{Name: "namespace", Kind: Label, Ref: "kube_namespace"},
		{Name: "image", Kind: Label, Default: true},
		{Name: "critical", Kind: Number, Default: true},
		{Name: "high", Kind: Number, Default: true},
		{Name: "medium", Kind: Number},
		{Name: "low", Kind: Number},
		{Name: "unknown", Kind: Number},
		{Name: "os", Kind: Text},
		{Name: "os_ended", Kind: Bool, Default: true},
		{Name: "scanner_version", Kind: Label},
		{Name: "scanned_at", Kind: Time, Default: true},
	},
	// By default etcd takes objects of up to 1.5 MiB, so twenty stay below the
	// limit of 32 MiB for one answer.
	Kube: &KubeList{Group: "aquasecurity.github.io", Version: "v1alpha1", Resource: "vulnerabilityreports", Addon: true, Page: 20, rows: one(func(o operatorReport) map[string]any {
		s := o.Report.Summary
		return map[string]any{"name": o.Meta.id(), "namespace": o.Meta.Namespace, "image": o.image(), "critical": count(s.Critical), "high": count(s.High), "medium": count(s.Medium),
			"low": count(s.Low), "unknown": count(s.Unknown), "os": strings.TrimSpace(o.Report.OS.Family + " " + o.Report.OS.Name), "os_ended": o.Report.OS.Ended,
			"scanner_version": o.Report.Scanner.Version, "scanned_at": Instant(o.Report.Updated)}
	})},
}

const vulnerablePackages = "packageVulnerabilityDetails.vulnerablePackages[].join('|',[not_null(name,''),not_null(version,''),not_null(release,''),not_null(fixedInVersion,'')])"

// Lookups are reads about one thing that another answer names. They cannot be
// asked for by hand, and take the arguments in Given from the caller. Their
// permissions are part of the policy for the command that uses them.
var Lookups = []Op{
	{
		Service: "ecr", Command: "describe-image-scan-findings", Node: "inspector_finding", Items: "imageScanFindings.enhancedFindings",
		Given: []string{"--repository-name", "--image-id"}, Action: "ecr:DescribeImageScanFindings", OnRequest: true, Optional: true,
		Fields: []Field{
			{Name: "id", Path: "packageVulnerabilityDetails.vulnerabilityId", Kind: Label},
			{Name: "severity", Path: "severity", Kind: Slug},
			{Name: "status", Path: "status", Kind: Slug},
			{Name: "packages", Path: vulnerablePackages, Kind: Software, List: true},
			{Name: "aliases", Path: "packageVulnerabilityDetails.relatedVulnerabilities", Kind: Label, List: true},
		},
	},
	{
		// The same call, for a registry with basic scanning.
		Service: "ecr", Command: "describe-image-scan-findings", Node: "ecr_finding", Items: "imageScanFindings.findings",
		Given: []string{"--repository-name", "--image-id"}, Action: "ecr:DescribeImageScanFindings", OnRequest: true, Optional: true,
		Fields: []Field{
			{Name: "id", Path: "name", Kind: Label},
			{Name: "severity", Path: "severity", Kind: Slug},
			{Name: "package", Path: "attributes[?key=='package_name'].value|[0]", Kind: Software},
			{Name: "installed", Path: "attributes[?key=='package_version'].value|[0]", Kind: Software},
		},
	},
	{
		// An image for several platforms is a list of images. ECR scans those
		// and not the list, so this finds the one that a node runs.
		Service: "ecr", Command: "batch-get-image", Node: "image_index", Items: "images",
		Given: []string{"--repository-name", "--image-ids"}, Extra: []string{"--accepted-media-types", "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"},
		Action: "ecr:BatchGetImage", Unpaged: true, OnRequest: true, Optional: true,
		Fields: []Field{{Name: "manifest", Path: "imageManifest", Kind: Text}},
	},
	{
		// What EKS offers of one add-on for one version of Kubernetes.
		Service: "eks", Command: "describe-addon-versions", Node: "eks_addon_version", Items: "addons[].addonVersions",
		Given: []string{"--addon-name", "--kubernetes-version"}, Action: "eks:DescribeAddonVersions", OnRequest: true,
		Fields: []Field{
			{Name: "version", Path: "addonVersion", Kind: Slug},
			{Name: "default", Path: "compatibilities[0].defaultVersion", Kind: Bool},
		},
	},
	{
		// What Amazon Inspector knows about every image of a registry. Each
		// filter names the account, because in a delegated administrator account
		// the answer would cover the whole organization.
		Service: "inspector2", Command: "list-coverage", Node: "image_coverage", Items: "coveredResources", Owner: "accountId",
		Extra:  []string{"--filter-criteria", `{"accountId":[{"comparison":"EQUALS","value":"{account}"}],` + ofImages + `}`},
		Action: "inspector2:ListCoverage", OnRequest: true, Optional: true,
		Fields: []Field{
			{Name: "resource", Path: "resourceId", Kind: ARN},
			{Name: "status", Path: "scanStatus.statusCode", Kind: Slug},
			{Name: "reason", Path: "scanStatus.reason", Kind: Slug},
			{Name: "scanned_at", Path: "lastScannedAt", Kind: Time},
			{Name: "tags", Path: "resourceMetadata.ecrImage.tags", Kind: Label, List: true},
			{Name: "last_in_use_at", Path: "resourceMetadata.ecrImage.lastInUseAt", Kind: Time},
			{Name: "in_use_count", Path: "resourceMetadata.ecrImage.inUseCount", Kind: Number},
		},
	},
	{
		// It counts critical, high and medium, and the rest only in all.
		Service: "inspector2", Command: "list-finding-aggregations", Node: "image_counts", Items: "responses[].awsEcrContainerAggregation", Owner: "accountId",
		Extra:  []string{"--aggregation-type", "AWS_ECR_CONTAINER", "--account-ids", `[{"comparison":"EQUALS","value":"{account}"}]`},
		Action: "inspector2:ListFindingAggregations", OnRequest: true, Optional: true,
		Fields: []Field{
			{Name: "resource", Path: "resourceId", Kind: ARN},
			{Name: "critical", Path: "severityCounts.critical", Kind: Number},
			{Name: "high", Path: "severityCounts.high", Kind: Number},
			{Name: "medium", Path: "severityCounts.medium", Kind: Number},
			{Name: "all", Path: "severityCounts.all", Kind: Number},
		},
	},
	{
		Service: "inspector2", Command: "list-findings", Node: "image_vulnerability", Items: "findings", Owner: "awsAccountId",
		Given: []string{"--filter-criteria"}, Action: "inspector2:ListFindings", OnRequest: true, Optional: true,
		Fields: []Field{
			{Name: "id", Path: "packageVulnerabilityDetails.vulnerabilityId", Kind: Label},
			{Name: "resource", Path: "resources[0].id", Kind: ARN},
			{Name: "severity", Path: "severity", Kind: Slug},
			{Name: "status", Path: "status", Kind: Slug},
			{Name: "packages", Path: vulnerablePackages, Kind: Software, List: true},
			{Name: "aliases", Path: "packageVulnerabilityDetails.relatedVulnerabilities", Kind: Label, List: true},
			{Name: "pushed_at", Path: "resources[0].details.awsEcrContainerImage.pushedAt", Kind: Time},
		},
	},
}

const ofImages = `"resourceType":[{"comparison":"EQUALS","value":"AWS_ECR_CONTAINER_IMAGE"}]`

// ImageFindings is the filter for the vulnerabilities with one of some names,
// in the images of one account. Each value is a comparison and a name.
func ImageFindings(account, field string, values ...[2]string) string {
	type match struct {
		Comparison string `json:"comparison"`
		Value      string `json:"value"`
	}
	filter := map[string][]match{"awsAccountId": {{"EQUALS", account}}, "resourceType": {{"EQUALS", "AWS_ECR_CONTAINER_IMAGE"}}, "findingStatus": {{"EQUALS", "ACTIVE"}}}
	for _, v := range values {
		filter[field] = append(filter[field], match{v[0], v[1]})
	}
	data, _ := json.Marshal(filter) // strings only
	return string(data)
}

// FindLookup finds a lookup by the name of its operation.
func FindLookup(name string) *Op {
	for i := range Lookups {
		if Lookups[i].Name() == name {
			return &Lookups[i]
		}
	}
	return nil
}

// Lookup finds the read that returns one type of item.
func Lookup(node string) *Op {
	for i := range Lookups {
		if Lookups[i].Node == node {
			return &Lookups[i]
		}
	}
	return nil
}
