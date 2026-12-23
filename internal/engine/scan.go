package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

var repositoryPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{1,255}$`)

// scanStates are the answers of ECR that mean there is nothing to read, or not
// yet. ACTIVE and COMPLETE are the other two.
var scanStates = []string{"IN_PROGRESS", "PENDING", "FAILED", "UNSUPPORTED_IMAGE", "SCAN_ELIGIBILITY_EXPIRED", "FINDINGS_UNAVAILABLE", "LIMIT_EXCEEDED", "IMAGE_ARCHIVED", "IMAGE_SIZE_EXCEEDED"}

// fromECR asks the registry about the images that come from it, by digest.
// The answer is that of Amazon Inspector when the registry uses it, and that
// of basic scanning otherwise. Only the registry of the linked target is
// asked, because that is the account the caller allowed.
func (e *Engine) fromECR(ctx context.Context, s *kubeState, images []*usedImage) (report.Source, bool) {
	source := report.Source{Operation: imageFindings}
	if s.target == nil {
		return source, false
	}
	var ask []*usedImage
	for _, i := range images {
		if s.owns(i) && i.verdict.status() == notVerified && i.Digest != "" && repositoryPattern.MatchString(i.Path) {
			ask = append(ask, i)
		}
	}
	if len(ask) > callLimit {
		for _, i := range ask[callLimit:] {
			i.verdict = verdict{source: "ecr", why: "too_many_images"}
		}
		ask, source.Truncated = ask[:callLimit], true
	}
	var lock sync.Mutex
	each(len(ask), e.Workers, func(n int) {
		v, code := e.scannedInECR(ctx, *s.target, ask[n])
		ask[n].verdict = v
		lock.Lock()
		defer lock.Unlock()
		switch code {
		case "":
			source.Observed++
		case "not_scanned", "gone": // facts about one image
		default:
			source.Error = problem(code)
		}
	})
	return source, len(ask) > 0
}

// owns tells whether an image is in the private registry of the linked target.
func (s *kubeState) owns(i *usedImage) bool {
	account, region, ok := i.ECR()
	return ok && s.target != nil && account == s.target.Account && region == s.target.Region
}

// opens tells whether the scanner may sign in with the profile of the target.
// That is for its own registry, and for the one in the same Region where AWS
// keeps what every EKS cluster runs. Nothing else is read with that profile.
func (s *kubeState) opens(i *usedImage) bool {
	_, region, _ := i.ECR()
	return s.owns(i) || s.target != nil && i.FromEKS() && region == s.target.Region
}

func (e *Engine) scannedInECR(ctx context.Context, t config.Target, i *usedImage) (verdict, string) {
	v, code := e.findings(ctx, t, i.Path, i.Digest)
	if v.known || len(v.found) > 0 || (code != "not_scanned" && v.why != "unsupported_image") {
		return v, code
	}
	// Perhaps a list of images for several platforms, which ECR does not scan.
	child, denied := e.onPlatform(ctx, t, i)
	if child == "" {
		if denied {
			v.why = "multi_platform_unknown"
		}
		return v, code
	}
	return e.findings(ctx, t, i.Path, child)
}

// findings reads what ECR says about one digest.
func (e *Engine) findings(ctx context.Context, t config.Target, repository, digest string) (verdict, string) {
	inspector, basic := catalog.Lookup("inspector_finding"), catalog.Lookup("ecr_finding")
	v := verdict{source: "ecr", by: "digest"}
	args := append([]string{"ecr", inspector.Command, "--repository-name", repository, "--image-id", "imageDigest=" + digest}, paging(false, false, 0)...)
	data, code := e.aws(ctx, t, append(args, "--query", findingsQuery(inspector, basic))...)
	if code != "" {
		v.why = code
		return v, code
	}
	var reply struct {
		Status   string           `json:"status"`
		At       string           `json:"at"`
		More     *bool            `json:"more"`
		Enhanced []map[string]any `json:"enhanced"`
		Basic    []map[string]any `json:"basic"`
		Read     bool             `json:"read"`
	}
	if !decode(data, &reply) || reply.More == nil {
		v.why = "invalid_response"
		return v, v.why
	}
	continuous := reply.Status == "ACTIVE"
	if !continuous && reply.Status != "COMPLETE" {
		v.why = "scan_unavailable"
		if slices.Contains(scanStates, reply.Status) {
			v.why = strings.ToLower(reply.Status)
		}
		return v, ""
	}
	v.at, v.cut = catalog.Instant(reply.At), *reply.More
	rows, okE := validate(reply.Enhanced, read{op: inspector, fields: allFields(inspector)})
	plain, okB := validate(reply.Basic, read{op: basic, fields: allFields(basic)})
	if !okE || !okB {
		v.why = "invalid_response"
		return v, v.why
	}
	if v.source, v.fixes = "ecr_basic", false; continuous || len(rows) > 0 {
		v.source, v.fixes = "inspector", true
	}
	for _, r := range rows {
		if text(r, "status") != "ACTIVE" { // suppressed by a rule of the account, or closed
			continue
		}
		for _, p := range texts(r.Get("packages")) {
			v.found = append(v.found, fromInspector(r, p))
		}
	}
	for _, r := range plain {
		v.found = append(v.found, catalog.Vulnerability{ID: text(r, "id"), Severity: text(r, "severity"), Package: text(r, "package"), Installed: text(r, "installed")}.Clean())
	}
	if v.source == "ecr_basic" {
		return v.clean(e, reply.Read, continuous), ""
	}
	// Inspector says ACTIVE and lists nothing for an image without a package,
	// and also right after a push, before its findings show up. A finding that
	// is closed proves that it recognized something.
	if v = v.clean(e, len(rows) > 0, continuous); v.why == "nothing_recognized" && reply.Read {
		v.why, v.doubt = "unconfirmed", "unconfirmed"
	}
	return v, ""
}

func text(r report.Record, name string) string { s, _ := r.Get(name).(string); return s }

// fromInspector reads one package of a finding.
func fromInspector(r report.Record, p string) catalog.Vulnerability {
	f := catalog.Vulnerability{ID: text(r, "id"), Severity: text(r, "severity"), Aliases: texts(r.Get("aliases"))}
	if parts := strings.Split(p, "|"); len(parts) == 4 {
		f.Package, f.Installed, f.Fixed = parts[0], parts[1], strings.TrimPrefix(parts[3], "NotAvailable")
		if parts[2] != "" {
			f.Installed += "-" + parts[2]
		}
	} else {
		f.Package = catalog.Withheld
	}
	return f.Clean()
}

func findingsQuery(inspector, basic *catalog.Op) string {
	return "{status:imageScanStatus.status,at:imageScanFindings.imageScanCompletedAt,read:imageScanFindings!=`null`,more:NextToken!=`null`,enhanced:" +
		items(inspector, allFields(inspector)) + ",basic:" + items(basic, allFields(basic)) + "}"
}

// onPlatform finds the image for one platform in a list of them. It is empty
// when the digest is not a list. The second result tells that nobody knows.
func (e *Engine) onPlatform(ctx context.Context, t config.Target, i *usedImage) (string, bool) {
	op := catalog.Lookup("image_index")
	args := append([]string{op.Service, op.Command, "--repository-name", i.Path, "--image-ids", "imageDigest=" + i.Digest}, op.Extra...)
	data, code := e.aws(ctx, t, append(args, "--query", "images[0].imageManifest")...)
	var manifest *string
	if code != "" || !decode(data, &manifest) {
		return "", true
	}
	if manifest == nil {
		return "", false
	}
	list := members(*manifest)
	if len(list) == 0 {
		return "", false
	}
	for _, m := range list {
		if m.system == i.platform {
			return m.digest, false
		}
	}
	return "", true
}

// member is one image on a list for several platforms. The variant is only
// part of the platform, because nodes do not name one.
type member struct{ digest, system, variant string }

func members(manifest string) (out []member) {
	var index struct {
		Manifests []struct {
			Digest   string `json:"digest"`
			Platform struct {
				OS           string `json:"os"`
				Architecture string `json:"architecture"`
				Variant      string `json:"variant"`
			} `json:"platform"`
		} `json:"manifests"`
	}
	if json.Unmarshal([]byte(manifest), &index) != nil {
		return nil
	}
	for _, m := range index.Manifests {
		if system := m.Platform.OS + "/" + m.Platform.Architecture; catalog.IsDigest(m.Digest) && platformPattern.MatchString(system) {
			if !variantPattern.MatchString(m.Platform.Variant) {
				m.Platform.Variant = ""
			}
			out = append(out, member{m.Digest, system, m.Platform.Variant})
		}
	}
	return out
}

var (
	platformPattern = regexp.MustCompile(`^[a-z0-9]{1,20}/[a-z0-9_]{1,20}$`)
	variantPattern  = regexp.MustCompile(`^[a-z0-9.]{1,20}$`)
)

// oldestTrivy has the fixes for the known vulnerabilities of Trivy itself that
// a hostile image or registry could use. It is also newer than the releases of
// March 2026 that carried malware (GHSA-69fq-xp46-6x23).
var oldestTrivy = [2]int{0, 72}

// quiet keeps Trivy from calling anyone but the registries and the source of
// its database.
var quiet = []string{"--quiet", "--skip-version-check", "--disable-telemetry"}

type trivyVersion struct {
	Version  string
	Database struct {
		Updated string `json:"UpdatedAt"`
	} `json:"VulnerabilityDB"`
}

func (e *Engine) trivyVersion(ctx context.Context) (v trivyVersion, code string) {
	data, code := e.start(ctx, "trivy", "version", "--format", "json")
	if code == "" && !decode(data, &v) {
		code = "invalid_response"
	}
	return v, code
}

// fromTrivy examines the rest on this machine, one image at a time, because
// Trivy lets one process use its cache. It returns a note about the scanner.
func (e *Engine) fromTrivy(ctx context.Context, s *kubeState, images []*usedImage) (report.Source, string) {
	source := report.Source{Operation: localScan}
	version, code := e.trivyVersion(ctx)
	if code == "" && !recent(version.Version) {
		code = "unsupported_scanner"
	}
	if code != "" {
		source.Error = problem(code)
		return source, ""
	}
	// Once for all images, and only when the one here is out of date.
	_, failed := e.start(ctx, "trivy", append([]string{"image", "--download-db-only"}, quiet...)...)
	if version, code = e.trivyVersion(ctx); code != "" || catalog.Instant(version.Database.Updated) == "" {
		if source.Error = problem("scanner_database"); ctx.Err() != nil {
			source.Error = problem("deadline_or_cancelled")
		}
		return source, ""
	}
	at := catalog.Instant(version.Database.Updated)
	note := fmt.Sprintf("Trivy %s used its database of %s.", strings.TrimPrefix(version.Version, "v"), at)
	if failed != "" {
		note += " A newer one could not be downloaded."
	}
	for _, i := range images {
		if i.verdict.status() != notVerified || i.Path == "" {
			continue
		}
		v := e.scan(ctx, s, i, at)
		if v.why == "deadline_or_cancelled" {
			source.Truncated = true
		} else if v.known || len(v.found) > 0 {
			source.Observed++
		}
		i.verdict = v
	}
	return source, note
}

var trivyRelease = regexp.MustCompile(`^v?([0-9]{1,4})\.([0-9]{1,4})\.[0-9]{1,4}$`)

func recent(version string) bool {
	m := trivyRelease.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return major > oldestTrivy[0] || (major == oldestTrivy[0] && minor >= oldestTrivy[1])
}

type trivyReport struct {
	Metadata struct {
		OS struct {
			Ended bool `json:"EOSL"`
		}
	}
	Results []trivyResult
}

type trivyResult struct {
	Packages        []struct{}
	Vulnerabilities []struct {
		ID        string `json:"VulnerabilityID"`
		Package   string `json:"PkgName"`
		Installed string `json:"InstalledVersion"`
		Fixed     string `json:"FixedVersion"`
		Severity  string `json:"Severity"`
		// Names that others gave to the same one, when the source has them.
		Aliases []string `json:"VendorIDs"`
	}
}

func (e *Engine) scan(ctx context.Context, s *kubeState, i *usedImage, at string) verdict {
	v := verdict{source: "trivy", by: "digest", fixes: true}
	if i.Digest == "" {
		v.by = "tag"
	}
	if s.opens(i) {
		ctx = withProfile(ctx, s.target.Profile)
	}
	look := func(packages bool) (trivyReport, string) {
		args := append([]string{"image", "--image-src=remote", "--scanners=vuln", "--format=json", "--skip-db-update", "--list-all-pkgs=" + strconv.FormatBool(packages)}, quiet...)
		if i.platform != "" {
			args = append(args, "--platform="+i.platform)
		}
		data, code := e.start(ctx, "trivy", append(args, "--", i.Pull())...)
		var r trivyReport
		if code == "" && !decode(data, &r) {
			code = "invalid_response"
		}
		return r, code
	}
	r, code := look(false)
	for _, part := range r.Results {
		for _, f := range part.Vulnerabilities {
			v.found = append(v.found, catalog.Vulnerability{ID: f.ID, Severity: f.Severity, Package: f.Package, Installed: f.Installed, Fixed: f.Fixed, Aliases: f.Aliases}.Clean())
		}
	}
	recognized := false
	if code == "" && len(v.found) == 0 { // did it find anything to look at?
		r, code = look(true)
		recognized = slices.ContainsFunc(r.Results, func(p trivyResult) bool { return len(p.Packages) > 0 })
	}
	if code != "" {
		v.found, v.why = nil, code // an answer that broke off halfway counts for nothing
		return v
	}
	// What counts is how new the database is, not the clock of the scan.
	v.at, v.ended = at, r.Metadata.OS.Ended
	return v.clean(e, recognized, false)
}
