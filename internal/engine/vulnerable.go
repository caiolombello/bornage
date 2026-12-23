package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

// Vulnerable asks about the images that run in a cluster, or that a registry
// keeps.
type Vulnerable struct {
	About string // one image or one vulnerability, everything when empty
	Scan  bool   // also examine with the local Trivy what nothing else did
}

// What bornage can say about an image. The third one is not good news.
const (
	vulnerable  = "vulnerable"
	noneKnown   = "none_known"
	notVerified = "not_verified"
)

const (
	imageFindings = "ecr describe-image-scan-findings"
	localScan     = "trivy image"
	imageType     = "kube_image"
	// staleDays is how old an examination without findings can be. New
	// vulnerabilities come out every day, so an old one proves nothing.
	staleDays = 7
	// discontinued starts the name of the finding with which Amazon Inspector
	// says that an operating system gets no more fixes.
	discontinued = "IN-DISCONTINUED"
	// shownUsers limits who is named next to an image.
	shownUsers = 5
)

// usedImage is one image on one platform, and what runs it.
type usedImage struct {
	catalog.Image
	ref      string // as the pod names it, with the digest when known
	platform string // empty when the node is not known
	users    []string
	kept     *kept // what the registry says, for an image that is not from a cluster
	verdict  verdict
}

// verdict is what one source knows about one image. Sources are never mixed:
// two scanners disagree on the same image, and the sum would be nobody's.
type verdict struct {
	source string
	by     string // digest or tag
	at     string
	ended  bool // the operating system gets no more fixes
	found  []catalog.Vulnerability
	// known is only set when something in the image was recognized and
	// examined, and why says what is missing otherwise.
	known bool
	why   string
	doubt string         // why the absence of one vulnerability would prove nothing
	cut   bool           // there is more than was read
	fixes bool           // the source says which version has the fix
	tally map[string]int // counts by severity, from a source that was not asked for more
}

func (v verdict) status() string {
	switch {
	case len(v.found) > 0 || len(v.tally) > 0:
		return vulnerable
	case v.known:
		return noneKnown
	}
	return notVerified
}

// clean decides whether an examination without findings proves anything. The
// same reasons decide it for one vulnerability that is not among the findings.
func (v verdict) clean(e *Engine, recognized, continuous bool) verdict {
	v.ended = v.ended || slices.ContainsFunc(v.found, func(f catalog.Vulnerability) bool { return strings.HasPrefix(f.ID, discontinued) })
	switch {
	case v.cut:
		v.doubt = "incomplete"
	case !recognized && len(v.found)+len(v.tally) == 0:
		v.doubt = "nothing_recognized"
	case v.ended: // the databases stop listing what is not fixed anymore
		v.doubt = "os_ended"
	case !continuous && !catalog.Fresh(v.at, e.now(), staleDays):
		v.doubt = "scan_old"
	}
	if len(v.found)+len(v.tally) == 0 {
		v.known, v.why = v.doubt == "", v.doubt
	}
	return v
}

// about keeps the findings with one name. Without any, the answer is only
// worth something when nothing speaks against it.
func (v verdict) about(id string) verdict {
	if v.status() == notVerified {
		return v
	}
	var found []catalog.Vulnerability
	for _, f := range v.found {
		if f.Is(id) {
			found = append(found, f)
		}
	}
	if v.found = found; len(found) == 0 {
		v.known, v.why = v.doubt == "", v.doubt
	}
	return v
}

func onlyAbout(images []*usedImage, about string) {
	if catalog.IsAdvisory(about) {
		for _, i := range images {
			i.verdict = i.verdict.about(about)
		}
	}
}

// VulnerableOperations returns what the command reads from AWS, for policy
// generation.
func VulnerableOperations() []*catalog.Op {
	return []*catalog.Op{catalog.Lookup("inspector_finding"), catalog.Lookup("image_index"), catalog.Lookup("image_coverage"), catalog.Lookup("image_counts"),
		catalog.Lookup("image_vulnerability"), catalog.Find(listRepositories), catalog.Find(listImages)}
}

// Vulnerable lists the images in use with their known vulnerabilities, or the
// vulnerabilities of one image, or the images with one vulnerability.
func (e *Engine) Vulnerable(ctx context.Context, clusters []config.Cluster, in Vulnerable) (report.Report, error) {
	if in.About != "" && !catalog.IsAdvisory(in.About) && catalog.ParseImage(in.About).Path == "" {
		return report.Report{}, ErrAbout
	}
	run := *e
	if in.Scan {
		run.Timeout = e.ScanTimeout
	}
	rep, err := surveyOf(ctx, &run, "vulnerable", clusters, clusterResult, nil, nil, func(ctx context.Context, k config.Cluster) report.Result {
		return run.vulnerableIn(ctx, k, in)
	})
	if err == nil && in.About != "" {
		rep.Filter = []string{"about=" + in.About}
	}
	return rep, err
}

var shortDigest = regexp.MustCompile(`^sha256:[0-9a-f]{6,64}$`)

func (e *Engine) vulnerableIn(ctx context.Context, k config.Cluster, in Vulnerable) report.Result {
	res := clusterResult(k)
	s, extra := e.estateOf(ctx, k, &res)
	if s == nil {
		return res
	}
	ops := []*catalog.Op{catalog.FindKube(kubePods), catalog.FindKube(kubeNodes), catalog.FindKube("kube cronjobs")}
	rows, sources := e.readEstate(ctx, s, ops, &lists{})
	g := newGraph(ops, rows, sources)
	g.reads = append(extra, sources...)
	images := inUse(g)
	total := len(images)
	if in.About != "" && !catalog.IsAdvisory(in.About) {
		images = slices.DeleteFunc(images, func(i *usedImage) bool { return !i.named(in.About) })
	}
	if len(images) > 0 {
		g.reads = append(g.reads, e.fromOperator(ctx, k, images))
		onlyAbout(images, in.About)
		if source, asked := e.fromECR(ctx, s, images); asked {
			g.reads = append(g.reads, source)
			onlyAbout(images, in.About)
		}
	}
	scanner := ""
	if in.Scan && unverified(images) > 0 {
		var source report.Source
		source, scanner = e.fromTrivy(ctx, s, images)
		g.reads = append(g.reads, source)
		onlyAbout(images, in.About)
	}
	g.account(&res)
	res.Observed = total
	if !g.complete("kube_pod") || unverified(images) > 0 {
		res.NotChecked = []string{imageType}
	}
	if len(images) == 0 && in.About != "" && !catalog.IsAdvisory(in.About) && g.complete("kube_pod") {
		res.Error = problem("not_found")
		return res
	}
	if in.About == "" {
		summary(&res, images)
	} else {
		detail(&res, images, in.About)
	}
	res.Note = strings.TrimSpace(imageNotes(images, in, scanner) + " " + res.Note)
	return res
}

// unverified counts the images that nothing vouches for yet.
func unverified(images []*usedImage) (n int) {
	for _, i := range images {
		if i.verdict.status() == notVerified {
			n++
		}
	}
	return n
}

// named tells whether the caller means this image: by reference with or
// without the digest, by repository, or by the start of the digest.
func (i *usedImage) named(about string) bool {
	if shortDigest.MatchString(about) {
		return strings.HasPrefix(i.Digest, about)
	}
	ask := catalog.ParseImage(about)
	return i.Path != "" && ask.Repository() == i.Repository() && (ask.Digest == "" || ask.Digest == i.Digest) && (ask.Tag == "" || ask.Tagged() == i.Tagged())
}

// inUse lists the images of the pods that have not ended, and of the cron jobs
// that will start some later.
func inUse(g *graph) []*usedImage {
	arch, count := map[string]string{}, map[string]int{}
	for _, row := range g.rows["kube_node"] {
		if a, ok := row.Get("architecture").(string); ok {
			arch[row[0].Value.(string)] = "linux/" + a
			count["linux/"+a]++
		}
	}
	only := ""
	if len(count) == 1 {
		for only = range count {
		}
	}
	type key struct{ ref, platform string }
	found := map[key]*usedImage{}
	var images []*usedImage
	add := func(ref, platform, user string) {
		platform = cmp.Or(platform, only)
		i := found[key{ref, platform}]
		if i == nil {
			i = &usedImage{Image: catalog.ParseImage(ref), ref: ref, platform: platform}
			if i.verdict.why = "no_source"; i.Path == "" {
				i.verdict.why = "name_withheld"
			}
			found[key{ref, platform}] = i
			images = append(images, i)
		}
		if !slices.Contains(i.users, user) {
			i.users = append(i.users, user)
		}
	}
	for _, row := range g.rows["kube_pod"] {
		if phase := row.Get("phase"); phase == "Succeeded" || phase == "Failed" {
			continue
		}
		node, _ := row.Get("node").(string)
		user, _ := row.Get("workload").(string)
		for _, ref := range texts(row.Get("running_images")) {
			add(ref, arch[node], cmp.Or(user, "pod/"+row[0].Value.(string)))
		}
	}
	running := map[string]*usedImage{}
	for _, i := range images {
		running[i.Tagged()] = i
	}
	for _, row := range g.rows["kube_cronjob"] {
		if row.Get("suspended") == true {
			continue
		}
		for _, ref := range texts(row.Get("images")) {
			user := row[0].Value.(string)
			if i := running[catalog.ParseImage(ref).Tagged()]; i != nil && i.Path != "" {
				i.users = append(i.users, user)
			} else {
				add(ref, "", user)
			}
		}
	}
	for _, i := range images {
		slices.Sort(i.users)
	}
	return images
}

// fromOperator uses the reports that the Trivy Operator keeps in the cluster.
func (e *Engine) fromOperator(ctx context.Context, k config.Cluster, images []*usedImage) report.Source {
	source := report.Source{Operation: catalog.Reports}
	var reports []catalog.Report
	cut, code := e.pages(ctx, k, catalog.FindKube(catalog.Reports).Kube, func(object json.RawMessage) bool {
		r, ok := catalog.ReadReport(object)
		reports = append(reports, r)
		return ok
	})
	source.Observed, source.Truncated, source.Error = len(reports), cut, problem(code)
	if code != "" {
		return source
	}
	// The newest first, because several workloads can use one image.
	slices.SortStableFunc(reports, func(a, b catalog.Report) int { return strings.Compare(b.At, a.At) })
	for _, i := range images {
		if i.Path == "" {
			continue
		}
		by := "digest"
		at := slices.IndexFunc(reports, func(r catalog.Report) bool { return i.Digest != "" && i.Digest == r.Image.Digest })
		if at < 0 {
			by = "tag"
			at = slices.IndexFunc(reports, func(r catalog.Report) bool {
				return r.Image.Path != "" && r.Image.Tagged() == i.Tagged() && (i.Digest == "" || r.Image.Digest == "")
			})
		}
		if at >= 0 {
			r := reports[at]
			i.verdict = verdict{source: "trivy_operator", by: by, at: r.At, ended: r.Ended, found: r.Vulnerabilities, fixes: true}.
				clean(e, r.OS != "", false)
		} else if slices.ContainsFunc(reports, func(r catalog.Report) bool { return r.Image.Path != "" && r.Image.Tagged() == i.Tagged() }) {
			// The tag moved between the report and the pod.
			i.verdict = verdict{source: "trivy_operator", why: "report_for_another_digest"}
		}
	}
	return source
}

// summary has one record for each image.
func summary(res *report.Result, images []*usedImage) {
	order := []string{vulnerable, notVerified, noneKnown}
	type line struct {
		rank   int
		counts map[string]int
		image  *usedImage
	}
	var lines []line
	byStatus := map[string]int{}
	for _, i := range images {
		counts, _ := i.verdict.counts()
		byStatus[i.verdict.status()]++
		lines = append(lines, line{slices.Index(order, i.verdict.status()), counts, i})
	}
	slices.SortStableFunc(lines, func(a, b line) int {
		by := cmp.Compare(a.rank, b.rank)
		for _, s := range catalog.Severities {
			by = cmp.Or(by, cmp.Compare(b.counts[s], a.counts[s]))
		}
		return cmp.Or(by, strings.Compare(a.image.ref, b.image.ref), strings.Compare(a.image.platform, b.image.platform))
	})
	for _, status := range order {
		if byStatus[status] > 0 {
			res.ByType = append(res.ByType, report.Record{{Name: "type", Value: imageType}, {Name: "status", Value: status}, {Name: "count", Value: byStatus[status]}})
		}
	}
	for _, l := range lines {
		i, v := l.image, l.image.verdict
		counts, fixable := v.counts()
		row := report.Record{{Name: "image", Value: i.shown()}, {Name: "digest", Value: maybe(short(i.Digest))}, {Name: "platform", Value: maybe(i.platform)}, {Name: "status", Value: v.status()}}
		for _, s := range catalog.Severities {
			var n any
			if v.status() != notVerified {
				n = counts[s]
			}
			row = append(row, report.Cell{Name: s, Value: n})
		}
		var fix any
		if v.fixes && v.status() != notVerified {
			fix = fixable
		}
		res.Records = append(res.Records, append(row, report.Cell{Name: "fixable", Value: fix}, report.Cell{Name: "os_ended", Value: v.ended}, report.Cell{Name: "source", Value: maybe(v.source)},
			report.Cell{Name: "matched_by", Value: maybe(v.by)}, report.Cell{Name: "scanned_at", Value: maybe(v.at)}, report.Cell{Name: "why", Value: maybe(v.why)},
			report.Cell{Name: "used_by", Value: i.users[:min(len(i.users), shownUsers)]}, report.Cell{Name: "used_by_count", Value: len(i.users)}))
	}
	res.Matched = len(res.Records)
}

// counts has the number of different vulnerabilities by severity, and how many
// of the critical and high ones have a fix. One that sits in several packages
// counts once, with its worst severity.
func (v verdict) counts() (map[string]int, int) {
	type fact struct {
		severity int
		fixed    bool
	}
	seen := map[string]fact{}
	for _, f := range v.found {
		id := f.ID
		if id == catalog.Withheld || id == "" {
			id += " " + f.Package
		}
		have, known := seen[id]
		rank := slices.Index(catalog.Severities, f.Severity)
		if !known || rank < have.severity {
			have.severity = rank
		}
		have.fixed = have.fixed || f.Fixed != ""
		seen[id] = have
	}
	counts, fixable := map[string]int{}, 0
	for _, f := range seen {
		counts[catalog.Severities[f.severity]]++
		if f.fixed && f.severity < 2 {
			fixable++
		}
	}
	return counts, fixable
}

// detail has one record for each vulnerable package.
func detail(res *report.Result, images []*usedImage, about string) {
	advisory := catalog.IsAdvisory(about)
	type line struct {
		f     catalog.Vulnerability
		image *usedImage
	}
	var lines []line
	seen := map[string]bool{}
	for _, i := range images {
		for _, f := range i.verdict.found {
			if advisory && !f.Is(about) {
				continue
			}
			if key := fmt.Sprint(i.ref, " ", i.platform, f); !seen[key] {
				seen[key] = true
				lines = append(lines, line{f, i})
			}
		}
	}
	slices.SortStableFunc(lines, func(a, b line) int {
		fixed := func(l line) int { return map[bool]int{true: 0, false: 1}[l.f.Fixed != ""] }
		return cmp.Or(cmp.Compare(slices.Index(catalog.Severities, a.f.Severity), slices.Index(catalog.Severities, b.f.Severity)), cmp.Compare(fixed(a), fixed(b)),
			strings.Compare(a.f.ID, b.f.ID), strings.Compare(a.f.Package, b.f.Package), strings.Compare(a.image.ref, b.image.ref))
	})
	count := map[string]int{}
	for _, l := range lines {
		count[l.f.Severity]++
		row := report.Record{{Name: "id", Value: l.f.ID}, {Name: "severity", Value: l.f.Severity}, {Name: "package", Value: maybe(l.f.Package)},
			{Name: "installed", Value: maybe(l.f.Installed)}, {Name: "fixed_in", Value: maybe(l.f.Fixed)}, {Name: "image", Value: l.image.shown()}, {Name: "platform", Value: maybe(l.image.platform)}}
		if l.image.kept != nil {
			row = append(row, l.image.kept.cells(l.image, advisory)...)
		} else if advisory {
			row = append(row, report.Cell{Name: "used_by", Value: l.image.users[:min(len(l.image.users), shownUsers)]}, report.Cell{Name: "used_by_count", Value: len(l.image.users)})
		}
		res.Records = append(res.Records, row)
	}
	for _, s := range catalog.Severities {
		if count[s] > 0 {
			res.ByType = append(res.ByType, report.Record{{Name: "type", Value: "vulnerability"}, {Name: "severity", Value: s}, {Name: "count", Value: count[s]}})
		}
	}
	res.Matched = len(res.Records)
}

func (i *usedImage) shown() string {
	if i.Path == "" {
		return catalog.Withheld
	}
	if i.kept != nil { // the scope says which registry
		return i.Path
	}
	return i.Written()
}

func short(digest string) string { return digest[:min(len(digest), 19)] }

func maybe(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// imageNotes says what the counts leave out.
func imageNotes(images []*usedImage, in Vulnerable, scanner string) string {
	var notes []string
	if n := unverified(images); n > 0 {
		why := map[string]int{}
		for _, i := range images {
			if v := i.verdict; v.status() == notVerified {
				why[v.why]++
			}
		}
		var reasons []string
		for reason, count := range why {
			reasons = append(reasons, fmt.Sprintf("%s %d", reason, count))
		}
		slices.Sort(reasons)
		notes = append(notes, fmt.Sprintf("%d of %d images were not verified (%s). That does not mean they have no vulnerabilities.", n, len(images), strings.Join(reasons, ", ")))
		if why["unconfirmed"] > 0 {
			notes = append(notes, "Unconfirmed means that Amazon Inspector lists nothing. It does so too when it recognized nothing in an image, and for some minutes after a push.")
		}
		if stored := images[0].kept != nil; stored && !in.Scan && (in.About == "" || catalog.IsAdvisory(in.About)) {
			notes = append(notes, "Trivy on this machine can examine one that you name, with --scan or scan: true.")
		} else if stored && !in.Scan {
			notes = append(notes, "Trivy on this machine can examine them, with --scan or scan: true. It downloads the images.")
		} else if !in.Scan {
			notes = append(notes, "Trivy on this machine can examine them, with --scan or scan: true. It downloads the images and installs nothing in the cluster.")
		} else if why["scan_old"] > 0 {
			notes = append(notes, fmt.Sprintf("An examination older than %d days proves nothing, and neither does one with such an old database.", staleDays))
		}
		if in.Scan && why["deadline_or_cancelled"] > 0 {
			notes = append(notes, "Run it again to go on. What was examined is remembered by Trivy.")
		}
	}
	has := func(match func(verdict) bool) bool {
		return slices.ContainsFunc(images, func(i *usedImage) bool { return i.verdict.status() != notVerified && match(i.verdict) })
	}
	if has(func(v verdict) bool { return v.source == "ecr_basic" }) {
		notes = append(notes, "Basic scanning in ECR looks at packages of the operating system only, and does not say which version has the fix.")
	}
	if has(func(v verdict) bool { return v.by == "tag" }) {
		notes = append(notes, "Images matched by tag can differ from what runs.")
	}
	if has(func(v verdict) bool { return v.cut }) {
		notes = append(notes, "Some findings were left out, so counts are a minimum.")
	}
	if has(func(v verdict) bool { counts, _ := v.counts(); return counts["unknown"] > 0 }) {
		notes = append(notes, "Unknown means that the source gives no severity, not that it is low.")
	}
	if scanner != "" {
		notes = append(notes, scanner)
	}
	return strings.Join(notes, " ")
}
