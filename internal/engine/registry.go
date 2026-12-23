package engine

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

const (
	listRepositories = "ecr describe-repositories"
	listImages       = "ecr describe-images"
	listCoverage     = "inspector2 list-coverage"
	imageCounts      = "inspector2 list-finding-aggregations"
	listFindings     = "inspector2 list-findings"
	readIndex        = "ecr batch-get-image"
	inspectorNote    = "What Amazon Inspector knows about the registry was not read. It needs inspector2:ListCoverage, inspector2:ListFindingAggregations and inspector2:ListFindings, which bornage policy --vulnerable prints, and Inspector has to be on for this account."

	storedType = "ecr_image"
	// lookLimit is how many images one name can stand for before the rest is
	// left out. The newest come first.
	lookLimit = 20
	// indexBatch is how many lists of images one call returns.
	indexBatch = 50
)

// kept is what a registry says about an image it keeps.
type kept struct {
	tags   []string // its own, and those of the lists it is on
	lists  []string // digests of those lists
	pushed string
	pulled any
	inUse  any // how many tasks and pods Inspector saw it in
}

// cells are the columns that tell which image it is. The tag alone does not,
// because it stands for one image on each platform.
func (k *kept) cells(i *usedImage, all bool) []report.Cell {
	digest := report.Cell{Name: "digest", Value: short(i.Digest)}
	if !all {
		return []report.Cell{digest}
	}
	return []report.Cell{{Name: "tags", Value: k.tags[:min(len(k.tags), shownUsers)]}, {Name: "tags_count", Value: len(k.tags)}, digest,
		{Name: "pushed_at", Value: maybe(k.pushed)}, {Name: "last_pulled_at", Value: k.pulled}, {Name: "in_use_count", Value: k.inUse}}
}

// means tells whether the caller asked for this image: by repository, with or
// without a tag or digest, or by the start of a digest. The digest can also be
// the one of a list it is on.
func (k *kept) means(i *usedImage, ask catalog.Image, digest string) bool {
	digests := append([]string{i.Digest}, k.lists...)
	if digest != "" {
		return slices.ContainsFunc(digests, func(d string) bool { return strings.HasPrefix(d, digest) })
	}
	return ask.Path == i.Path && (ask.Tag == "" || slices.Contains(k.tags, ask.Tag)) && (ask.Digest == "" || slices.Contains(digests, ask.Digest))
}

// inRegistry reads a name the way someone writes it who has one registry in
// mind: shop/web:1.4 is not on Docker Hub. ok is false for another registry.
func inRegistry(about string, t config.Target) (i catalog.Image, ok bool) {
	i = catalog.ParseImage(about)
	if account, region, private := i.ECR(); private {
		return i, account == t.Account && region == t.Region
	}
	name, _, _ := strings.Cut(about, "@")
	host, _, nested := strings.Cut(name, "/")
	switch {
	case !nested: // library/ was added
		i.Path = strings.TrimPrefix(i.Path, "library/")
	case strings.Contains(host, ":"):
		return i, false
	case i.Registry != "docker.io" || strings.HasPrefix(name, "docker.io/"): // a repository can have a dot in its name
		i.Path = host + "/" + i.Path
	}
	return i, true
}

// VulnerableInRegistry answers for the images that the Amazon ECR of a target
// keeps, whether something runs them or not.
func (e *Engine) VulnerableInRegistry(ctx context.Context, targets []config.Target, in Vulnerable) (report.Report, error) {
	if in.About != "" && !catalog.IsAdvisory(in.About) && !shortDigest.MatchString(in.About) && catalog.ParseImage(in.About).Path == "" {
		return report.Report{}, ErrAbout
	}
	run := *e
	if in.Scan {
		if in.About == "" || catalog.IsAdvisory(in.About) {
			return report.Report{}, ErrScan
		}
		run.Timeout = e.ScanTimeout
	}
	rep, err := run.survey(ctx, "vulnerable", targets, nil, nil, func(ctx context.Context, t config.Target) report.Result {
		return run.registry(ctx, t, in)
	})
	if err == nil && in.About != "" {
		rep.Filter = []string{"about=" + in.About}
	}
	return rep, err
}

func (e *Engine) registry(ctx context.Context, t config.Target, in Vulnerable) report.Result {
	res := report.Result{Scope: scope(t)}
	if code := e.attest(ctx, t); code != "" {
		res.Error = problem(code)
		return res
	}
	named := in.About != "" && !catalog.IsAdvisory(in.About)
	ask, digest := catalog.Image{}, ""
	if named {
		if shortDigest.MatchString(in.About) {
			digest = in.About
		} else if i, ok := inRegistry(in.About, t); ok {
			ask = i
		} else {
			res.Error = problem("not_found")
			return res
		}
	}
	r := &registry{lists: &lists{}, target: t}
	reads := []read{r.read(catalog.Find(listRepositories)), r.read(catalog.Find(listImages))}
	if ask.Path != "" {
		reads[1].only = func(repository string) bool { return repository == ask.Path }
	}
	if !named {
		reads = append(reads, r.read(catalog.Lookup("image_coverage")), r.read(catalog.Lookup("image_counts")))
	}
	if catalog.IsAdvisory(in.About) {
		for _, filter := range []string{
			catalog.ImageFindings(t.Account, "vulnerabilityId", [2]string{"EQUALS", in.About}, [2]string{"PREFIX", discontinued}),
			catalog.ImageFindings(t.Account, "relatedVulnerabilities", [2]string{"EQUALS", in.About}),
		} {
			one := r.read(catalog.Lookup("image_vulnerability"))
			one.given = []string{one.op.Given[0], filter}
			reads = append(reads, one)
		}
	}
	rows, sources := e.readEach(ctx, t, reads)
	r.rows, r.sources = map[string][]report.Record{}, map[string]report.Source{}
	for i, s := range sources {
		r.rows[s.Operation] = append(r.rows[s.Operation], rows[i]...)
		if had, ok := r.sources[s.Operation]; ok { // the worse of two
			s.Error, s.Truncated = cmp.Or(had.Error, s.Error), had.Truncated || s.Truncated
		}
		r.sources[s.Operation] = s
	}
	r.collect()
	g := &graph{}
	if source, asked := e.join(ctx, r); asked {
		sources = append(sources, source)
	}
	images := r.images
	total := len(images)
	scanner, lost := "", ""
	if named {
		images = slices.DeleteFunc(slices.Clone(images), func(i *usedImage) bool { return !i.kept.means(i, ask, digest) })
		switch {
		case len(images) > 0:
		case r.onlyList(ask, digest):
			lost = "This name is a list of images for several platforms, and none of its images is known. "
		case r.complete(listImages):
			res.Error = problem("not_found")
			return res
		}
		sources = append(sources, e.look(ctx, t, images)...)
		if in.Scan && unverified(images) > 0 {
			var source report.Source
			source, scanner = e.fromTrivy(ctx, &kubeState{target: &t}, images)
			sources = append(sources, source)
		}
	} else {
		if !r.judge(e, in.About) { // basic scanning only, so Inspector is not missed
			sources = slices.DeleteFunc(sources, declined)
		}
		if catalog.IsAdvisory(in.About) {
			sources = append(sources, e.basic(ctx, t, images, in.About)...)
		}
	}
	g.reads = sources
	g.account(&res)
	res.Observed = total
	if !r.complete(listImages) || unverified(images) > 0 || lost != "" {
		res.NotChecked = []string{storedType}
	}
	if in.About == "" {
		stock(&res, images)
	} else {
		detail(&res, images, in.About)
	}
	res.Note = strings.TrimSpace(lost + imageNotes(images, in, scanner) + " " + res.Note)
	return res
}

type place struct{ repository, digest string }

// registry is what one run knows about the registry of one target.
type registry struct {
	target  config.Target
	lists   *lists
	rows    map[string][]report.Record // by operation
	sources map[string]report.Source
	images  []*usedImage
	at      map[place]*usedImage
	index   []place // lists of images for several platforms
	basic   map[place]report.Record
}

func (r *registry) read(op *catalog.Op) read {
	return read{op: op, fields: allFields(op), lists: r.lists, partial: true}
}

func (r *registry) complete(operation string) bool {
	s, asked := r.sources[operation]
	return asked && s.Error == nil && !s.Truncated
}

// located takes the ARN apart that Inspector gives an image.
func located(row report.Record) (place, bool) {
	_, rest, ok := strings.Cut(text(row, "resource"), ":repository/")
	at := strings.LastIndex(rest, "/")
	if !ok || at < 0 || !catalog.IsDigest(rest[at+1:]) {
		return place{}, false
	}
	return place{rest[:at], rest[at+1:]}, true
}

var (
	indexTypes = []string{"application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"}
	imageTypes = []string{"application/vnd.docker.container.image.v1+json", "application/vnd.oci.image.config.v1+json"}
	// attached is the tag of a signature, which looks like an image otherwise.
	attached = regexp.MustCompile(`^sha256-[0-9a-f]{64}(\.[a-z]+)?$`)
)

// collect lists the images. ECR names them, and Inspector adds those that the
// limit of calls or a missing permission left out. When nothing was left out,
// an image that only Inspector names has been deleted: it goes on calling those
// active for a while.
func (r *registry) collect() {
	all := r.complete(listImages)
	r.at, r.basic = map[place]*usedImage{}, map[place]report.Record{}
	left := map[place]bool{}
	for _, row := range r.rows[listImages] {
		p := place{text(row, "repository_name"), text(row, "image_digest")}
		tags, kind := texts(row.Get("image_tags")), text(row, "artifact_media_type")
		switch {
		case slices.Contains(indexTypes, text(row, "media_type")):
			r.index = append(r.index, p)
			left[p] = true
		case kind != "" && !slices.Contains(imageTypes, kind), len(tags) > 0 && !slices.ContainsFunc(tags, func(tag string) bool { return !attached.MatchString(tag) }):
			left[p] = true // a chart, a signature
		default:
			i := r.add(p)
			i.kept.tags, i.kept.pushed, i.kept.pulled = slices.Clone(tags), text(row, "pushed_at"), row.Get("last_pulled_at")
			r.basic[p] = row
		}
	}
	for _, row := range r.rows[listCoverage] {
		p, ok := located(row)
		if !ok || left[p] {
			continue
		}
		i := r.at[p]
		if i == nil {
			if all || text(row, "status") != "ACTIVE" {
				continue // perhaps not an image at all, and counted as not read
			}
			i = r.add(p)
			i.kept.tags = slices.Clone(texts(row.Get("tags")))
		}
		i.kept.inUse = row.Get("in_use_count")
	}
	for _, row := range r.rows[listFindings] {
		if p, ok := located(row); ok && r.at[p] == nil && !all {
			r.add(p).kept.pushed = text(row, "pushed_at")
		}
	}
}

func (r *registry) add(p place) *usedImage {
	host := fmt.Sprintf("%s.dkr.ecr.%s.amazonaws.com/%s", r.target.Account, r.target.Region, p.repository)
	for _, row := range r.rows[listRepositories] {
		if row.Get("repository_name") == p.repository {
			host = cmp.Or(text(row, "repository_uri"), host)
		}
	}
	i := &usedImage{Image: catalog.ParseImage(host + "@" + p.digest), kept: &kept{}}
	i.verdict.why = "no_source"
	r.at[p], r.images = i, append(r.images, i)
	return i
}

// join gives the images on a list its tags. ECR and Inspector report them
// without any, and the list, which has the tag, is never scanned. What is on a
// list for no platform is an attestation and not an image.
func (e *Engine) join(ctx context.Context, r *registry) (report.Source, bool) {
	source := report.Source{Operation: readIndex}
	by := map[string][]string{}
	var repositories []string
	for _, p := range r.index {
		if by[p.repository] == nil {
			repositories = append(repositories, p.repository)
		}
		by[p.repository] = append(by[p.repository], p.digest)
	}
	type batch struct {
		repository string
		digests    []string
	}
	var batches []batch
	for _, name := range repositories {
		for part := range slices.Chunk(by[name], indexBatch) {
			batches = append(batches, batch{name, part})
		}
	}
	if len(batches) > callLimit {
		batches, source.Truncated = batches[:callLimit], true
	}
	answers, codes := make([]map[string][]member, len(batches)), make([]string, len(batches))
	each(len(batches), e.Workers, func(n int) {
		answers[n], codes[n] = e.onLists(ctx, r.target, batches[n].repository, batches[n].digests)
	})
	tags := map[place][]string{}
	for _, row := range r.rows[listImages] {
		tags[place{text(row, "repository_name"), text(row, "image_digest")}] = texts(row.Get("image_tags"))
	}
	for n, b := range batches {
		if codes[n] != "" && codes[n] != "gone" {
			source.Error = problem(codes[n])
		}
		source.Observed += len(answers[n])
		for list, members := range answers[n] {
			for _, m := range members {
				at := place{b.repository, m.digest}
				i := r.at[at]
				if i == nil {
					continue
				}
				if m.system == "unknown/unknown" {
					r.images = slices.DeleteFunc(r.images, func(o *usedImage) bool { return o == i })
					delete(r.at, at)
					continue
				}
				i.platform = strings.TrimSuffix(m.system+"/"+m.variant, "/")
				i.kept.lists = add(i.kept.lists, list)
				i.kept.tags = add(i.kept.tags, tags[place{b.repository, list}]...)
			}
		}
	}
	for _, i := range r.images {
		if len(i.kept.tags) > 0 {
			i.Tag = i.kept.tags[0]
		}
		// It orders the records: what has a tag first.
		i.ref = fmt.Sprintf("%s %t %s %s", i.Path, len(i.kept.tags) == 0, i.Tag, i.Digest)
	}
	return source, len(batches) > 0
}

// onLists reads what several lists of images of one repository hold.
func (e *Engine) onLists(ctx context.Context, t config.Target, repository string, digests []string) (map[string][]member, string) {
	op := catalog.Lookup("image_index")
	args := []string{op.Service, op.Command, "--repository-name", repository, "--image-ids"}
	for _, d := range digests {
		args = append(args, "imageDigest="+d)
	}
	data, code := e.aws(ctx, t, append(append(args, op.Extra...), "--query", "images[].[imageId.imageDigest,imageManifest]")...)
	if code != "" {
		return nil, code
	}
	var rows [][]string
	if !decode(data, &rows) {
		return nil, "invalid_response"
	}
	out := map[string][]member{}
	for _, row := range rows {
		if len(row) != 2 || !slices.Contains(digests, row[0]) {
			return nil, "invalid_response"
		}
		out[row[0]] = members(row[1])
	}
	return out, ""
}

// onlyList tells whether a name belongs to a list of images. When that list
// was not read, its tag is on no image, but it exists.
func (r *registry) onlyList(ask catalog.Image, digest string) bool {
	return slices.ContainsFunc(r.rows[listImages], func(row report.Record) bool {
		p := place{text(row, "repository_name"), text(row, "image_digest")}
		k := kept{tags: texts(row.Get("image_tags"))}
		return slices.Contains(r.index, p) && k.means(&usedImage{Image: catalog.Image{Path: p.repository, Digest: p.digest}}, ask, digest)
	})
}

// judge gives every image the answer of the source that scans it. About one
// vulnerability, an image with other findings has been examined, and does not
// have this one. The result tells whether Inspector was needed for that.
func (r *registry) judge(e *Engine, about string) (inspector bool) {
	coverage, counts := map[place]report.Record{}, map[place]map[string]int{}
	for _, row := range r.rows[listCoverage] {
		if p, ok := located(row); ok {
			coverage[p] = row
		}
	}
	for _, row := range r.rows[imageCounts] {
		if p, ok := located(row); ok {
			counts[p] = tallied(row, "all", "critical", "high", "medium")
		}
	}
	found := map[place][]catalog.Vulnerability{}
	ended := map[place]bool{}
	for _, row := range r.rows[listFindings] {
		p, ok := located(row)
		if !ok || text(row, "status") != "ACTIVE" {
			continue
		}
		if strings.HasPrefix(text(row, "id"), discontinued) {
			ended[p] = true
			continue
		}
		for _, name := range texts(row.Get("packages")) {
			found[p] = append(found[p], fromInspector(row, name))
		}
	}
	failure := func(operation string) (why string) {
		if s := r.sources[operation]; s.Error != nil {
			why = s.Error.Code
		} else if s.Truncated {
			why = "incomplete"
		}
		return why
	}
	for p, i := range r.at {
		row, own := coverage[p], r.basic[p]
		switch status := text(own, "scan_status"); {
		case len(found[p]) > 0:
			inspector = true
			i.verdict = verdict{source: "inspector", by: "digest", at: text(row, "scanned_at"), found: found[p], fixes: true}
		case row != nil:
			inspector = true
			v := verdict{source: "inspector", by: "digest", at: text(row, "scanned_at"), ended: ended[p]}
			if text(row, "status") != "ACTIVE" {
				v.why = cmp.Or(strings.ToLower(text(row, "reason")), "scan_unavailable")
				i.verdict = v
				continue
			}
			v.tally = counts[p]
			if v = v.clean(e, false, true); len(v.tally) == 0 {
				v.why, v.doubt = "unconfirmed", "unconfirmed"
				if code := failure(imageCounts); code != "" {
					v.why = code
				}
			} else if catalog.IsAdvisory(about) {
				v.doubt = cmp.Or(failure(listFindings), v.doubt)
				v.tally, v.known, v.why = nil, v.doubt == "", v.doubt
			}
			i.verdict = v
		case status == "COMPLETE":
			v := verdict{source: "ecr_basic", by: "digest", at: text(own, "scanned_at"), tally: tallied(own, "", catalog.Severities[:4]...)}
			for _, more := range []string{"informational", "undefined"} {
				if n, _ := number(own.Get(more)); n > 0 {
					if v.tally == nil {
						v.tally = map[string]int{}
					}
					v.tally["other"] += n
				}
			}
			i.verdict = v.clean(e, true, false)
		case status != "" && status != "ACTIVE":
			i.verdict = verdict{source: "ecr", by: "digest", why: strings.ToLower(status)}
		default:
			inspector = true
			i.verdict.why = cmp.Or(failure(listCoverage), "not_scanned")
		}
	}
	return inspector
}

// tallied reads counts by severity. Whatever is not critical, high or medium
// is called other, because Inspector does not tell those apart. It is nil when
// there is nothing.
func tallied(row report.Record, all string, severities ...string) map[string]int {
	out, sum := map[string]int{}, 0
	for _, s := range severities {
		n, _ := number(row.Get(s))
		if sum += n; n > 0 {
			out[cmp.Or(map[string]string{"low": "other"}[s], s)] += n
		}
	}
	if total, ok := number(row.Get(all)); all != "" && ok && total > sum {
		out["other"] = total - sum
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// basic asks about each image that basic scanning found something in, because
// ECR cannot be asked for one vulnerability.
func (e *Engine) basic(ctx context.Context, t config.Target, images []*usedImage, about string) []report.Source {
	var ask []*usedImage
	for _, i := range images {
		if i.verdict.source == "ecr_basic" && i.verdict.status() == vulnerable {
			ask = append(ask, i)
		}
	}
	return e.examine(ctx, t, ask, callLimit, about)
}

// look asks about every image that the caller named.
func (e *Engine) look(ctx context.Context, t config.Target, images []*usedImage) []report.Source {
	return e.examine(ctx, t, images, lookLimit, "")
}

func (e *Engine) examine(ctx context.Context, t config.Target, images []*usedImage, limit int, about string) []report.Source {
	if len(images) == 0 {
		return nil
	}
	source := report.Source{Operation: imageFindings}
	ask := slices.Clone(images)
	slices.SortStableFunc(ask, func(a, b *usedImage) int { return strings.Compare(b.kept.pushed, a.kept.pushed) })
	if len(ask) > limit {
		for _, i := range ask[limit:] {
			i.verdict = verdict{source: "ecr", why: "too_many_images"}
		}
		ask, source.Truncated = ask[:limit], true
	}
	codes := make([]string, len(ask))
	each(len(ask), e.Workers, func(n int) {
		ask[n].verdict, codes[n] = e.findings(ctx, t, ask[n].Path, ask[n].Digest)
	})
	for n, i := range ask {
		switch codes[n] {
		case "":
			source.Observed++
		case "not_scanned", "gone": // facts about one image
		default:
			source.Error = problem(codes[n])
		}
		onlyAbout([]*usedImage{i}, about)
	}
	return []report.Source{source}
}

// stock has one record for each image of a registry.
func stock(res *report.Result, images []*usedImage) {
	order, columns := []string{vulnerable, notVerified, noneKnown}, []string{"critical", "high", "medium", "other"}
	rank := func(i *usedImage) int { return slices.Index(order, i.verdict.status()) }
	images = slices.Clone(images)
	slices.SortStableFunc(images, func(a, b *usedImage) int {
		by := cmp.Compare(rank(a), rank(b))
		for _, s := range columns {
			by = cmp.Or(by, cmp.Compare(b.verdict.tally[s], a.verdict.tally[s]))
		}
		return cmp.Or(by, strings.Compare(a.ref, b.ref))
	})
	count := map[string]int{}
	for _, i := range images {
		v := i.verdict
		count[v.status()]++
		row := report.Record{{Name: "image", Value: i.shown()}, {Name: "platform", Value: maybe(i.platform)}, {Name: "status", Value: v.status()}}
		for _, s := range columns {
			var n any
			if v.status() != notVerified {
				n = v.tally[s]
			}
			row = append(row, report.Cell{Name: s, Value: n})
		}
		row = append(row, report.Cell{Name: "source", Value: maybe(v.source)}, report.Cell{Name: "scanned_at", Value: maybe(v.at)}, report.Cell{Name: "why", Value: maybe(v.why)})
		res.Records = append(res.Records, append(row, i.kept.cells(i, true)...))
	}
	for _, status := range order {
		if count[status] > 0 {
			res.ByType = append(res.ByType, report.Record{{Name: "type", Value: storedType}, {Name: "status", Value: status}, {Name: "count", Value: count[status]}})
		}
	}
	res.Matched = len(res.Records)
}
