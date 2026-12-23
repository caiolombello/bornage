package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/fixture"
	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
	"github.com/caiolombello/bornage/internal/report"
)

func digestOf(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// The whole way through the fake AWS CLI, which applies the real projections.
func TestVulnerableInRegistry(t *testing.T) {
	fixturetest.Install(t)
	e := setupOn(t, covered(t, VulnerableOperations(), Execute))
	ask := func(in Vulnerable) report.Result {
		t.Helper()
		rep, err := e.VulnerableInRegistry(t.Context(), pick(t, e, "lab-east"), in)
		if err != nil || rep.Operation != "vulnerable" || rep.Failed() {
			t.Fatal(err, code(rep.Results[0]), rep.Results[0].Sources)
		}
		if data, _ := json.Marshal(rep); strings.Contains(string(data), fixture.Secret) {
			t.Error("leaked a dropped field")
		}
		return rep.Results[0]
	}
	res := ask(Vulnerable{})
	same(t, lines(res, "image", "platform", "status", "critical", "high", "medium", "other", "source", "why", "tags", "in_use_count"),
		"tools/deployer - vulnerable 0 1 1 1 inspector - [1.4 stable] 1",
		"data/report linux/amd64 vulnerable 0 1 0 0 inspector - [2026.03] 1",
		"data/report linux/arm64 not_verified - - - - inspector unconfirmed [2026.03] 1",
		"shop/legacy - not_verified - - - - inspector scan_eligibility_expired [2024.02] 1")
	if res.Observed != 4 || !slices.Equal(res.NotChecked, []string{"ecr_image"}) || !strings.Contains(res.Note, "2 of 4 images were not verified (scan_eligibility_expired 1, unconfirmed 1)") || !strings.Contains(res.Note, "that you name") {
		t.Error(res.Observed, res.NotChecked, res.Note)
	}
	// One vulnerability, by either of its names, finds what has to be built again.
	for _, name := range []string{"CVE-2026-4444", "GHSA-aaaa-bbbb-cccc"} {
		res = ask(Vulnerable{About: name})
		same(t, lines(res, "id", "severity", "package", "installed", "fixed_in", "image", "platform", "tags"),
			"CVE-2026-4444 high curl 8.5.0 8.11.1 data/report linux/amd64 [2026.03]",
			"CVE-2026-4444 high curl 8.5.0-1.amzn2023 0:8.11.1-4.amzn2023 tools/deployer - [1.4 stable]")
		if !slices.Equal(res.NotChecked, []string{"ecr_image"}) {
			t.Error(res.NotChecked)
		}
	}
	// One image, by its tag, which only its list has.
	for _, name := range []string{"data/report:2026.03", "data/report", fixture.Registry + "/data/report:2026.03", fixture.Digest(fixture.Registry + "/data/report:2026.03")[:30]} {
		res = ask(Vulnerable{About: name})
		same(t, lines(res, "id", "fixed_in", "image", "platform", "tags"), "CVE-2026-4444 8.11.1 data/report linux/amd64 -")
	}
	for _, name := range []string{"data/report:2026.04", "tools/none", "nginx:1.29", "111111111111.dkr.ecr.sa-east-1.amazonaws.com/data/report", "ghcr.io:443/data/report", "sha256:00000000"} {
		rep, err := e.VulnerableInRegistry(t.Context(), pick(t, e, "lab-east"), Vulnerable{About: name})
		if err != nil || code(rep.Results[0]) != "not_found" {
			t.Error(name, err, code(rep.Results[0]))
		}
	}
	for in, want := range map[Vulnerable]error{{Scan: true}: ErrScan, {Scan: true, About: "CVE-2026-1"}: ErrScan, {About: "a b"}: ErrAbout, {About: "--privileged"}: ErrAbout} {
		if _, err := e.VulnerableInRegistry(t.Context(), pick(t, e, "lab-east"), in); !errors.Is(err, want) {
			t.Error(in, err)
		}
	}
	// The scanner examines what nobody vouches for, with the profile of the target.
	res = ask(Vulnerable{About: "shop/legacy:2024.02", Scan: true})
	same(t, lines(res, "id", "severity", "fixed_in", "image"), "CVE-2024-8888 critical 2.6.3 shop/legacy")
	if len(res.Sources) > 0 || !strings.Contains(res.Note, "Trivy 0.77.0 used its database") {
		t.Error(res.Sources, res.Note)
	}
}

func inARN(repository, digest string) string {
	return "arn:aws:ecr:us-east-1:111111111111:repository/" + repository + "/" + digest
}

func storedRow(repository, digest, more string) string {
	return fmt.Sprintf(`{"repository_name":"%s","image_digest":"%s","media_type":"application/vnd.oci.image.manifest.v1+json","artifact_media_type":"application/vnd.oci.image.config.v1+json","pushed_at":"2026-10-01T06:00:00Z"%s}`, repository, digest, more)
}

func coveredRow(repository, digest, status, reason string) string {
	return fmt.Sprintf(`{"resource":"%s","status":"%s","reason":"%s","scanned_at":"2026-01-05T06:00:00Z"}`, inARN(repository, digest), status, reason)
}

func countRow(repository, digest string, critical, high, medium, all int) string {
	return fmt.Sprintf(`{"resource":"%s","critical":%d,"high":%d,"medium":%d,"all":%d}`, inARN(repository, digest), critical, high, medium, all)
}

func findingRow(repository, digest, id, status string) string {
	return fmt.Sprintf(`{"id":"%s","resource":"%s","severity":"HIGH","status":"%s","packages":["curl|1.0||2.0"],"aliases":["GHSA-aaaa-bbbb-cccc"],"pushed_at":"2026-10-01T06:00:00Z"}`, id, inARN(repository, digest), status)
}

// registryIn answers from tables. The images of a repository, the answers
// about one image and those about one vulnerability have keys of their own.
func registryIn(t *testing.T, s estate, in Vulnerable) report.Result {
	t.Helper()
	s[listRepositories+" ids"] = strings.NewReplacer(`{"repository_name":`, "", "}", "").Replace(s[listRepositories])
	e := setupOn(t, covered(t, VulnerableOperations(), func(ctx context.Context, tool string, a ...string) ([]byte, string) {
		text := strings.Join(a, " ")
		value := func(flag string) string { return a[slices.Index(a, flag)+1] }
		raw := func(key string) ([]byte, string) {
			if code, failed := strings.CutPrefix(s[key], "!"); failed {
				return nil, code
			}
			return []byte(s[key]), ""
		}
		switch {
		case strings.Contains(text, " "+readIndex+" "):
			return raw(readIndex)
		case strings.Contains(text, " "+imageFindings+" "):
			return raw(imageFindings + " " + strings.TrimPrefix(value("--image-id"), "imageDigest="))
		case strings.Contains(text, " "+listImages+" "):
			own := estate{listImages: s[value("--repository-name")]}
			return own.run(ctx, tool, a...)
		case strings.Contains(text, " inspector2 ") && !strings.Contains(text, "111111111111"):
			t.Error("asks Inspector about every account of the organization", a)
		case strings.Contains(text, `"relatedVulnerabilities"`):
			own := estate{listFindings: s["related"]}
			return own.run(ctx, tool, a...)
		}
		return s.run(ctx, tool, a...)
	}))
	rep, err := e.VulnerableInRegistry(t.Context(), pick(t, e, "lab-east"), in)
	if err != nil {
		t.Fatal(err)
	}
	return rep.Results[0]
}

const shopWeb = `{"repository_name":"shop/web"}`

func TestRegistryStates(t *testing.T) {
	a, b := digestOf("a"), digestOf("b")
	other := coveredRow("shop/web", b, "INACTIVE", "PENDING_INITIAL_SCAN")
	const basic = `,"scan_status":"COMPLETE","scanned_at":"2026-10-04T06:00:00Z"`
	for name, c := range map[string]struct {
		image, coverage, counts string
		want                    string
	}{
		"counted":                 {"", coveredRow("shop/web", a, "ACTIVE", "SUCCESSFUL"), countRow("shop/web", a, 1, 2, 3, 10), "vulnerable 1 2 3 4 inspector -"},
		"only low":                {"", coveredRow("shop/web", a, "ACTIVE", "SUCCESSFUL"), countRow("shop/web", a, 0, 0, 0, 1), "vulnerable 0 0 0 1 inspector -"},
		"nothing listed":          {"", coveredRow("shop/web", a, "ACTIVE", "SUCCESSFUL"), "", "not_verified - - - - inspector unconfirmed"},
		"counts denied":           {"", coveredRow("shop/web", a, "ACTIVE", "SUCCESSFUL"), "!access_denied", "not_verified - - - - inspector access_denied"},
		"counts stop early":       {"", coveredRow("shop/web", a, "ACTIVE", "SUCCESSFUL"), "+", "not_verified - - - - inspector incomplete"},
		"given up":                {"", coveredRow("shop/web", a, "INACTIVE", "SCAN_ELIGIBILITY_EXPIRED"), countRow("shop/web", a, 1, 0, 0, 1), "not_verified - - - - inspector scan_eligibility_expired"},
		"no reason":               {"", coveredRow("shop/web", a, "INACTIVE", ""), "", "not_verified - - - - inspector scan_unavailable"},
		"not covered":             {"", other, "", "not_verified - - - - - not_scanned"},
		"coverage denied":         {"", "!access_denied", "", "not_verified - - - - - access_denied"},
		"coverage stops early":    {"", "+" + other, "", "not_verified - - - - - incomplete"},
		"basic":                   {basic + `,"critical":1,"low":2,"informational":3,"undefined":1`, "!access_denied", "!access_denied", "vulnerable 1 0 0 6 ecr_basic -"},
		"basic, clean":            {basic, "", "", "none_known 0 0 0 0 ecr_basic -"},
		"basic, clean and old":    {strings.Replace(basic, "2026-10", "2026-09", 1), "", "", "not_verified - - - - ecr_basic scan_old"},
		"basic, not possible":     {`,"scan_status":"UNSUPPORTED_IMAGE"`, "", "", "not_verified - - - - ecr unsupported_image"},
		"basic, and an Inspector": {basic, coveredRow("shop/web", a, "ACTIVE", "SUCCESSFUL"), countRow("shop/web", a, 0, 1, 0, 1), "vulnerable 0 1 0 0 inspector -"},
	} {
		res := registryIn(t, estate{listRepositories: shopWeb, "shop/web": storedRow("shop/web", a, c.image), listCoverage: c.coverage, imageCounts: c.counts}, Vulnerable{})
		if got := lines(res, "status", "critical", "high", "medium", "other", "source", "why"); !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s: %q", name, got)
		}
		if unknown := strings.HasPrefix(c.want, notVerified); unknown != (len(res.NotChecked) > 0) {
			t.Error(name, res.NotChecked)
		}
		// Who has basic scanning does not need Inspector.
		if strings.Contains(res.Note, "bornage policy --vulnerable") != strings.HasSuffix(name, "denied") {
			t.Error(name, res.Note)
		}
	}
}

func TestRegistryAboutOne(t *testing.T) {
	a := digestOf("a")
	active, some := coveredRow("shop/web", a, "ACTIVE", "SUCCESSFUL"), countRow("shop/web", a, 0, 1, 0, 1)
	has := findingRow("shop/web", a, "CVE-2026-1", "ACTIVE")
	basic := storedRow("shop/web", a, `,"scan_status":"COMPLETE","scanned_at":"2026-10-04T06:00:00Z","high":1`)
	old := strings.Replace(basic, "2026-10-04", "2026-09-04", 1)
	reply := func(at string) string {
		return `{"status":"COMPLETE","at":"` + at + `T06:00:00Z","read":true,"more":false,"enhanced":null,"basic":[{"id":"CVE-2026-1","severity":"HIGH","package":"curl","installed":"1.0"}]}`
	}
	about := "CVE-2026-1"
	for name, c := range map[string]struct {
		s       estate
		about   string
		records int
		why     string // empty when the answer is complete
	}{
		"has it":                    {estate{listCoverage: active, imageCounts: some, listFindings: has}, about, 1, ""},
		"by its other name":         {estate{listCoverage: active, imageCounts: some, "related": has}, "GHSA-aaaa-bbbb-cccc", 1, ""},
		"told twice":                {estate{listCoverage: active, imageCounts: some, listFindings: has, "related": has}, about, 1, ""},
		"has others":                {estate{listCoverage: active, imageCounts: some}, about, 0, ""},
		"suppressed":                {estate{listCoverage: active, imageCounts: some, listFindings: findingRow("shop/web", a, about, "SUPPRESSED")}, about, 0, ""},
		"nothing listed":            {estate{listCoverage: active}, about, 0, "unconfirmed 1"},
		"findings denied":           {estate{listCoverage: active, imageCounts: some, listFindings: "!access_denied"}, about, 0, "access_denied 1"},
		"findings stop early":       {estate{listCoverage: active, imageCounts: some, listFindings: "+"}, about, 0, "incomplete 1"},
		"system without support":    {estate{listCoverage: active, imageCounts: some, listFindings: findingRow("shop/web", a, "IN-DISCONTINUED-001", "ACTIVE")}, about, 0, "os_ended 1"},
		"coverage denied, found":    {estate{listCoverage: "!access_denied", listFindings: has}, about, 1, ""},
		"basic, has it":             {estate{"shop/web": basic, imageFindings + " " + a: reply("2026-10-04")}, about, 1, ""},
		"basic, has others":         {estate{"shop/web": basic, imageFindings + " " + a: reply("2026-10-04")}, "CVE-2026-2", 0, ""},
		"basic, old, has others":    {estate{"shop/web": old, imageFindings + " " + a: reply("2026-09-04")}, "CVE-2026-2", 0, "scan_old 1"},
		"basic, old, still has it":  {estate{"shop/web": old, imageFindings + " " + a: reply("2026-09-04")}, about, 1, ""},
		"basic, findings denied":    {estate{"shop/web": basic, imageFindings + " " + a: "!access_denied"}, about, 0, "access_denied 1"},
		"deleted, says ECR":         {estate{"shop/web": "", listCoverage: active, imageCounts: some, listFindings: has}, about, 0, ""},
		"ECR stops early":           {estate{"shop/web": "+", listCoverage: active, imageCounts: some, listFindings: has}, about, 1, ""},
		"nobody lists repositories": {estate{listRepositories: "!access_denied", listCoverage: active, imageCounts: some, listFindings: has}, about, 1, ""},
	} {
		if _, own := c.s["shop/web"]; !own {
			c.s["shop/web"] = storedRow("shop/web", a, "")
		}
		if c.s[listRepositories] == "" {
			c.s[listRepositories] = shopWeb
		}
		res := registryIn(t, c.s, Vulnerable{About: c.about})
		if len(res.Records) != c.records || c.records > 0 && (res.Records[0].Get("image") != "shop/web" || res.Records[0].Get("digest") != a[:19]) {
			t.Errorf("%s: %v", name, res.Records)
		}
		if !strings.Contains(res.Note, c.why) || (c.why != "") != strings.Contains(res.Note, "not verified") {
			t.Errorf("%s: %s", name, res.Note)
		}
		if unknown := c.why != "" || c.s[listRepositories] != shopWeb || c.s["shop/web"] == "+"; unknown != (len(res.NotChecked) > 0) {
			t.Error(name, res.NotChecked)
		}
	}
}

// What is an image and what is not, and which tags it has.
func TestRegistryLists(t *testing.T) {
	list, amd, arm, proof, sig, chart, plain := digestOf("0"), digestOf("1"), digestOf("2"), digestOf("3"), digestOf("4"), digestOf("5"), digestOf("6")
	rows := strings.Join([]string{
		strings.NewReplacer("image.manifest", "image.index", "application/vnd.oci.image.config.v1+json", "").Replace(storedRow("shop/web", list, `,"image_tags":["1.0","latest"]`)),
		storedRow("shop/web", amd, ""), storedRow("shop/web", arm, `,"image_tags":["1.0-arm"]`), storedRow("shop/web", proof, ""),
		storedRow("shop/web", sig, `,"image_tags":["sha256-`+strings.Repeat("0", 64)+`.sig"]`),
		strings.Replace(storedRow("shop/web", chart, `,"image_tags":["0.1.0"]`), "oci.image.config", "cncf.helm.config", 1),
		storedRow("shop/web", plain, `,"image_tags":["old"]`)}, ",")
	manifest, _ := json.Marshal([][]string{{list, `{"manifests":[{"digest":"` + amd + `","platform":{"os":"linux","architecture":"amd64"}},{"digest":"` + arm + `","platform":{"os":"linux","architecture":"arm","variant":"v7"}},{"digest":"` + proof + `","platform":{"os":"unknown","architecture":"unknown"}}]}`}})
	coverage := strings.Join([]string{coveredRow("shop/web", chart, "INACTIVE", "UNSUPPORTED_MEDIA_TYPE"), coveredRow("shop/web", list, "INACTIVE", "UNSUPPORTED_MEDIA_TYPE"), coveredRow("shop/gone", digestOf("7"), "INACTIVE", "UNSUPPORTED_MEDIA_TYPE")}, ",")
	s := estate{listRepositories: shopWeb, "shop/web": rows, readIndex: string(manifest), listCoverage: coverage}
	res := registryIn(t, s, Vulnerable{})
	same(t, lines(res, "platform", "tags", "tags_count", "digest"),
		"linux/amd64 [1.0 latest] 2 "+amd[:19], "linux/arm/v7 [1.0 1.0-arm latest] 3 "+arm[:19], "- [old] 1 "+plain[:19])
	if res.Observed != 3 {
		t.Error(res.Observed)
	}
	// Without the lists the images are still there, and it is told.
	for reply, want := range map[string]string{"!throttled": "throttled", "[]x": "invalid_response", `[["` + digestOf("9") + `","{}"]]`: "invalid_response"} {
		s[readIndex] = reply
		res = registryIn(t, s, Vulnerable{})
		at := slices.IndexFunc(res.Sources, func(s report.Source) bool { return s.Operation == readIndex })
		if at < 0 || res.Sources[at].Error == nil || res.Sources[at].Error.Code != want || len(res.Records) != 4 {
			t.Error(reply, res.Sources, len(res.Records))
		}
	}
	s[readIndex] = "!access_denied"
	if res = registryIn(t, s, Vulnerable{}); len(res.Records) != 4 || !strings.Contains(res.Note, "ecr:BatchGetImage. Their images are shown without a tag") {
		t.Error(res.Records, res.Note)
	}
	// A tag or digest that only the list has is there, even when the list
	// cannot be read or leads to nothing. One that nothing has is not.
	for _, reply := range []string{"!access_denied", "!throttled", "[]", `[["` + list + `","{}"]]`} {
		s[readIndex] = reply
		for _, about := range []string{"shop/web:latest", "shop/web@" + list, list[:30]} {
			if res = registryIn(t, s, Vulnerable{About: about}); code(res) != "" || !slices.Equal(res.NotChecked, []string{"ecr_image"}) || !strings.Contains(res.Note, "list of images for several platforms") {
				t.Error(reply, about, code(res), res.NotChecked, res.Note)
			}
		}
		if res = registryIn(t, s, Vulnerable{About: "shop/web:2.0"}); code(res) != "not_found" {
			t.Error(reply, code(res))
		}
	}
}

// Limits are told, and never read as good news.
func TestRegistryLimits(t *testing.T) {
	var repositories, images []string
	for i := range callLimit + 1 {
		repositories = append(repositories, fmt.Sprintf(`{"repository_name":"a%03d"}`, i))
	}
	res := registryIn(t, estate{listRepositories: strings.Join(repositories, ","), "a000": storedRow("a000", digestOf("a"), `,"scan_status":"COMPLETE","scanned_at":"2026-10-04T06:00:00Z"`)}, Vulnerable{})
	if !slices.Contains(res.Truncated, "source") || !slices.Equal(res.NotChecked, []string{"ecr_image"}) || len(res.Records) != 1 {
		t.Error(res.Truncated, res.NotChecked, len(res.Records))
	}
	s := estate{listRepositories: shopWeb}
	for i := range lookLimit + 2 {
		d := fmt.Sprintf("sha256:%064x", i)
		images = append(images, strings.Replace(storedRow("shop/web", d, fmt.Sprintf(`,"image_tags":["v%d"]`, i)), "2026-10-01", fmt.Sprintf("2026-09-%02d", i+1), 1))
		s[imageFindings+" "+d] = `{"status":"ACTIVE","at":"2026-10-05T06:00:00Z","read":true,"more":false,"enhanced":[{"id":"CVE-2026-1","severity":"HIGH","status":"ACTIVE","packages":["curl|1.0||2.0"],"aliases":null}],"basic":null}`
	}
	s["shop/web"] = strings.Join(images, ",")
	res = registryIn(t, s, Vulnerable{About: "shop/web"})
	if len(res.Records) != lookLimit || !strings.Contains(res.Note, "too_many_images 2") || !slices.Contains(res.Truncated, "source") {
		t.Error(len(res.Records), res.Note, res.Truncated)
	}
	if res = registryIn(t, s, Vulnerable{About: "shop/web:v0"}); len(res.Records) != 1 || len(res.NotChecked) > 0 {
		t.Error(res.Records, res.NotChecked)
	}
}

func TestInRegistry(t *testing.T) {
	target := config.Target{Account: "111111111111", Region: "us-east-1"}
	for about, want := range map[string]string{
		"web": "web", "web:1": "web:1", "library/web": "library/web", "shop/web:1": "shop/web:1", "my.app/web": "my.app/web", "a/b/c:1": "a/b/c:1",
		fixture.Registry + "/shop/web:1": "shop/web:1", "222222222222.dkr.ecr.us-east-1.amazonaws.com/web": "", "localhost:5000/web": "",
	} {
		i, ok := inRegistry(about, target)
		if got := strings.TrimSuffix(i.Path+":"+i.Tag, ":"); ok != (want != "") || ok && got != want {
			t.Error(about, got, ok)
		}
	}
}
