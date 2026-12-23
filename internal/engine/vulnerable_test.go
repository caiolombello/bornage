package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/fixture"
	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
	"github.com/caiolombello/bornage/internal/report"
)

// setupOn is a day on which the synthetic examinations are fresh.
func setupOn(t *testing.T, run Runner) *Engine {
	e := setup(t, run)
	e.now = func() time.Time { return time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC) }
	return e
}

// lines writes the fields of each record that a test looks at.
func lines(res report.Result, names ...string) []string {
	var out []string
	for _, r := range res.Records {
		var parts []string
		for _, n := range names {
			v := r.Get(n)
			if v == nil {
				v = "-"
			}
			parts = append(parts, fmt.Sprint(v))
		}
		out = append(out, strings.Join(parts, " "))
	}
	return out
}

func same(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("got\n\t%s\nwant\n\t%s", strings.Join(got, "\n\t"), strings.Join(want, "\n\t"))
	}
}

// Three sources, one after the other, and each image has one of them.
func TestVulnerable(t *testing.T) {
	fixturetest.Install(t)
	e := setupOn(t, covered(t, VulnerableOperations(), Execute))
	ask := func(cluster string, in Vulnerable) report.Result {
		t.Helper()
		rep, err := e.Vulnerable(t.Context(), clusters(t, e, cluster), in)
		if err != nil || code(rep.Results[0]) != "" || rep.Operation != "vulnerable" || rep.Failed() {
			t.Fatal(err, code(rep.Results[0]), rep.Operation, rep.Results[0].Sources)
		}
		if data, _ := json.Marshal(rep); strings.Contains(string(data), fixture.Secret) {
			t.Error("leaked a dropped field")
		}
		return rep.Results[0]
	}
	show := []string{"image", "status", "critical", "high", "medium", "low", "fixable", "source", "matched_by", "why", "used_by"}
	const ecr = fixture.Registry
	web, deployer := "registry.example/shop/web:3.1.0 vulnerable 1 1 0 1 1 trivy_operator digest - [deployment/shop/web]", ecr+"/tools/deployer:1.4 vulnerable 0 1 1 0 1 inspector digest - [deployment/shop/deployer]"
	reportJob, redis := ecr+"/data/report:2026.03 none_known 0 0 0 0 0 inspector digest - [cronjob/data/report job/data/report-29411]", "docker.io/library/redis:8.4 none_known 0 0 0 0 0 trivy_operator digest - [statefulset/data/queue]"

	res := ask("platform", Vulnerable{})
	same(t, lines(res, show...), web, deployer,
		"docker.io/library/busybox not_verified - - - - - - - no_source [pod/shop/debug]",
		"registry.example/monitoring/agent not_verified - - - - - - - no_source [daemonset/monitoring/agent]",
		"registry.example/shop/cart:latest not_verified - - - - - trivy_operator - report_for_another_digest [deployment/shop/cart]",
		reportJob, redis)
	if !slices.Equal(res.NotChecked, []string{"kube_image"}) || !strings.Contains(res.Note, "3 of 7 images were not verified (no_source 2, report_for_another_digest 1). That does not mean") || !strings.Contains(res.Note, "--scan") {
		t.Error(res.NotChecked, res.Note)
	}
	if fmt.Sprint(res.ByType) != "[[{type kube_image} {status vulnerable} {count 2}] [{type kube_image} {status not_verified} {count 3}] [{type kube_image} {status none_known} {count 2}]]" {
		t.Error(res.ByType)
	}

	agent, cart := "registry.example/monitoring/agent vulnerable 0 1 0 0 1 trivy digest - [daemonset/monitoring/agent]", "registry.example/shop/cart:latest none_known 0 0 0 0 0 trivy digest - [deployment/shop/cart]"
	busybox := "docker.io/library/busybox not_verified - - - - - trivy tag image_not_found [pod/shop/debug]"
	res = ask("platform", Vulnerable{Scan: true})
	same(t, lines(res, show...), web, deployer, agent, busybox, reportJob, redis, cart)
	if !strings.Contains(res.Note, "Trivy 0.77.0 used its database of 20") || strings.Contains(res.Note, "--scan") || !slices.Equal(res.NotChecked, []string{"kube_image"}) {
		t.Error(res.Note, res.NotChecked)
	}

	// Without a linked target nobody said which profile may be used.
	res = ask("plain", Vulnerable{Scan: true})
	same(t, lines(res, show...), web, agent,
		ecr+"/data/report:2026.03 not_verified - - - - - trivy digest registry_denied [cronjob/data/report job/data/report-29411]",
		ecr+"/tools/deployer:1.4 not_verified - - - - - trivy digest registry_denied [deployment/shop/deployer]",
		busybox, redis, cart)

	detail := []string{"id", "severity", "package", "installed", "fixed_in", "image"}
	webLines := []string{
		"CVE-2026-1111 critical libssl3 3.0.15-1~deb12u1 3.0.17-1~deb12u2 registry.example/shop/web:3.1.0",
		"CVE-2026-1111 critical openssl 3.0.15-1~deb12u1 3.0.17-1~deb12u2 registry.example/shop/web:3.1.0",
		"CVE-2026-2222 high zlib1g 1:1.2.13.dfsg-1 - registry.example/shop/web:3.1.0",
		"CVE-2026-3333 low [withheld] 1 - registry.example/shop/web:3.1.0"}
	pinned := fixturePin(t, ask("platform", Vulnerable{}), "registry.example/shop/web:3.1.0")
	for _, about := range []string{"registry.example/shop/web", "registry.example/shop/web:3.1.0", "Registry.Example/shop/web", pinned} {
		res = ask("platform", Vulnerable{About: about})
		if same(t, lines(res, detail...), webLines...); res.Observed != 7 || res.Matched != 4 || res.Note != "" || len(res.NotChecked) > 0 {
			t.Error(about, res.Observed, res.Matched, res.Note, res.NotChecked)
		}
	}
	res = ask("platform", Vulnerable{About: "CVE-2026-4444"})
	same(t, lines(res, append(detail, "used_by")...), "CVE-2026-4444 high curl 8.5.0-1.amzn2023 0:8.11.1-4.amzn2023 "+ecr+"/tools/deployer:1.4 [deployment/shop/deployer]")
	if len(res.NotChecked) == 0 { // the images nobody examined may have it too
		t.Error("said to be complete")
	}
	if res = ask("platform", Vulnerable{About: "CVE-2026-6666"}); lines(res, "fixed_in")[0] != "-" {
		t.Error("NotAvailable is not a version")
	}
	if res = ask("platform", Vulnerable{About: "CVE-2026-5555"}); len(res.Records) != 0 {
		t.Error("the account suppressed this one", res.Records)
	}

	rep, err := e.Vulnerable(t.Context(), clusters(t, e, "plain"), Vulnerable{About: "registry.example/shop/web:3.2.0"})
	if err != nil || code(rep.Results[0]) != "not_found" {
		t.Error(err, rep.Results[0])
	}
	rep, err = e.Vulnerable(t.Context(), clusters(t, e, "plain"), Vulnerable{About: "registry.example/shop/web@" + digestA})
	if err != nil || code(rep.Results[0]) != "not_found" {
		t.Error("another digest was taken for the one that runs", err)
	}
	for _, about := range []string{"--privileged", "a b", "nginx@sha256:1", strings.Repeat("a", 500)} {
		if _, err := e.Vulnerable(t.Context(), clusters(t, e, "plain"), Vulnerable{About: about}); !errors.Is(err, ErrAbout) {
			t.Error(about, err)
		}
	}
}

func fixturePin(t *testing.T, res report.Result, image string) string {
	t.Helper()
	for _, r := range res.Records {
		if r.Get("image") == image {
			return r.Get("digest").(string)
		}
	}
	t.Fatal("no record for", image)
	return ""
}

const (
	digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	oneNode = `{"metadata":{"name":"n"},"status":{"nodeInfo":{"architecture":"amd64"}}}`
	twoNode = oneNode + `,{"metadata":{"name":"m"},"status":{"nodeInfo":{"architecture":"arm64"}}}`
)

// runs is a pod with one container, and what the kubelet pulled for it.
func runs(name, node, image, id string) string {
	return named1("n", name, `,"spec":{"nodeName":"`+node+`","containers":[{"name":"c","image":"`+image+`"}]},"status":{"phase":"Running","containerStatuses":[{"name":"c","imageID":"`+id+`"}]}`)
}

// said is one report of the Trivy Operator about r.example/a:1.
func said(digest, at, os string, found string) string {
	return `{"metadata":{"namespace":"n","name":"x"},"report":{"updateTimestamp":"` + at + `","registry":{"server":"r.example"},"artifact":{"repository":"a","tag":"1","digest":"` + digest + `"},"os":` + os + `,"vulnerabilities":[` + found + `]}}`
}

const (
	debian = `{"family":"debian","name":"12"}`
	ended  = `{"family":"alpine","name":"3.18","eosl":true}`
	today  = "2026-10-05T06:00:00Z"
	hole   = `{"vulnerabilityID":"CVE-2026-1","severity":"HIGH","resource":"a","installedVersion":"1","fixedVersion":"2"}`
	minor  = `{"vulnerabilityID":"CVE-2026-2","severity":"","resource":"a","installedVersion":"1"}`
)

func imagesIn(t *testing.T, cluster string, in Vulnerable, k kubernetes, other Runner) report.Result {
	t.Helper()
	inside := k.run(t, estate{})
	e := setupOn(t, func(ctx context.Context, tool string, a ...string) ([]byte, string) {
		if tool == "kubectl" || slices.Contains(a, "sts") {
			return inside(ctx, tool, a...)
		}
		if other == nil {
			t.Errorf("called %s %v", tool, a)
			return nil, "adapter_failed"
		}
		return other(ctx, tool, a...)
	})
	rep, err := e.Vulnerable(t.Context(), clusters(t, e, cluster), in)
	if err != nil {
		t.Fatal(err)
	}
	return rep.Results[0]
}

// Good news needs proof. Everything short of it is not verified.
func TestOperatorReports(t *testing.T) {
	pod := runs("p", "n", "r.example/a:1", "r.example/a@"+digestA)
	unpulled := runs("p", "n", "r.example/a:1", "")
	for name, c := range map[string]struct{ pods, reports, want string }{
		"vulnerable":         {pod, said(digestA, today, debian, hole), "vulnerable 1 1 digest -"},
		"clean":              {pod, said(digestA, today, debian, ""), "none_known 0 0 digest -"},
		"no report":          {pod, "", "not_verified - - - no_source"},
		"old":                {pod, said(digestA, "2026-09-27T06:00:00Z", debian, ""), "not_verified - - digest scan_old"},
		"old but vulnerable": {pod, said(digestA, "2026-01-01T06:00:00Z", debian, hole), "vulnerable 1 1 digest -"},
		"no date":            {pod, said(digestA, "", debian, ""), "not_verified - - digest scan_old"},
		"unsupported system": {pod, said(digestA, today, ended, ""), "not_verified - - digest os_ended"},
		"nothing recognized": {pod, said(digestA, today, `{"family":"none"}`, ""), "not_verified - - digest nothing_recognized"},
		"the tag moved":      {pod, said(digestB, today, debian, ""), "not_verified - - - report_for_another_digest"},
		"without digest":     {pod, said("", today, debian, hole), "vulnerable 1 1 tag -"},
		"not pulled yet":     {unpulled, said(digestA, today, debian, hole), "vulnerable 1 1 tag -"},
		"two unknown":        {unpulled, strings.Replace(said("", today, debian, hole), `"repository":"a"`, `"repository":"b"`, 1), "not_verified - - - no_source"},
		"both by tag":        {unpulled, said("", today, debian, hole), "vulnerable 1 1 tag -"},
		"newest wins":        {pod, said(digestA, "2026-10-01T06:00:00Z", debian, "") + "," + said(digestA, today, debian, hole), "vulnerable 1 1 digest -"},
		"digest before tag":  {pod, said("", today, debian, "") + "," + said(digestA, "2026-10-01T06:00:00Z", debian, hole), "vulnerable 1 1 digest -"},
		"after a mismatch":   {pod, said(digestB, today, debian, "") + "," + said(digestA, "2026-10-01T06:00:00Z", debian, hole), "vulnerable 1 1 digest -"},
	} {
		res := imagesIn(t, "plain", Vulnerable{}, kubernetes{"pods": c.pods, "nodes": oneNode, "vulnerabilityreports": c.reports}, nil)
		if got := lines(res, "status", "high", "fixable", "matched_by", "why"); !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s: %q", name, got)
		}
		if verified := !strings.HasPrefix(c.want, notVerified); verified != (len(res.NotChecked) == 0) {
			t.Error(name, res.NotChecked)
		}
		if strings.Contains(res.Note, "Images matched by tag") != strings.Contains(c.want, "tag -") {
			t.Error(name, res.Note)
		}
	}
	res := imagesIn(t, "plain", Vulnerable{}, kubernetes{"pods": pod, "nodes": oneNode, "vulnerabilityreports": said(digestA, today, debian, minor)}, nil)
	if lines(res, "unknown")[0] != "1" || !strings.Contains(res.Note, "gives no severity") {
		t.Error(res.Records, res.Note)
	}
	// The kind is absent in most clusters, and that is no failure.
	for answer, wantCode := range map[string]string{"!not_installed": "", "!cluster_denied": "", "!cluster_unreachable": "cluster_unreachable"} {
		res := imagesIn(t, "plain", Vulnerable{}, kubernetes{"pods": pod, "nodes": oneNode, "vulnerabilityreports": answer}, nil)
		at := slices.IndexFunc(res.Sources, func(s report.Source) bool { return s.Operation == catalog.Reports })
		if strings.Contains(res.Note, "bornage policy --kubernetes") != (answer == "!cluster_denied") {
			t.Error(answer, res.Note)
		}
		if failed := at >= 0 && res.Sources[at].Error != nil && res.Sources[at].Error.Code == wantCode; (wantCode != "") != failed {
			t.Error(answer, res.Sources)
		}
		if lines(res, "status")[0] != notVerified || len(res.NotChecked) == 0 {
			t.Error(answer, res.Records)
		}
	}
	// Without the pods there is no list of images, and no statement about them.
	res = imagesIn(t, "plain", Vulnerable{About: "nginx"}, kubernetes{"pods": "!cluster_denied", "nodes": oneNode}, nil)
	if code(res) == "not_found" || len(res.NotChecked) == 0 {
		t.Error(code(res), res.NotChecked)
	}
}

// An examination that proves nothing about the whole image proves nothing about
// one vulnerability either, unless it lists that one.
func TestAboutOneInOldReports(t *testing.T) {
	pod := runs("p", "n", "r.example/a:1", "r.example/a@"+digestA)
	for name, c := range map[string]struct{ at, about, want string }{
		"fresh, has it":     {today, "CVE-2026-1", "vulnerable"},
		"fresh, has others": {today, "CVE-2026-2", ""},
		"old, has it":       {"2026-09-01T00:00:00Z", "CVE-2026-1", "vulnerable"},
		"old, has others":   {"2026-09-01T00:00:00Z", "CVE-2026-2", "scan_old 1"},
	} {
		res := imagesIn(t, "plain", Vulnerable{About: c.about}, kubernetes{"pods": pod, "nodes": oneNode, "vulnerabilityreports": said(digestA, c.at, debian, hole)}, nil)
		doubt := strings.HasPrefix(c.want, "scan_old")
		if (len(res.Records) == 1) != (c.want == "vulnerable") || doubt != slices.Contains(res.NotChecked, "kube_image") || doubt && !strings.Contains(res.Note, c.want) {
			t.Error(name, res.Records, res.NotChecked, res.Note)
		}
	}
}

func TestImagesInUse(t *testing.T) {
	ended := strings.Replace(runs("done", "n", "r.example/done:1", "r.example/done@"+digestA), "Running", "Succeeded", 1)
	cron := func(name, image string, suspended bool) string {
		return named1("n", name, fmt.Sprintf(`,"spec":{"schedule":"@daily","suspend":%v,"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"c","image":"%s"}]}}}}}`, suspended, image))
	}
	k := kubernetes{"nodes": twoNode,
		"pods":     strings.Join([]string{runs("p", "n", "r.example/a:1", "r.example/a@"+digestA), runs("q", "m", "r.example/a:1", "r.example/a@"+digestA), runs("r", "n", "r.example/a:1", "r.example/a@"+digestA), ended, runs("s", "n", "bad image", "")}, ","),
		"cronjobs": strings.Join([]string{cron("used", "r.example/a:1", false), cron("other", "r.example/b", false), cron("off", "r.example/c", true)}, ",")}
	res := imagesIn(t, "plain", Vulnerable{}, k, nil)
	same(t, lines(res, "image", "digest", "platform", "why", "used_by"),
		"[withheld] - linux/amd64 name_withheld [pod/n/s]",
		"r.example/a:1 "+digestA[:19]+" linux/amd64 no_source [pod/n/p pod/n/r]",
		"r.example/a:1 "+digestA[:19]+" linux/arm64 no_source [cronjob/n/used pod/n/q]",
		"r.example/b - - no_source [cronjob/n/other]")
	var many []string
	for i := range 9 {
		many = append(many, runs(fmt.Sprint("p", i), "n", "r.example/a:1", "r.example/a@"+digestA))
	}
	res = imagesIn(t, "plain", Vulnerable{}, kubernetes{"nodes": oneNode, "pods": strings.Join(many, ",")}, nil)
	same(t, lines(res, "used_by", "used_by_count"), "[pod/n/p0 pod/n/p1 pod/n/p2 pod/n/p3 pod/n/p4] 9")
	res = imagesIn(t, "plain", Vulnerable{}, kubernetes{"nodes": oneNode}, nil)
	if len(res.Records) != 0 || len(res.NotChecked) != 0 {
		t.Error(res.Records, res.NotChecked)
	}
}

// One image of the registry that belongs to the linked target.
func TestRegistryFindings(t *testing.T) {
	const image = fixture.Registry + "/app:1"
	k := kubernetes{"nodes": oneNode, "pods": runs("p", "n", image, fixture.Registry+"/app@"+digestA)}
	index := `"{\"manifests\":[{\"digest\":\"` + digestB + `\",\"platform\":{\"os\":\"linux\",\"architecture\":\"amd64\"}}]}"`
	answer := func(status, rest string) string {
		return `{"status":"` + status + `","at":"2026-10-05T06:00:00Z","read":true,"more":false,"enhanced":null,"basic":null` + rest + `}`
	}
	basic := `,"basic":[{"id":"CVE-2026-1","severity":"HIGH","package":"libstdc++6","installed":"1:2~deb12u1"}]`
	enhanced := func(status string) string {
		return `,"enhanced":[{"id":"CVE-2026-1","severity":"HIGH","status":"` + status + `","packages":["@a/b|1.0||2.0","c|1|r|NotAvailable"],"aliases":["GHSA-aaaa-bbbb-cccc"]}]`
	}
	for name, c := range map[string]struct {
		first, manifest, second string // !code is a failure
		want                    string
	}{
		"inspector":           {answer("ACTIVE", enhanced("ACTIVE")), "", "", "vulnerable 1 1 inspector digest -"},
		"inspector, nothing":  {answer("ACTIVE", ""), "", "", "not_verified - - inspector digest unconfirmed"},
		"closed":              {answer("ACTIVE", enhanced("CLOSED")), "", "", "none_known 0 0 inspector digest -"},
		"basic":               {answer("COMPLETE", basic), "", "", "vulnerable 1 - ecr_basic digest -"},
		"basic clean":         {answer("COMPLETE", ""), "", "", "none_known 0 - ecr_basic digest -"},
		"basic and old":       {strings.Replace(answer("COMPLETE", ""), "2026-10-05", "2026-09-05", 1), "", "", "not_verified - - ecr_basic digest scan_old"},
		"no findings object":  {strings.Replace(answer("ACTIVE", ""), `"read":true`, `"read":false`, 1), "", "", "not_verified - - inspector digest nothing_recognized"},
		"more, and none read": {strings.Replace(answer("ACTIVE", ""), `"more":false`, `"more":true`, 1), "", "", "not_verified - - inspector digest incomplete"},
		"more, and some read": {strings.Replace(answer("ACTIVE", enhanced("ACTIVE")), `"more":false`, `"more":true`, 1), "", "", "vulnerable 1 1 inspector digest -"},
		"pending":             {answer("PENDING", ""), "", "", "not_verified - - ecr digest pending"},
		"new state":           {answer("WHATEVER", ""), "", "", "not_verified - - ecr digest scan_unavailable"},
		"another shape":       {`{"status":"ACTIVE"}`, "", "", "not_verified - - ecr digest invalid_response"},
		"never scanned":       {"!not_scanned", "null", "", "not_verified - - ecr digest not_scanned"},
		"several platforms":   {"!not_scanned", index, answer("ACTIVE", enhanced("ACTIVE")), "vulnerable 1 1 inspector digest -"},
		"unsupported, a list": {answer("UNSUPPORTED_IMAGE", ""), index, answer("ACTIVE", enhanced("SUPPRESSED")), "none_known 0 0 inspector digest -"},
		"platform not listed": {"!not_scanned", strings.Replace(index, "amd64", "s390x", 1), "", "not_verified - - ecr digest multi_platform_unknown"},
		"manifest denied":     {"!not_scanned", "!access_denied", "", "not_verified - - ecr digest multi_platform_unknown"},
		"denied":              {"!access_denied", "", "", "not_verified - - ecr digest access_denied"},
		"failed":              {"!throttled", "", "", "not_verified - - ecr digest throttled"},
	} {
		var asked []string
		res := imagesIn(t, "platform", Vulnerable{}, k, func(_ context.Context, tool string, a ...string) ([]byte, string) {
			at := slices.Index(a, "--no-cli-auto-prompt") + 1
			if tool != "aws" || a[at] != "ecr" {
				t.Errorf("%s: %s %v", name, tool, a)
			}
			reply := c.first
			switch {
			case a[at+1] == "batch-get-image":
				reply = c.manifest
				asked = append(asked, "manifest")
			case slices.Contains(a, "imageDigest="+digestB):
				reply = c.second
				asked = append(asked, "platform")
			default:
				asked = append(asked, "image")
			}
			if code, failed := strings.CutPrefix(reply, "!"); failed {
				return nil, code
			}
			return []byte(reply), ""
		})
		if got := lines(res, "status", "high", "fixable", "source", "matched_by", "why"); !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s: %q", name, got)
		}
		if (c.manifest == "" && len(asked) != 1) || (c.second != "") != (len(asked) == 3) {
			t.Error(name, asked)
		}
		failed := slices.ContainsFunc(res.Sources, func(s report.Source) bool { return s.Operation == imageFindings && s.Error != nil })
		if failed != slices.Contains([]string{"failed", "another shape"}, name) {
			t.Error(name, res.Sources)
		}
		if strings.Contains(res.Note, "ecr:DescribeImageScanFindings") != (name == "denied") {
			t.Error(name, res.Note)
		}
		if strings.Contains(res.Note, "Basic scanning") != (strings.Contains(c.want, "ecr_basic") && !strings.HasPrefix(c.want, notVerified)) || strings.Contains(res.Note, "minimum") != (name == "more, and some read") {
			t.Error(name, res.Note)
		}
	}
	// The registry of another account, another Region, or a tag alone: not asked.
	for _, p := range []string{runs("p", "n", "222222222222.dkr.ecr.us-east-1.amazonaws.com/app:1", "222222222222.dkr.ecr.us-east-1.amazonaws.com/app@"+digestA),
		runs("p", "n", "111111111111.dkr.ecr.sa-east-1.amazonaws.com/app:1", "111111111111.dkr.ecr.sa-east-1.amazonaws.com/app@"+digestA), runs("p", "n", image, "")} {
		if res := imagesIn(t, "platform", Vulnerable{}, kubernetes{"nodes": oneNode, "pods": p}, nil); lines(res, "why")[0] != "no_source" {
			t.Error(res.Records)
		}
	}
	// Neither is it asked about what the operator examined.
	known := kubernetes{"nodes": oneNode, "pods": k["pods"], "vulnerabilityreports": strings.NewReplacer("r.example", fixture.Registry, `"repository":"a"`, `"repository":"app"`).Replace(said(digestA, today, debian, hole))}
	same(t, lines(imagesIn(t, "platform", Vulnerable{}, known, nil), "status", "source"), "vulnerable trivy_operator")
	// A limit on calls is told, and never read as good news.
	var pods []string
	for i := range callLimit + 1 {
		pods = append(pods, runs(fmt.Sprint("p", i), "n", fmt.Sprintf("%s/a%d:1", fixture.Registry, i), fmt.Sprintf("%s/a%d@%s", fixture.Registry, i, digestA)))
	}
	res := imagesIn(t, "platform", Vulnerable{}, kubernetes{"nodes": oneNode, "pods": strings.Join(pods, ",")}, func(context.Context, string, ...string) ([]byte, string) { return []byte(answer("ACTIVE", "")), "" })
	if !strings.Contains(res.Note, "too_many_images 1") || !slices.Contains(res.Truncated, "source") {
		t.Error(res.Note, res.Truncated)
	}
}

// The scanner on this machine, for what nothing else examined.
func TestLocalScan(t *testing.T) {
	const good = `{"Version":"0.77.0","VulnerabilityDB":{"UpdatedAt":"2026-10-05T06:00:00Z"}}`
	k := kubernetes{"nodes": oneNode, "pods": runs("p", "n", "r.example/a:1", "r.example/a@"+digestA)}
	old := strings.Replace(good, "2026-10-05", "2026-09-05", 1)
	hole := `{"Metadata":{"OS":{"Family":"debian","EOSL":true}},"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1","PkgName":"a","InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH"}]}]}`
	for name, c := range map[string]struct{ version, download, scan, all, source, want string }{
		"vulnerable":        {good, "", hole, "", "", "vulnerable 1 1 trivy digest -"},
		"clean":             {good, "", `{"Results":[{}]}`, `{"Results":[{"Packages":[{"Name":"a"}]}]}`, "", "none_known 0 0 trivy digest -"},
		"clean, long ago":   {old, "!registry_unreachable", `{}`, `{"Results":[{"Packages":[{}]}]}`, "", "not_verified - - trivy digest scan_old"},
		"found, long ago":   {old, "!registry_unreachable", hole, "", "", "vulnerable 1 1 trivy digest -"},
		"broken off":        {good, "", strings.Replace(hole, `{"Metadata"`, `{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2026-9"}]}],"Metadata":7,"x"`, 1), "", "", "not_verified - - trivy digest invalid_response"},
		"nothing inside":    {good, "", `{}`, `{"Results":[]}`, "", "not_verified - - trivy digest nothing_recognized"},
		"empty list":        {good, "", `{}`, `{"Results":[{"Packages":[]}]}`, "", "not_verified - - trivy digest nothing_recognized"},
		"unsupported":       {good, "", `{}`, `{"Metadata":{"OS":{"EOSL":true}},"Results":[{"Packages":[{}]}]}`, "", "not_verified - - trivy digest os_ended"},
		"second look fails": {good, "", `{}`, "!registry_unreachable", "", "not_verified - - trivy digest registry_unreachable"},
		"database is older": {good, "!registry_unreachable", hole, "", "", "vulnerable 1 1 trivy digest -"},
		"denied":            {good, "", "!registry_denied", "", "", "not_verified - - trivy digest registry_denied"},
		"another shape":     {good, "", `[]`, "", "", "not_verified - - trivy digest invalid_response"},
		"no database":       {`{"Version":"0.77.0"}`, "!registry_unreachable", "", "", "scanner_database", "not_verified - - - - no_source"},
		"no Trivy":          {"!missing_tool", "", "", "", "missing_tool", "not_verified - - - - no_source"},
		"old Trivy":         {`{"Version":"0.71.1"}`, "", "", "", "unsupported_scanner", "not_verified - - - - no_source"},
		"malicious Trivy":   {`{"Version":"0.69.4"}`, "", "", "", "unsupported_scanner", "not_verified - - - - no_source"},
		"built by hand":     {`{"Version":"dev"}`, "", "", "", "unsupported_scanner", "not_verified - - - - no_source"},
	} {
		res := imagesIn(t, "plain", Vulnerable{Scan: true}, k, func(_ context.Context, tool string, a ...string) ([]byte, string) {
			reply := c.scan
			switch {
			case tool != "trivy":
				t.Errorf("%s: %s", name, tool)
			case a[0] == "version":
				reply = c.version
			case a[1] == "--download-db-only":
				reply = c.download
			default:
				if c.scan == "" {
					t.Errorf("%s: scanned", name)
				}
				if !slices.Contains(a, "--platform=linux/amd64") || !slices.Equal(a[len(a)-2:], []string{"--", "r.example/a@" + digestA}) {
					t.Errorf("%s: %q", name, a)
				}
				if slices.Contains(a, "--list-all-pkgs=true") {
					reply = c.all
				}
			}
			if code, failed := strings.CutPrefix(reply, "!"); failed {
				return nil, code
			}
			return []byte(reply), ""
		})
		if got := lines(res, "status", "high", "fixable", "source", "matched_by", "why"); !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s: %q", name, got)
		}
		got := ""
		for _, source := range res.Sources { // only the ones with something to tell
			if source.Operation == localScan && source.Error != nil {
				got = source.Error.Code
			}
		}
		if got != c.source {
			t.Error(name, got)
		}
		if strings.Contains(res.Note, "could not be downloaded") != (c.download != "" && c.source == "") {
			t.Error(name, res.Note)
		}
	}
	// Two clusters, and Trivy lets one process use its cache.
	inside, busy := k.run(t, nil), make(chan struct{}, 1)
	e := setupOn(t, func(ctx context.Context, tool string, a ...string) ([]byte, string) {
		if tool == "kubectl" || slices.Contains(a, "sts") {
			return inside(ctx, tool, a...)
		}
		select {
		case busy <- struct{}{}:
		default:
			t.Error("two scans at once")
			return nil, "scanner_busy"
		}
		time.Sleep(5 * time.Millisecond)
		<-busy
		if a[0] == "version" {
			return []byte(good), ""
		}
		return []byte(hole), ""
	})
	if rep, err := e.Vulnerable(t.Context(), clusters(t, e, "plain", "platform"), Vulnerable{Scan: true}); err != nil || lines(rep.Results[1], "status")[0] != vulnerable {
		t.Error(err, rep.Results)
	}
	// A name that is not one never becomes an argument.
	odd := kubernetes{"nodes": oneNode, "pods": runs("p", "n", "--privileged", "")}
	res := imagesIn(t, "plain", Vulnerable{Scan: true}, odd, func(_ context.Context, _ string, a ...string) ([]byte, string) {
		if a[0] != "version" && a[1] != "--download-db-only" {
			t.Errorf("scanned %q", a)
		}
		return []byte(good), ""
	})
	same(t, lines(res, "image", "why"), "[withheld] name_withheld")
	// It is not even asked for its version when nothing is left to examine.
	k["vulnerabilityreports"] = `{"report":{"updateTimestamp":"` + today + `","registry":{"server":"r.example"},"artifact":{"repository":"a","tag":"1","digest":"` + digestA + `"},"os":` + debian + `}}`
	imagesIn(t, "plain", Vulnerable{Scan: true}, k, nil)
	for v, want := range map[string]bool{"0.72.0": true, "v0.77.0": true, "1.0.0": true, "0.71.9": false, "0.69.5": false, "": false, "0.80": false, "0.72.0-rc.1": false} {
		if recent(v) != want {
			t.Error(v)
		}
	}
}

// The scanner signs in to AWS with a profile that somebody named, or not at all.
func TestScannerProfile(t *testing.T) {
	fixturetest.Install(t)
	t.Setenv("AWS_PROFILE", "lab")
	t.Setenv("AWS_SECRET_ACCESS_KEY", fixture.Secret)
	args := func(image string) []string {
		return []string{"image", "--image-src=remote", "--scanners=vuln", "--format=json", "--skip-db-update", "--list-all-pkgs=false", "--quiet", "--skip-version-check", "--disable-telemetry", "--platform=linux/arm64", "--", image}
	}
	for _, c := range []struct {
		ctx         context.Context
		image, want string
	}{
		{t.Context(), fixture.Registry + "/a", "registry_denied"},
		{withProfile(t.Context(), "lab"), fixture.Registry + "/a", "image_not_found"}, // it got past the sign-in
		{withProfile(t.Context(), "other"), fixture.Registry + "/a", "adapter_failed"},
		{t.Context(), "registry.example/a", "image_not_found"},
	} {
		if _, got := Execute(c.ctx, "trivy", args(c.image)...); got != c.want {
			t.Error(c.image, got, c.want)
		}
	}
	// Podman keeps its sign-in below the second one.
	t.Setenv("TMPDIR", "/var/tmp")
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	if env := scannerEnv(t.Context()); !slices.Contains(env, "XDG_RUNTIME_DIR=/run/user/1000") || !slices.Contains(env, "TMPDIR=/var/tmp") {
		t.Error(env)
	}
	t.Setenv("XDG_RUNTIME_DIR", "relative")
	if env := scannerEnv(t.Context()); len(env) != 3 {
		t.Error(env)
	}
}

// The profile of a target opens its own registry and the one where AWS keeps
// the images of EKS in the same Region, and no other one.
func TestScanSignsInToTheTarget(t *testing.T) {
	const other = "222222222222.dkr.ecr.us-east-1.amazonaws.com/app"
	image := func(name, repository string) string { return runs(name, "n", repository+":1", repository+"@"+digestA) }
	k := kubernetes{"nodes": oneNode, "pods": strings.Join([]string{image("a", fixture.Registry+"/app"), image("b", other), image("c", strings.Replace(fixture.Registry, "us-east-1", "sa-east-1", 1)+"/app"), image("d", "r.example/app"),
		image("e", "602401143452.dkr.ecr.us-east-1.amazonaws.com/eks/coredns"), image("f", "602401143452.dkr.ecr.sa-east-1.amazonaws.com/eks/coredns"), image("g", "877085696533.dkr.ecr.us-east-1.amazonaws.com/eks/coredns")}, ",")}
	for cluster, want := range map[string]int{"platform": 2, "plain": 0} {
		inside, signed := k.run(t, estate{}), 0
		e := setupOn(t, func(ctx context.Context, tool string, a ...string) ([]byte, string) {
			switch {
			case tool == "kubectl" || slices.Contains(a, "sts"):
				return inside(ctx, tool, a...)
			case tool == "aws":
				return nil, "access_denied"
			case a[0] == "version":
				return []byte(`{"Version":"0.77.0","VulnerabilityDB":{"UpdatedAt":"2026-10-05T06:00:00Z"}}`), ""
			}
			if slices.ContainsFunc(scannerEnv(ctx), func(s string) bool { return strings.HasPrefix(s, "AWS_PROFILE=") }) {
				if signed++; !slices.Contains([]string{fixture.Registry + "/app@" + digestA, "602401143452.dkr.ecr.us-east-1.amazonaws.com/eks/coredns@" + digestA}, a[len(a)-1]) {
					t.Error(cluster, "signed in for", a[len(a)-1])
				}
			}
			return nil, "registry_denied"
		})
		if _, err := e.Vulnerable(t.Context(), clusters(t, e, cluster), Vulnerable{Scan: true}); err != nil || signed != want {
			t.Error(cluster, err, signed)
		}
	}
}

// Out of time, the rest is not verified and the caller learns how to go on.
func TestScanDeadline(t *testing.T) {
	k := kubernetes{"nodes": oneNode, "pods": runs("p", "n", "r.example/a:1", "r.example/a@"+digestA) + "," + runs("q", "n", "r.example/b:1", "r.example/b@"+digestB)}
	inside := k.run(t, nil)
	e := setupOn(t, func(ctx context.Context, tool string, a ...string) ([]byte, string) {
		switch {
		case tool == "kubectl":
			return inside(ctx, tool, a...)
		case a[0] == "version":
			return []byte(`{"Version":"0.77.0","VulnerabilityDB":{"UpdatedAt":"2026-10-05T06:00:00Z"}}`), ""
		case strings.HasSuffix(a[len(a)-1], digestA):
			return []byte(`{"Results":[{"Packages":[{}]}]}`), ""
		case a[1] != "--download-db-only":
			<-ctx.Done()
			return nil, "deadline_or_cancelled"
		}
		return nil, ""
	})
	e.Timeout, e.ScanTimeout = time.Minute, 200*time.Millisecond
	rep, err := e.Vulnerable(t.Context(), clusters(t, e, "plain"), Vulnerable{Scan: true})
	if err != nil {
		t.Fatal(err)
	}
	res := rep.Results[0]
	same(t, lines(res, "image", "status", "why"), "r.example/b:1 not_verified deadline_or_cancelled", "r.example/a:1 none_known -")
	if !strings.Contains(res.Note, "Run it again") || !slices.Contains(res.Truncated, "source") || rep.Failed() {
		t.Error(res.Note, res.Truncated, res.Sources)
	}
	e.ScanTimeout = time.Hour
	if _, err := e.Vulnerable(t.Context(), clusters(t, e, "plain"), Vulnerable{Scan: true}); !errors.Is(err, ErrLimits) {
		t.Error(err)
	}
}

func TestCountsOfVulnerabilities(t *testing.T) {
	v := verdict{found: []catalog.Vulnerability{
		{ID: "CVE-1", Severity: "medium", Package: "a"}, {ID: "CVE-1", Severity: "critical", Package: "b", Fixed: "2"}, {ID: "CVE-1", Severity: "low", Package: "c"},
		{ID: "CVE-2", Severity: "high", Package: "a"}, {ID: "CVE-3", Severity: "medium", Package: "a", Fixed: "2"},
		{ID: catalog.Withheld, Severity: "high", Package: "a"}, {ID: catalog.Withheld, Severity: "high", Package: "b"}}}
	counts, fixable := v.counts()
	if counts["critical"] != 1 || counts["high"] != 3 || counts["medium"] != 1 || counts["low"] != 0 || fixable != 1 {
		t.Error(counts, fixable)
	}
}
