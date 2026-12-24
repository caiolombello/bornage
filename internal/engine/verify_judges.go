package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/caiolombello/bornage/internal/report"
)

// secondJudge answers a task with one line for each subject. It is judge.Ask,
// except in the tests of what happens when the judges differ.
type secondJudge func(ctx context.Context, task []byte) (string, error)

// judgeTask is what the second judge gets: the reads as they came, before the
// first judge made anything of them. An absent read or field stays absent.
func judgeTask(sc report.Scope, parts []snapshotRead, records []report.Record) ([]byte, error) {
	task := struct {
		Snapshot struct {
			Scope      report.Scope   `json:"scope"`
			Operations []snapshotRead `json:"operations"`
		} `json:"snapshot"`
		Subjects []any `json:"subjects"`
	}{}
	task.Snapshot.Scope = sc
	for _, read := range verifyReads {
		at := slices.IndexFunc(parts, func(p snapshotRead) bool { return p.Operation == read.operation })
		if at < 0 {
			continue
		}
		part := parts[at]
		part.Records = make([]report.Record, len(part.Records))
		for i, r := range parts[at].Records {
			part.Records[i] = slices.DeleteFunc(slices.Clone(r), func(c report.Cell) bool { return !slices.Contains(read.needs, c.Name) })
		}
		task.Snapshot.Operations = append(task.Snapshot.Operations, part)
	}
	for _, r := range records {
		task.Subjects = append(task.Subjects, r.Get("id"))
	}
	return json.Marshal(task)
}

// reconcile lets a verdict stand only when both judges give it, for the same
// reasons and with the same path. The second one can take a verdict back, and
// can never make one.
func reconcile(ctx context.Context, ask secondJudge, sc report.Scope, parts []snapshotRead, records []report.Record) {
	var lines []string
	if task, err := judgeTask(sc, parts, records); err == nil {
		if answer, err := ask(ctx, task); err == nil {
			lines = strings.Split(strings.TrimSuffix(answer, "\n"), "\n")
		}
	}
	other := make([]string, len(records)) // its verdicts
	sound := len(lines) == len(records)
	for i := 0; sound && i < len(records); i++ {
		words := strings.SplitN(lines[i], " ", 3)
		sound = len(words) == 3 && words[0] == records[i].Get("id") && slices.Contains(verdicts, words[1])
		if sound {
			other[i] = words[1]
		}
	}
	for i, r := range records {
		status, _ := r.Get("status").(string)
		switch {
		case !sound && status == inconclusive:
			because, _ := r.Get("because").([]string)
			records[i] = doubted(r, append(slices.Clone(because), "judge_failed"))
		case !sound:
			records[i] = doubted(r, []string{"judge_failed"})
		case lines[i] != ruled(r):
			records[i] = doubted(r, []string{"judges_disagree:" + status + "/" + other[i]})
		}
	}
}

// doubted is a record without its verdict and without what only a verdict
// that stands can say. The evidence stays: it tells what to read again.
func doubted(r report.Record, because []string) report.Record {
	var out report.Record
	for _, c := range r {
		switch c.Name {
		case "path", "violated", "inconclusive":
			continue
		case "status":
			c.Value = inconclusive
		case "because":
			c.Value = because
		}
		out = append(out, c)
	}
	return out
}

// ruled writes a verdict the way the second judge does.
func ruled(r report.Record) string {
	list := func(field string) string {
		values, _ := r.Get(field).([]string)
		return strings.Join(values, ",")
	}
	association, _ := r.Get("association").(string)
	return fmt.Sprintf("%s %s because=%s path=%s association=%s", r.Get("id"), r.Get("status"), list("because"), list("path"), association)
}
