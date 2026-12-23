package engine

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
)

// callLimit caps how many calls one step or one operation turns into. Every
// call is a process, so an account with more parents than this gets an
// incomplete read that says so, not a run of several minutes.
const callLimit = 100

// lists remembers the answers of steps, because operations that run together
// often start from the same list.
type lists struct {
	mu      sync.Mutex
	answers map[string]func() ([]string, bool, string)
}

// arguments runs the steps of an operation and returns the extra arguments of
// each call to make. An operation without steps is one call without extras.
func (e *Engine) arguments(ctx context.Context, t config.Target, r read) ([][]string, bool, string) {
	calls, more := [][]string{r.given}, false
	for i := range r.op.Steps {
		step := &r.op.Steps[i]
		values, cut, codes := make([][]string, len(calls)), make([]bool, len(calls)), make([]string, len(calls))
		each(len(calls), e.Workers, func(n int) {
			values[n], cut[n], codes[n] = e.list(ctx, t, r, step, calls[n])
		})
		var next [][]string
		last := i == len(r.op.Steps)-1
		for n, call := range calls {
			if i == 0 && r.parent != "" {
				values[n] = slices.DeleteFunc(slices.Clone(values[n]), func(v string) bool { return v != r.parent })
			}
			if last && r.only != nil {
				values[n] = slices.DeleteFunc(slices.Clone(values[n]), func(v string) bool { return !r.only(v) })
			}
			if codes[n] != "" && (codes[n] != "gone" || i == 0) {
				return nil, false, codes[n]
			}
			more = more || cut[n]
			for batch := range slices.Chunk(values[n], cmp.Or(step.Batch, 1)) {
				next = append(next, append(append(slices.Clone(call), step.Flag), batch...))
			}
		}
		if len(next) > callLimit {
			next, more = next[:callLimit], true
		}
		calls = next
	}
	return calls, more, ""
}

func (e *Engine) list(ctx context.Context, t config.Target, r read, step *catalog.Step, extra []string) ([]string, bool, string) {
	args := append([]string{r.op.Service, step.Command}, extra...)
	args = append(args, fixed(t, step.Extra)...)
	size := 0
	if op := catalog.Find(r.op.Service + " " + step.Command); op != nil {
		size = op.PageSize
	}
	args = append(args, paging(false, step.NativePageSize, size)...)
	args = append(args, "--query", "{ids:"+step.Items+",more:NextToken!=`null`}")
	var once sync.Once
	var ids []string
	var more bool
	var code string
	read := func() ([]string, bool, string) {
		once.Do(func() { ids, more, code = e.listOnce(ctx, t, step, args) })
		return ids, more, code
	}
	if r.lists != nil {
		key := strings.Join(args, "\x00")
		r.lists.mu.Lock()
		if r.lists.answers == nil {
			r.lists.answers = map[string]func() ([]string, bool, string){}
		}
		if have := r.lists.answers[key]; have != nil {
			read = have
		} else {
			r.lists.answers[key] = read
		}
		r.lists.mu.Unlock()
	}
	return read()
}

func (e *Engine) listOnce(ctx context.Context, t config.Target, step *catalog.Step, args []string) ([]string, bool, string) {
	data, code := e.aws(ctx, t, args...)
	if code != "" {
		return nil, false, code
	}
	var reply struct {
		IDs  []any `json:"ids"`
		More *bool `json:"more"`
	}
	if !decode(data, &reply) || reply.IDs == nil || reply.More == nil {
		return nil, false, "invalid_response"
	}
	out := make([]string, 0, len(reply.IDs))
	for _, v := range reply.IDs {
		s, ok := step.Argument(v)
		if !ok {
			return nil, false, "invalid_response"
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return slices.Compact(out), *reply.More, ""
}
