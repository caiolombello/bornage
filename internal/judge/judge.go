// Package judge runs the second opinion on `bornage verify`. The rules are
// written a second time, in Blood, and compiled to a WebAssembly module that
// imports nothing: it gets one JSON text and returns another, and reaches no
// file, no network, no clock and no credentials. See docs/adr/0014-two-judges.md.
package judge

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// Built by scripts/blood_build.sh. CI builds it again and compares every byte.
//
//go:embed judge.wasm
var module []byte

const (
	memoryPages = 512 << 20 / 65536
	timeLimit   = 30 * time.Second
	answerLimit = 64 << 20
)

// ErrJudge is all that is said about a module that did not answer.
var ErrJudge = errors.New("the second judge did not answer")

type program struct {
	runtime wazero.Runtime
	code    wazero.CompiledModule
}

// Compiling takes some 0.1 s, so it waits until somebody asks.
var load = sync.OnceValues(func() (*program, error) {
	p, err := compile(wazero.NewRuntimeConfig(), module)
	if err != nil { // a system that refuses memory to run new code from
		p, err = compile(wazero.NewRuntimeConfigInterpreter(), module)
	}
	return p, err
})

func compile(config wazero.RuntimeConfig, code []byte) (p *program, err error) {
	defer func() {
		if recover() != nil { // wazero panics when it gets no such memory
			p, err = nil, ErrJudge
		}
	}()
	ctx := context.Background()
	r := wazero.NewRuntimeWithConfig(ctx, config.WithMemoryLimitPages(memoryPages).WithCloseOnContextDone(true))
	c, err := r.CompileModule(ctx, code)
	if err != nil {
		return nil, errors.Join(err, r.Close(ctx))
	}
	return &program{r, c}, nil
}

// Ask returns one line for each subject of the task.
func Ask(ctx context.Context, task []byte) (string, error) {
	p, err := load()
	if err != nil {
		return "", ErrJudge
	}
	return p.ask(ctx, task)
}

func (p *program) ask(ctx context.Context, task []byte) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeLimit)
	defer cancel()
	// The answer is written only when it fits. Its size comes back either way.
	size := uint32(64 << 10)
	for range 2 {
		answer, need, err := p.run(ctx, task, size)
		if err != nil || need == 0 || need > answerLimit {
			return "", errors.Join(ErrJudge, err)
		}
		if need <= size {
			return answer, nil
		}
		size = need
	}
	return "", ErrJudge
}

// run uses a new instance, with a memory of its own, so nothing is left from
// the call before and nothing has to be freed.
func (p *program) run(ctx context.Context, task []byte, size uint32) (answer string, need uint32, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: panic", ErrJudge)
		}
	}()
	m, err := p.runtime.InstantiateModule(ctx, p.code, wazero.NewModuleConfig().WithName("").WithStartFunctions("__wasm_call_ctors"))
	if err != nil {
		return "", 0, err
	}
	defer m.Close(context.WithoutCancel(ctx))
	in, err := allocate(ctx, m, uint32(len(task)))
	if err != nil {
		return "", 0, err
	}
	out, err := allocate(ctx, m, size)
	if err != nil {
		return "", 0, err
	}
	if !m.Memory().Write(in, task) {
		return "", 0, ErrJudge
	}
	need, err = call(ctx, m, "bornage_judge", uint64(in), uint64(len(task)), uint64(out), uint64(size))
	if err != nil || need > size {
		return "", need, err
	}
	data, ok := m.Memory().Read(out, need)
	if !ok {
		return "", 0, ErrJudge
	}
	return string(data), need, nil
}

func allocate(ctx context.Context, m api.Module, size uint32) (uint32, error) {
	at, err := call(ctx, m, "blood_alloc", uint64(size), 16)
	if err == nil && at == 0 {
		err = ErrJudge
	}
	return at, err
}

func call(ctx context.Context, m api.Module, name string, args ...uint64) (uint32, error) {
	f := m.ExportedFunction(name)
	if f == nil {
		return 0, ErrJudge
	}
	out, err := f.Call(ctx, args...)
	if err != nil || len(out) != 1 {
		return 0, errors.Join(ErrJudge, err)
	}
	return api.DecodeU32(out[0]), nil
}
