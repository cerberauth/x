// Package commandend runs work that has to happen right before the running
// command is recorded, such as emitting the steps gathered over it.
package commandend

import "sync"

var (
	mu           sync.Mutex
	hooks        []func()
	instrumented bool
)

// Register adds f to the functions Run calls. Call it from init.
func Register(f func()) {
	mu.Lock()
	defer mu.Unlock()
	hooks = append(hooks, f)
}

// SetInstrumented says whether something calls Run when a command ends.
func SetInstrumented(v bool) {
	mu.Lock()
	defer mu.Unlock()
	instrumented = v
}

// Instrumented reports whether something calls Run when a command ends.
func Instrumented() bool {
	mu.Lock()
	defer mu.Unlock()
	return instrumented
}

// Run calls every registered function.
func Run() {
	mu.Lock()
	fs := hooks
	mu.Unlock()
	for _, f := range fs {
		f()
	}
}
