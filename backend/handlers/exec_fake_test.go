package handlers

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// fakeExec describes what the swapped-in commandContext should do. Tests that
// use it must not call t.Parallel: commandContext is package-level.
type fakeExec struct {
	stdout string
	stderr string
	exit   int
	// sleep makes the helper block so a context deadline can fire.
	sleep bool
	// calls records "name arg arg" for every launched command.
	calls []string
}

// useFakeExec swaps commandContext for a re-exec of the test binary running
// TestHelperProcess, restoring the original on cleanup.
func useFakeExec(t *testing.T, f *fakeExec) {
	t.Helper()
	// Env goes through the process environment, not cmd.Env: writePGDump
	// replaces cmd.Env wholesale, which would drop per-command settings.
	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("HELPER_STDOUT", f.stdout)
	t.Setenv("HELPER_STDERR", f.stderr)
	t.Setenv("HELPER_EXIT", strconv.Itoa(f.exit))
	t.Setenv("HELPER_SLEEP", fmt.Sprintf("%t", f.sleep))
	orig := commandContext
	t.Cleanup(func() { commandContext = orig })
	commandContext = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		f.calls = append(f.calls, strings.TrimSpace(name+" "+strings.Join(args, " ")))
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperProcess$") //nolint:gosec // G204: re-exec of the test binary
		return cmd
	}
}

// TestHelperProcess is the child side of useFakeExec; it is a no-op when run
// as an ordinary test.
func TestHelperProcess(_ *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	_, _ = fmt.Fprint(os.Stdout, os.Getenv("HELPER_STDOUT"))
	_, _ = fmt.Fprint(os.Stderr, os.Getenv("HELPER_STDERR"))
	if os.Getenv("HELPER_SLEEP") == "true" {
		select {}
	}
	code, _ := strconv.Atoi(os.Getenv("HELPER_EXIT"))
	os.Exit(code)
}
