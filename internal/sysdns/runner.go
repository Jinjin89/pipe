// SPDX-License-Identifier: GPL-3.0-or-later

package sysdns

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const scutilPath = "/usr/sbin/scutil"

// Runner runs a system command and returns its standard output. For scutil,
// args form a stdin command or a multi-line script.
type Runner func(name string, args ...string) (string, error)

// ContextRunner runs a system command with caller cancellation.
type ContextRunner func(ctx context.Context, name string, args ...string) (string, error)

// ExecRunner runs system commands with a timeout.
func ExecRunner(name string, args ...string) (string, error) {
	return ExecRunnerContext(context.Background(), name, args...)
}

// ExecRunnerContext runs a system command with a timeout and caller cancellation.
func ExecRunnerContext(ctx context.Context, name string, args ...string) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	command := exec.CommandContext(cmdCtx, name)
	if name != scutilPath {
		command.Args = append(command.Args, args...)
	} else {
		command.Stdin = strings.NewReader(strings.Join(args, " ") + "\nquit\n")
	}
	out, err := command.Output()
	if err != nil {
		if ctxErr := cmdCtx.Err(); ctxErr != nil {
			err = ctxErr
		}
		return string(out), fmt.Errorf("%s: %w", name, err)
	}
	return string(out), nil
}
