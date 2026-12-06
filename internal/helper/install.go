// SPDX-License-Identifier: GPL-3.0-or-later

package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"pipe/internal/localfile"
	"pipe/internal/sysdns"
	"pipe/internal/update"
	"pipe/internal/version"
)

// UnitName is the systemd unit (Linux).
const UnitName = "pipe-helper.service"

// RenderPlist returns the LaunchDaemon for the helper binary at binary.
func RenderPlist(binary string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + Label + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>`)
	xmlEscape(&b, binary)
	b.WriteString(`</string>
		<string>helper</string>
		<string>run</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
</dict>
</plist>
`)
	return b.String()
}

func xmlEscape(b *strings.Builder, s string) {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	b.WriteString(r.Replace(s))
}

// RenderUnit returns the systemd unit for the helper binary at binary.
func RenderUnit(binary string) string {
	return `[Unit]
Description=Pipe Helper (TUN for the Pipe app)
After=network.target

[Service]
ExecStart=` + systemdQuote(binary) + ` helper run
Restart=always
RestartSec=2
RuntimeDirectory=pipe-helper
RuntimeDirectoryPreserve=yes
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
`
}

func systemdQuote(s string) string {
	if !strings.ContainsAny(s, " \t\"'\\") {
		return s
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// env is everything install and remove touch outside the paths, so tests can
// run them against a temp dir with a fake command runner.
type env struct {
	paths   Paths
	svcctl  string // absolute path of launchctl or systemctl; root never searches $PATH
	exe     func() (string, error)
	run     func(name string, args ...string) error
	runCtx  func(ctx context.Context, name string, args ...string) (string, int, error)
	chown   func(f *os.File) error // makes the file root-owned
	trusted bool

	sleep         func(time.Duration)
	processAlive  func(int) bool
	darwinTimeout time.Duration
	bootoutPoll   time.Duration
}

const (
	helperLockTimeout  = 15 * time.Second
	darwinOpTimeout    = 15 * time.Second
	defaultBootoutPoll = 100 * time.Millisecond
)

var newHelperRemoveDNS = sysdns.NewDefault

// The GUI passes the running image's digest as data to an OS-owned shell.
// Each parent is checked before creating or opening anything below it.
const stageHelperScript = `
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 077
source=$1
digest=$2
directory=$3
uid=$4
platform=$5

protected_dir() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ -O "$1" ] || return 1
    case "$platform" in
        darwin)
            mode=$(stat -f '%Lp' "$1") || return 1
            perm=$(ls -ld -- "$1" | awk '{print $1}') || return 1
            case "$perm" in *+) return 1 ;; esac
            ;;
        linux) mode=$(stat -c '%a' "$1") || return 1 ;;
        *) return 1 ;;
    esac
    [ "$((0$mode & 022))" -eq 0 ]
}

protected_dir /
case "$directory" in /*) ;; *) exit 1 ;; esac
parent=''
remaining=${directory#/}
while [ -n "$remaining" ]; do
    component=${remaining%%/*}
    case "$component" in ''|.|..) exit 1 ;; esac
    parent=$parent/$component
    if [ ! -e "$parent" ] && [ ! -L "$parent" ]; then
        mkdir -m 0755 "$parent"
    fi
    if ! protected_dir "$parent"; then
        echo "The Pipe Helper directory needs root-only write access." >&2
        exit 1
    fi
    [ "$component" != "$remaining" ] || break
    remaining=${remaining#*/}
done

staged=$(mktemp "$directory/pipe-helper-stage.XXXXXXXX")
trap 'rm -f -- "$staged"' 0
trap 'exit 1' HUP INT TERM
chmod 0700 "$staged"
if [ "$platform" = darwin ]; then
    chmod -N "$staged" 2>/dev/null || true
    case "$(ls -ld -- "$staged" | awk '{print $1}')" in *+) exit 1 ;; esac
fi
[ -f "$source" ]
cat < "$source" > "$staged"
case "$platform" in
    darwin) actual=$(env -i /usr/bin/shasum -a 256 < "$staged") ;;
    linux) actual=$(sha256sum < "$staged") ;;
esac
if [ "${actual%% *}" != "$digest" ]; then
    echo "The Pipe executable changed before it could be installed." >&2
    exit 1
fi
chown 0:0 "$staged"
chmod 0755 "$staged"
"$staged" helper install --uid "$uid"
`

func realEnv() (env, error) {
	p, ok := PathsFor(runtime.GOOS)
	if !ok {
		return env{}, errors.New("Pipe Helper isn't available on this system.")
	}
	ctl := "/bin/launchctl"
	if runtime.GOOS != "darwin" {
		ctl = "/usr/bin/systemctl"
		if _, err := os.Stat(ctl); err != nil {
			ctl = "/bin/systemctl"
		}
	}
	return env{
		trusted: true,
		paths:   p,
		svcctl:  ctl,
		exe: func() (string, error) {
			exe, err := os.Executable()
			if err != nil {
				return "", err
			}
			return filepath.EvalSymlinks(exe)
		},
		run: func(name string, args ...string) error {
			_, _, err := runServiceCommand(context.Background(), name, args...)
			return err
		},
		runCtx:       runServiceCommand,
		chown:        func(f *os.File) error { return f.Chown(0, 0) },
		processAlive: helperProcessAlive,
	}, nil
}

func runServiceCommand(ctx context.Context, name string, args ...string) (string, int, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	code := commandExitCode(err)
	if ctxErr := ctx.Err(); ctxErr != nil {
		err = ctxErr
	}
	if err != nil {
		err = fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), code, err
}

func commandExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

func (e env) launchctl(ctx context.Context, args ...string) (string, int, error) {
	if err := operationContextErr(ctx); err != nil {
		return "", -1, err
	}
	if e.runCtx != nil {
		return e.runCtx(ctx, e.svcctl, args...)
	}
	if err := e.run(e.svcctl, args...); err != nil {
		return err.Error(), commandExitCode(err), err
	}
	return "", 0, nil
}

func (e env) wait(ctx context.Context, delay time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		delay = min(delay, time.Until(deadline))
	}
	if delay <= 0 {
		return context.DeadlineExceeded
	}
	if e.sleep != nil {
		e.sleep(delay)
	} else {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	return operationContextErr(ctx)
}

func (e env) darwinOperationContext() (context.Context, context.CancelFunc) {
	timeout := e.darwinTimeout
	if timeout <= 0 {
		timeout = darwinOpTimeout
	}
	return context.WithTimeout(context.Background(), timeout)
}

func operationContextErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// The last retry timer can fire before the context's deadline timer.
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func opLockPath(socketPath string) string { return socketPath + ".op.lock" }

func (e env) lockOperation(goos string) (*lockedFile, error) {
	socket := e.paths.Socket
	if socket == "" {
		return nil, nil
	}
	if goos == "linux" {
		paths, _ := PathsFor(goos)
		if socket == paths.Socket {
			// Older systemd units remove the socket directory at stop.
			socket = filepath.Dir(socket)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), helperLockTimeout)
	defer cancel()
	lock, err := acquireFileLockCtx(ctx, opLockPath(socket))
	if err != nil {
		return nil, fmt.Errorf("acquire helper operation lock: %w", err)
	}
	return lock, nil
}

func checkUID(uid int) error {
	if uid <= 0 {
		return errors.New("The user id must be greater than 0.")
	}
	if _, err := user.LookupId(strconv.Itoa(uid)); err != nil {
		return fmt.Errorf("There is no user with id %d.", uid)
	}
	return nil
}

// InstallService installs or upgrades Pipe Helper. It needs root.
func InstallService(uid int) error {
	if err := checkUID(uid); err != nil {
		return err
	}
	e, err := realEnv()
	if err != nil {
		return err
	}
	return install(e, runtime.GOOS, uid)
}

// RemoveService stops Pipe Helper and deletes its files. It needs root.
func RemoveService() error {
	e, err := realEnv()
	if err != nil {
		return err
	}
	return remove(e, runtime.GOOS)
}

func install(e env, goos string, uid int) error {
	lock, err := e.lockOperation(goos)
	if err != nil {
		return err
	}
	defer lock.Unlock()

	exe, err := e.exe()
	if err != nil {
		return err
	}
	open := os.Open
	if e.trusted {
		open = localfile.OpenTrustedRunningImage
	}
	in, err := open(exe)
	if err != nil {
		return err
	}
	defer in.Close()
	p := e.paths
	mkdir := func(path string) error { return os.MkdirAll(path, 0755) }
	if e.trusted {
		mkdir = localfile.MakeTrustedDirectory
	}
	for _, f := range []string{p.Binary, p.Owner, p.Service} {
		if err := mkdir(filepath.Dir(f)); err != nil {
			return err
		}
	}
	if err := rejectNewerHelper(p.Binary); err != nil {
		return err
	}
	if e.trusted {
		if err := localfile.InstallTrustedExecutable(in, p.Binary); err != nil {
			return err
		}
	} else if err := writeRoot(e, p.Binary, 0o755, in); err != nil {
		return err
	}
	if err := writeRoot(e, p.Owner, 0o644, strings.NewReader(strconv.Itoa(uid)+"\n")); err != nil {
		return err
	}
	if goos == "darwin" {
		if err := writeRoot(e, p.Service, 0o644, strings.NewReader(RenderPlist(p.Binary))); err != nil {
			return err
		}
		ctx, cancel := e.darwinOperationContext()
		defer cancel()
		if err := waitDarwinBootout(ctx, e, lock); err != nil {
			return err
		}
		return bootstrapDarwin(ctx, e)
	}
	if err := writeRoot(e, p.Service, 0o644, strings.NewReader(RenderUnit(p.Binary))); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", UnitName}, {"restart", UnitName}} {
		if err := e.run(e.svcctl, args...); err != nil {
			return err
		}
	}
	return nil
}

func waitDarwinBootout(ctx context.Context, e env, lock *lockedFile) error {
	pid, err := lock.ReadPID()
	if err != nil {
		return fmt.Errorf("read saved Pipe Helper PID: %w", err)
	}
	target := "system/" + Label
	poll := e.bootoutPoll
	if poll <= 0 {
		poll = defaultBootoutPoll
	}

	// Read a conclusive state before bootout can hide the legacy helper's PID.
	for {
		out, code, printErr := e.launchctl(ctx, "print", target)
		if printErr == nil {
			reported := launchctlPID(out)
			if reported == 0 || reported == pid {
				break
			}
			if pid != 0 {
				// Preserve the earlier fence until that process exits. Re-read
				// the job afterward in case launchd restarted it while we waited.
				if err := waitDarwinProcessExit(ctx, e, lock, pid, poll); err != nil {
					return err
				}
				pid = 0
				continue
			}
			if err := lock.WritePID(reported); err != nil {
				return fmt.Errorf("save Pipe Helper PID %d before bootout: %w", reported, err)
			}
			pid = reported
			break
		}
		if isLaunchctlMissingService(out, code, printErr) {
			break
		}
		if err := e.wait(ctx, poll); err != nil {
			return fmt.Errorf("read Pipe Helper launchd state before bootout: %w", errors.Join(err, printErr))
		}
	}

	_, _, bootoutErr := e.launchctl(ctx, "bootout", target)
	for {
		out, code, printErr := e.launchctl(ctx, "print", target)
		if isLaunchctlMissingService(out, code, printErr) {
			break
		}
		if err := e.wait(ctx, poll); err != nil {
			return fmt.Errorf("wait for launchd to unload Pipe Helper: %w", errors.Join(err, bootoutErr, printErr))
		}
	}

	if pid != 0 {
		if err := waitDarwinProcessExit(ctx, e, lock, pid, poll); err != nil {
			return err
		}
	}
	daemon, err := e.lockDaemon(ctx)
	if err != nil {
		return err
	}
	daemon.Unlock()
	return operationContextErr(ctx)
}

func waitDarwinProcessExit(ctx context.Context, e env, lock *lockedFile, pid int, poll time.Duration) error {
	alive := e.processAlive
	if alive == nil {
		alive = helperProcessAlive
	}
	for alive(pid) {
		if err := e.wait(ctx, poll); err != nil {
			return fmt.Errorf("wait for Pipe Helper process %d to exit: %w", pid, err)
		}
	}
	if err := lock.ClearPID(); err != nil {
		return fmt.Errorf("clear exited Pipe Helper PID %d: %w", pid, err)
	}
	return nil
}

func (e env) lockDaemon(ctx context.Context) (*lockedFile, error) {
	if e.paths.Socket == "" {
		return nil, operationContextErr(ctx)
	}
	lock, err := acquireFileLockCtx(ctx, daemonLockPath(e.paths.Socket))
	if err != nil {
		return nil, fmt.Errorf("wait for the Pipe Helper daemon lock: %w", err)
	}
	return lock, nil
}

func launchctlPID(out string) int {
	for line := range strings.Lines(out) {
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(key) == "pid" {
			if pid, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && pid > 0 {
				return pid
			}
		}
	}
	return 0
}

func isLaunchctlMissingService(out string, code int, err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	text := strings.ToLower(out)
	return code == 113 || code == 3 || strings.Contains(text, "could not find service") || strings.Contains(text, "no such process")
}

func bootstrapDarwin(ctx context.Context, e env) error {
	for delay := 200 * time.Millisecond; ; delay = min(delay*2, time.Second) {
		out, code, err := e.launchctl(ctx, "bootstrap", "system", e.paths.Service)
		if ctxErr := operationContextErr(ctx); ctxErr != nil {
			return fmt.Errorf("bootstrap Pipe Helper: %w", errors.Join(ctxErr, err))
		}
		if !isTransientBootstrapError(out, code, err) {
			return err
		}
		if waitErr := e.wait(ctx, delay); waitErr != nil {
			return fmt.Errorf("bootstrap Pipe Helper: %w", errors.Join(waitErr, err))
		}
	}
}

var transientBootstrapError = regexp.MustCompile(`(?i)\b(input/output error|operation already in progress|resource busy|exit status (5|16|37))\b`)

func isTransientBootstrapError(out string, code int, err error) bool {
	return err != nil && (code == 5 || code == 16 || code == 37 ||
		transientBootstrapError.MatchString(out) || transientBootstrapError.MatchString(err.Error()))
}

func rejectNewerHelper(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) {
		return errors.New("The installed Pipe Helper changed. Try again.")
	}
	if _, _, installed, ok := version.ScanIdentity(f); ok {
		if order, comparable := update.CompareVersions(installed, version.Version); comparable && order > 0 {
			return ErrNewer
		}
	}
	return nil
}

func remove(e env, goos string) error {
	lock, err := e.lockOperation(goos)
	if err != nil {
		return err
	}
	defer lock.Unlock()

	p := e.paths
	var ctx context.Context
	var cancel context.CancelFunc
	if goos != "darwin" {
		e.run(e.svcctl, "disable", "--now", UnitName)
		// systemctl has its own stop timeout. Bound the lock wait separately.
		ctx, cancel = context.WithTimeout(context.Background(), helperLockTimeout)
	} else {
		ctx, cancel = e.darwinOperationContext()
	}
	defer cancel()
	if goos == "darwin" {
		if err := waitDarwinBootout(ctx, e, lock); err != nil {
			return err
		}
	}
	daemon, err := e.lockDaemon(ctx)
	if err != nil {
		return err
	}
	defer daemon.Unlock()

	if goos == "darwin" {
		dns := newHelperRemoveDNS()
		release, err := dns.TryAcquireOwner()
		if err == nil {
			defer release()
			if err := dns.RepairContext(ctx); err != nil && !errors.Is(err, sysdns.ErrNetworkServicesPending) {
				return fmt.Errorf("repair system DNS before removing helper: %w", err)
			}
		} else if !errors.Is(err, sysdns.ErrDNSOwned) {
			return fmt.Errorf("acquire system DNS ownership before removing helper: %w", err)
		}
	}
	var first error
	for _, path := range []string{p.Service, p.Binary, p.Owner, p.Socket} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) && first == nil {
			first = err
		}
	}
	os.Remove(filepath.Dir(p.Owner)) // only succeeds when empty
	if goos != "darwin" {
		e.run(e.svcctl, "daemon-reload")
	}
	return first
}

// writeRoot writes r to path as a root-owned file of the given mode: temp
// file in the same directory, chmod and chown on the open file, fsync, rename.
func writeRoot(e env, path string, mode os.FileMode, r io.Reader) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pipe-helper-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op after the rename
	defer tmp.Close()
	for _, step := range []func() error{
		func() error { _, err := io.Copy(tmp, r); return err },
		func() error { return e.chown(tmp) },
		func() error { return tmp.Chmod(mode) },
		tmp.Sync,
		tmp.Close,
	} {
		if err := step(); err != nil {
			return err
		}
	}
	return os.Rename(tmp.Name(), path)
}
