//go:build linux

package lsm

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The selftest helper: `cfm lsm __selftest-run <scenario> <workdir>`, started
// by RunSelftest (selftest.go) as the unprivileged test user. One trigger
// per run; see the scenario table for what each does. It reports on fd 3
// (a pipe to the CLI): nothing, "note <text>" (the trigger ran; the kernel
// said something worth showing), "skip <reason>" or "error <text>".
//
// It refuses to run as root or without the CLI's environment marker, so a
// stray invocation does nothing.

const (
	SelftestHelperArg = "__selftest-run"
	selftestHelperEnv = "CFM_LSM_SELFTEST"
	selftestComm      = "cfm-selftest"
)

// selftestTrueCandidates is where a copy of true(1) is read from.
var selftestTrueCandidates = []string{"/usr/bin/true", "/bin/true"}

// RunSelftestHelper is the helper's entry point; returns the exit code.
func RunSelftestHelper(args []string) int {
	if os.Getenv(selftestHelperEnv) != "1" || len(args) != 2 {
		fmt.Fprintln(os.Stderr, "lsm: "+SelftestHelperArg+" is internal to `cfm lsm selftest`")
		return 2
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "lsm: "+SelftestHelperArg+" refuses to run as root")
		return 2
	}
	status := os.NewFile(3, "selftest-status")
	if status == nil {
		return 2
	}
	syscall.CloseOnExec(3)
	report := func(format string, a ...any) {
		fmt.Fprintf(status, format, a...)
	}
	// Every trigger runs on this one OS thread, named so no comm
	// allowlist (BPF-001's and FS-008's trust "cfm") hides it and so the
	// log line says what it is. An exec from this thread keeps the name
	// until the new image replaces it, which is after the exec hooks.
	runtime.LockOSThread()
	_ = unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(&[]byte(selftestComm + "\x00")[0])), 0, 0, 0)

	work := args[1]
	note, err := runSelftestScenario(args[0], work)
	switch {
	case errors.Is(err, errSelftestSkip):
		report("skip %s", note)
	case err != nil:
		report("error %v", err)
	case note != "":
		report("note %s", note)
	}
	return 0
}

var errSelftestSkip = errors.New("skip")

// refusedNote describes a syscall error that is the expected answer for
// an unprivileged trigger (the event fires before the kernel refuses).
func refusedNote(what string, err error) string {
	if err == nil {
		return what + " succeeded"
	}
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return what + " refused by the kernel, as expected"
	}
	return fmt.Sprintf("%s: %v", what, err)
}

// execNote describes a failed exec trigger: EPERM is the policy's own
// enforce verdict.
func execNote(err error) string {
	if errors.Is(err, unix.EPERM) {
		return "exec refused with EPERM: the policy is enforcing"
	}
	return fmt.Sprintf("exec failed: %v", err)
}

func selftestTruePath() (string, error) {
	for _, p := range selftestTrueCandidates {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", fmt.Errorf("no true(1) in %v", selftestTrueCandidates)
}

// copyTrue writes a copy of true(1) to dst (0700), closed on return.
func copyTrue(dst string) error {
	src, err := selftestTruePath()
	if err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// loopbackConn returns an fd of the client end of an established loopback
// TCP connection (the listener and the server end stay open until exec).
func loopbackConn() (int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return -1, err
	}
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			_, _ = io.Copy(io.Discard, c)
		}
	}()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		return -1, err
	}
	f, err := c.(*net.TCPConn).File()
	if err != nil {
		return -1, err
	}
	// Held until exec: a collected *os.File or net.Conn closes its fd.
	selftestKeep = append(selftestKeep, ln, c, f)
	return int(f.Fd()), nil
}

// selftestKeep keeps the loopback connection's objects reachable until the
// helper execs.
var selftestKeep []any

func runSelftestScenario(name, work string) (string, error) {
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	switch name {
	case "exec001": // CFML-EXEC-001
		src, err := selftestTruePath()
		if err != nil {
			return "", err
		}
		b, err := os.ReadFile(src)
		if err != nil {
			return "", err
		}
		fd, err := unix.MemfdCreate(selftestComm, 0)
		if err != nil {
			return "", fmt.Errorf("memfd_create: %w", err)
		}
		if _, err := unix.Write(fd, b); err != nil {
			return "", err
		}
		err = unix.Exec(fmt.Sprintf("/proc/self/fd/%d", fd), []string{"true"}, env)
		return execNote(err), nil

	case "exec003", "exec005": // CFML-EXEC-003 (fds 0-2) / CFML-EXEC-005 (fd 0)
		fd, err := loopbackConn()
		if err != nil {
			return "", fmt.Errorf("loopback connection: %w", err)
		}
		targets := []int{0, 1, 2}
		path, argv := "", []string{}
		if name == "exec005" {
			targets = []int{0}
			path, argv = "/bin/sh", []string{"sh", "-c", ":"}
		} else {
			if path, err = selftestTruePath(); err != nil {
				return "", err
			}
			argv = []string{"true"}
		}
		for _, t := range targets {
			if err := unix.Dup3(fd, t, 0); err != nil {
				return "", fmt.Errorf("dup3: %w", err)
			}
		}
		err = unix.Exec(path, argv, env)
		return execNote(err), nil

	case "exec004": // CFML-EXEC-004
		p := filepath.Join(work, "exec004")
		if err := copyTrue(p); err != nil {
			return "", err
		}
		fd, err := unix.Open(p, unix.O_RDONLY, 0)
		if err != nil {
			return "", err
		}
		if err := os.Remove(p); err != nil {
			return "", err
		}
		err = unix.Exec(fmt.Sprintf("/proc/self/fd/%d", fd), []string{"true"}, env)
		return execNote(err), nil

	case "exec006": // CFML-EXEC-006
		p := filepath.Join(work, "exec006")
		if err := copyTrue(p); err != nil {
			return "", err
		}
		err := unix.Exec(p, []string{"true"}, env)
		return execNote(err), nil

	case "fs005": // CFML-FS-005: create in a directory watched for the run
		f, err := os.OpenFile(filepath.Join(work, "watched", "created"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, unix.EPERM) {
				return "create refused with EPERM", nil
			}
			return "", err
		}
		return "", f.Close()

	case "fs006": // CFML-FS-006: read through the fd root opened (fd 4)
		f := os.NewFile(4, "fs006")
		if f == nil {
			return "", fmt.Errorf("no fd 4")
		}
		buf := make([]byte, 1)
		if _, err := f.Read(buf); err != nil {
			return "", fmt.Errorf("read: %w", err)
		}
		return "", nil

	case "fs007": // CFML-FS-007: suid bit on a non-executable file
		p := filepath.Join(work, "fs007")
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			return "", err
		}
		if err := unix.Chmod(p, unix.S_ISUID|0o600); err != nil {
			if errors.Is(err, unix.EPERM) {
				return "chmod refused with EPERM: the policy is enforcing", nil
			}
			return "", err
		}
		return "", nil

	case "fs008": // CFML-FS-008: write a file watched as a knob for the run
		f, err := os.OpenFile(filepath.Join(work, "knob"), os.O_WRONLY, 0)
		if err != nil {
			return "", err
		}
		defer f.Close()
		if _, err := f.Write([]byte("x")); err != nil {
			if errors.Is(err, unix.EPERM) {
				return "write refused with EPERM: the policy is enforcing", nil
			}
			return "", err
		}
		return "", nil

	case "cred002": // CFML-CRED-002: this thread only, euid -> 0
		// The helper started with CAP_SETUID in its ambient set; real
		// and saved uid stay the test user's, the exe has no suid bit.
		_, _, e := unix.RawSyscall(unix.SYS_SETRESUID, uintptr(^uint32(0)), 0, uintptr(^uint32(0)))
		if e != 0 {
			return "", fmt.Errorf("setresuid(-1, 0, -1): %w", e)
		}
		// This thread now has euid 0: do nothing more and exit.
		return "", nil

	case "cred004": // CFML-CRED-004: fired while the helper was started
		// with an ambient capability; nothing left to do.
		return "", nil

	case "exec007": // CFML-EXEC-007
		fd, err := unix.Open("/dev/null", unix.O_RDONLY, 0)
		if err != nil {
			return "", err
		}
		defer unix.Close(fd)
		return refusedNote("finit_module", unix.FinitModule(fd, "", 0)), nil

	case "exec008": // CFML-EXEC-008
		fd, err := unix.Open("/dev/null", unix.O_RDONLY, 0)
		if err != nil {
			return "", err
		}
		defer unix.Close(fd)
		return refusedNote("kexec_file_load", unix.KexecFileLoad(fd, fd, "", 0)), nil

	case "bpf001": // CFML-BPF-001
		attr := struct {
			MapType, KeySize, ValueSize, MaxEntries, MapFlags uint32
		}{MapType: 2 /* BPF_MAP_TYPE_ARRAY */, KeySize: 4, ValueSize: 4, MaxEntries: 1}
		r, _, e := unix.Syscall(unix.SYS_BPF, 0 /* BPF_MAP_CREATE */, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
		if e == 0 {
			unix.Close(int(r))
			return "bpf(BPF_MAP_CREATE) succeeded (unprivileged BPF is allowed here)", nil
		}
		return refusedNote("bpf(BPF_MAP_CREATE)", e), nil

	case "obs004": // CFML-OBS-004: attach to our own child
		sleep := "/usr/bin/sleep"
		if _, err := os.Stat(sleep); err != nil {
			sleep = "/bin/sleep"
		}
		cmd := exec.Command(sleep, "30")
		cmd.Env = env
		if err := cmd.Start(); err != nil {
			return "", err
		}
		pid := cmd.Process.Pid
		defer func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}()
		aerr := unix.PtraceAttach(pid)
		if aerr == nil {
			var ws unix.WaitStatus
			_, _ = unix.Wait4(pid, &ws, unix.WALL, nil)
			_ = unix.PtraceDetach(pid)
			return "", nil
		}
		// The attach can be refused BEFORE the BPF hook: Yama at
		// ptrace_scope=2, CloudLinux's kernel.user_ptrace=0. That is
		// the kernel blocking it, not a blind OBS-004, so prove the
		// hook with a PTRACE_MODE_READ access instead: opening
		// /proc/<child>/environ goes through ptrace_may_access, which
		// neither of those refuses (Yama gates attach only).
		note := refusedNote("ptrace attach", aerr)
		f, rerr := os.Open(fmt.Sprintf("/proc/%d/environ", pid))
		if rerr != nil {
			return note + "; /proc/<child>/environ: " + rerr.Error(), nil
		}
		_ = f.Close()
		return note + "; read /proc/<child>/environ instead (PTRACE_MODE_READ)", nil

	case "net002": // CFML-NET-002
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
		if err == nil {
			unix.Close(fd)
			return "raw socket succeeded (the test user has CAP_NET_RAW?)", nil
		}
		return refusedNote("raw socket", err), nil
	}
	return "", fmt.Errorf("unknown scenario %q", name)
}
