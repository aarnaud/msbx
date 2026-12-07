#!/usr/bin/env python3
"""Phase (d) acceptance: attach / detach / reattach through a real pty.

Run from a workspace directory (the VM of that workspace is used):
    test/session.py [path/to/msbx] [extra msbx flags...]
"""
import os
import shutil
import pty
import select
import signal
import struct
import subprocess
import sys
import time
import fcntl
import termios

MSBX = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "bin", "msbx")
FLAGS = sys.argv[2:]
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else f"   [{detail[-300:]!r}]"))


class Term:
    """msbx running on the slave side of a pty we control."""

    def __init__(self, args, rows=30, cols=100):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execv(MSBX, [MSBX] + args)
        self.resize(rows, cols)
        self.buf = b""

    def resize(self, rows, cols):
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        if hasattr(self, "pid") and self.pid:
            try:
                os.kill(self.pid, signal.SIGWINCH)
            except ProcessLookupError:
                pass

    def send(self, s):
        os.write(self.fd, s.encode() if isinstance(s, str) else s)

    def expect(self, needle, timeout=15):
        needle = needle.encode() if isinstance(needle, str) else needle
        end = time.time() + timeout
        while needle not in self.buf:
            left = end - time.time()
            if left <= 0:
                return False
            r, _, _ = select.select([self.fd], [], [], left)
            if r:
                try:
                    data = os.read(self.fd, 65536)
                except OSError:
                    return needle in self.buf
                if not data:
                    return needle in self.buf
                self.buf += data
        return True

    def wait(self, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                try:
                    while True:
                        r, _, _ = select.select([self.fd], [], [], 0.1)
                        if not r:
                            break
                        data = os.read(self.fd, 65536)
                        if not data:
                            break
                        self.buf += data
                except OSError:
                    pass
                return os.waitstatus_to_exitcode(status)
            time.sleep(0.05)
        os.kill(self.pid, signal.SIGKILL)
        return None


def run(args, **kw):
    return subprocess.run([MSBX] + args, capture_output=True, text=True, timeout=120, **kw)


# Clean slate for this workspace's main session.
run(["exec", *FLAGS, "--", "true"])

# 1. Attach a shell, check it is a pty in the workspace, start a long job.
t = Term([*FLAGS])
check("attach: shell prompt reachable", t.expect("Ctrl-] d to detach") and (t.send("echo READY-$((40+2))\r") or True) and t.expect("READY-42"), t.buf.decode(errors="replace"))
t.send("tty; stty size\r")
check("session has a pty", t.expect("/dev/pts/"), t.buf.decode(errors="replace"))
check("window size forwarded (30 100)", t.expect("30 100"), t.buf.decode(errors="replace"))
t.resize(40, 120)
time.sleep(0.3)
t.send("stty size\r")
check("resize forwarded (40 120)", t.expect("40 120"), t.buf.decode(errors="replace"))
t.send("pwd\r")
check("cwd is the host cwd", t.expect(os.getcwd()), t.buf.decode(errors="replace"))
t.send("for i in $(seq 1 30); do echo tick-$i; sleep 0.2; done; echo JOB-DONE\r")
check("long job started", t.expect("tick-2"), t.buf.decode(errors="replace"))

# 2. Detach with Ctrl-] d while the job runs.
t.send(b"\x1dd")
code = t.wait()
check("Ctrl-] d detaches and exits 0", code == 0 and b"detached" in t.buf, f"code={code} {t.buf.decode(errors='replace')}")

# 3. Kill-the-terminal case: a second client attaches, its controlling
#    process is killed (SIGKILL, like a closed terminal), session survives.
t2 = Term([*FLAGS])
check("reattach replays scrollback", t2.expect("tick-2", timeout=10), t2.buf.decode(errors="replace"))
os.kill(t2.pid, signal.SIGKILL)
t2.wait()

time.sleep(2)
ls = run(["ls"])
check("msbx ls shows the VM running with a session", "running" in ls.stdout.lower(), ls.stdout + ls.stderr)

# 4. Reattach: job still running or finished, output intact.
t3 = Term([*FLAGS])
# Wait for the job's own output: "JOB-DONE" alone also matches the echoed
# command line in the replayed scrollback.
ok = t3.expect("tick-30\r\nJOB-DONE", timeout=20)
check("job survived detach + killed client, output intact", ok, t3.buf.decode(errors="replace"))

# 5. msbx detach from another terminal kicks the attached client.
d = run(["detach", *FLAGS])
code = t3.wait(timeout=10)
check("msbx detach disconnects the attached client", d.returncode == 0 and code is not None, f"{d.stderr} code={code}")

# 6. Exiting the shell ends the session; exit code propagates.
t4 = Term([*FLAGS])
t4.expect("Ctrl-] d to detach")
t4.send("exit 3\r")
code = t4.wait(timeout=10)
check("shell exit code propagates (3)", code == 3, f"code={code} {t4.buf.decode(errors='replace')}")

# 7. A new msbx after that opens a fresh main session.
t5 = Term([*FLAGS])
ok = t5.expect("Ctrl-] d to detach") and (t5.send("echo FRESH\r") or True) and t5.expect("FRESH")
check("new main session after the old one exited", ok and b"reattaching" not in t5.buf, t5.buf.decode(errors="replace"))
t5.send("exit\r")
t5.wait()

# 8. exec: stdin is forwarded and closed (non-tty), stdout/stderr separate.
r = run(["exec", *FLAGS, "--", "sh", "-c", "tr a-z A-Z; echo err >&2; exit 4"], input="piped input\n")
check("exec stdin/stdout/stderr/exit code", r.returncode == 4 and "PIPED INPUT" in r.stdout and "err" in r.stderr and "err" not in r.stdout, repr(r))

# 9. Signal forwarding for exec (non-tty): SIGINT reaches the remote command.
p = subprocess.Popen([MSBX, "exec", *FLAGS, "--", "sh", "-c", "trap 'echo GOT-INT; exit 9' INT; echo armed; while :; do sleep 0.1; done"],
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
assert p.stdout is not None
line = p.stdout.readline()
p.send_signal(signal.SIGINT)
try:
    out, _ = p.communicate(timeout=10)
except subprocess.TimeoutExpired:
    p.kill()
    out = ""
check("SIGINT forwarded to the remote command", "armed" in line and "GOT-INT" in out and p.returncode == 9, f"{line!r} {out!r} rc={p.returncode}")

# 10. New guest listener: one-line notice in the attached terminal.
t6 = Term([*FLAGS])
t6.expect("Ctrl-] d to detach")
_root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
if shutil.which(os.environ.get("GO", "go")):
    subprocess.run([os.environ.get("GO", "go"), "build", "-o", os.path.join(os.getcwd(), ".fwdbench"), "./test/tools/fwdbench"],
                   cwd=_root, env={**os.environ, "CGO_ENABLED": "0"}, check=True)
else:  # no Go here (host harness): the prebuilt copy
    shutil.copy(os.path.join(_root, "test", "tools", "bin", "fwdbench"), os.path.join(os.getcwd(), ".fwdbench"))
t6.send("./.fwdbench server 127.0.0.1:3777 2>/dev/null &\r")
ok = t6.expect("guest is listening on :3777", timeout=12)
check("notice in the attached terminal for a new guest port", ok, t6.buf.decode(errors="replace"))
t6.send("kill %1 2>/dev/null; exit\r")
t6.wait()
os.remove(os.path.join(os.getcwd(), ".fwdbench"))

print(f"---- {sum(results)} passed, {len(results) - sum(results)} failed")
sys.exit(0 if all(results) else 1)
