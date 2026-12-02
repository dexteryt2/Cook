#!/usr/bin/env python3
"""edge-procfs: make the stock 3x-ui dashboard show THIS container, not the host.

Inside a container /proc/stat, /proc/cpuinfo, /proc/meminfo and /proc/uptime
describe the whole host (e.g. "12 cores, 84% CPU" on a 0.5 vCPU plan).
3x-ui already has a container-scoped mode that reads the real cgroup, but it
switches on only when it sees LXCFS (a FUSE filesystem that does exactly this
job). Without privileges we cannot mount LXCFS, so this script builds a small
proc root (HOST_PROC, honoured by 3x-ui and its gopsutil library) in which:

  * every entry is a symlink to the real /proc (processes, network, ...), except
  * cpuinfo   - as many CPUs as the quota allows (0.5 vCPU -> 1),
  * meminfo   - the cgroup memory limit and usage,
  * uptime    - container uptime,
  * stat      - CPU counters scaled to the quota (CPU alarm job),
  * loadavg   - container CPU load,
  * self/mountinfo - the real mountinfo plus LXCFS entries for the three files
    above, which is what switches 3x-ui to its own container-scoped code.

The CPU percentage itself is then computed by 3x-ui from the real cgroup
counters. Nothing in 3x-ui is modified. Standard library only.

  edge-procfs.py --once   build once; exit 0 if the feature can be used, else 1
  edge-procfs.py          build, then refresh every second
"""
import math
import os
import re
import sys
import time

REAL_PROC = os.environ.get("EDGE_REAL_PROC", "/proc")
CGROUP = os.environ.get("EDGE_CGROUP_ROOT", "/sys/fs/cgroup")
FAKE = os.environ.get("EDGE_FAKE_PROC", "/tmp/edge-proc")
HZ = 100
FAKED = {"stat", "cpuinfo", "meminfo", "uptime", "loadavg", "self", "thread-self"}
LXCFS_FILES = ("/proc/meminfo", "/proc/cpuinfo", "/proc/uptime")


def log(*args):
    print("[edge-procfs]", *args, file=sys.stderr, flush=True)


def read(path):
    try:
        with open(path) as fh:
            return fh.read()
    except OSError:
        return ""


def kv(text):
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            out[parts[0]] = int(parts[1])
    return out


def atomic_write(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(text)
    os.replace(tmp, path)


# ---------------------------------------------------------------- cgroup + gate

def quota_cores():
    """CPU quota in cores from cgroup v2 cpu.max, or None when unlimited/unknown."""
    parts = read(os.path.join(CGROUP, "cpu.max")).split()
    if len(parts) == 2 and parts[0] != "max" and parts[0].isdigit() and parts[1].isdigit() and int(parts[1]) > 0:
        return int(parts[0]) / int(parts[1])
    return None


def online_cpus():
    try:
        return max(1, len(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        return max(1, os.cpu_count() or 1)


def visible_cpus():
    q = quota_cores()
    return max(1, min(online_cpus(), math.ceil(q))) if q else online_cpus()


def capacity_cores():
    q = quota_cores()
    return min(float(online_cpus()), q) if q else float(online_cpus())


def usage_usec():
    return kv(read(os.path.join(CGROUP, "cpu.stat"))).get("usage_usec")


def usable():
    """Same preconditions 3x-ui checks before it trusts cgroup numbers."""
    if usage_usec() is None or not read(os.path.join(CGROUP, "cpu.max")).strip():
        return "cgroup v2 cpu.stat/cpu.max not readable"
    if read(os.path.join(REAL_PROC, "1/cgroup")).strip() not in ("0::/", "0::/init.scope"):
        return "PID 1 is not at the cgroup root (host-visible cgroup subtree)"
    cg_mounted = False
    for line in read(os.path.join(REAL_PROC, "self/mountinfo")).splitlines():
        head, _, tail = line.partition(" - ")
        mount, fs = head.split(), tail.split()
        if len(mount) > 4 and fs and fs[0] == "cgroup2" and mount[3] == "/" and mount[4] == CGROUP:
            cg_mounted = True
    if not cg_mounted:
        return "cgroup2 is not mounted at " + CGROUP
    return ""


# ---------------------------------------------------------------- file renderers

def render_cpuinfo(count):
    blocks = [b for b in read(os.path.join(REAL_PROC, "cpuinfo")).split("\n\n") if b.strip()]
    template = blocks[0] if blocks else "model name\t: vCPU\ncpu MHz\t\t: 0.000"
    out = []
    for i in range(count):
        body = re.sub(r"(?m)^processor\s*:.*\n?", "", template).strip("\n")
        out.append("processor\t: %d\n%s\n" % (i, body))
    return "\n".join(out) + "\n"


def memory_numbers():
    """(total, current, used, free, cached, swap_total, swap_used) in bytes."""
    real_total = kv(read(os.path.join(REAL_PROC, "meminfo")).replace(":", "")).get("MemTotal", 0) * 1024
    raw_max = read(os.path.join(CGROUP, "memory.max")).strip()
    total = int(raw_max) if raw_max.isdigit() else real_total
    if real_total:
        total = min(total, real_total)
    current = int(read(os.path.join(CGROUP, "memory.current")).strip() or 0)
    stat = kv(read(os.path.join(CGROUP, "memory.stat")))
    inactive = stat.get("inactive_file", 0)
    used = max(0, min(total, current - inactive))
    free = max(0, total - current)
    cached = stat.get("file", 0)
    raw_swap = read(os.path.join(CGROUP, "memory.swap.max")).strip()
    swap_total = int(raw_swap) if raw_swap.isdigit() else 0
    swap_used = min(swap_total, int(read(os.path.join(CGROUP, "memory.swap.current")).strip() or 0))
    return total, current, used, free, cached, swap_total, swap_used


def render_meminfo():
    total, _current, used, free, cached, swap_total, swap_used = memory_numbers()
    avail = max(0, total - used)
    rows = [("MemTotal", total), ("MemFree", free), ("MemAvailable", avail), ("Buffers", 0), ("Cached", cached),
            ("SwapCached", 0), ("Active", used), ("Inactive", cached), ("SwapTotal", swap_total),
            ("SwapFree", swap_total - swap_used), ("Dirty", 0), ("Writeback", 0), ("Shmem", 0), ("Slab", 0)]
    return "".join("%s:%s%d kB\n" % (k, " " * max(1, 16 - len(k)), v // 1024) for k, v in rows)


def pid1_start_seconds():
    raw = read(os.path.join(REAL_PROC, "1/stat"))
    try:
        return int(raw[raw.rindex(")") + 2:].split()[19]) / HZ
    except (ValueError, IndexError):
        return 0.0


def host_uptime():
    parts = read(os.path.join(REAL_PROC, "uptime")).split()
    try:
        return float(parts[0])
    except (ValueError, IndexError):
        return 0.0


def container_uptime():
    return max(0.0, host_uptime() - pid1_start_seconds())


def real_btime():
    return kv(read(os.path.join(REAL_PROC, "stat"))).get("btime", int(time.time() - host_uptime()))


def render_mountinfo():
    real = read(os.path.join(REAL_PROC, "self/mountinfo"))
    if real and not real.endswith("\n"):
        real += "\n"
    extra = ""
    for i, path in enumerate(LXCFS_FILES):
        extra += "%d 25 0:%d / %s rw,nosuid,nodev,relatime - fuse.lxcfs lxcfs rw,user_id=0,group_id=0,allow_other\n" % (
            9001 + i, 99 + i, path)
    return real + extra


# ---------------------------------------------------------------- the fake root

def sync_links():
    """Symlink every real /proc entry we do not fake; drop links to vanished pids."""
    try:
        names = os.listdir(REAL_PROC)
    except OSError:
        return
    for name in names:
        if name in FAKED:
            continue
        link = os.path.join(FAKE, name)
        if not os.path.lexists(link):
            try:
                os.symlink(os.path.join(REAL_PROC, name), link)
            except OSError:
                pass
    for name in os.listdir(FAKE):
        if name.isdigit() and not os.path.exists(os.path.join(FAKE, name)):
            try:
                os.unlink(os.path.join(FAKE, name))
            except OSError:
                pass


def build_self_dir():
    """FAKE/self mirrors /proc/self (resolved per reader) but with our mountinfo."""
    d = os.path.join(FAKE, "self")
    os.makedirs(d, exist_ok=True)
    try:
        names = os.listdir(os.path.join(REAL_PROC, "self"))
    except OSError:
        names = []
    for name in names:
        if name == "mountinfo":
            continue
        link = os.path.join(d, name)
        if not os.path.lexists(link):
            try:
                os.symlink(os.path.join(REAL_PROC, "self", name), link)
            except OSError:
                pass
    atomic_write(os.path.join(d, "mountinfo"), render_mountinfo())
    thread = os.path.join(FAKE, "thread-self")
    if not os.path.lexists(thread):
        try:
            os.symlink(os.path.join(REAL_PROC, "thread-self"), thread)
        except OSError:
            pass


class Faker:
    def __init__(self):
        os.makedirs(FAKE, exist_ok=True)
        self.btime = int(real_btime() + pid1_start_seconds())
        self.busy = 0.0       # cumulative busy ticks (HZ)
        self.total = 0.0      # cumulative capacity ticks (HZ)
        self.last_usage = usage_usec()
        self.last_t = None
        self.load = [0.0, 0.0, 0.0]
        self.slow_at = 0.0

    def tick(self, now=None):
        now = time.time() if now is None else now
        usage = usage_usec()
        if self.last_t is not None and usage is not None and self.last_usage is not None and now > self.last_t:
            dt = now - self.last_t
            cap = capacity_cores() * dt * HZ
            busy = max(0.0, (usage - self.last_usage) / 1e6 * HZ)
            busy = min(busy, cap)
            self.total += cap
            self.busy += busy
            cores = busy / HZ / dt
            for i, minutes in enumerate((1, 5, 15)):
                alpha = 1 - math.exp(-dt / (60.0 * minutes))
                self.load[i] += alpha * (cores - self.load[i])
        self.last_t, self.last_usage = now, usage

        atomic_write(os.path.join(FAKE, "stat"), self.render_stat())
        atomic_write(os.path.join(FAKE, "meminfo"), render_meminfo())
        atomic_write(os.path.join(FAKE, "uptime"), "%.2f %.2f\n" % (container_uptime(), 0.0))
        atomic_write(os.path.join(FAKE, "loadavg"), "%.2f %.2f %.2f 1/%d 1\n" % (
            self.load[0], self.load[1], self.load[2], 1 + len(os.listdir(FAKE))))
        if now - self.slow_at >= 10:  # rarely changing parts
            atomic_write(os.path.join(FAKE, "cpuinfo"), render_cpuinfo(visible_cpus()))
            build_self_dir()
            sync_links()
            self.slow_at = now
        elif int(now) % 2 == 0:
            sync_links()  # pick up new pids (xray) quickly

    def render_stat(self):
        n = visible_cpus()
        busy, total = int(self.busy), int(self.total)
        idle = max(0, total - busy)
        lines = ["cpu  %d 0 0 %d 0 0 0 0 0 0" % (busy, idle)]
        for i in range(n):
            lines.append("cpu%d %d 0 0 %d 0 0 0 0 0 0" % (i, busy // n, idle // n))
        lines += ["intr 0", "ctxt 0", "btime %d" % self.btime, "processes 1", "procs_running 1", "procs_blocked 0"]
        return "\n".join(lines) + "\n"


def main():
    reason = usable()
    if reason:
        log("container-scoped stats not enabled:", reason)
        return 1
    faker = Faker()
    faker.tick()
    if "--once" in sys.argv:
        return 0
    log("container-scoped /proc view active at", FAKE)
    while True:
        try:
            faker.tick()
        except Exception as exc:  # keep refreshing no matter what
            log("refresh failed:", exc)
        time.sleep(1.0)


if __name__ == "__main__":
    sys.exit(main())
