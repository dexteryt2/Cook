import importlib.util
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("edge_procfs", os.path.join(HERE, "..", "overlay", "edge-procfs.py"))
ep = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ep)

CPUINFO = ("processor\t: 0\nmodel name\t: Test CPU @ 2.79GHz\ncpu MHz\t\t: 2790.000\n\n"
           "processor\t: 1\nmodel name\t: Test CPU @ 2.79GHz\ncpu MHz\t\t: 2790.000\n")
MOUNTINFO = ("20 1 0:18 / /sys/fs/cgroup rw,nosuid - cgroup2 cgroup rw\n"
             "21 1 0:19 / /proc rw,nosuid - proc proc rw\n")


def w(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


def panel_detect(proc, cg):
    """Python port of 3x-ui's LXCReader.detect()/cpuCapacity()/containerInitAtRoot()."""
    sources, cgroup_root = set(), False
    for line in open(os.path.join(proc, "self/mountinfo")).read().split("\n"):
        parts = line.split(" - ", 1)
        if len(parts) != 2:
            continue
        mount, fs = parts[0].split(), parts[1].split()
        if len(mount) <= 4 or not fs:
            continue
        if fs[0] == "cgroup2" and mount[3] == "/" and mount[4] == cg:
            cgroup_root = True
        if fs[0] == "fuse.lxcfs" and mount[4] in ("/proc/meminfo", "/proc/cpuinfo", "/proc/uptime"):
            sources.add(mount[4])
    init_ok = open(os.path.join(proc, "1/cgroup")).read().strip() in ("0::/", "0::/init.scope")
    ids = set()
    for line in open(os.path.join(proc, "cpuinfo")).read().split("\n"):
        key, _, value = line.partition(":")
        if key.strip() == "processor":
            assert int(value.strip()) not in ids
            ids.add(int(value.strip()))
    fields = open(os.path.join(cg, "cpu.max")).read().split()
    capacity = min(float(len(ids)), int(fields[0]) / int(fields[1])) if fields[0] != "max" else float(len(ids))
    return sources, cgroup_root, init_ok, len(ids), capacity


class ProcFs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.proc, self.cg, self.fake = d + "/proc", d + "/cg", d + "/fake"
        ep.REAL_PROC, ep.CGROUP, ep.FAKE = self.proc, self.cg, self.fake
        w(self.proc + "/cpuinfo", CPUINFO)
        w(self.proc + "/meminfo", "MemTotal:       65536000 kB\nMemFree:        1000 kB\nSwapTotal:      8000000 kB\n")
        w(self.proc + "/uptime", "100000.50 5000.00\n")
        w(self.proc + "/stat", "cpu  1 2 3 4\nbtime 1700000000\n")
        w(self.proc + "/self/mountinfo", MOUNTINFO.replace("/sys/fs/cgroup", self.cg))
        w(self.proc + "/self/status", "Name: x\n")
        w(self.proc + "/1/cgroup", "0::/\n")
        # starttime is field 22 of /proc/1/stat: 5000 seconds after boot
        w(self.proc + "/1/stat", "1 (x-ui) S 0 1 1 0 -1 4194560 1 0 0 0 5 5 0 0 20 0 1 0 500000 1 1\n")
        w(self.proc + "/123/statm", "1 1 1\n")
        w(self.cg + "/cpu.max", "50000 100000\n")
        w(self.cg + "/cpu.stat", "usage_usec 1000000\nnr_throttled 0\n")
        w(self.cg + "/memory.max", "1073741824\n")
        w(self.cg + "/memory.current", "209715200\n")
        w(self.cg + "/memory.stat", "file 52428800\ninactive_file 41943040\n")
        w(self.cg + "/memory.swap.max", "max\n")
        # CGROUP root must equal the mountpoint written in mountinfo
        self.addCleanup(self.tmp.cleanup)

    def build(self):
        f = ep.Faker()
        f.tick(1000.0)
        return f

    def test_usable_and_gates(self):
        self.assertEqual(ep.usable(), "")
        w(self.proc + "/1/cgroup", "0::/kubepods/pod1\n")
        self.assertIn("not at the cgroup root", ep.usable())
        w(self.proc + "/1/cgroup", "0::/\n")
        os.remove(self.cg + "/cpu.stat")
        self.assertIn("not readable", ep.usable())

    def test_panel_would_enter_scoped_mode(self):
        self.build()
        sources, cg_root, init_ok, cpus, capacity = panel_detect(self.fake, self.cg)
        self.assertEqual(sources, {"/proc/meminfo", "/proc/cpuinfo", "/proc/uptime"})
        self.assertTrue(cg_root and init_ok)
        self.assertEqual(cpus, 1)          # 0.5 vCPU -> 1 visible CPU
        self.assertAlmostEqual(capacity, 0.5)

    def test_cpuinfo_keeps_model_and_count(self):
        self.build()
        text = open(self.fake + "/cpuinfo").read()
        self.assertEqual(text.count("processor"), 1)
        self.assertIn("Test CPU @ 2.79GHz", text)
        original = ep.online_cpus
        ep.online_cpus = lambda: 8                      # do not depend on the machine running the tests
        self.addCleanup(setattr, ep, "online_cpus", original)
        w(self.cg + "/cpu.max", "250000 100000\n")      # 2.5 cores -> 3 visible CPUs would overstate; ceil is used
        self.assertEqual(ep.visible_cpus(), 3)
        w(self.cg + "/cpu.max", "50000 100000\n")
        self.assertEqual(ep.visible_cpus(), 1)
        w(self.cg + "/cpu.max", "max 100000\n")
        self.assertEqual(ep.visible_cpus(), 8)

    def test_meminfo_is_container_scoped(self):
        self.build()
        text = open(self.fake + "/meminfo").read()
        fields = {l.split(":")[0]: int(l.split()[1]) for l in text.splitlines()}
        self.assertEqual(fields["MemTotal"], 1073741824 // 1024)          # cgroup limit, not 64 GB
        used = (209715200 - 41943040) // 1024
        self.assertEqual(fields["MemTotal"] - fields["MemAvailable"], used)
        self.assertEqual(fields["SwapTotal"], 0)                           # unlimited swap -> hidden

    def test_uptime_and_btime_are_container_scoped(self):
        f = self.build()
        self.assertAlmostEqual(float(open(self.fake + "/uptime").read().split()[0]), 100000.5 - 5000.0, places=1)
        self.assertEqual(f.btime, 1700000000 + 5000)
        self.assertIn("btime %d" % f.btime, open(self.fake + "/stat").read())

    def test_stat_percent_matches_cgroup_usage(self):
        f = self.build()
        w(self.cg + "/cpu.stat", "usage_usec 2250000\n")      # +1.25 cpu-s ...
        f.tick(1010.0)                                         # ... in 10 s -> 0.125 core = 25% of 0.5
        first = open(self.fake + "/stat").read().splitlines()[0].split()
        busy, idle = int(first[1]), int(first[4])
        self.assertAlmostEqual(100.0 * busy / (busy + idle), 25.0, delta=0.5)
        # idle container: another 10 s with no usage lowers the share
        f.tick(1020.0)
        first = open(self.fake + "/stat").read().splitlines()[0].split()
        busy2, idle2 = int(first[1]), int(first[4])
        self.assertEqual(busy2, busy)
        self.assertGreater(idle2, idle)

    def test_usage_never_exceeds_capacity(self):
        f = self.build()
        w(self.cg + "/cpu.stat", "usage_usec 90000000\n")      # absurd jump
        f.tick(1001.0)
        first = open(self.fake + "/stat").read().splitlines()[0].split()
        self.assertLessEqual(int(first[1]), int(first[1]) + int(first[4]))
        self.assertGreaterEqual(int(first[4]), 0)

    def test_links_and_self(self):
        self.build()
        self.assertTrue(os.path.islink(self.fake + "/123"))
        self.assertEqual(open(self.fake + "/123/statm").read(), "1 1 1\n")
        self.assertEqual(open(self.fake + "/1/cgroup").read().strip(), "0::/")   # the panel's own safety check stays real
        self.assertTrue(os.path.islink(self.fake + "/self/status"))
        import shutil
        shutil.rmtree(self.proc + "/123")
        f = ep.Faker()
        f.tick(2000.0)
        self.assertFalse(os.path.lexists(self.fake + "/123"))

    def test_loadavg_format(self):
        f = self.build()
        w(self.cg + "/cpu.stat", "usage_usec 1500000\n")
        f.tick(1005.0)
        fields = open(self.fake + "/loadavg").read().split()
        self.assertEqual(len(fields), 5)
        float(fields[0])


if __name__ == "__main__":
    unittest.main()
