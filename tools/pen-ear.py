#!/usr/bin/env python3
"""pen-ear — per-node distress sensor for PEN (the ears build).

Will (Scroll Town chat, 2026-11-29 23:05 CST): "add ears to all of the
ranch nodes so you can hear their distress." His model is the tight
cpu/ram/disk feedback loop he runs on any machine he uses: distress
ANNOUNCES itself (the HDD-crunch principle). Silence means health; a
cry means investigate. The counterexample is the same night: the hub
sat at ~9.4x load-per-core for hours and no signal reached anyone.

One ear per ranch node. Every cycle (60 s) the ear reads the node's
vitals from /proc and writes ONE small status file to the fleet's
shared volume:

    <shared>/ears/<node>.json            — every cycle, silent record
    <shared>/ears/distress/<node>.json   — ONLY while distress lasts

The distress flag is the crunch: it exists only while the node is in
trouble, and it names the top consumer (process, owner, age). Healthy
nodes raise no flag and appear in no report. PEN's listener on the hub
consumes the flags into PEN's register (ears NAME; reaping stays
bounded by PEN's existing enrollment — ears never kill anything).

Distress is a threshold EVENT, not a reading:
  - load-per-core > 2.0 sustained across 2 consecutive cycles
  - RAM available < 10% (one cycle — memory exhaustion does not wait)
  - swap thrash: swap in+out rate > 50 pages/s sustained 2 cycles
  - any monitored disk > 90% used or > 90% inodes (one cycle)
  - iowait > 25% sustained across 2 consecutive cycles
  - a PEN-zombie-class process shape is present (PEN's naming tier:
    init-parented + sustained CPU, past the class age floor; browser
    ramps named from 300 s at >= 200% tree CPU). Ears name shapes in
    the status file; a present shape is itself a distress reason.

Load is deliberately NOT re-measured for spool nodes' sake: the
whisper spool heartbeats already carry load1 — the ear reads the same
/proc/loadavg the heartbeat does and adds the rest of the picture
(RAM, swap, disk, iowait, consumers, zombie shapes). No duplication of
mechanism, one file per node per cycle.

Zero inference, stock python3 stdlib only, no dependencies. If the
shared mount is unreachable or sick (probe times out), the ear writes
NOTHING anywhere — a node that cannot reach the shared volume is
silent, and its silence is itself the signal the listener reports.
"""
import json, os, pwd, socket, subprocess, sys, time
from datetime import datetime, timezone

SHARED = os.environ.get("PEN_EAR_SHARED", "/mnt/mirrorborn/shared")
CYCLE_S = float(os.environ.get("PEN_EAR_CYCLE_S", "60"))
OWNER = os.environ.get("PEN_EAR_OWNER", "wbic16")
NODE = socket.gethostname().split(".")[0]
STATE_PATH = os.path.expanduser("~/.pen-ear/state.json")
EE_ANCHOR = 1795327200  # EE 1 begins 2026-11-22 00:00:00 CST

# thresholds (the distress contract)
LOAD_PC_MAX = 2.0          # load-per-core ceiling, sustained 2 cycles
RAM_AVAIL_MIN_PCT = 10.0   # below this = distress, one cycle
SWAP_RATE_MAX = 50.0       # pages/s in+out, sustained 2 cycles
DISK_USED_MAX_PCT = 90.0   # used or inode, one cycle
IOWAIT_MAX_PCT = 25.0      # sustained 2 cycles
SUSTAIN_CYCLES = 2
# zombie naming tier (mirrors pen.py ZOMBIE_DEFAULTS naming floors)
Z_MIN_CPU_PCT = 50.0
Z_GENERAL_AGE_S = 7200
Z_BROWSER_AGE_S = 21600
Z_RAMP_AGE_S = 300
Z_RAMP_CPU_PCT = 200.0


def ee_now():
    t = int(time.time())
    return (t - EE_ANCHOR) // 420 + 1 if t >= EE_ANCHOR else 0


def iso_now():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def atomic_json(path, obj):
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "w") as fh:
        json.dump(obj, fh, indent=1, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.rename(tmp, path)


def load_state():
    try:
        with open(STATE_PATH) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(st):
    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    atomic_json(STATE_PATH, st)


def shared_ok():
    """Probe the shared mount with a hard timeout — a sick NFS mount
    stalls stat() for minutes; never let the ear hang on it."""
    try:
        r = subprocess.run(["timeout", "5", "stat", SHARED],
                           capture_output=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def read_vitals(prev):
    v = {"cores": os.cpu_count() or 1}
    v["load1"] = round(os.getloadavg()[0], 2)
    v["load_per_core"] = round(v["load1"] / v["cores"], 3)
    # memory + swap
    mem = {}
    for line in open("/proc/meminfo"):
        parts = line.split()
        if len(parts) >= 2:
            mem[parts[0].rstrip(":")] = int(parts[1])  # kB
    total = mem.get("MemTotal", 0)
    avail = mem.get("MemAvailable", 0)
    v["ram_avail_pct"] = round(100.0 * avail / total, 1) if total else 0.0
    swt, swf = mem.get("SwapTotal", 0), mem.get("SwapFree", 0)
    v["swap_used_pct"] = round(100.0 * (swt - swf) / swt, 1) if swt else 0.0
    # swap rate from /proc/vmstat deltas
    vm = {}
    try:
        for line in open("/proc/vmstat"):
            p = line.split()
            if len(p) == 2 and p[0] in ("pswpin", "pswpout"):
                vm[p[0]] = int(p[1])
    except OSError:
        pass
    now = time.time()
    rate = None
    if prev.get("vmstat") and prev.get("vmstat_at"):
        d = (vm.get("pswpin", 0) - prev["vmstat"].get("pswpin", 0)) + \
            (vm.get("pswpout", 0) - prev["vmstat"].get("pswpout", 0))
        dt = now - prev["vmstat_at"]
        if dt > 0:
            rate = round(d / dt, 1)
    v["swap_rate_pages_s"] = rate
    v["_vmstat"] = vm
    v["_vmstat_at"] = now
    # iowait % from /proc/stat deltas
    cpu = None
    for line in open("/proc/stat"):
        if line.startswith("cpu "):
            cpu = [int(x) for x in line.split()[1:]]
            break
    iowait_pct = None
    if cpu and prev.get("cpu"):
        d = [a - b for a, b in zip(cpu, prev["cpu"])]
        tot = sum(d)
        if tot > 0 and len(d) > 4:
            iowait_pct = round(100.0 * d[4] / tot, 1)
    v["iowait_pct"] = iowait_pct
    v["_cpu"] = cpu
    # disks: root, home, and the shared mount itself
    mounts = []
    for mp in ("/", os.path.expanduser("~"), SHARED):
        if mp not in mounts:
            mounts.append(mp)
    disks = []
    seen_dev = set()
    for mp in mounts:
        try:
            dev = os.stat(mp).st_dev
            if dev in seen_dev:
                continue  # same filesystem as an earlier mount (e.g. /home)
            seen_dev.add(dev)
            s = os.statvfs(mp)
            used = 100.0 * (1 - s.f_bavail / s.f_blocks) if s.f_blocks else 0.0
            iused = 100.0 * (1 - s.f_favail / s.f_files) if s.f_files else 0.0
            disks.append({"mount": mp, "used_pct": round(used, 1),
                          "inode_pct": round(iused, 1)})
        except OSError:
            continue
    v["disks"] = disks
    return v


def snapshot():
    """Light /proc process snapshot (same shape as pen.py's)."""
    uptime = float(open("/proc/uptime").read().split()[0])
    hz = os.sysconf("SC_CLK_TCK")
    procs = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            stat = open(f"/proc/{pid}/stat").read()
            rest = stat[stat.rfind(")") + 2:].split()
            ppid = int(rest[1])
            cpu_s = (int(rest[11]) + int(rest[12])) / hz
            age = uptime - int(rest[19]) / hz
            uid = None
            for line in open(f"/proc/{pid}/status"):
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                    break
            try:
                exe = os.readlink(f"/proc/{pid}/exe").replace(" (deleted)", "")
            except OSError:
                exe = ""
            comm = stat[stat.find("(") + 1:stat.rfind(")")]
            procs.append({"pid": pid, "ppid": ppid, "uid": uid, "exe": exe,
                          "comm": comm, "cpu_s": cpu_s, "age_s": age})
        except (OSError, ValueError, IndexError):
            continue
    return procs


def uid_name(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, TypeError):
        return str(uid)


def proc_cmdline(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read().replace(b"\x00", b" ").decode("utf-8", "replace")
    except OSError:
        return ""


def analyze_processes(procs):
    """Return (top_consumer, zombie_shapes). Trees are rooted at
    processes whose parent is outside the tree's exe class — for the
    top-consumer and zombie math a tree = a root plus its descendants.
    Zombie shapes consider only the owner's processes (PEN's scope)."""
    by_pid = {p["pid"]: p for p in procs}
    children = {}
    for p in procs:
        children.setdefault(p["ppid"], []).append(p["pid"])

    def tree(root_pid):
        seen, stack = [], [root_pid]
        while stack:
            cur = stack.pop()
            if cur in seen or cur not in by_pid:
                continue
            seen.append(cur)
            stack.extend(children.get(cur, []))
        return seen

    def tree_cpu(members):
        return sum(by_pid[m]["cpu_s"] for m in members)

    me = os.getpid()
    # top consumer: the heaviest tree whose root is not our own tree
    top = None
    for p in procs:
        if p["ppid"] in by_pid and by_pid[p["ppid"]]["exe"] == p["exe"] and p["exe"]:
            continue  # not a tree root for its exe family
        if p["pid"] == me:
            continue
        members = tree(p["pid"])
        if me in members:
            continue
        tc = tree_cpu(members)
        age = p["age_s"]
        pct = 100.0 * tc / age if age > 0 else 0.0
        if top is None or pct > top["tree_cpu_pct"]:
            top = {"exe": p["exe"] or p["comm"], "comm": p["comm"],
                   "pid": p["pid"], "owner": uid_name(p["uid"]),
                   "age_s": round(age), "tree_cpu_pct": round(pct, 1),
                   "tree_pids": len(members)}
    # zombie shapes (PEN naming tier), owner's processes only
    shapes = []

    def is_chrome(p):
        base = os.path.basename(p["exe"] or "")
        return "chrom" in base or (p["comm"] or "").startswith("chrome")

    chrome_pids = {p["pid"] for p in procs if is_chrome(p)}
    for p in procs:
        if uid_name(p["uid"]) != OWNER or p["pid"] == me:
            continue
        if is_chrome(p):
            if p["ppid"] in chrome_pids:
                continue  # only instance roots
            members = tree(p["pid"])
            tc = tree_cpu(members)
            age = p["age_s"]
            pct = 100.0 * tc / age if age > 0 else 0.0
            profile = ""
            for m in members:
                for tok in proc_cmdline(m).split():
                    if tok.startswith("--user-data-dir="):
                        profile = tok.split("=", 1)[1]
            if not (p["ppid"] == 1 and profile.startswith("/tmp/")):
                continue
            if age >= Z_BROWSER_AGE_S and pct >= Z_MIN_CPU_PCT:
                shapes.append({"class": "browser", "exe": p["exe"],
                               "pid": p["pid"], "age_s": round(age),
                               "tree_cpu_pct": round(pct, 1),
                               "profile": profile,
                               "shape": "init-parented temp-profile browser, "
                                        "sustained hot, past 6 h floor"})
            elif age >= Z_RAMP_AGE_S and pct >= Z_RAMP_CPU_PCT:
                shapes.append({"class": "browser-ramp", "exe": p["exe"],
                               "pid": p["pid"], "age_s": round(age),
                               "tree_cpu_pct": round(pct, 1),
                               "profile": profile,
                               "shape": "browser ramp — init-parented "
                                        "temp-profile tree >= 200% CPU"})
        else:
            if p["ppid"] != 1 or not p["exe"]:
                continue
            members = tree(p["pid"])
            tc = tree_cpu(members)
            age = p["age_s"]
            pct = 100.0 * tc / age if age > 0 else 0.0
            if age >= Z_GENERAL_AGE_S and pct >= Z_MIN_CPU_PCT:
                shapes.append({"class": "general", "exe": p["exe"],
                               "pid": p["pid"], "age_s": round(age),
                               "tree_cpu_pct": round(pct, 1),
                               "shape": "init-parented, sustained hot, "
                                        "past 2 h floor"})
    return top, shapes


def one_cycle():
    st = load_state()
    prev = {"cpu": st.get("cpu"), "vmstat": st.get("vmstat"),
            "vmstat_at": st.get("vmstat_at")}
    v = read_vitals(prev)
    procs = snapshot()
    top, shapes = analyze_processes(procs)

    def bump(key, active):
        n = (st.get(key, 0) + 1) if active else 0
        st[key] = n
        return n

    reasons = []
    if bump("load_cycles", v["load_per_core"] > LOAD_PC_MAX) >= SUSTAIN_CYCLES:
        reasons.append(f"load-per-core {v['load_per_core']} > {LOAD_PC_MAX} "
                       f"sustained {SUSTAIN_CYCLES} cycles")
    if v["ram_avail_pct"] < RAM_AVAIL_MIN_PCT:
        reasons.append(f"RAM available {v['ram_avail_pct']}% < "
                       f"{RAM_AVAIL_MIN_PCT}%")
    if bump("swap_cycles", (v["swap_rate_pages_s"] or 0) > SWAP_RATE_MAX) \
            >= SUSTAIN_CYCLES:
        reasons.append(f"swap thrash {v['swap_rate_pages_s']} pages/s "
                       f"sustained {SUSTAIN_CYCLES} cycles")
    for d in v["disks"]:
        if d["used_pct"] > DISK_USED_MAX_PCT or d["inode_pct"] > DISK_USED_MAX_PCT:
            reasons.append(f"disk {d['mount']} used {d['used_pct']}% / "
                           f"inodes {d['inode_pct']}% > {DISK_USED_MAX_PCT}%")
    if bump("iowait_cycles", (v["iowait_pct"] or 0) > IOWAIT_MAX_PCT) \
            >= SUSTAIN_CYCLES:
        reasons.append(f"iowait {v['iowait_pct']}% > {IOWAIT_MAX_PCT}% "
                       f"sustained {SUSTAIN_CYCLES} cycles")
    if shapes:
        reasons.append("zombie-shape present: " +
                       "; ".join(s["shape"] for s in shapes))

    distressed = bool(reasons)
    status = {
        "node": NODE, "epoch": round(time.time(), 2), "at": iso_now(),
        "ee": ee_now(), "cycle_s": CYCLE_S,
        "load1": v["load1"], "cores": v["cores"],
        "load_per_core": v["load_per_core"],
        "ram_avail_pct": v["ram_avail_pct"],
        "swap_used_pct": v["swap_used_pct"],
        "swap_rate_pages_s": v["swap_rate_pages_s"],
        "iowait_pct": v["iowait_pct"],
        "disks": v["disks"],
        "zombie_shapes": shapes,
        "distressed": distressed,
        "reasons": reasons,
        "top_consumer": top if distressed else None,
    }
    # persist sampler state locally (never on the shared volume)
    st["cpu"] = v["_cpu"]
    st["vmstat"] = v["_vmstat"]
    st["vmstat_at"] = v["_vmstat_at"]
    save_state(st)

    if not shared_ok():
        print(f"[pen-ear] {NODE}: shared mount {SHARED} unreachable/sick — "
              f"writing nothing (silence is the signal)", flush=True)
        return status
    ears_dir = os.path.join(SHARED, "ears")
    dist_dir = os.path.join(ears_dir, "distress")
    try:
        os.makedirs(dist_dir, exist_ok=True)
        atomic_json(os.path.join(ears_dir, NODE + ".json"), status)
        flag = os.path.join(dist_dir, NODE + ".json")
        if distressed:
            atomic_json(flag, status)
        elif os.path.exists(flag):
            os.remove(flag)
    except OSError as e:
        print(f"[pen-ear] {NODE}: write to shared volume failed: {e}",
              flush=True)
    return status


def main():
    if "--once" in sys.argv:
        s = one_cycle()
        print(json.dumps({k: s[k] for k in
                          ("node", "load_per_core", "ram_avail_pct",
                           "distressed", "reasons")}, indent=1))
        return
    print(f"[pen-ear] {NODE} up: shared={SHARED} cycle={CYCLE_S}s",
          flush=True)
    while True:
        try:
            one_cycle()
        except Exception as e:  # an ear never dies on one bad cycle
            print(f"[pen-ear] {NODE}: cycle failed: {e}", flush=True)
        time.sleep(CYCLE_S)


if __name__ == "__main__":
    main()
