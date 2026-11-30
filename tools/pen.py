#!/usr/bin/env python3
"""PEN v1 — Protect Every Neighbor, hub implementation.

Three seats, one tool (subcommands):
  census  (N, worker)  — build/refresh the per-user program registry from
                         what actually runs on this node.
  watch   (P, warrior) — compare live programs against the registry;
                         unexpected programs are quarantined (SIGSTOP,
                         reversible) and recorded. Termination exists as
                         a leg but fires only for executables named in
                         config terminate_exes (default: empty — the
                         charter names no program class for termination;
                         everything else is quarantine-and-report).
  audit   (E, religious) — verify watcher/registry/register agreement,
                         heal the watcher if it is down, write the audit
                         report, and publish register state to git.

Zombie pass (P, within watch — Will, 2026-11-29: "Update PEN to detect
and kill zombie processes like that"): every watch cycle also scans for
provably-orphaned heavy processes, per the exo_load_balancing two-tier
standard. PROVABLE (parented to init, temp profile for the browser
class, excess age, sustained CPU, no live owner/driver, nothing
connected, no live programme, no growing outputs, seen on consecutive
cycles) -> reaped: SIGTERM, grace, SIGKILL, verified gone, recorded.
AMBIGUOUS (any signal short, or a fleet workhorse exe whose programme
keeps its state elsewhere) -> named in the register, never silently
killed; a human order escalates. Principle 5 is encoded here: PEN
spends its own cycles on the watching; it never spends a neighbor's
live work on suspicion. This arm is independent of the registry
quarantine arm (stood down 2026-11-23, config threshold untouched).

Ears (fleet distress sensing — Will, 2026-11-29: "add ears to all of
the ranch nodes so you can hear their distress"): every ranch node
runs pen-ear, which writes a status file per cycle to the shared
volume and raises a flag file ONLY while the node is in distress
(load/RAM/swap/disk/iowait thresholds, or a zombie-class shape),
naming its top consumer. Silence means health. watch consumes the
flags (ears_scan): onsets and clearings become register scrolls and
ears-state.json is the summary surface. Ears name; they never reap.

State lives in phext files in the repo working copy:
  registry/<node>.phext  — the expected set (closed input set)
  register.phext         — append-only record of every PEN event

Enrollment (Will, 2026-11-23): "auto-enroll all programs present upon
first invocation." A host's registry is established by PEN's first
invocation on that host — every program present at that moment is
auto-enrolled as expected (the baseline), recorded as an `enroll`
register event. No quarantine actions happen during an enrollment run.
Only programs appearing AFTER the baseline are unexpected.

Phext: scrolls separated by 0x17; each scroll is key: value lines.
Coordinates are positional (scroll index), named in the scroll header.
"""
import json, os, signal, subprocess, sys, time
from datetime import datetime, timezone

SCROLL = "\x17"
EE_ANCHOR = 1795327200  # EE 1 begins 2026-11-22 00:00:00 CST

def ee_now():
    t = int(time.time())
    return (t - EE_ANCHOR) // 420 + 1 if t >= EE_ANCHOR else 0

def iso_now():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

def load_config(path):
    with open(path) as f:
        return json.load(f)

# ---------- phext helpers ----------
def read_scrolls(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as f:
        data = f.read()
    return [s for s in data.split(SCROLL) if s.strip()]

def write_scrolls(path, scrolls):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(SCROLL.join(scrolls))

def append_scroll(path, text):
    scrolls = read_scrolls(path)
    scrolls.append(text)
    write_scrolls(path, scrolls)
    return len(scrolls)  # 1-based index of the new scroll

def parse_scroll(text):
    d = {}
    for line in text.splitlines():
        if ": " in line:
            k, v = line.split(": ", 1)
            d[k.strip()] = v.strip()
    return d

def scroll_text(fields):
    return "\n".join(f"{k}: {v}" for k, v in fields) + "\n"

# ---------- live process snapshot (from /proc, no ps binary) ----------
def boot_time():
    try:
        for line in open("/proc/stat"):
            if line.startswith("btime "):
                return int(line.split()[1])
    except OSError:
        pass
    return 0

def snapshot():
    uptime = float(open("/proc/uptime").read().split()[0])
    hz = os.sysconf("SC_CLK_TCK")
    btime = boot_time()
    procs = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            stat = open(f"/proc/{pid}/stat").read()
            # comm may contain spaces/parens; fields after last ')'
            rest = stat[stat.rfind(")") + 2:].split()
            state = rest[0]
            ppid = int(rest[1])
            cpu_s = (int(rest[11]) + int(rest[12])) / hz
            starttime = int(rest[19])
            age = uptime - starttime / hz
            uid = None
            for line in open(f"/proc/{pid}/status"):
                if line.startswith("Uid:"):
                    uid = int(line.split()[1]); break
            try:
                exe = os.readlink(f"/proc/{pid}/exe")
                exe = exe.replace(" (deleted)", "")
            except OSError:
                exe = ""
            comm = stat[stat.find("(") + 1:stat.rfind(")")]
            procs.append({"pid": pid, "uid": uid, "exe": exe, "comm": comm,
                          "state": state, "age_s": round(age, 1),
                          "ppid": ppid, "cpu_s": round(cpu_s, 1),
                          "start_epoch": int(btime + starttime / hz)})
        except (OSError, ValueError, IndexError):
            continue
    return procs

def proc_cmdline(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
    except OSError:
        return ""

def proc_cwd(pid):
    try:
        return os.readlink(f"/proc/{pid}/cwd")
    except OSError:
        return ""

def proc_cgroup(pid):
    try:
        with open(f"/proc/{pid}/cgroup") as f:
            return f.read()
    except OSError:
        return ""

def proc_growing_output(pid, window_s):
    """True if the process holds an open regular file modified within
    window_s — evidence it is still producing work product."""
    now = time.time()
    try:
        fds = os.listdir(f"/proc/{pid}/fd")
    except OSError:
        return False
    for fd in fds:
        try:
            target = os.readlink(f"/proc/{pid}/fd/{fd}")
            if target.startswith("/") and not target.endswith(" (deleted)"):
                st = os.stat(target)
                import stat as _stat
                if _stat.S_ISREG(st.st_mode) and now - st.st_mtime < window_s:
                    return True
        except OSError:
            continue
    return False

def tcp_connected_to(port):
    """True if any established TCP connection involves `port` (either
    endpoint) — evidence something is attached to a listening process."""
    if not port:
        return False
    hexport = f"{port:04X}"
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = open(path).read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) > 3 and parts[3] == "01":  # ESTABLISHED
                local = parts[1].rsplit(":", 1)[-1]
                rem = parts[2].rsplit(":", 1)[-1]
                if local == hexport or rem == hexport:
                    return True
    return False

def uid_name(uid):
    import pwd
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)

def ancestor_pids():
    pids, pid = set(), os.getpid()
    while pid and pid > 1:
        pids.add(pid)
        try:
            stat = open(f"/proc/{pid}/stat").read()
            pid = int(stat[stat.rfind(")") + 2:].split()[1])
        except (OSError, ValueError, IndexError):
            break
    return pids

def systemctl_units(scope):
    cmd = ["systemctl"] + (["--user"] if scope == "user" else []) + \
          ["list-units", "--type=service", "--all", "--no-legend", "--plain"]
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    units = []
    for line in out.splitlines():
        parts = line.split()
        if parts and parts[0].endswith(".service"):
            units.append(parts[0])
    return units

# ---------- census (N) ----------
def build_registry_scrolls(cfg):
    """Census the node and return (scrolls, entry_count) for its registry."""
    node = cfg["node"]
    procs = snapshot()
    exes = {}
    for p in procs:
        if p["exe"]:
            exes.setdefault((uid_name(p["uid"]), p["exe"]), 0)
            exes[(uid_name(p["uid"]), p["exe"])] += 1
    scrolls, n = [], 0
    def add(fields):
        nonlocal n; n += 1
        fields = [("coordinate", f"1.1.1/1.1.1/1.1.{n}")] + fields
        scrolls.append(scroll_text(fields))
    stamp = [("censused_at", iso_now()), ("ee", str(ee_now())), ("node", node)]
    for unit in sorted(systemctl_units("user")):
        add([("program", unit), ("kind", "user-service"), ("user", cfg["owner"])] + stamp)
    for unit in sorted(systemctl_units("system")):
        add([("program", unit), ("kind", "system-service"), ("user", "system")] + stamp)
    for (user, exe), count in sorted(exes.items()):
        add([("program", os.path.basename(exe)), ("kind", "process-exe"),
             ("user", user), ("exe", exe), ("seen_count", str(count))] + stamp)
    # PEN's own tools are expected by construction
    for tool in ("pen.py census", "pen.py watch", "pen.py audit"):
        add([("program", tool), ("kind", "pen"), ("user", cfg["owner"])] + stamp)
    return scrolls, n

def registry_path(cfg):
    return os.path.join(cfg["repo"], "registry", f"{cfg['node']}.phext")

def enrollment_recorded(cfg):
    """True if the register already holds an enroll event for this node."""
    reg = os.path.join(cfg["repo"], "register.phext")
    for s in read_scrolls(reg):
        d = parse_scroll(s)
        if d.get("event") == "enroll" and d.get("node") == cfg["node"]:
            return True
    return False

def append_enroll_event(cfg, entries, note):
    reg = os.path.join(cfg["repo"], "register.phext")
    return append_scroll(reg, scroll_text([
        ("event", "enroll"), ("seat", "N"), ("at", iso_now()),
        ("ee", str(ee_now())), ("node", cfg["node"]),
        ("entries", str(entries)), ("note", note)]))

def cmd_census(cfg):
    node = cfg["node"]
    scrolls, n = build_registry_scrolls(cfg)
    path = registry_path(cfg)
    write_scrolls(path, scrolls)
    reg = os.path.join(cfg["repo"], "register.phext")
    idx = append_scroll(reg, scroll_text([
        ("event", "census"), ("seat", "N"), ("at", iso_now()), ("ee", str(ee_now())),
        ("node", node), ("entries", str(n)),
        ("note", "registry rebuilt from live census; diff is the review")]))
    print(f"census: {n} registry entries -> {path}; register scroll {idx}")
    if not enrollment_recorded(cfg):
        idx = append_enroll_event(cfg, n,
            "auto-enrollment on first invocation (census): every program "
            "present is enrolled as expected (Will, 2026-11-23)")
        print(f"census: first invocation — enrollment recorded at register scroll {idx}")

# ---------- watch (P) ----------
def load_registry(cfg):
    path = os.path.join(cfg["repo"], "registry", f"{cfg['node']}.phext")
    exes, services = set(), set()
    for s in read_scrolls(path):
        d = parse_scroll(s)
        if d.get("kind") == "process-exe":
            exes.add((d.get("user"), d.get("exe")))
        elif d.get("kind") in ("user-service", "system-service"):
            services.add(d.get("program"))
    return exes, services

def cmd_watch(cfg):
    reg_path = os.path.join(cfg["repo"], "register.phext")
    # Enrollment (Will, 2026-11-23): the first invocation on a host
    # auto-enrolls every program present as the baseline. No registry
    # yet -> this run IS the enrollment; no quarantine actions.
    if not os.path.exists(registry_path(cfg)):
        scrolls, n = build_registry_scrolls(cfg)
        write_scrolls(registry_path(cfg), scrolls)
        idx = append_enroll_event(cfg, n,
            "auto-enrollment on first invocation: every program present "
            "is enrolled as expected (Will, 2026-11-23)")
        cyc = append_scroll(reg_path, scroll_text([
            ("event", "watch-cycle"), ("seat", "P"), ("at", iso_now()),
            ("ee", str(ee_now())), ("node", cfg["node"]),
            ("unexpected", "0"),
            ("note", "first invocation: auto-enrollment run; no quarantine "
                     "actions; watching begins next cycle")]))
        print(f"watch: no registry for {cfg['node']} — auto-enrolled {n} "
              f"entries (register scroll {idx}); cycle recorded at scroll {cyc}")
        return
    # A registry that predates the enrollment rule (e.g. aletheia-core's
    # v1 census registry) IS that host's first-invocation enrollment:
    # record the marker retroactively, once, preserving register history.
    if not enrollment_recorded(cfg):
        n = len(read_scrolls(registry_path(cfg)))
        idx = append_enroll_event(cfg, n,
            "retroactive marker: this registry was established by the v1 "
            "census (EE 210-212), which was this host's first invocation; "
            "enrollment rule inscribed 2026-11-23 (Will)")
        print(f"watch: retroactive enrollment marker recorded at register scroll {idx}")
    exes, _services = load_registry(cfg)
    mine = ancestor_pids()
    owner = cfg["owner"]
    min_age = cfg.get("quarantine_min_age_s", 45)
    terminate_exes = set(cfg.get("terminate_exes", []))
    events = []
    for p in snapshot():
        user = uid_name(p["uid"])
        if user != owner or not p["exe"] or p["pid"] in mine:
            continue
        if os.path.basename(p["exe"]) in ("pen.py",):
            continue
        if (user, p["exe"]) in exes:
            continue
        # unexpected program
        entry = [("event", "unexpected"), ("seat", "P"), ("at", iso_now()),
                 ("ee", str(ee_now())), ("node", cfg["node"]), ("user", user),
                 ("pid", str(p["pid"])), ("exe", p["exe"]), ("comm", p["comm"]),
                 ("age_s", str(p["age_s"])), ("state", p["state"])]
        if p["exe"] in terminate_exes:
            try:
                os.kill(p["pid"], signal.SIGTERM)
                entry += [("action", "terminate"), ("result", "SIGTERM sent")]
            except OSError as e:
                entry += [("action", "terminate"), ("result", f"failed: {e}")]
        elif p["age_s"] >= min_age and p["state"] not in ("T", "t"):
            try:
                os.kill(p["pid"], signal.SIGSTOP)
                entry += [("action", "quarantine"), ("result", "SIGSTOP; frozen for review")]
            except OSError as e:
                entry += [("action", "quarantine"), ("result", f"failed: {e}")]
        else:
            entry += [("action", "record-only"),
                      ("result", f"below quarantine age {min_age}s or already stopped")]
        idx = append_scroll(reg_path, scroll_text(entry))
        events.append((idx, entry))
    zres = zombie_scan(cfg, reg_path, mine)
    eres = ears_scan(cfg, reg_path)
    idx = append_scroll(reg_path, scroll_text([
        ("event", "watch-cycle"), ("seat", "P"), ("at", iso_now()),
        ("ee", str(ee_now())), ("node", cfg["node"]),
        ("unexpected", str(len(events))),
        ("zombies_named", str(len(zres["named"]))),
        ("zombies_reaped", str(len(zres["reaped"]))),
        ("ears_distressed", str(len(eres["distressed"]))),
        ("ears_onsets", str(len(eres["onsets"]))),
        ("ears_clears", str(len(eres["clears"]))),
        ("note", "cycle complete")]))
    print(f"watch: cycle recorded at scroll {idx}; {len(events)} unexpected; "
          f"zombies: {len(zres['named'])} named, {len(zres['reaped'])} reaped; "
          f"ears: {len(eres['distressed'])} distressed "
          f"({eres['distressed']}), {len(eres['onsets'])} onsets, "
          f"{len(eres['clears'])} clears, silent: {eres['silent']}")
    for o in eres["onsets"]:
        print(f"  ear-distress onset: {o}")
    for c in eres["clears"]:
        print(f"  ear-clear: {c}")
    for i, e in events:
        d = dict(e)
        print(f"  scroll {i}: {d.get('exe')} pid {d.get('pid')} -> {d.get('action')}")
    for r in zres["reaped"]:
        print(f"  zombie reaped: {r}")

# ---------- zombie pass (P, within watch) ----------
ZOMBIE_DEFAULTS = {
    "enabled": True,
    "min_age_s": 7200,          # general class: name at 2 h
    "browser_min_age_s": 21600, # browser class: reap only past 6 h
    "browser_ramp_age_s": 300,  # browser class: NAME a ramp within minutes —
    "browser_ramp_cpu_pct": 200,  # a fresh Playwright tree hit 812% in ~3 min
                                # on 2026-11-29; detection must catch the
                                # ramp, the reap tier stays at the 6 h floor
    "min_cpu_pct": 50,          # sustained: lifetime-average CPU of the tree
    "sightings_required": 2,    # consecutive cycles before a reap (two-key)
    "reap_grace_s": 10,         # SIGTERM grace before SIGKILL
    "growth_window_s": 600,     # open file modified within 10 min = producing
    "exe_scope": [],            # non-empty = ONLY these exes are candidates
                                # (test configs arm the pass at one binary)
    # Fleet workhorses whose programmes keep state elsewhere (job stores,
    # drivers): named, never auto-reaped — a human order escalates, as
    # Will's did on 2026-11-29. Principle 5: never spend live work on
    # suspicion.
    "named_only_exes": ["whisper-cli", "whisper", "ffmpeg"],
}

def zombie_state_path(cfg):
    return os.path.join(cfg["repo"], "zombie-state.json")

def load_zombie_state(cfg):
    try:
        with open(zombie_state_path(cfg)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}

def save_zombie_state(cfg, state):
    with open(zombie_state_path(cfg), "w") as f:
        json.dump(state, f, indent=1, sort_keys=True)

def zombie_scan(cfg, reg_path, mine):
    """Detect provably-orphaned heavy processes; reap the provable,
    name the ambiguous. Returns {"named": [...], "reaped": [...]}.
    State (sightings) lives in zombie-state.json; every naming and
    every reap is a register scroll in PEN's existing format."""
    zc = dict(ZOMBIE_DEFAULTS)
    zc.update(cfg.get("zombie", {}))
    out = {"named": [], "reaped": []}
    if not zc.get("enabled", True):
        return out
    owner = cfg["owner"]
    procs = snapshot()
    by_pid = {p["pid"]: p for p in procs}
    children = {}
    for p in procs:
        children.setdefault(p["ppid"], []).append(p["pid"])

    def tree_of(root_pid):
        seen, stack = [], [root_pid]
        while stack:
            cur = stack.pop()
            if cur in seen or cur not in by_pid:
                continue
            seen.append(cur)
            stack.extend(children.get(cur, []))
        return seen

    def is_chrome(p):
        base = os.path.basename(p["exe"] or "")
        return "chrom" in base or (p["comm"] or "").startswith("chrome")

    # group browser processes into instances: roots are chrome processes
    # whose parent is not itself a chrome process
    chrome_pids = {p["pid"] for p in procs if is_chrome(p)}
    browser_roots = [p for p in procs
                     if p["pid"] in chrome_pids and p["ppid"] not in chrome_pids]

    candidates = []  # dicts: kind, root, members, signals{}, soft[]
    def consider(kind, root, members):
        if uid_name(root["uid"]) != owner or not root["exe"]:
            return
        if root["pid"] in mine or root["pid"] == 1:
            return
        if zc["exe_scope"] and root["exe"] not in zc["exe_scope"]:
            return
        tree_cpu = sum(by_pid[m]["cpu_s"] for m in members)
        age = root["age_s"]
        cpu_pct = round(100.0 * tree_cpu / age, 1) if age > 0 else 0.0
        signals = {
            "root_ppid": root["ppid"],
            "parented_to_init": root["ppid"] == 1,
            "age_s": age,
            "tree_cpu_pct": cpu_pct,
            "sustained_cpu": cpu_pct >= zc["min_cpu_pct"],
            "supervised_service": ".service" in proc_cgroup(root["pid"]),
        }
        soft = []
        if signals["supervised_service"]:
            soft.append("member of a systemd service — it has a keeper; named, not reaped")
        if os.path.basename(root["exe"]) in zc["named_only_exes"]:
            soft.append("fleet workhorse exe — programme state lives elsewhere; "
                        "named for a human order, never auto-reaped")
        candidates.append({"kind": kind, "root": root, "members": members,
                           "signals": signals, "soft": soft})

    for root in browser_roots:
        members = tree_of(root["pid"])
        cand_root = by_pid[root["pid"]]
        # browser signals: temp profile + debug port + driver/connection
        profile, dbg_port = "", 0
        for m in members:
            cl = proc_cmdline(m)
            for tok in cl.split():
                if tok.startswith("--user-data-dir="):
                    profile = tok.split("=", 1)[1]
                elif tok.startswith("--remote-debugging-port="):
                    try:
                        dbg_port = int(tok.split("=", 1)[1])
                    except ValueError:
                        pass
        before = len(candidates)
        consider("browser", cand_root, members)
        if len(candidates) == before:
            continue
        cand = candidates[-1]
        cand["signals"]["temp_profile"] = profile.startswith("/tmp/")
        cand["signals"]["profile"] = profile
        cand["signals"]["debug_port"] = dbg_port
        member_set = set(members)
        driver = False
        for p in procs:
            if p["pid"] in member_set or p["pid"] in mine:
                continue
            cl = proc_cmdline(p["pid"])
            if (profile and profile in cl) or (dbg_port and str(dbg_port) in cl):
                driver = True
                break
        cand["signals"]["driver_alive"] = driver
        cand["signals"]["connected"] = tcp_connected_to(dbg_port) if dbg_port else False
        if driver:
            cand["soft"].append("a live process references this browser's "
                                "profile/debug port — possible driver; named")
        if cand["signals"]["connected"]:
            cand["soft"].append("an established TCP connection touches the "
                                "debug port — something is attached; named")
        if not cand["signals"]["temp_profile"]:
            cand["soft"].append("profile is not a temp dir — not the orphan "
                                "pattern; named")

    for p in procs:
        if p["ppid"] != 1 or not p["exe"] or is_chrome(p):
            continue
        if uid_name(p["uid"]) != owner:
            continue
        members = tree_of(p["pid"])
        before = len(candidates)
        consider("general", p, members)
        if len(candidates) == before:
            continue
        cand = candidates[-1]
        # programme-alive: another live tree working in / referencing
        # the candidate's cwd (home dir and / are too broad to count)
        cwd = proc_cwd(p["pid"])
        cand["signals"]["cwd"] = cwd
        prog_alive = False
        if cwd and cwd not in (os.path.expanduser("~"), "/"):
            member_set = set(members)
            for q in procs:
                if q["pid"] in member_set or q["pid"] in mine:
                    continue
                if proc_cwd(q["pid"]) == cwd or cwd in proc_cmdline(q["pid"]):
                    prog_alive = True
                    break
        cand["signals"]["programme_alive"] = prog_alive
        if prog_alive:
            cand["soft"].append("another live process works in/references "
                                "this cwd — its programme may be alive; named")
        growing = any(proc_growing_output(m, zc["growth_window_s"]) for m in members)
        cand["signals"]["growing_output"] = growing
        if growing:
            cand["soft"].append("an open output file changed within the "
                                "growth window — still producing; named")

    state = load_zombie_state(cfg)
    now = time.time()
    live_keys = set()
    for cand in candidates:
        root, sig = cand["root"], cand["signals"]
        age_floor = zc["browser_min_age_s"] if cand["kind"] == "browser" else zc["min_age_s"]
        name_floor = zc["min_age_s"]
        # naming tier: orphan-shaped and old/hot enough to be worth a name;
        # the browser class also names RAMPS within minutes (a fresh
        # Playwright tree ramped 25% -> 812% in ~3 min on 2026-11-29)
        orphan_shaped = sig["parented_to_init"] and sig["sustained_cpu"]
        ramp = (cand["kind"] == "browser" and sig["parented_to_init"]
                and sig.get("temp_profile")
                and sig["age_s"] >= zc["browser_ramp_age_s"]
                and sig["tree_cpu_pct"] >= zc["browser_ramp_cpu_pct"])
        if ramp:
            # naming only: the name floor drops, exculpatory signals in
            # cand["soft"] are untouched and still bar any reap
            name_floor = min(name_floor, zc["browser_ramp_age_s"])
            orphan_shaped = orphan_shaped or sig["parented_to_init"]
        if not (orphan_shaped and sig["age_s"] >= name_floor):
            continue
        cand["ramp"] = ramp
        key = f"{root['pid']}:{root['start_epoch']}"
        live_keys.add(key)
        rec = state.get(key, {"cycles": 0, "first_seen": now})
        rec["cycles"] += 1
        rec["last_seen"] = now
        state[key] = rec
        reap_ready = (sig["age_s"] >= age_floor
                      and not cand["soft"]
                      and rec["cycles"] >= zc["sightings_required"])
        base = [("seat", "P"), ("at", iso_now()), ("ee", str(ee_now())),
                ("node", cfg["node"]), ("user", owner),
                ("pid", str(root["pid"])), ("exe", root["exe"]),
                ("comm", root["comm"]), ("class", cand["kind"]),
                ("age_s", str(sig["age_s"])),
                ("tree_cpu_pct", str(sig["tree_cpu_pct"])),
                ("tree_pids", ",".join(str(m) for m in cand["members"])),
                ("sightings", str(rec["cycles"]))]
        if cand["kind"] == "browser":
            base += [("profile", sig.get("profile", "")),
                     ("debug_port", str(sig.get("debug_port", 0)))]
        if cand.get("ramp"):
            base += [("detection", "browser ramp — named within minutes "
                                   "per the ramp rule; reap tier unchanged")]
        if reap_ready:
            result = reap_tree(cand, by_pid, zc["reap_grace_s"])
            idx = append_scroll(reg_path, scroll_text(
                [("event", "zombie-reap")] + base +
                [("action", "reap"), ("result", result)]))
            out["reaped"].append(f"{root['exe']} pid {root['pid']} -> {result} (scroll {idx})")
            state.pop(key, None)
        elif rec["cycles"] == 1 or cand["soft"]:
            idx = append_scroll(reg_path, scroll_text(
                [("event", "zombie-suspect")] + base +
                [("action", "named"),
                 ("result", "; ".join(cand["soft"]) if cand["soft"]
                  else f"all orphan signals hold; sighting "
                       f"{rec['cycles']} of {zc['sightings_required']} "
                       f"before reap (two-key rule)")]))
            out["named"].append(f"{root['exe']} pid {root['pid']} (scroll {idx})")
    # prune sightings for processes that vanished on their own
    for key in list(state):
        if key not in live_keys:
            try:
                pid_s, start_s = key.split(":")
                cur = by_pid.get(int(pid_s))
                if cur is None or cur["start_epoch"] != int(start_s):
                    state.pop(key)
            except (ValueError, KeyError):
                state.pop(key, None)
    save_zombie_state(cfg, state)
    return out

def reap_tree(cand, by_pid, grace_s):
    """TERM the tree (children first), grace, KILL survivors, verify.
    Identity is re-checked (pid + start_epoch) before every signal —
    a recycled pid is never signalled.

    NO-PATTERN-KILL RULE (fired twice on 2026-11-29, once via an echo
    LABEL in the operator's own command text): this path signals exact
    PIDs taken from the /proc snapshot only. Pattern-based kills
    (pkill -f, killall by name, any literal target string in a command
    line — labels included) are forbidden here and anywhere in PEN's
    reap procedure: the pattern can match the operator's own shell/SSH
    command string and kill the operator mid-reap."""
    root = cand["root"]
    members = sorted(cand["members"],
                     key=lambda m: by_pid[m]["age_s"])  # youngest first
    def alive(m):
        cur = by_pid.get(m)
        try:
            stat = open(f"/proc/{m}/stat").read()
            rest = stat[stat.rfind(")") + 2:].split()
            hz = os.sysconf("SC_CLK_TCK")
            start_epoch = int(boot_time() + int(rest[19]) / hz)
            return start_epoch == cur["start_epoch"] if cur else False
        except (OSError, ValueError, IndexError):
            return False
    sent = []
    for m in members:
        if alive(m):
            try:
                os.kill(m, signal.SIGTERM)
                sent.append(m)
            except OSError:
                pass
    time.sleep(grace_s)
    killed = []
    for m in members:
        if alive(m):
            try:
                os.kill(m, signal.SIGKILL)
                killed.append(m)
            except OSError:
                pass
    time.sleep(1)
    survivors = [m for m in members if alive(m)]
    if survivors:
        return (f"TERM {sent}; KILL {killed}; SURVIVORS {survivors} — "
                f"reap incomplete, recorded for review")
    return (f"TERM {sent}; grace {grace_s}s; KILL {killed or 'none needed'}; "
            f"verified gone (root pid {root['pid']}, start_epoch "
            f"{root['start_epoch']})")

# ---------- ears (fleet distress sensing, consumed by P in watch) ----------
# Will (Scroll Town chat, 2026-11-29 23:05 CST): "add ears to all of
# the ranch nodes so you can hear their distress." Every ranch node
# runs pen-ear (tools/pen-ear.py): it writes a per-cycle status file
# to <shared>/ears/<node>.json and — ONLY while the node is in
# distress — a flag at <shared>/ears/distress/<node>.json naming the
# top consumer. Silence means health; the flag is the crunch. This
# listener is how PEN hears the fleet: onsets and clearings become
# register scrolls, and ears-state.json (this repo, published by the
# audit leg) is the summary surface. Ears NAME; they never reap —
# termination stays bounded by PEN's enrollment on its own node.
EARS_DEFAULTS = {
    "enabled": True,
    "shared_dir": "/mnt/mirrorborn/shared",
    "stale_s": 300,   # a status older than this marks the node silent
}

def ears_state_path(cfg):
    return os.path.join(cfg["repo"], "ears-state.json")

def load_ears_state(cfg):
    try:
        with open(ears_state_path(cfg)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"nodes": {}}

def save_ears_state(cfg, state):
    with open(ears_state_path(cfg), "w") as f:
        json.dump(state, f, indent=1, sort_keys=True)

def ears_scan(cfg, reg_path):
    """Consume the fleet's ears. Returns {"onsets": [...],
    "clears": [...], "distressed": [...], "silent": [...]} and
    maintains ears-state.json + <shared>/ears/SUMMARY.json."""
    ec = dict(EARS_DEFAULTS)
    ec.update(cfg.get("ears", {}))
    out = {"onsets": [], "clears": [], "distressed": [], "silent": []}
    if not ec.get("enabled", True):
        return out
    ears_dir = os.path.join(ec["shared_dir"], "ears")
    dist_dir = os.path.join(ears_dir, "distress")
    now = time.time()
    state = load_ears_state(cfg)
    nodes = state.setdefault("nodes", {})

    def read_json(path):
        try:
            with open(path) as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    flags = {}
    if os.path.isdir(dist_dir):
        for name in sorted(os.listdir(dist_dir)):
            if name.endswith(".json"):
                d = read_json(os.path.join(dist_dir, name))
                if d:
                    flags[d.get("node", name[:-5])] = d
    statuses = {}
    if os.path.isdir(ears_dir):
        for name in sorted(os.listdir(ears_dir)):
            if name.endswith(".json") and name != "SUMMARY.json":
                d = read_json(os.path.join(ears_dir, name))
                if d:
                    statuses[d.get("node", name[:-5])] = d

    for node in sorted(set(statuses) | set(flags) | set(nodes)):
        rec = nodes.setdefault(node, {"distressed": False})
        st = statuses.get(node)
        age = None
        if st:
            try:
                age = round(now - os.path.getmtime(
                    os.path.join(ears_dir, node + ".json")), 1)
            except OSError:
                pass
            rec.update({"load_per_core": st.get("load_per_core"),
                        "ram_avail_pct": st.get("ram_avail_pct"),
                        "iowait_pct": st.get("iowait_pct"),
                        "status_age_s": age,
                        "zombie_shapes": st.get("zombie_shapes", [])})
        rec["silent"] = bool(age is None or age > ec["stale_s"])
        if rec["silent"]:
            out["silent"].append(node)
        flag = flags.get(node)
        if flag and not rec.get("distressed"):
            rec["distressed"] = True
            rec["since"] = flag.get("epoch")
            rec["reasons"] = flag.get("reasons", [])
            rec["top_consumer"] = flag.get("top_consumer")
            tc = flag.get("top_consumer") or {}
            idx = append_scroll(reg_path, scroll_text([
                ("event", "ear-distress"), ("seat", "P"), ("at", iso_now()),
                ("ee", str(ee_now())), ("node", cfg["node"]),
                ("subject_node", node),
                ("reasons", "; ".join(flag.get("reasons", []))),
                ("top_consumer",
                 f"{tc.get('exe', '?')} pid {tc.get('pid', '?')} "
                 f"owner {tc.get('owner', '?')} age {tc.get('age_s', '?')}s "
                 f"tree_cpu {tc.get('tree_cpu_pct', '?')}%"),
                ("note", "ear flag raised on the shared volume — the node "
                         "is crying; investigate (Will's feedback loop)")]))
            out["onsets"].append(f"{node} (scroll {idx})")
        elif flag and rec.get("distressed"):
            rec["reasons"] = flag.get("reasons", rec.get("reasons", []))
            rec["top_consumer"] = flag.get("top_consumer",
                                           rec.get("top_consumer"))
        elif not flag and rec.get("distressed"):
            rec["distressed"] = False
            dur = ""
            if rec.get("since"):
                dur = f"{int(now - rec['since'])}s"
            rec["since"] = None
            idx = append_scroll(reg_path, scroll_text([
                ("event", "ear-clear"), ("seat", "P"), ("at", iso_now()),
                ("ee", str(ee_now())), ("node", cfg["node"]),
                ("subject_node", node),
                ("duration", dur),
                ("note", "distress flag cleared — node quiet again")]))
            out["clears"].append(f"{node} (scroll {idx})")
        if rec.get("distressed"):
            out["distressed"].append(node)
    state["updated"] = iso_now()
    state["ee"] = ee_now()
    state["distress"] = sorted(out["distressed"])
    save_ears_state(cfg, state)
    try:
        atomic = os.path.join(ears_dir, "SUMMARY.json")
        tmp = atomic + f".tmp-{os.getpid()}"
        with open(tmp, "w") as f:
            json.dump(state, f, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, atomic)
    except OSError:
        pass
    return out

# ---------- audit (E) ----------
def cmd_audit(cfg):
    repo = cfg["repo"]
    reg_path = os.path.join(repo, "register.phext")
    scrolls = [parse_scroll(s) for s in read_scrolls(reg_path)]
    problems, heals = [], []
    # completeness: every action entry carries the required fields
    required = {"event", "seat", "at", "ee", "node"}
    for i, d in enumerate(scrolls, 1):
        if not required.issubset(d):
            problems.append(f"register scroll {i} missing fields: {required - set(d)}")
    watches = [d for d in scrolls if d.get("event") == "watch-cycle"]
    if not watches:
        problems.append("no watch-cycle entries in register")
    else:
        last = watches[-1].get("at", "")
        age = (datetime.now(timezone.utc).astimezone() -
               datetime.fromisoformat(last)).total_seconds()
        if age > cfg.get("watch_max_stale_s", 900):
            problems.append(f"last watch cycle {int(age)}s ago (stale)")
            # healer: try to run a watch cycle now
            r = subprocess.run([sys.executable, os.path.abspath(__file__), "watch",
                                "--config", cfg["_path"]], capture_output=True, text=True)
            heals.append(f"ran watch cycle from audit: rc={r.returncode}")
            append_scroll(reg_path, scroll_text([
                ("event", "heal"), ("seat", "E"), ("at", iso_now()),
                ("ee", str(ee_now())), ("node", cfg["node"]),
                ("note", f"watch stale {int(age)}s; audit ran a cycle: rc={r.returncode}")]))
    # watcher timer state
    t = subprocess.run(["systemctl", "--user", "is-active", "pen-watch.timer"],
                       capture_output=True, text=True).stdout.strip()
    if t != "active":
        problems.append(f"pen-watch.timer is {t}")
        subprocess.run(["systemctl", "--user", "start", "pen-watch.timer"])
        heals.append("started pen-watch.timer")
    exes, services = load_registry(cfg)
    z_named = sum(1 for d in scrolls if d.get("event") == "zombie-suspect")
    z_reaped = sum(1 for d in scrolls if d.get("event") == "zombie-reap")
    ears_state = load_ears_state(cfg)
    ears_distress = ears_state.get("distress", [])
    ears_heard = len(ears_state.get("nodes", {}))
    verdict = "CLEAN" if not problems else "FINDINGS"
    report = (f"# PEN audit — {cfg['node']}\n\n"
              f"- at: {iso_now()} (EE {ee_now()})\n- verdict: {verdict}\n"
              f"- register scrolls: {len(scrolls)}\n"
              f"- registry: {len(exes)} process exes, {len(services)} services\n"
              f"- watch cycles on record: {len(watches)}\n"
              f"- zombie pass: {z_named} named (ambiguous), {z_reaped} reaped (provable)\n"
              f"- ears: {ears_heard} nodes heard, distressed now: "
              f"{ears_distress or 'none'}\n"
              f"- heals: {heals or 'none'}\n"
              f"- problems: {problems or 'none'}\n")
    rdir = os.path.join(repo, "reports")
    os.makedirs(rdir, exist_ok=True)
    day = datetime.now().strftime("%Y-%m-%d")
    with open(os.path.join(rdir, f"audit-{day}.md"), "a") as f:
        f.write(report + "\n")
    append_scroll(reg_path, scroll_text([
        ("event", "audit"), ("seat", "E"), ("at", iso_now()), ("ee", str(ee_now())),
        ("node", cfg["node"]), ("verdict", verdict),
        ("problems", str(len(problems))), ("heals", str(len(heals)))]))
    # publish: commit + push register/registry/reports if changed
    def git(*a):
        return subprocess.run(["git", "-C", repo] + list(a), capture_output=True, text=True)
    git("add", "register.phext", "registry", "reports", "zombie-state.json",
        "ears-state.json")
    if git("status", "--porcelain").stdout.strip():
        git("commit", "-m", f"[pen] audit {day} EE {ee_now()}: {verdict.lower()}, "
                            f"{len(problems)} problems, {len(heals)} heals")
        push = git("push", "origin", "HEAD")
        print("audit: committed; push rc=", push.returncode, push.stderr.strip()[:200])
    print(f"audit: {verdict}; {len(problems)} problems; {len(heals)} heals; "
          f"register {len(scrolls)} scrolls")

def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["census", "watch", "audit"])
    ap.add_argument("--config", required=True)
    a = ap.parse_args()
    cfg = load_config(a.config)
    cfg["_path"] = a.config
    {"census": cmd_census, "watch": cmd_watch, "audit": cmd_audit}[a.cmd](cfg)

if __name__ == "__main__":
    main()
