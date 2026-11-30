#!/usr/bin/env python3
"""pen-ear-distressor — bounded synthetic distress for ear verification.

Spawns 3x cores busy-loop children so load1 climbs past the ear's
distress threshold (load-per-core > 2 sustained 2 cycles), writes a
start marker to the shared volume (so onset latency can be measured
against the distress flag's appearance), runs for a bounded time,
then kills its children and exits. Self-terminating; the parent
reaps everything it spawned. Test tool only — never installed.

Usage: pen-ear-distressor.py [seconds]   (default 420)
"""
import json, multiprocessing, os, socket, sys, time

SHARED = os.environ.get("PEN_EAR_SHARED", "/mnt/mirrorborn/shared")
NODE = socket.gethostname().split(".")[0]


def spin():
    while True:
        pass


def main():
    dur = float(sys.argv[1]) if len(sys.argv) > 1 else 420.0
    cores = os.cpu_count() or 4
    n = 3 * cores
    start = time.time()
    marker = {"node": NODE, "start_epoch": round(start, 2),
              "spinners": n, "cores": cores, "duration_s": dur}
    try:
        mp = os.path.join(SHARED, "ears", "distressor-start.json")
        tmp = mp + f".tmp-{os.getpid()}"
        with open(tmp, "w") as f:
            json.dump(marker, f)
        os.rename(tmp, mp)
    except OSError as e:
        print(f"distressor: marker write failed: {e}", flush=True)
    procs = []
    for _ in range(n):
        p = multiprocessing.Process(target=spin, daemon=True)
        p.start()
        procs.append(p)
    print(f"distressor: {NODE} spinning {n} procs on {cores} cores "
          f"for {dur}s from epoch {start:.2f}", flush=True)
    try:
        time.sleep(dur)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.join(timeout=5)
        print(f"distressor: {NODE} done, spinners terminated",
              flush=True)


if __name__ == "__main__":
    main()
