"""Reproduce observations on the audited baseline in a temporary build directory."""
import argparse
import ast
import difflib
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CORE = "order default_fair turns quantum takeover boot cardinality retire fifo".split()
RUNTIME = "unit bench mesh_queue mesh volume reconnect wal_limit sink_memory".split()
CXX = shlex.split(os.getenv("CXX", "g++"))


def read_reference():
    text = (HERE / "evidence/core.txt").read_text()
    parts = re.split(r"^--- (\w+) ---\n", text, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2]))


def check_mesh(text, expected):
    """Compare semantic observations while leaving host-specific timings unconstrained."""
    cases = set()
    for line in text.splitlines():
        spec, *out = ast.literal_eval(line)
        mode, transport, mtu, n = spec
        cases.add(spec)
        if mode == "restart":
            before, final, keys_ok, returning, other = out
            if not (before == n * 2 and final["unique_settled"] == n * 2 + 12
                    and keys_ok and returning["observer_bootstrap_completed"] == 1
                    and other["unsettled_tasks"] == 0):
                return False
            if any(final[k] for k in ("dual_outcome_violations",
                                      "duplicate_execution_successes",
                                      "duplicate_revoke_successes")):
                return False
        else:
            observer, sender = out
            completed = int(transport == "tcp" or mtu <= 65507)
            if not (sender["tasks_injected"] == n
                    and observer["observer_bootstrap_completed"] == completed
                    and observer["unsettled_tasks"] == n * completed):
                return False
            if not completed and not (observer["recovery_sync_req_tx"] > 1
                                      and observer["recovery_sync_snap_rx"] == 0):
                return False
    return cases == expected


def matches(name, out, reference):
    if name in CORE:
        if out != reference[name]:
            print("".join(difflib.unified_diff(reference[name].splitlines(True),
                                                out.splitlines(True), "baseline", "observed")))
            return False
    elif name == "mesh_queue":
        return ("snapshot_frames=5841 pending=1" in out
                and "frames=5841 heartbeat=0 initial_delta=0 rejected=0 pending=0" in out
                and "frames=5843 heartbeat=1 initial_delta=1 rejected=0 pending=0" in out)
    elif name in ("mesh", "volume"):
        original = (HERE / "evidence/node.txt").read_text()
        block = original.split(f"--- {name} ---\n")[1].split("\n--- ")[0]
        return check_mesh(out, {ast.literal_eval(row)[0] for row in block.splitlines()})
    elif name == "wal_limit":
        return ("normal exit= 0 unique= 1" in out and "0 exit= 2 unique= 0" in out
                and "fail-stopping" in out)
    elif name == "reconnect":
        return (out.count("survivor [fd,rss_KiB]") == 10 and "peer exit 0" in out
                and "node exit 0" in out and "unsettled_tasks=1500" in out
                and "observer_bootstrap_completed=1" in out)
    elif name == "unit":
        return "20 passed, 0 failed" in out
    elif name == "bench":
        return "OVERALL_BENCH_STATUS=PASS" in out
    # Allocator counters are a qualitative comparison only.
    return True


def run_one(name, work, build):
    if name == "unit":
        cmd = [build / "field_engine_tests"]
    elif name == "bench":
        cmd = [build / "field_engine_bench", "--bench", "all"]
    elif name in ("mesh", "volume", "reconnect", "wal_limit"):
        cmd = [sys.executable, "-B", HERE / "node" / (name + ".py"), build / "field_engine_node"]
    else:
        exe = work / (name + ".bin")
        extra = ["-fno-access-control"] if name == "fifo" else []
        subprocess.run([*CXX, "-std=c++20", "-O2", "-pthread", *extra, "-I",
                        ROOT / "include", "-I", ROOT, HERE / "cpp" / (name + ".cpp"),
                        build / "libfield_engine.a", "-o", exe], cwd=work, check=True)
        cmd = [exe]
        if name == "mesh_queue":
            cmd = [sys.executable, "-B", HERE / "node/queue_run.py", exe]
    result = subprocess.run(cmd, cwd=work, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=180)
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", nargs="?", default="all", choices=["core", "node", "all"] + CORE + RUNTIME)
    parser.add_argument("--observe", action="store_true", help="print output without comparing to the old baseline")
    args = parser.parse_args()
    selected = {"core": CORE, "node": RUNTIME, "all": CORE + RUNTIME}.get(args.case, [args.case])
    reference = read_reference()
    differences = []
    with tempfile.TemporaryDirectory(prefix="stage24-") as tmp:
        work = Path(tmp).resolve()
        build = work / "build"
        target = "all" if set(selected) & set(RUNTIME) else "lib"
        subprocess.run(["make", "-s", "-j" + os.getenv("JOBS", "2"), "CXX=" + shlex.join(CXX),
                        "BUILD_DIR=" + str(build), target], cwd=ROOT, check=True)
        for name in selected:
            print(f"--- {name} ---", flush=True)
            out = run_one(name, work, build)
            if not args.observe and not matches(name, out, reference):
                differences.append(name)
    if differences:
        raise SystemExit("Inspect differences from the recorded behavior in " + ", ".join(differences))
    print("Observation complete." if args.observe else "Baseline checks reproduced. Inspect timing and memory separately.")


if __name__ == "__main__":
    main()
