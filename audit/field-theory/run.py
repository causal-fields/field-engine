#!/usr/bin/env python3
"""Observe a local checkout without switching refs or modifying its build tree."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PROBES = ("baseline", "snapshots", "order", "grant", "scale", "overlap", "timing")


def run(*args, **options):
    sp.run(args, check=True, **options)


def terminal_controls(repo, build, compile_cpp):
    # Only the temporary node is instrumented. Keep the benchmark judge intact.
    observed = build / "observed.cpp"
    run(sys.executable, HERE / "observe.py", repo / "benchmarks/field_engine_node.cpp", observed)
    compile_cpp(observed, "observed")
    for swap in (False, True):
        name = "swap" if swap else "control"
        trace = build / (name + ".trace")
        env = dict(os.environ, CF_AUDIT_TRACE=str(trace))
        env.pop("CF_INJECT_SWAP", None)
        if swap:
            env["CF_INJECT_SWAP"] = "1"
        print("--- terminal", name, flush=True)
        result = sp.run([build / "field_engine_bench", "--bench", "4",
                         "--node-bin", build / "observed"], cwd=build, env=env,
                        timeout=120, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
        print(result.stdout, end="", flush=True)
        print("judge_exit=", result.returncode, flush=True)
        run(sys.executable, HERE / "check.py", trace, name)
        if not swap:
            result.check_returncode()
        elif result.returncode == 0:
            print("OBSERVED: judge accepted two wrong terminal outcomes.", flush=True)
        else:
            print("Inspect the judge error. Verify it rejected the swapped outcomes.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=HERE.parents[1],
                        help="field-engine source directory (default: this checkout)")
    parser.add_argument("--terminal", action="store_true",
                        help="also run both Bench 4 controls with the temporary test node")
    args = parser.parse_args()
    repo = args.repo.resolve()
    cxx = os.environ.get("CXX", "g++")
    with tempfile.TemporaryDirectory(prefix="field-observe-") as work:
        build = Path(work).resolve()
        targets = [build / "field_engine_node"]
        if args.terminal:
            targets.append(build / "field_engine_bench")
        run("make", "-j3", "CXX=" + cxx, "BUILD_DIR=" + str(build), *targets,
            cwd=repo, stdout=sp.DEVNULL)

        def compile_cpp(source, name):
            run(*shlex.split(cxx), "-std=c++20", "-O2", "-pthread", "-I", repo / "include",
                source, build / "libfield_engine.a", "-o", build / name)

        for name in PROBES:
            compile_cpp(HERE / (name + ".cpp"), name)
            print("---", name, flush=True)
            run(build / name, cwd=build)
        compile_cpp(HERE / "data.cpp", "data")
        run(sys.executable, HERE / "cluster.py", build, cwd=build)
        if args.terminal:
            terminal_controls(repo, build, compile_cpp)


if __name__ == "__main__":
    main()
