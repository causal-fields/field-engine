"""Build isolated audit probes. A matching baseline includes known counterexamples."""

import argparse
import difflib
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASELINE = HERE / "observed.txt"


def run(cmd, **kwargs):
    return subprocess.run(cmd, cwd=ROOT, text=True, check=True,
                          stdout=subprocess.PIPE, **kwargs).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observe", action="store_true",
                        help="print observations without comparing to the reference")
    arg = parser.parse_args()
    compiler = os.environ.get("CXX", "c++")
    output = []
    with tempfile.TemporaryDirectory() as tmp:
        build = Path(tmp)
        run(["make", "-s", "-j2", "CXX=" + compiler, "BUILD_DIR=" + tmp, "OPTFLAGS=-O1", "lib"])
        for probe in ("decision", "default_fair", "retire"):
            exe = build / probe
            run([*shlex.split(compiler), "-std=c++20", "-O1", "-pthread", "-UNDEBUG",
                 "-Iinclude", HERE / (probe + ".cpp"), build / "libfield_engine.a", "-o", exe])
            output.extend(["--- " + probe + " ---\n", run([exe])])
        output.extend(["--- prefix_check ---\n", run([sys.executable, HERE / "prefix_check.py"])])
    observed = "".join(output)
    if arg.observe:
        sys.stdout.write(observed)
        return 0
    reference = BASELINE.read_text(encoding="utf-8")
    if observed != reference:
        sys.stderr.writelines(difflib.unified_diff(reference.splitlines(True),
                                                   observed.splitlines(True),
                                                   fromfile="baseline", tofile="observed"))
        return 1
    print("Baseline reproduced, including counterexamples.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
