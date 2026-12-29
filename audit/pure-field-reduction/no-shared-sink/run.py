"""Rebuild a standalone sink comparison. Matching includes negative controls."""
import argparse
import difflib
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observe", action="store_true",
                        help="show results without requiring the recorded baseline")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        executable = Path(tmp) / "sink_scope"
        cmd = [*shlex.split(os.environ.get("CXX", "c++")), "-std=c++20", "-O1",
               "-Wall", "-Wextra", "-Wpedantic", "-pthread", "-Iinclude",
               "src/sink_interface.cpp", str(HERE / "sink_scope.cpp"),
               "-o", str(executable)]
        subprocess.run(cmd, cwd=ROOT, check=True)
        actual = subprocess.check_output([str(executable)], cwd=ROOT, text=True)
    if args.observe:
        sys.stdout.write(actual)
        return 0
    expected = (HERE / "observed.txt").read_text(encoding="utf-8")
    if actual != expected:
        sys.stderr.writelines(difflib.unified_diff(expected.splitlines(True),
                                                   actual.splitlines(True),
                                                   fromfile="baseline", tofile="observed"))
        return 1
    print("Sink baseline reproduced, including split-state and effect-boundary controls.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
