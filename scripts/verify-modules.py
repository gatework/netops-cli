#!/usr/bin/env python3
"""Build nine sibling commands against temporary modfiles, without publishing."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def verify(directory, check):
    env = os.environ.copy()
    env.setdefault("GATEWORK_CONSUMERS_DIR", str(ROOT))
    subprocess.run(
        ["sh", "scripts/build-local.sh", "go", "suite", directory / "bin"],
        cwd=ROOT / "net-mcp", check=True, env=env,
    )
    if check:
        subprocess.run(["./scripts/check-consumers.sh", "isolated"],
                       cwd=ROOT / "netops", check=True, env=env)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="new directory to retain binaries")
    parser.add_argument("--check", action="store_true", help="build, vet and race-test all siblings")
    args = parser.parse_args()
    if args.output:
        output = args.output.resolve()
        output.mkdir(parents=True)
        verify(output, args.check)
    else:
        with tempfile.TemporaryDirectory(prefix="gatework-module-check-") as temp:
            verify(Path(temp), args.check)
