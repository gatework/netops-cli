#!/usr/bin/env python3
"""Stage unreleased sibling modules and build each operator CLI with its own go.mod."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

WORKSPACE = Path(__file__).resolve().parents[2]
TOOLS = {"baseline": "baseline", "fabric": "fabric", "wireless": "wireless",
         "swtele": "swtele", "netops-cli": "netops"}


def pinned(name):
    prefix = "github.com/gatework/" + name
    for line in (WORKSPACE / "netops-cli/go.mod").read_text().splitlines():
        fields = line.split()
        if fields and fields[0] == prefix:
            return fields[1]
    raise ValueError(f"missing required module {prefix}")


def stage(proxy, name):
    root = WORKSPACE / name
    module = "github.com/gatework/" + name
    version = pinned(name)
    target = proxy / module / "@v"
    target.mkdir(parents=True, exist_ok=True)
    (target / (version + ".mod")).write_bytes((root / "go.mod").read_bytes())
    commit_time = subprocess.check_output(["git", "show", "-s", "--format=%cI", "HEAD"],
                                          cwd=root, text=True).strip()
    (target / (version + ".info")).write_text(json.dumps(
        {"Version": version, "Time": commit_time}))
    (target / "list").write_text(version + "\n")
    files = subprocess.check_output(["git", "ls-files", "-coz", "--exclude-standard"], cwd=root)
    paths = {os.fsdecode(f) for f in files.split(b"\0") if f}
    with zipfile.ZipFile(target / (version + ".zip"), "w", zipfile.ZIP_DEFLATED) as archive:
        for rel in sorted(paths):
            path = root / rel
            if path.is_file() and not path.is_symlink():
                archive.write(path, f"{module}@{version}/{rel}")


def verify(directory):
    proxy = directory / "proxy"
    for name in ("netops", "net-connector"):
        stage(proxy, name)
    existing = Path(subprocess.check_output(["go", "env", "GOMODCACHE"], text=True).strip())
    upstream = subprocess.check_output(["go", "env", "GOPROXY"], text=True).strip()
    env = dict(os.environ, GOWORK="off", GOFLAGS="-mod=readonly", GONOPROXY="none",
               GONOSUMDB="github.com/gatework/*", GOMODCACHE=str(directory / "modcache"),
               GOPROXY=",".join([proxy.as_uri(), (existing / "cache/download").as_uri(), upstream]))
    for repo, tool in TOOLS.items():
        subprocess.run(["go", "build", "-trimpath", "-o", str(directory / tool), "./cmd/" + tool],
                       cwd=WORKSPACE / repo, env=env, check=True)
        subprocess.run([str(directory / tool), "--version"], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=Path, help="write only the local module proxy to this directory")
    args = parser.parse_args()
    if args.stage:
        for name in ("netops", "net-connector"):
            stage(args.stage.resolve(), name)
    else:
        with tempfile.TemporaryDirectory(prefix="gatework-module-check-") as directory:
            verify(Path(directory))
