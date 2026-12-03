#!/usr/bin/env python3
"""Build the linked suite with the pinned candidate modules and GOWORK=off."""

import argparse
import filecmp
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

WORKSPACE = Path(__file__).resolve().parents[2]
PREFIX = "github.com/gatework/"
# A module is staged only after its own dependencies have been prepared.
ORDER = ("expect", "netops", "net-connector", "fabric", "wireless", "baseline",
         "bam-cli", "firemon", "swtele", "netops-cli", "net-mcp")
TOOLS = {"baseline": ("baseline",), "fabric": ("fabric",), "wireless": ("wireless",),
         "swtele": ("swtele",), "bam-cli": ("bam",), "firemon": ("firemon",),
         "netops-cli": ("netops", "tftp-archive"), "net-mcp": ("net-mcp",)}


def goenv(name):
    return subprocess.check_output(["go", "env", name], text=True).strip()


def versions(roots):
    candidates = {}
    for repo in ("netops-cli", "net-mcp"):
        module = subprocess.check_output(["go", "mod", "edit", "-json", roots[repo] / "go.mod"],
                                         env=dict(os.environ, GOWORK="off"))
        for requirement in json.loads(module)["Require"]:
            name = requirement["Path"].removeprefix(PREFIX)
            if name in roots:
                version = requirement["Version"]
                if version != candidates.setdefault(name, version):
                    raise ValueError(f"inconsistent version for {name}")
    for name in ORDER[:-1]:
        if name not in candidates:
            raise ValueError(f"missing suite pin for {name}")
    return candidates


def stage(proxy, name, version, root):
    module = PREFIX + name
    target = proxy / module / "@v"
    target.mkdir(parents=True, exist_ok=True)
    files = subprocess.check_output(["git", "ls-files", "-coz", "--exclude-standard"], cwd=root)
    paths = {Path(os.fsdecode(f)) for f in files.split(b"\0") if f}
    nested = {p.parent for p in paths if p.name == "go.mod" and p.parent != Path(".")
              and (root / p).is_file()}
    commit_time = subprocess.check_output(["git", "show", "-s", "--format=%cI", "HEAD"],
                                          cwd=root, text=True).strip()
    (target / (version + ".info")).write_text(json.dumps({"Version": version, "Time": commit_time}))
    (target / (version + ".mod")).write_bytes((root / "go.mod").read_bytes())
    with zipfile.ZipFile(target / (version + ".zip"), "w") as archive:
        for rel in sorted(paths):
            path = root / rel
            if any(p in nested for p in rel.parents) or not path.is_file() or path.is_symlink():
                continue
            info = zipfile.ZipInfo(f"{module}@{version}/{rel.as_posix()}")
            archive.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    (target / "list").write_text(version + "\n")


def prepare_env(directory):
    proxy = directory / "proxy"
    cache = directory / "modcache"
    proxy.mkdir()
    cache.mkdir()
    existing = Path(goenv("GOMODCACHE"))
    return dict(os.environ, GOWORK="off", GOFLAGS="-mod=readonly", GONOPROXY="none",
                GONOSUMDB=",".join(PREFIX + name for name in ORDER[:-1]),
                GOMODCACHE=str(cache),
                GOPROXY=",".join([proxy.as_uri(), (existing / "cache/download").as_uri(),
                                  goenv("GOPROXY")]))


def tidy(root, candidates, env):
    # A deliberate refresh can replace hashes for unpublished local candidates.
    # Verified third-party and released versions keep all their original hashes.
    with tempfile.TemporaryDirectory() as temp:
        module = Path(temp) / "candidate.mod"
        mod, sums = root / "go.mod", root / "go.sum"
        initial = {mod: mod.read_bytes(), sums: sums.read_bytes() if sums.exists() else None}
        module.write_bytes(initial[mod])
        local = {(PREFIX + name, version) for name, version in candidates.items() if "-" in version}
        original = (initial[sums] or b"").decode().splitlines(True)
        def candidate(line):
            name, version, _ = line.split()
            return (name, version.removesuffix("/go.mod")) in local
        module.with_suffix(".sum").write_text("".join(line for line in original if not candidate(line)))
        subprocess.run(["go", "mod", "tidy", "-modfile", module], cwd=root, env=env, check=True)
        for dest, before in initial.items():
            if (dest.read_bytes() if dest.exists() else None) != before:
                raise RuntimeError(f"{dest} changed during tidy")
        for source, dest in ((module, mod), (module.with_suffix(".sum"), sums)):
            data = source.read_bytes()
            if initial[dest] != data:
                dest.write_bytes(data)


def verify(name, root, output, env, check):
    log = output / (name + ".log")
    with log.open("w") as stream:
        def run(command):
            print("+", *command, file=stream, flush=True)
            subprocess.run(command, cwd=root, env=env, stdout=stream, stderr=subprocess.STDOUT,
                           check=True)
        try:
            if check:
                with tempfile.TemporaryDirectory(dir=output) as tmp:
                    recordings = output / (name + "-test-recordings")
                    recordings.mkdir(mode=0o700)
                    env = dict(env, TMPDIR=tmp, EXPECT_RECORD_DIR=str(recordings))
                    run(["make", "GOWORK=off", "check"])
                env = dict(env, TMPDIR=os.environ.get("TMPDIR", tempfile.gettempdir()))
            for tool in TOOLS.get(name, ()):
                binary = output / "bin" / tool
                run(["go", "build", "-trimpath", "-o", binary, "./cmd/" + tool])
                run([binary, "--version"])
        except subprocess.CalledProcessError:
            stream.flush()
            diagnostic = "\n".join(log.read_text(errors="replace").splitlines()[-20:])
            print(f"FAIL {name}: {log}\n{diagnostic}", flush=True)
            return False
    print(f"PASS {name}", flush=True)
    return True


def execute(args, directory):
    roots = {name: WORKSPACE / name for name in ORDER}
    roots["net-connector"] = args.connector.resolve()
    pins = versions(roots)
    if args.stage:
        for name, version in pins.items():
            stage(args.stage.resolve(), name, version, roots[name])
        return
    env = prepare_env(directory)
    print(f"Candidate proxy: {directory / 'proxy'}", flush=True)
    (directory / "bin").mkdir()
    for name in ORDER:
        print(f"Preparing {name}", flush=True)
        if args.tidy:
            tidy(roots[name], pins, env)
        if name in pins:
            stage(directory / "proxy", name, pins[name], roots[name])
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(lambda n: verify(n, roots[n], directory, env, args.check), ORDER))
    # A concurrent edit could otherwise pass tests using yesterday's archive
    # even though a new consumer build would resolve different bytes.
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        for name, version in pins.items():
            stage(Path(tmp), name, version, roots[name])
            archive = Path(PREFIX + name) / "@v" / (version + ".zip")
            if not filecmp.cmp(directory / "proxy" / archive, Path(tmp) / archive, shallow=False):
                print(f"CHANGED {name}: source changed after staging", flush=True)
                results.append(False)
    if not all(results):
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--connector", type=Path,
                        default=Path(os.environ.get("GATEWORK_CONNECTOR_DIR", WORKSPACE / "net-connector")),
                        help="checkout for the pinned connector version")
    parser.add_argument("--stage", type=Path, help="write only the module proxy")
    parser.add_argument("--output", type=Path, help="new directory for the proxy, logs and binaries")
    parser.add_argument("--check", action="store_true", help="run each module's full make check")
    parser.add_argument("--tidy", action="store_true", help="refresh candidate go.mod and go.sum in dependency order")
    parser.add_argument("--jobs", type=int, default=1, help="parallel module checks/builds")
    args = parser.parse_args()
    if args.output:
        output = args.output.resolve()
        output.mkdir(parents=True)
        execute(args, output)
    else:
        with tempfile.TemporaryDirectory(prefix="gatework-module-check-") as tempdir:
            execute(args, Path(tempdir))
