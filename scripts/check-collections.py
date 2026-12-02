#!/usr/bin/env python3
"""Exercise the five operator binaries against loopback SSH and isolated stores."""

import argparse
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import socketserver
import subprocess
import tempfile
import threading
import zipfile

WORKSPACE = Path(__file__).resolve().parents[2]
TOOLS = ("netops", "baseline", "fabric", "wireless", "swtele")


def executable(tool, binary_dir):
    if binary_dir:
        return (binary_dir / tool).resolve()
    return WORKSPACE / ("netops-cli" if tool == "netops" else tool) / "bin" / tool


# The fixture binds IPv4 localhost. Forward IPv6 localhost to that same SSH
# peer so two distinct targets work on both Linux and macOS without IP aliases.
class IPv6Forwarder(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6
    daemon_threads = True

    def get_request(self):
        client = super().get_request()
        self.accepted += 1
        return client


class ForwardSSH(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.create_connection(("127.0.0.1", self.server.server_address[1]), timeout=5) as peer:
            destinations = {self.request: peer, peer: self.request}
            while True:
                readable, _, _ = select.select(list(destinations), [], [], 40)
                if not readable:
                    return
                for sock in readable:
                    body = sock.recv(65536)
                    if not body:
                        return
                    destinations[sock].sendall(body)


def target_hosts(tool, document, stored):
    result = document["result"]
    if tool == "baseline":
        rows = result["records"] if stored else result["receipts"]
        return [r["host"] for r in rows]
    if tool == "fabric":
        return [r["mgmt"] for r in result["devices"]]
    if tool == "wireless" and stored:
        return [r["host"] for r in result["controllers"]]
    if tool == "swtele":
        rows = result if stored else document["freshness"]
    elif tool == "netops":
        rows = result["runtime"] if stored else result["receipts"]
    else:
        rows = result["receipts"]
    return [r["device"]["mgmt"] for r in rows]


def check_selection(run, work, peer):
    home = work / "selection"
    settings = home / ".gatework"
    settings.mkdir(parents=True)
    hosts = [("LAB-V4", "127.0.0.1"), ("LAB-DENIED", "127.0.0.2"),
             ("LAB-OUTSIDE", "127.0.0.3"), ("LAB-V6", "::1")]
    inventory = [{"name": n, "mgmt": ip, "platform": "cisco_nxos", "vendor": "cisco",
                  "site": "lab", "role": "leaf", "model": "fixture-v6" if ip == "::1" else "fixture-v4",
                  "labels": {"rack": "right" if ip == "::1" else "left"}} for n, ip in hosts]
    (settings / "devices.yml").write_text(json.dumps({"devices": inventory}))
    (settings / "intent.yml").write_text(json.dumps({"schema": 1, "regions": [{
        "name": "lab", "fabric": {"asn": 65001},
        "switches": [{k: d[k] for k in ("name", "mgmt", "role", "model", "labels")} for d in inventory]}]}))
    mixed = ["--select", "127.0.0.1-127.0.0.2,::1/128,LAB-*,site=lab,role=leaf", "--select", "hostname=LAB-DENIED",
             "--exclude", "127.0.0.2/32,hostname=LAB-DENIED"]
    both = ["127.0.0.1", "::1"]

    for tool in TOOLS:
        directory = home / tool
        directory.mkdir()
        fixtures = str(WORKSPACE / "wireless/vendors/h3c/testdata") if tool == "wireless" else ""
        server = subprocess.Popen([peer, directory, fixtures], stdout=subprocess.PIPE, text=True)
        try:
            port = int(server.stdout.readline())
            keys = directory / "known_hosts"
            hostkey = keys.read_text().split(" ", 1)[1]
            with keys.open("a") as f:
                f.write(f"[::1]:{port} {hostkey}")
            config = {"ssh": {"port": port, "known_hosts": str(keys)}, "inventory": "devices.yml"}
            live_flags = []
            if tool == "wireless":
                config.pop("inventory")
                config["controllers"] = [{"host": d["mgmt"], **{k: d[k] for k in ("name", "site", "role", "model", "labels")}}
                                         for d in inventory]
            elif tool == "fabric":
                config = {"intent": "intent.yml"}
                live_flags = ["--port", str(port), "--known-hosts", str(keys)]
            elif tool == "netops":
                live_flags = ["--command", "show running-config"]
            (settings / (tool + ".yml")).write_text(json.dumps(config))

            def expect(args, expected, stored):
                doc = run(tool, args, home=home)
                actual = sorted(target_hosts(tool, doc, stored))
                assert actual == sorted(expected), (tool, args, actual, expected)

            with IPv6Forwarder(("::1", port), ForwardSSH) as forward:
                forward.accepted = 0
                bridge = threading.Thread(target=forward.serve_forever, daemon=True)
                bridge.start()
                try:
                    # A fresh store makes an unexpected saved configuration or
                    # raw command output observable even when stdout is empty.
                    empty_scopes = [
                        (["--exclude", "0.0.0.0/0", "--exclude", "::/0"], (0, 1, 2)),
                        (["--exclude", "127.0.0.2-127.0.0.1"], (2,)),
                        (["--exclude", "127.0.0.1-127.0.0.256"], (2,)),
                    ]
                    archive = home / ".local/share/gatework" / tool
                    if tool == "netops":
                        archive = home / ".local/share/gatework/environments/default/tools/netops"
                    for scope, codes in empty_scopes:
                        attempt = run(tool, ["collect", *live_flags, *scope, "--json", "--quiet"],
                                      codes=codes, machine=False, home=home)
                        assert not (directory / "connections").exists() and forward.accepted == 0, (tool, scope)
                        if attempt.stdout.strip():
                            doc = json.loads(attempt.stdout)
                            report = doc["result"] or {}
                            assert not any(report.get(key) for key in ("receipts", "backups", "devices", "selected")), (tool, scope)
                            assert not report.get("summary", {}).get("requested") and not doc.get("freshness"), (tool, scope)
                            assert not any(row["status"] == "ready" for row in report.get("targets", [])), (tool, scope)
                        assert not any(archive.rglob("*.output")) and not any(archive.rglob("*.txt")), (tool, scope)
                    expect(["collect", *mixed, *live_flags], both, False)
                    assert (directory / "connections").read_text().splitlines() == ["1", "1"], tool
                    assert forward.accepted == 1, (tool, "expected one IPv6 dial", forward.accepted)

                    # Both management addresses have saved evidence. Address and
                    # name terms within one exclusion clause must both match.
                    status = ["cache", "status"] if tool == "netops" else ["collection", "status"]
                    expect([*status, *mixed, "--exclude", "hostname=LAB-V4,::1/128"], both, True)
                    expect([*status, *mixed, "--exclude", "hostname=LAB-V4"], ["::1"], True)
                    vendor = "h3c" if tool == "wireless" else "cisco"
                    expect([*status, *mixed, "--exclude", f"vendor={vendor},model=fixture-v6,label:rack=right"],
                           ["127.0.0.1"], True)
                    negative = ["--exclude", "::1/128", "--exclude", "127.0.0.2-127.0.0.3"]
                    expect([*status, *negative], ["127.0.0.1"], True)
                    assert (directory / "connections").read_text().splitlines() == ["1", "1"], tool

                    # Exclusions alone start from the inventory and must filter
                    # before dialing, including the other working SSH address.
                    expect(["collect", *negative, *live_flags], ["127.0.0.1"], False)
                    assert (directory / "connections").read_text().splitlines() == ["1"] * 3, tool
                    assert forward.accepted == 1, (tool, "dialed excluded IPv6 target")
                finally:
                    forward.shutdown()
                    bridge.join()
        finally:
            server.terminate()
            server.wait(timeout=3)
        print(tool, "include/exclude selection, stored scope and SSH dial counts passed", flush=True)


def check(binary_dir, work):
    env = {"HOME": str(work), "PATH": os.environ["PATH"], "TERM": "dumb", "EXPECT_RECORD": "off",
           "NC_DEVICE_USERNAME": "fixture", "NC_DEVICE_PASSWORD": "fixture",
           "NETOPS_DEVICE_USERNAME": "fixture", "NETOPS_DEVICE_PASSWORD": "fixture"}
    settings = work / ".gatework"
    settings.mkdir()
    inventory = settings / "devices.yml"
    inventory.write_text("devices:\n  - {name: SIM-LEAF, mgmt: 127.0.0.1, platform: cisco_nxos}\n"
                         "  - {name: OTHER-LEAF, mgmt: 127.0.0.2, platform: cisco_nxos}\n")
    peer = work / "collection-peer"
    subprocess.run(["go", "build", "-o", peer, "./testdata/collection-peer"],
                   cwd=WORKSPACE / "netops-cli", check=True)

    def run(tool, args, codes=(0,), machine=True, home=None):
        cli = [executable(tool, binary_dir), *args]
        if machine:
            cli += ["--json", "--quiet"]
        p = subprocess.run(cli, cwd=home or work, env=(dict(env, HOME=str(home)) if home else env),
                           text=True, capture_output=True, timeout=45)
        if p.returncode not in codes:
            raise AssertionError((tool, args, p.returncode, p.stderr[-600:]))
        if machine and p.returncode not in (2, 130):
            doc = json.loads(p.stdout)
            assert doc["schema"].startswith(tool + ".") and doc["generated"] and "result" in doc
            return doc
        return p

    for tool in TOOLS:
        directory = work / tool
        directory.mkdir()
        fixtures = str(WORKSPACE / "wireless/vendors/h3c/testdata") if tool == "wireless" else ""
        server = subprocess.Popen([peer, directory, fixtures], stdout=subprocess.PIPE, text=True)
        try:
            port = int(server.stdout.readline())
            ssh = f'ssh: {{port: {port}, known_hosts: "{directory / "known_hosts"}"}}\n'
            config = ("controllers: [{host: 127.0.0.1, name: AC-1}, {host: 127.0.0.2, name: AC-2}]\n" if tool == "wireless"
                      else "inventory: devices.yml\n")
            (settings / (tool + ".yml")).write_text(config + ssh if tool != "fabric" else "{}\n")
            selection = ["--select", "127.0.0.1"]
            flags = (["--port", str(port), "--known-hosts", str(directory / "known_hosts")]
                     if tool == "fabric" else [])
            before = directory / "connections"
            assert run(tool, ["collect", "--online"], (2,), False).returncode == 2
            assert not before.exists()
            run(tool, ["collect", *selection, *flags])
            assert before.read_text().splitlines() == ["1"]
            query = {"netops": ["cache", "status"], "baseline": ["check", "--topic", "snmp"],
                     "fabric": ["health"], "wireless": ["health"], "swtele": ["health"]}[tool]
            run(tool, [*query, *selection])
            run(tool, ["cache" if tool == "netops" else "collection", "status", *selection])
            assert before.read_text().splitlines() == ["1"]
            server.terminate()
            server.wait(timeout=3)
            reuse = ["collect"] if tool == "netops" else [*query, "--collect"]
            run(tool, [*reuse, "--max-age", "10m", *selection, *flags])
            assert before.read_text().splitlines() == ["1"]
            print(tool, "loopback collection, stored query and migration passed", flush=True)
        finally:
            if server.poll() is None:
                server.terminate()
                server.wait(timeout=3)

    source = work / ".local/share/gatework/environments/default/tools/netops/latest"
    assert (source / "backup/SIM-LEAF-127.0.0.1.txt").is_file()
    workbook = work / "snmp.xlsx"
    report = run("baseline", ["check", "--source", str(source), "--topic", "snmp", "--export", str(workbook)])
    assert report["result"]["source"]["available"] == 1
    with zipfile.ZipFile(workbook) as xlsx:
        tables = [n for n in xlsx.namelist() if n.startswith("xl/tables/") and n.endswith(".xml")]
        sheets = [n for n in xlsx.namelist() if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")]
        populated = [n for n in sheets if b'<row r="2"' in xlsx.read(n)]
        assert len(sheets) == 4 and len(tables) == len(populated) and tables
        assert all(b"autoFilter" in xlsx.read(n) for n in tables)
    imported = run("fabric", ["snapshot", "import", str(source)])["result"]
    assert imported["failed"] == 0 and len(imported["devices"]) == 1
    device = imported["devices"][0]
    original = report["result"]["evidence"]["records"][0]
    assert device["mgmt"] == original["host"] and device["stored"]
    assert device["dimensions"][0]["observed_at"] == original["observed_at"]
    damaged = work / "damaged-backup"
    shutil.copytree((source / "backup").resolve(), damaged)
    config = damaged / original["file"]
    raw = config.read_bytes()
    config.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
    for args in (["collection", "status"], ["check", "--topic", "snmp"]):
        result = run("baseline", [*args, "--source", str(damaged)], (1,))["result"]
        obs = result.get("evidence", result)
        assert obs["counts"]["invalid"] == 1 and obs["records"][0]["reason"] == "integrity_mismatch"
    manifest = run("fabric", ["snapshot", "import", str(damaged)], (1,))["result"]
    assert manifest["failed"] == 1 and not manifest["devices"][0]["stored"]
    print("netops → baseline / fabric backup, integrity and Excel filters passed", flush=True)

    check_selection(run, work, peer)

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(8)
        (settings / "netops.yml").write_text(
            f"inventory: devices.yml\nssh: {{port: {listener.getsockname()[1]}}}\n")
        process = subprocess.Popen([executable("netops", binary_dir), "collect"], cwd=work, env=env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            with listener.accept()[0]:
                process.send_signal(signal.SIGINT)
                out, err = process.communicate(timeout=8)
            assert process.returncode == 130 and not out and err.count("已取消") == 1
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    print("interrupt returned 130 with a single summary", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, help="use binaries from a single directory")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="gatework-collection-test-") as tmp:
        check(args.bin_dir, Path(tmp))
