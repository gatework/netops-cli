#!/usr/bin/env python3
"""Exercise the five operator binaries against loopback SSH and isolated stores."""

import argparse
from contextlib import closing
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import socketserver
import sqlite3
import subprocess
import tempfile
import threading
import zipfile

WORKSPACE = Path(__file__).resolve().parents[2]
CONSUMERS = WORKSPACE / "consumers" if (WORKSPACE / "consumers").is_dir() else WORKSPACE
TOOLS = ("netops", "baseline", "fabric", "wireless", "swtele")
DATA = Path(".gatework/environments/default/data")


def initialize(home):
    root = home / ".gatework"
    root.mkdir(parents=True, mode=0o700)
    settings = root / "environments/default/config"
    settings.mkdir(parents=True, mode=0o700)
    marker = root / "gatework.yml"
    marker.write_text("layout_version: 4\n")
    marker.chmod(0o600)
    return settings


def executable(tool, binary_dir):
    if binary_dir:
        return (binary_dir / tool).resolve()
    root = WORKSPACE / "netops-cli" if tool == "netops" else CONSUMERS / tool
    return root / "bin" / tool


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
        with socket.create_connection(("127.0.0.1", self.server.peer_port), timeout=5) as peer:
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


def configure(settings, devices, port, keys):
    assert 0 < port < 65536 and all(ipaddress.ip_address(d["mgmt"]).is_loopback for d in devices)
    inventory = settings / "devices.yml"
    inventory.write_text(json.dumps({"devices": devices}))
    (settings / "known_hosts").write_bytes(keys.read_bytes())
    profile = {"inventory": "devices.yml", "ssh": {"port": port, "known_hosts": "known_hosts"}}
    (settings / "environment.yml").write_text(json.dumps(profile))


def target_hosts(tool, document, devices, stored):
    result = document["result"]
    if stored:
        addresses = {d["id"]: d["mgmt"] for d in devices}
        return [addresses[row["device"]] for row in result["devices"]]
    if tool == "baseline":
        return [r["host"] for r in result["receipts"]]
    if tool == "fabric":
        return [r["mgmt"] for r in result["devices"]]
    receipts = result["collect"]["receipts"] if tool == "swtele" else result["receipts"]
    return [r["device"]["mgmt"] for r in receipts]


def check_selection(run, work, peer):
    home = work / "selection"
    settings = initialize(home)
    hosts = [("LAB-V4", "127.0.0.1"), ("LAB-DENIED", "127.0.0.2"),
             ("LAB-OUTSIDE", "127.0.0.3"), ("LAB-V6", "::1")]
    inventory = [{"name": n, "mgmt": ip, "platform": "cisco_nxos", "vendor": "cisco",
                  "site": "lab", "role": "leaf", "model": "fixture-v6" if ip == "::1" else "fixture-v4",
                  "labels": {"rack": "right" if ip == "::1" else "left"}} for n, ip in hosts]
    (settings / "intent.yml").write_text(json.dumps({"schema": 2, "regions": [{
        "name": "lab", "fabric": {"asn": 65001},
        "switches": [{k: d[k] for k in ("name", "mgmt", "role", "model", "labels")} for d in inventory]}]}))
    mixed = ["--select", "127.0.0.1-127.0.0.2,::1/128,LAB-*,site=lab,role=leaf", "--select", "hostname=LAB-DENIED",
             "--exclude", "127.0.0.2/32,hostname=LAB-DENIED"]
    both = ["127.0.0.1", "::1"]

    for tool in TOOLS:
        directory = home / tool
        directory.mkdir()
        fixtures = str(CONSUMERS / "wireless/vendors/h3c/testdata") if tool == "wireless" else ""
        server = subprocess.Popen([peer, directory, fixtures, "selection"], stdout=subprocess.PIPE, text=True)
        try:
            port, peer_port = map(int, server.stdout.readline().split())
            keys = directory / "known_hosts"
            hostkey = keys.read_text().split(" ", 1)[1]
            with keys.open("a") as f:
                f.write(f"[::1]:{port} {hostkey}")
            live_flags = ["--command", "show running-config"] if tool == "netops" else []
            devices = [dict(d, id=d["name"]) for d in inventory]
            if tool == "wireless":
                devices = [dict(d, platform="h3c_wireless", vendor="h3c") for d in devices]
            configure(settings, devices, port, keys)
            if tool == "fabric":
                (settings / "fabric.yml").write_text(json.dumps({"intent": "intent.yml"}))

            def expect(args, expected, stored):
                doc = run(tool, args, codes=(1,) if tool == "swtele" and not stored else (0,), home=home)
                actual = sorted(target_hosts(tool, doc, devices, stored))
                assert actual == sorted(expected), (tool, args, actual, expected)

            with IPv6Forwarder(("::1", port), ForwardSSH) as forward:
                forward.accepted = 0
                forward.peer_port = peer_port
                bridge = threading.Thread(target=forward.serve_forever, daemon=True)
                bridge.start()
                try:
                    # Neither empty nor invalid selections may dial or save evidence.
                    empty_scopes = [
                        (["--exclude", "0.0.0.0/0", "--exclude", "::/0"], (1,)),
                        (["--exclude", "127.0.0.2-127.0.0.1"], (2,)),
                        (["--exclude", "127.0.0.1-127.0.0.256"], (2,)),
                    ]
                    database = home / DATA / "environment.sqlite"
                    initial = evidence_counts(database)
                    all_scope = ["--all"]
                    for scope, codes in empty_scopes:
                        doc = run(tool, ["collect", *all_scope, *live_flags, *scope], codes=codes, home=home)
                        assert not (directory / "connections").exists() and forward.accepted == 0, (tool, scope)
                        report = doc["result"] or {}
                        for result in (report, report.get("collect", {})):
                            assert not any(result.get(key) for key in ("receipts", "backups", "devices", "selected")), (tool, scope)
                            assert not result.get("summary", {}).get("requested"), (tool, scope)
                            assert not any(row["status"] == "ready" for row in result.get("targets", [])), (tool, scope)
                        assert not doc["evidence"] and not doc.get("freshness"), (tool, scope)
                        assert evidence_counts(database) == initial, (tool, scope)
                    expect(["collect", *mixed, *live_flags], both, False)
                    # The native Swtele round shares one authenticated session across
                    # configuration and probes unless a transport is interrupted.
                    sessions = 1
                    assert (directory / "connections").read_text().splitlines() == ["1"] * (2 * sessions), (tool, forward.accepted)
                    assert forward.accepted == sessions, (tool, "unexpected IPv6 session count", forward.accepted)

                    # Both management addresses have saved evidence. Address and
                    # name terms within one exclusion clause must both match.
                    status = ["cache", "status"]
                    expect([*status, *mixed, "--exclude", "hostname=LAB-V4,::1/128"], both, True)
                    expect([*status, *mixed, "--exclude", "hostname=LAB-V4"], ["::1"], True)
                    vendor = "h3c" if tool == "wireless" else "cisco"
                    expect([*status, *mixed, "--exclude", f"vendor={vendor},model=fixture-v6,label:rack=right"],
                           ["127.0.0.1"], True)
                    negative = ["--exclude", "::1/128", "--exclude", "127.0.0.2-127.0.0.3"]
                    expect([*status, *negative], ["127.0.0.1"], True)
                    assert (directory / "connections").read_text().splitlines() == ["1"] * (2 * sessions), (tool, forward.accepted)

                    # Exclusions alone start from the inventory and must filter
                    # before dialing, including the other working SSH address.
                    expect(["collect", *all_scope, *negative, *live_flags], ["127.0.0.1"], False)
                    assert (directory / "connections").read_text().splitlines() == ["1"] * (3 * sessions), (tool, (directory / "connections").read_text())
                    assert forward.accepted == sessions, (tool, "dialed excluded IPv6 target")
                finally:
                    forward.shutdown()
                    bridge.join()
        finally:
            server.terminate()
            server.wait(timeout=3)
        print(tool, "include/exclude selection, stored scope and SSH dial counts passed", flush=True)


def open_evidence(path):
    # The CLI has exited and closed its writers before each read. immutable
    # mode also prevents a reader from creating journal files in the fixture.
    return closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True))


def evidence_counts(path):
    if not path.exists():
        return (0, 0)
    with open_evidence(path) as conn:
        return conn.execute("SELECT (SELECT COUNT(*) FROM v1_members), (SELECT COUNT(*) FROM private_outputs)").fetchone()


def check_export_receipt(doc, path, kind, source):
    assert doc["result_version"] == 2
    receipt = doc["result"]
    assert receipt["kind"] == kind and receipt["source"] == source
    assert receipt["environment"] == "default" and Path(receipt["file"]) == path
    assert receipt["bytes"] == path.stat().st_size > 0
    assert receipt["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()


def check_exports(run, work):
    source = work / DATA / "environment.sqlite"
    public = work / "public.sqlite"
    doc = run("netops", ["export", "-o", str(public)])
    check_export_receipt(doc, public, "public_sqlite", "default")
    with open_evidence(source) as src, open_evidence(public) as exported:
        for db in (src, exported):
            assert db.execute("PRAGMA user_version").fetchone() == (2,)
            assert db.execute("PRAGMA application_id").fetchone() == (1196901718,)
        assert src.execute("SELECT environment,private FROM metadata").fetchone() == ("default", 1)
        assert exported.execute("SELECT environment,private FROM metadata").fetchone() == ("default", 0)
        modules = "SELECT DISTINCT module FROM v1_collections ORDER BY module"
        assert src.execute(modules).fetchall() == exported.execute(modules).fetchall() == [(t,) for t in sorted(TOOLS)]
        coverage = "SELECT collection_id,device_key,dimension,status FROM v1_coverage ORDER BY 1,2,3"
        actual = exported.execute(coverage).fetchall()
        assert actual and actual == src.execute(coverage).fetchall()
        body_count, = src.execute("SELECT COUNT(*) FROM bodies").fetchone()
        assert 0 < body_count < src.execute("SELECT COUNT(*) FROM private_outputs").fetchone()[0]
        assert exported.execute("SELECT COUNT(*) FROM bodies").fetchone() == (0,)
        assert exported.execute("SELECT COUNT(*) FROM private_outputs").fetchone() == (0,)
        observation, digest = src.execute("""SELECT observation_id,digest FROM private_outputs
            WHERE command='running-config' ORDER BY observation_id LIMIT 1""").fetchone()
    raw = work / "running-config.txt"
    doc = run("netops", ["export", "--evidence", observation, "-o", str(raw)])
    check_export_receipt(doc, raw, "observation_text", observation)
    assert doc["result"]["sha256"] == digest
    other = work / "other.txt"
    run("netops", ["export", "--environment", "other", "--evidence", observation, "-o", str(other)], (2,))
    assert not other.exists() and not (work / ".gatework/environments/other").exists()
    print("public SQLite coverage, private raw evidence and environment isolation passed", flush=True)


def operation(tool, args, code, output):
    doc = json.loads(output)
    details = tool, args, code, output[:600]
    commands = args[:2] if args[0] in ("cache", "snapshot", "history") else args[:1]
    if tool == "wireless" and args[0]=="health" and "--collect" in args:
        commands = ["health","collect"]
    expected = args[1] if args[0] == "evidence" else ".".join([tool, *commands])
    if args[:2] == ["history", "index"] and "--dry-run" in args:
        expected = "netops.history.index.preview"
    assert doc["schema"] == "gatework.operation.v2" and doc["operation"] == expected, details
    # Evidence is the provider envelope verbatim. It has no CLI render clock.
    assert doc["request_id"] and "result" in doc and "evidence" in doc, details
    if args[0] != "evidence":
        assert doc["generated"], details
    assert type(doc["result_version"]) is int and doc["result_version"] > 0, details
    assert isinstance(doc["issues"], list) and isinstance(doc["next_actions"], list), details
    statuses = {0: ("ok",), 1: ("partial", "failed", "denied"), 2: ("invalid",), 130: ("interrupted",)}
    assert doc["status"] in statuses[code], details
    if code:
        if args[0] == "evidence":
            assert any(issue["code"] for issue in doc["issues"]), details
        else:
            assert any(issue["code"] and issue["exit_code"] == code for issue in doc["issues"]), details
    return doc


def check_fabric_batch(work, doc):
    # A verified archive head from NetOps and Baseline must remain usable
    # by Fabric, including the two supplementary probes on the same session.
    result = doc["result"]
    device, = result["devices"]
    receipt, = result["receipts"]
    assert result["collection_id"] and result["failed"] == 0
    assert device["commands"] == device["succeeded"] and device["commands"] >= 7
    assert receipt["batch_stored"] and receipt["identity"] == "matched"
    commands = {c["command"] for d in receipt["dimensions"] for c in d["commands"]}
    assert {"show running-config", "show bgp ipv4 unicast summary vrf all",
            "show ip route summary vrf all"} <= commands
    root = work / DATA / "collections/fabric"
    batch = Path(result["path"])
    assert batch.parent.resolve() == (root / "batches").resolve()
    assert (root / "latest").samefile(batch) and (batch / "collection.json").is_file()


def check_wireless_health(doc, *, reused=False):
    # Optional roaming history does not fail an ordinary offline query.
    # Reused samples cannot witness a simultaneous fleet-wide MAC check.
    assert doc["status"] == ("partial" if reused else "ok")
    if reused:
        assert any(issue["code"] == "insufficient_evidence" for issue in doc["issues"])
    controller, = doc["result"]["controllers"]
    assessment = controller["assessment"]
    skipped = {r["rule"]: r for r in assessment["rules"] if r["state"] != "ran"}
    missing = {"wireless.pingpong": ["roaming_history"]}
    if reused:
        missing["wireless.duplicate_mac"] = ["fleet_clients"]
    assert skipped.keys() == missing.keys(), skipped
    for name, expected in missing.items():
        rule = skipped[name]
        assert rule["state"] == "skipped" and rule["reason"] == "insufficient_evidence"
        assert rule["missing"] == expected, rule
    assert any(row["rule"] == "wireless.ap_not_running" for row in assessment["findings"])


def check(binary_dir, work, netops_bin):
    binaries = {tool: executable(tool, binary_dir) for tool in TOOLS}
    if netops_bin:
        binaries["netops"] = netops_bin.resolve()
    env = {"HOME": str(work), "PATH": os.environ["PATH"], "TERM": "dumb", "EXPECT_RECORD": "off",
           "NC_DEVICE_USERNAME": "fixture", "NC_DEVICE_PASSWORD": "fixture",
           "NETOPS_DEVICE_USERNAME": "fixture", "NETOPS_DEVICE_PASSWORD": "fixture"}
    settings = initialize(work)
    peer = work / "collection-peer"
    subprocess.run(["go", "build", "-o", peer, "./testdata/collection-peer"],
                   cwd=WORKSPACE / "netops-cli", check=True)

    def run(tool, args, codes=(0,), machine=True, home=None):
        cli = [binaries[tool], *args]
        if machine:
            cli += ["--json"]
        p = subprocess.run(cli, cwd=home or work, env=(dict(env, HOME=str(home)) if home else env),
                           text=True, capture_output=True, timeout=45)
        if p.returncode not in codes:
            raise AssertionError((tool, args, p.returncode, p.stderr[-600:], p.stdout[:4000]))
        if machine:
            return operation(tool, args, p.returncode, p.stdout)
        return p

    for tool in TOOLS:
        directory = work / tool
        directory.mkdir()
        fixtures = str(CONSUMERS / "wireless/vendors/h3c/testdata") if tool == "wireless" else ""
        server = subprocess.Popen([peer, directory, fixtures], stdout=subprocess.PIPE, text=True)
        try:
            port = int(server.stdout.readline())
            devices = [{"id": name, "name": name, "mgmt": ip,
                        "platform": "h3c_wireless" if tool == "wireless" else "cisco_nxos"}
                       for name, ip in (("AC-1" if tool == "wireless" else "SIM-LEAF", "127.0.0.1"), ("OTHER-LEAF", "127.0.0.2"))]
            configure(settings, devices, port, directory / "known_hosts")
            selection = ["--select", "127.0.0.1"]
            before = directory / "connections"
            assert run(tool, ["collect", "--online"], (2,), False).returncode == 2
            invalid = run(tool, ["collect", "--online"], (2,))
            assert invalid["result"] is None and invalid["issues"][0]["code"] == "invalid_arguments"
            assert not before.exists()
            acquired = run(tool, ["collect", *selection], codes=(1,) if tool == "swtele" else (0,))
            if tool == "fabric":
                check_fabric_batch(work, acquired)
            if tool == "swtele":
                receipt, = acquired["result"]["collect"]["receipts"]
                assert receipt["failure"] == "incomplete" and receipt["stored"]
                assert "partial" in {row["status"] for row in receipt["dimensions"]}
            assert before.read_text().splitlines() == ["1"]
            query = {"netops": ["cache", "status"], "baseline": ["check", "--topic", "snmp"],
                     "fabric": ["status"], "wireless": ["health"], "swtele": ["health"]}[tool]
            query_codes = (1,) if tool == "swtele" else (0,)
            observed = run(tool, [*query, *selection], query_codes)
            if tool == "wireless":
                check_wireless_health(observed)
                entry, = observed["evidence"]["controllers"]
                receipt = entry["receipt"]
                assert receipt["source"] == "stored" and receipt["stored"]
                assert receipt["dimensions"] and all(d["status"] == "complete" for d in receipt["dimensions"])
            if tool == "swtele":
                assert observed["evidence"]["assessment"]["missing_dimensions"]
            run(tool, ["cache", "status", *selection])
            assert before.read_text().splitlines() == ["1"]
            server.terminate()
            server.wait(timeout=3)
            if tool in ("fabric", "swtele"):
                run(tool, [*query, "--offline", *selection], query_codes)
            else:
                reuse = ["collect"] if tool == "netops" else [*query, "--collect"]
                reused = run(tool, [*reuse, "--max-age", "10m", *selection], (1,) if tool == "wireless" else query_codes)
                if tool == "wireless":
                    check_wireless_health(reused, reused=True)
            assert before.read_text().splitlines() == ["1"]
            print(tool, "loopback collection and stored query passed", flush=True)
        finally:
            if server.poll() is None:
                server.terminate()
                server.wait(timeout=3)

    source = work / DATA / "collections/netops/latest"
    assert (source / "backup/SIM-LEAF-127.0.0.1.txt").is_file()
    selection = ["--select", "127.0.0.1"]
    imported = run("fabric", ["cache", "import", str(source), *selection])["result"]
    snapshot = imported["snapshot"]
    assert imported["kind"] == "configuration" and len(snapshot) == 64
    assert snapshot in run("baseline", ["snapshot", "list"])["result"]
    shown = run("baseline", ["snapshot", "show", snapshot])["result"]
    member, = shown["members"]
    assert member["status"] == "available" and member["integrity"] == "verified"
    workbook = work / "snmp.xlsx"
    report = run("baseline", ["check", "--snapshot", snapshot, "--topic", "snmp", "--export", str(workbook)])
    assert report["result"]["source"]["available"] == 1
    original, = report["result"]["evidence"]["records"]
    assert member["device"]["mgmt"] == original["host"] and member["observed_at"] == original["observed_at"]
    with zipfile.ZipFile(workbook) as xlsx:
        tables = [n for n in xlsx.namelist() if n.startswith("xl/tables/") and n.endswith(".xml")]
        sheets = [n for n in xlsx.namelist() if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")]
        populated = [n for n in sheets if b'<row r="2"' in xlsx.read(n)]
        assert len(sheets) == 4 and len(tables) == len(populated) and tables
        assert all(b"autoFilter" in xlsx.read(n) for n in tables)
    damaged = work / "damaged-backup"
    shutil.copytree((source / "backup").resolve(), damaged)
    config = next(damaged.glob("*.txt"))
    raw = config.read_bytes()
    config.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
    manifest = run("fabric", ["cache", "import", str(damaged), *selection], (1,))["result"]
    invalid, = manifest["members"]
    assert invalid["status"] == "invalid" and invalid["reason"] == "integrity_mismatch"
    assert manifest["snapshot"] != snapshot
    for command in (["cache", "status", "--collection"], ["check", "--topic", "snmp"]):
        result = run("baseline", [*command, "--snapshot", manifest["snapshot"]], (1,))["result"]
        evidence = result.get("evidence", result)
        assert evidence["counts"]["invalid"] == 1 and evidence["records"][0]["reason"] == "integrity_mismatch"
    result = run("baseline", ["snapshot", "show", snapshot])["result"]
    assert result["members"] == shown["members"]
    print("netops → fabric cache import → baseline snapshot, integrity and Excel filters passed", flush=True)

    for provider in TOOLS[1:]:
        current = run("netops", ["evidence", provider + ".current"], (0, 1))
        assert current["result"]["rows"] and all(
            row["attempt_id"] and row["dimension"] for row in current["result"]["rows"]
        ), (provider, current)
    versions = run("netops", ["history", "versions", "--select", "127.0.0.1"])["result"]
    with open_evidence(work / DATA / "environment.sqlite") as db:
        indexed = {row[0] for row in db.execute("SELECT module FROM private_config_samples_v3 JOIN collections USING(collection_id)")}
        assert {"netops", "baseline", "fabric", "wireless"} <= indexed, indexed
    assert versions["config_versions"] == 3 and versions["versions"], versions
    assert all(v["raw_digest"] and v["normalized_digest"] and "raw" not in v for v in versions["versions"])
    assert run("netops", ["history", "versions", "--select", "127.0.0.2"])["result"]["versions"] == []
    before = run("netops", ["history", "verify"])["result"]["summary"]
    assert before["capacity"]["visible_config_versions"] == len(versions["versions"])
    assert before["capacity"]["used_page_bytes"] > 0
    run("netops", ["history", "compact"], (2,))
    run("netops", ["history", "index"], (2,))
    copy = work / "before-rehearsal.sqlite"
    rehearsed = run("netops", ["history", "rehearse", "--backup", str(copy)])["result"]
    assert copy.is_file() and rehearsed["summary"]["digest"] == before["digest"]
    assert run("netops", ["history", "prune", "--dry-run"])["result"]["summary"] == before
    run("netops", ["history", "prune", "--apply"], (2,))
    print("per-dimension evidence and private copy rehearsal passed", flush=True)
    # Simulate a pre-index private environment entirely on an exported copy.
    legacy = work / "pre-index"
    conf = initialize(legacy)
    (conf / "environment.yml").write_text("inventory: inventory.yml\n")
    (conf / "inventory.yml").write_text("devices: []\n")
    old = legacy / DATA / "environment.sqlite"
    old.parent.mkdir(mode=0o700, exist_ok=True)
    shutil.copy(copy, old)
    with closing(sqlite3.connect(old)) as db:
        db.execute("DROP TABLE private_config_pending_v3")
        db.execute("ALTER TABLE private_config_samples_v3 RENAME TO private_config_samples_v1")
        db.execute("DROP TABLE private_config_cutoff_v2")
        db.commit()
    backup = work / "before-index.sqlite"
    run("netops", ["history", "index", "--backup", str(backup)], (2,), home=legacy)
    assert not backup.exists()
    preview = run("netops", ["history", "index", "--dry-run"], home=legacy)["result"]
    assert preview["target_version"] == 3
    result = run("netops", ["history", "index", "--apply", "--digest", preview["digest"],
                            "--writers-stopped", "--backup", str(backup)], home=legacy)["result"]
    assert result["index_version"] == 3
    with open_evidence(backup) as db:
        assert not db.execute("SELECT 1 FROM sqlite_schema WHERE name='private_config_samples_v3'").fetchall()
        assert db.execute("SELECT count(version_id) FROM private_config_samples_v1").fetchone()[0]>0
    with open_evidence(old) as db:
        assert not db.execute("SELECT 1 FROM sqlite_schema WHERE name='private_config_samples_v1'").fetchall()
    for phase in ("index", "compact"):
        if phase == "compact":
            run("netops", ["history", "compact", "--backup", str(work / "compact.sqlite"), "--writers-stopped"], home=legacy)
        assert run("netops", ["history", "versions", "--select", "127.0.0.1"], home=legacy)["result"] == versions, phase
        run("netops", ["history", "verify"], home=legacy)
    print("legacy private backup, version backfill and offline compaction passed", flush=True)
    check_exports(run, work)
    check_selection(run, work, peer)

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(8)
        configure(settings, devices, listener.getsockname()[1], directory / "known_hosts")
        for options in ([], ["--json"]):
            args = ["collect", "--select", "127.0.0.1", *options]
            process = subprocess.Popen([binaries["netops"], *args], cwd=work, env=env,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                with listener.accept()[0]:
                    process.send_signal(signal.SIGINT)
                    out, err = process.communicate(timeout=8)
                assert process.returncode == 130
                if options:
                    operation("netops", args, process.returncode, out)
                else:
                    assert not out and err.count("已取消") == 1
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
    print("text and JSON interrupts returned 130 with a single summary", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("collection checks require assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, help="use binaries from a single directory")
    parser.add_argument("--netops-bin", type=Path, help="override the netops binary")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="gatework-collection-test-") as tmp:
        check(args.bin_dir, Path(tmp), args.netops_bin)
