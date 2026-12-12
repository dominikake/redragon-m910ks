#!/usr/bin/env python3
"""Read-only backup/viewer for the M910-KS general config block.

Backs up the 520-byte config replies for profiles 1/2/3 and decodes the
146-byte general block inside them (DPI levels, report rate, LED mode table).

SAFETY: this tool never writes. The only SET_FEATURE it sends is on the CMD
report (0x05) with read commands 0x11/0x21/0x31; the reply comes back on
GET_FEATURE 0x08. `tools/safety.py` enforces the read-only policy, and
`--self-check` re-asserts it. Matrix (0x12/0x22/0x32) and macro (0x30) are
write-only: this tool cannot read them, and the manifest says so explicitly.

Usage:
    python3 tools/config_backup.py backup [--root DIR] [--retries 3]
    python3 tools/config_backup.py show [BACKUP_DIR]
    python3 tools/config_backup.py list [--root DIR]
    python3 tools/config_backup.py diff BACKUP_A BACKUP_B
    python3 tools/config_backup.py self-check

The backup directory contains one timestamped subdirectory per run:
manifest.json, profile_11.bin / profile_21.bin / profile_31.bin (when read),
and profile_XX.txt (decoded human-readable report).
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import safety  # noqa: E402
from decode_general_block import decode_general, format_report  # noqa: E402
from sinowealth import (  # noqa: E402
    REPORT_ID_CMD,
    REPORT_ID_CONFIG,
    REPORT_SIZE_CONFIG,
    SinoWealthDevice,
    enumerate_vendor_nodes,
)

PROFILE_CMDS = (0x11, 0x21, 0x31)
TRANSPORTS = (
    ("wired", "258A", "002E"),
    ("dongle", "258A", "002F"),
)

COVERAGE_WARNING = (
    "COVERAGE: this backup contains the general block only (DPI levels, "
    "report rate, LED mode table). The key matrix (0x12/0x22/0x32) and "
    "macro (0x30) are WRITE-ONLY: the device has no read command for them, "
    "so they are NOT backed up. This is not a full restore point."
)


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def default_backup_root() -> Path:
    return repo_root() / "backups"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def errno_names(errnos: list[int]) -> list[str]:
    out = []
    for e in sorted({e for e in errnos if e}):
        out.append(errno.errorcode.get(e, str(e)))
    return out


def read_profile(dev: SinoWealthDevice, cmd: int, retries: int = 3,
                 settle: float = 0.25) -> tuple[bytes | None, list[int], str]:
    """Read one config profile. Returns (reply|None, errnos, status).

    The command goes out on report 0x05; the 520-byte reply comes back on
    report 0x08. Asking 0x05 for 520 bytes stalls the transfer (EPIPE), so
    the reply must be read from 0x08. Never uses allow_write.
    """
    safety.guard_command(cmd)  # read-only by construction
    errnos: list[int] = []
    last = "no-reply"
    for _ in range(retries):
        try:
            dev.set_feature_report(
                REPORT_ID_CMD,
                bytes([REPORT_ID_CMD, cmd]) + b"\x00" * 6,
            )
            time.sleep(settle)
            reply = dev.get_feature_report(REPORT_ID_CONFIG, REPORT_SIZE_CONFIG)
        except OSError as exc:
            errnos.append(exc.errno)
            last = "no-reply"
            time.sleep(0.4)
            continue

        if len(reply) >= 2 and reply[0] == REPORT_ID_CONFIG and reply[1] == cmd:
            return reply, errnos, "ok"
        if len(reply) >= 2 and reply[1] == cmd:
            errnos.append(errno.EPROTO)
            last = "short-reply" if len(reply) < REPORT_SIZE_CONFIG else "unexpected-reply"
        else:
            errnos.append(errno.EPROTO)
            last = "unexpected-reply"
        time.sleep(0.4)
    return None, errnos, last


def attempt_record(transport: str, node: str | None, status: str,
                   errnos: list[int] | None = None,
                   reply: bytes | None = None,
                   detail: str = "") -> dict:
    rec = {
        "transport": transport,
        "node": node,
        "status": status,
        "length": len(reply) if reply else 0,
        "errnos": errno_names(errnos or []),
    }
    if detail:
        rec["detail"] = detail
    if reply and len(reply) <= 64:
        rec["hex"] = reply.hex(" ")
    return rec


def decode_or_none(reply: bytes) -> tuple[dict | None, str | None]:
    try:
        return decode_general(reply), None
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)


def collect(args: argparse.Namespace) -> tuple[dict, str | None, str | None]:
    profiles = {
        f"0x{cmd:02x}": {"status": "missing", "selected": None, "attempts": []}
        for cmd in PROFILE_CMDS
    }
    firmware: str | None = None
    firmware_note: str | None = None

    for transport, vid, pid in TRANSPORTS:
        nodes = [node for _, node in enumerate_vendor_nodes(vid, pid)]
        if not nodes:
            for cmd in PROFILE_CMDS:
                profiles[f"0x{cmd:02x}"]["attempts"].append(
                    attempt_record(
                        transport, None, "no-vendor-node",
                        detail=f"no vendor hidraw node for {vid}:{pid}",
                    )
                )
            continue

        node = nodes[-1]
        if firmware is None:
            try:
                with SinoWealthDevice(node) as dev:
                    firmware = dev.firmware_version()
            except Exception as exc:  # noqa: BLE001
                firmware_note = f"{transport}: {exc}"

        # The wired product is the better testbed; the dongle is known to
        # answer 0x21 but stall 0x11/0x31 (docs/GUI-ANALYSIS.md). Only try
        # the stalled commands on the dongle with an explicit flag.
        cmds = PROFILE_CMDS if transport == "wired" else ((0x21,) if not args.all_on_dongle else PROFILE_CMDS)
        if transport == "dongle" and not args.all_on_dongle:
            for cmd in (0x11, 0x31):
                profiles[f"0x{cmd:02x}"]["attempts"].append(
                    attempt_record(
                        transport, node, "not-tried-known-stall",
                        detail="dongle stalls 0x11/0x31; use the wired node "
                               "or pass --all-on-dongle",
                    )
                )

        for cmd in cmds:
            key = f"0x{cmd:02x}"
            try:
                with SinoWealthDevice(node) as dev:
                    reply, errnos, status = read_profile(
                        dev, cmd, retries=args.retries
                    )
            except Exception as exc:  # noqa: BLE001
                profiles[key]["attempts"].append(
                    attempt_record(transport, node, "open-failed",
                                   detail=str(exc))
                )
                continue

            rec = attempt_record(transport, node, status, errnos, reply)
            profiles[key]["attempts"].append(rec)

            if reply is None:
                continue

            rec["_reply"] = reply
            decoded, decode_err = decode_or_none(reply)
            blob_name = f"profile_{cmd:02x}.bin"
            # The caller saves blobs after collect() knows the destination;
            # stash the reply/decoded on the attempt for now.
            rec["blob"] = blob_name
            rec["decoded"] = decoded
            rec["decode_error"] = decode_err

            selected = profiles[key]["selected"]
            if selected is None:
                profiles[key]["selected"] = rec
                profiles[key]["status"] = "ok" if decoded else "ok-unparsable"
            else:
                old = selected.get("_reply")
                if old == reply:
                    rec["note"] = "identical to selected"
                else:
                    rec["note"] = "differs from selected"
                    alt_name = f"profile_{cmd:02x}.{transport}.bin"
                    rec["blob"] = alt_name
                    profiles[key]["alternate"] = rec
                # Do not keep the reply bytes in the manifest; they are
                # large and already on disk in the selected blob.

    return profiles, firmware, firmware_note


def save_backup(root: Path, profiles: dict, firmware: str | None,
                firmware_note: str | None) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = root / stamp
    out.mkdir(parents=True, exist_ok=False)

    for key, profile in profiles.items():
        sel = profile.get("selected")
        if not sel:
            continue
        blob = sel.get("_reply")
        if blob is None:
            continue
        path = out / sel["blob"]
        path.write_bytes(blob)
        sel["sha256"] = sha256(blob)
        sel["length"] = len(blob)
        sel.pop("_reply", None)
        if sel.get("decoded") is not None:
            report = format_report(sel["decoded"])
            (out / f"profile_{int(key, 16):02x}.txt").write_text(report + "\n")
            sel["report"] = f"profile_{int(key, 16):02x}.txt"
        else:
            sel["report"] = None
        alt = profile.get("alternate")
        if alt and alt.get("_reply") is not None:
            apath = out / alt["blob"]
            apath.write_bytes(alt["_reply"])
            alt["sha256"] = sha256(alt["_reply"])
            alt["length"] = len(alt["_reply"])
            alt.pop("_reply", None)

    missing = [k for k, p in profiles.items() if p.get("selected") is None]
    unparsable = [
        k for k, p in profiles.items()
        if p.get("selected") and p["selected"].get("decoded") is None
    ]
    complete = not missing and not unparsable

    manifest = {
        "tool": "config_backup.py",
        "created_utc": stamp,
        "host": platform.node(),
        "firmware": firmware,
        "firmware_note": firmware_note,
        "profiles": profiles,
        "complete": complete,
        "missing_profiles": missing,
        "unparsable_profiles": unparsable,
        "coverage": {
            "general_block": "read from the 520-byte 0x11/0x21/0x31 reply; "
                             "the 146-byte general block is decoded",
            "key_matrix": "NOT backed up: 0x12/0x22/0x32 are write-only; "
                          "the device has no read command for them",
            "macro": "NOT backed up: 0x30 is write-only; the device has no "
                     "read command for it",
            "complete_restore_point": False,
            "warning": COVERAGE_WARNING,
        },
    }
    (out / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    )
    return out


def cmd_backup(args: argparse.Namespace) -> int:
    root = args.root
    root.mkdir(parents=True, exist_ok=True)
    print("== reading Sinowealth config (read-only) ==")
    profiles, firmware, firmware_note = collect(args)
    out = save_backup(root, profiles, firmware, firmware_note)

    for key in (f"0x{c:02x}" for c in PROFILE_CMDS):
        p = profiles[key]
        sel = p.get("selected")
        if sel:
            print(f"  {key}: OK via {sel['transport']} "
                  f"({sel.get('length', 0)} bytes) -> {sel['blob']}")
        else:
            reasons = []
            for a in p["attempts"]:
                reason = a["status"]
                if a.get("detail"):
                    reason += f" ({a['detail']})"
                reasons.append(f"{a['transport']}/{a.get('node')}: {reason}")
            print(f"  {key}: NOT READ" + ("" if reasons else " (no attempt)"))
            for r in reasons:
                print(f"      {r}")

    print(f"\nbackup: {out}")
    if firmware:
        print(f"firmware: {firmware}")
    if firmware_note:
        print(f"firmware read note: {firmware_note}")
    print(COVERAGE_WARNING)
    print(f"complete: {'yes' if all(p.get('selected') and p['selected'].get('decoded') is not None for p in profiles.values()) else 'no'}")
    return 0 if any(p.get("selected") for p in profiles.values()) else 2


def _load_manifest(path: Path) -> dict:
    return json.loads((path / "manifest.json").read_text())


def _latest(root: Path) -> Path | None:
    dirs = [d for d in root.iterdir()
            if (d / "manifest.json").is_file()] if root.is_dir() else []
    return max(dirs, key=lambda d: d.name) if dirs else None


def cmd_show(args: argparse.Namespace) -> int:
    root = args.root or default_backup_root()
    if args.backup:
        b = Path(args.backup)
    else:
        b = _latest(root)
        if b is None:
            print(f"no backups under {root}", file=sys.stderr)
            return 1
    m = _load_manifest(b)
    print(f"backup: {b}")
    print(f"created: {m.get('created_utc')}  complete: {m.get('complete')}")
    if m.get("firmware"):
        print(f"firmware: {m['firmware']}")
    if m.get("firmware_note"):
        print(f"firmware note: {m['firmware_note']}")

    for key in (f"0x{c:02x}" for c in PROFILE_CMDS):
        p = m["profiles"].get(key, {})
        sel = p.get("selected")
        print(f"\n== profile {key} ==")
        if sel:
            print(f"via {sel['transport']} ({sel.get('node')}) "
                  f"-- {sel.get('length', 0)} bytes, sha256 {sel.get('sha256')}")
            report = b / sel["report"] if sel.get("report") else None
            if report and report.is_file():
                print(report.read_text(), end="")
            else:
                print("(decoded report file missing)")
            if p.get("alternate"):
                alt = p["alternate"]
                print(f"[alternate from {alt['transport']} differs: "
                      f"{alt.get('blob')}]")
        else:
            print("NOT BACKED UP")
            for a in p.get("attempts", []):
                detail = a.get("detail")
                print(f"  {a['transport']}/{a.get('node')}: "
                      f"{a['status']}" + (f" -- {detail}" if detail else ""))
        if p.get("decode_error"):
            print(f"  decode error: {p['decode_error']}")

    print("\n" + m["coverage"]["warning"])
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    root = args.root or default_backup_root()
    if not root.is_dir():
        print(f"no backups under {root}")
        return 0
    found = False
    for d in sorted(root.iterdir()):
        mf = d / "manifest.json"
        if not mf.is_file():
            continue
        found = True
        m = json.loads(mf.read_text())
        missing = ", ".join(m.get("missing_profiles") or []) or "none"
        print(f"{d.name}  complete={m.get('complete')}  "
              f"firmware={m.get('firmware') or '?'}  missing={missing}")
    if not found:
        print(f"no backups under {root}")
    return 0


def _diff_values(a, b, path: str, out: list[tuple[str, object, object]]) -> None:
    if type(a) is not type(b):
        out.append((path, a, b))
        return
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a:
                out.append((f"{path}.{k}", "<missing>", b[k]))
            elif k not in b:
                out.append((f"{path}.{k}", a[k], "<missing>"))
            else:
                _diff_values(a[k], b[k], f"{path}.{k}", out)
    elif isinstance(a, list):
        if len(a) != len(b):
            out.append((f"{path}.len", len(a), len(b)))
        for i, (x, y) in enumerate(zip(a, b)):
            _diff_values(x, y, f"{path}[{i}]", out)
    else:
        if a != b:
            out.append((path, a, b))


def _blob(b: Path, selected: dict) -> bytes | None:
    name = selected.get("blob")
    if not name:
        return None
    p = b / name
    return p.read_bytes() if p.is_file() else None


def cmd_diff(args: argparse.Namespace) -> int:
    a = _load_manifest(Path(args.a))
    b = _load_manifest(Path(args.b))
    print(f"A: {args.a}  ({a.get('created_utc')})")
    print(f"B: {args.b}  ({b.get('created_utc')})")
    any_diff = False
    for key in (f"0x{c:02x}" for c in PROFILE_CMDS):
        pa = a.get("profiles", {}).get(key, {})
        pb = b.get("profiles", {}).get(key, {})
        sa, sb = pa.get("selected"), pb.get("selected")
        print(f"\n== profile {key} ==")
        if sa is None or sb is None:
            if sa is None and sb is None:
                print("  not present on either side")
            else:
                print("  one side has no selected blob; not diffed")
                any_diff = True
            continue
        ba, bb = _blob(Path(args.a), sa), _blob(Path(args.b), sb)
        if ba is None or bb is None:
            print("  blob file missing; not diffed")
            any_diff = True
            continue
        if ba == bb:
            print("  blobs identical")
        else:
            any_diff = True
            diffs = [(i, x, y) for i, (x, y) in enumerate(zip(ba, bb))
                     if x != y]
            if len(ba) != len(bb):
                diffs.append(("len", len(ba), len(bb)))
            print(f"  blobs differ at {len(diffs)} offset(s)")
            for i, x, y in diffs[:40]:
                xs = f"0x{x:02x}" if isinstance(x, int) else str(x)
                ys = f"0x{y:02x}" if isinstance(y, int) else str(y)
                print(f"    offset {i:#06x}: {xs} -> {ys}")
            if len(diffs) > 40:
                print(f"    ... {len(diffs) - 40} more")
        da, db = sa.get("decoded"), sb.get("decoded")
        try:
            # Decode the actual blobs, so a tampered/edited blob shows up in
            # the decoded report too, not just as raw byte offsets.
            da, db = decode_general(ba), decode_general(bb)
        except Exception:  # noqa: BLE001
            pass
        if da is not None and db is not None:
            changes: list[tuple[str, object, object]] = []
            _diff_values(da, db, "general", changes)
            if changes:
                any_diff = True
                print(f"  decoded general block: {len(changes)} change(s)")
                for path, x, y in changes[:40]:
                    print(f"    {path}: {x!r} -> {y!r}")
                if len(changes) > 40:
                    print(f"    ... {len(changes) - 40} more")
    print("\nDIFFERENT" if any_diff else "\nIDENTICAL")
    return 0


def cmd_self_check(args: argparse.Namespace) -> int:
    ok = safety.selfcheck()
    for cmd in PROFILE_CMDS:
        safety.guard_command(cmd)  # must not raise
    for cmd in (0x12, 0x22, 0x32, 0x30, 0x92, 0x75):
        try:
            safety.guard_command(cmd)
        except safety.UnsafeCommand:
            pass
        else:
            print(f"FAIL  write/DFU {cmd:#04x} was allowed")
            ok = False
    print("config_backup: reads 0x11/0x21/0x31 allowed; "
          "writes/0x75 blocked")
    print("SELFTEST PASS" if ok else "SELFTEST FAIL")
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Read-only backup/viewer for the M910-KS general block.")
    sub = ap.add_subparsers(dest="command", required=True)

    b = sub.add_parser("backup", help="read profiles and write a timestamped backup")
    b.add_argument("--root", type=Path, default=default_backup_root())
    b.add_argument("--retries", type=int, default=3)
    b.add_argument("--all-on-dongle", action="store_true",
                   help="also try 0x11/0x31 on the dongle (known to stall)")
    b.set_defaults(func=cmd_backup)

    s = sub.add_parser("show", help="print a backup (default: latest)")
    s.add_argument("backup", nargs="?")
    s.add_argument("--root", type=Path, default=default_backup_root())
    s.set_defaults(func=cmd_show)

    l = sub.add_parser("list", help="list backups")
    l.add_argument("--root", type=Path, default=default_backup_root())
    l.set_defaults(func=cmd_list)

    d = sub.add_parser("diff", help="compare two backups")
    d.add_argument("a")
    d.add_argument("b")
    d.set_defaults(func=cmd_diff)

    sc = sub.add_parser("self-check", help="verify the read-only policy")
    sc.set_defaults(func=cmd_self_check)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())