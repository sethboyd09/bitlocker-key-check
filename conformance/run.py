"""Run BitLockerKeyCheck.ps1 against every conformance case.

Written by Claude (Anthropic). Usage: python -I conformance/run.py [powershell|pwsh]
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CASES = ROOT / "conformance" / "cases"
SCRIPT = ROOT / "BitLockerKeyCheck.ps1"
SECRETS = ("123456-234567-345678-456789-567890-678901-789012-890123",
           "111111-222222-333333-444444-555555-666666-777777-888888")


def run(shell: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run([shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                           "-File", str(SCRIPT), *args], capture_output=True, text=True, timeout=120,
                          stdin=subprocess.DEVNULL)


def vol_match(f: dict[str, Any], want: str | None) -> bool:
    return want is None or (f.get("volume") or "").rstrip(":").upper() == want.rstrip(":").upper()


def check(d: Path, shell: str) -> list[str]:
    exp: dict[str, Any] = json.loads((d / "expect.json").read_text())
    snap = d / "snapshot.json"
    errs: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        keyfile = Path(tmp) / "keys.txt"
        if exp.get("precreate"):
            keyfile.write_text("already here")
        extra = ["-SaveKeysTo", str(keyfile)] if exp.get("savefile") else []
        outs = {}
        for mode in ("json", "text"):
            if mode == "text" and keyfile.exists() and not exp.get("precreate"):
                keyfile.unlink()
            p = run(shell, ["-Snapshot", str(snap), *extra, *(["-Json"] if mode == "json" else [])])
            outs[mode] = p
            if p.returncode != exp["exit"]:
                errs.append(f"{mode}: exit {p.returncode} != {exp['exit']}; stderr: {p.stderr.strip()[-300:]}")
            for s in SECRETS:
                if s in p.stdout or s in p.stderr:
                    errs.append(f"{mode}: output leaks a recovery password")
            if mode == "json" and exp.get("file_contains"):
                body = keyfile.read_text(encoding="utf-8-sig") if keyfile.exists() else ""
                for t in exp["file_contains"]:
                    if t not in body:
                        errs.append(f"key file lacks {t[:12]!r}")
        if exp.get("precreate") and keyfile.read_text() != "already here":
            errs.append("existing key file was overwritten")
    if exp["exit"] == 3:
        return errs
    try:
        rep = json.loads(outs["json"].stdout)
    except json.JSONDecodeError as e:
        return errs + [f"json output not JSON: {e}: {outs['json'].stdout[:200]!r}"]
    fs: list[dict[str, Any]] = rep.get("findings", [])
    for code, v in exp.get("required", []):
        if not any(f["code"] == code and vol_match(f, v) for f in fs):
            errs.append(f"missing {code} on {v}; got {[(f['code'], f.get('volume')) for f in fs]}")
    for code, v in exp.get("forbidden", []):
        if any(f["code"] == code and vol_match(f, v) for f in fs):
            errs.append(f"forbidden {code} on {v} present")
    for code, text in exp.get("contains", {}).items():
        msgs = [f["message"] for f in fs if f["code"] == code]
        if not any(text in m for m in msgs):
            errs.append(f"{code}: no message contains {text!r}: {msgs}")
    if "verdict" in exp and rep.get("verdict") != exp["verdict"]:
        errs.append(f"verdict {rep.get('verdict')!r} != {exp['verdict']!r}")
    for f in fs:
        if f.get("severity") not in ("error", "warning", "info") or not f.get("message"):
            errs.append(f"bad finding {f}")
    return errs


def main() -> int:
    shell = sys.argv[1] if len(sys.argv) > 1 else "powershell"
    fails = 0
    dirs = sorted(p for p in CASES.iterdir() if (p / "expect.json").exists())
    for d in dirs:
        errs = check(d, shell)
        print(("FAIL " if errs else "pass ") + d.name)
        for e in errs:
            print("     " + e)
        fails += bool(errs)
    print(f"{len(dirs) - fails}/{len(dirs)} passed ({shell})")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
