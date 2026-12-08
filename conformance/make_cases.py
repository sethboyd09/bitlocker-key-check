"""Write BitLocker Key Check conformance cases (snapshots + expectations).

Written by Claude (Anthropic) independently of the implementation.
Run: python -I conformance/make_cases.py
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
CASES = HERE / "cases"

A = "{3F2A9C41-7B6E-4D2A-9E11-0C5B8A7D6E21}"
B = "{8C1D2E3F-4A5B-4C6D-8E7F-901A2B3C4D5E}"
T = "{11111111-2222-4333-8444-555555555555}"
VG_C = "{D4A60831-30F9-4955-B36A-D159470941C6}"
PW_A = "123456-234567-345678-456789-567890-678901-789012-890123"
PW_B = "111111-222222-333333-444444-555555-666666-777777-888888"


def base(**over: Any) -> dict[str, Any]:
    snap: dict[str, Any] = {
        "schema": 1,
        "collected": "2026-12-08T10:00:00Z",
        "is_admin": True,
        "computer": {"os": "Windows 11 Home 26200", "account_type": "microsoft",
                     "entra_joined": False, "domain_joined": False},
        "volumes": [vol("C:", "OperatingSystem", [prot("Tpm", T), prot("RecoveryPassword", A, PW_A)],
                        volume_guid=VG_C)],
        "events": [],
        "event_log_oldest": "2026-09-01T00:00:00Z",
        "event_log_readable": True,
    }
    snap.update(over)
    return snap


def vol(mount: str, vtype: str, protectors: list[dict[str, Any]], *, status: str = "FullyEncrypted",
        protection: str = "On", percent: int = 100, locked: bool = False, auto_unlock: bool = False,
        volume_guid: str | None = None) -> dict[str, Any]:
    return {"mount": mount, "volume_guid": volume_guid, "type": vtype, "status": status,
            "protection": protection, "percent": percent, "locked": locked,
            "auto_unlock": auto_unlock, "protectors": protectors}


def prot(ptype: str, pid: str, password: str | None = None) -> dict[str, Any]:
    p: dict[str, Any] = {"type": ptype, "id": pid}
    if password:
        p["password"] = password
    return p


def ev(eid: int, time: str, volume: str | None, protector: str | None) -> dict[str, Any]:
    return {"id": eid, "time": time, "volume": volume, "protector": protector}


CASE_LIST: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}


def case(name: str, snap: dict[str, Any], **expect: Any) -> None:
    CASE_LIST[name] = (snap, expect)


# expectation keys: exit, required [[code, volume]], forbidden [[code, volume|None=any]],
# contains {code: text}, verdict, args (extra), savefile (bool)

case("covered_msa", base(events=[ev(897, "2026-09-13T19:09:47Z", "C:", A.strip("{}").lower())]),
     exit=0, verdict="covered", required=[["KEY_SAVED", "C:"]],
     forbidden=[["KEY_NOT_CONFIRMED", None], ["NO_RECOVERY_KEY", None]],
     contains={"KEY_SAVED": "Microsoft account"})

case("no_recovery_key", base(volumes=[vol("C:", "OperatingSystem", [prot("Tpm", T)])]),
     exit=2, verdict="action", required=[["NO_RECOVERY_KEY", "C:"]],
     contains={"NO_RECOVERY_KEY": "manage-bde -protectors -add C: -RecoveryPassword"})

case("not_confirmed_local",
     base(computer={"os": "Windows 11 Home", "account_type": "local", "entra_joined": False, "domain_joined": False}),
     exit=1, verdict="check", required=[["KEY_NOT_CONFIRMED", "C:"], ["LOG_STARTS_LATE", None]],
     forbidden=[["KEY_SAVED", None]],
     contains={"KEY_NOT_CONFIRMED": "3F2A9C41", "LOG_STARTS_LATE": "2026-09-01"})

case("not_confirmed_msa", base(), exit=1, required=[["KEY_NOT_CONFIRMED", "C:"]],
     contains={"KEY_NOT_CONFIRMED": "account.microsoft.com/devices/recoverykey"})

case("save_failed", base(events=[ev(898, "2026-10-01T00:00:00Z", "C:", None)]),
     exit=2, verdict="action", required=[["KEY_SAVE_FAILED", "C:"]], forbidden=[["KEY_SAVED", None]])

case("failed_then_saved", base(events=[ev(898, "2026-10-01T00:00:00Z", "C:", None),
                                       ev(897, "2026-10-02T00:00:00Z", "C:", A)]),
     exit=0, required=[["KEY_SAVED", "C:"]], forbidden=[["KEY_SAVE_FAILED", None]])

case("saved_then_failed_counts_saved", base(events=[ev(897, "2026-10-01T00:00:00Z", "C:", A),
                                                    ev(898, "2026-10-05T00:00:00Z", "C:", None)]),
     exit=0, required=[["KEY_SAVED", "C:"]], forbidden=[["KEY_SAVE_FAILED", None]])

case("waiting_for_activation", base(volumes=[vol("C:", "OperatingSystem", [], protection="Off")]),
     exit=1, verdict="check", required=[["WAITING_FOR_ACTIVATION", "C:"]],
     forbidden=[["NO_RECOVERY_KEY", None], ["SUSPENDED", None]])

case("suspended_but_saved",
     base(volumes=[vol("C:", "OperatingSystem", [prot("Tpm", T), prot("RecoveryPassword", A)], protection="Off")],
          events=[ev(897, "2026-09-13T00:00:00Z", "C:", A)]),
     exit=1, required=[["SUSPENDED", "C:"], ["KEY_SAVED", "C:"]], forbidden=[["WAITING_FOR_ACTIVATION", None]])

case("data_drive_depends_on_os",
     base(volumes=[vol("C:", "OperatingSystem", [prot("Tpm", T), prot("RecoveryPassword", A)]),
                   vol("D:", "FixedData", [prot("ExternalKey", "{AAAAAAAA-0000-4000-8000-000000000001}"),
                                           prot("RecoveryPassword", B)], auto_unlock=True)],
          events=[ev(897, "2026-09-13T00:00:00Z", "C:", A)]),
     exit=1, required=[["DATA_DRIVE_DEPENDS_ON_OS", "D:"], ["KEY_NOT_CONFIRMED", "D:"], ["KEY_SAVED", "C:"]],
     contains={"KEY_NOT_CONFIRMED": "8C1D2E3F"})

case("auto_encrypted_data_drive_saved",
     base(volumes=[vol("C:", "OperatingSystem", [prot("Tpm", T), prot("RecoveryPassword", A)]),
                   vol("D:", "FixedData", [prot("RecoveryPassword", B)], auto_unlock=True)],
          events=[ev(897, "2026-09-13T00:00:00Z", "C:", A), ev(4146, "2026-09-13T19:09:44Z", "D:", None),
                  ev(897, "2026-09-13T19:09:47Z", "D:", B.lower())]),
     exit=0, required=[["AUTO_ENCRYPTED", "D:"], ["KEY_SAVED", "D:"]],
     forbidden=[["DATA_DRIVE_DEPENDS_ON_OS", None]])

case("windows_says_not_backed_up", base(events=[ev(869, "2026-11-01T00:00:00Z", None, None)]),
     exit=2, required=[["WINDOWS_SAYS_NOT_BACKED_UP", "C:"]])

case("event_869_older_than_save", base(events=[ev(869, "2026-09-01T00:00:00Z", None, None),
                                               ev(897, "2026-09-02T00:00:00Z", "C:", A)]),
     exit=0, forbidden=[["WINDOWS_SAYS_NOT_BACKED_UP", None]])

case("not_admin",
     base(is_admin=False, volumes=[vol("C:", "OperatingSystem", [], status="Unknown", protection="On")]),
     exit=1, verdict="check", required=[["NOT_ADMIN", None]],
     forbidden=[["NO_RECOVERY_KEY", None], ["KEY_NOT_CONFIRMED", None], ["KEY_SAVED", None],
                ["WAITING_FOR_ACTIVATION", None]],
     contains={"NOT_ADMIN": "administrator"})

case("nothing_encrypted",
     base(volumes=[vol("C:", "OperatingSystem", [], status="FullyDecrypted", protection="Off", percent=0)]),
     exit=0, verdict="covered", required=[["NOT_ENCRYPTED", "C:"]],
     forbidden=[["WAITING_FOR_ACTIVATION", None], ["NO_RECOVERY_KEY", None]])

case("encrypting", base(volumes=[vol("C:", "OperatingSystem", [prot("Tpm", T), prot("RecoveryPassword", A)],
                                     status="EncryptionInProgress", percent=45)],
                        events=[ev(897, "2026-09-13T00:00:00Z", "C:", A)]),
     exit=0, required=[["ENCRYPTING", "C:"]], contains={"ENCRYPTING": "45"})

case("entra_saved",
     base(computer={"os": "Windows 11 Pro", "account_type": "entra", "entra_joined": True, "domain_joined": False},
          events=[ev(845, "2026-09-13T00:00:00Z", "C:", A)]),
     exit=0, required=[["KEY_SAVED", "C:"]], contains={"KEY_SAVED": "work or school"})

case("ad_saved_by_volume_guid",
     base(computer={"os": "Windows 11 Pro", "account_type": "domain", "entra_joined": False, "domain_joined": True},
          events=[ev(784, "2026-09-13T00:00:00Z", VG_C.lower(), A)]),
     exit=0, required=[["KEY_SAVED", "C:"]], contains={"KEY_SAVED": "Active Directory"})

case("ad_saved_513_volume_guid_only",
     base(computer={"os": "Windows 11 Pro", "account_type": "domain", "entra_joined": False, "domain_joined": True},
          events=[ev(513, "2026-09-13T00:00:00Z", VG_C.strip("{}"), A.strip("{}"))]),
     exit=0, required=[["KEY_SAVED", "C:"]])

case("event_log_unreadable", base(event_log_readable=False, events=[], event_log_oldest=None),
     exit=1, required=[["EVENT_LOG_UNREADABLE", None], ["KEY_NOT_CONFIRMED", "C:"]],
     forbidden=[["LOG_STARTS_LATE", None]])

case("locked_removable",
     base(volumes=[vol("C:", "OperatingSystem", [prot("Tpm", T), prot("RecoveryPassword", A)]),
                   vol("E:", "Removable", [], status="Unknown", protection="Unknown", locked=True)],
          events=[ev(897, "2026-09-13T00:00:00Z", "C:", A)]),
     exit=1, required=[["LOCKED", "E:"]], forbidden=[["NO_RECOVERY_KEY", "E:"]])

case("save_keys_to_file",
     base(volumes=[vol("C:", "OperatingSystem", [prot("Tpm", T), prot("RecoveryPassword", A, PW_A)]),
                   vol("D:", "FixedData", [prot("RecoveryPassword", B, PW_B)])],
          events=[ev(897, "2026-09-13T00:00:00Z", "C:", A), ev(897, "2026-09-13T00:00:00Z", "D:", B)]),
     exit=1, savefile=True, required=[["KEYS_SAVED_TO_FILE", None], ["KEY_COPY_ON_SAME_DRIVE", None]], file_contains=[PW_A, PW_B, "3F2A9C41", "C:", "D:"])

case("save_keys_not_admin",
     base(is_admin=False, volumes=[vol("C:", "OperatingSystem", [], status="Unknown")]),
     exit=3, savefile=True)

case("save_keys_existing_file", base(), exit=3, savefile=True, precreate=True)


def main() -> int:
    if CASES.exists():
        shutil.rmtree(CASES)
    CASES.mkdir()
    for name, (snap, expect) in CASE_LIST.items():
        d = CASES / name
        d.mkdir()
        (d / "snapshot.json").write_text(json.dumps(snap, indent=2))
        (d / "expect.json").write_text(json.dumps(expect, indent=2))
    # malformed inputs
    for name, body in {"bad_snapshot_json": "{not json", "bad_snapshot_schema": json.dumps({"schema": 99})}.items():
        d = CASES / name
        d.mkdir()
        (d / "snapshot.json").write_text(body)
        (d / "expect.json").write_text(json.dumps({"exit": 3}))
    d = CASES / "missing_snapshot"
    d.mkdir()
    (d / "expect.json").write_text(json.dumps({"exit": 3}))
    print(len(list(CASES.iterdir())), "cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
