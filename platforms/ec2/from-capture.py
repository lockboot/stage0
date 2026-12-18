#!/usr/bin/env python3
"""Write an EC2 platform replay file (PCR0-2 from reset) from a probe capture.

A capture is the serial console of one boot of the stage0 test payload, which prints the TCG event
log as `payload: EV n pcr type` / `EVD n alg digest` / `EVX n hexdata` lines (see README.md). The
log format and the events EC2 shares with GCE are handled by ../gcp/from-capture.py, loaded from
there; this file adds what EC2's firmware logs differently:

- `EV_EFI_PLATFORM_FIRMWARE_BLOB` in PCR0: a digest of firmware memory the log does not contain,
  so it is pinned.
- The NVMe boot option (`Boot####` "UEFI <model> <serial> <nsid>"): EC2's serial is the root EBS
  volume ID, so PCR1 differs per instance. The file derives that variable from the attestation's
  `boot_nvme` fields, and this script checks the derivation against the capture by filling in the
  identity the capture's own description names: it must give the logged bytes and digests.

usage: from-capture.py CAPTURE --name NAME --out FILE.replay.json
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import struct
from typing import Any

_gcp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gcp", "from-capture.py")
_spec = importlib.util.spec_from_file_location("gcp_from_capture", _gcp)
assert _spec and _spec.loader
gcp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gcp)

PLATFORM_PCRS = gcp.PLATFORM_PCRS
EV_EFI_PLATFORM_FIRMWARE_BLOB = 0x80000008
NVME_NODE = (3, 0x17)               # messaging device path, NVMe namespace
EBS_MODEL = "Amazon Elastic Block Store"  # the root volume's NVMe model (boot_nvme.model)
BANKS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha384": hashlib.sha384,
         "sha512": hashlib.sha512}


def device_path_nodes(dp: bytes) -> list[tuple[int, int]]:
    out, i = [], 0
    while i + 4 <= len(dp):
        t, s, ln = dp[i], dp[i + 1], struct.unpack_from("<H", dp, i + 2)[0]
        if (t, s) == (0x7F, 0xFF) or ln < 4:
            break
        out.append((t, s))
        i += ln
    return out


def nvme_boot_option(e: dict[str, Any]) -> dict[str, Any] | None:
    """The replay event for an NVMe Boot#### variable, derived from the attestation's boot_nvme,
    or None if this event is not one."""
    d = e["data"]
    nlen, dlen = struct.unpack_from("<QQ", d, 16)
    name = d[32:32 + 2 * nlen].decode("utf-16-le")
    var = d[32 + 2 * nlen:32 + 2 * nlen + dlen]
    if not re.fullmatch(r"Boot[0-9A-F]{4}", name):
        return None
    attr, fpl = struct.unpack_from("<IH", var, 0)
    desc, rest = gcp.utf16z(var[6:])
    if NVME_NODE not in device_path_nodes(rest[:fpl]):
        return None
    m = re.fullmatch(r"UEFI (.+) (\S+) (\d+)", desc)
    if not m:
        raise SystemExit(f"{name}: NVMe boot option with an unexpected description {desc!r}")
    model, serial, nsid = m[1], m[2], m[3]
    # boot_nvme is the root EBS volume's identity. Another NVMe device's boot option (local
    # instance store: "Amazon EC2 NVMe Instance Storage") has no source in the attestation, so
    # templating it from boot_nvme would be wrong: refuse (lockboot/vaportpm#16).
    if model != EBS_MODEL:
        raise SystemExit(f"{name}: NVMe boot option for {model!r}, not the root EBS volume "
                         f"({desc!r}): not reproducible from the attestation (lockboot/vaportpm#16)")
    head = var[:6].hex()
    tail = rest.hex()               # device path + optional data, fixed per instance type
    derive = {"concat": [
        {"hex": head},
        {"utf16le": "UEFI "},
        {"attested": "boot_nvme.model", "as": "utf16le"},
        {"utf16le": " "},
        {"attested": "boot_nvme.serial", "as": "utf16le"},
        {"utf16le": " "},
        {"attested": "boot_nvme.nsid", "as": "utf16le", "nul": True},
        {"hex": tail},
    ]}
    # The check: the template, filled with the identity this capture names, is the logged variable.
    filled = (bytes.fromhex(head) + f"UEFI {model} {serial} {nsid}\0".encode("utf-16-le")
              + bytes.fromhex(tail))
    if filled != var:
        raise SystemExit(f"{name}: the boot_nvme template does not rebuild the logged variable")
    for alg, want in e["dg"].items():
        if BANKS[alg](filled).hexdigest() != want:
            raise SystemExit(f"{name}: the boot_nvme template gives a different {alg} digest")
    dp = gcp.device_path(rest[:fpl])
    return {"pcr": e["pcr"], "by": "EC2 firmware", "type": "EV_EFI_VARIABLE_BOOT",
            "about": f"{name} \"UEFI <boot_nvme.model> <boot_nvme.serial> <boot_nvme.nsid>\" {dp}, "
                     f"attributes {attr:#x} (digest covers VariableData only). EC2's serial is the root "
                     f"EBS volume ID, so this differs per instance and is derived from the attestation's "
                     f"boot_nvme. The capture's was \"{desc}\".",
            "derive": derive}


def platform_event(e: dict[str, Any]) -> dict[str, Any]:
    if e["type"] == EV_EFI_PLATFORM_FIRMWARE_BLOB:
        base, length = struct.unpack("<QQ", e["data"])
        return {"pcr": e["pcr"], "by": "EC2 firmware", "type": "EV_EFI_PLATFORM_FIRMWARE_BLOB",
                "about": f"firmware memory at {base:#x}, {length} bytes: not in the log, pinned",
                "digests": dict(sorted(e["dg"].items()))}
    if e["type"] == gcp.EV_EFI_VARIABLE_BOOT:
        ev = nvme_boot_option(e)
        if ev is not None:
            return ev
    ev = gcp.platform_event(e)
    ev["by"] = "EC2 firmware"
    if e["type"] == gcp.EV_S_CRTM_VERSION:
        ev["about"] = f"firmware version string {ev['derive']['utf16le']!r}"
    return ev


def main() -> None:
    ap = argparse.ArgumentParser(description="Write an EC2 platform replay file from a probe capture")
    ap.add_argument("capture")
    ap.add_argument("--name", required=True, help="the file's name, e.g. 'ec2 c6i.large'")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    with open(a.capture, "rb") as f:
        evs, pcrs = gcp.parse(f.read().decode("latin1").replace("\r", ""))
    capture = a.capture.rsplit("/", 1)[-1]
    platform, routes = gcp.split(evs, capture)
    events = [platform_event(e) for e in platform]
    doc: dict[str, Any] = {
        "schema": "pcr-replay/v1",
        "name": a.name,
        "about": "EC2 (Nitro) firmware, from reset to the separators in PCR0-2 (written by "
                 f"from-capture.py from captures/{capture}). PCR0 carries a firmware-memory digest "
                 "that is pinned, not derived. PCR1's NVMe boot option names the root EBS volume, so "
                 "it is derived from the attestation's boot_nvme: without one, PCR1 is not reproduced.",
        "reset": list(PLATFORM_PCRS),
        "unextended": [p for p in range(24) if p not in PLATFORM_PCRS],
    }
    if routes:
        doc["route"] = routes
    doc["events"] = events
    with open(a.out, "w") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")
    print(f"{a.out}: {len(events)} events, {len(routes)} routes, "
          + ", ".join(f"PCR{p} sha256 {pcrs.get(('sha256', p), '?')[:8]}" for p in PLATFORM_PCRS))


if __name__ == "__main__":
    main()
