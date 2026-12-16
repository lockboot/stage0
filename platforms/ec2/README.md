# EC2 platform measurements

Golden PCR0-2 for EC2 (Nitro, NitroTPM): one platform replay file per instance configuration,
generated from a probe capture by `from-capture.py` (so it can be regenerated from the evidence)
and listed first in a chain:

```
pcr-replay.py platforms/ec2/ec2-c6i-large.replay.json stage0.replay.json \
    stage1.replay.json --check <stage1's attestation, carrying boot_nvme>
```

| File | PCR0 | PCR1 | Verified chains |
|---|---|---|---|
| `ec2-c6i-large.replay.json` | `737f767a` | per instance (root EBS volume) | full chain, 2026-12-15 (cloudtest `c8b418b52732`: both payload boots, PCR1 from the attestation's `boot_nvme`, on a different instance and volume than the probe's) |

The file re-derives every PCR0-2 event from its logged bytes except the firmware blob in PCR0,
which is pinned, and the NVMe boot option in PCR1, which is derived from the attestation's
`boot_nvme` (below). Not covered: other instance types (the NVMe device path, and possibly the
firmware blob, may differ; unprobed), and Graviton (below).

## Capture (`captures/`)

Raw serial console of one stage0 boot, kept as evidence: stage0 then the stage0 test payload,
which dumps every PCR in every bank and the full TCG event log (`EV` / `EVD` / `EVX` lines). The
firmware hands its event log to UEFI applications intact. Recipe: AGENTS.md "Cloud test runs".
Region ap-southeast-1, spot, private AMI registered by stage0's `tools/publish/ec2/create.sh`
(UEFI, TPM 2.0, IMDSv2, our PK/KEK/db enrolled), ENA, 1 GiB root volume.

| Capture | Instance | stage0 BUILD_ID | PCR0 sha256 | PCR1 sha256 | PCR2 sha256 | Events |
|---|---|---|---|---|---|---|
| `2026-12-15-c6i-large.log` | c6i.large | stage0-c74345323580 | `737f767a` | `4d01fc2b` (that instance's volume) | `3d458cfe` | 22 |

## What PCR0-2 contain

From `2026-12-15-c6i-large.log`:

- **PCR0**: `EV_S_CRTM_VERSION` with an empty UTF-16 string (just the NUL); then
  `EV_EFI_PLATFORM_FIRMWARE_BLOB` {base `0xbdf35680`, length 16}, a digest of firmware memory
  the log does not contain (pinned); separator. No NonHostInfo event and no version string,
  unlike GCE.
- **PCR1**: `EV_EFI_VARIABLE_BOOT` BootOrder (Boot0000, Boot0001), Boot0000 (`UiApp`,
  `Fv(7cb8bdc9-…)/FvFile(462caa21-…)`), Boot0001 (the root volume, below); separator. Digests
  cover VariableData only, as on GCE. No ACPI DATA events.
- **PCR2**: separator only (the same value as GCE).
- **PCR3-7**: the boot chain's events land in the same PCRs as on GCE Shielded/SEV/SNP: no
  `route` rules. PCR5 holds only its separator and the GPT event (NitroTPM's profile allows
  other Boot Manager data there; this firmware logs none). stage0's `stage0.replay.json`
  reproduces PCR3-23 unchanged.

### The NVMe boot option

Boot0001's description is `UEFI Amazon Elastic Block Store vol0c8fc8e080a0ad8a6 1`: the root
volume's NVMe Identify model and serial and its namespace ID. EC2's serial is the EBS volume ID
without its dash, and every instance gets a new root volume, so PCR1 differs per instance.
Linux exposes the same three fields after ExitBootServices (`/sys/block/<disk>/device/model`,
`device/serial`, `nsid`), and stage1 carries them in its attestation as `boot_nvme` (vaportpm),
next to the GPT digests. The platform file derives the variable as

```
attributes, FilePathListLength            fixed (hex)
"UEFI " model " " serial " " nsid NUL     UTF-16LE, from boot_nvme ("attested" nodes)
PciRoot(0x0)/Pci(0x4,0x0)/NVMe(0x1,…)     fixed (hex), then the boot option's optional data
```

`from-capture.py` checks this template against the capture: filled in with the identity the
capture's own description names, it must rebuild the logged variable and its digests in every
bank. A replay without `boot_nvme` leaves PCR1 not reproduced; a wrong identity fails PCR1.

## Graviton (aarch64)

Not covered. stage0 netboots, and EC2's Graviton firmware (c7g.medium, "built at 09:00:00 on
Nov  1 2018") ships no network stack above SNP: no MNP, ARP, IP4, IP4Config2, DHCP4, UDP4 or
TCP4 drivers. stage0's ENA driver also reads all-ones from the device's registers there and
fails its reset (`DEVICE_ERROR`), so stage0 fails closed before loading any payload and there is
no event log to capture. The same gap as GCE's t2a (`../gcp/README.md`).
