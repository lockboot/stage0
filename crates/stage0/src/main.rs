// SPDX-License-Identifier: MIT OR Apache-2.0

//! stage0 - a measured UEFI network bootloader for the lockboot stack.
//!
//! Boots as a pure UEFI application (no Linux kernel), pulls a `_stage1`
//! user-data document from the cloud metadata service, downloads a UEFI payload
//! over raw `EFI_TCP4` (see `tcp4.rs`), admits it via one of two policies (a
//! pinned SHA-256, or an ed25519 signature against a pinned release key, see
//! `lockboot-sign`), measures it into the TPM via `EFI_TCG2_PROTOCOL` (PCR 14 =
//! SHA-256 of the loaded binary), then chain-loads it.
//!
//! The payload is loaded through a temporary security-arch override (`secauth.rs`)
//! rather than relying on the firmware `db`, so the deployment is not forced to
//! Secure-Boot-sign every late-bound payload. The attestation surface is kept
//! deliberately small: the only thing measured is PCR 14, meaning "stage0 ran, and
//! it loaded a binary with this hash." The admission signature/key are not measured.

#![no_std]
#![no_main]

extern crate alloc;

#[cfg(feature = "console-probe")]
mod console_probe;
mod dns4;
mod embedded;
mod http;
#[cfg(target_arch = "x86_64")]
mod lapic_tick;
mod metadata;
mod net;
mod rng;
mod secauth;
mod tcg2;
mod tcp4;
mod timing;
mod udp4;

use alloc::string::String;
use alloc::vec::Vec;
use lockboot_metadata::{
    resolve, substitute, Admit, Arch, Error, Fetch, Stage, StageConfig, UrlList,
};
use lockboot_sign::{verify, verify_digest, Domain};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uefi::boot;
use uefi::prelude::*;
use uefi::proto::loaded_image::LoadedImage;
use uefi::runtime::{self, ResetType, VariableVendor};
use uefi::{CStr16, CString16};

/// Admission result: the admitted binary, its SHA-256 digest, and the optional load-options string.
type Admitted = Result<(Vec<u8>, [u8; 32], Option<String>), Status>;

/// PCR extended with SHA-256 of the loaded payload (matches stage1's binary PCR).
const PCR_BINARY: u8 = 14;

/// How long to hold before the fail-closed power-off. This is sized for the cloud,
/// not the console UX: EC2's serial capture (`get-console-output`) only refreshes on
/// the order of a minute, so a stage0 that errors early and powers off in a few
/// seconds disappears before Nitro ever flushes the error to the captured buffer,
/// leaving an operator with a terminated instance and ZERO log. Hold long enough to
/// guarantee at least one capture cycle. The successful path never reaches here (the
/// payload boots an OS); only failures pay this, where seeing why is worth the wait.
const FAIL_CLOSED_DRAIN_US: usize = 90_000_000; // 90s

#[entry]
fn main() -> Status {
    uefi::helpers::init().unwrap();
    match run() {
        // A real payload ExitBootServices and boots an OS; it must never return.
        // If it does, the machine state is no longer trustworthy.
        Ok(()) => crate::slog!("stage0: payload returned control to stage0 (unexpected)"),
        Err(status) => crate::slog!("stage0: ERROR {status:?}"),
    }
    // stage0 is the root of trust, so it never hands back to firmware: BdsDxe would
    // boot another device or sit at a menu, and after control has left stage0 the
    // platform (payload, firmware) can no longer be trusted. Fail CLOSED by powering
    // the machine off. Hold first (see FAIL_CLOSED_DRAIN_US) so the cloud serial
    // console actually captures the error before the instance halts.
    crate::slog!(
        "stage0: powering off in {}s (fail-closed)",
        FAIL_CLOSED_DRAIN_US / 1_000_000
    );
    boot::stall(FAIL_CLOSED_DRAIN_US);
    runtime::reset(ResetType::SHUTDOWN, Status::SUCCESS, None)
}

fn run() -> Result<(), Status> {
    // Calibrate the boot-relative clock first so every log line below is stamped.
    timing::init();
    crate::slog!("stage0: version: {}", env!("CARGO_PKG_VERSION"));
    #[cfg(feature = "console-probe")]
    console_probe::run();
    // Before anything event-driven (the network stack runs on timer events): supply a LAPIC tick
    // if the firmware's own never arrives (GCE's PIT-driven firmware under Intel TDX).
    #[cfg(target_arch = "x86_64")]
    lapic_tick::ensure();

    // Fail closed unless the platform is in the state the attestation model assumes: UEFI Secure
    // Boot enforcing -- SecureBoot on, not in Setup Mode, not in Audit Mode. User and Deployed Mode
    // are both accepted (GCP can only provision PK/KEK/db/dbx, so its firmware starts in User
    // Mode). Enforcing it here means "authentic stage0 ran" -- proven by stage0's pinned firmware
    // measurement -- implies enforcement held. State only: the release signing cert is ephemeral
    // (unknown at build time), so key identity is bound by the per-provider/per-arch golden PCR
    // set (PCR 7 == SecureBoot/PK/KEK/db/dbx), not here.
    require_secure_boot_enforcing()?;

    // Bring the network up once (DHCP), then fetch metadata. Metadata and payload
    // both ride the raw-TCP4 HTTP client (http.rs).
    let (binary, digest, opts) = {
        net::bringup()?;

        // An embedded `_stage1` section is part of the signed, measured PE, so it
        // is used in place of the cloud metadata service when present.
        let json = match embedded::metadata() {
            Some(j) => {
                let h = hex::encode(sha256(&j));
                crate::slog!("stage0: metadata: embedded {} bytes sha256:{h}", j.len());
                j
            }
            None => metadata::fetch()?,
        };
        // Resolve `_stage1.<arch>`: admit a payload directly, or follow a chain of signed
        // manifests (each deep-merged into the doc and re-evaluated) until a payload is reached.
        // Returns the admitted binary, its digest, and the load options (signed args, else inline).
        resolve_payload(&json)?
    };

    // Measure before executing. Only PCR 14 (the binary): the config/key are not
    // measured, so attestation is simply "stage0 ran and loaded this hash".
    // Scoped so the TCG2 protocol is released before chain-loading: stage0 opens
    // it exclusively, and the payload needs to open it too (else ACCESS_DENIED).
    {
        let mut tpm = tcg2::open_tpm().map_err(|e| {
            crate::slog!("stage0: TPM unavailable: {e}");
            Status::DEVICE_ERROR
        })?;
        measure(&mut tpm, PCR_BINARY, &digest)?;
    }
    crate::slog!("stage0: PCR{PCR_BINARY} extended");

    // Chain-load the measured payload from memory. The payload is admitted by
    // stage0's own policy above, not the firmware db, so load it through a
    // temporary security-arch override (see secauth.rs).
    let image = secauth::load_image_verified(&binary).inspect_err(|&status| {
        crate::slog!("stage0: load_image failed: {status:?}");
    })?;

    // Load options were resolved above (signed args override inline). The backing buffer
    // must stay alive until after start_image.
    let _options = set_load_options(image, opts.as_deref());

    crate::slog!("stage0: starting payload");
    boot::start_image(image).map_err(|e| e.status())?;

    Ok(())
}

/// Fail-closed gate on the Secure Boot state, read straight from the firmware variables (reliable
/// here, pre-ExitBootServices -- unlike later in Linux):
///
/// * `SecureBoot` must be exactly 1;
/// * `SetupMode` must be exactly 0 (absent = cannot tell -> refuse);
/// * `AuditMode` must be 0 or absent (absent: pre-UEFI-2.5 firmware, which has no Audit Mode).
///
/// That admits User Mode and Deployed Mode, the two modes where signature checks are enforced
/// and the key databases can only change via PK/KEK-signed updates. Setup Mode (no PK, keys
/// writable) and Audit Mode (violations logged, images run) are refused. The mode is logged.
fn require_secure_boot_enforcing() -> Result<(), Status> {
    if global_var_u8(uefi::cstr16!("SecureBoot")) != Some(1) {
        crate::slog!("stage0: refusing to boot: UEFI Secure Boot is not enabled");
        return Err(Status::SECURITY_VIOLATION);
    }
    if global_var_u8(uefi::cstr16!("SetupMode")) != Some(0) {
        crate::slog!(
            "stage0: refusing to boot: platform is in (or cannot rule out) UEFI Setup Mode"
        );
        return Err(Status::SECURITY_VIOLATION);
    }
    if !matches!(global_var_u8(uefi::cstr16!("AuditMode")), None | Some(0)) {
        crate::slog!("stage0: refusing to boot: platform is in UEFI Audit Mode");
        return Err(Status::SECURITY_VIOLATION);
    }
    let mode = match global_var_u8(uefi::cstr16!("DeployedMode")) {
        Some(1) => "Deployed",
        _ => "User",
    };
    crate::slog!("stage0: Secure Boot enforcing ({mode} Mode)");
    Ok(())
}

/// Read a one-byte UEFI global variable (`SecureBoot` / `SetupMode` / `AuditMode` /
/// `DeployedMode` are UINT8). `None` if absent.
fn global_var_u8(name: &CStr16) -> Option<u8> {
    let mut buf = [0u8; 1];
    runtime::get_variable(name, &VariableVendor::GLOBAL_VARIABLE, &mut buf)
        .ok()
        .and_then(|(data, _)| data.first().copied())
}

/// Extend a PCR with `data` via the TCG2-backed TPM transport.
fn measure(tpm: &mut vaportpm_attest::Tpm, pcr: u8, data: &[u8]) -> Result<(), Status> {
    use vaportpm_attest::PcrOps;
    tpm.pcr_extend(pcr, data).map_err(|e| {
        crate::slog!("stage0: pcr_extend(PCR{pcr}) failed: {e}");
        Status::DEVICE_ERROR
    })
}

/// Download the first URL that responds (fallback across mirrors).
fn download_first(urls: &[String]) -> Result<Vec<u8>, Status> {
    let mut last = Status::NOT_FOUND;
    for url in urls {
        match http::download(url) {
            Ok(bytes) => return Ok(bytes),
            Err(s) => {
                crate::slog!("stage0: url unavailable: {url} ({s:?})");
                last = s;
            }
        }
    }
    Err(last)
}

/// The resolver's network and log.
struct Net;

impl Fetch for Net {
    type Error = Status;
    fn fetch(&mut self, url: &str) -> Result<Vec<u8>, Status> {
        http::download(url)
    }
    fn log(&mut self, msg: core::fmt::Arguments<'_>) {
        crate::slog!("stage0: {msg}");
    }
}

/// Resolve `_stage1.<arch>` to a concrete payload (following signed manifests, see
/// lockboot-metadata) and admit it. stage0 forwards no document (the UKI re-fetches its own
/// metadata), so the merged one is dropped. Returns the admitted binary, its digest, and the load
/// options (signed args, else inline `args` joined by spaces).
fn resolve_payload(json: &[u8]) -> Admitted {
    // A malformed `_stage1` fails here whichever architecture's entry is wrong; the resolver reads
    // only its own.
    let doc: Value = serde_json::from_slice(json).unwrap_or_default();
    if let Err(e) = serde_json::from_value::<StageConfig>(doc[Stage::Stage1.key()].clone()) {
        crate::slog!("stage0: config error: invalid JSON or _stage1: {e}");
        return Err(Status::INVALID_PARAMETER);
    }
    let arch = Arch::current().ok_or(Status::UNSUPPORTED)?;
    let r = resolve(json, Stage::Stage1, arch, &mut Net).map_err(|e| {
        crate::slog!("stage0: _stage1: {e}");
        match e {
            Error::NoEntry => Status::UNSUPPORTED,
            Error::Fetch(status) => status,
            Error::Pin { .. } | Error::Signature(_) | Error::Cycle { .. } => {
                Status::SECURITY_VIOLATION
            }
            _ => Status::INVALID_PARAMETER,
        }
    })?;
    let (binary, digest, signed_args) = admit_payload(&r.payload.url.0, &r.admit)?;
    let opts = signed_args.or_else(|| {
        r.payload
            .args
            .as_deref()
            .filter(|a| !a.is_empty())
            .map(|a| a.join(" "))
    });
    Ok((binary, digest, opts))
}

/// Try each payload URL until one downloads and admits (content is pinned, so any mirror
/// that yields verifying bytes is acceptable). Returns the bytes, their SHA-256 digest,
/// and any verified signed load options.
fn admit_payload(urls: &[String], mode: &Admit) -> Admitted {
    let mut last = Status::NOT_FOUND;
    for url in urls {
        match admit_from(url, mode) {
            Ok(result) => return Ok(result),
            Err(s) => {
                crate::slog!("stage0: payload url rejected: {url} ({s:?})");
                last = s;
            }
        }
    }
    Err(last)
}

/// Download one payload candidate and run admission control (a gate — never measured).
fn admit_from(url: &str, mode: &Admit) -> Admitted {
    crate::sdbg!("stage0:   downloading payload from {url}");
    let binary = http::download(url)?;
    crate::slog!("stage0: payload: {} bytes from {url}", binary.len());
    let digest = sha256(&binary);
    let hash = hex::encode(digest);
    let mut signed_args: Option<String> = None;
    match mode {
        Admit::Sha256(expected) => {
            if !hash.eq_ignore_ascii_case(expected) {
                crate::slog!("stage0: SHA256 mismatch! expected {expected}, got {hash}");
                return Err(Status::SECURITY_VIOLATION);
            }
            crate::slog!("stage0: verified: sha256:{hash} (sha256 pin)");
        }
        Admit::Ed25519 {
            pubkey,
            sig_url,
            args_url,
            args_sig_url,
        } => {
            // Detached signature: the `sig_url` templates with `{sha256}` replaced by the
            // payload digest (content-addressable), else `<url>.sig` (co-located per mirror).
            let sig_urls = match sig_url {
                Some(u) => substitute(u, &hash),
                None => alloc::vec![alloc::format!("{url}.sig")],
            };
            let signature = download_first(&sig_urls)?;
            verify_digest(pubkey, Domain::Stage1Uki, &digest, &signature).map_err(|m| {
                crate::slog!("stage0: ed25519 verification failed: {m}");
                Status::SECURITY_VIOLATION
            })?;
            crate::slog!("stage0: verified: sha256:{hash} (ed25519 key:{pubkey})");
            if let Some(au) = args_url {
                signed_args = Some(fetch_signed_args(au, args_sig_url.as_ref(), pubkey, &hash)?);
            }
        }
    }
    Ok((binary, digest, signed_args))
}

/// Fetch and verify signed load options (ed25519 mode). `args_url`/`args_sig_url` may
/// contain `{sha256}` (replaced with the payload digest) and may each be a fallback list.
/// The detached signature (from `args_sig_url`, else `<args_url>.sig`) must verify against
/// the release `pubkey`; the verified bytes are returned verbatim (trimmed) as load options.
fn fetch_signed_args(
    args_url: &UrlList,
    args_sig_url: Option<&UrlList>,
    pubkey: &str,
    payload_hash: &str,
) -> Result<String, Status> {
    let args_urls = substitute(args_url, payload_hash);
    let sig_urls = match args_sig_url {
        Some(u) => substitute(u, payload_hash),
        None => args_urls
            .iter()
            .map(|u| alloc::format!("{u}.sig"))
            .collect(),
    };
    let args = download_first(&args_urls)?;
    let sig = download_first(&sig_urls)?;
    verify(pubkey, Domain::Stage1Args, &args, &sig).map_err(|m| {
        crate::slog!("stage0: signed args verification failed: {m}");
        Status::SECURITY_VIOLATION
    })?;
    let opts = core::str::from_utf8(&args)
        .map_err(|_| {
            crate::slog!("stage0: signed args are not valid UTF-8");
            Status::INVALID_PARAMETER
        })?
        .trim();
    crate::slog!("stage0: args: {} bytes signed (ed25519)", opts.len());
    Ok(opts.into())
}

/// Set the loaded image's load options from the final `opts` string (UCS-2).
/// Returns the backing [`CString16`], which the caller must keep alive until
/// `start_image`.
///
/// `opts` is sourced only from the metadata `_stage1.args` or the signed `args_url`
/// (see `run`); stage0 never reads or forwards its own firmware/shell invocation
/// arguments to the child. For a Linux UKI child these LoadOptions would be the kernel
/// command line, but the UKI bakes + measures its own `.cmdline` and the stub ignores
/// LoadOptions under Secure Boot -- so on a UKI in production this has no effect, by
/// design (operator config for a UKI flows through `_stage2`). A non-UKI EFI stage1
/// reads these as its arguments.
fn set_load_options(image: Handle, opts: Option<&str>) -> Option<CString16> {
    let opts = opts?;
    if opts.is_empty() {
        return None;
    }
    let options = CString16::try_from(opts).ok()?;
    let mut loaded = boot::open_protocol_exclusive::<LoadedImage>(image).ok()?;
    unsafe {
        loaded.set_load_options(options.as_ptr().cast::<u8>(), options.num_bytes() as u32);
    }
    Some(options)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}
