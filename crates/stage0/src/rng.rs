// SPDX-License-Identifier: MIT OR Apache-2.0

//! Randomness for TLS: a getrandom 0.2 backend (`register_custom_getrandom!`) that draws from the
//! TPM with `TPM2_GetRandom`, submitted through `EFI_TCG2_PROTOCOL`. getrandom has no UEFI
//! backend, and the TPM is the one entropy source every platform stage0 boots on has (it is
//! required for measurement). The protocol is opened non-exclusively per call, so it never
//! conflicts with the exclusive open `tcg2::open_tpm` uses for PCR extends.

use uefi::boot::{self, OpenProtocolAttributes, OpenProtocolParams};
use uefi::proto::tcg::v2::Tcg;

/// TPM2_CC_GetRandom.
const TPM2_CC_GET_RANDOM: u32 = 0x0000_017b;
/// TPM_ST_NO_SESSIONS.
const TPM_ST_NO_SESSIONS: u16 = 0x8001;
/// Bytes requested per command; a TPM returns at most its largest digest size (32 or 48).
const CHUNK: u16 = 32;

/// getrandom's error for "the TPM could not supply randomness".
fn unavailable() -> getrandom::Error {
    getrandom::Error::UNSUPPORTED
}

fn tpm_random(dest: &mut [u8]) -> Result<(), getrandom::Error> {
    let handle = boot::get_handle_for_protocol::<Tcg>().map_err(|_| unavailable())?;
    let mut tcg = unsafe {
        boot::open_protocol::<Tcg>(
            OpenProtocolParams {
                handle,
                agent: boot::image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
    .map_err(|_| unavailable())?;

    let mut filled = 0;
    while filled < dest.len() {
        let want = (dest.len() - filled).min(CHUNK as usize) as u16;
        let mut cmd = [0u8; 12];
        cmd[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        cmd[2..6].copy_from_slice(&12u32.to_be_bytes());
        cmd[6..10].copy_from_slice(&TPM2_CC_GET_RANDOM.to_be_bytes());
        cmd[10..12].copy_from_slice(&want.to_be_bytes());
        // Response: tag(2) size(4) rc(4), then TPM2B_DIGEST: size(2) bytes.
        let mut resp = [0u8; 12 + CHUNK as usize];
        tcg.submit_command(&cmd, &mut resp)
            .map_err(|_| unavailable())?;
        let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
        let got = u16::from_be_bytes([resp[10], resp[11]]) as usize;
        if rc != 0 || got == 0 || got > want as usize {
            return Err(unavailable());
        }
        dest[filled..filled + got].copy_from_slice(&resp[12..12 + got]);
        filled += got;
    }
    Ok(())
}

getrandom::register_custom_getrandom!(tpm_random);
