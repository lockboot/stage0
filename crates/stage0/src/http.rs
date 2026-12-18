// SPDX-License-Identifier: MIT OR Apache-2.0

//! HTTP for stage0: the shared `lockboot-http` client (HTTP/1.1, TLS 1.3 for `https://`, the
//! same code stage1 runs) over `EFI_DNS4` resolution ([`crate::dns4`]) and the raw `EFI_TCP4`
//! transport ([`crate::tcp4`]), not `EFI_HTTP`/HttpDxe. HttpDxe is avoided for two reasons: it
//! does not drain a multi-segment response body (see `tcp4.rs`), and as the optional HTTP-Boot
//! driver it is the network protocol least likely to be present on a given firmware (e.g.
//! Azure's). It also layers on TCP4/DNS4, so depending on those directly is the more portable
//! subset. Certificate validity is checked against the UEFI clock; TLS randomness comes from the
//! TPM (`rng.rs`). Transport security is not load-bearing: stage0 admits payloads by pinned
//! sha256 / ed25519, whatever served them. Network bring-up (drivers + DHCP) lives in
//! [`crate::net`].

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;

use lockboot_http::{Client, Connector, Error, Stream, TimeProvider, UnixTime};
use uefi::Status;

use crate::tcp4::Conn;

pub use lockboot_http::Method as HttpMethod;

/// `true` for a 2xx status code.
#[must_use]
pub fn is_ok(status: u16) -> bool {
    (200..300).contains(&status)
}

/// Wall-clock time from the UEFI runtime clock (`GetTime`), for certificate validity.
#[derive(Debug)]
struct UefiClock;

impl TimeProvider for UefiClock {
    fn current_time(&self) -> Option<UnixTime> {
        let t = uefi::runtime::get_time().ok()?;
        let days = days_from_civil(i64::from(t.year()), t.month().into(), t.day().into());
        let mut secs = days * 86_400
            + i64::from(t.hour()) * 3600
            + i64::from(t.minute()) * 60
            + i64::from(t.second());
        // UEFI: Localtime = UTC - TimeZone (minutes), so UTC = Localtime + TimeZone. An
        // unspecified zone is taken as UTC (what cloud firmware reports).
        if let Some(tz) = t.time_zone() {
            secs += i64::from(tz) * 60;
        }
        let secs = u64::try_from(secs).ok()?;
        Some(UnixTime::since_unix_epoch(Duration::from_secs(secs)))
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's days_from_civil).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn transport(s: Status) -> Error {
    Error::Transport(format!("{s:?}"))
}

impl Stream for Conn {
    fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        Conn::send(self, data).map_err(transport)
    }
    fn recv(&mut self) -> Result<Option<Vec<u8>>, Error> {
        Conn::recv(self).map_err(transport)
    }
}

/// Connects over EFI_TCP4: an IPv4 literal directly, a name via EFI_DNS4.
struct Tcp4Connector;

impl Connector for Tcp4Connector {
    type Stream = Conn;
    fn connect(&mut self, host: &str, port: u16) -> Result<Conn, Error> {
        let ip = match parse_ipv4(host) {
            Some(ip) => ip,
            None => crate::dns4::resolve(host).map_err(transport)?,
        };
        Conn::open(ip, port).map_err(transport)
    }
}

fn client() -> Result<Client, Status> {
    Client::new("stage0", Arc::new(UefiClock)).map_err(|e| fail(&e))
}

/// Log `e` and map it to the Status stage0's callers see.
fn fail(e: &Error) -> Status {
    crate::slog!("stage0:   {e}");
    match e {
        Error::Url(_) => Status::INVALID_PARAMETER,
        Error::Status(_) | Error::Redirects => Status::ABORTED,
        _ => Status::PROTOCOL_ERROR,
    }
}

/// One request (no redirects): `(status, body)`, whatever the status. A `Host` header in
/// `headers` overrides the URL-derived one. Used for the metadata services.
pub fn fetch(
    method: HttpMethod,
    url: &str,
    headers: &[(&str, &str)],
) -> Result<(u16, Vec<u8>), Status> {
    crate::sdbg!("stage0:   HTTP {method:?} {url}");
    let resp = client()?
        .request(&mut Tcp4Connector, method, url, headers)
        .map_err(|e| fail(&e))?;
    Ok((resp.status, resp.body))
}

/// GET `url`, following redirects, and return a 2xx body. Every admitted fetch (payload,
/// signature, args, manifest): admission is by pin or signature over the bytes, so which host
/// ends up serving them is not trusted.
pub fn download(url: &str) -> Result<Vec<u8>, Status> {
    crate::sdbg!("stage0:   GET {url}");
    client()?.get(&mut Tcp4Connector, url).map_err(|e| fail(&e))
}

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut parts = s.split('.');
    for o in octets.iter_mut() {
        *o = parts.next()?.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(octets)
}
