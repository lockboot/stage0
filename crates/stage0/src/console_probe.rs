// SPDX-License-Identifier: MIT OR Apache-2.0

//! TEMPORARY DIAGNOSTIC, compiled only with the `console-probe` feature (never in a release
//! build): where does console output go on this platform?
//!
//! On EC2 Nitro v5 / v6 (i7ie, c8i) nothing reaches the EC2 serial console, neither stage0's
//! ConOut nor Linux's ttyS0/ttyS1, while on Nitro v4 (c6i) both do. This reports, once, right
//! after the version line:
//!
//! 1. ConOut: the device path behind the system table's console-out handle, and every handle with
//!    text output (a serial terminal `.../Uart(...)/VenVt100()` vs graphics only).
//! 2. Every EFI_SERIAL_IO handle: device path and mode.
//! 3. ACPI SPCR (the serial port firmware tells the OS about: interface, address space, access
//!    width, base address, baud, PCI location), and every ACPI table signature.
//! 4. Every PCI function that is Amazon's (vendor 0x1d0f), network (class 0x02) or serial
//!    (class 0x07): location, vendor:device, class. Shows the NIC's device id (ena.efi matches
//!    only the ids it knows) and a serial controller neither firmware nor Linux recognises.
//!
//! Then it holds 30 s: the report (~20 lines) stays on the graphical console for EC2's
//! screenshots, which is where ConOut goes when nothing reaches the serial console.
//!
//! and writes every line on every channel, tagged with the channel: ConOut, each SerialIo handle,
//! legacy COM1/COM2 (0x3F8/0x2F8, x86 only), and the SPCR UART at its reported address (last: an
//! unmapped MMIO address could fault). Whichever channel reaches the capture carries the report.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use core::ffi::c_void;
use uefi::boot::{self, OpenProtocolAttributes, OpenProtocolParams, SearchType};
use uefi::proto::console::serial::Serial;
use uefi::proto::console::text::Output;
use uefi::proto::device_path::text::{AllowShortcuts, DisplayOnly};
use uefi::proto::device_path::DevicePath;
use uefi::table::cfg::ACPI2_GUID;

use uefi::proto::unsafe_protocol;
use uefi::{Handle, Identify, Status};

/// The two EFI_PCI_IO_PROTOCOL members the probe calls (spec order; others are placeholders).
#[repr(C)]
struct PciIoProto {
    _poll: [usize; 2],
    _mem: [usize; 2],
    _io: [usize; 2],
    pci_read: unsafe extern "efiapi" fn(*const PciIoProto, u32, u32, usize, *mut c_void) -> Status,
    _pci_write: usize,
    _copy_map_unmap_alloc_free_flush: [usize; 6],
    get_location: unsafe extern "efiapi" fn(
        *const PciIoProto,
        *mut usize,
        *mut usize,
        *mut usize,
        *mut usize,
    ) -> Status,
}

#[unsafe_protocol("4cf5b200-68b8-4ca5-9eec-b23e3f50029a")]
struct PciIo(PciIoProto);

/// One config-space dword (EfiPciIoWidthUint32 = 2).
fn cfg32(p: &PciIoProto, off: u32) -> u32 {
    let mut v = 0u32;
    let _ = unsafe { (p.pci_read)(p, 2, off, 1, (&mut v as *mut u32).cast()) };
    v
}

/// Amazon / network / serial PCI functions, one line each.
fn pci(lines: &mut Vec<String>) {
    let hs = handles::<PciIo>();
    let mut shown = 0;
    for h in &hs {
        let Ok(p) = (unsafe {
            boot::open_protocol::<PciIo>(
                OpenProtocolParams {
                    handle: *h,
                    agent: boot::image_handle(),
                    controller: None,
                },
                OpenProtocolAttributes::GetProtocol,
            )
        }) else {
            continue;
        };
        let id = cfg32(&p.0, 0);
        let class = cfg32(&p.0, 8);
        let (ven, dev, cc) = (id as u16, (id >> 16) as u16, (class >> 24) as u8);
        if ven != 0x1d0f && cc != 0x02 && cc != 0x07 {
            continue;
        }
        let (mut seg, mut bus, mut d, mut f) = (0usize, 0usize, 0usize, 0usize);
        let _ = unsafe { (p.0.get_location)(&p.0, &mut seg, &mut bus, &mut d, &mut f) };
        lines.push(format!(
            "PCI {seg:04x}:{bus:02x}:{d:02x}.{f} {ven:04x}:{dev:04x} class {cc:02x}.{:02x}.{:02x}",
            (class >> 16) as u8,
            (class >> 8) as u8
        ));
        shown += 1;
    }
    lines.push(format!(
        "PCI: {} functions, {shown} shown (Amazon / network / serial)",
        hs.len()
    ));
}

/// The SPCR UART's base address, if it is MMIO, and its register stride in bytes.
struct SpcrMmio {
    base: u64,
    stride: u64,
}

fn dp_text(h: Handle) -> String {
    let dp = unsafe {
        boot::open_protocol::<DevicePath>(
            OpenProtocolParams {
                handle: h,
                agent: boot::image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    };
    match dp {
        Ok(dp) => match dp.to_string(DisplayOnly(false), AllowShortcuts(false)) {
            Ok(s) => format!("{s}"),
            Err(_) => String::from("<device path, no text>"),
        },
        Err(_) => String::from("<no device path>"),
    }
}

fn handles<P: Identify>() -> Vec<Handle> {
    boot::locate_handle_buffer(SearchType::ByProtocol(&P::GUID))
        .map(|b| b.iter().copied().collect())
        .unwrap_or_default()
}

unsafe fn rd<const N: usize>(addr: u64) -> [u8; N] {
    core::ptr::read_unaligned(addr as *const [u8; N])
}

/// Walk RSDP -> XSDT: the report lines, and the SPCR UART if it is MMIO.
fn acpi(lines: &mut Vec<String>) -> Option<SpcrMmio> {
    let rsdp = uefi::system::with_config_table(|t| {
        t.iter()
            .find(|e| e.guid == ACPI2_GUID)
            .map(|e| e.address as u64)
    });
    let Some(rsdp) = rsdp else {
        lines.push(String::from("ACPI: no ACPI 2.0 RSDP in the config table"));
        return None;
    };
    let xsdt = u64::from_le_bytes(unsafe { rd::<8>(rsdp + 24) });
    let len = u32::from_le_bytes(unsafe { rd::<4>(xsdt + 4) }) as u64;
    let mut sigs = String::new();
    let mut mmio = None;
    let mut i = 36;
    while i + 8 <= len {
        let t = u64::from_le_bytes(unsafe { rd::<8>(xsdt + i) });
        let sig: [u8; 4] = unsafe { rd(t) };
        let sig = core::str::from_utf8(&sig).unwrap_or("????");
        sigs.push_str(sig);
        sigs.push(' ');
        if sig == "SPCR" {
            let b: [u8; 80] = unsafe { rd(t) };
            let (space, width, access) = (b[40], b[41], b[43]);
            let addr = u64::from_le_bytes(b[44..52].try_into().unwrap());
            let pci_dev = u16::from_le_bytes([b[64], b[65]]);
            let pci_ven = u16::from_le_bytes([b[66], b[67]]);
            lines.push(format!(
                "SPCR rev {}: interface {} | base space {} ({}) width {} access {} addr 0x{addr:x} | irq type {} irq {} gsi {} | baud code {} parity {} stop {} flow {} terminal {} | pci {:04x}:{:04x} at {:02x}:{:02x}.{}",
                b[8],
                b[36],
                space,
                match space { 0 => "mmio", 1 => "io", _ => "?" },
                width,
                access,
                b[52],
                b[53],
                u32::from_le_bytes(b[54..58].try_into().unwrap()),
                b[58],
                b[59],
                b[60],
                b[61],
                b[62],
                pci_ven,
                pci_dev,
                b[68],
                b[69],
                b[70],
            ));
            if space == 0 && addr != 0 {
                // GAS access size: 1 byte, 2 word, 3 dword, 4 qword (0: legacy, byte).
                let stride = match access {
                    3 => 4,
                    4 => 8,
                    2 => 2,
                    _ => 1,
                };
                mmio = Some(SpcrMmio { base: addr, stride });
            }
        }
        i += 8;
    }
    lines.push(format!("ACPI tables: {sigs}"));
    mmio
}

#[cfg(target_arch = "x86_64")]
unsafe fn outb(port: u16, v: u8) {
    core::arch::asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack, preserves_flags));
}

#[cfg(target_arch = "x86_64")]
unsafe fn inb(port: u16) -> u8 {
    let v: u8;
    core::arch::asm!("in al, dx", in("dx") port, out("al") v, options(nomem, nostack, preserves_flags));
    v
}

/// 8250 transmit on legacy port I/O: wait (bounded) for THR empty, then write each byte.
#[cfg(target_arch = "x86_64")]
fn port_write(base: u16, s: &str) {
    for b in s.bytes() {
        for _ in 0..10_000 {
            if unsafe { inb(base + 5) } & 0x20 != 0 {
                break;
            }
        }
        unsafe { outb(base, b) };
    }
}

/// 8250 transmit on MMIO registers `stride` bytes apart.
fn mmio_write(m: &SpcrMmio, s: &str) {
    for b in s.bytes() {
        for _ in 0..10_000 {
            let lsr = unsafe { core::ptr::read_volatile((m.base + 5 * m.stride) as *const u8) };
            if lsr & 0x20 != 0 {
                break;
            }
        }
        unsafe { core::ptr::write_volatile(m.base as *mut u8, b) };
    }
}

pub fn run() {
    let mut lines: Vec<String> = Vec::new();

    let stdout = uefi::table::system_table_raw()
        .map(|st| unsafe { st.as_ref().stdout_handle })
        .and_then(|h| unsafe { Handle::from_ptr(h.cast()) });
    lines.push(match stdout {
        Some(h) => format!("ConOut handle: {}", dp_text(h)),
        None => String::from("ConOut handle: none"),
    });
    for (n, h) in handles::<Output>().into_iter().enumerate() {
        lines.push(format!("text output #{n}: {}", dp_text(h)));
    }
    let serials = handles::<Serial>();
    for (n, h) in serials.iter().enumerate() {
        let mode = unsafe {
            boot::open_protocol::<Serial>(
                OpenProtocolParams {
                    handle: *h,
                    agent: boot::image_handle(),
                    controller: None,
                },
                OpenProtocolAttributes::GetProtocol,
            )
        }
        .map(|s| {
            let m = s.io_mode();
            format!(
                "{} baud, {} data bits, parity {:?}, stop {:?}",
                m.baud_rate, m.data_bits, m.parity, m.stop_bits
            )
        })
        .unwrap_or_else(|e| format!("<open failed: {:?}>", e.status()));
        lines.push(format!("SerialIo #{n}: {} | {mode}", dp_text(*h)));
    }
    if serials.is_empty() {
        lines.push(String::from("SerialIo: no handles"));
    }
    let mmio = acpi(&mut lines);
    pci(&mut lines);

    // Emit everything on every channel, each line tagged with the channel it went out on.
    for l in &lines {
        crate::slog!("stage0: probe [conout] {l}");
    }
    for (n, h) in serials.iter().enumerate() {
        let opened = unsafe {
            boot::open_protocol::<Serial>(
                OpenProtocolParams {
                    handle: *h,
                    agent: boot::image_handle(),
                    controller: None,
                },
                OpenProtocolAttributes::GetProtocol,
            )
        };
        if let Ok(mut s) = opened {
            for l in &lines {
                let _ = s.write(format!("stage0: probe [serialio{n}] {l}\r\n").as_bytes());
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    for (name, port) in [("com1", 0x3f8u16), ("com2", 0x2f8u16)] {
        for l in &lines {
            port_write(port, &format!("stage0: probe [{name}] {l}\r\n"));
        }
    }
    if let Some(m) = &mmio {
        crate::slog!(
            "stage0: probe [conout] writing to the SPCR MMIO UART at 0x{:x} (stride {})",
            m.base,
            m.stride
        );
        for l in &lines {
            mmio_write(m, &format!("stage0: probe [spcr-mmio] {l}\r\n"));
        }
    }
    crate::slog!("stage0: probe [conout] done; holding 30s for screenshots");
    boot::stall(30_000_000);
}
