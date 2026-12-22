// SPDX-License-Identifier: MIT OR Apache-2.0

//! What stage0's UEFI NIC drivers have in common. Each driver is its own resident EFI image
//! (`ena.efi`, `gvnic.efi`) with its own device protocol and `DriverBinding`.
//!
//! - [`snp`] turns any device that implements [`snp::Nic`] into an `EFI_SIMPLE_NETWORK_PROTOCOL`. It
//!   knows nothing of the bus the device is on.
//! - [`pci`] is the `EFI_PCI_IO_PROTOCOL` binding, for the PCI ones.

#![no_std]

extern crate alloc;

pub mod pci;
pub mod snp;
