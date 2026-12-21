//! The parts of ForbiddenItlwm that decode bytes received from other devices, in Rust, with the C ABI of
//! include/ItlCore.h:
//!   - awdl.rs: AWDL action frames (include/AWDLFrameParser.hpp)
//!   - awdl_build.rs: AWDL frame construction and the IPv6 data payload codec (AWDLFrameBuilder.hpp, AWDLSyncPrefix.hpp,
//!     AWDLDataPayload.hpp, AWDLDataFrame.hpp)
//!   - fw.rs: the framing of the TLV firmware image (header check, walk from TLV to TLV) for iwx_read_firmware()
//!   - awdl_tlv.rs: the TLV readers of AWDLObservation.hpp, AWDLPeerSchedule.hpp and AWDLPeerProbe.hpp
//!   - amsdu.rs: AWDL A-MSDU packing and checking (AWDLAmsdu.hpp)
//!   - rsn.rs: the RSN/WPA element (ieee80211_parse_rsn_body() in ieee80211_input.c)
//!   - ie.rs: the information element collectors of ieee80211_recv_probe_resp() and ieee80211_recv_assoc_resp()
//!   - keydata.rs: the key data of EAPOL-Key frames (the element walks of ieee80211_pae_input.c)
//!   - ba.rs: ADDBA request/answer and DELBA frames (AWDLBlockAck.hpp)
//!   - btle.rs, kcsym.rs: BTLEAdvFixup's HCI readers (BTLEAdvIrk.hpp, BTLEAdvSwIrk.hpp) and the Boot KC symbol lookup
//!     (BTLEAdvKcSymbol.hpp)
//!
//! `no_std`, no allocation, no globals; the object needs nothing from the kernel except memcpy/memset.
//! `panic=abort` with a trapping panic handler. tests/awdl_parser_diff.cpp compares it with the C++ it replaced.

#![cfg_attr(not(test), no_std)]
#![allow(clippy::missing_safety_doc)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod amsdu;
pub mod awdl;
pub mod awdl_build;
pub mod awdl_tlv;
pub mod ba;
pub mod btle;
mod ffi;
pub mod fw;
pub mod ie;
pub mod kcsym;
pub mod keydata;
pub mod rsn;

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // Nothing here should panic. Should one slip in, trap (a kernel panic with a fault address) instead of hanging.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("ud2", options(noreturn))
    }
    #[cfg(not(target_arch = "x86_64"))]
    loop {}
}
