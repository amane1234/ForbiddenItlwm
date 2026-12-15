//! The parts of ForbiddenItlwm that decode bytes received from other devices, in Rust, with the C ABI of
//! include/ItlCore.h:
//!   - awdl.rs: AWDL action frames (include/AWDLFrameParser.hpp)
//!
//! `no_std`, no allocation, no globals; the object needs nothing from the kernel except memcpy/memset.
//! `panic=abort` with a trapping panic handler. tests/awdl_parser_diff.cpp compares it with the C++ it replaced.

#![cfg_attr(not(test), no_std)]
#![allow(clippy::missing_safety_doc)]

pub mod awdl;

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
