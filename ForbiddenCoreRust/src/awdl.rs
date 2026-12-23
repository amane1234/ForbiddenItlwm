//! Decoding of received AWDL action frames: the Rust form of parseAction() and trimZeroPadding() in
//! include/AWDLFrameParser.hpp, step for step. The input is a contiguous 802.11 management frame without
//! radiotap or FCS, taken from the air, so every offset and length in it is untrusted; every access is
//! checked, and on any failure the caller's output stays untouched.

use crate::dot11::take_tlv;
use crate::ffi::{Bytes, Out};

/// ParseResult in AWDLFrameParser.hpp
pub const NOT_AWDL: u32 = 0;
pub const MALFORMED: u32 = 1;
pub const UNSUPPORTED: u32 = 2;
pub const VALID: u32 = 3;

/// The part of the AWDL BSSID/address 3 of every action frame
const AWDL_BSSID: [u8; 6] = [0x00, 0x25, 0x00, 0xff, 0x94, 0x73];
/// Length of the 802.11 management header, the action category, the Apple OUI, type and version, up to the
/// first byte after the fixed AWDL fields
const FIRST_TLV: usize = 40;
/// TLV type of the synchronization parameters, and the fixed prefix of it that is decoded
const TLV_SYNC: u8 = 4;
const SYNC_PREFIX: usize = 27;

/// struct ActionFrame in AWDLFrameParser.hpp (the layout is the same: repr(C))
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ActionFrame {
    pub subtype: u8,
    pub phy_tx_time: u32,
    pub target_tx_time: u32,
    pub has_sync: bool,
    pub next_channel: u8,
    pub master_channel: u8,
    pub tx_down_counter: u16,
    pub aw_period: u16,
    pub af_period: u16,
    pub remaining_aw: u16,
    pub master_address: [u8; 6],
}

/// parseAction(): the decoded frame, or why not (NOT_AWDL, MALFORMED or UNSUPPORTED)
pub fn parse_action(frame: &[u8]) -> Result<ActionFrame, u32> {
    let Some(h) = frame.first_chunk::<29>() else { return Err(NOT_AWDL) };
    if h[0] != 0xd0 || h[16..22] != AWDL_BSSID || h[24..29] != [0x7f, 0, 0x17, 0xf2, 8] {
        return Err(NOT_AWDL);
    }
    // Protected or HT-control-bearing management frames need a different layout/decryption path. Never
    // interpret those bytes as a plain header.
    if (h[1] & 0xc7) != 0 || (h[22] & 0x0f) != 0 {
        return Err(UNSUPPORTED);
    }
    let Some((h, mut rest)) = frame.split_first_chunk::<FIRST_TLV>() else { return Err(MALFORMED) };
    if h[29] != 0x10 || (h[30] != 0 && h[30] != 3) {
        return Err(UNSUPPORTED);
    }
    let mut decoded = ActionFrame {
        subtype: h[30],
        phy_tx_time: u32::from_le_bytes([h[32], h[33], h[34], h[35]]),
        target_tx_time: u32::from_le_bytes([h[36], h[37], h[38], h[39]]),
        ..ActionFrame::default()
    };
    while !rest.is_empty() {
        let Some((kind, value)) = take_tlv(&mut rest) else { return Err(MALFORMED) };
        if kind == TLV_SYNC {
            // Only the fixed 27-byte synchronization prefix is decoded. An appended channel sequence
            // remains opaque for now.
            let Some(p) = value.first_chunk::<SYNC_PREFIX>() else { return Err(MALFORMED) };
            if decoded.has_sync {
                return Err(MALFORMED);
            }
            decoded.has_sync = true;
            decoded.next_channel = p[0];
            decoded.tx_down_counter = u16::from_le_bytes([p[1], p[2]]);
            decoded.master_channel = p[3];
            decoded.aw_period = u16::from_le_bytes([p[5], p[6]]);
            decoded.af_period = u16::from_le_bytes([p[7], p[8]]);
            decoded.remaining_aw = u16::from_le_bytes([p[15], p[16]]);
            decoded.master_address = [p[21], p[22], p[23], p[24], p[25], p[26]];
        }
    }
    Ok(decoded)
}

/// trimZeroPadding(): the length up to the end of the last TLV that is not an empty type-0 one, but only
/// when the frame does not parse as given, every byte after that point is zero, and the shorter frame
/// parses. Otherwise the length unchanged.
pub fn trim_zero_padding(frame: &[u8]) -> usize {
    let length = frame.len();
    if length <= FIRST_TLV || parse_action(frame) != Err(MALFORMED) {
        return length;
    }
    let mut rest = frame.get(FIRST_TLV..).unwrap_or(&[]);
    let mut end = FIRST_TLV;
    while let Some((kind, value)) = take_tlv(&mut rest) {
        if kind != 0 || !value.is_empty() {
            end = length - rest.len();
        }
    }
    if end == FIRST_TLV {
        return length;
    }
    match frame.split_at_checked(end) {
        Some((kept, padding)) if padding.iter().all(|&b| b == 0) && parse_action(kept).is_ok() => end,
        _ => length,
    }
}

/// ItlAWDL::parseAction(): a ParseResult; `out` is written only for VALID
#[no_mangle]
pub extern "C" fn itl_awdl_parse_action(frame: Bytes, out: Option<Out<ActionFrame>>) -> u32 {
    let Some(out) = out else { return NOT_AWDL };
    match parse_action(frame.or_empty()) {
        Ok(decoded) => {
            out.write(decoded);
            VALID
        }
        Err(result) => result,
    }
}

/// ItlAWDL::trimZeroPadding()
#[no_mangle]
pub extern "C" fn itl_awdl_trim_zero_padding(frame: Bytes) -> usize {
    frame.get().map_or(frame.len(), trim_zero_padding)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame() -> Vec<u8> {
        let mut f = vec![0u8; 40];
        f[0] = 0xd0;
        f[16..22].copy_from_slice(&AWDL_BSSID);
        f[24..29].copy_from_slice(&[0x7f, 0, 0x17, 0xf2, 8]);
        f[29] = 0x10;
        f[30] = 3;
        f.extend_from_slice(&[TLV_SYNC, 27, 0]);
        let mut sync = vec![0u8; 27];
        sync[0] = 6;
        sync[3] = 149;
        sync[21..27].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        f.extend_from_slice(&sync);
        f
    }

    #[test]
    fn valid_frame() {
        let d = parse_action(&frame()).unwrap();
        assert!(d.has_sync && d.next_channel == 6 && d.master_channel == 149);
        assert_eq!(d.master_address, [2, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn short_and_cut_frames_never_panic() {
        let f = frame();
        for n in 0..=f.len() {
            let _ = parse_action(&f[..n]);
            let _ = trim_zero_padding(&f[..n]);
        }
    }

    #[test]
    fn zero_padding_is_trimmed() {
        let f = frame();
        let mut padded = f.clone();
        padded.extend_from_slice(&[0; 8]);
        assert_eq!(parse_action(&padded), Err(MALFORMED));
        assert_eq!(trim_zero_padding(&padded), f.len());
    }
}
