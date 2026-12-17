//! Decoding of received AWDL action frames: the Rust form of parseAction() and trimZeroPadding() in
//! include/AWDLFrameParser.hpp, step for step. The input is a contiguous 802.11 management frame without
//! radiotap or FCS, taken from the air, so every offset and length in it is untrusted; every access is
//! checked, and on any failure the caller's output stays untouched.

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

fn read16(p: &[u8]) -> u16 {
    u16::from(p[0]) | (u16::from(p[1]) << 8)
}

fn read32(p: &[u8]) -> u32 {
    u32::from(p[0]) | (u32::from(p[1]) << 8) | (u32::from(p[2]) << 16) | (u32::from(p[3]) << 24)
}

/// parseAction(): the decoded frame, or why not (NOT_AWDL, MALFORMED or UNSUPPORTED)
pub fn parse_action(frame: &[u8]) -> Result<ActionFrame, u32> {
    let length = frame.len();
    if length < 29 || frame[0] != 0xd0 {
        return Err(NOT_AWDL);
    }
    if frame[16..22] != AWDL_BSSID {
        return Err(NOT_AWDL);
    }
    if frame[24] != 0x7f || frame[25] != 0 || frame[26] != 0x17 || frame[27] != 0xf2 || frame[28] != 8 {
        return Err(NOT_AWDL);
    }
    // Protected or HT-control-bearing management frames need a different layout/decryption path. Never
    // interpret those bytes as a plain header.
    if (frame[1] & 0xc7) != 0 || (frame[22] & 0x0f) != 0 {
        return Err(UNSUPPORTED);
    }
    if length < FIRST_TLV {
        return Err(MALFORMED);
    }
    if frame[29] != 0x10 || (frame[30] != 0 && frame[30] != 3) {
        return Err(UNSUPPORTED);
    }
    let mut decoded = ActionFrame {
        subtype: frame[30],
        phy_tx_time: read32(&frame[32..]),
        target_tx_time: read32(&frame[36..]),
        ..ActionFrame::default()
    };
    let mut offset = FIRST_TLV;
    while offset < length {
        if length - offset < 3 {
            return Err(MALFORMED);
        }
        let kind = frame[offset];
        let count = usize::from(read16(&frame[offset + 1..]));
        offset += 3;
        if count > length - offset {
            return Err(MALFORMED);
        }
        if kind == TLV_SYNC {
            // Only the fixed 27-byte synchronization prefix is decoded. An appended channel sequence
            // remains opaque for now.
            if count < SYNC_PREFIX || decoded.has_sync {
                return Err(MALFORMED);
            }
            let p = &frame[offset..offset + count];
            decoded.has_sync = true;
            decoded.next_channel = p[0];
            decoded.tx_down_counter = read16(&p[1..]);
            decoded.master_channel = p[3];
            decoded.aw_period = read16(&p[5..]);
            decoded.af_period = read16(&p[7..]);
            decoded.remaining_aw = read16(&p[15..]);
            decoded.master_address.copy_from_slice(&p[21..27]);
        }
        offset += count;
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
    let (mut offset, mut end) = (FIRST_TLV, FIRST_TLV);
    while length - offset >= 3 {
        let count = usize::from(read16(&frame[offset + 1..]));
        if count > length - offset - 3 {
            break;
        }
        if frame[offset] != 0 || count != 0 {
            end = offset + 3 + count;
        }
        offset += 3 + count;
    }
    if end == FIRST_TLV {
        return length;
    }
    if frame[end..].iter().any(|&b| b != 0) {
        return length;
    }
    if parse_action(&frame[..end]).is_ok() {
        end
    } else {
        length
    }
}

use crate::ffi::bytes;

/// ItlAWDL::parseAction(): a ParseResult; `out` is written only for VALID
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_parse_action(frame: *const u8, length: usize, out: *mut ActionFrame) -> u32 {
    if frame.is_null() || out.is_null() {
        return NOT_AWDL;
    }
    // SAFETY: the caller passes `length` readable bytes at `frame`
    let frame = unsafe { bytes(frame, length) };
    match parse_action(frame) {
        Ok(decoded) => {
            // SAFETY: the caller passes a writable ActionFrame
            unsafe { out.write(decoded) };
            VALID
        }
        Err(result) => result,
    }
}

/// ItlAWDL::trimZeroPadding()
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_trim_zero_padding(frame: *const u8, length: usize) -> usize {
    if frame.is_null() {
        return length;
    }
    // SAFETY: the caller passes `length` readable bytes at `frame`
    trim_zero_padding(unsafe { bytes(frame, length) })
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
