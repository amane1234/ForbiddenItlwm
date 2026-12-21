//! The readers for Block Ack action frames received from other devices: the Rust form of parseAddbaRequest(),
//! parseAddbaAnswer(), parseDelba(), isAddbaFrame() and isDelbaFrame() in include/AWDLBlockAck.hpp, step for step,
//! including which refusal leaves the caller's output untouched. The frames are 802.11 management frames
//! (0xd0 in byte 0, receiver at 4, transmitter at 10, BSSID at 16), category 3 (Block Ack) at byte 24.

use crate::ffi::bytes;

const BA_WINDOW_MAX: u16 = 64;
const ADDBA_LENGTH: usize = 33;
const DELBA_LENGTH: usize = 30;

/// AddbaRequest (AWDLBlockAck.hpp); the header checks that the layout is the same
#[repr(C)]
pub struct AddbaRequest {
    peer: [u8; 6],
    bssid: [u8; 6],
    token: u8,
    tid: u8,
    immediate: bool,
    amsdu: bool,
    window: u16,
    ssn: u16,
}

/// AddbaAnswer (AWDLBlockAck.hpp)
#[repr(C)]
pub struct AddbaAnswer {
    token: u8,
    tid: u8,
    status: u16,
    window: u16,
    immediate: bool,
    amsdu: bool,
}

fn le16(f: &[u8], at: usize) -> u16 {
    u16::from(f[at]) | (u16::from(f[at + 1]) << 8)
}

/// a management action frame of category 3 and `action`, to `own`, at least `min` bytes long
fn is_ba_action(f: &[u8], own: &[u8], min: usize, action: u8) -> bool {
    f.len() >= min && own.len() >= 6 && f[0] == 0xd0 && f[4..10] == own[..6] && f[24] == 3 && f[25] == action
}

fn parse_addba_request(f: &[u8], own: &[u8]) -> Option<AddbaRequest> {
    if !is_ba_action(f, own, 33, 0) {
        return None;
    }
    let params = le16(f, 27);
    let tid = (params >> 2) & 15;
    if tid >= 8 {
        return None;
    }
    let asked = params >> 6;
    Some(AddbaRequest {
        peer: [f[10], f[11], f[12], f[13], f[14], f[15]],
        bssid: [f[16], f[17], f[18], f[19], f[20], f[21]],
        token: f[26],
        tid: tid as u8,
        immediate: params & 2 != 0,
        amsdu: params & 1 != 0,
        window: if asked == 0 || asked > BA_WINDOW_MAX { BA_WINDOW_MAX } else { asked },
        ssn: le16(f, 31) >> 4,
    })
}

fn parse_addba_answer(f: &[u8], own: &[u8]) -> Option<AddbaAnswer> {
    if !is_ba_action(f, own, 33, 1) {
        return None;
    }
    let params = le16(f, 29);
    Some(AddbaAnswer {
        token: f[26],
        status: le16(f, 27),
        tid: ((params >> 2) & 15) as u8,
        window: params >> 6,
        immediate: params & 2 != 0,
        amsdu: params & 1 != 0,
    })
}

fn parse_delba(f: &[u8], own: &[u8]) -> Option<(bool, u8)> {
    if !is_ba_action(f, own, 28, 2) {
        return None;
    }
    let params = le16(f, 26);
    Some((params & (1 << 11) != 0, (params >> 12) as u8))
}

/// parseAddbaRequest(): `own` is the 6-byte address the frame must be sent to; `out` is written only on success
#[no_mangle]
pub unsafe extern "C" fn itl_ba_parse_addba_request(f: *const u8, length: usize, own: *const u8, out: *mut AddbaRequest) -> bool {
    if f.is_null() || own.is_null() || out.is_null() {
        return false;
    }
    // SAFETY: the caller passes `length` readable bytes at `f`, 6 at `own` and a writable struct at `out`
    let (f, own) = unsafe { (bytes(f, length), bytes(own, 6)) };
    match parse_addba_request(f, own) {
        Some(r) => {
            // SAFETY: as above
            unsafe { out.write(r) };
            true
        }
        None => false,
    }
}

/// parseAddbaAnswer(): as above
#[no_mangle]
pub unsafe extern "C" fn itl_ba_parse_addba_answer(f: *const u8, length: usize, own: *const u8, out: *mut AddbaAnswer) -> bool {
    if f.is_null() || own.is_null() || out.is_null() {
        return false;
    }
    // SAFETY: as itl_ba_parse_addba_request
    let (f, own) = unsafe { (bytes(f, length), bytes(own, 6)) };
    match parse_addba_answer(f, own) {
        Some(r) => {
            // SAFETY: as above
            unsafe { out.write(r) };
            true
        }
        None => false,
    }
}

/// parseDelba(): both outputs are written only on success
#[no_mangle]
pub unsafe extern "C" fn itl_ba_parse_delba(
    f: *const u8,
    length: usize,
    own: *const u8,
    peer_was_sender: *mut bool,
    tid: *mut u8,
) -> bool {
    if f.is_null() || own.is_null() || peer_was_sender.is_null() || tid.is_null() {
        return false;
    }
    // SAFETY: as itl_ba_parse_addba_request; the two outputs are writable
    let (f, own) = unsafe { (bytes(f, length), bytes(own, 6)) };
    match parse_delba(f, own) {
        Some((sender, t)) => {
            // SAFETY: as above
            unsafe {
                peer_was_sender.write(sender);
                tid.write(t);
            }
            true
        }
        None => false,
    }
}

/// isAddbaFrame(): exactly the frames the driver writes, an answer or a request
#[no_mangle]
pub unsafe extern "C" fn itl_ba_is_addba_frame(f: *const u8, length: usize) -> bool {
    // SAFETY: the caller passes `length` readable bytes at `f`
    let f = unsafe { bytes(f, length) };
    !f.is_empty() && f.len() == ADDBA_LENGTH && f[0] == 0xd0 && f[24] == 3 && (f[25] == 0 || f[25] == 1)
}

/// isDelbaFrame()
#[no_mangle]
pub unsafe extern "C" fn itl_ba_is_delba_frame(f: *const u8, length: usize) -> bool {
    // SAFETY: the caller passes `length` readable bytes at `f`
    let f = unsafe { bytes(f, length) };
    !f.is_empty() && f.len() == DELBA_LENGTH && f[0] == 0xd0 && f[24] == 3 && f[25] == 2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(action: u8, len: usize) -> Vec<u8> {
        let mut f = vec![0u8; len];
        f[0] = 0xd0;
        f[4..10].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        f[10..16].copy_from_slice(&[7, 8, 9, 10, 11, 12]);
        f[24] = 3;
        f[25] = action;
        f
    }

    #[test]
    fn request_fields() {
        let own = [1, 2, 3, 4, 5, 6];
        let mut f = frame(0, 33);
        f[26] = 9;
        let params: u16 = 1 | 2 | (5 << 2) | (200 << 6);
        f[27..29].copy_from_slice(&params.to_le_bytes());
        f[31..33].copy_from_slice(&(0x123u16 << 4).to_le_bytes());
        let r = parse_addba_request(&f, &own).unwrap();
        assert_eq!((r.token, r.tid, r.immediate, r.amsdu, r.window, r.ssn), (9, 5, true, true, 64, 0x123));
        assert!(parse_addba_request(&f, &[0; 6]).is_none());
        f[27] = 0x3c; // tid 15
        assert!(parse_addba_request(&f, &own).is_none());
    }

    #[test]
    fn delba_direction() {
        let own = [1, 2, 3, 4, 5, 6];
        let mut f = frame(2, 28);
        f[26..28].copy_from_slice(&((3u16 << 12) | (1 << 11)).to_le_bytes());
        assert_eq!(parse_delba(&f, &own), Some((true, 3)));
        assert!(parse_delba(&f[..27], &own).is_none());
    }
}
