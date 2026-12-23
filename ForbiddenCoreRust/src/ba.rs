//! The readers for Block Ack action frames received from other devices: the Rust form of parseAddbaRequest(),
//! parseAddbaAnswer(), parseDelba(), isAddbaFrame() and isDelbaFrame() in include/AWDLBlockAck.hpp, step for step,
//! including which refusal leaves the caller's output untouched. The frames are 802.11 management frames
//! (0xd0 in byte 0, receiver at 4, transmitter at 10, BSSID at 16), category 3 (Block Ack) at byte 24.

use crate::ffi::{Bytes, Out};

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

/// The first N bytes of a management action frame of category 3 and `action`, to `own`
fn ba_action<'a, const N: usize>(f: &'a [u8], own: &[u8; 6], action: u8) -> Option<&'a [u8; N]> {
    let h = f.first_chunk::<26>()?;
    if h[0] != 0xd0 || h[4..10] != *own || h[24] != 3 || h[25] != action {
        return None;
    }
    f.first_chunk()
}

fn parse_addba_request(f: &[u8], own: &[u8; 6]) -> Option<AddbaRequest> {
    let f = ba_action::<ADDBA_LENGTH>(f, own, 0)?;
    let params = u16::from_le_bytes([f[27], f[28]]);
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
        ssn: u16::from_le_bytes([f[31], f[32]]) >> 4,
    })
}

fn parse_addba_answer(f: &[u8], own: &[u8; 6]) -> Option<AddbaAnswer> {
    let f = ba_action::<ADDBA_LENGTH>(f, own, 1)?;
    let params = u16::from_le_bytes([f[29], f[30]]);
    Some(AddbaAnswer {
        token: f[26],
        status: u16::from_le_bytes([f[27], f[28]]),
        tid: ((params >> 2) & 15) as u8,
        window: params >> 6,
        immediate: params & 2 != 0,
        amsdu: params & 1 != 0,
    })
}

fn parse_delba(f: &[u8], own: &[u8; 6]) -> Option<(bool, u8)> {
    let f = ba_action::<28>(f, own, 2)?;
    let params = u16::from_le_bytes([f[26], f[27]]);
    Some((params & (1 << 11) != 0, (params >> 12) as u8))
}

/// parseAddbaRequest(): `own` is the 6-byte address the frame must be sent to; `out` is written only on success
#[no_mangle]
pub extern "C" fn itl_ba_parse_addba_request(f: Bytes, own: Option<&[u8; 6]>, out: Option<Out<AddbaRequest>>) -> bool {
    let (Some(own), Some(out)) = (own, out) else { return false };
    let f = f.or_empty();
    match parse_addba_request(f, own) {
        Some(r) => {
            out.write(r);
            true
        }
        None => false,
    }
}

/// parseAddbaAnswer(): as above
#[no_mangle]
pub extern "C" fn itl_ba_parse_addba_answer(f: Bytes, own: Option<&[u8; 6]>, out: Option<Out<AddbaAnswer>>) -> bool {
    let (Some(own), Some(out)) = (own, out) else { return false };
    let f = f.or_empty();
    match parse_addba_answer(f, own) {
        Some(r) => {
            out.write(r);
            true
        }
        None => false,
    }
}

/// parseDelba(): both outputs are written only on success
#[no_mangle]
pub extern "C" fn itl_ba_parse_delba(
    f: Bytes,
    own: Option<&[u8; 6]>,
    peer_was_sender: Option<Out<bool>>,
    tid: Option<Out<u8>>,
) -> bool {
    let (Some(own), Some(peer_was_sender), Some(tid)) = (own, peer_was_sender, tid) else { return false };
    let f = f.or_empty();
    match parse_delba(f, own) {
        Some((sender, t)) => {
            peer_was_sender.write(sender);
            tid.write(t);
            true
        }
        None => false,
    }
}

/// isAddbaFrame(): exactly the frames the driver writes, an answer or a request
#[no_mangle]
pub extern "C" fn itl_ba_is_addba_frame(f: Bytes) -> bool {
    <&[u8; ADDBA_LENGTH]>::try_from(f.or_empty()).is_ok_and(|f| f[0] == 0xd0 && f[24] == 3 && f[25] <= 1)
}

/// isDelbaFrame()
#[no_mangle]
pub extern "C" fn itl_ba_is_delba_frame(f: Bytes) -> bool {
    <&[u8; DELBA_LENGTH]>::try_from(f.or_empty()).is_ok_and(|f| f[0] == 0xd0 && f[24] == 3 && f[25] == 2)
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
