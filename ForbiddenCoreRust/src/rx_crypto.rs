//! What net80211 reads from a protected frame before and after the decryption: the packet number of the CCMP or TKIP
//! header with the replay check (ieee80211_ccmp_get_pn(), ieee80211_tkip_get_tsc(), ieee80211_input_hwdecrypt()), and the
//! management MIC element of BIP (ieee80211_bip_decap()). The ciphers and the keys stay in C.
//!
//! The C compared the length of the whole packet, which may be more than the contiguous bytes that it read. Here the
//! header and the IV must be in the bytes passed.

use crate::dot11::{
    header_length, move_header, tid, FC1_MORE_DATA, FC1_PROTECTED, FC1_PWR_MGT, FC1_RETRY, HEADER, TYPE_DATA, TYPE_MASK,
};
use crate::ffi::{read, write, Bytes, BytesMut, Out};
use core::cell::Cell;

/// CCMP and TKIP headers: an IV and an extended IV
const IV_SIZE: usize = 8;
const EXT_IV: u8 = 0x20;
const MMIE_SIZE: usize = 18;

// itl_rx_pn(): the counter to compare with, 0..=15 for a TID
pub const COUNTER_MGMT: i32 = 16;
pub const COUNTER_NONE: i32 = -1;

// itl_rx_hwdecrypt()
pub const HWDECRYPT_BAD: i32 = -1;
pub const HWDECRYPT_REPLAY: i32 = -2;

// itl_bip_open()
pub const BIP_OK: i32 = 0;
pub const BIP_REPLAY: i32 = 1;
pub const BIP_BAD: i32 = 2;

/// ieee80211_bip_frame: the additional authenticated data of BIP
const AAD_SIZE: usize = 20;

/// struct itl_bip
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bip {
    pub ipn: u64,
    pub aad: [u8; AAD_SIZE],
    pub mic: [u8; 8],
}

/// The longest header, with address 4, QoS and HT control fields, and the CCMP or TKIP header
const LONGEST: usize = HEADER + 6 + 2 + 4 + IV_SIZE;

/// The replay counter and the packet number of a frame with a CCMP or TKIP header
fn packet_number(frame: &[u8], tkip: bool) -> Option<(i32, u64)> {
    let fc = *frame.first_chunk::<2>()?;
    let iv = frame.get(header_length(fc)..)?.first_chunk::<IV_SIZE>()?;
    if iv[3] & EXT_IV == 0 {
        return None;
    }
    // TKIP has no counter for management frames
    let counter = if tkip || fc[0] & TYPE_MASK == TYPE_DATA { i32::from(tid(frame)?) } else { COUNTER_MGMT };
    let low = if tkip { [iv[2], iv[0]] } else { [iv[0], iv[1]] };
    Some((counter, u64::from_le_bytes([low[0], low[1], iv[4], iv[5], iv[6], iv[7], 0, 0])))
}

/// ieee80211_input_hwdecrypt() for one key
fn hwdecrypt(frame: &[Cell<u8>], tkip: bool, same_pn: bool, tids: &mut [u64; 16], mgmt: &mut u64) -> i32 {
    let Some(fc) = read::<2>(frame) else { return HWDECRYPT_BAD };
    if fc[1] & FC1_PROTECTED == 0 {
        // the hardware has removed the IV and checked for replays
        return 0;
    }
    let mut front = [0; LONGEST];
    for (to, from) in front.iter_mut().zip(frame) {
        *to = from.get();
    }
    let front = front.get(..frame.len()).unwrap_or(&front);
    let Some((counter, pn)) = packet_number(front, tkip) else { return HWDECRYPT_BAD };
    let last = usize::try_from(counter).ok().and_then(|c| tids.get_mut(c)).unwrap_or(mgmt);
    // the subframes of an A-MSDU that the hardware took apart have one PN
    if pn < *last || (pn == *last && !same_pn) {
        return HWDECRYPT_REPLAY;
    }
    if let Some(flags) = frame.get(1) {
        flags.set(fc[1] & !FC1_PROTECTED);
    }
    if move_header(frame, header_length(fc), IV_SIZE).is_none() {
        return HWDECRYPT_BAD;
    }
    *last = pn;
    IV_SIZE as i32
}

fn bip_open(frame: &[Cell<u8>], last: u64) -> Result<Bip, i32> {
    let Some((body, mmie_cells)) = frame.split_last_chunk::<MMIE_SIZE>() else { return Err(BIP_BAD) };
    let (Some(header), Some(mmie)) = (read::<HEADER>(body), read::<MMIE_SIZE>(mmie_cells)) else { return Err(BIP_BAD) };
    let ipn = u64::from_le_bytes([mmie[4], mmie[5], mmie[6], mmie[7], mmie[8], mmie[9], 0, 0]);
    if ipn <= last {
        return Err(BIP_REPLAY);
    }
    let mut out = Bip { ipn, aad: [0; AAD_SIZE], mic: [0; 8] };
    out.mic.copy_from_slice(&mmie[10..]);
    write(&mmie_cells[10..], &[0; 8]);
    out.aad[0] = header[0];
    out.aad[1] = header[1] & !(FC1_RETRY | FC1_PWR_MGT | FC1_MORE_DATA);
    out.aad[2..].copy_from_slice(&header[4..22]);
    Ok(out)
}

/// The packet number of a CCMP (or TKIP) frame. Returns which counter it must be above, COUNTER_*, and writes `pn` unless
/// that is COUNTER_NONE: the frame is cut or has no extended IV.
#[no_mangle]
pub extern "C" fn itl_rx_pn(frame: Bytes, tkip: bool, pn: Option<Out<u64>>) -> i32 {
    match (packet_number(frame.or_empty(), tkip), pn) {
        (Some((counter, number)), Some(pn)) => {
            pn.write(number);
            counter
        }
        _ => COUNTER_NONE,
    }
}

/// A frame that the hardware decrypted: checks its packet number against the counters, records it and moves the header
/// over the IV. Returns how many bytes to strip from the front (0: the IV is gone already), or HWDECRYPT_*.
#[no_mangle]
pub extern "C" fn itl_rx_hwdecrypt(
    frame: BytesMut,
    tkip: bool,
    same_pn: bool,
    tids: Option<&mut [u64; 16]>,
    mgmt: Option<&mut u64>,
) -> i32 {
    match (frame.get(), tids, mgmt) {
        (Some(frame), Some(tids), Some(mgmt)) => hwdecrypt(frame, tkip, same_pn, tids, mgmt),
        _ => HWDECRYPT_BAD,
    }
}

/// A management frame with a MMIE at its end: checks the packet number, takes the MIC out (its bytes are 0 afterwards, as
/// the MIC is computed) and builds the additional authenticated data. BIP_*; `out` is written for BIP_OK.
#[no_mangle]
pub extern "C" fn itl_bip_open(frame: BytesMut, last: u64, out: Option<Out<Bip>>) -> i32 {
    let (Some(frame), Some(out)) = (frame.get(), out) else { return BIP_BAD };
    match bip_open(frame, last) {
        Ok(bip) => {
            out.write(bip);
            BIP_OK
        }
        Err(e) => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::cells;

    fn data_frame(pn: u8) -> Vec<u8> {
        let mut f = vec![0x88, 0x42];
        f.extend(2..24u8);
        f.extend([5, 0]);
        f.extend([pn, 0, 0, EXT_IV, 0, 0, 0, 1]);
        f.extend([0xaa; 4]);
        f
    }

    #[test]
    fn replays() {
        let (mut tids, mut mgmt) = ([0u64; 16], 0u64);
        let mut f = data_frame(7);
        assert_eq!(hwdecrypt(cells(&mut f), false, false, &mut tids, &mut mgmt), 8);
        assert_eq!((tids[5], mgmt), (1 << 40 | 7, 0));
        assert_eq!((f[8], f[9], f[10], f[8 + 24], f[34]), (0x88, 0x02, 2, 5, 0xaa));
        assert_eq!(hwdecrypt(cells(&mut data_frame(7)), false, false, &mut tids, &mut mgmt), HWDECRYPT_REPLAY);
        assert_eq!(hwdecrypt(cells(&mut data_frame(7)), false, true, &mut tids, &mut mgmt), 8);
        assert_eq!(hwdecrypt(cells(&mut data_frame(6)), false, true, &mut tids, &mut mgmt), HWDECRYPT_REPLAY);
        // TKIP has the low bytes elsewhere
        assert_eq!(packet_number(&data_frame(7), true), Some((5, 1 << 40 | 7 << 8)));
    }

    #[test]
    fn cut_frames() {
        let f = data_frame(1);
        for n in 0..34 {
            assert_eq!(packet_number(&f[..n], false), None);
        }
        let mut no_ext_iv = f;
        no_ext_iv[29] = 0;
        assert_eq!(packet_number(&no_ext_iv, false), None);
    }

    #[test]
    fn bip() {
        let mut f: Vec<u8> = (0..24).collect();
        f[1] = 0xff;
        f.extend([1, 2]);
        f.extend([76, 16, 4, 0, 9, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(bip_open(cells(&mut f.clone()), 9), Err(BIP_REPLAY));
        for n in 0..42 {
            assert_eq!(bip_open(cells(&mut f.clone()[..n]), 0), Err(BIP_BAD));
        }
        let b = bip_open(cells(&mut f), 8).unwrap();
        assert_eq!((b.ipn, b.mic, b.aad[1], b.aad[2], b.aad[19]), (9, [1, 2, 3, 4, 5, 6, 7, 8], 0xc7, 4, 21));
        assert_eq!(f[36..], [0; 8]);
    }
}
