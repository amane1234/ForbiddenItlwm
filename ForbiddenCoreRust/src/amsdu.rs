//! A-MSDU packing for AWDL data (AWDLAmsdu.hpp): the MPDU length arithmetic, the limits check, the check of a built A-MSDU
//! before it goes to the firmware, and the builder. The C++ these replace is the reference; the one difference is that a
//! length that would overflow makes a result 0 (refused) instead of wrapping around.

use crate::ffi::{write, Bytes, BytesMut, Slice};
use core::cell::Cell;

const SUB_HEADER: usize = 14; // DA, SA, length (big-endian)
const QOS_HEADER: usize = 26; // 802.11 data header + QoS control
const FCS: usize = 4;
const DATA_HEADER: usize = 24;
const MAX_SUBFRAMES: usize = 2;

fn pad(sub: usize) -> usize {
    (4 - (sub & 3)) & 3
}

/// struct AmsduLimits in AWDLAmsdu.hpp
#[repr(C)]
pub struct AmsduLimits {
    pub peer_agreed: bool,
    pub firmware_tids: u32,
    pub firmware_size: u32,
    pub max_mpdu: usize,
    pub tx_buffer: usize,
}

/// The lengths, or None for a null pointer with a non-zero count
fn lengths_of(lengths: Slice<'_, usize>) -> Option<&[usize]> {
    if lengths.len() == 0 {
        return Some(&[]);
    }
    lengths.get()
}

fn mpdu_length(lengths: impl Iterator<Item = usize>) -> usize {
    let (mut total, mut padding) = (QOS_HEADER + FCS, 0);
    for len in lengths {
        if len <= DATA_HEADER {
            return 0;
        }
        let sub = SUB_HEADER + (len - DATA_HEADER);
        // the subframe before this one is padded, the last one isn't
        total = match total.checked_add(padding).and_then(|t| t.checked_add(sub)) {
            Some(t) => t,
            None => return 0,
        };
        padding = pad(sub);
    }
    total
}

/// amsduMpduLength(): the MPDU length (FCS included) of an A-MSDU of frames with these lengths, 0 if any is too short
#[no_mangle]
pub extern "C" fn itl_amsdu_mpdu_length(lengths: Slice<usize>) -> usize {
    lengths_of(lengths).map_or(0, |lengths| mpdu_length(lengths.iter().copied()))
}

fn may_use(l: &AmsduLimits, tid: u8) -> bool {
    tid < 8 && l.peer_agreed && (l.firmware_tids & (1u32 << tid)) != 0 && l.firmware_size != 0
}

/// amsduAllowed()
#[no_mangle]
pub extern "C" fn itl_amsdu_allowed(l: Option<&AmsduLimits>, tid: u8, lengths: Slice<usize>) -> bool {
    let Some(l) = l else { return false };
    if lengths.len() < 2 || lengths.len() > MAX_SUBFRAMES || !may_use(l, tid) {
        return false;
    }
    let Some(lengths) = lengths_of(lengths) else { return false };
    allowed(l, lengths)
}

fn allowed(l: &AmsduLimits, lengths: &[usize]) -> bool {
    let mpdu = mpdu_length(lengths.iter().copied());
    if mpdu == 0 {
        return false;
    }
    let body = mpdu - QOS_HEADER - FCS;
    body <= l.firmware_size as usize && mpdu <= l.max_mpdu && mpdu - FCS <= l.tx_buffer
}

/// amsduRoomForNext(): the longest next frame (24-byte header included) that may still join, or 0
#[no_mangle]
pub extern "C" fn itl_amsdu_room_for_next(l: Option<&AmsduLimits>, tid: u8, lengths: Slice<usize>) -> usize {
    let Some(l) = l else { return 0 };
    if lengths.len() < 1 || lengths.len() >= MAX_SUBFRAMES || !may_use(l, tid) {
        return 0;
    }
    let Some(lengths) = lengths_of(lengths) else { return 0 };
    room_for_next(l, lengths)
}

fn room_for_next(l: &AmsduLimits, lengths: &[usize]) -> usize {
    let now = mpdu_length(lengths.iter().copied());
    if now == 0 {
        return 0;
    }
    // Adding a frame of total length L (body L - 24): the current last subframe gets its padding, then 14 + body.
    let Some(last) = lengths.last() else { return 0 };
    let last_sub = SUB_HEADER + (last - DATA_HEADER);
    let base = match now.checked_add(pad(last_sub)).and_then(|b| b.checked_add(SUB_HEADER)) {
        Some(b) => b,
        None => return 0,
    };
    let mut limit = l.max_mpdu;
    let by_buffer = l.tx_buffer.saturating_add(FCS);
    if by_buffer < limit {
        limit = by_buffer;
    }
    let by_body = (l.firmware_size as usize).saturating_add(QOS_HEADER + FCS);
    if by_body < limit {
        limit = by_body;
    }
    if limit <= base {
        return 0;
    }
    (limit - base) + DATA_HEADER
}

/// amsduWellFormed(): `f` is an A-MSDU we built: QoS data with the A-MSDU bit, 2..max_subframes subframes that exactly
/// fill it, each addressed as the MPDU, non-empty, padded between.
#[no_mangle]
pub extern "C" fn itl_amsdu_well_formed(f: Bytes, max_subframes: u32) -> bool {
    well_formed(f.or_empty(), max_subframes)
}

fn well_formed(f: &[u8], max_subframes: u32) -> bool {
    let Some((h, mut rest)) = f.split_first_chunk::<QOS_HEADER>() else { return false };
    if h[0] != 0x88 || (h[1] & 0x03) != 0 || (h[24] & 0x80) == 0 || (h[4] & 1) != 0 {
        return false;
    }
    let mut n = 0u32;
    while !rest.is_empty() {
        n = n.saturating_add(1);
        let Some((sub, after)) = rest.split_first_chunk::<SUB_HEADER>() else { return false };
        if n > max_subframes || sub[..12] != h[4..16] {
            return false;
        }
        let body = usize::from(u16::from_be_bytes([sub[12], sub[13]]));
        let Some(after) = after.get(body..).filter(|_| body != 0) else { return false };
        rest = after;
        if !rest.is_empty() {
            // padding is only ever followed by another subframe; the last one has none
            let Some(next) = rest.get(pad(SUB_HEADER + body)..).filter(|next| !next.is_empty()) else { return false };
            rest = next;
        }
    }
    n >= 2
}

/// buildAmsdu(): one QoS data MPDU carrying the frames (1 to 8) as A-MSDU subframes. Returns its length without FCS, or 0
/// with nothing written if a frame isn't a candidate, the headers differ or it doesn't fit `out`.
#[no_mangle]
pub extern "C" fn itl_amsdu_build(frames: Slice<Bytes>, tid: u8, sequence: u16, out: BytesMut) -> usize {
    let (Some(frames), Some(out)) = (frames.get(), out.get()) else { return 0 };
    if frames.len() > 8 || tid >= 8 {
        return 0;
    }
    build(frames, tid, sequence, out)
}

/// Writes nothing when it returns 0
fn build(frames: &[Bytes], tid: u8, sequence: u16, out: &[Cell<u8>]) -> usize {
    let Some(first) = frames.first().and_then(|f| f.or_empty().first_chunk::<DATA_HEADER>()) else { return 0 };
    for f in frames {
        // plain no-DS unicast data
        let Some(h) = f.or_empty().first_chunk::<DATA_HEADER>() else { return 0 };
        if h[0] != 0x08 || (h[1] & 0x03) != 0 || (h[4] & 1) != 0 {
            return 0;
        }
        // the same receiver, transmitter and BSSID
        if first[4..22] != h[4..22] {
            return 0;
        }
    }
    // 0 as well when a frame has no body
    let Some(length) = mpdu_length(frames.iter().map(|f| f.or_empty().len())).checked_sub(FCS) else { return 0 };
    let Some((qos_header, mut rest)) = out.get(..length).and_then(|o| o.split_first_chunk::<QOS_HEADER>()) else {
        return 0;
    };
    let mut header = [0; QOS_HEADER];
    header[..DATA_HEADER].copy_from_slice(first);
    header[0] = 0x88;
    header[22..24].copy_from_slice(&((sequence & 0xfff) << 4).to_le_bytes());
    header[24] = (tid & 7) | 0x80;
    write(qos_header, &header);
    let mut padding = 0;
    for f in frames {
        // these all succeed: `length` is the sum of what is taken here
        let Some((h, body)) = f.or_empty().split_first_chunk::<DATA_HEADER>() else { return 0 };
        let Some((gap, after)) = rest.split_at_checked(padding) else { return 0 };
        let Some((sub, after)) = after.split_first_chunk::<SUB_HEADER>() else { return 0 };
        let Some((to, after)) = after.split_at_checked(body.len()) else { return 0 };
        gap.iter().for_each(|b| b.set(0));
        write(&sub[..12], &h[4..16]); // DA = addr1 (no-DS), SA = addr2
        write(&sub[12..], &(body.len() as u16).to_be_bytes());
        write(to, body);
        rest = after;
        padding = pad(SUB_HEADER + body.len());
    }
    length
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(len: usize) -> Vec<u8> {
        let mut f = vec![0u8; len];
        f[0] = 0x08;
        f[4..10].copy_from_slice(&[2, 1, 1, 1, 1, 1]);
        f[10..16].copy_from_slice(&[2, 2, 2, 2, 2, 2]);
        f
    }

    #[test]
    fn build_and_check() {
        let (a, b) = (frame(61), frame(100));
        let frames = [Bytes::from(&a[..]), Bytes::from(&b[..])];
        let lens = [a.len(), b.len()];
        let mut out = [0u8; 400];
        let n = build(&frames, 5, 7, crate::ffi::cells(&mut out));
        assert_eq!(n, mpdu_length(lens.into_iter()) - FCS);
        assert!(well_formed(&out[..n], 2));
        assert!(!well_formed(&out[..n - 1], 2));
        assert!(!well_formed(&out[..n], 1));
        assert_eq!(build(&frames, 5, 7, crate::ffi::cells(&mut out[..n - 1])), 0);
    }

    #[test]
    fn absurd_lengths_are_refused() {
        assert_eq!(mpdu_length([usize::MAX, usize::MAX].into_iter()), 0);
    }
}
