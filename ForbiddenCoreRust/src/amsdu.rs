//! A-MSDU packing for AWDL data (AWDLAmsdu.hpp): the MPDU length arithmetic, the limits check, the check of a built A-MSDU
//! before it goes to the firmware, and the builder. The C++ these replace is the reference; the one difference is that a
//! length that would overflow makes a result 0 (refused) instead of wrapping around.

const SUB_HEADER: usize = 14; // DA, SA, length (big-endian)
const QOS_HEADER: usize = 26; // 802.11 data header + QoS control
const FCS: usize = 4;
const DATA_HEADER: usize = 24;
const MAX_SUBFRAMES: u32 = 2;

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

/// The `count` lengths at `lengths`, or None for a null pointer with a non-zero count
///
/// # Safety
/// Unless `count` is 0 or `lengths` is null, `lengths` points to `count` readable values.
unsafe fn lengths_of<'a>(lengths: *const usize, count: u32) -> Option<&'a [usize]> {
    if count == 0 {
        return Some(&[]);
    }
    if lengths.is_null() {
        return None;
    }
    // SAFETY: the caller's contract above
    Some(unsafe { core::slice::from_raw_parts(lengths, count as usize) })
}

fn mpdu_length(lengths: &[usize]) -> usize {
    let mut total = QOS_HEADER;
    for (i, &len) in lengths.iter().enumerate() {
        if len <= DATA_HEADER {
            return 0;
        }
        let sub = SUB_HEADER + (len - DATA_HEADER);
        let padding = if i + 1 < lengths.len() { pad(sub) } else { 0 };
        total = match total.checked_add(sub).and_then(|t| t.checked_add(padding)) {
            Some(t) => t,
            None => return 0,
        };
    }
    total.checked_add(FCS).unwrap_or(0)
}

/// amsduMpduLength(): the MPDU length (FCS included) of an A-MSDU of frames with these lengths, 0 if any is too short
#[no_mangle]
pub unsafe extern "C" fn itl_amsdu_mpdu_length(lengths: *const usize, count: u32) -> usize {
    // SAFETY: the caller passes `count` lengths
    match unsafe { lengths_of(lengths, count) } {
        Some(l) => mpdu_length(l),
        None => 0,
    }
}

fn may_use(l: &AmsduLimits, tid: u8) -> bool {
    tid < 8 && l.peer_agreed && (l.firmware_tids & (1u32 << tid)) != 0 && l.firmware_size != 0
}

/// amsduAllowed()
#[no_mangle]
pub unsafe extern "C" fn itl_amsdu_allowed(l: *const AmsduLimits, tid: u8, lengths: *const usize, count: u32) -> bool {
    // SAFETY: the caller passes readable limits or null
    let Some(l) = (unsafe { l.as_ref() }) else { return false };
    if count < 2 || count > MAX_SUBFRAMES || !may_use(l, tid) {
        return false;
    }
    // SAFETY: the caller passes `count` lengths
    let Some(lengths) = (unsafe { lengths_of(lengths, count) }) else { return false };
    allowed(l, lengths)
}

fn allowed(l: &AmsduLimits, lengths: &[usize]) -> bool {
    let mpdu = mpdu_length(lengths);
    if mpdu == 0 {
        return false;
    }
    let body = mpdu - QOS_HEADER - FCS;
    body <= l.firmware_size as usize && mpdu <= l.max_mpdu && mpdu - FCS <= l.tx_buffer
}

/// amsduRoomForNext(): the longest next frame (24-byte header included) that may still join, or 0
#[no_mangle]
pub unsafe extern "C" fn itl_amsdu_room_for_next(l: *const AmsduLimits, tid: u8, lengths: *const usize, count: u32) -> usize {
    // SAFETY: the caller passes readable limits or null
    let Some(l) = (unsafe { l.as_ref() }) else { return 0 };
    if count < 1 || count + 1 > MAX_SUBFRAMES || !may_use(l, tid) {
        return 0;
    }
    // SAFETY: the caller passes `count` lengths
    let Some(lengths) = (unsafe { lengths_of(lengths, count) }) else { return 0 };
    room_for_next(l, lengths)
}

/// `lengths` is not empty
fn room_for_next(l: &AmsduLimits, lengths: &[usize]) -> usize {
    let now = mpdu_length(lengths);
    if now == 0 {
        return 0;
    }
    // Adding a frame of total length L (body L - 24): the current last subframe gets its padding, then 14 + body.
    let last_sub = SUB_HEADER + (lengths[lengths.len() - 1] - DATA_HEADER);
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
pub unsafe extern "C" fn itl_amsdu_well_formed(f: *const u8, length: usize, max_subframes: u32) -> bool {
    if f.is_null() || length < QOS_HEADER + SUB_HEADER + 1 {
        return false;
    }
    // SAFETY: the caller passes `length` readable bytes at `f`
    well_formed(unsafe { core::slice::from_raw_parts(f, length) }, max_subframes)
}

/// `f` is at least QOS_HEADER + SUB_HEADER + 1 bytes
fn well_formed(f: &[u8], max_subframes: u32) -> bool {
    let length = f.len();
    if f[0] != 0x88 || (f[1] & 0x03) != 0 || (f[24] & 0x80) == 0 || (f[4] & 1) != 0 {
        return false;
    }
    let mut at = QOS_HEADER;
    let mut n = 0u32;
    while at < length {
        n = n.saturating_add(1);
        if length - at < SUB_HEADER || n > max_subframes {
            return false;
        }
        if f[at..at + 6] != f[4..10] || f[at + 6..at + 12] != f[10..16] {
            return false;
        }
        let body = (usize::from(f[at + 12]) << 8) | usize::from(f[at + 13]);
        if body == 0 || body > length - at - SUB_HEADER {
            return false;
        }
        at += SUB_HEADER + body;
        if at < length {
            at += pad(SUB_HEADER + body);
            if at >= length {
                return false; // padding is only ever followed by another subframe; the last one has none
            }
        }
    }
    at == length && n >= 2
}

/// buildAmsdu(): one QoS data MPDU carrying `count` frames as A-MSDU subframes. Returns its length without FCS, or 0 with
/// nothing written if a frame isn't a candidate, the headers differ or it doesn't fit `capacity`.
#[no_mangle]
pub unsafe extern "C" fn itl_amsdu_build(frames: *const *const u8, lengths: *const usize, count: u32, tid: u8, sequence: u16, out: *mut u8, capacity: usize) -> usize {
    if frames.is_null() || lengths.is_null() || out.is_null() || count < 1 || count > 8 || tid >= 8 {
        return 0;
    }
    // SAFETY: the caller passes `count` frame pointers and `count` lengths
    let (ptrs, lens) = unsafe { (core::slice::from_raw_parts(frames, count as usize), core::slice::from_raw_parts(lengths, count as usize)) };
    let mut frames: [&[u8]; 8] = [&[]; 8];
    for i in 0..count as usize {
        if ptrs[i].is_null() || lens[i] <= DATA_HEADER {
            return 0;
        }
        // SAFETY: frame i has lens[i] readable bytes
        frames[i] = unsafe { core::slice::from_raw_parts(ptrs[i], lens[i]) };
    }
    // SAFETY: the caller passes `capacity` writable bytes at `out`, apart from the frames
    let out = unsafe { core::slice::from_raw_parts_mut(out, capacity) };
    build(&frames[..count as usize], lens, tid, sequence, out)
}

/// `frames` holds 1 to 8 frames, each longer than DATA_HEADER, and `lens` their lengths. Writes nothing when it returns 0.
fn build(frames: &[&[u8]], lens: &[usize], tid: u8, sequence: u16, out: &mut [u8]) -> usize {
    let first = frames[0];
    for f in frames {
        // plain no-DS unicast data
        if f[0] != 0x08 || (f[1] & 0x03) != 0 || (f[4] & 1) != 0 {
            return 0;
        }
        // the same receiver, transmitter and BSSID
        if first[4..22] != f[4..22] {
            return 0;
        }
    }
    let mpdu = mpdu_length(lens);
    if mpdu == 0 || mpdu - FCS > out.len() {
        return 0;
    }
    let o = &mut out[..mpdu - FCS];
    o[..DATA_HEADER].copy_from_slice(&first[..DATA_HEADER]);
    o[0] = 0x88;
    let seq_ctl = (sequence & 0xfff) << 4;
    o[22] = seq_ctl as u8;
    o[23] = (seq_ctl >> 8) as u8;
    o[24] = (tid & 7) | 0x80;
    o[25] = 0;
    let mut at = QOS_HEADER;
    for (i, f) in frames.iter().enumerate() {
        let body = f.len() - DATA_HEADER;
        o[at..at + 6].copy_from_slice(&f[4..10]); // DA = addr1 (no-DS)
        o[at + 6..at + 12].copy_from_slice(&f[10..16]); // SA = addr2
        o[at + 12] = (body >> 8) as u8;
        o[at + 13] = body as u8;
        o[at + SUB_HEADER..at + SUB_HEADER + body].copy_from_slice(&f[DATA_HEADER..]);
        at += SUB_HEADER + body;
        if i + 1 < frames.len() {
            let p = pad(SUB_HEADER + body);
            for b in &mut o[at..at + p] {
                *b = 0;
            }
            at += p;
        }
    }
    at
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
        let ptrs = [a.as_ptr(), b.as_ptr()];
        let lens = [a.len(), b.len()];
        let mut out = [0u8; 400];
        unsafe {
            let n = itl_amsdu_build(ptrs.as_ptr(), lens.as_ptr(), 2, 5, 7, out.as_mut_ptr(), out.len());
            assert_eq!(n, itl_amsdu_mpdu_length(lens.as_ptr(), 2) - FCS);
            assert!(itl_amsdu_well_formed(out.as_ptr(), n, 2));
            assert!(!itl_amsdu_well_formed(out.as_ptr(), n - 1, 2));
            assert!(!itl_amsdu_well_formed(out.as_ptr(), n, 1));
            assert_eq!(itl_amsdu_build(ptrs.as_ptr(), lens.as_ptr(), 2, 5, 7, out.as_mut_ptr(), n - 1), 0);
        }
    }

    #[test]
    fn absurd_lengths_are_refused() {
        let lens = [usize::MAX, usize::MAX];
        unsafe {
            assert_eq!(itl_amsdu_mpdu_length(lens.as_ptr(), 2), 0);
        }
    }
}
