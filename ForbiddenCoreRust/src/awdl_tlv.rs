//! Readers for the TLVs of AWDL action frames received from other devices: the Rust form of the walks in
//! AWDLObservation.hpp, AWDLPeerSchedule.hpp and AWDLPeerProbe.hpp, step for step, including which refusal leaves what
//! untouched. A TLV is a type byte, a 16-bit little-endian length and the value; in an action frame they start at byte 40.

const FIRST_TLV: usize = 40;

fn tlv16(f: &[u8], at: usize) -> usize {
    usize::from(f[at]) | (usize::from(f[at + 1]) << 8)
}

unsafe fn frame<'a>(p: *const u8, len: usize) -> &'a [u8] {
    core::slice::from_raw_parts(p, len)
}

/// countActionTLVs(): `counts` has 256 entries, one per TLV type. Stops quietly at the first TLV that doesn't fit.
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_count_action_tlvs(counts: *mut u32, f: *const u8, length: usize) {
    if counts.is_null() || f.is_null() || length < FIRST_TLV {
        return;
    }
    let f = frame(f, length);
    let mut offset = FIRST_TLV;
    while length - offset >= 3 {
        let count = tlv16(f, offset + 1);
        if count > length - offset - 3 {
            return;
        }
        let c = counts.add(usize::from(f[offset]));
        *c = (*c).wrapping_add(1);
        offset += 3 + count;
    }
}

/// digestActionTLVs(): how many TLVs of `ty` there are, a hash of their values and their total length.
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_digest_action_tlvs(f: *const u8, length: usize, ty: u8, digest: *mut u32, bytes: *mut u32) -> u32 {
    if f.is_null() || digest.is_null() || bytes.is_null() || length < FIRST_TLV {
        return 0;
    }
    let f = frame(f, length);
    let (mut n, mut h, mut total) = (0u32, 2_166_136_261u32, 0u32);
    let mut offset = FIRST_TLV;
    while length - offset >= 3 {
        let count = tlv16(f, offset + 1);
        if count > length - offset - 3 {
            break;
        }
        if f[offset] == ty {
            n += 1;
            total = total.wrapping_add(count as u32);
            for &b in &f[offset + 3..offset + 3 + count] {
                h ^= u32::from(b);
                h = h.wrapping_mul(16_777_619);
            }
        }
        offset += 3 + count;
    }
    *digest = if n != 0 { h } else { 0 };
    *bytes = total;
    n
}

/// struct PeerSlots in AWDLObservation.hpp
#[repr(C)]
pub struct PeerSlots {
    pub channel6: u8,
    pub channel149: u8,
    pub channel44: u8,
    pub channel36: u8,
    pub off: u8,
    pub other: u8,
}

/// peerSlotsFromAction(): how a peer divides its 16 slots, from TLV 18. `out` is written only when true.
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_peer_slots_from_action(f: *const u8, length: usize, out: *mut PeerSlots) -> bool {
    if f.is_null() || out.is_null() || length < FIRST_TLV {
        return false;
    }
    let f = frame(f, length);
    let mut i = FIRST_TLV;
    while i + 3 <= length {
        let value = tlv16(f, i + 1);
        if i + 3 + value > length {
            return false;
        }
        if f[i] == 18 {
            if value < 6 + 32 {
                return false;
            }
            let mut s = PeerSlots { channel6: 0, channel149: 0, channel44: 0, channel36: 0, off: 0, other: 0 };
            for n in 0..16 {
                match f[i + 3 + 6 + 2 * n] {
                    6 => s.channel6 += 1,
                    149 => s.channel149 += 1,
                    44 => s.channel44 += 1,
                    36 => s.channel36 += 1,
                    0 => s.off += 1,
                    _ => s.other += 1,
                }
            }
            *out = s;
            return true;
        }
        i += 3 + value;
    }
    false
}

const SEQ_ENTRIES: usize = 16;

/// struct PeerSyncInfo in AWDLPeerSchedule.hpp
#[repr(C)]
pub struct PeerSyncInfo {
    pub aw_counter: u16,
    pub down_counter_tu: u16,
    pub aw_period_tu: u16,
    pub channels: [u8; SEQ_ENTRIES],
    pub aw_ext_tu: u16,
    pub aw_common_tu: u16,
    pub presence_mode: u8,
}

/// peerSyncFromAction(): the AW counter, down counter and period from TLV 4 and the 16 channels from TLV 18. Anything
/// unexpected is refused and `out` is untouched. `bad_sequence` (may be null) says a TLV 18 was seen and not accepted.
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_peer_sync_from_action(f: *const u8, length: usize, out: *mut PeerSyncInfo, bad_sequence: *mut bool) -> bool {
    if !bad_sequence.is_null() {
        *bad_sequence = false;
    }
    if f.is_null() || out.is_null() || length < FIRST_TLV {
        return false;
    }
    let f = frame(f, length);
    let mut info = PeerSyncInfo { aw_counter: 0, down_counter_tu: 0, aw_period_tu: 0, channels: [0; SEQ_ENTRIES], aw_ext_tu: 0, aw_common_tu: 0, presence_mode: 0 };
    let (mut have_sync, mut have_seq) = (false, false);
    let mut i = FIRST_TLV;
    while i + 3 <= length {
        let n = tlv16(f, i + 1);
        if f[i] == 18 && !bad_sequence.is_null() {
            *bad_sequence = true;
        }
        if i + 3 + n > length {
            return false;
        }
        let v = &f[i + 3..i + 3 + n];
        let v16 = |at: usize| u16::from(v[at]) | (u16::from(v[at + 1]) << 8);
        if f[i] == 4 && n >= 31 {
            info.down_counter_tu = v16(1);
            info.aw_period_tu = v16(5);
            info.aw_counter = v16(29);
            info.aw_ext_tu = v16(11);
            info.aw_common_tu = v16(13);
            info.presence_mode = v[27];
            have_sync = v[27] == 4 && info.aw_period_tu >= 8 && info.aw_period_tu <= 64 && u32::from(info.down_counter_tu) <= u32::from(info.aw_period_tu) * 4;
        } else if f[i] == 18 {
            // Accept the two-byte layouts used by the local and captured schedules.
            if have_seq || n < 6 + 2 * SEQ_ENTRIES || v[0] != (SEQ_ENTRIES - 1) as u8 || (v[1] != 1 && v[1] != 3) || v[2] != 0 || v[3] != 3 || v[4] != 0xff || v[5] != 0xff {
                return false;
            }
            for k in 0..SEQ_ENTRIES {
                let (first, second) = (v[6 + 2 * k], v[7 + 2 * k]);
                if first == 0xff && second == 0xff {
                    continue;
                }
                let channel = if v[1] == 1 { second } else { first };
                let op_class = if v[1] == 3 { second } else { 0 };
                if channel != 0 {
                    let class_ok = if channel <= 14 { (81..=84).contains(&op_class) } else { (115..=130).contains(&op_class) };
                    if channel > 177 || (v[1] == 3 && !class_ok) {
                        return false;
                    }
                }
                info.channels[k] = channel;
            }
            have_seq = true;
            if !bad_sequence.is_null() {
                *bad_sequence = false;
            }
        }
        i += 3 + n;
    }
    if !have_sync || !have_seq {
        return false;
    }
    core::ptr::write(out, info);
    true
}

/// masterIndicationWellFormed(): a complete run of TLVs ending exactly at `length` that holds an election v2 TLV (type 24,
/// at least 28 bytes).
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_master_indication_well_formed(source: *const u8, length: usize) -> bool {
    if source.is_null() || length == 0 {
        return false;
    }
    let f = frame(source, length);
    let mut election = false;
    let mut offset = 0;
    while offset < length {
        if length - offset < 3 {
            return false;
        }
        let count = tlv16(f, offset + 1);
        if count > length - offset - 3 {
            return false;
        }
        election |= f[offset] == 24 && count >= 28;
        offset += 3 + count;
    }
    election
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cut_tlvs_are_safe() {
        let mut f = vec![0u8; FIRST_TLV];
        f.extend_from_slice(&[18, 0xff, 0xff, 1, 2]);
        let mut counts = [0u32; 256];
        let mut s = PeerSlots { channel6: 0, channel149: 0, channel44: 0, channel36: 0, off: 0, other: 0 };
        let (mut d, mut b) = (0u32, 0u32);
        unsafe {
            itl_awdl_count_action_tlvs(counts.as_mut_ptr(), f.as_ptr(), f.len());
            assert_eq!(counts[18], 0);
            assert!(!itl_awdl_peer_slots_from_action(f.as_ptr(), f.len(), &mut s));
            assert_eq!(itl_awdl_digest_action_tlvs(f.as_ptr(), f.len(), 18, &mut d, &mut b), 0);
            assert!(!itl_awdl_master_indication_well_formed(f.as_ptr().add(FIRST_TLV), f.len() - FIRST_TLV));
        }
    }

    #[test]
    fn counts_and_digest() {
        let mut f = vec![0u8; FIRST_TLV];
        f.extend_from_slice(&[2, 2, 0, 7, 8, 2, 1, 0, 9, 6, 0, 0]);
        let mut counts = [0u32; 256];
        let (mut d, mut b) = (0u32, 0u32);
        unsafe {
            itl_awdl_count_action_tlvs(counts.as_mut_ptr(), f.as_ptr(), f.len());
            assert_eq!((counts[2], counts[6]), (2, 1));
            assert_eq!(itl_awdl_digest_action_tlvs(f.as_ptr(), f.len(), 2, &mut d, &mut b), 2);
        }
        assert_eq!(b, 3);
        assert_ne!(d, 0);
    }
}
