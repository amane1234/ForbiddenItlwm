//! Readers for the TLVs of AWDL action frames received from other devices: the Rust form of the walks in
//! AWDLObservation.hpp, AWDLPeerSchedule.hpp and AWDLPeerProbe.hpp, step for step, including which refusal leaves what
//! untouched. A TLV is a type byte, a 16-bit little-endian length and the value; in an action frame they start at byte 40.

const FIRST_TLV: usize = 40;

fn tlv16(f: &[u8], at: usize) -> usize {
    usize::from(f[at]) | (usize::from(f[at + 1]) << 8)
}

use crate::ffi::{bytes, Out};

/// countActionTLVs(): `counts` has 256 entries, one per TLV type. Stops quietly at the first TLV that doesn't fit.
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_count_action_tlvs(counts: Option<&mut [u32; 256]>, f: *const u8, length: usize) {
    let Some(counts) = counts else { return };
    // SAFETY: the caller passes `length` readable bytes at `f`
    count_action_tlvs(counts, unsafe { bytes(f, length) });
}

fn count_action_tlvs(counts: &mut [u32; 256], f: &[u8]) {
    let length = f.len();
    let mut offset = FIRST_TLV;
    while offset + 3 <= length {
        let count = tlv16(f, offset + 1);
        if count > length - offset - 3 {
            return;
        }
        let c = &mut counts[usize::from(f[offset])];
        *c = c.wrapping_add(1);
        offset += 3 + count;
    }
}

/// digestActionTLVs(): how many TLVs of `ty` there are, a hash of their values and their total length.
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_digest_action_tlvs(f: *const u8, length: usize, ty: u8, digest: Option<Out<u32>>, total: Option<Out<u32>>) -> u32 {
    let (Some(digest), Some(total)) = (digest, total) else { return 0 };
    // SAFETY: the caller passes `length` readable bytes at `f`
    let f = unsafe { bytes(f, length) };
    if f.len() < FIRST_TLV {
        return 0;
    }
    let (n, d, t) = digest_action_tlvs(f, ty);
    digest.write(d);
    total.write(t);
    n
}

/// (count, digest, total length) of the TLVs of type `ty`
fn digest_action_tlvs(f: &[u8], ty: u8) -> (u32, u32, u32) {
    let length = f.len();
    let (mut n, mut h, mut total) = (0u32, 2_166_136_261u32, 0u32);
    let mut offset = FIRST_TLV;
    while offset + 3 <= length {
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
    (n, if n != 0 { h } else { 0 }, total)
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
pub unsafe extern "C" fn itl_awdl_peer_slots_from_action(f: *const u8, length: usize, out: Option<Out<PeerSlots>>) -> bool {
    let Some(out) = out else { return false };
    // SAFETY: the caller passes `length` readable bytes at `f`
    match peer_slots_from_action(unsafe { bytes(f, length) }) {
        Some(s) => {
            out.write(s);
            true
        }
        None => false,
    }
}

fn peer_slots_from_action(f: &[u8]) -> Option<PeerSlots> {
    let length = f.len();
    let mut i = FIRST_TLV;
    while i + 3 <= length {
        let value = tlv16(f, i + 1);
        if i + 3 + value > length {
            return None;
        }
        if f[i] == 18 {
            if value < 6 + 32 {
                return None;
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
            return Some(s);
        }
        i += 3 + value;
    }
    None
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
pub unsafe extern "C" fn itl_awdl_peer_sync_from_action(f: *const u8, length: usize, out: Option<Out<PeerSyncInfo>>, bad_sequence: Option<Out<bool>>) -> bool {
    let (info, bad) = match out {
        // SAFETY: the caller passes `length` readable bytes at `f`
        Some(_) => peer_sync_from_action(unsafe { bytes(f, length) }),
        None => (None, false),
    };
    if let Some(bad_sequence) = bad_sequence {
        bad_sequence.write(bad);
    }
    match (out, info) {
        (Some(out), Some(info)) => {
            out.write(info);
            true
        }
        _ => false,
    }
}

/// The schedule, and whether a TLV 18 was seen and not accepted (what `bad_sequence` ends up as)
fn peer_sync_from_action(f: &[u8]) -> (Option<PeerSyncInfo>, bool) {
    let length = f.len();
    let mut bad_sequence = false;
    let mut info = PeerSyncInfo { aw_counter: 0, down_counter_tu: 0, aw_period_tu: 0, channels: [0; SEQ_ENTRIES], aw_ext_tu: 0, aw_common_tu: 0, presence_mode: 0 };
    let (mut have_sync, mut have_seq) = (false, false);
    let mut i = FIRST_TLV;
    while i + 3 <= length {
        let n = tlv16(f, i + 1);
        if f[i] == 18 {
            bad_sequence = true;
        }
        if i + 3 + n > length {
            return (None, bad_sequence);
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
                return (None, bad_sequence);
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
                        return (None, bad_sequence);
                    }
                }
                info.channels[k] = channel;
            }
            have_seq = true;
            bad_sequence = false;
        }
        i += 3 + n;
    }
    if !have_sync || !have_seq {
        return (None, bad_sequence);
    }
    (Some(info), bad_sequence)
}

/// masterIndicationWellFormed(): a complete run of TLVs ending exactly at `length` that holds an election v2 TLV (type 24,
/// at least 28 bytes).
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_master_indication_well_formed(source: *const u8, length: usize) -> bool {
    // SAFETY: the caller passes `length` readable bytes at `source`; an empty run holds no election TLV
    master_indication_well_formed(unsafe { bytes(source, length) })
}

fn master_indication_well_formed(f: &[u8]) -> bool {
    let length = f.len();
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
        count_action_tlvs(&mut counts, &f);
        assert_eq!(counts[18], 0);
        assert!(peer_slots_from_action(&f).is_none());
        assert_eq!(digest_action_tlvs(&f, 18).0, 0);
        assert!(!master_indication_well_formed(&f[FIRST_TLV..]));
    }

    #[test]
    fn frames_shorter_than_the_header_have_no_tlvs() {
        let mut counts = [0u32; 256];
        for n in 0..FIRST_TLV + 3 {
            let f = vec![0xffu8; n];
            count_action_tlvs(&mut counts, &f);
            assert!(peer_slots_from_action(&f).is_none());
            assert!(matches!(peer_sync_from_action(&f), (None, false)));
            assert!(service_update_indicator(&f).is_none());
        }
        assert_eq!(counts, [0; 256]);
    }

    #[test]
    fn counts_and_digest() {
        let mut f = vec![0u8; FIRST_TLV];
        f.extend_from_slice(&[2, 2, 0, 7, 8, 2, 1, 0, 9, 6, 0, 0]);
        let mut counts = [0u32; 256];
        count_action_tlvs(&mut counts, &f);
        assert_eq!((counts[2], counts[6]), (2, 1));
        let (n, d, b) = digest_action_tlvs(&f, 2);
        assert_eq!((n, b), (2, 3));
        assert_ne!(d, 0);
    }
}

/// readServiceUpdateIndicator() (AWDLServiceMerge.hpp): bytes 3 and 4 of TLV 6's value, little-endian. False when a
/// TLV before it doesn't fit, or there is none; `sui` is written only on success.
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_read_service_update_indicator(f: *const u8, length: usize, sui: Option<Out<u16>>) -> bool {
    let Some(sui) = sui else { return false };
    // SAFETY: the caller passes `length` readable bytes at `f`
    let f = unsafe { bytes(f, length) };
    match service_update_indicator(f) {
        Some(v) => {
            sui.write(v);
            true
        }
        None => false,
    }
}

fn service_update_indicator(f: &[u8]) -> Option<u16> {
    let length = f.len();
    let mut offset = FIRST_TLV;
    while offset + 3 <= length {
        let n = tlv16(f, offset + 1);
        if n > length - offset - 3 {
            return None;
        }
        if f[offset] == 6 && n >= 5 {
            return Some(u16::from(f[offset + 6]) | (u16::from(f[offset + 7]) << 8));
        }
        offset += 3 + n;
    }
    None
}
