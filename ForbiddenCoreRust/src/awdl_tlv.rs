//! Readers for the TLVs of AWDL action frames received from other devices: the Rust form of the walks in
//! AWDLObservation.hpp, AWDLPeerSchedule.hpp and AWDLPeerProbe.hpp, step for step, including which refusal leaves what
//! untouched. A TLV is a type byte, a 16-bit little-endian length and the value; in an action frame they start at byte 40.

use crate::dot11::take_tlv;
use crate::ffi::{Bytes, Out};

const FIRST_TLV: usize = 40;

/// countActionTLVs(): `counts` has 256 entries, one per TLV type. Stops quietly at the first TLV that doesn't fit.
#[no_mangle]
pub extern "C" fn itl_awdl_count_action_tlvs(counts: Option<&mut [u32; 256]>, f: Bytes) {
    let Some(counts) = counts else { return };
    count_action_tlvs(counts, f.or_empty());
}

fn count_action_tlvs(counts: &mut [u32; 256], f: &[u8]) {
    let Some(mut rest) = f.get(FIRST_TLV..) else { return };
    while let Some((ty, _)) = take_tlv(&mut rest) {
        let c = &mut counts[usize::from(ty)];
        *c = c.wrapping_add(1);
    }
}

/// digestActionTLVs(): how many TLVs of `ty` there are, a hash of their values and their total length.
#[no_mangle]
pub extern "C" fn itl_awdl_digest_action_tlvs(f: Bytes, ty: u8, digest: Option<Out<u32>>, total: Option<Out<u32>>) -> u32 {
    let (Some(digest), Some(total)) = (digest, total) else { return 0 };
    let Some(tlvs) = f.or_empty().get(FIRST_TLV..) else { return 0 };
    let (n, d, t) = digest_tlvs(tlvs, ty);
    digest.write(d);
    total.write(t);
    n
}

/// (count, digest, total length) of the TLVs of type `ty`
fn digest_tlvs(mut tlvs: &[u8], ty: u8) -> (u32, u32, u32) {
    let (mut n, mut h, mut total) = (0u32, 2_166_136_261u32, 0u32);
    while let Some((kind, value)) = take_tlv(&mut tlvs) {
        if kind == ty {
            n += 1;
            total = total.wrapping_add(value.len() as u32);
            for &b in value {
                h ^= u32::from(b);
                h = h.wrapping_mul(16_777_619);
            }
        }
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
pub extern "C" fn itl_awdl_peer_slots_from_action(f: Bytes, out: Option<Out<PeerSlots>>) -> bool {
    let Some(out) = out else { return false };
    match peer_slots_from_action(f.or_empty()) {
        Some(s) => {
            out.write(s);
            true
        }
        None => false,
    }
}

fn peer_slots_from_action(f: &[u8]) -> Option<PeerSlots> {
    let mut rest = f.get(FIRST_TLV..)?;
    while let Some((ty, value)) = take_tlv(&mut rest) {
        if ty == 18 {
            let mut s = PeerSlots { channel6: 0, channel149: 0, channel44: 0, channel36: 0, off: 0, other: 0 };
            for channel in value.get(6..6 + 32)?.iter().step_by(2) {
                match channel {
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
pub extern "C" fn itl_awdl_peer_sync_from_action(f: Bytes, out: Option<Out<PeerSyncInfo>>, bad_sequence: Option<Out<bool>>) -> bool {
    let (info, bad) = match out {
        Some(_) => peer_sync_from_action(f.or_empty()),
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
    let mut info = PeerSyncInfo {
        aw_counter: 0,
        down_counter_tu: 0,
        aw_period_tu: 0,
        channels: [0; SEQ_ENTRIES],
        aw_ext_tu: 0,
        aw_common_tu: 0,
        presence_mode: 0,
    };
    let (mut have_sync, mut have_seq) = (false, false);
    let mut rest = f.get(FIRST_TLV..).unwrap_or(&[]);
    while let Some((ty, value)) = take_tlv(&mut rest) {
        if ty == 18 {
            // Accept the two-byte layouts used by the local and captured schedules.
            let Some((header, entries)) = value.split_first_chunk::<6>() else { return (None, true) };
            let Some(entries) = entries.first_chunk::<{ 2 * SEQ_ENTRIES }>() else { return (None, true) };
            let layout = header[1];
            if have_seq || (layout != 1 && layout != 3) || *header != [(SEQ_ENTRIES - 1) as u8, layout, 0, 3, 0xff, 0xff] {
                return (None, true);
            }
            for (to, entry) in info.channels.iter_mut().zip(entries.chunks_exact(2)) {
                let &[first, second] = entry else { continue };
                if first == 0xff && second == 0xff {
                    continue;
                }
                let (channel, op_class) = if layout == 1 { (second, 0) } else { (first, second) };
                if channel != 0 {
                    let class_ok = if channel <= 14 { (81..=84).contains(&op_class) } else { (115..=130).contains(&op_class) };
                    if channel > 177 || (layout == 3 && !class_ok) {
                        return (None, true);
                    }
                }
                *to = channel;
            }
            have_seq = true;
        } else if let (4, Some(v)) = (ty, value.first_chunk::<31>()) {
            info.down_counter_tu = u16::from_le_bytes([v[1], v[2]]);
            info.aw_period_tu = u16::from_le_bytes([v[5], v[6]]);
            info.aw_counter = u16::from_le_bytes([v[29], v[30]]);
            info.aw_ext_tu = u16::from_le_bytes([v[11], v[12]]);
            info.aw_common_tu = u16::from_le_bytes([v[13], v[14]]);
            info.presence_mode = v[27];
            have_sync = v[27] == 4
                && (8..=64).contains(&info.aw_period_tu)
                && u32::from(info.down_counter_tu) <= u32::from(info.aw_period_tu) * 4;
        }
    }
    // a TLV that ends after the frame
    if let [ty, _, _, ..] = rest {
        return (None, *ty == 18);
    }
    (Some(info).filter(|_| have_sync && have_seq), false)
}

/// masterIndicationWellFormed(): a complete run of TLVs ending exactly at `length` that holds an election v2 TLV (type 24,
/// at least 28 bytes).
#[no_mangle]
pub extern "C" fn itl_awdl_master_indication_well_formed(source: Bytes) -> bool {
    master_indication_well_formed(source.or_empty())
}

fn master_indication_well_formed(mut tlvs: &[u8]) -> bool {
    let mut election = false;
    while !tlvs.is_empty() {
        let Some((ty, value)) = take_tlv(&mut tlvs) else { return false };
        election |= ty == 24 && value.len() >= 28;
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
        assert_eq!(digest_tlvs(&f[FIRST_TLV..], 18).0, 0);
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
        let (n, d, b) = digest_tlvs(&f[FIRST_TLV..], 2);
        assert_eq!((n, b), (2, 3));
        assert_ne!(d, 0);
    }
}

/// readServiceUpdateIndicator() (AWDLServiceMerge.hpp): bytes 3 and 4 of TLV 6's value, little-endian. False when a
/// TLV before it doesn't fit, or there is none; `sui` is written only on success.
#[no_mangle]
pub extern "C" fn itl_awdl_read_service_update_indicator(f: Bytes, sui: Option<Out<u16>>) -> bool {
    let Some(sui) = sui else { return false };
    let f = f.or_empty();
    match service_update_indicator(f) {
        Some(v) => {
            sui.write(v);
            true
        }
        None => false,
    }
}

fn service_update_indicator(f: &[u8]) -> Option<u16> {
    let mut rest = f.get(FIRST_TLV..)?;
    while let Some((ty, value)) = take_tlv(&mut rest) {
        if let (6, &[_, _, _, low, high, ..]) = (ty, value) {
            return Some(u16::from_le_bytes([low, high]));
        }
    }
    None
}
