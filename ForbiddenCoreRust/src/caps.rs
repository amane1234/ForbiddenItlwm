//! The capability and operation elements that net80211 keeps for an access point (ieee80211_node.c): HT, VHT and HE, and
//! the rate set. The results go to the fields of struct ieee80211_node in C.
//!
//! The callers walk the elements and pass each with its length; a VHT or HE element that is too short is refused here, as in
//! the C, and so is a rate element that is longer than the frame says.

use crate::dot11::le16_at;
use crate::ffi::{Bytes, Out};
use crate::fw::le32;

// IEEE80211_HTCAP_*
const HT_CBW20_40: u16 = 0x0002;
const HT_GF: u16 = 0x0010;
const HT_SGI20: u16 = 0x0020;
const HT_SGI40: u16 = 0x0040;
const HT_LDPC: u16 = 0x0001;
const HT_TXSTBC: u16 = 0x0080;
const HT_RXSTBC: u16 = 0x0300;
const HT_DSSSCCK40: u16 = 0x1000;
/// the bits that need our own capability too
const HT_OURS: u16 = HT_CBW20_40 | HT_SGI40 | HT_SGI20 | HT_GF | HT_LDPC | HT_DSSSCCK40;

/// struct itl_ht_caps. `max_rxrate` has 10 bits.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HtCaps {
    pub caps: u16,
    pub max_rxrate: u16,
    pub ext_caps: u16,
    pub txbf_caps: u32,
    pub ampdu_param: u8,
    pub tx_mcs_set: u8,
    pub asel_caps: u8,
    pub rxmcs: [u8; 10],
}

/// struct itl_ht_operation
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HtOperation {
    pub primary_channel: u8,
    pub op0: u8,
    pub op1: u16,
    pub op2: u16,
    pub basic_mcs: [u8; 16],
}

fn ht_caps(data: &[u8], own: u16) -> Option<HtCaps> {
    let d: &[u8; 26] = data.try_into().ok()?;
    let word = |at: usize| u16::from_le_bytes([d[at], d[at + 1]]);
    let mut caps = word(0) & (own | !HT_OURS);
    if own & HT_TXSTBC == 0 {
        caps &= !HT_RXSTBC;
    }
    if own & HT_RXSTBC == 0 {
        caps &= !HT_TXSTBC;
    }
    let mut rxmcs = [0; 10];
    rxmcs.copy_from_slice(&d[3..13]);
    rxmcs[9] &= 0x1f; // MCS 77 to 79 are reserved
    Some(HtCaps {
        caps,
        max_rxrate: word(13) & 0x03ff,
        ext_caps: word(19),
        txbf_caps: le32(&d[21..]),
        ampdu_param: d[2],
        tx_mcs_set: d[15],
        asel_caps: d[25],
        rxmcs,
    })
}

fn ht_operation(data: &[u8]) -> Option<HtOperation> {
    let d: &[u8; 22] = data.try_into().ok()?;
    let mut basic_mcs = [0; 16];
    basic_mcs.copy_from_slice(&d[6..]);
    // op2 starts at byte 3, as in the C and in the drivers that read it
    Some(HtOperation {
        primary_channel: d[0],
        op0: d[1],
        op1: u16::from_le_bytes([d[2], d[3]]),
        op2: u16::from_le_bytes([d[3], d[4]]),
        basic_mcs,
    })
}

/// struct itl_vht_own: what this card can do
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VhtOwn {
    pub caps: u32,
    pub rx_mcs_map: u16,
    pub tx_mcs_map: u16,
    pub ht_caps: u16,
    /// IEEE80211_C_SUPPORTS_VHT_EXT_NSS_BW
    pub ext_nss_bw: bool,
}

/// struct itl_vht_caps: what both ends can do
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VhtCaps {
    pub caps: u32,
    pub rx_mcs_map: u16,
    pub rx_highest: u16,
    pub tx_mcs_map: u16,
    pub tx_highest: u16,
    /// the peer's own maximum MPDU length code, not the lower of both like in `caps`
    pub peer_max_mpdu: u8,
}

/// struct itl_vht_operation
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VhtOperation {
    pub width: u8,
    pub segment0: u8,
    pub segment1: u8,
    pub basic_mcs: u16,
}

// IEEE80211_VHTCAP_*
const VHT_MAX_MPDU: u32 = 0x0000_0003;
const VHT_WIDTH: u32 = 0x0000_000c;
const VHT_WIDTH_160: u32 = 0x0000_0004;
const VHT_WIDTH_80P80: u32 = 0x0000_0008;
const VHT_RXLDPC: u32 = 0x0000_0010;
const VHT_SGI_80: u32 = 0x0000_0020;
const VHT_SGI_160: u32 = 0x0000_0040;
const VHT_TXSTBC: u32 = 0x0000_0080;
const VHT_RXSTBC: u32 = 0x0000_0700;
const VHT_SU_BEAMFORMER: u32 = 0x0000_0800;
const VHT_SU_BEAMFORMEE: u32 = 0x0000_1000;
const VHT_BEAMFORMEE_STS: u32 = 0x0000_e000;
const VHT_SOUNDING: u32 = 0x0007_0000;
const VHT_TXOP_PS: u32 = 0x0020_0000;
const VHT_HTC: u32 = 0x0040_0000;
const VHT_AMPDU_EXPONENT: u32 = 0x0380_0000;
const VHT_LINK_ADAPTATION: u32 = 0x0c00_0000;
const VHT_ANTENNA_PATTERNS: u32 = 0x3000_0000;
const VHT_EXT_NSS_BW: u32 = 0xc000_0000;
const VHT_HIGHEST_EXT_NSS_BW: u16 = 1 << 13;
const MCS_NOT_SUPPORTED: u16 = 3;

/// The lower of the two values of a field; both are in place, so they compare like the values.
fn lower(a: u32, b: u32, field: u32) -> u32 {
    (a & field).min(b & field)
}

/// The 2-bit MCS support of each number of streams: the lower one, or not supported when it is for one of them
fn common_mcs(peer: u16, own: u16) -> u16 {
    (0..16).step_by(2).fold(0, |map, shift| {
        let (peer, own) = (peer >> shift & 3, own >> shift & 3);
        let both = if peer == MCS_NOT_SUPPORTED || own == MCS_NOT_SUPPORTED { MCS_NOT_SUPPORTED } else { peer.min(own) };
        map | both << shift
    })
}

/// ieee80211_setup_vhtcaps(), after net80211 of FreeBSD
fn vht_caps(peer: u32, own: &VhtOwn, ht_caps: u16) -> u32 {
    let own = own.caps;
    // fields that are the lower of both
    let mut caps = [
        VHT_MAX_MPDU,
        VHT_RXLDPC,
        VHT_SGI_80,
        VHT_SGI_160,
        VHT_SU_BEAMFORMER,
        VHT_SU_BEAMFORMEE,
        VHT_TXOP_PS,
        VHT_HTC,
        VHT_AMPDU_EXPONENT,
    ]
    .iter()
    .fold(0, |caps, &field| caps | lower(own, peer, field));

    // the width of the peer, as far as this card has it
    let mut width = peer & VHT_WIDTH;
    if width == VHT_WIDTH_80P80 && own & VHT_WIDTH_80P80 == 0 {
        width = VHT_WIDTH_160;
    }
    if width == VHT_WIDTH_160 && own & VHT_WIDTH_160 == 0 {
        width = 0;
    }
    caps |= width.min(own & VHT_WIDTH);

    // Send STBC if the peer receives it, receive it if the peer sends it. (The peer's bit is compared with our number of
    // streams, so that is at most 1.) No sending without receiving.
    let receive = ht_caps & HT_RXSTBC != 0 && own & VHT_RXSTBC != 0 && peer & VHT_TXSTBC != 0;
    if receive {
        caps |= 0x100;
        if ht_caps & HT_TXSTBC != 0 && peer & VHT_RXSTBC != 0 {
            caps |= own & VHT_TXSTBC;
        }
    }

    // fields that mean nothing without another one
    if caps & VHT_SU_BEAMFORMEE != 0 {
        caps |= lower(own, peer, VHT_BEAMFORMEE_STS);
    }
    if caps & VHT_SU_BEAMFORMER != 0 {
        // The C also reads the MU beamformer bit here, but sets the SU bit for it, which is set already.
        caps |= lower(own, peer, VHT_SOUNDING);
    }
    if caps & VHT_HTC != 0 {
        caps |= lower(own, peer, VHT_LINK_ADAPTATION);
    }
    // 1 when the pattern doesn't change: the higher one
    caps | (own | peer) & VHT_ANTENNA_PATTERNS
}

fn vht(element: &[u8], own: &VhtOwn) -> Option<VhtCaps> {
    let e = body::<12>(element)?;
    let word = |at: usize| u16::from_le_bytes([e[at], e[at + 1]]);
    let (mut caps, mut tx_highest) = (vht_caps(le32(e), own, own.ht_caps), word(10));
    if own.ext_nss_bw {
        caps |= VHT_EXT_NSS_BW;
    } else {
        tx_highest &= !VHT_HIGHEST_EXT_NSS_BW;
    }
    Some(VhtCaps {
        caps,
        rx_mcs_map: common_mcs(word(4), own.tx_mcs_map),
        rx_highest: word(6),
        tx_mcs_map: common_mcs(word(8), own.rx_mcs_map),
        tx_highest,
        peer_max_mpdu: (le32(e) & VHT_MAX_MPDU) as u8,
    })
}

/// The first N bytes of the value of an element that starts at its ID, if it is at least that long
fn body<const N: usize>(element: &[u8]) -> Option<&[u8; N]> {
    let length = usize::from(*element.get(1)?);
    element.get(2..2 + length)?.first_chunk()
}

const HE_PHY_WIDTH_160: u8 = 0x08;
const HE_PHY_WIDTH_80P80: u8 = 0x10;
const HE_PHY_PPE_PRESENT: u8 = 0x80;
const HE_FIXED: usize = 17;
/// IEEE80211_HE_PPE_THRES_MAX_LEN
const HE_PPE_MAX: usize = 25;

/// struct itl_he_caps: `valid` is false, and the rest that of no element, for one that is cut
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeCaps {
    /// struct ieee80211_he_cap_elem: 6 bytes of MAC and 11 of PHY capabilities
    pub fixed: [u8; HE_FIXED],
    /// struct ieee80211_he_mcs_nss_supp: the receive and transmit maps for 80, 160 and 80+80 MHz
    pub mcs: [u8; 12],
    pub ppe: [u8; HE_PPE_MAX],
    pub valid: bool,
}

/// `data` is what follows the extension ID, here and in he_operation()
fn he_caps(data: &[u8]) -> Option<HeCaps> {
    let mut out = HeCaps { fixed: [0; HE_FIXED], mcs: [0xff; 12], ppe: [0; HE_PPE_MAX], valid: true };
    let (fixed, mut rest) = data.split_first_chunk::<HE_FIXED>()?;
    out.fixed = *fixed;
    let (width, ppe_present) = (fixed[6], fixed[6 + 6] & HE_PHY_PPE_PRESENT != 0);
    for (present, map) in [true, width & HE_PHY_WIDTH_160 != 0, width & HE_PHY_WIDTH_80P80 != 0]
        .into_iter()
        .zip(out.mcs.chunks_exact_mut(4))
    {
        if present {
            let (first, next) = rest.split_first_chunk::<4>()?;
            map.copy_from_slice(first);
            rest = next;
        }
    }
    if ppe_present {
        let header = *rest.first()?;
        // for each RU size in the bitmap and each stream two thresholds of 3 bits, after the 7 bits of the header
        let pairs = (header & 0x78).count_ones() as usize * (1 + usize::from(header & 7));
        let size = (pairs * 6 + 7).div_ceil(8);
        out.ppe.get_mut(..size)?.copy_from_slice(rest.get(..size)?);
    }
    Some(out)
}

/// struct itl_he_operation
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeOperation {
    pub params: u32,
    pub mcs_nss: u16,
    /// the VHT operation (3 bytes), co-hosted BSS (1) and 6 GHz (5) fields that `params` says there are
    pub optional: [u8; 9],
    pub valid: bool,
}

fn he_operation(data: &[u8]) -> Option<HeOperation> {
    let (fixed, rest) = data.split_first_chunk::<6>()?;
    let params = le32(fixed);
    let has = |bit: u32, size: usize| if params & bit != 0 { size } else { 0 };
    let size = has(0x4000, 3) + has(0x8000, 1) + has(0x2_0000, 5);
    let mut out =
        HeOperation { params, mcs_nss: u16::from_le_bytes([fixed[4], fixed[5]]), optional: [0; 9], valid: true };
    out.optional.get_mut(..size)?.copy_from_slice(rest.get(..size)?);
    Some(out)
}

/// IEEE80211_RATE_MAXSIZE
const MAX_RATES: usize = 15;

/// struct itl_rates, struct ieee80211_rateset
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rates {
    pub count: u8,
    pub rates: [u8; MAX_RATES],
}

/// The rates of the two elements. True: there were more than fit.
fn rates(rates: &[u8], extended: &[u8]) -> (Rates, bool) {
    let list = |e: &'_ [u8]| -> usize { e.get(1).map_or(0, |&n| usize::from(n)).min(e.len().saturating_sub(2)) };
    let mut out = Rates::default();
    let mut all = rates.iter().skip(2).take(list(rates)).chain(extended.iter().skip(2).take(list(extended)));
    for (to, &rate) in out.rates.iter_mut().zip(&mut all) {
        *to = rate;
        out.count += 1;
    }
    (out, all.next().is_some())
}

/// ieee80211_setup_htcaps(): `data` is the value of the element. False: not 26 bytes.
#[no_mangle]
pub extern "C" fn itl_ht_caps_read(data: Bytes, own: u16, out: Option<Out<HtCaps>>) -> bool {
    let (Some(caps), Some(out)) = (ht_caps(data.or_empty(), own), out) else { return false };
    out.write(caps);
    true
}

/// ieee80211_setup_htop(): as above, 22 bytes
#[no_mangle]
pub extern "C" fn itl_ht_operation_read(data: Bytes, out: Option<Out<HtOperation>>) -> bool {
    let (Some(op), Some(out)) = (ht_operation(data.or_empty()), out) else { return false };
    out.write(op);
    true
}

/// ieee80211_setup_vhtcaps(): `element` starts at the element ID
#[no_mangle]
pub extern "C" fn itl_vht_caps_read(element: Bytes, own: Option<&VhtOwn>, out: Option<Out<VhtCaps>>) -> bool {
    let (Some(own), Some(out)) = (own, out) else { return false };
    let Some(caps) = vht(element.or_empty(), own) else { return false };
    out.write(caps);
    true
}

/// ieee80211_setup_vhtopmode(): `element` starts at the element ID
#[no_mangle]
pub extern "C" fn itl_vht_operation_read(element: Bytes, out: Option<Out<VhtOperation>>) -> bool {
    let element = element.or_empty();
    let (Some(&[width, segment0, segment1, ..]), Some(basic_mcs), Some(out)) =
        (body::<5>(element), le16_at(element, 5), out)
    else {
        return false;
    };
    out.write(VhtOperation { width, segment0, segment1, basic_mcs });
    true
}

/// ieee80211_setup_hecaps(): `out` is always written
#[no_mangle]
pub extern "C" fn itl_he_caps_read(data: Bytes, out: Option<Out<HeCaps>>) {
    let none = HeCaps { fixed: [0; HE_FIXED], mcs: [0xff; 12], ppe: [0; HE_PPE_MAX], valid: false };
    if let Some(out) = out {
        out.write(he_caps(data.or_empty()).unwrap_or(none));
    }
}

/// ieee80211_setup_heop(): `out` is always written
#[no_mangle]
pub extern "C" fn itl_he_operation_read(data: Bytes, out: Option<Out<HeOperation>>) {
    let none = HeOperation { params: 0, mcs_nss: 0xffff, optional: [0; 9], valid: false };
    if let Some(out) = out {
        out.write(he_operation(data.or_empty()).unwrap_or(none));
    }
}

/// ieee80211_setup_rates(): the Supported Rates element and the extended one (or null). True: there were too many rates.
#[no_mangle]
pub extern "C" fn itl_rates_read(supported: Bytes, extended: Bytes, out: Option<Out<Rates>>) -> bool {
    let (set, too_many) = rates(supported.or_empty(), extended.or_empty());
    if let Some(out) = out {
        out.write(set);
    }
    too_many
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ht() {
        let mut d = [0xffu8; 26];
        assert_eq!(ht_caps(&d[..25], 0xffff), None);
        let c = ht_caps(&d, HT_LDPC | HT_TXSTBC).unwrap();
        assert_eq!(c.caps, 0xffff & !(HT_OURS & !HT_LDPC) & !HT_TXSTBC);
        assert_eq!((c.rxmcs[8], c.rxmcs[9], c.max_rxrate), (0xff, 0x1f, 0x3ff));
        d[2] = 3;
        d[3] = 4;
        d[4] = 5;
        let op = ht_operation(&d[..22]).unwrap();
        assert_eq!((op.op1, op.op2, op.basic_mcs), (0x0403, 0x0504, [0xff; 16]));
    }

    #[test]
    fn vht_widths_and_streams() {
        let own = VhtOwn { caps: VHT_WIDTH_160, rx_mcs_map: 0xfffa, tx_mcs_map: 0xfffe, ht_caps: 0, ext_nss_bw: false };
        assert_eq!(vht_caps(VHT_WIDTH_80P80, &own, 0), VHT_WIDTH_160);
        assert_eq!(vht_caps(VHT_WIDTH_80P80, &VhtOwn { caps: 0, ..own }, 0), 0);
        let mut e = vec![191, 12, 0, 0, 0, 0, 0xfa, 0xff, 1, 0, 0xf9, 0xff, 2, 0x20];
        let v = vht(&e, &own).unwrap();
        assert_eq!((v.rx_mcs_map, v.tx_mcs_map, v.rx_highest, v.tx_highest), (0xfffe, 0xfff9, 1, 2));
        e[1] = 11;
        assert_eq!(vht(&e, &own), None);
    }

    #[test]
    fn he() {
        let mut d = vec![0u8; 17];
        d[6] = HE_PHY_WIDTH_160;
        d[12] = HE_PHY_PPE_PRESENT;
        d.extend([1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(he_caps(&d), None);
        d.push(0x79); // four RU sizes, two streams: 8 pairs, 55 bits
        d.extend([0xee; 6]);
        let c = he_caps(&d).unwrap();
        assert_eq!((c.mcs, &c.ppe[..8]), ([1, 2, 3, 4, 5, 6, 7, 8, 255, 255, 255, 255], &[0x79, 238, 238, 238, 238, 238, 238, 0][..]));
        assert_eq!(he_caps(&d[..d.len() - 1]), None);
        let mut op = vec![0, 0xc0, 2, 9, 0xfc, 0xff];
        op.extend([1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(he_operation(&op).unwrap().optional, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(he_operation(&op[..14]), None);
    }

    #[test]
    fn rate_sets() {
        let (r, more) = rates(&[1, 2, 0x82, 0x84], &[50, 1, 12]);
        assert_eq!((r.count, &r.rates[..4], more), (3, &[0x82, 0x84, 12, 0][..], false));
        let long: Vec<u8> = [1, 14].into_iter().chain(1..=14).collect();
        let (r, more) = rates(&long, &[50, 2, 20, 21]);
        assert_eq!((r.count, r.rates[14], more), (15, 20, true));
        assert_eq!(rates(&[1, 200, 3], &[]), (Rates { count: 1, rates: { let mut a = [0; 15]; a[0] = 3; a } }, false));
    }
}
