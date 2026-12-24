//! The fixed fields of the management and control frames that net80211 answers (ieee80211_input.c): authentication,
//! deauthentication and disassociation, the ADDBA, DELBA and SA Query action frames, BlockAckReq, the EDCA parameters and
//! the channel switch announcement. What the frames lead to stays in C.

use crate::dot11::le16_at;
use crate::ffi::{Bytes, Out};

const CATEGORY_BA: u8 = 3;
const CATEGORY_SA_QUERY: u8 = 8;

// itl_action_kind()
pub const ACTION_OTHER: u32 = 0;
pub const ACTION_ADDBA_REQUEST: u32 = 1;
pub const ACTION_ADDBA_RESPONSE: u32 = 2;
pub const ACTION_DELBA: u32 = 3;
pub const ACTION_SA_QUERY_REQUEST: u32 = 4;
pub const ACTION_SA_QUERY_RESPONSE: u32 = 5;
/// less than a category and an action
pub const ACTION_SHORT: u32 = 6;

/// struct itl_mgmt_auth
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Auth {
    pub algorithm: u16,
    pub sequence: u16,
    pub status: u16,
}

/// struct itl_mgmt_addba: a request (`ssn` is the first sequence number) or a response (`status`)
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Addba {
    pub token: u8,
    pub tid: u8,
    pub status: u16,
    pub params: u16,
    pub window: u16,
    pub timeout: u16,
    pub ssn: u16,
}

/// struct itl_mgmt_delba
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delba {
    pub tid: u8,
    /// the peer is the sender of the data
    pub initiator: bool,
    pub reason: u16,
}

/// struct itl_bar: the TIDs of a BlockAckReq and their first sequence numbers
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bar {
    pub count: u32,
    pub tid: [u8; 16],
    pub ssn: [u16; 16],
}
const BAR_MULTI_TID: u16 = 0x0002;

/// struct itl_edca_ac, struct ieee80211_edca_ac_params
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EdcaAc {
    pub ecwmin: u8,
    pub ecwmax: u8,
    pub aifsn: u8,
    pub txoplimit: u16,
    pub acm: u8,
}

/// struct itl_edca
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Edca {
    pub update_count: u8,
    pub ac: [EdcaAc; 4],
}

// itl_csa_read()
pub const CSA_NONE: u32 = 0;
/// an announcement that isn't followed, or other elements that change the channel
pub const CSA_IGNORE: u32 = 1;
pub const CSA_SWITCH: u32 = 2;

/// struct itl_csa
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Csa {
    pub channel: u8,
    pub count: u8,
    pub mode: u8,
    /// 0: no word about the new width, 1: at most 40 MHz, 2: at least 80 MHz, `center` its 80 MHz group's, 3: 20 MHz
    pub wide: u8,
    pub center: u8,
}
const CSA_COUNT_MIN: u8 = 2;

pub fn action_kind(body: &[u8]) -> u32 {
    let Some(&[category, action]) = body.first_chunk() else { return ACTION_SHORT };
    match (category, action) {
        (CATEGORY_BA, 0) => ACTION_ADDBA_REQUEST,
        (CATEGORY_BA, 1) => ACTION_ADDBA_RESPONSE,
        (CATEGORY_BA, 2) => ACTION_DELBA,
        (CATEGORY_SA_QUERY, 0) => ACTION_SA_QUERY_REQUEST,
        (CATEGORY_SA_QUERY, 1) => ACTION_SA_QUERY_RESPONSE,
        _ => ACTION_OTHER,
    }
}

/// The bytes after the category and the action
fn addba(body: &[u8], response: bool) -> Option<Addba> {
    let b = body.first_chunk::<9>()?;
    let word = |at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
    let (status, params, timeout, ssn) =
        if response { (word(3), word(5), word(7), 0) } else { (0, word(3), word(5), word(7) >> 4) };
    Some(Addba {
        token: b[2],
        tid: (params >> 2 & 0xf) as u8,
        status,
        params,
        window: params >> 6,
        timeout,
        ssn,
    })
}

fn delba(body: &[u8]) -> Option<Delba> {
    let b = body.first_chunk::<6>()?;
    let params = u16::from_le_bytes([b[2], b[3]]);
    Some(Delba {
        tid: (params >> 12) as u8,
        initiator: params & 0x0800 != 0,
        reason: u16::from_le_bytes([b[4], b[5]]),
    })
}

/// ieee80211_recv_bar(): `body` starts at the BlockAckReq Control field
fn bar(body: &[u8]) -> Option<Bar> {
    let mut out = Bar { count: 0, tid: [0; 16], ssn: [0; 16] };
    let control = le16_at(body, 0)?;
    let first = (control >> 12) as u8;
    if control & BAR_MULTI_TID == 0 {
        out.count = 1;
        out.tid[0] = first;
        out.ssn[0] = le16_at(body, 2)? >> 4;
        return Some(out);
    }
    // PSMP: the control field has the number of TIDs less 1
    let count = usize::from(first) + 1;
    let records = body.get(2..2 + 4 * count)?;
    out.count = count as u32;
    for ((record, tid), ssn) in records.chunks_exact(4).zip(&mut out.tid).zip(&mut out.ssn) {
        *tid = record[1] >> 4;
        *ssn = u16::from_le_bytes([record[2], record[3]]) >> 4;
    }
    Some(out)
}

/// The EDCA parameters of an EDCA Parameter Set element, or those of a WMM parameter element (`wmm`). `element` starts at
/// the element ID.
fn edca(element: &[u8], wmm: bool) -> Option<Edca> {
    let length = usize::from(*element.get(1)?);
    let body = element.get(2..2 + length)?;
    // The C asked for 24 bytes of a WMM element, which has the OUI, a type, a subtype and a version first.
    let body = if wmm { body.first_chunk::<24>()?.get(6..)? } else { body };
    let body = body.first_chunk::<18>()?;
    let mut out = Edca { update_count: body[0] & 0xf, ..Edca::default() };
    for (ac, r) in out.ac.iter_mut().zip(body[2..].chunks_exact(4)) {
        *ac = EdcaAc {
            ecwmin: r[1] & 0xf,
            ecwmax: r[1] >> 4,
            aifsn: r[0] & 0xf,
            txoplimit: u16::from_le_bytes([r[2], r[3]]),
            acm: r[0] >> 4 & 1,
        };
    }
    Some(out)
}

/// The part of ieee80211_recv_csa() that reads the beacon: `elements` are all of its elements, `csa` is the announcement
/// among them (or empty). As mac80211's ieee80211_parse_ch_switch_ie() for the widths used here.
fn csa(elements: &[u8], csa: &[u8], is_2ghz: bool) -> Result<Csa, u32> {
    let mut left = elements;
    let mut other = false;
    let (mut extended, mut offset) = (None, None);
    let (mut wide, mut center) = (0, 0);
    while let Some((&[id, length], rest)) = left.split_first_chunk() {
        let length = usize::from(length);
        let (Some(body), Some(next)) = (rest.get(..length), rest.get(length..)) else { break };
        match id {
            // Extended Channel Switch Announcement, Secondary Channel Offset, Wide Bandwidth Channel Switch, Channel Switch
            // Wrapper (the wide one among its elements)
            60 => {
                other = true;
                extended = body.first_chunk::<4>();
            }
            62 => {
                other = true;
                offset = body.first();
            }
            194 => {
                other = true;
                (wide, center) = csa_width(body);
            }
            196 => {
                other = true;
                let mut inner = body;
                while let Some((&[id, length], rest)) = inner.split_first_chunk() {
                    let length = usize::from(length);
                    let (Some(body), Some(next)) = (rest.get(..length), rest.get(length..)) else { break };
                    if id == 194 {
                        (wide, center) = csa_width(body);
                    }
                    inner = next;
                }
            }
            _ => {}
        }
        left = next;
    }
    // The extended announcement alone counts too: the Mac says that it knows it.
    let (mode, channel, count) = match (csa.first_chunk(), extended) {
        (Some(&[_, _, mode, channel, count]), _) => (mode, channel, count),
        (None, Some(&[mode, _, channel, count])) if csa.is_empty() => (mode, channel, count),
        _ => return Err(if other || !csa.is_empty() { CSA_IGNORE } else { CSA_NONE }),
    };
    let in_band = if is_2ghz { (1..=14).contains(&channel) } else { (36..=177).contains(&channel) };
    let elsewhere = extended.is_some_and(|&[_, class, to, _]| to != channel || !class_in_band(class, is_2ghz));
    if elsewhere || mode > 1 || count < CSA_COUNT_MIN || !in_band {
        return Err(CSA_IGNORE);
    }
    let wide = match (wide, offset) {
        (2, _) => 2,
        (_, Some(0)) => 3,
        (1, _) | (_, Some(_)) => 1,
        _ => 0,
    };
    Ok(Csa { channel, count, mode, wide, center })
}

/// Whether an operating class may be of this band; its channel numbers are used again at 6 GHz. As cfg80211's
/// ieee80211_operating_class_to_band(), and one that it doesn't know may.
fn class_in_band(class: u8, is_2ghz: bool) -> bool {
    match class {
        81..=84 => is_2ghz,
        112 | 115..=130 => !is_2ghz,
        131..=137 | 180 => false,
        _ => true,
    }
}

/// A Wide Bandwidth Channel Switch element's body: Csa::wide and Csa::center
fn csa_width(body: &[u8]) -> (u8, u8) {
    match *body {
        [0, _, _, ..] => (1, 0),
        [1..=3, center, _, ..] => (2, center),
        _ => (0, 0),
    }
}

/// Writes a result that is there. False: the frame is too short.
fn give<T>(value: Option<T>, out: Option<Out<T>>) -> bool {
    match (value, out) {
        (Some(value), Some(out)) => {
            out.write(value);
            true
        }
        _ => false,
    }
}

/// The reason code of a deauthentication or disassociation frame. `body` is what follows the MAC header, here and below.
#[no_mangle]
pub extern "C" fn itl_mgmt_reason(body: Bytes, reason: Option<Out<u16>>) -> bool {
    give(le16_at(body.or_empty(), 0), reason)
}

#[no_mangle]
pub extern "C" fn itl_mgmt_auth(body: Bytes, out: Option<Out<Auth>>) -> bool {
    let auth = body.or_empty().first_chunk::<6>().map(|b| Auth {
        algorithm: u16::from_le_bytes([b[0], b[1]]),
        sequence: u16::from_le_bytes([b[2], b[3]]),
        status: u16::from_le_bytes([b[4], b[5]]),
    });
    give(auth, out)
}

/// ACTION_*: which of the action frames that net80211 handles this is
#[no_mangle]
pub extern "C" fn itl_action_kind(body: Bytes) -> u32 {
    action_kind(body.or_empty())
}

#[no_mangle]
pub extern "C" fn itl_mgmt_addba(body: Bytes, response: bool, out: Option<Out<Addba>>) -> bool {
    give(addba(body.or_empty(), response), out)
}

#[no_mangle]
pub extern "C" fn itl_mgmt_delba(body: Bytes, out: Option<Out<Delba>>) -> bool {
    give(delba(body.or_empty()), out)
}

/// The transaction identifier of an SA Query request or response
#[no_mangle]
pub extern "C" fn itl_mgmt_sa_query(body: Bytes, transaction: Option<Out<u16>>) -> bool {
    give(le16_at(body.or_empty(), 2), transaction)
}

/// `body` is what follows the 16-byte header of the control frame
#[no_mangle]
pub extern "C" fn itl_bar_read(body: Bytes, out: Option<Out<Bar>>) -> bool {
    give(bar(body.or_empty()), out)
}

#[no_mangle]
pub extern "C" fn itl_edca_read(element: Bytes, wmm: bool, out: Option<Out<Edca>>) -> bool {
    give(edca(element.or_empty(), wmm), out)
}

/// Whether the 13 bytes of a MU EDCA Parameter Set have the four access categories in their order
#[no_mangle]
pub extern "C" fn itl_mu_edca_valid(params: Option<&[u8; 13]>) -> bool {
    params.is_some_and(|p| p[1..].chunks_exact(3).zip(0u8..).all(|(r, ac)| r[0] >> 5 & 3 == ac))
}

/// CSA_*; `out` is written for CSA_SWITCH
#[no_mangle]
pub extern "C" fn itl_csa_read(elements: Bytes, element: Bytes, is_2ghz: bool, out: Option<Out<Csa>>) -> u32 {
    match (csa(elements.or_empty(), element.or_empty(), is_2ghz), out) {
        (Ok(csa), Some(out)) => {
            out.write(csa);
            CSA_SWITCH
        }
        (Ok(_), None) => CSA_IGNORE,
        (Err(e), _) => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_ack_frames() {
        let request = [3, 0, 7, 0x03, 0x10, 0x88, 0x13, 0x50, 0x12];
        let a = addba(&request, false).unwrap();
        assert_eq!((a.token, a.tid, a.window, a.timeout, a.ssn), (7, 0, 64, 5000, 0x125));
        let response = [3, 1, 7, 37, 0, 0x17, 0x10, 0, 0];
        let a = addba(&response, true).unwrap();
        assert_eq!((a.token, a.tid, a.status, a.window), (7, 5, 37, 64));
        assert_eq!(delba(&[3, 2, 0, 0x58, 39, 0]), Some(Delba { tid: 5, initiator: true, reason: 39 }));
        for n in 0..9 {
            assert_eq!(addba(&request[..n], false), None);
        }
        assert_eq!((action_kind(&request), action_kind(&response), action_kind(&[3])), (1, 2, ACTION_SHORT));
        assert_eq!((action_kind(&[8, 1]), action_kind(&[4, 1])), (ACTION_SA_QUERY_RESPONSE, ACTION_OTHER));
    }

    #[test]
    fn block_ack_requests() {
        let one = bar(&[4, 0x60, 0x30, 0x12]).unwrap();
        assert_eq!((one.count, one.tid[0], one.ssn[0]), (1, 6, 0x123));
        let three = [2, 0x20, 0, 0x10, 0x10, 0, 0, 0x20, 0x20, 0, 0, 0xf0, 0x30, 0xff];
        let b = bar(&three).unwrap();
        assert_eq!((b.count, &b.tid[..3], &b.ssn[..3]), (3, &[1, 2, 15][..], &[1, 2, 0xff3][..]));
        assert_eq!(bar(&three[..13]), None);
        let mut all = vec![2, 0xf0];
        all.extend([0; 64]);
        assert_eq!(bar(&all).unwrap().count, 16);
    }

    #[test]
    fn parameters() {
        let mut e = vec![12, 18, 0x15, 0];
        for ac in 0..4u8 {
            e.extend([ac << 5 | 0x13, 0xa4, ac, 1]);
        }
        let p = edca(&e, false).unwrap();
        assert_eq!(p.update_count, 5);
        assert_eq!(p.ac[2], EdcaAc { ecwmin: 4, ecwmax: 10, aifsn: 3, txoplimit: 0x102, acm: 1 });
        assert_eq!(edca(&e[..19], false), None);
        assert_eq!(edca(&e, true), None);
        let mut wmm = vec![221, 24, 0, 0x50, 0xf2, 2, 1, 1];
        wmm.extend(&e[2..]);
        assert_eq!(edca(&wmm, true), Some(p));
    }

    #[test]
    fn channel_switch() {
        let ies = [37, 3, 0, 149, 5, 1, 1, 0x82];
        assert_eq!(csa(&ies, &ies[..5], false), Ok(Csa { channel: 149, count: 5, mode: 0, wide: 0, center: 0 }));
        // With the extended announcement and the new width, bare and in a wrapper
        let full = [37, 3, 1, 149, 5, 60, 4, 1, 124, 149, 5, 196, 5, 194, 3, 1, 155, 0];
        assert_eq!(csa(&full, &full[..5], false), Ok(Csa { channel: 149, count: 5, mode: 1, wide: 2, center: 155 }));
        let mut narrow = full;
        narrow[15] = 0;
        assert_eq!(csa(&narrow, &full[..5], false), Ok(Csa { channel: 149, count: 5, mode: 1, wide: 1, center: 0 }));
        assert_eq!(csa(&full[13..], &full[..5], false).map(|c| (c.wide, c.center)), Ok((2, 155)));
        let offset = [37, 3, 0, 149, 5, 62, 1, 1, 194, 3, 1, 155, 0];
        assert_eq!(csa(&offset, &offset[..5], false).map(|c| (c.wide, c.center)), Ok((2, 155)));
        assert_eq!(csa(&offset[..8], &offset[..5], false).map(|c| (c.wide, c.center)), Ok((1, 0)));
        let mut elsewhere = full;
        elsewhere[9] = 36;
        assert_eq!(csa(&elsewhere, &full[..5], false), Err(CSA_IGNORE));
        // The extended one alone, and to the channel of the same number at 6 GHz
        assert_eq!(csa(&full[5..], &[], false), Ok(Csa { channel: 149, count: 5, mode: 1, wide: 2, center: 155 }));
        assert_eq!(csa(&[60, 4, 0, 131, 149, 5], &[], false), Err(CSA_IGNORE));
        assert_eq!(csa(&[60, 4, 0, 81, 6, 5], &[], true).map(|c| c.channel), Ok(6));
        assert_eq!(csa(&[60, 3, 0, 124, 149], &[], false), Err(CSA_IGNORE));
        // 20 MHz: no secondary channel
        let single = [37, 3, 0, 149, 5, 62, 1, 0, 196, 5, 194, 3, 0, 0, 0];
        assert_eq!(csa(&single, &single[..5], false).map(|c| c.wide), Ok(3));
        assert_eq!(csa(&single[..8], &single[..5], false).map(|c| c.wide), Ok(3));
        assert_eq!(csa(&ies, &ies[..5], true), Err(CSA_IGNORE));
        assert_eq!(csa(&ies[5..], &[], false), Err(CSA_NONE));
        assert_eq!(csa(&[62, 1, 0], &[], false), Err(CSA_IGNORE));
        // a cut element isn't looked at
        assert_eq!(csa(&[62, 2, 0], &[], false), Err(CSA_NONE));
    }
}
