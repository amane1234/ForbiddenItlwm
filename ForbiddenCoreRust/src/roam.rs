//! Moving between access points (-itlwmroam): the 802.11v BSS transition request and the 802.11k neighbor report of an
//! access point, and the element of its beacon that says whether it answers neighbor report requests. The Rust form of
//! parseRequest(), parseReport() and reportsNeighbors() in include/ItlRoam.hpp; the choice of an access point stays there.

use crate::dot11::take_element;
use crate::ffi::{Bytes, Out};

const CATEGORY_RADIO: u8 = 5;
const NEIGHBOR_REPORT: u8 = 5;
const CATEGORY_WNM: u8 = 10;
const TRANSITION_REQUEST: u8 = 7;
const ELEMENT_NEIGHBOR: u8 = 52;
const ELEMENT_RM_CAPABILITIES: u8 = 70;
const SUBELEMENT_PREFERENCE: u8 = 3;
const MAX_CANDIDATES: usize = 16;
/// above every preference a candidate can have
const NO_PREFERENCE: u16 = 256;

// the request mode
const MODE_LISTED: u8 = 1;
const MODE_ABRIDGED: u8 = 2;
const MODE_TERMINATION: u8 = 8;
const MODE_URL: u8 = 16;
/// disassociation imminent, BSS termination, ESS disassociation imminent
const MODE_LEAVING: u8 = 4 | MODE_TERMINATION | MODE_URL;

/// struct itl_roam_candidate, ItlRoam::Candidate
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Candidate {
    pub bssid: [u8; 6],
    /// 0: a band this card hasn't, or none given
    pub channel: u8,
    /// 0 excluded, 1 to 255, or NO_PREFERENCE
    pub preference: u16,
}

pub type Candidates = [Candidate; MAX_CANDIDATES];

/// struct itl_roam_request, ItlRoam::Request
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub token: u8,
    pub listed: bool,
    pub only_listed: bool,
    pub leaving: bool,
    pub count: u32,
    pub candidates: Candidates,
}

/// The body of a neighbor report element. None for one that is too short or names a group address.
fn candidate(body: &[u8]) -> Option<Candidate> {
    let (head, mut rest) = body.split_first_chunk::<13>()?;
    let &[b0, b1, b2, b3, b4, b5, _, _, _, _, class, channel, _] = head;
    if b0 & 1 != 0 {
        return None;
    }
    let mut preference = NO_PREFERENCE;
    while let Some((id, value)) = take_element(&mut rest) {
        if let (SUBELEMENT_PREFERENCE, Some(&p)) = (id, value.first()) {
            preference = p.into();
        }
    }
    // Operating classes 131 to 137 are the 6 GHz band, whose channel numbers mean something else.
    let channel = if matches!(class, 131..=137) { 0 } else { channel };
    Some(Candidate { bssid: [b0, b1, b2, b3, b4, b5], channel, preference })
}

/// The first 16 candidates of the elements. A cut element ends the list.
fn neighbors(mut elements: &[u8]) -> (u32, Candidates) {
    let mut list = Candidates::default();
    let mut count = 0;
    let mut room = list.iter_mut();
    while let Some((id, body)) = take_element(&mut elements) {
        if id != ELEMENT_NEIGHBOR {
            continue;
        }
        let Some(c) = candidate(body) else { continue };
        let Some(place) = room.next() else { break };
        *place = c;
        count += 1;
    }
    (count, list)
}

fn request(body: &[u8]) -> Option<Request> {
    // the category, the action, a token, the mode, the disassociation timer (2 bytes) and the validity interval
    let (&[CATEGORY_WNM, TRANSITION_REQUEST, token, mode, _, _, _], mut rest) = body.split_first_chunk()? else {
        return None;
    };
    if mode & MODE_TERMINATION != 0 {
        rest = rest.get(12..)?; // the BSS termination duration
    }
    if mode & MODE_URL != 0 {
        let (&length, after) = rest.split_first()?;
        rest = after.get(usize::from(length)..)?;
    }
    let listed = mode & MODE_LISTED != 0;
    let (count, candidates) = if listed { neighbors(rest) } else { Default::default() };
    Some(Request {
        token,
        listed,
        only_listed: listed && mode & MODE_ABRIDGED != 0,
        leaving: mode & MODE_LEAVING != 0,
        count,
        candidates,
    })
}

/// A frame body from its category on. False: not a BSS transition request, or cut short; `out` isn't written then.
#[no_mangle]
pub extern "C" fn itl_roam_request_read(body: Bytes, out: Option<Out<Request>>) -> bool {
    let (Some(r), Some(out)) = (request(body.or_empty()), out) else { return false };
    out.write(r);
    true
}

/// The neighbor report that answers the request with `token`: all 16 places are written, `count` of them are used.
#[no_mangle]
pub extern "C" fn itl_roam_report_read(body: Bytes, token: u8, out: Option<Out<Candidates>>, count: Option<Out<u32>>) -> bool {
    let Some((&[CATEGORY_RADIO, NEIGHBOR_REPORT, t], rest)) = body.or_empty().split_first_chunk() else { return false };
    let (true, Some(out), Some(count)) = (t == token, out, count) else { return false };
    let (n, list) = neighbors(rest);
    out.write(list);
    count.write(n);
    true
}

/// Bit 1 of the RM Enabled Capabilities among a beacon's elements
#[no_mangle]
pub extern "C" fn itl_roam_reports_neighbors(elements: Bytes) -> bool {
    let mut rest = elements.or_empty();
    while let Some((id, body)) = take_element(&mut rest) {
        if let (ELEMENT_RM_CAPABILITIES, Some(&[first, ..])) = (id, body.first_chunk::<5>()) {
            return first & 2 != 0;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEIGHBOR: [u8; 18] = [52, 16, 2, 0, 0, 0, 0, 7, 0, 0, 0, 0, 128, 36, 9, 3, 1, 200];

    #[test]
    fn requests() {
        let mut frame = vec![10, 7, 9, 3, 0, 0, 255];
        frame.extend(NEIGHBOR);
        let r = request(&frame).unwrap();
        assert!(r.listed && r.only_listed && !r.leaving && r.token == 9 && r.count == 1);
        assert_eq!(r.candidates[0], Candidate { bssid: [2, 0, 0, 0, 0, 7], channel: 36, preference: 200 });
        assert!(request(&frame[..6]).is_none() && request(&[10, 7, 1, 16, 0, 0, 1, 4, b'a']).is_none());
        assert!(request(&[10, 7, 1, 8, 0, 0, 1, 0]).is_none());
        for _ in 0..20 {
            frame.extend(NEIGHBOR);
        }
        assert_eq!(request(&frame).unwrap().count, 16);
        assert_eq!(request(&frame[..7 + 18 + 17]).unwrap().count, 1);
    }

    #[test]
    fn six_ghz_and_group_addresses() {
        let mut body = NEIGHBOR[2..].to_vec();
        body[10] = 133;
        assert_eq!(candidate(&body).unwrap().channel, 0);
        body[0] = 3;
        assert!(candidate(&body).is_none());
    }

    #[test]
    fn beacons() {
        assert!(itl_roam_reports_neighbors([0, 1, b'x', 70, 5, 2, 0, 0, 0, 0][..].into()));
        assert!(!itl_roam_reports_neighbors([70, 5, 0x71, 0, 0, 0, 0][..].into()));
        assert!(!itl_roam_reports_neighbors([70, 5, 2][..].into()) && !itl_roam_reports_neighbors(Bytes::default()));
    }
}
