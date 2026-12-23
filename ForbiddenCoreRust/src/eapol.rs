//! The header of a received EAPOL-Key frame: the checks of ieee80211_eapol_key_input() (ieee80211_pae_input.c) and which
//! handshake message it is; and the anti-clogging token that an access point asks an SAE commit to be sent with
//! (ieee80211_auth_sae()). The MIC, the replay counter and the keys stay in C; the key data is read in keydata.rs.

use crate::ffi::{Bytes, Out};

/// sizeof(struct ieee80211_eapol_key), without the key data
const HEADER: usize = 99;
const TYPE_KEY: u8 = 3;
const DESCRIPTOR_IEEE80211: u8 = 2;
const DESCRIPTOR_WPA: u8 = 254;

// EAPOL_KEY_*, the key information
const VERSION: u16 = 0x7;
const USE_AKM: u16 = 0;
const V2: u16 = 2;
const V3: u16 = 3;
const PAIRWISE: u16 = 1 << 3;
const ACK: u16 = 1 << 7;
const MIC: u16 = 1 << 8;
const REQUEST: u16 = 1 << 11;

/// struct itl_eapol_policy: what was negotiated with the access point
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// ni_rsnprotos is RSN only, or WPA only
    pub rsn: bool,
    pub wpa: bool,
    /// WPA3-Personal, and whether SAE is complete
    pub wpa3: bool,
    pub sae_accepted: bool,
    pub sha256_akm: bool,
    /// the pairwise or the group cipher is CCMP
    pub ccmp: bool,
}

// itl_eapol_key_read()
/// not an EAPOL-Key frame
pub const NOT_KEY: u32 = 0;
/// one that isn't accepted
pub const REFUSED: u32 = 1;
pub const KEY_REQUEST: u32 = 2;
pub const PAIRWISE_MSG1: u32 = 3;
pub const PAIRWISE_MSG3: u32 = 4;
/// for an access point: message 2 or 4
pub const PAIRWISE_REPLY: u32 = 5;
pub const GROUP_MSG1_RSN: u32 = 6;
pub const GROUP_MSG1_WPA: u32 = 7;
/// for an access point: message 2
pub const GROUP_REPLY: u32 = 8;
/// accepted, but none of the messages
pub const NO_MESSAGE: u32 = 9;

/// The message and the length of the frame that the header states
fn read(header: &[u8; HEADER], packet: usize, limit: usize, p: &Policy) -> (u32, usize) {
    if header[1] != TYPE_KEY {
        return (NOT_KEY, 0);
    }
    let word = |at: usize| u16::from_be_bytes([header[at], header[at + 1]]);
    let (descriptor, info) = (header[4], word(5));
    let refused = (REFUSED, 0);
    if (p.rsn && descriptor != DESCRIPTOR_IEEE80211) || (p.wpa && descriptor != DESCRIPTOR_WPA) {
        return refused;
    }
    // The stated frame must be there and hold the header and the key data.
    let total = 4 + usize::from(word(2));
    if total > packet || total > limit || total < HEADER + usize::from(word(97)) {
        return refused;
    }
    let version = info & VERSION;
    let known = if p.wpa3 { p.sae_accepted && version == USE_AKM } else { (1..=V3).contains(&version) };
    let suits_the_keys = if p.sha256_akm { matches!(version, V3 | USE_AKM) } else { !p.ccmp || version == V2 };
    if !known || !suits_the_keys {
        return refused;
    }
    let message = match (info & REQUEST != 0, info & PAIRWISE != 0, info & MIC != 0, info & ACK != 0) {
        (true, ..) => KEY_REQUEST,
        (_, true, true, true) => PAIRWISE_MSG3,
        (_, true, true, false) => PAIRWISE_REPLY,
        (_, true, false, true) => PAIRWISE_MSG1,
        (_, false, true, true) if descriptor == DESCRIPTOR_WPA => GROUP_MSG1_WPA,
        (_, false, true, true) => GROUP_MSG1_RSN,
        (_, false, true, false) => GROUP_REPLY,
        _ => NO_MESSAGE,
    };
    (message, total)
}

/// IEEE80211_SAE_CURVE_ID_P256
const GROUP_P256: [u8; 2] = [19, 0];
const EXTENSION: u8 = 255;
const EXT_ANTI_CLOGGING_TOKEN: u8 = 93;
const MAX_TOKEN: usize = 254;

/// The token of an authentication frame with status ANTI_CLOGGING_TOKEN_REQ. With hash-to-element it is in an element.
fn sae_token(body: &[u8], h2e: bool) -> Option<&[u8]> {
    let token = body.strip_prefix(&GROUP_P256)?;
    if !h2e {
        return (!token.is_empty()).then_some(token);
    }
    let (&[id, length, extension], rest) = token.split_first_chunk()?;
    if id != EXTENSION || length < 2 || extension != EXT_ANTI_CLOGGING_TOKEN {
        return None;
    }
    rest.get(..usize::from(length) - 1).filter(|t| t.len() <= MAX_TOKEN)
}

/// `header` are the contiguous bytes of an EAPOL frame of `packet` bytes, at least the 99 of the fixed header; `limit` is
/// the longest that is accepted. Returns the message; `total` is written unless that is NOT_KEY or REFUSED.
#[no_mangle]
pub extern "C" fn itl_eapol_key_read(
    header: Bytes,
    packet: usize,
    limit: usize,
    policy: Option<&Policy>,
    total: Option<Out<usize>>,
) -> u32 {
    let (Some(header), Some(policy), Some(total)) = (header.or_empty().first_chunk(), policy, total) else {
        return NOT_KEY;
    };
    let (message, length) = read(header, packet, limit, policy);
    if message > REFUSED {
        total.write(length);
    }
    message
}

/// The token in the body of the frame, after the status code. False: there is none, or more than `limit` bytes.
#[no_mangle]
pub extern "C" fn itl_sae_read_token<'a>(body: Bytes<'a>, h2e: bool, limit: usize, token: Option<Out<Bytes<'a>>>) -> bool {
    match (sae_token(body.or_empty(), h2e).filter(|t| t.len() <= limit), token) {
        (Some(t), Some(token)) => {
            token.write(t.into());
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RSN_CCMP: Policy = Policy { rsn: true, wpa: false, wpa3: false, sae_accepted: false, sha256_akm: false, ccmp: true };

    fn header(info: u16, key_data: u16) -> [u8; HEADER] {
        let mut h = [0; HEADER];
        h[0..2].copy_from_slice(&[1, TYPE_KEY]);
        h[2..4].copy_from_slice(&(95 + key_data).to_be_bytes());
        h[4] = DESCRIPTOR_IEEE80211;
        h[5..7].copy_from_slice(&info.to_be_bytes());
        h[97..].copy_from_slice(&key_data.to_be_bytes());
        h
    }

    #[test]
    fn messages() {
        for (info, message) in [
            (PAIRWISE | ACK | V2, PAIRWISE_MSG1),
            (PAIRWISE | ACK | MIC | V2, PAIRWISE_MSG3),
            (PAIRWISE | MIC | V2, PAIRWISE_REPLY),
            (ACK | MIC | V2, GROUP_MSG1_RSN),
            (MIC | V2, GROUP_REPLY),
            (REQUEST | PAIRWISE | MIC | V2, KEY_REQUEST),
            (PAIRWISE | V2, NO_MESSAGE),
            (PAIRWISE | ACK | V3, REFUSED),
        ] {
            assert_eq!(read(&header(info, 20), 200, 2048, &RSN_CCMP).0, message, "{info:x}");
        }
        assert_eq!(read(&header(PAIRWISE | ACK | V2, 20), 119, 2048, &RSN_CCMP), (PAIRWISE_MSG1, 119));
    }

    #[test]
    fn lengths_and_policies() {
        let h = header(PAIRWISE | ACK | V2, 20);
        assert_eq!(read(&h, 118, 2048, &RSN_CCMP).0, REFUSED);
        assert_eq!(read(&h, 200, 118, &RSN_CCMP).0, REFUSED);
        let mut lying = h;
        lying[98] = 21;
        assert_eq!(read(&lying, 200, 2048, &RSN_CCMP).0, REFUSED);
        lying[2..4].copy_from_slice(&[0, 0]);
        assert_eq!(read(&lying, 200, 2048, &RSN_CCMP).0, REFUSED);
        let wpa3 = Policy { wpa3: true, sha256_akm: true, ..RSN_CCMP };
        let h = header(PAIRWISE | ACK | USE_AKM, 0);
        assert_eq!(read(&h, 99, 2048, &wpa3).0, REFUSED);
        assert_eq!(read(&h, 99, 2048, &Policy { sae_accepted: true, ..wpa3 }).0, PAIRWISE_MSG1);
    }

    #[test]
    fn tokens() {
        assert_eq!(sae_token(&[19, 0, 1, 2], false), Some(&[1, 2][..]));
        assert_eq!(sae_token(&[19, 0], false), None);
        assert_eq!(sae_token(&[20, 0, 1], false), None);
        assert_eq!(sae_token(&[19, 0, 255, 3, 93, 8, 9, 7], true), Some(&[8, 9][..]));
        assert_eq!(sae_token(&[19, 0, 255, 3, 93, 8], true), None);
        assert_eq!(sae_token(&[19, 0, 255, 1, 93], true), None);
    }
}
