//! The RSN/WPA information element of a beacon, probe response or (re)association frame: the Rust form of
//! ieee80211_parse_rsn_body(), ieee80211_parse_rsn_cipher() and ieee80211_parse_rsn_akm() in
//! itl80211/openbsd/net80211/ieee80211_input.c, step for step. The element comes from an access point (or a
//! station), so every count in it is untrusted; every access is checked.
//!
//! The output struct is filled field by field in the order of the C code, so a failure leaves the fields the C code
//! had not reached untouched, exactly like it. Same behaviour as the C code, except for an element shorter than the
//! 2-byte version (the callers never pass one; the C code reads past the element): that is IE_INVALID here.

use crate::ffi::Bytes;

// enum ieee80211_cipher and enum ieee80211_akm (ieee80211_crypto.h)
pub const CIPHER_NONE: u32 = 0x00;
pub const CIPHER_USEGROUP: u32 = 0x01;
pub const CIPHER_WEP40: u32 = 0x02;
pub const CIPHER_TKIP: u32 = 0x04;
pub const CIPHER_CCMP: u32 = 0x08;
pub const CIPHER_WEP104: u32 = 0x10;
pub const CIPHER_BIP: u32 = 0x20;
pub const AKM_NONE: u32 = 0x00;
pub const AKM_8021X: u32 = 0x01;
pub const AKM_PSK: u32 = 0x02;
pub const AKM_SHA256_8021X: u32 = 0x04;
pub const AKM_SHA256_PSK: u32 = 0x08;
pub const AKM_SAE: u32 = 0x10;
pub const AKM_FT_PSK: u32 = 0x20;

// IEEE80211_STATUS_* (ieee80211.h)
pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_IE_INVALID: i32 = 40;
pub const STATUS_BAD_GROUP_CIPHER: i32 = 41;
pub const STATUS_BAD_PAIRWISE_CIPHER: i32 = 42;
pub const STATUS_RSN_IE_VER_UNSUP: i32 = 44;

const PMKID_LEN: usize = 16;
const IEEE80211_OUI: [u8; 3] = [0x00, 0x0f, 0xac];
const MICROSOFT_OUI: [u8; 3] = [0x00, 0x50, 0xf2];

/// struct ieee80211_rsnparams (ieee80211_priv.h); the enums are 32-bit
#[repr(C)]
pub struct RsnParams {
    pub rsn_nakms: u16,
    pub rsn_akms: u32,
    pub rsn_nciphers: u16,
    pub rsn_ciphers: u32,
    pub rsn_groupcipher: u32,
    pub rsn_groupmgmtcipher: u32,
    pub rsn_caps: u16,
    pub rsnxe_caps: u8,
    pub rsn_npmkids: u8,
    pub rsn_pmkids: *const u8,
}

/// The next N bytes of the element
fn take<'a, const N: usize>(rest: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (field, after) = rest.split_first_chunk()?;
    *rest = after;
    Some(field)
}

/// The next `n` selectors of a list
fn take_selectors<'a>(rest: &mut &'a [u8], n: u16) -> Option<impl Iterator<Item = &'a [u8; 4]>> {
    let (list, after) = rest.split_at_checked(usize::from(n) * 4)?;
    *rest = after;
    Some(list.chunks_exact(4).filter_map(|s| s.first_chunk()))
}

/// ieee80211_parse_rsn_cipher()
pub fn cipher(&[a, b, c, suite]: &[u8; 4]) -> u32 {
    let wpa = [a, b, c] == MICROSOFT_OUI;
    if wpa || [a, b, c] == IEEE80211_OUI {
        match suite {
            0 => return CIPHER_USEGROUP,
            1 => return CIPHER_WEP40,
            2 => return CIPHER_TKIP,
            4 => return CIPHER_CCMP,
            5 => return CIPHER_WEP104,
            6 if !wpa => return CIPHER_BIP,
            _ => {}
        }
    }
    CIPHER_NONE
}

/// ieee80211_parse_rsn_akm()
pub fn akm(&[a, b, c, suite]: &[u8; 4]) -> u32 {
    if [a, b, c] == MICROSOFT_OUI {
        match suite {
            1 => return AKM_8021X,
            2 => return AKM_PSK,
            _ => {}
        }
    } else if [a, b, c] == IEEE80211_OUI {
        match suite {
            1 => return AKM_8021X,
            2 => return AKM_PSK,
            4 => return AKM_FT_PSK,
            5 => return AKM_SHA256_8021X,
            6 => return AKM_SHA256_PSK,
            8 => return AKM_SAE,
            _ => {}
        }
    }
    AKM_NONE
}

/// ieee80211_parse_rsn_body(): an IEEE80211_STATUS_* value; rsn_pmkids points into `data`
pub fn parse_body(data: &[u8], rsn: &mut RsnParams) -> i32 {
    let mut rest = data;
    // check Version field
    let Some(&version) = take(&mut rest) else { return STATUS_IE_INVALID };
    if u16::from_le_bytes(version) != 1 {
        return STATUS_RSN_IE_VER_UNSUP;
    }

    // all fields after the Version field are optional

    // if Cipher Suite missing, default to CCMP
    rsn.rsn_groupcipher = CIPHER_CCMP;
    rsn.rsn_nciphers = 1;
    rsn.rsn_ciphers = CIPHER_CCMP;
    // if Group Management Cipher Suite missing, default to BIP
    rsn.rsn_groupmgmtcipher = CIPHER_BIP;
    // if AKM Suite missing, default to 802.1X
    rsn.rsn_nakms = 1;
    rsn.rsn_akms = AKM_8021X;
    // if RSN capabilities missing, default to 0
    rsn.rsn_caps = 0;
    rsn.rsn_npmkids = 0;

    // read Group Data Cipher Suite field
    let Some(group) = take(&mut rest) else { return STATUS_SUCCESS };
    rsn.rsn_groupcipher = cipher(group);
    if rsn.rsn_groupcipher == CIPHER_NONE || rsn.rsn_groupcipher == CIPHER_USEGROUP || rsn.rsn_groupcipher == CIPHER_BIP {
        return STATUS_BAD_GROUP_CIPHER;
    }

    // read Pairwise Cipher Suite Count field
    let Some(&count) = take(&mut rest) else { return STATUS_SUCCESS };
    rsn.rsn_nciphers = u16::from_le_bytes(count);

    // read Pairwise Cipher Suite List
    let Some(ciphers) = take_selectors(&mut rest, rsn.rsn_nciphers) else { return STATUS_IE_INVALID };
    rsn.rsn_ciphers = ciphers.fold(CIPHER_NONE, |all, s| all | cipher(s));
    if rsn.rsn_ciphers & CIPHER_USEGROUP != 0 {
        if rsn.rsn_ciphers != CIPHER_USEGROUP {
            return STATUS_BAD_PAIRWISE_CIPHER;
        }
        if rsn.rsn_groupcipher == CIPHER_CCMP {
            return STATUS_BAD_PAIRWISE_CIPHER;
        }
    }

    // read AKM Suite List Count field
    let Some(&count) = take(&mut rest) else { return STATUS_SUCCESS };
    rsn.rsn_nakms = u16::from_le_bytes(count);

    // read AKM Suite List
    let Some(akms) = take_selectors(&mut rest, rsn.rsn_nakms) else { return STATUS_IE_INVALID };
    rsn.rsn_akms = akms.fold(AKM_NONE, |all, s| all | akm(s));

    // read RSN Capabilities field
    let Some(&caps) = take(&mut rest) else { return STATUS_SUCCESS };
    rsn.rsn_caps = u16::from_le_bytes(caps);

    // read PMKID Count field
    let Some(&count) = take(&mut rest) else { return STATUS_SUCCESS };
    let count = u16::from_le_bytes(count);

    // read PMKID List. The whole 16-bit count has to fit in the element: rsn_npmkids is 8 bits wide, and it used to be
    // set from the count cut to 8 bits, which went on to read a list the element did not announce.
    let (Ok(n), Some((pmkids, after))) = (u8::try_from(count), rest.split_at_checked(usize::from(count) * PMKID_LEN)) else {
        return STATUS_IE_INVALID;
    };
    rest = after;
    rsn.rsn_npmkids = n;
    if n != 0 {
        rsn.rsn_pmkids = pmkids.as_ptr();
    }

    // read Group Management Cipher Suite field
    let Some(group) = take(&mut rest) else { return STATUS_SUCCESS };
    rsn.rsn_groupmgmtcipher = cipher(group);
    if rsn.rsn_groupmgmtcipher != CIPHER_BIP {
        return STATUS_BAD_GROUP_CIPHER;
    }
    STATUS_SUCCESS
}

/// ieee80211_parse_rsn_body(): `rsn` is filled as far as the element goes
#[no_mangle]
pub extern "C" fn itl_rsn_parse_body(frm: Bytes, rsn: Option<&mut RsnParams>) -> i32 {
    let Some(rsn) = rsn else { return STATUS_IE_INVALID };
    parse_body(frm.or_empty(), rsn)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> RsnParams {
        RsnParams {
            rsn_nakms: 0xffff,
            rsn_akms: 0xffff_ffff,
            rsn_nciphers: 0xffff,
            rsn_ciphers: 0xffff_ffff,
            rsn_groupcipher: 0xffff_ffff,
            rsn_groupmgmtcipher: 0xffff_ffff,
            rsn_caps: 0xffff,
            rsnxe_caps: 0x5a,
            rsn_npmkids: 0xff,
            rsn_pmkids: core::ptr::null(),
        }
    }

    #[test]
    fn wpa2_psk() {
        // version 1, CCMP group, one CCMP pairwise, one PSK, caps 0
        let e = [1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0];
        let mut r = params();
        assert_eq!(parse_body(&e, &mut r), STATUS_SUCCESS);
        assert_eq!((r.rsn_groupcipher, r.rsn_ciphers, r.rsn_akms, r.rsn_caps), (CIPHER_CCMP, CIPHER_CCMP, AKM_PSK, 0));
        assert_eq!(r.rsnxe_caps, 0x5a);
    }

    #[test]
    fn pmkid_count_is_not_cut_to_eight_bits() {
        // PMKID count 257 (0x0101) used to be read as 1, and the list that followed was taken as one PMKID
        let mut e = vec![1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0, 1, 1];
        e.extend_from_slice(&[7u8; 16]);
        let mut r = params();
        assert_eq!(parse_body(&e, &mut r), STATUS_IE_INVALID);
        assert_eq!(r.rsn_npmkids, 0);
        // a count that fits is still read
        let n = e.len();
        e[20] = 1;
        e[21] = 0;
        let mut r = params();
        assert_eq!(parse_body(&e[..n], &mut r), STATUS_SUCCESS);
        assert_eq!(r.rsn_npmkids, 1);
    }

    #[test]
    fn every_cut_is_safe() {
        let e = [1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0x00, 0x0f, 0xac, 6];
        for n in 0..=e.len() {
            let mut r = params();
            let _ = parse_body(&e[..n], &mut r);
        }
    }
}
