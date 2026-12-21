//! The key data of a received EAPOL-Key frame: the Rust form of the element walks in
//! ieee80211_recv_4way_msg1(), ieee80211_recv_4way_msg3() and ieee80211_recv_rsn_group_msg1()
//! (itl80211/openbsd/net80211/ieee80211_pae_input.c), which differed only in what they pick out. The key data
//! comes from an access point; every length in it is untrusted and checked here.
//!
//! One walk returns the offsets of everything those three handlers look for (the last of each kind, as the C
//! loops did; the first two for RSN elements), and each handler uses the ones it needs.

use crate::ffi::{bytes, Out};

/// IEEE80211_ELEMID_*
const ELEMID_VENDOR: u8 = 221;
const ELEMID_RSN: u8 = 48;
const ELEMID_RSNXE: u8 = 244;
/// IEEE80211_KDE_GTK, IEEE80211_KDE_PMKID, IEEE80211_KDE_IGTK
const KDE_GTK: u8 = 1;
const KDE_PMKID: u8 = 4;
const KDE_IGTK: u8 = 9;

const IEEE80211_OUI: [u8; 3] = [0x00, 0x0f, 0xac];
const MICROSOFT_OUI: [u8; 3] = [0x00, 0x50, 0xf2];

/// "not found"
pub const NONE: u32 = u32::MAX;

/// struct itl_keydata in include/ItlCore.h: offsets of the elements in the key data, or NONE
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyData {
    /// the PMKID KDE
    pub pmkid: u32,
    /// the first RSN element (or the WPA vendor element, if the node negotiated WPA)
    pub rsnie1: u32,
    /// the second RSN element
    pub rsnie2: u32,
    pub rsnxe: u32,
    pub gtk: u32,
    /// the IGTK KDE, only when management frame protection is on
    pub igtk: u32,
}

pub fn scan(data: &[u8], allow_rsn: bool, allow_wpa: bool, mfp: bool) -> KeyData {
    let mut out = KeyData { pmkid: NONE, rsnie1: NONE, rsnie2: NONE, rsnxe: NONE, gtk: NONE, igtk: NONE };
    let len = data.len();
    let mut pos = 0;
    while pos + 2 <= len {
        let count = usize::from(data[pos + 1]);
        if pos + 2 + count > len {
            break;
        }
        let at = pos as u32;
        match data[pos] {
            ELEMID_RSN => {
                if allow_rsn {
                    if out.rsnie1 == NONE {
                        out.rsnie1 = at;
                    } else if out.rsnie2 == NONE {
                        out.rsnie2 = at;
                    }
                    // ignore others if more than two RSN IEs
                }
            }
            ELEMID_RSNXE => out.rsnxe = at,
            ELEMID_VENDOR => {
                if count >= 4 {
                    if data[pos + 2..pos + 5] == IEEE80211_OUI {
                        match data[pos + 5] {
                            KDE_PMKID => out.pmkid = at,
                            KDE_GTK => out.gtk = at,
                            KDE_IGTK => {
                                if mfp {
                                    out.igtk = at;
                                }
                            }
                            _ => {}
                        }
                    } else if data[pos + 2..pos + 5] == MICROSOFT_OUI && data[pos + 5] == 1 && allow_wpa {
                        // WPA element
                        out.rsnie1 = at;
                    }
                }
            }
            _ => {}
        }
        pos += 2 + count;
    }
    out
}

/// itl_keydata_scan(): see struct itl_keydata
#[no_mangle]
pub unsafe extern "C" fn itl_keydata_scan(data: *const u8, len: usize, allow_rsn: bool, allow_wpa: bool, mfp: bool, out: Option<Out<KeyData>>) {
    let Some(out) = out else { return };
    // SAFETY: the caller passes `len` readable bytes at `data`
    let data = unsafe { bytes(data, len) };
    out.write(scan(data, allow_rsn, allow_wpa, mfp));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk() {
        let d = [221, 6, 0x00, 0x0f, 0xac, 1, 1, 0, 48, 2, 1, 0, 244, 1, 0, 221, 3, 0, 0x0f, 0xac, 221, 255];
        let k = scan(&d, true, false, true);
        assert_eq!((k.gtk, k.rsnie1, k.rsnxe, k.pmkid, k.igtk), (0, 8, 12, NONE, NONE));
    }

    #[test]
    fn truncated_is_safe() {
        let d = [221, 6, 0x00, 0x0f, 0xac, 1, 1, 0, 48, 2, 1, 0, 244, 1, 0];
        for n in 0..=d.len() {
            let _ = scan(&d[..n], true, true, true);
        }
    }
}
