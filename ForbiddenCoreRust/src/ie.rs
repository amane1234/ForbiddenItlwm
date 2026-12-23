//! The element collectors of ieee80211_recv_probe_resp() (beacons and probe responses) and
//! ieee80211_recv_assoc_resp() in itl80211/openbsd/net80211/ieee80211_input.c: one walk over the information
//! elements of a received frame that notes where the interesting ones are, step for step like the two C loops. The
//! frame comes from the air; every length in it is untrusted and checked here. What to do with the elements stays in
//! C, which also keeps the statistics: the walk counts the elements that were too small.
//!
//! The two C loops differ only in what they look for, so `beacon` selects the extra elements of the first (SSID, CSA,
//! DS parameters, ERP, RSN, RSNXE, TIM, the WPA vendor element) and its stricter HT operation check.

use crate::dot11::take_element;
use crate::ffi::{Bytes, Out};

const SSID: u8 = 0;
const RATES: u8 = 1;
const DSPARMS: u8 = 3;
const TIM: u8 = 5;
const EDCAPARMS: u8 = 12;
const CSA: u8 = 37;
const ERP: u8 = 42;
const HTCAPS: u8 = 45;
const RSN: u8 = 48;
const XRATES: u8 = 50;
const HTOP: u8 = 61;
const VHT_CAP: u8 = 191;
const VHT_OPMODE: u8 = 192;
const VENDOR: u8 = 221;
const RSNXE: u8 = 244;
const EXTENSION: u8 = 255;
const EXT_HE_CAPABILITY: u8 = 35;
const EXT_HE_OPERATION: u8 = 36;
const EXT_HE_MU_EDCA: u8 = 38;

const MICROSOFT_OUI: [u8; 3] = [0x00, 0x50, 0xf2];

/// "not found"
pub const NONE: u32 = u32::MAX;

/// struct itl_ie_scan in include/ItlCore.h: the offsets of the elements (of their first byte, the element id; of the
/// 13 bytes after the extension id for he_mu_edca) or NONE
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IeScan {
    pub ssid: u32,
    pub csa: u32,
    pub rates: u32,
    pub xrates: u32,
    pub rsn: u32,
    pub rsnxe: u32,
    pub edca: u32,
    pub htcaps: u32,
    pub htop: u32,
    pub vhtcap: u32,
    pub vhtopmode: u32,
    pub wpa: u32,
    pub wmm: u32,
    pub hecap: u32,
    pub heopmode: u32,
    pub he_mu_edca: u32,
    /// the channel: the one passed in, or the last one a DS parameter set or HT operation element gave
    pub chan: u8,
    pub erp: u8,
    pub dtim_count: u8,
    pub dtim_period: u8,
    /// elements that were too small (is_rx_elem_toosmall)
    pub toosmall: u32,
}

pub fn scan(data: &[u8], beacon: bool, chan: u8) -> IeScan {
    let mut r = IeScan {
        ssid: NONE,
        csa: NONE,
        rates: NONE,
        xrates: NONE,
        rsn: NONE,
        rsnxe: NONE,
        edca: NONE,
        htcaps: NONE,
        htop: NONE,
        vhtcap: NONE,
        vhtopmode: NONE,
        wpa: NONE,
        wmm: NONE,
        hecap: NONE,
        heopmode: NONE,
        he_mu_edca: NONE,
        chan,
        erp: 0,
        dtim_count: 0,
        dtim_period: 0,
        toosmall: 0,
    };
    let mut rest = data;
    loop {
        let at = (data.len() - rest.len()) as u32;
        let Some((id, body)) = take_element(&mut rest) else { break };
        match id {
            RATES => r.rates = at,
            XRATES => r.xrates = at,
            EDCAPARMS => r.edca = at,
            HTCAPS => r.htcaps = at,
            VHT_CAP => r.vhtcap = at,
            VHT_OPMODE => r.vhtopmode = at,
            SSID if beacon => r.ssid = at,
            CSA if beacon => r.csa = at,
            RSN if beacon => r.rsn = at,
            RSNXE if beacon => r.rsnxe = at,
            DSPARMS if beacon => match body {
                [chan, ..] => r.chan = *chan,
                [] => r.toosmall += 1,
            },
            ERP if beacon => match body {
                [erp, ..] => r.erp = *erp,
                [] => r.toosmall += 1,
            },
            HTOP if beacon => match body.first_chunk::<22>() {
                Some(&[chan, ..]) => {
                    r.htop = at;
                    r.chan = chan;
                }
                None => r.toosmall += 1,
            },
            HTOP => r.htop = at,
            TIM if beacon => {
                if let &[count, period, _, _, ..] = body {
                    r.dtim_count = count;
                    r.dtim_period = period;
                }
            }
            VENDOR => match body {
                &[a, b, c, ty, ref more @ ..] => {
                    if [a, b, c] == MICROSOFT_OUI {
                        if beacon && ty == 1 {
                            r.wpa = at;
                        } else if ty == 2 && more.first() == Some(&1) {
                            r.wmm = at;
                        }
                    }
                }
                _ => r.toosmall += 1,
            },
            EXTENSION => match body.first() {
                Some(&EXT_HE_MU_EDCA) if body.len() == 14 => r.he_mu_edca = at + 3,
                Some(&EXT_HE_CAPABILITY) => r.hecap = at,
                Some(&EXT_HE_OPERATION) => r.heopmode = at,
                _ => {}
            },
            _ => {}
        }
    }
    // an element that ends after the frame
    if rest.len() >= 2 {
        r.toosmall += 1;
    }
    r
}

/// itl_ie_collect(): see struct itl_ie_scan
#[no_mangle]
pub extern "C" fn itl_ie_collect(data: Bytes, beacon: bool, chan: u8, out: Option<Out<IeScan>>) {
    let Some(out) = out else { return };
    let data = data.or_empty();
    out.write(scan(data, beacon, chan));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_elements() {
        let d = [SSID, 2, b'a', b'b', RATES, 1, 0x82, DSPARMS, 1, 11, TIM, 4, 1, 3, 0, 0];
        let r = scan(&d, true, 6);
        assert_eq!((r.ssid, r.rates, r.chan, r.dtim_count, r.dtim_period, r.toosmall), (0, 4, 11, 1, 3, 0));
        // an association response does not look at the SSID or the channel
        let r = scan(&d, false, 6);
        assert_eq!((r.ssid, r.rates, r.chan), (NONE, 4, 6));
    }

    #[test]
    fn cut_element_is_counted() {
        let d = [RATES, 8, 1, 2];
        assert_eq!(scan(&d, true, 1).toosmall, 1);
        for n in 0..=d.len() {
            let _ = scan(&d[..n], true, 1);
        }
    }
}
