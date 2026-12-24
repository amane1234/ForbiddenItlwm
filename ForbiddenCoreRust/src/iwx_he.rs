//! What the firmware of the hal_iwx cards has to know about a Wi-Fi 6 access point (STA_HE_CTXT_CMD, and with the MLD
//! commands the link's part of it): iwx_build_he_sta() in ItlIwx.cpp. It reads the access point's HE capabilities and
//! operation, its PPE thresholds, which are packed in 3-bit fields, and its MU EDCA parameters.

use crate::ffi::Out;

// STA_CTXT_HE_*
const BSS_COLOR_DISABLED: u32 = 1 << 5;
const PARTIAL_BSS_COLOR: u32 = 1 << 6;
const BA_BITMAP_32BIT: u32 = 1 << 7;
const PACKET_EXT: u32 = 1 << 8;
const ACK_ENABLED: u32 = 1 << 11;
const MU_EDCA: u32 = 1 << 12;
const NIC_NOT_ACK_ENABLED: u32 = 1 << 13;

/// struct itl_iwx_he_ap: what net80211 keeps of the access point's elements
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HeAp {
    /// the HE Operation Parameters, with the BSS color in the high byte
    pub operation: u32,
    pub mac: [u8; 6],
    pub phy: [u8; 11],
    pub ppe: [u8; 25],
    /// the QoS info, then AIFSN, ECWmin/max and timer of BE, BK, VI and VO
    pub mu_edca: [u8; 13],
    pub has_mu_edca: bool,
}

/// struct itl_iwx_backoff
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Backoff {
    pub cwmin: u16,
    pub cwmax: u16,
    pub aifsn: u16,
    pub mu_time: u16,
}

/// struct itl_iwx_he_sta: struct iwx_he_sta_context_cmd, little endian as the firmware takes it
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeSta {
    pub sta_id: u8,
    pub tid_limit: u8,
    pub reserved1: [u8; 2],
    pub flags: u32,
    pub ref_bssid: [u8; 6],
    pub reserved0: u16,
    pub htc_flags: u32,
    pub fragments: [u8; 4],
    /// by stream and width, the constellation from which 8 and 16 us are needed; 7 none
    pub packet_ext: [[[u8; 2]; 4]; 2],
    pub bss_color: u8,
    pub default_pe: u8,
    pub rts_threshold: u16,
    pub random_access: [u8; 2],
    pub reserved3: u16,
    /// BK, BE, VI, VO
    pub backoff: [Backoff; 4],
    pub multi_bssid: [u8; 8],
}
const _: () = assert!(core::mem::size_of::<HeSta>() == 88);

/// The thresholds of the PPE field: 3 bits the streams less 1, 4 bits the widths, then for each PPET16 and PPET8
fn thresholds(ppe: &[u8; 25]) -> [[[u8; 2]; 4]; 2] {
    let mut out = [[[7; 2]; 4]; 2];
    // Two streams of four widths end at bit 55
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *ppe;
    let mut bits = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let mut take = |n: u32| {
        let value = (bits & ((1 << n) - 1)) as u8;
        bits >>= n;
        value
    };
    let streams = usize::from(take(3)) + 1;
    let widths = take(4);
    for stream in out.iter_mut().take(streams) {
        for (width, entry) in stream.iter_mut().enumerate() {
            if widths & 1 << width != 0 {
                let high = take(3);
                *entry = [take(3), high];
            }
        }
    }
    out
}

fn he_sta(ap: &HeAp) -> HeSta {
    let mut cmd = HeSta { tid_limit: 1, packet_ext: [[[7; 2]; 4]; 2], ..Default::default() };
    let mut flags = NIC_NOT_ACK_ENABLED;
    let set = |on: bool, bit: u32| if on { bit } else { 0 };
    let op = ap.operation;
    cmd.bss_color = (op >> 24 & 0x3f) as u8;
    flags |= set(op & 1 << 31 != 0, BSS_COLOR_DISABLED) | set(op & 1 << 30 != 0, PARTIAL_BSS_COLOR);
    cmd.default_pe = (op & 7) as u8;
    cmd.rts_threshold = ((op >> 4 & 0x3ff) as u16).to_le();
    // HTC support, BSR, operating mode and BQR
    cmd.htc_flags = (u32::from(ap.mac[0] & 1)
        | set(ap.mac[2] & 0x08 != 0, 1 << 4)
        | set(ap.mac[3] & 0x02 != 0, 1 << 5)
        | set(ap.mac[4] & 0x04 != 0, 1 << 6))
    .to_le();
    flags |= set(ap.mac[2] & 0x20 != 0, BA_BITMAP_32BIT) | set(ap.mac[2] & 0x80 != 0, ACK_ENABLED);
    if ap.phy[6] & 0x80 != 0 {
        cmd.packet_ext = thresholds(&ap.ppe);
        flags |= PACKET_EXT;
    } else if ap.phy[9] >> 6 != 3 {
        // the nominal padding for every constellation: 0, 8 or 16 us
        let entry = match ap.phy[9] >> 6 {
            1 => [0, 7],
            2 => [7, 0],
            _ => [7, 7],
        };
        cmd.packet_ext = [[entry; 4]; 2];
        flags |= PACKET_EXT;
    }
    if ap.has_mu_edca {
        flags |= MU_EDCA;
        let record = |at: usize| {
            let r = ap.mu_edca.get(at..).and_then(|r| r.first_chunk::<3>()).copied().unwrap_or_default();
            Backoff {
                cwmin: u16::from(r[1] & 15).to_le(),
                cwmax: u16::from(r[1] >> 4).to_le(),
                aifsn: u16::from(r[0] & 15).to_le(),
                mu_time: u16::from(r[2]).to_le(),
            }
        };
        // the element has BE first, the firmware BK
        cmd.backoff = [record(4), record(1), record(7), record(10)];
    }
    cmd.flags = flags.to_le();
    cmd
}

/// The command for the access point's station (its number is left 0)
#[no_mangle]
pub extern "C" fn itl_iwx_he_sta_build(ap: Option<&HeAp>, out: Option<Out<HeSta>>) {
    if let (Some(ap), Some(out)) = (ap, out) {
        out.write(he_sta(ap));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AP: HeAp = HeAp { operation: 0, mac: [0; 6], phy: [0; 11], ppe: [0; 25], mu_edca: [0; 13], has_mu_edca: false };

    #[test]
    fn packed_thresholds() {
        let mut ppe = [0; 25];
        // two streams, 20 and 80 MHz; values 1, 2, 3, 4 for the first and 5, 6, 0, 1 for the second
        let fields = 1u64 | 0b0101 << 3 | 1 << 7 | 2 << 10 | 3 << 13 | 4 << 16 | 5 << 19 | 6 << 22 | 1 << 28;
        ppe[..8].copy_from_slice(&fields.to_le_bytes());
        assert_eq!(thresholds(&ppe), [[[2, 1], [7, 7], [4, 3], [7, 7]], [[6, 5], [7, 7], [1, 0], [7, 7]]]);
        assert_eq!(thresholds(&[0xff; 25]), [[[7; 2]; 4]; 2]);
    }

    #[test]
    fn padding_and_edca() {
        let mut ap = AP;
        ap.phy[9] = 1 << 6;
        ap.has_mu_edca = true;
        ap.mu_edca = [0, 0x03, 0xa4, 8, 0x27, 0xa4, 9, 0x42, 0x43, 10, 0x62, 0x32, 11];
        ap.operation = 5 << 24 | 0x3ff << 4 | 4;
        let cmd = he_sta(&ap);
        assert_eq!(cmd.packet_ext, [[[0, 7]; 4]; 2]);
        assert_eq!(cmd.backoff[1], Backoff { cwmin: 4, cwmax: 10, aifsn: 3, mu_time: 8 });
        assert_eq!(cmd.backoff[0].mu_time, 9);
        assert_eq!((cmd.bss_color, cmd.rts_threshold, cmd.default_pe), (5, 0x3ff, 4));
        ap.phy[9] = 3 << 6;
        assert_eq!(he_sta(&ap).flags & PACKET_EXT, 0);
    }
}
