//! What the firmware of the hal_iwx cards reports while it runs: the block ack report of sent frames (iwx_rx_tx_ba_notif()),
//! the sizes of its transmit FIFOs (iwx_get_shared_mem()) and the transmit rates in both and in the rate notice
//! (iwx_rs_update(), ItlTxLimit::rateKbps()). What the driver does with them stays in ItlIwx.cpp.

use crate::dot11::le16_at;
use crate::ffi::{Bytes, Out};
use crate::fw::le32;

/// struct iwx_compressed_ba_notif up to the queues, struct iwx_compressed_ba_tfd
const BA_HEADER: usize = 32;
const BA_QUEUE: usize = 8;

/// struct itl_iwx_ba_notif
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BaNotif<'a> {
    /// `queue_count` records for itl_iwx_ba_notif_queue()
    pub queues: Bytes<'a>,
    pub flags: u32,
    pub airtime: u32,
    pub rate: u32,
    pub txed: u16,
    pub done: u16,
    pub query_frames: u16,
    pub queue_count: u16,
    pub station: u8,
    pub retries: u8,
}

fn ba_notif(payload: &[u8]) -> Option<BaNotif<'_>> {
    let (h, rest) = payload.split_first_chunk::<BA_HEADER>()?;
    let word = |at: usize| u16::from_le_bytes([h[at & 31], h[(at + 1) & 31]]);
    let queue_count = word(28);
    let queues = rest.get(..usize::from(queue_count) * BA_QUEUE)?;
    Some(BaNotif {
        queues: queues.into(),
        flags: le32(h),
        airtime: le32(&h[20..]),
        rate: le32(&h[24..]),
        txed: word(14),
        done: word(16),
        query_frames: word(12),
        queue_count,
        station: h[4],
        retries: h[7],
    })
}

/// False: the payload is shorter than the queues it says it has; `out` isn't written then.
#[no_mangle]
pub extern "C" fn itl_iwx_ba_notif_read<'a>(payload: Bytes<'a>, out: Option<Out<BaNotif<'a>>>) -> bool {
    let (Some(n), Some(out)) = (ba_notif(payload.or_empty()), out) else { return false };
    out.write(n);
    true
}

/// Record `n`: the queue and the sequence number up to which its frames are done. False: there is no such record.
#[no_mangle]
pub extern "C" fn itl_iwx_ba_notif_queue(ba: Option<&BaNotif>, n: u32, queue: Option<Out<u16>>, index: Option<Out<u16>>) -> bool {
    let (Some(ba), Some(queue), Some(index)) = (ba, queue, index) else { return false };
    let Some(record) = ba.queues.or_empty().chunks_exact(BA_QUEUE).nth(n as usize) else { return false };
    let (Some(q), Some(i)) = (le16_at(record, 0), le16_at(record, 2)) else { return false };
    queue.write(q);
    index.write(i);
    true
}

/// struct itl_iwx_tx_fifos: by LMAC and FIFO, 0 not known
pub type TxFifos = [[u32; 15]; 2];

/// SHARED_MEM_ALLOC_API_S_VER_3 and 4: nine words, the last one the number of LMACs, then for each an address, the sizes
/// of its 15 transmit FIFOs, and the address and size of its receive FIFO
fn tx_fifos(answer: &[u8]) -> Option<TxFifos> {
    let (head, rest) = answer.split_first_chunk::<36>()?;
    let mut out = TxFifos::default();
    let (records, _) = rest.split_first_chunk::<{ 2 * 72 }>()?;
    let lmacs = le32(&head[32..]) as usize;
    for (sizes, record) in out.iter_mut().zip(records.chunks_exact(72)).take(lmacs) {
        for (size, b) in sizes.iter_mut().zip(record.chunks_exact(4).skip(1)) {
            *size = b.first_chunk().map_or(0, |b| u32::from_le_bytes(*b));
        }
    }
    Some(out)
}

/// The answer to SHARED_MEM_CFG. False: it is too short; `out` isn't written then.
#[no_mangle]
pub extern "C" fn itl_iwx_tx_fifos_read(answer: Bytes, out: Option<Out<TxFifos>>) -> bool {
    let (Some(sizes), Some(out)) = (tx_fifos(answer.or_empty()), out) else { return false };
    out.write(sizes);
    true
}

// The rate word of the firmware from version 68 on (RATE_MCS_*, version 2)
const FORMAT_OFDM: u32 = 1;
const FORMAT_HT: u32 = 2;
const FORMAT_VHT: u32 = 3;
const FORMAT_HE: u32 = 4;
const FORMAT_EHT: u32 = 5;
const HE_106T: u32 = 1 << 26;
const DUAL_CARRIER: u32 = 1 << 18;

const RATES_OFDM: [u8; 8] = [12, 18, 24, 36, 48, 72, 96, 108];
const RATES_CCK: [u8; 4] = [2, 4, 11, 22];

/// Bits per tone and the code rate, by MCS
const MCS: [(u32, u32, u32); 12] = [
    (1, 1, 2),
    (2, 1, 2),
    (2, 3, 4),
    (4, 1, 2),
    (4, 3, 4),
    (6, 2, 3),
    (6, 3, 4),
    (6, 5, 6),
    (8, 3, 4),
    (8, 5, 6),
    (10, 3, 4),
    (10, 5, 6),
];

/// struct itl_iwx_rate
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rate {
    /// 0: not HE, or a share of the channel that isn't in the word
    pub he_kbps: u32,
    /// `mcs` counts, else `legacy`
    pub has_mcs: bool,
    /// HT: 8 and up with two streams
    pub mcs: u8,
    /// 0: not HE
    pub he_streams: u8,
    /// in 500 kbit/s, 0 none
    pub legacy: u8,
}

fn format(rate: u32) -> u32 {
    rate >> 8 & 7
}

fn streams(rate: u32) -> u32 {
    (rate >> 4 & 1) + 1
}

/// An HE rate in kbit/s, for `tones` data tones. 0: a multi-user frame, or values that don't exist.
fn he_kbps(rate: u32, tones: u32) -> u32 {
    let gi = rate >> 20 & 7;
    let Some(&(bits, num, den)) = MCS.get((rate & 15) as usize) else { return 0 };
    if rate >> 23 & 3 > 1 || gi > 4 {
        return 0;
    }
    // in 0.1 us
    let symbol = match gi {
        2 => 128 + 16,
        3 => 128 + 32,
        _ => 128 + 8,
    };
    let divisor = den * symbol * if rate & DUAL_CARRIER != 0 { 2 } else { 1 };
    (tones * streams(rate) * bits * num * 10000).checked_div(divisor).unwrap_or(0)
}

fn he_tones(rate: u32) -> Option<u32> {
    [234, 468, 980, 1960].get((rate >> 11 & 7) as usize).copied()
}

fn read_rate(rate: u32) -> Rate {
    let code = (rate & 15) as u8;
    match format(rate) {
        FORMAT_HE => {
            let tones = he_tones(rate).map(|t| if rate & HE_106T != 0 { 102 } else { t });
            Rate { he_kbps: tones.map_or(0, |t| he_kbps(rate, t)), has_mcs: true, mcs: code, he_streams: streams(rate) as u8, legacy: 0 }
        }
        FORMAT_VHT | FORMAT_EHT => Rate { has_mcs: true, mcs: code, ..Default::default() },
        FORMAT_HT => Rate { has_mcs: true, mcs: code & 7 | (rate >> 4 & 1) as u8 * 8, ..Default::default() },
        other => {
            let rates: &[u8] = if other == FORMAT_OFDM { &RATES_OFDM } else { &RATES_CCK };
            Rate { legacy: rates.get((rate & 7) as usize).copied().unwrap_or(0), ..Default::default() }
        }
    }
}

/// What macOS shows of a rate word
#[no_mangle]
pub extern "C" fn itl_iwx_rate_read(rate: u32, out: Option<Out<Rate>>) {
    if let Some(out) = out {
        out.write(read_rate(rate));
    }
}

/// ItlTxLimit::rateKbps(). 0: not known (a CCK rate, or an HE rate in a multi-user frame).
#[no_mangle]
pub extern "C" fn itl_iwx_rate_kbps(rate: u32) -> u32 {
    let width = (rate >> 11 & 7) as usize;
    let vht = |mcs: u32| {
        // 3.6 us symbols with the short guard interval, else 4 us
        let (Some(tones), Some(&(bits, num, den)), true) = ([52, 108, 234, 468].get(width), MCS.get(mcs as usize), mcs < 10) else {
            return 0;
        };
        let per_symbol = (tones * streams(rate) * bits * num).checked_div(den).unwrap_or(0);
        if rate >> 20 & 1 != 0 { per_symbol * 10000 / 36 } else { per_symbol * 250 }
    };
    match format(rate) {
        FORMAT_OFDM => RATES_OFDM.get((rate & 15) as usize).map_or(0, |r| u32::from(*r) * 500),
        FORMAT_HT => vht(rate & 7),
        FORMAT_VHT => vht(rate & 15),
        FORMAT_HE => he_tones(rate).map_or(0, |t| he_kbps(rate, t)),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_ack_report() {
        let mut p = vec![0; 48];
        p[4] = 1;
        p[7] = 3;
        p[14] = 9;
        p[16] = 8;
        p[28] = 2;
        p[40..44].copy_from_slice(&[0x01, 0x01, 0x34, 0x02]);
        let ba = ba_notif(&p).unwrap();
        assert_eq!((ba.station, ba.retries, ba.txed, ba.done, ba.queue_count), (1, 3, 9, 8, 2));
        let (mut q, mut i) = (core::mem::MaybeUninit::new(7), core::mem::MaybeUninit::new(7));
        assert!(itl_iwx_ba_notif_queue(Some(&ba), 1, Some(&mut q), Some(&mut i)));
        assert!(!itl_iwx_ba_notif_queue(Some(&ba), 2, Some(&mut q), Some(&mut i)));
        assert!(ba_notif(&p[..47]).is_none() && ba_notif(&p[..31]).is_none());
    }

    #[test]
    fn fifos() {
        let mut a = vec![0; 252];
        a[32] = 1;
        a[40] = 5;
        a[36 + 72 + 4] = 6;
        assert_eq!(tx_fifos(&a).unwrap()[0][0], 5);
        assert_eq!(tx_fifos(&a).unwrap()[1][0], 0);
        a[32] = 2;
        assert_eq!(tx_fifos(&a).unwrap()[1][0], 6);
        assert!(tx_fifos(&a[..179]).is_none());
    }

    #[test]
    fn rates() {
        assert_eq!(read_rate(1 << 8 | 7).legacy, 108);
        assert_eq!(read_rate(3).legacy, 22);
        assert_eq!(read_rate(4).legacy, 0);
        assert_eq!(read_rate(2 << 8 | 1 << 4 | 5).mcs, 13);
        // 80 MHz, two streams, MCS 11, 0.8 us: 1201 Mbit/s
        assert_eq!(read_rate(4 << 8 | 2 << 11 | 1 << 4 | 11).he_kbps / 1000, 1200);
        assert_eq!(itl_iwx_rate_kbps(3 << 8 | 2 << 11 | 1 << 4 | 1 << 20 | 9) / 1000, 866);
        assert_eq!(itl_iwx_rate_kbps(3 << 8 | 10), 0);
    }
}
