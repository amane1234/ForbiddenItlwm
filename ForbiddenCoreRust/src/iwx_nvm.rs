//! What the firmware of the hal_iwx cards says about the card and its channels: the answers to the NVM_GET_INFO command
//! (iwx_nvm_get() in ItlIwx.cpp) and to the MCC_UPDATE command (iwx_mcc_request(), iwx_send_update_mcc_cmd()), and the
//! channel flags in both (iwx_init_channel_map()). Sending the commands and filling net80211's channel table stay in C.
//! The meaning of the channel flags is shared with iwm_nvm.rs.
//!
//! An answer without the exact length is refused, as in the C. iwx_nvm_get() also used the answer when there was none
//! (one longer than the buffer for it is dropped): that is refused too.

use crate::ffi::{Bytes, Out};
use crate::fw::le32;
use crate::iwm_nvm::{
    channel_flags, CHANNELS_8000, CH_160MHZ, CH_VALID, MAX_CHANNELS, NUM_2GHZ, SKU_11AC, SKU_11N, SKU_BAND_24GHZ,
    SKU_BAND_52GHZ, SKU_MIMO_DISABLE,
};

const SKU_11AX: u32 = 1 << 4;
const CH_GO_CONCURRENT: u16 = 1 << 6;

/// struct iwx_nvm_get_info_rsp and _v3 up to the channels
const NVM_HEADER: usize = 24;
/// 110 channels of 32 bits after their number, or 51 of 16 bits and two bytes of padding
const NVM_CHANNELS_V4: usize = 110 * 4;
const NVM_CHANNELS_V3: usize = 51 * 2;
/// struct iwx_mcc_update_resp
const MCC_HEADER: usize = 20;

/// struct itl_iwx_nvm
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IwxNvm<'a> {
    /// the flags of the channels, `channel_size` bytes each, for itl_iwx_channel_map()
    pub channels: Bytes<'a>,
    pub channel_size: u32,
    pub version: u16,
    pub n_hw_addrs: u8,
    pub tx_ant: u8,
    pub rx_ant: u8,
    pub band_24ghz: bool,
    pub band_52ghz: bool,
    pub ht: bool,
    pub vht: bool,
    pub he: bool,
    pub mimo_disable: bool,
    pub lar: bool,
}

/// struct itl_iwx_mcc
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IwxMcc<'a> {
    /// as IwxNvm::channels, 4 bytes each
    pub channels: Bytes<'a>,
    pub status: u32,
    pub mcc: u16,
    pub source: u8,
}

/// struct itl_iwx_channel
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IwxChannel {
    /// ieee80211_channel::ic_flags, 0 when it isn't valid
    pub flags: u32,
    pub number: u8,
    pub valid: bool,
    /// valid, and a P2P group owner may use it when the station is on it
    pub ir_concurrent: bool,
}

/// struct itl_iwx_channel_map
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelMap {
    pub n_channels: u32,
    /// one of the channels has the 160 MHz flag
    pub vht160: bool,
    pub channels: [IwxChannel; MAX_CHANNELS],
}

fn read_nvm(resp: &[u8], v4: bool) -> Option<IwxNvm<'_>> {
    let (head, rest) = resp.split_first_chunk::<NVM_HEADER>()?;
    let (channels, channel_size) = if v4 {
        // the number of channels isn't looked at, there is always the whole table
        (rest.get(4..).filter(|c| c.len() == NVM_CHANNELS_V4)?, 4)
    } else {
        (rest.get(..NVM_CHANNELS_V3).filter(|_| rest.len() == NVM_CHANNELS_V3 + 2)?, 2)
    };
    let sku = le32(&head[8..]);
    Some(IwxNvm {
        channels: channels.into(),
        channel_size,
        version: u16::from_le_bytes([head[4], head[5]]),
        n_hw_addrs: head[7],
        // the low byte of 32 bits
        tx_ant: head[12],
        rx_ant: head[16],
        band_24ghz: sku & SKU_BAND_24GHZ != 0,
        band_52ghz: sku & SKU_BAND_52GHZ != 0,
        ht: sku & SKU_11N != 0,
        vht: sku & SKU_11AC != 0,
        he: sku & SKU_11AX != 0,
        mimo_disable: sku & SKU_MIMO_DISABLE != 0,
        lar: le32(&head[20..]) != 0,
    })
}

/// The answer to NVM_GET_INFO, version 4 or 3. False: it doesn't have the length of that version.
#[no_mangle]
pub extern "C" fn itl_iwx_nvm_read<'a>(resp: Bytes<'a>, v4: bool, out: Option<Out<IwxNvm<'a>>>) -> bool {
    let (Some(nvm), Some(out)) = (read_nvm(resp.or_empty(), v4), out) else { return false };
    out.write(nvm);
    true
}

fn read_mcc(resp: &[u8]) -> Option<IwxMcc<'_>> {
    let (head, channels) = resp.split_first_chunk::<MCC_HEADER>()?;
    if channels.len() % 4 != 0 || u32::try_from(channels.len() / 4) != Ok(le32(&head[16..])) {
        return None;
    }
    let mcc = u16::from_le_bytes([head[4], head[5]]);
    Some(IwxMcc { channels: channels.into(), status: le32(head), mcc, source: head[12] })
}

/// The answer to MCC_UPDATE. False: its length isn't that of the number of channels in it.
#[no_mangle]
pub extern "C" fn itl_iwx_mcc_read<'a>(resp: Bytes<'a>, out: Option<Out<IwxMcc<'a>>>) -> bool {
    let (Some(mcc), Some(out)) = (read_mcc(resp.or_empty()), out) else { return false };
    out.write(mcc);
    true
}

fn channel_map(words: impl Iterator<Item = u16>, band_52ghz: bool, ht: bool, vht: bool) -> ChannelMap {
    const NONE: IwxChannel = IwxChannel { flags: 0, number: 0, valid: false, ir_concurrent: false };
    let mut map = ChannelMap { n_channels: 0, vht160: false, channels: [NONE; MAX_CHANNELS] };
    for (index, ((slot, &number), ch)) in map.channels.iter_mut().zip(&CHANNELS_8000).zip(words).enumerate() {
        let valid = ch & CH_VALID != 0 && (index < NUM_2GHZ || band_52ghz);
        map.vht160 |= ch & CH_160MHZ != 0;
        *slot = IwxChannel {
            flags: if valid { channel_flags(ht, vht, index, number, ch) } else { 0 },
            number,
            valid,
            ir_concurrent: valid && ch & CH_GO_CONCURRENT != 0,
        };
        map.n_channels += 1;
    }
    map
}

/// iwx_init_channel_map(): what each channel of the table may do. `channel_size`: 2 or 4 bytes, of which the first two are
/// used. Channels without flags in `channels` are left out, flags without a channel are ignored.
#[no_mangle]
pub extern "C" fn itl_iwx_channel_map(
    channels: Bytes,
    channel_size: u32,
    band_52ghz: bool,
    ht: bool,
    vht: bool,
    out: Option<Out<ChannelMap>>,
) {
    let Some(out) = out else { return };
    let size = if channel_size == 4 { 4 } else { 2 };
    let words = channels.or_empty().chunks_exact(size).map(|c| u16::from_le_bytes([c[0], c[1]]));
    out.write(channel_map(words, band_52ghz, ht, vht));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nvm() {
        let mut resp = vec![0; NVM_HEADER + 4 + NVM_CHANNELS_V4];
        resp[4..8].copy_from_slice(&[0x34, 0x12, 0, 5]);
        resp[8] = (SKU_BAND_24GHZ | SKU_11N | SKU_11AX) as u8;
        (resp[12], resp[16], resp[20], resp[28]) = (3, 1, 1, 0x41);
        let nvm = read_nvm(&resp, true).unwrap();
        assert_eq!((nvm.version, nvm.n_hw_addrs, nvm.tx_ant, nvm.rx_ant, nvm.lar), (0x1234, 5, 3, 1, true));
        assert_eq!((nvm.band_24ghz, nvm.band_52ghz, nvm.ht, nvm.vht, nvm.he), (true, false, true, false, true));
        assert_eq!((nvm.channels.or_empty()[0], nvm.channels.len()), (0x41, NVM_CHANNELS_V4));
        assert!(read_nvm(&resp, false).is_none());
        assert_eq!(read_nvm(&resp[..NVM_HEADER + NVM_CHANNELS_V3 + 2], false).unwrap().channels.len(), 102);
        for n in 0..resp.len() {
            assert!(read_nvm(&resp[..n], true).is_none());
        }
    }

    #[test]
    fn mcc() {
        let mut resp = vec![0; MCC_HEADER + 8];
        (resp[4], resp[5], resp[12], resp[16]) = (b'S', b'U', 3, 2);
        let mcc = read_mcc(&resp).unwrap();
        assert_eq!((mcc.mcc, mcc.source, mcc.channels.len()), (0x5553, 3, 8));
        assert!(read_mcc(&resp[..MCC_HEADER + 7]).is_none() && read_mcc(&resp[..MCC_HEADER + 4]).is_none());
        // 2^30 + 2 channels of 4 bytes would be 8 bytes in 32 bits
        resp[19] = 0x40;
        assert!(read_mcc(&resp).is_none());
    }

    #[test]
    fn channels() {
        let words = |n: usize| core::iter::repeat_n(CH_VALID | CH_GO_CONCURRENT | CH_160MHZ, n);
        let map = channel_map(words(110), true, true, true);
        assert_eq!((map.n_channels, map.vht160, map.channels[50].number), (51, true, 181));
        assert!(map.channels.iter().all(|c| c.valid && c.ir_concurrent && c.flags != 0));
        let map = channel_map(words(15), false, true, true);
        assert_eq!((map.n_channels, map.channels[13].valid, map.channels[14].valid), (15, true, false));
        assert_eq!((map.channels[14].flags, map.channels[14].ir_concurrent, map.channels[14].number), (0, false, 36));
    }
}
