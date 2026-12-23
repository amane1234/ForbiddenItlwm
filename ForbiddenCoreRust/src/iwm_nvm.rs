//! The NVM of the hal_iwm cards: the answer to a read command (iwm_nvm_read_chunk()) and the content of the sections
//! (iwm_parse_nvm_sections(), iwm_parse_nvm_data(), iwm_set_hw_address_8000() and iwm_init_channel_map()). Sending the
//! commands, reading the WFMP registers and filling net80211's channel table stay in C.
//!
//! The C read fixed offsets without the length of a section. Here a word that lies after the end of its section is 0
//! (no capability, a channel that isn't valid), and a MAC override that doesn't fit is an invalid one. For sections that
//! hold what is read from them the result is the same.

use crate::ffi::{Bytes, BytesMut, Out};
use crate::fw::{le32, EINVAL};

const ENOENT: i32 = 2;

// IWM_NVM_SECTION_TYPE_*
pub const SECTIONS: usize = 13;
const HW: usize = 0;
const SW: usize = 1;
const REGULATORY: usize = 3;
const REGULATORY_SDP: usize = 8;
const HW_8000: usize = 10;
const MAC_OVERRIDE: usize = 11;
const PHY_SKU: usize = 12;

// Offsets in 16-bit words. The names without 8000 are those of the 7000 family.
const HW_ADDR: usize = 0x15;
const SW_VERSION: usize = 0;
const SW_RADIO_CFG: usize = 1;
const SW_SKU: usize = 2;
const SW_N_HW_ADDRS: usize = 3;
const SW_CHANNELS: usize = 0x1e0 - 0x1c0;
const PHY_RADIO_CFG_8000: usize = 0;
const PHY_SKU_8000: usize = 2;
const MAC_OVERRIDE_ADDR_8000: usize = 1;
const LAR_OFFSET_8000_OLD: usize = 0x4c7;
const LAR_OFFSET_8000: usize = 0x507;
const LAR_ENABLED_8000: u16 = 0x7;

pub(crate) const SKU_BAND_24GHZ: u32 = 1 << 0;
pub(crate) const SKU_BAND_52GHZ: u32 = 1 << 1;
pub(crate) const SKU_11N: u32 = 1 << 2;
pub(crate) const SKU_11AC: u32 = 1 << 3;
pub(crate) const SKU_MIMO_DISABLE: u32 = 1 << 5;

// IWM_NVM_CHANNEL_*
pub(crate) const CH_VALID: u16 = 1 << 0;
const CH_ACTIVE: u16 = 1 << 3;
const CH_DFS: u16 = 1 << 7;
const CH_40MHZ: u16 = 1 << 9;
const CH_80MHZ: u16 = 1 << 10;
pub(crate) const CH_160MHZ: u16 = 1 << 11;

// IEEE80211_CHAN_* (nvm.cpp checks the values)
const CHAN_CCK: u32 = 0x0020;
const CHAN_OFDM: u32 = 0x0040;
const CHAN_2GHZ: u32 = 0x0080;
const CHAN_5GHZ: u32 = 0x0100;
const CHAN_PASSIVE: u32 = 0x0200;
const CHAN_DYN: u32 = 0x0400;
const CHAN_HT20: u32 = 0x0001_0000;
const CHAN_HT40U: u32 = 0x0002_0000;
const CHAN_HT40D: u32 = 0x0004_0000;
const CHAN_DFS: u32 = 0x0008_0000;
const CHAN_VHT80: u32 = 0x0800_0000;
const CHAN_VHT160: u32 = 0x1000_0000;

pub(crate) const NUM_2GHZ: usize = 14;
const FIRST_2GHZ_HT_MINUS: u8 = 5;
const LAST_2GHZ_HT_PLUS: u8 = 9;

/// iwm_nvm_channels[] and iwm_nvm_channels_8000[] (itlhdr.h): the channel of each word of the channel flags
static CHANNELS: [u8; 39] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, // 2.4 GHz
    36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165,
];
pub(crate) static CHANNELS_8000: [u8; MAX_CHANNELS] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, // 2.4 GHz
    36, 40, 44, 48, 52, 56, 60, 64, 68, 72, 76, 80, 84, 88, 92, 96, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136,
    140, 144, 149, 153, 157, 161, 165, 169, 173, 177, 181,
];
pub const MAX_CHANNELS: usize = 51;

/// Nvm::address_source: `hw_addr` is the address, it must be read from the WFMP registers, or there is none
pub const ADDRESS_FOUND: u8 = 0;
pub const ADDRESS_WFMP: u8 = 1;
pub const ADDRESS_NONE: u8 = 2;

/// struct itl_iwm_nvm_channel: a valid channel and its ieee80211_channel::ic_flags
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvmChannel {
    pub flags: u32,
    pub number: u8,
}

/// struct itl_iwm_nvm: what iwm_parse_nvm_data() put in struct iwm_nvm_data, and the channels
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nvm {
    /// the bits as they are in the NVM, as in struct iwm_nvm_data: 0 or the capability's bit
    pub band_24ghz: i32,
    pub band_52ghz: i32,
    pub ht: i32,
    pub vht: i32,
    pub mimo_disable: i32,
    pub n_hw_addrs: i32,
    pub version: u16,
    pub radio_type: u8,
    pub radio_step: u8,
    pub radio_dash: u8,
    pub radio_pnum: u8,
    /// 0 for the 7000 family, which doesn't have them
    pub tx_ant: u8,
    pub rx_ant: u8,
    pub hw_addr: [u8; 6],
    pub address_source: u8,
    /// false for the 7000 family
    pub lar_enabled: bool,
    pub vht160: bool,
    pub n_channels: u32,
    pub channels: [NvmChannel; MAX_CHANNELS],
}

/// Word `index` of a section, 0 after its end
fn word(section: &[u8], index: usize) -> u16 {
    match section.get(index * 2..).and_then(|s| s.first_chunk::<2>()) {
        Some(b) => u16::from_le_bytes(*b),
        None => 0,
    }
}

/// The 32-bit value at word `index`
fn dword(section: &[u8], index: usize) -> u32 {
    u32::from(word(section, index)) | u32::from(word(section, index + 1)) << 16
}

fn address(section: &[u8], index: usize) -> Option<[u8; 6]> {
    section.get(index * 2..)?.first_chunk::<6>().copied()
}

/// An address the driver may use: not the placeholder of an empty override, not broadcast, zero or a group address
fn usable_override(a: &[u8; 6]) -> bool {
    *a != [0x02, 0xcc, 0xaa, 0xff, 0xee, 0x00] && *a != [0xff; 6] && *a != [0; 6] && a[0] & 1 == 0
}

/// ic_flags of the channel at `index` of the table
pub(crate) fn channel_flags(ht: bool, vht: bool, index: usize, number: u8, ch: u16) -> u32 {
    let is_5ghz = index >= NUM_2GHZ;
    let mut flags = if is_5ghz { CHAN_5GHZ | CHAN_OFDM } else { CHAN_CCK | CHAN_OFDM | CHAN_DYN | CHAN_2GHZ };
    if ch & CH_ACTIVE == 0 {
        flags |= CHAN_PASSIVE;
    }
    if ht {
        flags |= CHAN_HT20;
    }
    if ch & CH_40MHZ != 0 {
        if !is_5ghz {
            if number <= LAST_2GHZ_HT_PLUS {
                flags |= CHAN_HT40U;
            }
            if number >= FIRST_2GHZ_HT_MINUS {
                flags |= CHAN_HT40D;
            }
        } else if (index - NUM_2GHZ) % 2 == 0 {
            flags |= CHAN_HT40U;
        } else {
            flags |= CHAN_HT40D;
        }
    }
    if vht {
        if ch & CH_80MHZ != 0 {
            flags |= CHAN_VHT80;
        }
        if ch & CH_160MHZ != 0 {
            flags |= CHAN_VHT160;
        }
    }
    if ch & CH_DFS != 0 {
        flags |= CHAN_DFS;
    }
    flags
}

/// iwm_init_channel_map(): the valid channels of `table`, whose flags start at word `first` of `section`
fn read_channels(nvm: &mut Nvm, section: &[u8], first: usize, table: &[u8]) {
    let mut n = 0;
    for (index, &number) in table.iter().enumerate() {
        let ch = word(section, first + index);
        if ch & CH_VALID == 0 || (index >= NUM_2GHZ && nvm.band_52ghz == 0) {
            continue;
        }
        if ch & CH_160MHZ != 0 {
            nvm.vht160 = true;
        }
        let flags = channel_flags(nvm.ht != 0, nvm.vht != 0, index, number, ch);
        if let Some(slot) = nvm.channels.get_mut(n) {
            *slot = NvmChannel { flags, number };
            n += 1;
        }
    }
    nvm.n_channels = n as u32;
}

fn set_sku(nvm: &mut Nvm, sku: u32) {
    nvm.band_24ghz = (sku & SKU_BAND_24GHZ) as i32;
    nvm.band_52ghz = (sku & SKU_BAND_52GHZ) as i32;
    nvm.ht = (sku & SKU_11N) as i32;
    nvm.vht = (sku & SKU_11AC) as i32;
    nvm.mimo_disable = (sku & SKU_MIMO_DISABLE) as i32;
}

const EMPTY: Nvm = Nvm {
    band_24ghz: 0,
    band_52ghz: 0,
    ht: 0,
    vht: 0,
    mimo_disable: 0,
    n_hw_addrs: 0,
    version: 0,
    radio_type: 0,
    radio_step: 0,
    radio_dash: 0,
    radio_pnum: 0,
    tx_ant: 0,
    rx_ant: 0,
    hw_addr: [0; 6],
    address_source: ADDRESS_FOUND,
    lar_enabled: false,
    vht160: false,
    n_channels: 0,
    channels: [NvmChannel { flags: 0, number: 0 }; MAX_CHANNELS],
};

/// The 7000 family. `sdp`: the NVM format of the 3168, with the channels in a section of their own.
fn parse_7000(sections: &[Option<&[u8]>; SECTIONS], sdp: bool) -> Option<Nvm> {
    let (sw, hw) = (sections[SW]?, sections[HW]?);
    let (channels, first) = if sdp { (sections[REGULATORY_SDP]?, 0) } else { (sw, SW_CHANNELS) };
    let mut nvm = EMPTY;
    nvm.version = word(sw, SW_VERSION);
    let radio = word(sw, SW_RADIO_CFG);
    nvm.radio_dash = (radio & 3) as u8;
    nvm.radio_step = (radio >> 2 & 3) as u8;
    nvm.radio_type = (radio >> 4 & 3) as u8;
    nvm.radio_pnum = (radio >> 6 & 3) as u8;
    set_sku(&mut nvm, u32::from(word(sw, SW_SKU)));
    nvm.n_hw_addrs = i32::from(word(sw, SW_N_HW_ADDRS));
    // stored as little endian 16-bit words: 214365
    let a = address(hw, HW_ADDR).unwrap_or([0; 6]);
    nvm.hw_addr = [a[1], a[0], a[3], a[2], a[5], a[4]];
    read_channels(&mut nvm, channels, first, &CHANNELS);
    Some(nvm)
}

/// The 8000 and 9000 families
fn parse_8000(sections: &[Option<&[u8]>; SECTIONS]) -> Option<Nvm> {
    let (sw, regulatory) = (sections[SW]?, sections[REGULATORY]?);
    if sections[HW_8000].is_none() && sections[MAC_OVERRIDE].is_none() {
        return None;
    }
    let phy_sku = sections[PHY_SKU]?;
    let mut nvm = EMPTY;
    nvm.version = word(sw, SW_VERSION);
    let radio = dword(phy_sku, PHY_RADIO_CFG_8000);
    nvm.radio_pnum = (radio & 0xf) as u8;
    nvm.radio_dash = (radio >> 4 & 0xf) as u8;
    nvm.radio_step = (radio >> 8 & 0xf) as u8;
    nvm.radio_type = (radio >> 12 & 0xfff) as u8;
    nvm.tx_ant = (radio >> 24 & 0xf) as u8;
    nvm.rx_ant = (radio >> 28) as u8;
    set_sku(&mut nvm, dword(phy_sku, PHY_SKU_8000));
    let lar = if nvm.version < 0xe39 { LAR_OFFSET_8000_OLD } else { LAR_OFFSET_8000 };
    nvm.lar_enabled = word(regulatory, lar) & LAR_ENABLED_8000 != 0;
    nvm.n_hw_addrs = i32::from(word(sw, SW_N_HW_ADDRS));
    match sections[MAC_OVERRIDE].and_then(|s| address(s, MAC_OVERRIDE_ADDR_8000)) {
        Some(a) if usable_override(&a) => nvm.hw_addr = a,
        _ if sections[HW_8000].is_some() => nvm.address_source = ADDRESS_WFMP,
        _ => nvm.address_source = ADDRESS_NONE,
    }
    read_channels(&mut nvm, regulatory, 0, &CHANNELS_8000);
    Some(nvm)
}

/// iwm_parse_nvm_sections(): 0, or ENOENT when a section the family needs is missing (a null pointer). `sections` has one
/// entry per section type.
#[no_mangle]
pub extern "C" fn itl_iwm_nvm_parse(
    sections: Option<&[Bytes; SECTIONS]>,
    family_7000: bool,
    sdp: bool,
    out: Option<Out<Nvm>>,
) -> i32 {
    let (Some(sections), Some(out)) = (sections, out) else { return EINVAL };
    let sections = sections.map(|s| s.get());
    let nvm = if family_7000 { parse_7000(&sections, sdp) } else { parse_8000(&sections) };
    match nvm {
        Some(nvm) => {
            out.write(nvm);
            0
        }
        None => ENOENT,
    }
}

/// The MAC address in the two WFMP registers
#[no_mangle]
pub extern "C" fn itl_iwm_nvm_wfmp_address(reg0: u32, reg1: u32, out: Option<Out<[u8; 6]>>) {
    let (a, b) = (reg0.to_be_bytes(), reg1.to_be_bytes());
    if let Some(out) = out {
        out.write([a[0], a[1], a[2], a[3], b[2], b[3]]);
    }
}

/// The answer to an NVM read (struct iwm_nvm_access_resp and the bytes after it): copies the data to `out`, which has the
/// size that was asked for, and gives its length. EINVAL: the read failed, or the answer is for another offset, longer
/// than what was asked for or longer than the buffer it is in.
#[no_mangle]
pub extern "C" fn itl_iwm_nvm_read_response(resp: Bytes, offset: u16, out: BytesMut, len: Option<Out<u16>>) -> i32 {
    let (Some((header, data)), Some(out), Some(len)) = (resp.or_empty().split_first_chunk::<8>(), out.get(), len) else {
        return EINVAL;
    };
    let head = le32(header);
    let (resp_offset, resp_length) = (head as u16, (head >> 16) as u16);
    let status = word(header, 3);
    if status != 0 || resp_offset != offset {
        return EINVAL;
    }
    let n = usize::from(resp_length);
    let (Some(from), Some(to)) = (data.get(..n), out.get_mut(..n)) else { return EINVAL };
    to.copy_from_slice(from);
    len.write(resp_length);
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::MaybeUninit;

    fn parse(sections: &[Option<Vec<u8>>; SECTIONS], family_7000: bool, sdp: bool) -> Result<Nvm, i32> {
        // SAFETY: null, length 0
        let absent = unsafe { Bytes::from_raw(core::ptr::null(), 0) };
        let raw: [Bytes; SECTIONS] = core::array::from_fn(|i| sections[i].as_deref().map_or(absent, Bytes::from));
        let mut out = MaybeUninit::uninit();
        match itl_iwm_nvm_parse(Some(&raw), family_7000, sdp, Some(&mut out)) {
            // SAFETY: written when 0 is returned
            0 => Ok(unsafe { out.assume_init() }),
            e => Err(e),
        }
    }

    fn put(section: &mut [u8], index: usize, value: u16) {
        section[index * 2..index * 2 + 2].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn family_7000() {
        let mut s: [Option<Vec<u8>>; SECTIONS] = Default::default();
        assert_eq!(parse(&s, true, false), Err(ENOENT));
        let mut hw = vec![0; 64];
        hw[HW_ADDR * 2..HW_ADDR * 2 + 6].copy_from_slice(&[0x11, 0x00, 0x33, 0x22, 0x55, 0x44]);
        let mut sw = vec![0; 256];
        put(&mut sw, SW_SKU, 0x7);
        put(&mut sw, SW_CHANNELS, CH_VALID | CH_ACTIVE | CH_40MHZ);
        put(&mut sw, SW_CHANNELS + 15, CH_VALID | CH_DFS | CH_40MHZ);
        s[HW] = Some(hw);
        s[SW] = Some(sw);
        let nvm = parse(&s, true, false).unwrap();
        assert_eq!(nvm.hw_addr, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!((nvm.band_24ghz, nvm.band_52ghz, nvm.ht, nvm.vht), (1, 2, 4, 0));
        assert_eq!(nvm.n_channels, 2);
        let (a, b) = (nvm.channels[0], nvm.channels[1]);
        assert_eq!((a.number, a.flags), (1, 0x20 | 0x40 | 0x400 | 0x80 | CHAN_HT20 | CHAN_HT40U));
        assert_eq!((b.number, b.flags), (40, 0x100 | 0x40 | CHAN_PASSIVE | CHAN_HT20 | CHAN_HT40D | CHAN_DFS));
        assert_eq!(parse(&s, true, true), Err(ENOENT));
    }

    #[test]
    fn family_8000_addresses_and_short_sections() {
        let mut s: [Option<Vec<u8>>; SECTIONS] = Default::default();
        s[SW] = Some(vec![]);
        s[REGULATORY] = Some(vec![0xff; 3]);
        s[PHY_SKU] = Some(vec![0xff; 8]);
        assert_eq!(parse(&s, false, false), Err(ENOENT));
        s[MAC_OVERRIDE] = Some(vec![0, 0, 2, 1, 2, 3, 4, 5]);
        let nvm = parse(&s, false, false).unwrap();
        assert_eq!((nvm.address_source, nvm.hw_addr), (ADDRESS_FOUND, [2, 1, 2, 3, 4, 5]));
        assert_eq!((nvm.n_channels, nvm.lar_enabled, nvm.tx_ant, nvm.rx_ant), (1, false, 0xf, 0xf));
        s[MAC_OVERRIDE] = Some(vec![0, 0, 2, 1, 2, 3, 4]); // a byte short
        assert_eq!(parse(&s, false, false).unwrap().address_source, ADDRESS_NONE);
        s[HW_8000] = Some(vec![]);
        assert_eq!(parse(&s, false, false).unwrap().address_source, ADDRESS_WFMP);
    }

    #[test]
    fn read_response() {
        let mut out = [0u8; 4];
        let mut run = |resp: &[u8], offset| {
            let mut len = MaybeUninit::new(0xffff);
            let to = unsafe { core::mem::transmute::<Bytes, BytesMut>(Bytes::from_raw(out.as_mut_ptr(), 4)) };
            let r = itl_iwm_nvm_read_response(resp.into(), offset, to, Some(&mut len));
            // SAFETY: initialised above
            (r, unsafe { len.assume_init() })
        };
        assert_eq!(run(&[0, 0, 3, 0, 1, 0, 0, 0, 7, 8, 9], 0), (0, 3));
        assert_eq!(run(&[0, 0, 3, 0, 1, 0, 0, 0, 7, 8], 0).0, EINVAL); // cut
        assert_eq!(run(&[0, 0, 5, 0, 1, 0, 0, 0, 7, 8, 9, 10, 11], 0).0, EINVAL); // more than asked for
        assert_eq!(run(&[0, 0, 0, 0, 1, 0, 1, 0], 0).0, EINVAL); // status
        assert_eq!(run(&[2, 0, 0, 0, 1, 0, 0, 0], 0).0, EINVAL); // offset
        assert_eq!(out, [7, 8, 9, 0]);
    }

    #[test]
    fn wfmp() {
        let mut out = MaybeUninit::uninit();
        itl_iwm_nvm_wfmp_address(0x0011_2233, 0xffff_4455, Some(&mut out));
        // SAFETY: written above
        assert_eq!(unsafe { out.assume_init() }, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    }
}
