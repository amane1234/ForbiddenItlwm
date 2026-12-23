//! The firmware image of the hal_iwm cards: everything iwm_read_firmware() (itlwm/hal_iwm/fw.cpp) does with the bytes, the
//! header, the walk (fw.rs) and what each TLV means, and the search for the paging sections (iwm_fill_paging_mem()).
//! Loading and unpacking the file, the log messages and the version string stay in C.
//!
//! The result is that of the C for every image it could read safely. These are now refused:
//!   - an image shorter than its header
//!   - an API or capability index with the top bit set, which passed the C's signed comparison and set bits before the
//!     start of the array (a capability index is not refused but ends the parsing, like every other one that is too big)
//!   - a probe length or a number of scan channels with the top bit set, which passed as a negative number

use crate::ffi::Bytes;
use crate::fw::{check_header, le32, skip_length, tlv_header, EINVAL, HEADER_SIZE, TLV_HEADER};
use core::ptr::null;

pub(crate) const ERANGE: i32 = 34;

const MAX_SECTIONS: usize = 16;
const MAX_CMD_VERSIONS: usize = 64;
/// IWM_UCODE_TYPE_*: regular, init, WoWLAN, regular with usniffer
pub const IMAGES: usize = 4;
const REGULAR: usize = 0;
const INIT: usize = 1;
const WOWLAN: usize = 2;
const USNIFFER: usize = 3;

pub(crate) const FLAGS_PAN: i32 = 1 << 0;
pub(crate) const MAX_PROBE_LEN: u32 = 512;
const MAX_SCAN_CHANNELS: u32 = 52;
const MAX_PAGING_IMAGE: u32 = 32 * 8 * 4096;
const PAGING_PAGE: u32 = 4096;
const PAGING_SEPARATOR: u32 = 0xaaaa_bbbb;
const CIPHER_SCHEME_SIZE: usize = 13;
pub(crate) const CMD_VERSION_SIZE: usize = 4;
pub(crate) const FSEQ_VERSION_SIZE: usize = 32 + 20;

// IwmFw::stop: what ended the parsing, for the log
pub const STOP_NONE: u32 = 0;
/// not a TLV firmware image; nothing else was written
pub const STOP_HEADER: u32 = 1;
/// the TLV `tlv_type` was refused
pub const STOP_TLV: u32 = 2;
/// the TLV `tlv_type` claims more than the `left` bytes there are
pub const STOP_TOO_SHORT: u32 = 3;
/// a paging image of `paging_size` bytes: too big, or not a multiple of the page size
pub const STOP_PAGING_SIZE: u32 = 4;
pub const STOP_PAGING_ALIGN: u32 = 5;

/// struct itl_iwm_fw_section, struct iwm_fw_onesect. `data` points into the image; here it is only made and compared
/// with null.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwSection {
    pub data: *const u8,
    pub length: u32,
    pub offset: u32,
}

/// struct itl_iwm_fw_image, struct iwm_fw_sects
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwImage {
    pub sections: [FwSection; MAX_SECTIONS],
    pub total: usize,
    pub count: i32,
    pub paging_size: u32,
}

/// struct itl_iwm_fw_calib, struct iwm_tlv_calib_ctrl
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Calib {
    pub flow_trigger: u32,
    pub event_trigger: u32,
}

/// struct itl_iwm_fw: the fields of struct iwm_softc that the TLVs set. The caller fills in the current values; one that
/// no TLV sets stays as it is.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IwmFw {
    pub capaflags: i32,
    pub max_probe_len: i32,
    pub n_scan_channels: i32,
    pub phy_config: i32,
    pub n_cmd_versions: i32,
    pub api: [u8; 16],
    pub capa: [u8; 16],
    /// struct iwm_fw_cmd_version: command, group, command version, notification version
    pub cmd_versions: [[u8; CMD_VERSION_SIZE]; MAX_CMD_VERSIONS],
    pub calib: [Calib; IMAGES],
    /// major, minor, API
    pub version: [u32; 3],
    /// the FSEQ version text (32 bytes, perhaps without a NUL) in the image, or null
    pub fseq_version: *const u8,
    pub stop: u32,
    pub tlv_type: u32,
    pub paging_size: u32,
    pub left: usize,
}

/// Why a TLV is refused: the value of IwmFw::stop and the error
pub(crate) struct Refused(pub(crate) u32, pub(crate) i32);
pub(crate) const INVALID: Refused = Refused(STOP_TLV, EINVAL);

pub(crate) enum Next {
    /// go on after this many bytes of value
    Skip(usize),
    /// the C leaves the loop here without an error
    Finish,
}

pub(crate) fn first_u32(v: &[u8]) -> Result<u32, Refused> {
    v.first_chunk::<4>().map(|b| le32(b)).ok_or(INVALID)
}

/// The value of a TLV that must be exactly one 32-bit number
pub(crate) fn only_u32(v: &[u8]) -> Result<u32, Refused> {
    if v.len() == 4 {
        first_u32(v)
    } else {
        Err(INVALID)
    }
}

/// iwm_firmware_store_section(): the load offset, then the data
pub(crate) fn store_section(
    sections: &mut [FwSection],
    count: &mut i32,
    total: &mut usize,
    v: &[u8],
) -> Result<(), Refused> {
    let (offset, data) = v.split_first_chunk::<4>().ok_or(INVALID)?;
    let index = usize::try_from(*count).map_err(|_| INVALID)?;
    let section = sections.get_mut(index).ok_or(INVALID)?;
    let length = data.len() as u32; // the TLV's length is 32 bits
    *section = FwSection { data: data.as_ptr(), length, offset: le32(offset) };
    *count += 1;
    *total = total.wrapping_add(data.len());
    Ok(())
}

impl FwImage {
    fn store(&mut self, v: &[u8]) -> Result<(), Refused> {
        store_section(&mut self.sections, &mut self.count, &mut self.total, v)
    }
}

/// DEF_CALIB: the image type and its two triggers
pub(crate) fn store_calib(calib: &mut [Calib; IMAGES], v: &[u8]) -> Result<(), Refused> {
    let v: &[u8; 12] = v.try_into().map_err(|_| INVALID)?;
    let calib = usize::try_from(le32(v)).ok().and_then(|i| calib.get_mut(i)).ok_or(INVALID)?;
    *calib = Calib { flow_trigger: le32(&v[4..]), event_trigger: le32(&v[8..]) };
    Ok(())
}

/// FW_VERSION: major, minor, API
pub(crate) fn read_version(v: &[u8]) -> Result<[u32; 3], Refused> {
    let v: &[u8; 12] = v.try_into().map_err(|_| INVALID)?;
    Ok([le32(v), le32(&v[4..]), le32(&v[8..])])
}

/// API changes and enabled capabilities: an index and the 32 bits of that word. False when the index is too big.
pub(crate) fn set_bits(bits: &mut [u8; 16], v: &[u8]) -> Result<bool, Refused> {
    let v: &[u8; 8] = v.try_into().map_err(|_| INVALID)?;
    let Some(word) = usize::try_from(le32(v)).ok().and_then(|i| bits.chunks_exact_mut(4).nth(i)) else {
        return Ok(false);
    };
    for (to, from) in word.iter_mut().zip(&v[4..]) {
        *to |= from;
    }
    Ok(true)
}

/// iwm_store_cscheme(): only checked, the driver encrypts in software
pub(crate) fn check_cipher_schemes(v: &[u8]) -> Result<(), Refused> {
    let (&n, schemes) = v.split_first().ok_or(INVALID)?;
    if schemes.len() < usize::from(n) * CIPHER_SCHEME_SIZE {
        return Err(INVALID);
    }
    Ok(())
}

pub(crate) fn store_cmd_versions(
    versions: &mut [[u8; CMD_VERSION_SIZE]],
    count: &mut i32,
    v: &[u8],
) -> Result<Next, Refused> {
    let n = v.len() / CMD_VERSION_SIZE;
    if *count != 0 || n > versions.len() {
        return Err(INVALID);
    }
    for (to, from) in versions.iter_mut().zip(v.chunks_exact(CMD_VERSION_SIZE)) {
        to.copy_from_slice(from);
    }
    *count = n as i32;
    // the walk goes on after the whole entries, as in the C
    Ok(Next::Skip(n * CMD_VERSION_SIZE))
}

/// One TLV: the switch of iwm_read_firmware()
fn apply(fw: &mut IwmFw, images: &mut [FwImage; IMAGES], ty: u32, v: &[u8]) -> Result<Next, Refused> {
    match ty {
        // PROBE_MAX_LEN
        6 => {
            let n = first_u32(v)?;
            fw.max_probe_len = n as i32;
            if n > MAX_PROBE_LEN {
                return Err(INVALID);
            }
        }
        // PAN
        7 => {
            if !v.is_empty() {
                return Err(INVALID);
            }
            fw.capaflags |= FLAGS_PAN;
        }
        // FLAGS: only the first word counts, and it replaces what PAN set
        18 => fw.capaflags = first_u32(v)? as i32,
        // SEC_RT, SEC_INIT, SEC_WOWLAN, SEC_RT_USNIFFER
        19 => images[REGULAR].store(v)?,
        20 => images[INIT].store(v)?,
        21 => images[WOWLAN].store(v)?,
        34 => images[USNIFFER].store(v)?,
        // DEF_CALIB
        22 => store_calib(&mut fw.calib, v)?,
        // PHY_SKU
        23 => fw.phy_config = only_u32(v)? as i32,
        // NUM_OF_CPU
        27 => {
            if !matches!(only_u32(v)?, 1 | 2) {
                return Err(INVALID);
            }
        }
        // CSCHEME
        28 => check_cipher_schemes(v)?,
        // API_CHANGES_SET
        29 => {
            if !set_bits(&mut fw.api, v)? {
                return Err(INVALID);
            }
        }
        // ENABLED_CAPABILITIES
        30 => {
            if !set_bits(&mut fw.capa, v)? {
                return Ok(Next::Finish);
            }
        }
        // N_SCAN_CHANNELS
        31 => {
            let n = only_u32(v)?;
            fw.n_scan_channels = n as i32;
            if n > MAX_SCAN_CHANNELS {
                return Err(Refused(STOP_TLV, ERANGE));
            }
        }
        // PAGING
        32 => {
            let size = only_u32(v)?;
            fw.paging_size = size;
            if size > MAX_PAGING_IMAGE {
                return Err(Refused(STOP_PAGING_SIZE, EINVAL));
            }
            if size % PAGING_PAGE != 0 {
                return Err(Refused(STOP_PAGING_ALIGN, EINVAL));
            }
            images[REGULAR].paging_size = size;
            images[USNIFFER].paging_size = size;
        }
        // FW_VERSION
        36 => fw.version = read_version(v)?,
        // CMD_VERSIONS
        48 => return store_cmd_versions(&mut fw.cmd_versions, &mut fw.n_cmd_versions, v),
        // FSEQ_VERSION: 32 bytes of text and a SHA-1
        60 => {
            if v.len() != FSEQ_VERSION_SIZE {
                return Err(INVALID);
            }
            fw.fseq_version = v.as_ptr();
        }
        // Not used by the driver: SDIO_ADMA_ADDR, FW_DBG_DEST, FW_DBG_CONF, FW_GSCAN_CAPA, FW_MEM_SEG, IML,
        // FW_FMAC_API_VERSION, UMAC_DEBUG_ADDRS, LMAC_DEBUG_ADDRS, FW_RECOVERY_INFO, HW_TYPE, FW_FMAC_RECOVERY_INFO,
        // FW_DBG_DUMP_LST, two undocumented ones of the 9000 image, and the debug TLVs
        35 | 38 | 39 | 50..=55 | 57..=59 | 0x1000 | 0x100_0003..=0x100_0009 => {}
        _ => return Err(INVALID),
    }
    Ok(Next::Skip(v.len()))
}

/// The TLVs after the header
fn walk(fw: &mut IwmFw, images: &mut [FwImage; IMAGES], mut left: &[u8]) -> Result<(), Refused> {
    while let Some((header, rest)) = left.split_first_chunk::<TLV_HEADER>() {
        let (ty, length) = tlv_header(header);
        fw.tlv_type = ty;
        fw.left = rest.len();
        let value = rest.get(..length).ok_or(Refused(STOP_TOO_SHORT, EINVAL))?;
        let Next::Skip(used) = apply(fw, images, ty, value)? else { break };
        // padding that is missing at the end of the file is fine
        let Some(next) = skip_length(used, rest.len()).and_then(|n| rest.get(n..)) else { break };
        left = next;
    }
    Ok(())
}

/// Reads the image: 0 or an errno value, with the reason in `fw.stop`. What the TLVs before a refused one set is kept, as
/// in the C. The sections point into `raw`.
#[no_mangle]
pub extern "C" fn itl_iwm_fw_parse(
    raw: Bytes,
    fw: Option<&mut IwmFw>,
    images: Option<&mut [FwImage; IMAGES]>,
) -> i32 {
    let (Some(fw), Some(images)) = (fw, images) else { return EINVAL };
    fw.fseq_version = null();
    (fw.stop, fw.tlv_type, fw.paging_size, fw.left) = (STOP_HEADER, 0, 0, 0);
    let Some((header, body)) = raw.or_empty().split_first_chunk::<HEADER_SIZE>() else { return EINVAL };
    let Some(ver) = check_header(header) else { return EINVAL };
    // IWM_UCODE_MAJOR, IWM_UCODE_MINOR, IWM_UCODE_API
    fw.version = [ver >> 24, ver >> 16 & 0xff, ver >> 8 & 0xff];
    let (stop, err) = match walk(fw, images, body) {
        Ok(()) => (STOP_NONE, 0),
        Err(Refused(stop, err)) => (stop, err),
    };
    fw.stop = stop;
    err
}

/// Where the paging image of CPU2 starts: the index of its CSS section, the one after the paging separator; the pages are
/// in the section after it. -1 when either is missing, or the pages are fewer than `paging_size` bytes.
#[no_mangle]
pub extern "C" fn itl_iwm_fw_paging_section(image: Option<&FwImage>) -> i32 {
    let Some(image) = image else { return -1 };
    let Some(separator) = image.sections.iter().position(|s| s.offset == PAGING_SEPARATOR) else { return -1 };
    match image.sections.get(separator + 1..) {
        Some([css, pages, ..]) if !css.data.is_null() && !pages.data.is_null() && pages.length >= image.paging_size => {
            separator as i32 + 1
        }
        _ => -1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO_SECTION: FwSection = FwSection { data: null(), length: 0, offset: 0 };
    const NO_IMAGE: FwImage = FwImage { sections: [NO_SECTION; MAX_SECTIONS], total: 0, count: 0, paging_size: 0 };

    fn parse(tlvs: &[(u32, &[u8])]) -> (i32, IwmFw, [FwImage; IMAGES]) {
        let mut raw = vec![0u8; HEADER_SIZE];
        raw[4..8].copy_from_slice(&0x0a4c_5749u32.to_le_bytes());
        raw[72..76].copy_from_slice(&0x1102_0304u32.to_le_bytes());
        for (t, d) in tlvs {
            raw.extend_from_slice(&t.to_le_bytes());
            raw.extend_from_slice(&(d.len() as u32).to_le_bytes());
            raw.extend_from_slice(d);
            raw.resize(raw.len().next_multiple_of(4), 0);
        }
        let mut fw = IwmFw {
            capaflags: 0,
            max_probe_len: 0,
            n_scan_channels: 40,
            phy_config: 0,
            n_cmd_versions: 0,
            api: [0; 16],
            capa: [0; 16],
            cmd_versions: [[0; 4]; MAX_CMD_VERSIONS],
            calib: [Calib { flow_trigger: 0, event_trigger: 0 }; IMAGES],
            version: [0; 3],
            fseq_version: null(),
            stop: 0,
            tlv_type: 0,
            paging_size: 0,
            left: 0,
        };
        let mut images = [NO_IMAGE; IMAGES];
        let err = itl_iwm_fw_parse((&raw[..]).into(), Some(&mut fw), Some(&mut images));
        (err, fw, images)
    }

    fn words(w: &[u32]) -> Vec<u8> {
        w.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn sections_and_flags() {
        let (err, fw, images) = parse(&[
            (7, &[]),
            (18, &words(&[0x10, 0xff])),
            (19, &words(&[0x1000, 1, 2])),
            (19, &words(&[0x2000, 1])),
            (34, &words(&[0x3000])),
            (29, &words(&[1, 0x8000_0001])),
            (48, &[1, 2, 3, 4, 5, 6, 7, 8]),
        ]);
        assert_eq!((err, fw.stop, fw.capaflags, fw.version), (0, STOP_NONE, 0x10, [0x11, 2, 3]));
        assert_eq!((images[0].count, images[0].total, images[3].count), (2, 12, 1));
        assert_eq!((images[0].sections[1].offset, images[0].sections[1].length), (0x2000, 4));
        assert_eq!(fw.api[4..8], [1, 0, 0, 0x80]);
        assert_eq!((fw.n_cmd_versions, fw.cmd_versions[1]), (2, [5, 6, 7, 8]));
    }

    #[test]
    fn refused() {
        for (tlv, want) in [
            ((29, words(&[4, 1])), (EINVAL, STOP_TLV)),
            ((29, words(&[0xffff_ffff, 1])), (EINVAL, STOP_TLV)),
            ((30, words(&[0xffff_ffff, 1])), (0, STOP_NONE)),
            ((31, words(&[53])), (ERANGE, STOP_TLV)),
            ((31, words(&[0x8000_0000])), (ERANGE, STOP_TLV)),
            ((6, words(&[0x8000_0000])), (EINVAL, STOP_TLV)),
            ((32, words(&[MAX_PAGING_IMAGE + 4096])), (EINVAL, STOP_PAGING_SIZE)),
            ((32, words(&[4095])), (EINVAL, STOP_PAGING_ALIGN)),
            ((19, vec![0; 3]), (EINVAL, STOP_TLV)),
            ((40, vec![]), (EINVAL, STOP_TLV)),
        ] {
            let (err, fw, _) = parse(&[(tlv.0, &tlv.1)]);
            assert_eq!((err, fw.stop), want, "TLV {}", tlv.0);
        }
        let section = words(&[1]);
        assert_eq!(parse(&vec![(20u32, &section[..]); 16]).0, 0);
        assert_eq!(parse(&vec![(20u32, &section[..]); 17]).0, EINVAL);
    }

    #[test]
    fn paging() {
        let page = vec![0u8; 4 + 4096];
        let separator = words(&[PAGING_SEPARATOR]);
        let find = |tlvs: &[(u32, &[u8])]| itl_iwm_fw_paging_section(Some(&parse(tlvs).2[0]));
        let size = words(&[4096]);
        assert_eq!(find(&[(19, &size), (19, &separator), (19, &page), (19, &page), (32, &size)]), 2);
        assert_eq!(find(&[(19, &size), (19, &separator), (19, &page), (32, &size)]), -1);
        assert_eq!(find(&[(19, &size), (19, &separator), (19, &page), (19, &page[1..]), (32, &size)]), -1);
        assert_eq!(find(&[(19, &page), (19, &page), (32, &size)]), -1);
    }
}
