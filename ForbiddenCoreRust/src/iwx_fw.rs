//! The firmware image of the hal_iwx cards: everything iwx_read_firmware() (itlwm/hal_iwx/ItlIwx.cpp) does with the bytes,
//! as iwm_fw.rs for hal_iwm, and the PNVM file (iwx_read_pnvm(), iwx_pnvm_handle_section()). Loading and unpacking the
//! files, the DMA memory, the log messages and the version string stay in C.
//!
//! The result is that of the C for every image it could read safely. These are now refused:
//!   - an API index, a probe length, a number of scan channels or of stations with the top bit set, which passed the C's
//!     signed comparisons (an API index then set bits before the start of the array); such a capability index is ignored,
//!     like every other one that is too big
//!   - a PNVM SKU shorter than its three words, which the C read from what follows it
//!
//! The data of a PNVM section is copied once, into the DMA memory; the C collected it in a growing buffer first.

use crate::ffi::{write, Bytes, BytesMut, Out};
use crate::fw::{check_header, le32, skip_length, tlv_header, EINVAL, HEADER_SIZE, TLV_HEADER};
use crate::iwm_fw::{
    check_cipher_schemes, first_u32, only_u32, read_version, set_bits, store_calib, store_cmd_versions, store_section,
    Calib, FwSection, Next, Refused, CMD_VERSION_SIZE, ERANGE, FLAGS_PAN, FSEQ_VERSION_SIZE, IMAGES, INVALID, MAX_PROBE_LEN,
    STOP_HEADER, STOP_NONE, STOP_TLV, STOP_TOO_SHORT,
};
use core::ptr::null;

const MAX_SECTIONS: usize = 60;
const MAX_CMD_VERSIONS: usize = 800;
const MAX_SCAN_CHANNELS: u32 = 256;
const MAX_STATIONS: u32 = 16;
const MAX_IML: usize = 2048 * 10;
const MAX_DEBUG_CONFIGS: usize = 32;
const DEBUG_DEST_SIZE: usize = 22;
const DEBUG_REG_OP_SIZE: usize = 12;
const DEBUG_CONFIG_SIZE: usize = 4;
const UMAC_DEBUG_ADDRS_SIZE: usize = 2 * 4;
const LMAC_DEBUG_ADDRS_SIZE: usize = 8 * 4;
/// IWX_FW_ADDR_CACHE_CONTROL
const CACHE_CONTROL: u32 = 0xc000_0000;
// IWX_ERROR_EVENT_TABLE_*
const TABLE_LMAC1: u32 = 1 << 0;
const TABLE_UMAC: u32 = 1 << 2;

/// struct itl_iwx_fw_image, struct iwx_fw_sects
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IwxImage {
    pub sections: [FwSection; MAX_SECTIONS],
    pub total: usize,
    pub count: i32,
}

/// struct itl_iwx_fw_debug: the debug part of struct iwx_fw_info. The pointers go into the image and are only made and
/// compared with null here.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Debug {
    pub found: i32,
    pub version: *const u8,
    pub n_registers: u8,
    pub destination: *const u8,
    pub configs: [*const u8; MAX_DEBUG_CONFIGS],
    pub config_lengths: [usize; MAX_DEBUG_CONFIGS],
}

/// struct itl_iwx_fw: the fields of struct iwx_softc that the TLVs set. The caller fills in the current values; one that
/// no TLV sets stays as it is.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IwxFw {
    pub capaflags: i32,
    pub max_probe_len: i32,
    pub n_scan_channels: i32,
    pub phy_config: i32,
    pub n_cmd_versions: i32,
    pub n_stations: i32,
    pub api: [u8; 16],
    pub capa: [u8; 16],
    pub calib: [Calib; IMAGES],
    /// major, minor, API
    pub version: [u32; 3],
    pub umac_error_table: u32,
    pub lmac_error_table: u32,
    pub error_tables: u32,
    /// the FSEQ version text (32 bytes, perhaps without a NUL) in the image, or null
    pub fseq_version: *const u8,
    /// the image loader in the image, or null
    pub iml: *const u8,
    pub iml_length: usize,
    /// the last valid number of stations, or -1
    pub valid_stations: i32,
    pub stop: u32,
    pub tlv_type: u32,
    /// how many TLVs of an unknown type were ignored, and the last type
    pub n_unknown: u32,
    pub unknown_type: u32,
    pub left: usize,
}

/// What the TLVs are stored in
struct Target<'a> {
    fw: &'a mut IwxFw,
    images: &'a mut [IwxImage; IMAGES],
    debug: &'a mut Debug,
    cmd_versions: &'a mut [[u8; CMD_VERSION_SIZE]; MAX_CMD_VERSIONS],
    /// the card has the error tables that the DEBUG_ADDRS TLVs tell about: family 22000 or newer
    error_tables: bool,
}

/// A TLV of exactly `size` bytes that starts with a device address
fn device_address(v: &[u8], size: usize) -> Result<u32, Refused> {
    if v.len() != size {
        return Err(INVALID);
    }
    Ok(first_u32(v)? & !CACHE_CONTROL)
}

impl Target<'_> {
    fn store(&mut self, image: usize, v: &[u8]) -> Result<(), Refused> {
        let image = &mut self.images[image];
        store_section(&mut image.sections, &mut image.count, &mut image.total, v)
    }

    /// FW_DBG_DEST: the first one counts
    fn debug_destination(&mut self, v: &[u8]) -> Result<(), Refused> {
        let registers = v.get(DEBUG_DEST_SIZE..).ok_or(INVALID)?;
        self.debug.version = v.as_ptr();
        if v[0] != 0 {
            return Err(INVALID);
        }
        if self.debug.found == 0 {
            self.debug.found = 1;
            self.debug.destination = v.as_ptr();
            // The field has 8 bits and the C puts the bytes in it before it divides: 21 registers at most.
            self.debug.n_registers = registers.len() as u8 / DEBUG_REG_OP_SIZE as u8;
        }
        Ok(())
    }

    /// FW_DBG_CONF: the first one of each number, after a destination
    fn debug_config(&mut self, v: &[u8]) {
        if v.len() < DEBUG_CONFIG_SIZE || self.debug.found == 0 {
            return;
        }
        let number = usize::from(v[0]);
        if let Some(config) = self.debug.configs.get_mut(number).filter(|c| c.is_null()) {
            *config = v.as_ptr();
            self.debug.config_lengths[number] = v.len();
        }
    }

    /// One TLV: the switch of iwx_read_firmware()
    fn apply(&mut self, ty: u32, v: &[u8]) -> Result<Next, Refused> {
        let fw = &mut *self.fw;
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
            // SEC_RT, SEC_INIT, SEC_WOWLAN, SEC_RT_USNIFFER: the index is the IWX_UCODE_TYPE_*
            19 => self.store(0, v)?,
            20 => self.store(1, v)?,
            21 => self.store(2, v)?,
            34 => self.store(3, v)?,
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
            // ENABLED_CAPABILITIES: a word that this driver doesn't know is ignored
            30 => {
                set_bits(&mut fw.capa, v)?;
            }
            // N_SCAN_CHANNELS
            31 => {
                let n = only_u32(v)?;
                fw.n_scan_channels = n as i32;
                if n > MAX_SCAN_CHANNELS {
                    return Err(Refused(STOP_TLV, ERANGE));
                }
            }
            // PAGING: not used
            32 => {
                only_u32(v)?;
            }
            // FW_VERSION
            36 => fw.version = read_version(v)?,
            38 => self.debug_destination(v)?,
            39 => self.debug_config(v),
            // CMD_VERSIONS
            48 => return store_cmd_versions(self.cmd_versions, &mut fw.n_cmd_versions, v),
            // IML, the image loader
            52 => {
                if v.len() > MAX_IML {
                    return Err(INVALID);
                }
                (fw.iml, fw.iml_length) = (v.as_ptr(), v.len());
            }
            // UMAC_DEBUG_ADDRS, LMAC_DEBUG_ADDRS: the first word is where the error table is
            54 => {
                let address = device_address(v, UMAC_DEBUG_ADDRS_SIZE)?;
                if self.error_tables {
                    fw.umac_error_table = address;
                    fw.error_tables |= TABLE_UMAC;
                }
            }
            55 => {
                let address = device_address(v, LMAC_DEBUG_ADDRS_SIZE)?;
                if self.error_tables {
                    fw.lmac_error_table = address;
                    fw.error_tables |= TABLE_LMAC1;
                }
            }
            // FSEQ_VERSION: 32 bytes of text and a SHA-1
            60 => {
                if v.len() != FSEQ_VERSION_SIZE {
                    return Err(INVALID);
                }
                fw.fseq_version = v.as_ptr();
            }
            // FW_NUM_STATIONS
            0x100 => {
                let n = only_u32(v)?;
                fw.n_stations = n as i32;
                if n > MAX_STATIONS {
                    return Err(INVALID);
                }
                fw.valid_stations = n as i32;
            }
            // Not used by the driver: SDIO_ADMA_ADDR, FW_GSCAN_CAPA, FW_MEM_SEG, FW_RECOVERY_INFO, HW_TYPE,
            // PHY_INTEGRATION_VERSION, undocumented ones of the cc-a0-48 and cc-a0-67 images, and the debug TLVs
            35 | 50 | 51 | 57 | 58 | 61 | 0x100_0000 | 0x100_0002..=0x100_000b => {}
            _ => {
                fw.n_unknown += 1;
                fw.unknown_type = ty;
            }
        }
        Ok(Next::Skip(v.len()))
    }

    /// The TLVs after the header
    fn walk(&mut self, mut left: &[u8]) -> Result<(), Refused> {
        while let Some((header, rest)) = left.split_first_chunk::<TLV_HEADER>() {
            let (ty, length) = tlv_header(header);
            self.fw.tlv_type = ty;
            self.fw.left = rest.len();
            let value = rest.get(..length).ok_or(Refused(STOP_TOO_SHORT, EINVAL))?;
            let Next::Skip(used) = self.apply(ty, value)? else { break };
            // padding that is missing at the end of the file is fine
            let Some(next) = skip_length(used, rest.len()).and_then(|n| rest.get(n..)) else { break };
            left = next;
        }
        Ok(())
    }
}

/// Reads the image: 0 or an errno value, with the reason in `fw.stop` (iwm_fw.rs STOP_*). What the TLVs before a refused
/// one set is kept, as in the C. The sections and the other pointers go into `raw`.
#[no_mangle]
pub extern "C" fn itl_iwx_fw_parse(
    raw: Bytes,
    error_tables: bool,
    fw: Option<&mut IwxFw>,
    images: Option<&mut [IwxImage; IMAGES]>,
    debug: Option<&mut Debug>,
    cmd_versions: Option<&mut [[u8; CMD_VERSION_SIZE]; MAX_CMD_VERSIONS]>,
) -> i32 {
    let (Some(fw), Some(images), Some(debug), Some(cmd_versions)) = (fw, images, debug, cmd_versions) else {
        return EINVAL;
    };
    (fw.fseq_version, fw.iml, fw.iml_length, fw.valid_stations) = (null(), null(), 0, -1);
    (fw.stop, fw.tlv_type, fw.n_unknown, fw.unknown_type, fw.left) = (STOP_HEADER, 0, 0, 0, 0);
    let Some((header, body)) = raw.or_empty().split_first_chunk::<HEADER_SIZE>() else { return EINVAL };
    let Some(ver) = check_header(header) else { return EINVAL };
    // IWX_UCODE_MAJOR, IWX_UCODE_MINOR, IWX_UCODE_API
    fw.version = [ver >> 24, ver >> 16 & 0xff, ver >> 8 & 0xff];
    let result = Target { fw: &mut *fw, images, debug, cmd_versions, error_tables }.walk(body);
    let (stop, err) = match result {
        Ok(()) => (STOP_NONE, 0),
        Err(Refused(stop, err)) => (stop, err),
    };
    fw.stop = stop;
    err
}

const PNVM_SEC_RT: u32 = 19;
const PNVM_HW_TYPE: u32 = 58;
const PNVM_VERSION: u32 = 62;
const PNVM_SKU: u32 = 64;
const PNVM_SEPARATOR: u32 = 0xdddd_eeee;

// itl_iwx_pnvm_next()
pub const PNVM_END: i32 = 0;
pub const PNVM_FOUND: i32 = 1;
/// a TLV that is longer than the file
pub const PNVM_BAD: i32 = -1;

/// struct itl_iwx_pnvm: a section of the PNVM file for this card's SKU
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Pnvm<'a> {
    /// the TLVs of the section and all that follow
    pub section: Bytes<'a>,
    /// the size of its data
    pub size: usize,
    pub version: u32,
    /// it is for this MAC and radio
    pub hw_match: bool,
    /// a TLV in it is longer than the file
    pub damaged: bool,
}

/// Calls `f` for each TLV up to the next SKU. False: a TLV is longer than what is left.
fn pnvm_section<'a>(mut left: &'a [u8], mut f: impl FnMut(u32, &'a [u8])) -> bool {
    while let Some((header, rest)) = left.split_first_chunk::<TLV_HEADER>() {
        let (ty, length) = tlv_header(header);
        let Some(value) = rest.get(..length) else { return false };
        if ty == PNVM_SKU {
            break;
        }
        f(ty, value);
        let Some(next) = skip_length(length, rest.len()).and_then(|n| rest.get(n..)) else { break };
        left = next;
    }
    true
}

/// The data of a SEC_RT TLV, after its load offset
fn pnvm_data(ty: u32, value: &[u8]) -> Option<&[u8]> {
    let (offset, data) = value.split_first_chunk::<4>()?;
    (ty == PNVM_SEC_RT && le32(offset) != PNVM_SEPARATOR).then_some(data)
}

fn pnvm_read(section: &[u8], mac_type: u16, rf_id: u16) -> Pnvm<'_> {
    let mut out = Pnvm { section: section.into(), size: 0, version: 0, hw_match: false, damaged: false };
    out.damaged = !pnvm_section(section, |ty, value| match (ty, value) {
        (PNVM_VERSION, [a, b, c, d, ..]) => out.version = u32::from_le_bytes([*a, *b, *c, *d]),
        (PNVM_HW_TYPE, [a, b, c, d, ..]) => {
            out.hw_match |= u16::from_le_bytes([*a, *b]) == mac_type && u16::from_le_bytes([*c, *d]) == rf_id;
        }
        _ => out.size += pnvm_data(ty, value).map_or(0, <[u8]>::len),
    });
    out
}

/// Looks for the next section for `sku` in the TLVs at the cursor and moves the cursor to what follows its SKU
fn pnvm_next<'a>(cursor: &mut &'a [u8], sku: &[u32; 3]) -> Result<Option<&'a [u8]>, ()> {
    while let Some((header, rest)) = cursor.split_first_chunk::<TLV_HEADER>() {
        let (ty, length) = tlv_header(header);
        let value = rest.get(..length).ok_or(())?;
        *cursor = skip_length(length, rest.len()).and_then(|n| rest.get(n..)).ok_or(())?;
        if ty == PNVM_SKU && value.len() >= 12 && value.chunks_exact(4).zip(sku).all(|(v, s)| le32(v) == *s) {
            return Ok(Some(*cursor));
        }
    }
    Ok(None)
}

/// The next section of the PNVM file for a card with this SKU, MAC type and radio id: PNVM_*. The cursor starts as the
/// whole file and moves on; `out` is written for PNVM_FOUND.
#[no_mangle]
pub extern "C" fn itl_iwx_pnvm_next<'a>(
    cursor: Option<&mut Bytes<'a>>,
    sku: Option<&[u32; 3]>,
    mac_type: u16,
    rf_id: u16,
    out: Option<Out<Pnvm<'a>>>,
) -> i32 {
    let (Some(cursor), Some(sku), Some(out)) = (cursor, sku, out) else { return PNVM_BAD };
    let mut left = cursor.or_empty();
    let section = pnvm_next(&mut left, sku);
    *cursor = left.into();
    match section {
        Ok(Some(section)) => {
            out.write(pnvm_read(section, mac_type, rf_id));
            PNVM_FOUND
        }
        Ok(None) => PNVM_END,
        Err(()) => PNVM_BAD,
    }
}

/// Copies the data of a section, Pnvm::size bytes. False when `to` is smaller.
#[no_mangle]
pub extern "C" fn itl_iwx_pnvm_copy(section: Bytes, to: BytesMut) -> bool {
    let Some(mut to) = to.get() else { return false };
    let mut fits = true;
    pnvm_section(section.or_empty(), |ty, value| {
        let Some(data) = pnvm_data(ty, value) else { return };
        let Some((here, rest)) = to.split_at_checked(data.len()) else {
            fits = false;
            return;
        };
        write(here, data);
        to = rest;
    });
    fits
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY: IwxImage =
        IwxImage { sections: [FwSection { data: null(), length: 0, offset: 0 }; MAX_SECTIONS], total: 0, count: 0 };

    fn tlv(b: &mut Vec<u8>, ty: u32, value: &[u8]) {
        b.extend(ty.to_le_bytes());
        b.extend((value.len() as u32).to_le_bytes());
        b.extend(value);
        while b.len() % 4 != 0 {
            b.push(0);
        }
    }

    fn image(tlvs: &[(u32, &[u8])]) -> Vec<u8> {
        let mut b = vec![0; HEADER_SIZE];
        b[4..8].copy_from_slice(&0x0a4c_5749u32.to_le_bytes());
        b[72..76].copy_from_slice(&0x4405_0700u32.to_le_bytes());
        for (ty, value) in tlvs {
            tlv(&mut b, *ty, value);
        }
        b
    }

    fn parse(raw: &[u8]) -> (i32, IwxFw, [IwxImage; IMAGES], Debug) {
        let mut fw = IwxFw {
            capaflags: 0,
            max_probe_len: 0,
            n_scan_channels: 0,
            phy_config: 0,
            n_cmd_versions: 0,
            n_stations: 0,
            api: [0; 16],
            capa: [0; 16],
            calib: [Calib { flow_trigger: 0, event_trigger: 0 }; IMAGES],
            version: [0; 3],
            umac_error_table: 0,
            lmac_error_table: 0,
            error_tables: 0,
            fseq_version: null(),
            iml: null(),
            iml_length: 0,
            valid_stations: 0,
            stop: 0,
            tlv_type: 0,
            n_unknown: 0,
            unknown_type: 0,
            left: 0,
        };
        let mut debug = Debug {
            found: 0,
            version: null(),
            n_registers: 0,
            destination: null(),
            configs: [null(); MAX_DEBUG_CONFIGS],
            config_lengths: [0; MAX_DEBUG_CONFIGS],
        };
        let mut images = [EMPTY; IMAGES];
        let mut versions = [[0; 4]; MAX_CMD_VERSIONS];
        let err =
            itl_iwx_fw_parse(raw.into(), true, Some(&mut fw), Some(&mut images), Some(&mut debug), Some(&mut versions));
        (err, fw, images, debug)
    }

    #[test]
    fn whole_image() {
        let mut lmac = [0; 32];
        lmac[..4].copy_from_slice(&0xc080_1000u32.to_le_bytes());
        let raw = image(&[
            (19, &[0, 0, 0x40, 0, 1, 2, 3]),
            (30, &[9, 0, 0, 0, 1, 0, 0, 0]),
            (30, &[2, 0, 0, 0, 1, 0, 0, 0]),
            (38, &[0; 22 + 24]),
            (39, &[31, 0, 0, 0, 9]),
            (39, &[32, 0, 0, 0]),
            (52, &[7; 5]),
            (55, &lmac),
            (0x100, &[16, 0, 0, 0]),
            (0x4444, &[]),
        ]);
        let (err, fw, images, debug) = parse(&raw);
        assert_eq!((err, fw.stop, fw.version, fw.capa[8]), (0, STOP_NONE, [0x44, 5, 7], 1));
        assert_eq!((images[0].count, images[0].total, images[0].sections[0].offset), (1, 3, 0x40_0000));
        assert_eq!((debug.n_registers, debug.config_lengths[31]), (2, 5));
        assert_eq!((fw.lmac_error_table, fw.error_tables, fw.iml_length), (0x80_1000, TABLE_LMAC1, 5));
        assert_eq!((fw.n_stations, fw.valid_stations, fw.n_unknown, fw.unknown_type), (16, 16, 1, 0x4444));
        for n in 0..raw.len() {
            parse(&raw[..n]);
        }
    }

    #[test]
    fn refused() {
        for (ty, value) in [
            (6, &[1, 2, 0, 0][..]),
            (6, &[0, 0, 0, 0x80]),
            (0x100, &[17, 0, 0, 0]),
            (0x100, &[0, 0, 0, 0x80]),
            (38, &[0; 21]),
            (38, &[1; 22]),
            (54, &[0; 9]),
            (29, &[0, 0, 0, 0x80, 1, 0, 0, 0]),
        ] {
            let (err, fw, ..) = parse(&image(&[(ty, value)]));
            assert_eq!((err, fw.stop, fw.tlv_type), (EINVAL, STOP_TLV, ty));
        }
        assert_eq!(parse(&image(&[(31, &[1, 1, 0, 0])])).0, ERANGE);
    }

    #[test]
    fn pnvm() {
        let mut file = Vec::new();
        let sku = [1u32, 2, 3];
        tlv(&mut file, PNVM_SKU, &[1, 0, 0, 0, 2, 0, 0, 0, 4, 0, 0, 0]);
        tlv(&mut file, PNVM_SEC_RT, &[0, 0, 0, 0, 9]);
        tlv(&mut file, PNVM_SKU, &[1, 0, 0, 0]);
        for rf in [5u8, 6] {
            tlv(&mut file, PNVM_SKU, &[1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0]);
            tlv(&mut file, PNVM_VERSION, &[rf, 0, 0, 0]);
            tlv(&mut file, PNVM_HW_TYPE, &[0x42, 0, rf, 0]);
            tlv(&mut file, PNVM_SEC_RT, &[0, 0, 0, 0, 1, 2, rf]);
            tlv(&mut file, PNVM_SEC_RT, &[0xee, 0xee, 0xdd, 0xdd, 1]);
            tlv(&mut file, PNVM_SEC_RT, &[0, 0, 0, 0, 3]);
        }
        let mut left = &file[..];
        for (rf, hw_match) in [(5, false), (6, true)] {
            let p = pnvm_read(pnvm_next(&mut left, &sku).unwrap().unwrap(), 0x42, 6);
            assert_eq!((p.size, p.version, p.hw_match, p.damaged), (4, rf, hw_match, false));
            let mut data = [0; 4];
            assert!(!itl_iwx_pnvm_copy(p.section, BytesMut::from(crate::ffi::cells(&mut data[..3]))));
            assert!(itl_iwx_pnvm_copy(p.section, BytesMut::from(crate::ffi::cells(&mut data))));
            assert_eq!(data, [1, 2, rf as u8, 3]);
        }
        assert_eq!(pnvm_next(&mut left, &sku), Ok(None));
        for n in 0..file.len() {
            let mut left = &file[..n];
            while let Ok(Some(section)) = pnvm_next(&mut left, &sku) {
                pnvm_read(section, 0x42, 6);
            }
        }
    }
}
