//! AWDL frame construction and the IPv6 data payload codec: the Rust form of AWDLFrameBuilder.hpp,
//! AWDLSyncPrefix.hpp, AWDLDataPayload.hpp and AWDLDataFrame.hpp, step for step. The builders validate everything
//! before they write anything, and write only inside the buffer they are given. The data decoders read frames
//! received from other devices; every offset and length is checked.
//!
//! As in the C++, an input and an output buffer must not overlap (both stay owned by the caller).

use crate::awdl::{NOT_AWDL, MALFORMED, UNSUPPORTED, VALID};

/// BuildResult in AWDLFrameBuilder.hpp
pub const INVALID: u32 = 0;
pub const NO_SPACE: u32 = 1;
pub const READY: u32 = 2;

const AWDL_ADDRESS: [u8; 6] = [0, 0x25, 0, 0xff, 0x94, 0x73];

/// struct LocalFrame in AWDLFrameBuilder.hpp
#[repr(C)]
pub struct LocalFrame {
    pub source: [u8; 6],
    pub receiver: [u8; 6],
    pub subtype: u8,
    pub sequence: u16,
    pub phy_time: u32,
    pub target_time: u32,
    pub sync: *const u8,
    pub sync_length: usize,
    pub static_tlvs: *const u8,
    pub static_length: usize,
}

/// struct SyncPrefix in AWDLSyncPrefix.hpp
#[repr(C)]
pub struct SyncPrefix {
    pub next_channel: u8,
    pub master_channel: u8,
    pub guard_time: u8,
    pub tx_down_counter: u16,
    pub aw_period: u16,
    pub af_period: u16,
    pub flags: u16,
    pub extension_length: u16,
    pub common_length: u16,
    pub remaining_aw: u16,
    pub min_extension: u8,
    pub multicast_extension: u8,
    pub unicast_extension: u8,
    pub action_extension: u8,
    pub master: [u8; 6],
}

/// struct IPv6PayloadView in AWDLDataPayload.hpp
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ipv6PayloadView {
    pub bytes: *const u8,
    pub length: usize,
    pub sequence: u16,
    pub min_extension: u8,
    pub presence: u8,
    pub low_latency: bool,
}

/// struct DataFrameView in AWDLDataFrame.hpp
#[repr(C)]
pub struct DataFrameView {
    pub ip: Ipv6PayloadView,
    pub source: *const u8,
    pub destination: *const u8,
    pub wifi_sequence: u16,
}

fn read16(p: &[u8]) -> u16 {
    u16::from(p[0]) | (u16::from(p[1]) << 8)
}

fn write16(p: &mut [u8], v: u16) {
    p[0] = v as u8;
    p[1] = (v >> 8) as u8;
}

fn write32(p: &mut [u8], v: u32) {
    for (i, b) in p[..4].iter_mut().enumerate() {
        *b = (v >> (8 * i)) as u8;
    }
}

unsafe fn input<'a>(p: *const u8, len: usize) -> &'a [u8] {
    if p.is_null() || len == 0 {
        &[]
    } else {
        core::slice::from_raw_parts(p, len)
    }
}

/// buildTransportProbe()
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_build_transport_probe(source: *const u8, time: u32, output: *mut u8, available: usize, written: *mut usize) -> u32 {
    if source.is_null() || output.is_null() || written.is_null() {
        return INVALID;
    }
    let mut local = [0u8; 6];
    local.copy_from_slice(core::slice::from_raw_parts(source, 6));
    let nonzero = local.iter().any(|&b| b != 0);
    if !nonzero || local[0] & 1 != 0 {
        return INVALID;
    }
    if available < 40 {
        return NO_SPACE;
    }
    let out = core::slice::from_raw_parts_mut(output, 40);
    out.fill(0);
    out[0] = 0xd0;
    for i in 0..6 {
        out[4 + i] = 0xff; // broadcast: do not solicit an ACK from a peer
        out[10 + i] = local[i];
        out[16 + i] = AWDL_ADDRESS[i];
    }
    out[24] = 0x7f;
    out[26] = 0x17;
    out[27] = 0xf2;
    out[28] = 8;
    out[29] = 0x10;
    out[30] = 3;
    write32(&mut out[32..], time);
    write32(&mut out[36..], time);
    *written = 40;
    READY
}

/// buildLocalFrame()
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_build_local_frame(p: *const LocalFrame, output: *mut u8, available: usize, written: *mut usize) -> u32 {
    let Some(p) = p.as_ref() else { return INVALID };
    let nonzero = p.source.iter().any(|&b| b != 0);
    let receiver_set = p.receiver.iter().any(|&b| b != 0);
    if !nonzero
        || !receiver_set
        || p.source[0] & 1 != 0
        || p.sequence > 4095
        || (p.subtype != 0 && p.subtype != 3)
        || p.sync.is_null()
        || p.sync_length < 27
        || p.sync_length > 255
        || p.static_length > 1828
        || (p.static_length != 0 && p.static_tlvs.is_null())
        || output.is_null()
        || written.is_null()
    {
        return INVALID;
    }
    let sync = input(p.sync, p.sync_length);
    let tlvs = input(p.static_tlvs, p.static_length);
    // The dedicated synchronization payload is inserted once. Refuse malformed or duplicate synchronization TLVs in
    // the native static-template stream.
    let mut offset = 0;
    while offset < tlvs.len() {
        if tlvs.len() - offset < 3 {
            return INVALID;
        }
        let length = usize::from(read16(&tlvs[offset + 1..]));
        if tlvs[offset] == 4 || length > tlvs.len() - offset - 3 {
            return INVALID;
        }
        offset += 3 + length;
    }
    let required = 43 + sync.len() + tlvs.len();
    if available < required {
        return NO_SPACE;
    }
    let out = core::slice::from_raw_parts_mut(output, required);
    out.fill(0);
    out[0] = 0xd0;
    for i in 0..6 {
        out[4 + i] = p.receiver[i];
        out[10 + i] = p.source[i];
        out[16 + i] = AWDL_ADDRESS[i];
    }
    write16(&mut out[22..], p.sequence << 4);
    out[24] = 0x7f;
    out[26] = 0x17;
    out[27] = 0xf2;
    out[28] = 8;
    out[29] = 0x10;
    out[30] = p.subtype;
    write32(&mut out[32..], p.phy_time);
    write32(&mut out[36..], p.target_time);
    out[40] = 4;
    write16(&mut out[41..], sync.len() as u16);
    out[43..43 + sync.len()].copy_from_slice(sync);
    out[43 + sync.len()..].copy_from_slice(tlvs);
    *written = required;
    READY
}

/// setSyncFrameChannel(): the channel a sync frame goes out on, as tx and master channel of its sync TLV
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_set_sync_frame_channel(frame: *mut u8, length: usize, channel: u8) -> bool {
    if frame.is_null() || channel == 0 || length < 47 {
        return false;
    }
    let f = core::slice::from_raw_parts_mut(frame, length);
    if f[0] != 0xd0 || f[24] != 0x7f || f[40] != 4 || usize::from(read16(&f[41..])) < 4 {
        return false;
    }
    f[43] = channel;
    f[46] = channel;
    true
}

/// setSyncFramePhyTime()
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_set_sync_frame_phy_time(frame: *mut u8, length: usize, phy_time: u32) -> bool {
    if frame.is_null() || length < 40 {
        return false;
    }
    let f = core::slice::from_raw_parts_mut(frame, length);
    if f[0] != 0xd0 || f[24] != 0x7f {
        return false;
    }
    write32(&mut f[32..], phy_time);
    true
}

/// buildSyncPrefix(): the known 27-byte synchronization prefix
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_build_sync_prefix(p: *const SyncPrefix, output: *mut u8, available: usize, written: *mut usize) -> u32 {
    let Some(p) = p.as_ref() else { return INVALID };
    let master_set = p.master.iter().any(|&b| b != 0);
    if output.is_null() || written.is_null() || !master_set || p.master[0] & 1 != 0 || p.next_channel == 0 || p.master_channel == 0 || p.aw_period == 0 || p.af_period == 0 {
        return INVALID;
    }
    if available < 27 {
        return NO_SPACE;
    }
    let out = core::slice::from_raw_parts_mut(output, 27);
    out[0] = p.next_channel;
    write16(&mut out[1..], p.tx_down_counter);
    out[3] = p.master_channel;
    out[4] = p.guard_time;
    write16(&mut out[5..], p.aw_period);
    write16(&mut out[7..], p.af_period);
    write16(&mut out[9..], p.flags);
    write16(&mut out[11..], p.extension_length);
    write16(&mut out[13..], p.common_length);
    write16(&mut out[15..], p.remaining_aw);
    out[17] = p.min_extension;
    out[18] = p.multicast_extension;
    out[19] = p.unicast_extension;
    out[20] = p.action_extension;
    out[21..27].copy_from_slice(&p.master);
    *written = 27;
    READY
}

fn valid_ipv6(p: &[u8]) -> bool {
    // Initial transport supports a 1500-byte IPv6 MTU and no jumbograms.
    let n = p.len();
    n >= 40 && n <= 1500 && (p[0] >> 4) == 6 && ((usize::from(p[4]) << 8) | usize::from(p[5])) == n - 40
}

/// validIPv6Payload()
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_valid_ipv6_payload(p: *const u8, n: usize) -> bool {
    !p.is_null() && valid_ipv6(input(p, n))
}

/// buildIPv6DataPayload(): the LLC/AWDL header (16 bytes) and the IPv6 packet
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_build_ipv6_data_payload(ip: *const u8, length: usize, sequence: u16, output: *mut u8, available: usize, written: *mut usize) -> u32 {
    if output.is_null() || written.is_null() || ip.is_null() || !valid_ipv6(input(ip, length)) {
        return INVALID;
    }
    if available < length + 16 {
        return NO_SPACE;
    }
    // 3 and 4: the values macOS sends with its default settings.
    const PREFIX: [u8; 16] = [0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0, 3, 4, 0, 0, 0, 0, 0x86, 0xdd];
    let out = core::slice::from_raw_parts_mut(output, length + 16);
    out[..16].copy_from_slice(&PREFIX);
    write16(&mut out[10..], sequence);
    out[16..].copy_from_slice(input(ip, length));
    *written = 16 + length;
    READY
}

/// buildPlainIPv6DataPayload(): plain RFC 1042 LLC/SNAP (8 bytes) and the IPv6 packet
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_build_plain_ipv6_data_payload(ip: *const u8, length: usize, output: *mut u8, available: usize, written: *mut usize) -> u32 {
    if output.is_null() || written.is_null() || ip.is_null() || !valid_ipv6(input(ip, length)) {
        return INVALID;
    }
    if available < length + 8 {
        return NO_SPACE;
    }
    const PREFIX: [u8; 8] = [0xaa, 0xaa, 3, 0, 0, 0, 0x86, 0xdd];
    let out = core::slice::from_raw_parts_mut(output, length + 8);
    out[..8].copy_from_slice(&PREFIX);
    out[8..].copy_from_slice(input(ip, length));
    *written = 8 + length;
    READY
}

fn has_outer_data_header(f: &[u8]) -> bool {
    f.len() >= 8 && f[..6] == [0xaa, 0xaa, 3, 0, 0, 0]
}

/// hasOuterDataHeader()
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_has_outer_data_header(frame: *const u8, length: usize) -> bool {
    !frame.is_null() && has_outer_data_header(input(frame, length))
}

/// parseIPv6DataPayload(): a ParseResult; `output` is written only for VALID
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_parse_ipv6_data_payload(frame: *const u8, length: usize, output: *mut Ipv6PayloadView) -> u32 {
    if frame.is_null() || output.is_null() || length < 8 {
        return MALFORMED;
    }
    let mut base = frame;
    let mut f = input(frame, length);
    if has_outer_data_header(f) {
        // Plain RFC 1042 IPv6 (llw0 / Continuity Camera): ethertype 0x86dd directly.
        if f[6] == 0x86 && f[7] == 0xdd {
            if !valid_ipv6(&f[8..]) {
                return MALFORMED;
            }
            *output = Ipv6PayloadView { bytes: base.add(8), length: f.len() - 8, sequence: 0, min_extension: 0, presence: 0, low_latency: true };
            return VALID;
        }
        // A different length could mean several packets in one frame, which isn't handled.
        if ((usize::from(f[6]) << 8) | usize::from(f[7])) != f.len() - 8 {
            return UNSUPPORTED;
        }
        base = base.add(8);
        f = &f[8..];
    }
    if f.len() < 16 {
        return MALFORMED;
    }
    const LLC: [u8; 8] = [0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0];
    if f[..8] != LLC {
        return NOT_AWDL;
    }
    if read16(&f[12..]) != 0 || f[14] != 0x86 || f[15] != 0xdd {
        return UNSUPPORTED;
    }
    if !valid_ipv6(&f[16..]) {
        return MALFORMED;
    }
    *output = Ipv6PayloadView { bytes: base.add(16), length: f.len() - 16, sequence: read16(&f[10..]), min_extension: f[8], presence: f[9], low_latency: false };
    VALID
}

/// copyDataEthernet(): the Ethernet frame (destination, source, ethertype, packet) of a decoded data frame
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_copy_data_ethernet(p: *const DataFrameView, out: *mut u8, capacity: usize, written: *mut usize) -> u32 {
    let Some(p) = p.as_ref() else { return INVALID };
    if out.is_null() || written.is_null() || p.source.is_null() || p.destination.is_null() || p.ip.bytes.is_null() || !valid_ipv6(input(p.ip.bytes, p.ip.length)) {
        return INVALID;
    }
    if capacity < 14 + p.ip.length {
        return NO_SPACE;
    }
    let dst = core::slice::from_raw_parts(p.destination, 6);
    let src = core::slice::from_raw_parts(p.source, 6);
    let o = core::slice::from_raw_parts_mut(out, 14 + p.ip.length);
    o[..6].copy_from_slice(dst);
    o[6..12].copy_from_slice(src);
    o[12] = 0x86;
    o[13] = 0xdd;
    o[14..].copy_from_slice(input(p.ip.bytes, p.ip.length));
    *written = 14 + p.ip.length;
    READY
}

/// parseDataFrame(): a ParseResult; `out` is written only for VALID. Input excludes radiotap; FCS presence is explicit.
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_parse_data_frame(f: *const u8, captured: usize, includes_fcs: bool, out: *mut DataFrameView) -> u32 {
    if f.is_null() || out.is_null() || captured < if includes_fcs { 28 } else { 24 } {
        return MALFORMED;
    }
    let length = captured - if includes_fcs { 4 } else { 0 };
    let fr = input(f, captured);
    if fr[0] != 0x08 && fr[0] != 0x88 {
        return NOT_AWDL;
    }
    if fr[16..22] != AWDL_ADDRESS {
        return NOT_AWDL;
    }
    if (fr[1] & 0xc7) != 0 || (fr[22] & 15) != 0 {
        return UNSUPPORTED;
    }
    let src = fr[10..16].iter().any(|&b| b != 0);
    let dst = fr[4..10].iter().any(|&b| b != 0);
    if !src || !dst || (fr[10] & 1) != 0 {
        return MALFORMED;
    }
    let header = if fr[0] == 0x88 { 26 } else { 24 };
    if length < header {
        return MALFORMED;
    }
    if header == 26 && (fr[24] & 0x80) != 0 {
        return UNSUPPORTED;
    }
    let mut ip = Ipv6PayloadView { bytes: core::ptr::null(), length: 0, sequence: 0, min_extension: 0, presence: 0, low_latency: false };
    let result = itl_awdl_parse_ipv6_data_payload(f.add(header), length - header, &mut ip);
    if result != VALID {
        return result;
    }
    *out = DataFrameView { ip, source: f.add(10), destination: f.add(4), wifi_sequence: read16(&fr[22..]) >> 4 };
    VALID
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_probe() {
        let src = [2u8, 1, 2, 3, 4, 5];
        let mut out = [0u8; 40];
        let mut n = 0usize;
        unsafe {
            assert_eq!(itl_awdl_build_transport_probe(src.as_ptr(), 7, out.as_mut_ptr(), 40, &mut n), READY);
        }
        assert_eq!(n, 40);
        // the probe is a well-formed AWDL action frame without TLVs
        assert!(crate::awdl::parse_action(&out).is_ok());
    }

    #[test]
    fn short_buffers_are_refused() {
        let src = [2u8, 1, 2, 3, 4, 5];
        let mut out = [0u8; 39];
        let mut n = 0usize;
        unsafe {
            assert_eq!(itl_awdl_build_transport_probe(src.as_ptr(), 7, out.as_mut_ptr(), 39, &mut n), NO_SPACE);
        }
    }
}
