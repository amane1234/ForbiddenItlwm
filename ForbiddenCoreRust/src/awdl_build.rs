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

use crate::ffi::{bytes as input, bytes_mut};

/// Finishes a builder: READY with `*written` set, or the refusal with nothing written
///
/// # Safety
/// `written` is writable.
unsafe fn finish(result: Result<usize, u32>, written: *mut usize) -> u32 {
    match result {
        Ok(n) => {
            // SAFETY: the caller's contract above
            unsafe { *written = n };
            READY
        }
        Err(code) => code,
    }
}

/// buildTransportProbe()
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_build_transport_probe(source: *const u8, time: u32, output: *mut u8, available: usize, written: *mut usize) -> u32 {
    if source.is_null() || output.is_null() || written.is_null() {
        return INVALID;
    }
    // SAFETY: the caller passes 6 readable bytes at `source`, `available` writable bytes at `output` and `written`
    unsafe { finish(build_transport_probe(*source.cast::<[u8; 6]>(), time, bytes_mut(output, available)), written) }
}

fn build_transport_probe(local: [u8; 6], time: u32, out: &mut [u8]) -> Result<usize, u32> {
    let nonzero = local.iter().any(|&b| b != 0);
    if !nonzero || local[0] & 1 != 0 {
        return Err(INVALID);
    }
    if out.len() < 40 {
        return Err(NO_SPACE);
    }
    let out = &mut out[..40];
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
    Ok(40)
}

/// buildLocalFrame()
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_build_local_frame(p: *const LocalFrame, output: *mut u8, available: usize, written: *mut usize) -> u32 {
    // SAFETY: the caller passes a readable LocalFrame or null
    let Some(p) = (unsafe { p.as_ref() }) else { return INVALID };
    if !local_frame_valid(p) || output.is_null() || written.is_null() {
        return INVALID;
    }
    // SAFETY: the frame's buffers hold their lengths; `available` writable bytes at `output`, apart from them
    unsafe {
        let (sync, tlvs) = (input(p.sync, p.sync_length), input(p.static_tlvs, p.static_length));
        finish(build_local_frame(p, sync, tlvs, bytes_mut(output, available)), written)
    }
}

fn local_frame_valid(p: &LocalFrame) -> bool {
    let nonzero = p.source.iter().any(|&b| b != 0);
    let receiver_set = p.receiver.iter().any(|&b| b != 0);
    !(!nonzero
        || !receiver_set
        || p.source[0] & 1 != 0
        || p.sequence > 4095
        || (p.subtype != 0 && p.subtype != 3)
        || p.sync.is_null()
        || p.sync_length < 27
        || p.sync_length > 255
        || p.static_length > 1828
        || (p.static_length != 0 && p.static_tlvs.is_null()))
}

fn build_local_frame(p: &LocalFrame, sync: &[u8], tlvs: &[u8], out: &mut [u8]) -> Result<usize, u32> {
    // The dedicated synchronization payload is inserted once. Refuse malformed or duplicate synchronization TLVs in
    // the native static-template stream.
    let mut offset = 0;
    while offset < tlvs.len() {
        if tlvs.len() - offset < 3 {
            return Err(INVALID);
        }
        let length = usize::from(read16(&tlvs[offset + 1..]));
        if tlvs[offset] == 4 || length > tlvs.len() - offset - 3 {
            return Err(INVALID);
        }
        offset += 3 + length;
    }
    let required = 43 + sync.len() + tlvs.len();
    if out.len() < required {
        return Err(NO_SPACE);
    }
    let out = &mut out[..required];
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
    Ok(required)
}

/// setSyncFrameChannel(): the channel a sync frame goes out on, as tx and master channel of its sync TLV
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_set_sync_frame_channel(frame: *mut u8, length: usize, channel: u8) -> bool {
    if frame.is_null() || channel == 0 || length < 47 {
        return false;
    }
    // SAFETY: the caller passes `length` writable bytes at `frame`
    set_sync_frame_channel(unsafe { bytes_mut(frame, length) }, channel)
}

/// `f` is at least 47 bytes
fn set_sync_frame_channel(f: &mut [u8], channel: u8) -> bool {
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
    // SAFETY: the caller passes `length` writable bytes at `frame`
    set_sync_frame_phy_time(unsafe { bytes_mut(frame, length) }, phy_time)
}

/// `f` is at least 40 bytes
fn set_sync_frame_phy_time(f: &mut [u8], phy_time: u32) -> bool {
    if f[0] != 0xd0 || f[24] != 0x7f {
        return false;
    }
    write32(&mut f[32..], phy_time);
    true
}

/// buildSyncPrefix(): the known 27-byte synchronization prefix
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_build_sync_prefix(p: *const SyncPrefix, output: *mut u8, available: usize, written: *mut usize) -> u32 {
    // SAFETY: the caller passes a readable SyncPrefix or null
    let Some(p) = (unsafe { p.as_ref() }) else { return INVALID };
    if output.is_null() || written.is_null() {
        return INVALID;
    }
    // SAFETY: `available` writable bytes at `output`, and `written`
    unsafe { finish(build_sync_prefix(p, bytes_mut(output, available)), written) }
}

fn build_sync_prefix(p: &SyncPrefix, out: &mut [u8]) -> Result<usize, u32> {
    let master_set = p.master.iter().any(|&b| b != 0);
    if !master_set || p.master[0] & 1 != 0 || p.next_channel == 0 || p.master_channel == 0 || p.aw_period == 0 || p.af_period == 0 {
        return Err(INVALID);
    }
    if out.len() < 27 {
        return Err(NO_SPACE);
    }
    let out = &mut out[..27];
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
    Ok(27)
}

fn valid_ipv6(p: &[u8]) -> bool {
    // Initial transport supports a 1500-byte IPv6 MTU and no jumbograms.
    let n = p.len();
    n >= 40 && n <= 1500 && (p[0] >> 4) == 6 && ((usize::from(p[4]) << 8) | usize::from(p[5])) == n - 40
}

/// validIPv6Payload()
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_valid_ipv6_payload(p: *const u8, n: usize) -> bool {
    // SAFETY: the caller passes `n` readable bytes at `p`
    !p.is_null() && valid_ipv6(unsafe { input(p, n) })
}

/// buildIPv6DataPayload(): the LLC/AWDL header (16 bytes) and the IPv6 packet
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_build_ipv6_data_payload(ip: *const u8, length: usize, sequence: u16, output: *mut u8, available: usize, written: *mut usize) -> u32 {
    if output.is_null() || written.is_null() || ip.is_null() {
        return INVALID;
    }
    // SAFETY: `length` readable bytes at `ip`, `available` writable bytes at `output` (not overlapping), and `written`
    unsafe { finish(build_ipv6_data_payload(input(ip, length), sequence, bytes_mut(output, available)), written) }
}

fn build_ipv6_data_payload(ip: &[u8], sequence: u16, out: &mut [u8]) -> Result<usize, u32> {
    if !valid_ipv6(ip) {
        return Err(INVALID);
    }
    if out.len() < ip.len() + 16 {
        return Err(NO_SPACE);
    }
    // 3 and 4: the values macOS sends with its default settings.
    const PREFIX: [u8; 16] = [0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0, 3, 4, 0, 0, 0, 0, 0x86, 0xdd];
    let out = &mut out[..ip.len() + 16];
    out[..16].copy_from_slice(&PREFIX);
    write16(&mut out[10..], sequence);
    out[16..].copy_from_slice(ip);
    Ok(16 + ip.len())
}

/// buildPlainIPv6DataPayload(): plain RFC 1042 LLC/SNAP (8 bytes) and the IPv6 packet
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_build_plain_ipv6_data_payload(ip: *const u8, length: usize, output: *mut u8, available: usize, written: *mut usize) -> u32 {
    if output.is_null() || written.is_null() || ip.is_null() {
        return INVALID;
    }
    // SAFETY: `length` readable bytes at `ip`, `available` writable bytes at `output` (not overlapping), and `written`
    unsafe { finish(build_plain_ipv6_data_payload(input(ip, length), bytes_mut(output, available)), written) }
}

fn build_plain_ipv6_data_payload(ip: &[u8], out: &mut [u8]) -> Result<usize, u32> {
    if !valid_ipv6(ip) {
        return Err(INVALID);
    }
    if out.len() < ip.len() + 8 {
        return Err(NO_SPACE);
    }
    const PREFIX: [u8; 8] = [0xaa, 0xaa, 3, 0, 0, 0, 0x86, 0xdd];
    let out = &mut out[..ip.len() + 8];
    out[..8].copy_from_slice(&PREFIX);
    out[8..].copy_from_slice(ip);
    Ok(8 + ip.len())
}

fn has_outer_data_header(f: &[u8]) -> bool {
    f.len() >= 8 && f[..6] == [0xaa, 0xaa, 3, 0, 0, 0]
}

/// hasOuterDataHeader()
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_has_outer_data_header(frame: *const u8, length: usize) -> bool {
    // SAFETY: the caller passes `length` readable bytes at `frame`
    !frame.is_null() && has_outer_data_header(unsafe { input(frame, length) })
}

/// parseIPv6DataPayload(): a ParseResult; `output` is written only for VALID
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_parse_ipv6_data_payload(frame: *const u8, length: usize, output: *mut Ipv6PayloadView) -> u32 {
    if frame.is_null() || output.is_null() || length < 8 {
        return MALFORMED;
    }
    // SAFETY: the caller passes `length` readable bytes at `frame`
    match parse_ipv6_data_payload(unsafe { input(frame, length) }) {
        Ok(view) => {
            // SAFETY: the caller passes a writable view
            unsafe { output.write(view) };
            VALID
        }
        Err(result) => result,
    }
}

/// The view points into `f`. `f` is at least 8 bytes.
fn parse_ipv6_data_payload(mut f: &[u8]) -> Result<Ipv6PayloadView, u32> {
    if has_outer_data_header(f) {
        // Plain RFC 1042 IPv6 (llw0 / Continuity Camera): ethertype 0x86dd directly.
        if f[6] == 0x86 && f[7] == 0xdd {
            if !valid_ipv6(&f[8..]) {
                return Err(MALFORMED);
            }
            return Ok(Ipv6PayloadView { bytes: f[8..].as_ptr(), length: f.len() - 8, sequence: 0, min_extension: 0, presence: 0, low_latency: true });
        }
        // A different length could mean several packets in one frame, which isn't handled.
        if ((usize::from(f[6]) << 8) | usize::from(f[7])) != f.len() - 8 {
            return Err(UNSUPPORTED);
        }
        f = &f[8..];
    }
    if f.len() < 16 {
        return Err(MALFORMED);
    }
    const LLC: [u8; 8] = [0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0];
    if f[..8] != LLC {
        return Err(NOT_AWDL);
    }
    if read16(&f[12..]) != 0 || f[14] != 0x86 || f[15] != 0xdd {
        return Err(UNSUPPORTED);
    }
    if !valid_ipv6(&f[16..]) {
        return Err(MALFORMED);
    }
    Ok(Ipv6PayloadView { bytes: f[16..].as_ptr(), length: f.len() - 16, sequence: read16(&f[10..]), min_extension: f[8], presence: f[9], low_latency: false })
}

/// copyDataEthernet(): the Ethernet frame (destination, source, ethertype, packet) of a decoded data frame
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_copy_data_ethernet(p: *const DataFrameView, out: *mut u8, capacity: usize, written: *mut usize) -> u32 {
    // SAFETY: the caller passes a readable view or null
    let Some(p) = (unsafe { p.as_ref() }) else { return INVALID };
    if out.is_null() || written.is_null() || p.source.is_null() || p.destination.is_null() || p.ip.bytes.is_null() {
        return INVALID;
    }
    // SAFETY: the view's addresses are 6 bytes and its packet `ip.length` bytes; `capacity` writable bytes at `out`
    // (not overlapping them), and `written`
    unsafe {
        let (dst, src) = (*p.destination.cast::<[u8; 6]>(), *p.source.cast::<[u8; 6]>());
        finish(copy_data_ethernet(&dst, &src, input(p.ip.bytes, p.ip.length), bytes_mut(out, capacity)), written)
    }
}

fn copy_data_ethernet(dst: &[u8; 6], src: &[u8; 6], ip: &[u8], o: &mut [u8]) -> Result<usize, u32> {
    if !valid_ipv6(ip) {
        return Err(INVALID);
    }
    if o.len() < 14 + ip.len() {
        return Err(NO_SPACE);
    }
    let o = &mut o[..14 + ip.len()];
    o[..6].copy_from_slice(dst);
    o[6..12].copy_from_slice(src);
    o[12] = 0x86;
    o[13] = 0xdd;
    o[14..].copy_from_slice(ip);
    Ok(14 + ip.len())
}

/// parseDataFrame(): a ParseResult; `out` is written only for VALID. Input excludes radiotap; FCS presence is explicit.
#[no_mangle]
pub unsafe extern "C" fn itl_awdl_parse_data_frame(f: *const u8, captured: usize, includes_fcs: bool, out: *mut DataFrameView) -> u32 {
    if f.is_null() || out.is_null() || captured < if includes_fcs { 28 } else { 24 } {
        return MALFORMED;
    }
    // SAFETY: the caller passes `captured` readable bytes at `f`
    match parse_data_frame(unsafe { input(f, captured) }, includes_fcs) {
        Ok(view) => {
            // SAFETY: the caller passes a writable view
            unsafe { out.write(view) };
            VALID
        }
        Err(result) => result,
    }
}

/// The view points into `fr`, which is at least 24 bytes (28 with the FCS)
fn parse_data_frame(fr: &[u8], includes_fcs: bool) -> Result<DataFrameView, u32> {
    let length = fr.len() - if includes_fcs { 4 } else { 0 };
    if fr[0] != 0x08 && fr[0] != 0x88 {
        return Err(NOT_AWDL);
    }
    if fr[16..22] != AWDL_ADDRESS {
        return Err(NOT_AWDL);
    }
    if (fr[1] & 0xc7) != 0 || (fr[22] & 15) != 0 {
        return Err(UNSUPPORTED);
    }
    let src = fr[10..16].iter().any(|&b| b != 0);
    let dst = fr[4..10].iter().any(|&b| b != 0);
    if !src || !dst || (fr[10] & 1) != 0 {
        return Err(MALFORMED);
    }
    let header = if fr[0] == 0x88 { 26 } else { 24 };
    if length < header {
        return Err(MALFORMED);
    }
    if header == 26 && (fr[24] & 0x80) != 0 {
        return Err(UNSUPPORTED);
    }
    // As itl_awdl_parse_ipv6_data_payload() on the body: under 8 bytes is malformed
    let body = &fr[header..length];
    if body.len() < 8 {
        return Err(MALFORMED);
    }
    let ip = parse_ipv6_data_payload(body)?;
    Ok(DataFrameView { ip, source: fr[10..].as_ptr(), destination: fr[4..].as_ptr(), wifi_sequence: read16(&fr[22..]) >> 4 })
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
