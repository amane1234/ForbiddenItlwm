//! AWDL frame construction and the IPv6 data payload codec: the Rust form of AWDLFrameBuilder.hpp,
//! AWDLSyncPrefix.hpp, AWDLDataPayload.hpp and AWDLDataFrame.hpp, step for step. The builders validate everything
//! before they write anything, and write only inside the buffer they are given. The data decoders read frames
//! received from other devices; every offset and length is checked.
//!
//! As in the C++, an input and an output buffer must not overlap (both stay owned by the caller).

use crate::awdl::{NOT_AWDL, MALFORMED, UNSUPPORTED, VALID};
use crate::dot11::take_tlv;
use crate::ffi::{read, write, Bytes, BytesMut, Out};
use core::cell::Cell;

/// BuildResult in AWDLFrameBuilder.hpp
pub const INVALID: u32 = 0;
pub const NO_SPACE: u32 = 1;
pub const READY: u32 = 2;

const AWDL_ADDRESS: [u8; 6] = [0, 0x25, 0, 0xff, 0x94, 0x73];

/// struct LocalFrame in AWDLFrameBuilder.hpp
#[repr(C)]
pub struct LocalFrame<'a> {
    pub source: [u8; 6],
    pub receiver: [u8; 6],
    pub subtype: u8,
    pub sequence: u16,
    pub phy_time: u32,
    pub target_time: u32,
    /// `sync` and `sync_length` in C
    pub sync: Bytes<'a>,
    /// `static_tlvs` and `static_length` in C
    pub static_tlvs: Bytes<'a>,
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
pub struct Ipv6PayloadView<'a> {
    /// `bytes` and `length` in C
    pub packet: Bytes<'a>,
    pub sequence: u16,
    pub min_extension: u8,
    pub presence: u8,
    pub low_latency: bool,
}

/// struct DataFrameView in AWDLDataFrame.hpp; the addresses are `const uint8_t *` there, null as None
#[repr(C)]
pub struct DataFrameView<'a> {
    pub ip: Ipv6PayloadView<'a>,
    pub source: Option<&'a [u8; 6]>,
    pub destination: Option<&'a [u8; 6]>,
    pub wifi_sequence: u16,
}

/// Finishes a builder: READY with `*written` set, or the refusal with nothing written
fn finish(result: Result<usize, u32>, written: Out<usize>) -> u32 {
    match result {
        Ok(n) => {
            written.write(n);
            READY
        }
        Err(code) => code,
    }
}

/// buildTransportProbe()
#[no_mangle]
pub extern "C" fn itl_awdl_build_transport_probe(source: Option<&[u8; 6]>, time: u32, output: BytesMut, written: Option<Out<usize>>) -> u32 {
    let (Some(source), Some(out), Some(written)) = (source, output.get(), written) else { return INVALID };
    finish(build_transport_probe(source, time, out), written)
}

fn build_transport_probe(local: &[u8; 6], time: u32, out: &[Cell<u8>]) -> Result<usize, u32> {
    let nonzero = local.iter().any(|&b| b != 0);
    if !nonzero || local[0] & 1 != 0 {
        return Err(INVALID);
    }
    // broadcast: do not solicit an ACK from a peer
    let header = action_header(&[0xff; 6], local, 3, 0, time, time);
    put(out, &[&header])
}

/// An AWDL action frame up to its TLVs
fn action_header(receiver: &[u8; 6], source: &[u8; 6], subtype: u8, sequence: u16, phy_time: u32, target_time: u32) -> [u8; 40] {
    let mut h = [0; 40];
    h[0] = 0xd0;
    h[4..10].copy_from_slice(receiver);
    h[10..16].copy_from_slice(source);
    h[16..22].copy_from_slice(&AWDL_ADDRESS);
    h[22..24].copy_from_slice(&(sequence << 4).to_le_bytes());
    h[24..30].copy_from_slice(&[0x7f, 0, 0x17, 0xf2, 8, 0x10]);
    h[30] = subtype;
    h[32..36].copy_from_slice(&phy_time.to_le_bytes());
    h[36..40].copy_from_slice(&target_time.to_le_bytes());
    h
}

/// Writes the parts one after another to the start of `out` and returns their length. NO_SPACE, with nothing written, when
/// they don't fit.
fn put(out: &[Cell<u8>], parts: &[&[u8]]) -> Result<usize, u32> {
    let length = parts.iter().map(|p| p.len()).sum();
    let mut to = out.get(..length).ok_or(NO_SPACE)?;
    for part in parts {
        let (now, after) = to.split_at_checked(part.len()).ok_or(NO_SPACE)?;
        write(now, part);
        to = after;
    }
    Ok(length)
}

/// buildLocalFrame()
#[no_mangle]
pub extern "C" fn itl_awdl_build_local_frame(p: Option<&LocalFrame>, output: BytesMut, written: Option<Out<usize>>) -> u32 {
    let (Some(p), Some(written)) = (p, written) else { return INVALID };
    if !local_frame_valid(p) {
        return INVALID;
    }
    let Some(out) = output.get() else { return INVALID };
    finish(build_local_frame(p, p.sync.or_empty(), p.static_tlvs.or_empty(), out), written)
}

fn local_frame_valid(p: &LocalFrame) -> bool {
    let nonzero = p.source.iter().any(|&b| b != 0);
    let receiver_set = p.receiver.iter().any(|&b| b != 0);
    !(!nonzero
        || !receiver_set
        || p.source[0] & 1 != 0
        || p.sequence > 4095
        || (p.subtype != 0 && p.subtype != 3)
        || !p.sync.get().is_some_and(|sync| (27..=255).contains(&sync.len()))
        || p.static_tlvs.len() > 1828
        || (p.static_tlvs.len() != 0 && p.static_tlvs.get().is_none()))
}

fn build_local_frame(p: &LocalFrame, sync: &[u8], tlvs: &[u8], out: &[Cell<u8>]) -> Result<usize, u32> {
    // The dedicated synchronization payload is inserted once. Refuse malformed or duplicate synchronization TLVs in
    // the native static-template stream.
    let mut rest = tlvs;
    while !rest.is_empty() {
        if !take_tlv(&mut rest).is_some_and(|(ty, _)| ty != 4) {
            return Err(INVALID);
        }
    }
    let header = action_header(&p.receiver, &p.source, p.subtype, p.sequence, p.phy_time, p.target_time);
    let [low, high] = (sync.len() as u16).to_le_bytes();
    put(out, &[&header, &[4, low, high], sync, tlvs])
}

/// setSyncFrameChannel(): the channel a sync frame goes out on, as tx and master channel of its sync TLV
#[no_mangle]
pub extern "C" fn itl_awdl_set_sync_frame_channel(frame: BytesMut, channel: u8) -> bool {
    frame.get().is_some_and(|f| set_sync_frame_channel(f, channel))
}

fn set_sync_frame_channel(f: &[Cell<u8>], channel: u8) -> bool {
    let Some(cells) = f.first_chunk::<47>().filter(|_| channel != 0) else { return false };
    let f = cells.each_ref().map(Cell::get);
    if f[0] != 0xd0 || f[24] != 0x7f || f[40] != 4 || u16::from_le_bytes([f[41], f[42]]) < 4 {
        return false;
    }
    cells[43].set(channel);
    cells[46].set(channel);
    true
}

/// setSyncFramePhyTime()
#[no_mangle]
pub extern "C" fn itl_awdl_set_sync_frame_phy_time(frame: BytesMut, phy_time: u32) -> bool {
    frame.get().is_some_and(|f| set_sync_frame_phy_time(f, phy_time))
}

fn set_sync_frame_phy_time(f: &[Cell<u8>], phy_time: u32) -> bool {
    let Some(head) = read::<40>(f) else { return false };
    if head[0] != 0xd0 || head[24] != 0x7f {
        return false;
    }
    f.get(32..).and_then(|to| write(to, &phy_time.to_le_bytes())).is_some()
}

/// buildSyncPrefix(): the known 27-byte synchronization prefix
#[no_mangle]
pub extern "C" fn itl_awdl_build_sync_prefix(p: Option<&SyncPrefix>, output: BytesMut, written: Option<Out<usize>>) -> u32 {
    let (Some(p), Some(out), Some(written)) = (p, output.get(), written) else { return INVALID };
    finish(build_sync_prefix(p, out), written)
}

fn build_sync_prefix(p: &SyncPrefix, out: &[Cell<u8>]) -> Result<usize, u32> {
    let master_set = p.master.iter().any(|&b| b != 0);
    if !master_set || p.master[0] & 1 != 0 || p.next_channel == 0 || p.master_channel == 0 || p.aw_period == 0 || p.af_period == 0 {
        return Err(INVALID);
    }
    let mut prefix = [0; 27];
    prefix[0] = p.next_channel;
    prefix[1..3].copy_from_slice(&p.tx_down_counter.to_le_bytes());
    prefix[3] = p.master_channel;
    prefix[4] = p.guard_time;
    prefix[5..7].copy_from_slice(&p.aw_period.to_le_bytes());
    prefix[7..9].copy_from_slice(&p.af_period.to_le_bytes());
    prefix[9..11].copy_from_slice(&p.flags.to_le_bytes());
    prefix[11..13].copy_from_slice(&p.extension_length.to_le_bytes());
    prefix[13..15].copy_from_slice(&p.common_length.to_le_bytes());
    prefix[15..17].copy_from_slice(&p.remaining_aw.to_le_bytes());
    prefix[17] = p.min_extension;
    prefix[18] = p.multicast_extension;
    prefix[19] = p.unicast_extension;
    prefix[20] = p.action_extension;
    prefix[21..27].copy_from_slice(&p.master);
    put(out, &[&prefix])
}

fn valid_ipv6(p: &[u8]) -> bool {
    // Initial transport supports a 1500-byte IPv6 MTU and no jumbograms.
    p.len() <= 1500
        && p.split_first_chunk::<40>()
            .is_some_and(|(h, body)| h[0] >> 4 == 6 && usize::from(u16::from_be_bytes([h[4], h[5]])) == body.len())
}

/// validIPv6Payload()
#[no_mangle]
pub extern "C" fn itl_awdl_valid_ipv6_payload(p: Bytes) -> bool {
    valid_ipv6(p.or_empty())
}

/// buildIPv6DataPayload(): the LLC/AWDL header (16 bytes) and the IPv6 packet
#[no_mangle]
pub extern "C" fn itl_awdl_build_ipv6_data_payload(ip: Bytes, sequence: u16, output: BytesMut, written: Option<Out<usize>>) -> u32 {
    let (Some(ip), Some(out), Some(written)) = (ip.get(), output.get(), written) else { return INVALID };
    finish(build_ipv6_data_payload(ip, sequence, out), written)
}

fn build_ipv6_data_payload(ip: &[u8], sequence: u16, out: &[Cell<u8>]) -> Result<usize, u32> {
    if !valid_ipv6(ip) {
        return Err(INVALID);
    }
    let [low, high] = sequence.to_le_bytes();
    // 3 and 4: the values macOS sends with its default settings.
    put(out, &[&[0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0, 3, 4, low, high, 0, 0, 0x86, 0xdd], ip])
}

/// buildPlainIPv6DataPayload(): plain RFC 1042 LLC/SNAP (8 bytes) and the IPv6 packet
#[no_mangle]
pub extern "C" fn itl_awdl_build_plain_ipv6_data_payload(ip: Bytes, output: BytesMut, written: Option<Out<usize>>) -> u32 {
    let (Some(ip), Some(out), Some(written)) = (ip.get(), output.get(), written) else { return INVALID };
    finish(build_plain_ipv6_data_payload(ip, out), written)
}

fn build_plain_ipv6_data_payload(ip: &[u8], out: &[Cell<u8>]) -> Result<usize, u32> {
    if !valid_ipv6(ip) {
        return Err(INVALID);
    }
    put(out, &[&[0xaa, 0xaa, 3, 0, 0, 0, 0x86, 0xdd], ip])
}

fn has_outer_data_header(f: &[u8]) -> bool {
    matches!(f, [0xaa, 0xaa, 3, 0, 0, 0, _, _, ..])
}

/// hasOuterDataHeader()
#[no_mangle]
pub extern "C" fn itl_awdl_has_outer_data_header(frame: Bytes) -> bool {
    has_outer_data_header(frame.or_empty())
}

/// parseIPv6DataPayload(): a ParseResult; `output` is written only for VALID
#[no_mangle]
pub extern "C" fn itl_awdl_parse_ipv6_data_payload<'a>(frame: Bytes<'a>, output: Option<Out<Ipv6PayloadView<'a>>>) -> u32 {
    let Some(output) = output else { return MALFORMED };
    match parse_ipv6_data_payload(frame.or_empty()) {
        Ok(view) => {
            output.write(view);
            VALID
        }
        Err(result) => result,
    }
}

/// The view points into `f`
fn parse_ipv6_data_payload(mut f: &[u8]) -> Result<Ipv6PayloadView<'_>, u32> {
    let Some((&[.., t0, t1], after)) = f.split_first_chunk::<8>() else { return Err(MALFORMED) };
    if has_outer_data_header(f) {
        // Plain RFC 1042 IPv6 (llw0 / Continuity Camera): ethertype 0x86dd directly.
        if [t0, t1] == [0x86, 0xdd] {
            if !valid_ipv6(after) {
                return Err(MALFORMED);
            }
            return Ok(Ipv6PayloadView { packet: after.into(), sequence: 0, min_extension: 0, presence: 0, low_latency: true });
        }
        // A different length could mean several packets in one frame, which isn't handled.
        if usize::from(u16::from_be_bytes([t0, t1])) != after.len() {
            return Err(UNSUPPORTED);
        }
        f = after;
    }
    let Some((h, ip)) = f.split_first_chunk::<16>() else { return Err(MALFORMED) };
    if h[..8] != [0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0] {
        return Err(NOT_AWDL);
    }
    if h[12..] != [0, 0, 0x86, 0xdd] {
        return Err(UNSUPPORTED);
    }
    if !valid_ipv6(ip) {
        return Err(MALFORMED);
    }
    let sequence = u16::from_le_bytes([h[10], h[11]]);
    Ok(Ipv6PayloadView { packet: ip.into(), sequence, min_extension: h[8], presence: h[9], low_latency: false })
}

/// copyDataEthernet(): the Ethernet frame (destination, source, ethertype, packet) of a decoded data frame
#[no_mangle]
pub extern "C" fn itl_awdl_copy_data_ethernet(p: Option<&DataFrameView>, out: BytesMut, written: Option<Out<usize>>) -> u32 {
    let Some(&DataFrameView { ip, source: Some(src), destination: Some(dst), .. }) = p else { return INVALID };
    let (Some(ip), Some(out), Some(written)) = (ip.packet.get(), out.get(), written) else { return INVALID };
    finish(copy_data_ethernet(dst, src, ip, out), written)
}

fn copy_data_ethernet(dst: &[u8; 6], src: &[u8; 6], ip: &[u8], out: &[Cell<u8>]) -> Result<usize, u32> {
    if !valid_ipv6(ip) {
        return Err(INVALID);
    }
    put(out, &[dst, src, &[0x86, 0xdd], ip])
}

/// parseDataFrame(): a ParseResult; `out` is written only for VALID. Input excludes radiotap; FCS presence is explicit.
#[no_mangle]
pub extern "C" fn itl_awdl_parse_data_frame<'a>(f: Bytes<'a>, includes_fcs: bool, out: Option<Out<DataFrameView<'a>>>) -> u32 {
    let Some(out) = out else { return MALFORMED };
    match parse_data_frame(f.or_empty(), includes_fcs) {
        Ok(view) => {
            out.write(view);
            VALID
        }
        Err(result) => result,
    }
}

/// The view points into `fr`
fn parse_data_frame(fr: &[u8], includes_fcs: bool) -> Result<DataFrameView<'_>, u32> {
    let fcs = if includes_fcs { 4 } else { 0 };
    let Some((frame, _)) = fr.len().checked_sub(fcs).and_then(|n| fr.split_at_checked(n)) else { return Err(MALFORMED) };
    let Some((h, body)) = frame.split_first_chunk::<24>() else { return Err(MALFORMED) };
    if h[0] != 0x08 && h[0] != 0x88 {
        return Err(NOT_AWDL);
    }
    if h[16..22] != AWDL_ADDRESS {
        return Err(NOT_AWDL);
    }
    if (h[1] & 0xc7) != 0 || (h[22] & 15) != 0 {
        return Err(UNSUPPORTED);
    }
    let src = h[10..16].iter().any(|&b| b != 0);
    let dst = h[4..10].iter().any(|&b| b != 0);
    if !src || !dst || (h[10] & 1) != 0 {
        return Err(MALFORMED);
    }
    let payload = if h[0] == 0x88 {
        let Some((qos, payload)) = body.split_first_chunk::<2>() else { return Err(MALFORMED) };
        if (qos[0] & 0x80) != 0 {
            return Err(UNSUPPORTED);
        }
        payload
    } else {
        body
    };
    let ip = parse_ipv6_data_payload(payload)?;
    let wifi_sequence = u16::from_le_bytes([h[22], h[23]]) >> 4;
    Ok(DataFrameView { ip, source: h[10..16].first_chunk(), destination: h[4..10].first_chunk(), wifi_sequence })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_probe() {
        let mut out = [0u8; 40];
        assert_eq!(build_transport_probe(&[2, 1, 2, 3, 4, 5], 7, crate::ffi::cells(&mut out)), Ok(40));
        // the probe is a well-formed AWDL action frame without TLVs
        assert!(crate::awdl::parse_action(&out).is_ok());
    }

    #[test]
    fn short_buffers_are_refused() {
        assert_eq!(build_transport_probe(&[2, 1, 2, 3, 4, 5], 7, crate::ffi::cells(&mut [0; 39])), Err(NO_SPACE));
    }

    #[test]
    fn frames_of_any_length_are_safe() {
        for n in 0..64 {
            let mut f = vec![0xaau8; n];
            assert!(parse_ipv6_data_payload(&f).is_err());
            assert!(parse_data_frame(&f, false).is_err() && parse_data_frame(&f, true).is_err());
            assert!(!set_sync_frame_channel(crate::ffi::cells(&mut f), 6) && !set_sync_frame_phy_time(crate::ffi::cells(&mut f), 1));
        }
    }
}
