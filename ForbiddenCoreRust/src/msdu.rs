//! From an 802.11 data frame to Ethernet frames: ieee80211_decap() and the walk over the subframes of an A-MSDU
//! (ieee80211_amsdu_decap(), ieee80211_amsdu_decap_validate()). The mbufs stay in C, which gives the bytes at the front of
//! the packet and the packet's length.

use crate::dot11::HEADER;
use crate::ffi::{read, write, BytesMut, Out};
use core::cell::Cell;

const ETHERNET: usize = 14;
/// An 802.2 LLC header with SNAP and an organisation code of 0; the EtherType follows
const LLC_SNAP: [u8; 6] = [0xaa, 0xaa, 3, 0, 0, 0];
const SNAP_FRAME: usize = 8;

/// struct itl_msdu: the Ethernet frame starts `strip` bytes further on and is `length` bytes long; `pad` bytes follow
/// before the next subframe.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Msdu {
    pub strip: u32,
    pub length: u32,
    pub pad: u32,
}

/// The EtherType after an LLC/SNAP header, or None without one
fn snap_type(llc: &[u8; SNAP_FRAME]) -> Option<[u8; 2]> {
    let [header @ .., a, b] = llc;
    (*header == LLC_SNAP).then_some([*a, *b])
}

/// Writes the Ethernet header over the end of the 802.11 header; returns where it starts
fn decap(front: &[Cell<u8>], header: usize, packet: usize) -> Option<usize> {
    let llc = read::<SNAP_FRAME>(front.get(header..)?)?;
    let mac = read::<HEADER>(front.get(..header)?)?;
    let address = |at: usize| read::<6>(front.get(at..)?);
    let (to, from) = match mac[1] & 3 {
        0 => (4, 10),  // address 1 from address 2
        1 => (16, 10), // to the DS: address 3 from address 2
        2 => (4, 16),  // from the DS: address 1 from address 3
        _ => (16, 24), // address 3 from address 4
    };
    let (to, from) = (address(to)?, address(from)?);
    let (at, ether_type) = match snap_type(&llc) {
        Some(t) => (header + SNAP_FRAME - ETHERNET, t),
        None => (header - ETHERNET, (packet.checked_sub(header)? as u16).to_be_bytes()),
    };
    let mut ethernet = [0; ETHERNET];
    ethernet[..6].copy_from_slice(&to);
    ethernet[6..12].copy_from_slice(&from);
    ethernet[12..].copy_from_slice(&ether_type);
    write(front.get(at..)?, &ethernet)?;
    Some(at)
}

/// The A-MSDU subframe at the front of the packet, `packet` bytes with the ones after it
fn next_subframe(
    packet_front: &[Cell<u8>],
    packet: usize,
    receiver: Option<&[u8; 6]>,
    transmitter: Option<&[u8; 6]>,
) -> Option<Msdu> {
    let mut front = read::<{ ETHERNET + SNAP_FRAME }>(packet_front)?;
    let mut length = usize::from(u16::from_be_bytes([front[12], front[13]]));
    if length < SNAP_FRAME {
        return None;
    }
    let mut strip = 0;
    if let Some(t) = front.last_chunk::<SNAP_FRAME>().and_then(snap_type) {
        front[12..14].copy_from_slice(&t);
        let ethernet = *front.first_chunk::<ETHERNET>()?;
        front[SNAP_FRAME..].copy_from_slice(&ethernet);
        write(packet_front, &front)?;
        strip = SNAP_FRAME;
        length -= SNAP_FRAME;
    }
    length += ETHERNET;
    if length > packet.checked_sub(strip)? {
        return None;
    }
    let (to, from) = (&front[strip..strip + 6], &front[strip + 6..strip + 12]);
    // An address that is an LLC/SNAP header comes from a plain MSDU whose QoS field was changed to say A-MSDU:
    // https://papers.mathyvanhoef.com/usenix2021.pdf, 7.2
    if to == LLC_SNAP || receiver.is_some_and(|a| to != a) || transmitter.is_some_and(|a| from != a) {
        return None;
    }
    Some(Msdu { strip: strip as u32, length: length as u32, pad: (length.wrapping_neg() & 3) as u32 })
}

/// ieee80211_decap(): `front` are the contiguous bytes of a packet of `packet` bytes, `header` is the length of its 802.11
/// header. Writes the Ethernet header and returns how many bytes to strip before it, or -1 when the header and the 8 bytes
/// after it aren't there.
#[no_mangle]
pub extern "C" fn itl_msdu_decap(front: BytesMut, header: usize, packet: usize) -> i32 {
    let at = front.get().and_then(|front| decap(front, header, packet));
    at.and_then(|at| i32::try_from(at).ok()).unwrap_or(-1)
}

/// The next subframe of an A-MSDU; at least 22 bytes of it must be contiguous. An LLC/SNAP header is replaced by an Ethernet
/// one. A subframe must be for `receiver` and from `transmitter`, where they aren't null. False: stop, the A-MSDU is bad.
#[no_mangle]
pub extern "C" fn itl_msdu_next(
    front: BytesMut,
    packet: usize,
    receiver: Option<&[u8; 6]>,
    transmitter: Option<&[u8; 6]>,
    out: Option<Out<Msdu>>,
) -> bool {
    let (Some(front), Some(out)) = (front.get(), out) else { return false };
    let Some(msdu) = next_subframe(front, packet, receiver, transmitter) else { return false };
    out.write(msdu);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::cells;

    const ME: [u8; 6] = [2, 1, 1, 1, 1, 1];
    const PEER: [u8; 6] = [2, 2, 2, 2, 2, 2];

    fn frame(direction: u8, llc: [u8; 8]) -> Vec<u8> {
        let mut f = vec![0x08, direction, 0, 0];
        f.extend([1; 6]);
        f.extend([2; 6]);
        f.extend([3; 6]);
        f.extend([0, 0]);
        if direction == 3 {
            f.extend([4; 6]);
        }
        f.extend(llc);
        f.extend([9; 20]);
        f
    }

    #[test]
    fn directions() {
        for (direction, to, from) in [(0, 1, 2), (1, 3, 2), (2, 1, 3), (3, 3, 4)] {
            let mut f = frame(direction, [0xaa, 0xaa, 3, 0, 0, 0, 8, 0]);
            let (n, header) = (f.len(), if direction == 3 { 30 } else { 24 });
            let at = decap(cells(&mut f), header, n).unwrap();
            assert_eq!(at, header - 6);
            assert_eq!((f[at], f[at + 5], f[at + 6], f[at + 11], &f[at + 12..at + 15]), (to, to, from, from, &[8, 0, 9][..]));
        }
        let mut f = frame(2, [0x42, 0x42, 3, 0, 0, 0, 8, 0]);
        assert_eq!(decap(cells(&mut f), 24, 52), Some(10));
        assert_eq!(f[22..26], [0, 28, 0x42, 0x42]);
        assert_eq!(decap(cells(&mut f[..31]), 24, 52), None);
        assert_eq!(decap(cells(&mut f), 23, 52), None);
    }

    #[test]
    fn subframes() {
        let mut f = [ME, PEER].concat();
        f.extend([0, 11, 0xaa, 0xaa, 3, 0, 0, 0, 8, 6, 1, 2, 3]);
        let m = next_subframe(cells(&mut f.clone()), 40, Some(&ME), None).unwrap();
        assert_eq!(m, Msdu { strip: 8, length: 17, pad: 3 });
        let mut g = f.clone();
        next_subframe(cells(&mut g), 25, None, Some(&PEER)).unwrap();
        assert_eq!(g[8..22], [&ME[..], &PEER, &[8, 6]].concat());
        assert_eq!(next_subframe(cells(&mut f.clone()), 24, Some(&ME), None), None);
        assert_eq!(next_subframe(cells(&mut f.clone()), 40, Some(&PEER), None), None);
        assert_eq!(next_subframe(cells(&mut f.clone()), 40, None, Some(&ME)), None);
        f[..6].copy_from_slice(&LLC_SNAP);
        assert_eq!(next_subframe(cells(&mut f), 40, None, None), None);
    }
}
