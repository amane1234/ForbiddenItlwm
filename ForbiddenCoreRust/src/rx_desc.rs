//! The receive buffers of hal_iwm and hal_iwx: the walk from one firmware packet to the next (iwx_rx_buf_used() and the
//! loops of iwx_rx_pkt() and iwm_rx_pkt()), the descriptor in front of a frame, the padding and the A-MSDU leftovers in its
//! header (iwx_rx_mpdu_mq(), iwm_rx_mpdu_mq(), iwm_rx_mpdu()), and the check for duplicates (iwx_detect_duplicate(),
//! iwm_detect_duplicate()). What a packet means, the mbufs, the counters and the decryption state stay in C.
//!
//! What differs from the C:
//!   - a frame that ends before its sequence or QoS control field (only monitor mode receives them) isn't looked up as a
//!     duplicate; the C read the fields from what follows it in the buffer
//!   - a frame is the last of its buffer when no complete packet follows; the C only looked at the start of what follows
//!     and copied the buffer once more than needed

use crate::dot11::{has_addr4, has_qos, header_length, le16_at, move_header, qos_offset, FC1_RETRY, TYPE_MASK};
use crate::ffi::{read, write, Bytes, BytesMut, Out};
use core::cell::Cell;
use crate::fw::le32;

/// The length and flags word and the command header
const PACKET_HEADER: usize = 8;
const FRAME_INVALID: u32 = 0x5555_0000;
const FRAME_SIZE_MASK: u32 = 0x3fff;
const FRAME_ALIGN: usize = 0x40;

/// The packet at `offset`: its whole length. None: the walk ends here.
fn packet_length(buffer: &[u8], offset: usize) -> Option<usize> {
    let left = buffer.get(offset..)?;
    let header = left.first_chunk::<PACKET_HEADER>().filter(|_| left.len() > PACKET_HEADER)?;
    let word = le32(header);
    // command, group, index and queue; bit 7 of the queue tells who started it
    if word == FRAME_INVALID || (header[4..7] == [0; 3] && header[7] & 0x7f == 0) {
        return None;
    }
    let length = 4 + (word & FRAME_SIZE_MASK) as usize;
    (PACKET_HEADER..=left.len()).contains(&length).then_some(length)
}

/// The length of the packet at `offset` of a receive buffer, with its length word, or 0 when there is none (the end of the
/// buffer, a packet that isn't valid or doesn't fit). The next one is at the next multiple of ITL_RX_PACKET_ALIGN.
#[no_mangle]
pub extern "C" fn itl_rx_packet_length(buffer: Bytes, offset: u32) -> u32 {
    // below 2^14 + 4
    packet_length(buffer.or_empty(), offset as usize).unwrap_or(0) as u32
}

/// The number of bytes of the buffer up to where the walk ends. `single`: the card puts one packet in a buffer.
#[no_mangle]
pub extern "C" fn itl_rx_buffer_used(buffer: Bytes, single: bool) -> usize {
    let buffer = buffer.or_empty();
    let mut offset = 0;
    while let Some(length) = packet_length(buffer, offset) {
        offset += length.next_multiple_of(FRAME_ALIGN);
        if single {
            break;
        }
    }
    offset.min(buffer.len())
}

// itl_rx_mpdu_read(), itl_rx_mpdu_read_old()
pub const MPDU_OK: i32 = 0;
/// no whole descriptor, or the frame is longer than the packet
pub const MPDU_BAD: i32 = 1;
/// the frame is shorter than the driver wants
pub const MPDU_SHORT: i32 = 2;
/// a bad checksum or a receive overrun
pub const MPDU_DROP: i32 = 3;

const STATUS_CRC_OK: u8 = 1 << 0;
const STATUS_OVERRUN_OK: u8 = 1 << 1;
const STATUS_CIPHER: u32 = 7 << 8;
const STATUS_CCMP: u32 = 2 << 8;

fn received(status: u8) -> bool {
    status & (STATUS_CRC_OK | STATUS_OVERRUN_OK) == STATUS_CRC_OK | STATUS_OVERRUN_OK
}

fn read_mpdu(payload: &[u8], desc_size: usize, shortest: usize) -> Result<&[u8], i32> {
    let (desc, rest) = payload.split_at_checked(desc_size).ok_or(MPDU_BAD)?;
    let length = usize::from(le16_at(desc, 0).ok_or(MPDU_BAD)?);
    if !received(*desc.get(12).ok_or(MPDU_BAD)?) {
        return Err(MPDU_DROP);
    }
    if length < shortest {
        return Err(MPDU_SHORT);
    }
    rest.get(..length).ok_or(MPDU_BAD)
}

/// The frame after a multi-queue descriptor (struct iwm_rx_mpdu_desc, struct iwx_rx_mpdu_desc) of `desc_size` bytes:
/// MPDU_*. `payload` is that of the packet; `frame` is written for MPDU_OK.
#[no_mangle]
pub extern "C" fn itl_rx_mpdu_read<'a>(
    payload: Bytes<'a>,
    desc_size: usize,
    shortest: usize,
    frame: Option<Out<Bytes<'a>>>,
) -> i32 {
    let Some(frame) = frame else { return MPDU_BAD };
    match read_mpdu(payload.or_empty(), desc_size, shortest) {
        Ok(f) => {
            frame.write(f.into());
            MPDU_OK
        }
        Err(verdict) => verdict,
    }
}

fn read_mpdu_old(payload: &[u8], shortest: usize) -> Result<(&[u8], u32), i32> {
    // struct iwm_rx_mpdu_res_start: the length and two unused bytes
    let (start, rest) = payload.split_first_chunk::<4>().filter(|(_, rest)| rest.len() >= 4).ok_or(MPDU_BAD)?;
    let length = usize::from(u16::from_le_bytes([start[0], start[1]]));
    if length < shortest {
        return Err(MPDU_SHORT);
    }
    let (frame, after) = rest.split_at_checked(length).ok_or(MPDU_BAD)?;
    let status = after.first_chunk::<4>().ok_or(MPDU_BAD)?;
    if !received(status[0]) {
        return Err(MPDU_DROP);
    }
    Ok((frame, le32(status)))
}

/// The same for the cards without multi-queue receive: the status word comes after the frame
#[no_mangle]
pub extern "C" fn itl_rx_mpdu_read_old<'a>(
    payload: Bytes<'a>,
    shortest: usize,
    frame: Option<Out<Bytes<'a>>>,
    status: Option<Out<u32>>,
) -> i32 {
    let (Some(frame), Some(status)) = (frame, status) else { return MPDU_BAD };
    match read_mpdu_old(payload.or_empty(), shortest) {
        Ok((f, s)) => {
            frame.write(f.into());
            status.write(s);
            MPDU_OK
        }
        Err(verdict) => verdict,
    }
}

const TYPE_CTL: u8 = 0x04;
const SUBTYPE_MASK: u8 = 0xf0;
const SUBTYPE_CTS: u8 = 0xc0;
const SUBTYPE_ACK: u8 = 0xd0;
const SUBTYPE_NODATA: u8 = 0x40;
const QOS_AMSDU: u8 = 0x80;
const CCMP_HEADER: usize = 8;
const PADDING: usize = 2;

const FLAGS2_PAD: u8 = 0x20;
const FLAGS2_AMSDU: u8 = 0x40;
const AMSDU_SUBFRAME: u8 = 0x7f;

/// Moves the header (and the CCMP header) over the padding behind it. The bytes to cut off the front, None if the frame is
/// too short.
fn remove_padding(frame: &[Cell<u8>], status: u32) -> Option<usize> {
    let fc = read::<2>(frame)?;
    let mut header = match (fc[0] & TYPE_MASK, fc[0] & SUBTYPE_MASK) {
        (TYPE_CTL, SUBTYPE_CTS | SUBTYPE_ACK) => 10,
        (TYPE_CTL, _) => 16,
        _ => header_length(fc),
    };
    if status & STATUS_CIPHER == STATUS_CCMP {
        header += CCMP_HEADER;
    }
    move_header(frame, header, PADDING).map(|()| PADDING)
}

/// The hardware splits an A-MSDU but leaves the 'A-MSDU present' bit in the header of each part, and on some cards address
/// 3 (and 4) reversed
fn fix_amsdu_header(frame: &[Cell<u8>], reversed: bool) {
    let Some(fc) = read::<2>(frame) else { return };
    if !has_qos(fc) {
        return;
    }
    // with an address 4 that the frame doesn't have, the C goes on as if there were none
    if let Some(mut h) = read::<32>(frame).filter(|_| has_addr4(fc)) {
        h[30] &= !QOS_AMSDU;
        if reversed {
            h[16..22].reverse();
            h[24..30].reverse();
        }
        write(frame, &h);
    } else if let Some(mut h) = read::<26>(frame) {
        h[24] &= !QOS_AMSDU;
        if reversed {
            h[16..22].reverse();
        }
        write(frame, &h);
    }
}

/// Puts the header of a received frame right, in place. Returns how many bytes to cut off the front of the frame (0 or 2),
/// or -1 when it is too short for its header and the padding. `reversed`: the hardware reverses address 3 and 4 of A-MSDU
/// parts.
#[no_mangle]
pub extern "C" fn itl_rx_mpdu_fix_header(frame: BytesMut, flags2: u8, status: u32, reversed: bool) -> i32 {
    let Some(frame) = frame.get() else { return -1 };
    let cut = if flags2 & FLAGS2_PAD != 0 {
        let Some(cut) = remove_padding(frame, status) else { return -1 };
        cut
    } else {
        0
    };
    if flags2 & FLAGS2_AMSDU != 0 {
        fix_amsdu_header(frame.get(cut..).unwrap_or(&[]), reversed);
    }
    cut as i32
}

const TIDS: usize = 8;

/// struct iwx_rxq_dup_data, struct iwm_rxq_dup_data: the last frame of each TID, and of those without a TID (or one above
/// 7), which are last
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Duplicates {
    pub sequence: [u16; TIDS + 1],
    pub subframe: [u8; TIDS + 1],
}

// itl_rx_duplicate()
pub const NEW: i32 = 0;
pub const DUPLICATE: i32 = 1;
/// another part of the same A-MSDU: the same sequence number is fine
pub const SAME_SEQUENCE: i32 = 2;

fn duplicates_slot(frame: &[u8]) -> Option<usize> {
    let header = frame.first_chunk::<24>()?;
    let fc = [header[0], header[1]];
    if fc[0] & TYPE_MASK == TYPE_CTL || header[4] & 1 != 0 {
        return None;
    }
    if !has_qos(fc) {
        return Some(TIDS);
    }
    if fc[0] & SUBTYPE_NODATA != 0 {
        return None;
    }
    let tid = le16_at(frame, qos_offset(fc))? & 0x0f;
    Some(usize::from(tid).min(TIDS))
}

/// Where a frame is looked up in struct Duplicates, or -1 when it isn't: control and group frames and those without data
/// don't count.
#[no_mangle]
pub extern "C" fn itl_rx_duplicate_slot(frame: Bytes) -> i32 {
    duplicates_slot(frame.or_empty()).map_or(-1, |slot| slot as i32)
}

/// Whether the frame came before; if not, it is the last one of its TID now. `slot` is that of itl_rx_duplicate_slot(),
/// `state` that of the frame's transmitter.
#[no_mangle]
pub extern "C" fn itl_rx_duplicate(
    state: Option<&mut Duplicates>,
    slot: i32,
    frame: Bytes,
    amsdu_info: u8,
    flags2: u8,
) -> i32 {
    let frame = frame.or_empty();
    let (Some(state), Ok(slot), Some(control)) = (state, usize::try_from(slot), le16_at(frame, 22)) else { return NEW };
    let (Some(sequence), Some(subframe)) = (state.sequence.get_mut(slot), state.subframe.get_mut(slot)) else {
        return NEW;
    };
    let same = *sequence == control >> 4;
    let part = amsdu_info & AMSDU_SUBFRAME;
    if same && frame[1] & FC1_RETRY != 0 && *subframe >= part {
        return DUPLICATE;
    }
    let next_part = same && part > *subframe && flags2 & FLAGS2_AMSDU != 0;
    (*sequence, *subframe) = (control >> 4, part);
    if next_part {
        SAME_SEQUENCE
    } else {
        NEW
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(buffer: &mut [u8], at: usize, length: u32, command: [u8; 4]) {
        buffer[at..at + 4].copy_from_slice(&length.to_le_bytes());
        buffer[at + 4..at + 8].copy_from_slice(&command);
    }

    #[test]
    fn walk() {
        let mut buffer = [0; 4096];
        packet(&mut buffer, 0, 100 | 1 << 16, [0xc1, 0, 0, 0x80]);
        packet(&mut buffer, 128, 4, [0, 0, 1, 0]);
        assert_eq!((packet_length(&buffer, 0), packet_length(&buffer, 128)), (Some(104), Some(8)));
        assert_eq!((packet_length(&buffer, 192), packet_length(&buffer, 5000)), (None, None));
        assert_eq!(itl_rx_buffer_used(buffer[..].into(), false), 192);
        assert_eq!(itl_rx_buffer_used(buffer[..].into(), true), 128);
        packet(&mut buffer, 128, 3, [0, 0, 1, 0]);
        assert_eq!(packet_length(&buffer, 128), None);
        packet(&mut buffer, 128, 4096 - 128 - 4, [0, 0, 1, 0]);
        assert_eq!(itl_rx_buffer_used(buffer[..].into(), false), 4096);
        packet(&mut buffer, 128, 4096 - 128 - 3, [0, 0, 1, 0]);
        assert_eq!(packet_length(&buffer, 128), None);
        packet(&mut buffer, 128, FRAME_INVALID, [0, 0, 1, 0]);
        assert_eq!(packet_length(&buffer, 128), None);
    }

    #[test]
    fn descriptors() {
        let mut payload = [0; 80];
        (payload[0], payload[12]) = (30, 3);
        assert_eq!(read_mpdu(&payload, 48, 24).unwrap().len(), 30);
        assert_eq!(read_mpdu(&payload, 48, 31), Err(MPDU_SHORT));
        assert_eq!(read_mpdu(&payload[..77], 48, 24), Err(MPDU_BAD));
        assert_eq!(read_mpdu(&payload[..47], 48, 24), Err(MPDU_BAD));
        assert_eq!(read_mpdu(&payload[..4], 4, 0), Err(MPDU_BAD));
        payload[12] = 1;
        assert_eq!(read_mpdu(&payload, 48, 24), Err(MPDU_DROP));
        payload[34] = 0x43;
        assert_eq!(read_mpdu_old(&payload[..38], 24).unwrap(), (&payload[4..34], 0x43));
        assert_eq!(read_mpdu_old(&payload[..37], 24), Err(MPDU_BAD));
        payload[34] = 2;
        assert_eq!(read_mpdu_old(&payload, 24), Err(MPDU_DROP));
    }

    #[test]
    fn padding_and_amsdu() {
        // a QoS data frame with CCMP: 26 + 8 bytes, two of padding, one of data
        let mut frame: Vec<u8> = (0..37).collect();
        (frame[0], frame[1], frame[24]) = (0x88, 0x41, 0x83);
        let fixed = |n: usize| {
            let mut f = frame[..n].to_vec();
            let cut = itl_rx_mpdu_fix_header(BytesMut::from(crate::ffi::cells(&mut f)), FLAGS2_PAD | FLAGS2_AMSDU, STATUS_CCMP, true);
            (cut, f)
        };
        let (cut, f) = fixed(37);
        assert_eq!((cut, f[2], f[2 + 24], f[2 + 33], f[36]), (2, 0x88, 3, 33, 36));
        assert_eq!(f[18..24], [21, 20, 19, 18, 17, 16]);
        assert_eq!(fixed(35).0, -1);
        for n in 0..35 {
            assert_eq!(fixed(n).0, -1);
        }
    }

    #[test]
    fn duplicates() {
        let mut state = Duplicates::default();
        let mut frame = [0u8; 26];
        (frame[0], frame[22], frame[24]) = (0x88, 0x50, 5);
        let mut look = |f: &[u8], part, flags2| {
            let slot = itl_rx_duplicate_slot(f.into());
            (slot, itl_rx_duplicate(Some(&mut state), slot, f.into(), part, flags2))
        };
        assert_eq!(look(&frame, 0, 0), (5, NEW));
        frame[1] = FC1_RETRY;
        assert_eq!(look(&frame, 0, 0), (5, DUPLICATE));
        assert_eq!(look(&frame, 1, FLAGS2_AMSDU), (5, SAME_SEQUENCE));
        assert_eq!(look(&frame, 1, FLAGS2_AMSDU), (5, DUPLICATE));
        assert_eq!(look(&frame, 2, 0), (5, NEW));
        frame[24] = 12;
        assert_eq!(look(&frame, 0, 0), (8, NEW));
        assert_eq!(look(&frame[..24], 0, 0), (-1, NEW));
        frame[4] = 1;
        assert_eq!(look(&frame, 0, 0), (-1, NEW));
    }
}
