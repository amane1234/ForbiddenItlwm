//! Reordering of received A-MPDUs that the firmware has taken apart: the decisions of iwm_rx_reorder(),
//! iwm_release_frames(), iwm_oldsn_workaround() and iwm_reorder_timer_expired() (itlwm/hal_iwm) and of their iwx_ twins
//! (itlwm/hal_iwx/ItlIwx.cpp), which are the same.
//!
//! The frames stay in C, in one mbuf list per slot. Rust owns the window (struct iwm_reorder_buffer) and says which slot
//! to empty, where to store a frame and when to run the timer:
//!
//!   itl_reorder_read_mpdu()   what the frame and its descriptor say; false: not a frame to reorder
//!   itl_reorder_window()      a BlockAckReq, or a data frame and how far the window must move for it
//!   itl_reorder_place()       pass it up, store it or drop it
//!   itl_reorder_release_begin(), itl_reorder_release_next()   the slots to empty up to a sequence number
//!
//! A window of 0 slots (no agreement) or more than SLOTS takes no frames, so a slot number is always below the window's
//! size, and the drivers have that many entries.

use crate::ffi::{Bytes, Out};
use core::ffi::c_void;

/// The longest window, a Wi-Fi 6 one: IWX_BA_MAX_WINSZ. hal_iwm has IEEE80211_BA_MAX_WINSZ (64) entries and asks for no more.
pub const SLOTS: u16 = 256;
const CONSEC_DROPS_DELBA: u32 = 20;

// iwm_rx_mpdu_desc
const NSSN_MASK: u32 = 0xfff;
const SN_SHIFT: u32 = 12;
const BAID_SHIFT: u32 = 24;
const OLD_SN: u32 = 0x8000_0000;
const MFLG2_AMSDU: u8 = 0x40;
const AMSDU_SUBFRAME_MASK: u8 = 0x7f;
const AMSDU_LAST_SUBFRAME: u8 = 0x80;

/// itl_reorder_window() results: not the reorder buffer's business, a BlockAckReq (release, then drop it), a data frame
pub const WINDOW_PASS: u32 = 0;
pub const WINDOW_BAR: u32 = 1;
pub const WINDOW_DATA: u32 = 2;

/// itl_reorder_place() results: give the frame to net80211 now
pub const PLACE_PASS: u32 = 0;
/// store it in its slot, which is empty: with its receive data
pub const PLACE_STORE: u32 = 1;
/// store it after the other subframes of its A-MSDU
pub const PLACE_APPEND: u32 = 2;
/// drop it: older than the window, already stored, or the agreement must end (send a DELBA)
pub const PLACE_DROP_OLD: u32 = 3;
pub const PLACE_DROP_DUPLICATE: u32 = 4;
pub const PLACE_DROP_DELBA: u32 = 5;

/// itl_reorder_release_next() when there is no other slot: start the reorder timer again, or stop it
pub const RELEASE_ARM_TIMER: i32 = -1;
pub const RELEASE_STOP_TIMER: i32 = -2;

/// struct itl_reorder_buffer, struct iwm_reorder_buffer, struct iwx_reorder_buffer
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReorderBuffer {
    head_sn: u16,
    num_stored: u16,
    buf_size: u16,
    last_amsdu: u16,
    last_sub_index: u8,
    timer: *mut c_void,
    removed: i32,
    valid: i32,
    consec_oldsn_drops: u32,
    consec_oldsn_ampdu_gp2: u32,
    consec_oldsn_prev_drop: u32,
}

/// struct itl_reorder_mpdu
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mpdu {
    pub gp2: u32,
    pub sn: u16,
    pub nssn: u16,
    pub baid: u8,
    pub tid: u8,
    pub subframe: u8,
    pub amsdu: bool,
    /// not the first or middle subframe of an A-MSDU: the NSSN can be trusted
    pub complete: bool,
    pub old_sn: bool,
    pub block_ack_request: bool,
}

/// struct itl_reorder_step
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// release the slots below `release_to` first
    pub release: bool,
    pub release_to: u16,
    /// the slot of the frame
    pub slot: u16,
}

/// struct itl_reorder_release
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Release {
    next: u16,
    nssn: u16,
    /// `nssn` is behind the window, which the timer moved: nothing to release
    behind: bool,
}

/// struct itl_reorder_slots: one bit per slot, bit n % 64 of word n / 64 for slot n
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotSet {
    pub bits: [u64; SLOTS as usize / 64],
}

impl SlotSet {
    fn has(&self, slot: u16) -> bool {
        self.bits.get(usize::from(slot) / 64).is_some_and(|word| word >> (slot % 64) & 1 != 0)
    }
}

/// SEQ_LT(): a comes before b in the 12-bit sequence number space
pub(crate) fn seq_lt(a: u16, b: u16) -> bool {
    a.wrapping_sub(b) & 0xfff > 2048
}

/// b - size <= a < b
fn is_sn_less(a: u16, b: u16, size: u16) -> bool {
    seq_lt(a, b) && !seq_lt(a, b.wrapping_sub(size))
}

fn next_sn(sn: u16) -> u16 {
    sn.wrapping_add(1) & 0xfff
}

impl ReorderBuffer {
    /// The slot of a sequence number; None without a usable window
    fn slot(&self, sn: u16) -> Option<u16> {
        if self.buf_size > SLOTS {
            return None;
        }
        sn.checked_rem(self.buf_size)
    }

    /// iwm_oldsn_workaround(): true when frames older than the window came in 20 A-MPDUs in a row; end the agreement
    fn too_many_old(&mut self, f: &Mpdu) -> bool {
        if f.gp2 != self.consec_oldsn_ampdu_gp2 {
            // a new A-MPDU; the count starts again if the last one had no old frame
            if self.consec_oldsn_prev_drop == 0 {
                self.consec_oldsn_drops = 0;
            }
            self.consec_oldsn_ampdu_gp2 = f.gp2;
        } else if self.consec_oldsn_prev_drop != 0 {
            // this A-MPDU is already counted
            return false;
        }
        if !f.old_sn {
            return false;
        }
        self.consec_oldsn_prev_drop = 1;
        self.consec_oldsn_drops = self.consec_oldsn_drops.wrapping_add(1);
        if self.consec_oldsn_drops == CONSEC_DROPS_DELBA {
            self.consec_oldsn_prev_drop = 0;
            self.consec_oldsn_drops = 0;
            return true;
        }
        false
    }

    fn place(&mut self, f: &Mpdu, slot_used: bool) -> u32 {
        if self.too_many_old(f) {
            return PLACE_DROP_DELBA;
        }
        if seq_lt(f.sn, self.head_sn) {
            return PLACE_DROP_OLD;
        }
        if self.num_stored == 0 {
            if seq_lt(f.sn, f.nssn) {
                if is_sn_less(self.head_sn, f.nssn, self.buf_size) && f.complete {
                    self.head_sn = f.nssn;
                }
                return PLACE_PASS;
            }
            // The NSSN is behind the window after the timer moved it, but there is no hole: go on.
            if f.sn == self.head_sn {
                if f.complete {
                    self.head_sn = next_sn(self.head_sn);
                }
                return PLACE_PASS;
            }
        }
        // A used slot takes only the next subframe of the A-MSDU that was stored last. The rest are retransmissions.
        if slot_used && !(f.amsdu && f.sn == self.last_amsdu && f.subframe > self.last_sub_index) {
            return PLACE_DROP_DUPLICATE;
        }
        self.num_stored = self.num_stored.wrapping_add(1);
        if f.amsdu {
            self.last_amsdu = f.sn;
            self.last_sub_index = f.subframe;
        }
        if slot_used {
            PLACE_APPEND
        } else {
            PLACE_STORE
        }
    }

    fn release(&self, nssn: u16) -> Release {
        Release { next: self.head_sn, nssn, behind: is_sn_less(nssn, self.head_sn, self.buf_size) }
    }

    /// itl_reorder_expired()
    fn expired(&self, used: &SlotSet, expired: &SlotSet) -> Option<u16> {
        let mut release_to = None;
        let mut follows = false;
        for i in 0..self.buf_size.min(SLOTS) {
            let Some(slot) = self.slot(self.head_sn.wrapping_add(i)) else { break };
            if !used.has(slot) {
                follows = false;
                continue;
            }
            if !follows && !expired.has(slot) {
                break;
            }
            follows = true;
            release_to = Some(self.head_sn.wrapping_add(i + 1) & 0xfff);
        }
        release_to
    }
}

/// The 802.11 header (`frame`) and the descriptor. None: a group frame, a data frame without QoS or without data, or
/// another control frame than a BlockAckReq. Or one that is cut before what is read from it, which the C didn't check.
fn read_mpdu(frame: &[u8], reorder_data: u32, mac_flags2: u8, amsdu_info: u8, gp2: u32) -> Option<Mpdu> {
    let header = frame.first_chunk::<10>()?; // frame control, duration, address 1
    if header[4] & 1 != 0 {
        return None;
    }
    let (block_ack_request, tid) = match header[0] & 0xfc {
        // the data subtypes with QoS and data
        0x88 | 0x98 | 0xa8 | 0xb8 => {
            let four_addresses = header[1] & 3 == 3;
            (false, frame.get(if four_addresses { 30..32 } else { 24..26 })?[0] & 0x0f)
        }
        0x84 => (true, 0),
        _ => return None,
    };
    let amsdu = mac_flags2 & MFLG2_AMSDU != 0;
    Some(Mpdu {
        gp2,
        sn: (reorder_data >> SN_SHIFT & 0xfff) as u16,
        nssn: (reorder_data & NSSN_MASK) as u16,
        baid: (reorder_data >> BAID_SHIFT & 0x7f) as u8,
        tid,
        subframe: amsdu_info & AMSDU_SUBFRAME_MASK,
        amsdu,
        complete: !amsdu || amsdu_info & AMSDU_LAST_SUBFRAME != 0,
        old_sn: reorder_data & OLD_SN != 0,
        block_ack_request,
    })
}

/// A new agreement. The timer pointer stays as it is.
#[no_mangle]
pub extern "C" fn itl_reorder_init(buf: Option<&mut ReorderBuffer>, ssn: u16, buf_size: u16) {
    let Some(buf) = buf else { return };
    *buf = ReorderBuffer {
        head_sn: ssn,
        num_stored: 0,
        buf_size,
        last_amsdu: 0,
        last_sub_index: 0,
        timer: buf.timer,
        removed: 0,
        valid: 0,
        consec_oldsn_drops: 0,
        consec_oldsn_ampdu_gp2: 0,
        consec_oldsn_prev_drop: 0,
    };
}

#[no_mangle]
pub extern "C" fn itl_reorder_read_mpdu(
    frame: Bytes,
    reorder_data: u32,
    mac_flags2: u8,
    amsdu_info: u8,
    gp2: u32,
    out: Option<Out<Mpdu>>,
) -> bool {
    let Some(out) = out else { return false };
    match read_mpdu(frame.or_empty(), reorder_data, mac_flags2, amsdu_info, gp2) {
        Some(f) => {
            out.write(f);
            true
        }
        None => false,
    }
}

/// `step` is written for WINDOW_BAR and WINDOW_DATA. For a data frame it releases when the frame is after the window, or
/// the NSSN jumped: up to the lower of the two, and itl_reorder_place() does the rest.
#[no_mangle]
pub extern "C" fn itl_reorder_window(
    buf: Option<&mut ReorderBuffer>,
    f: Option<&Mpdu>,
    step: Option<Out<Step>>,
) -> u32 {
    let (Some(buf), Some(f), Some(step)) = (buf, f, step) else { return WINDOW_PASS };
    let Some(slot) = buf.slot(f.sn) else { return WINDOW_PASS };
    if buf.valid == 0 {
        if f.old_sn {
            return WINDOW_PASS;
        }
        buf.valid = 1;
    }
    if f.block_ack_request {
        step.write(Step { release: true, release_to: f.nssn, slot });
        return WINDOW_BAR;
    }
    let end = buf.head_sn.wrapping_add(buf.buf_size);
    let release = !is_sn_less(f.nssn, end, buf.buf_size) || !seq_lt(f.sn, end);
    let release_to = if seq_lt(f.sn, f.nssn) { f.sn } else { f.nssn };
    step.write(Step { release, release_to, slot });
    WINDOW_DATA
}

/// After the release of the step: what to do with the data frame. `slot_used`: its slot holds a frame. After a frame was
/// stored, release up to its NSSN if it is `complete`.
#[no_mangle]
pub extern "C" fn itl_reorder_place(buf: Option<&mut ReorderBuffer>, f: Option<&Mpdu>, slot_used: bool) -> u32 {
    match (buf, f) {
        (Some(buf), Some(f)) => buf.place(f, slot_used),
        _ => PLACE_PASS,
    }
}

/// Starts the release of the slots below `nssn`
#[no_mangle]
pub extern "C" fn itl_reorder_release_begin(buf: Option<&ReorderBuffer>, nssn: u16, out: Option<Out<Release>>) {
    if let (Some(buf), Some(out)) = (buf, out) {
        out.write(buf.release(nssn));
    }
}

/// The next slot to empty, or RELEASE_ARM_TIMER or RELEASE_STOP_TIMER at the end, when the window has moved.
/// `released` is the number of frames that were in the slot the last call returned, 0 for the first call.
#[no_mangle]
pub extern "C" fn itl_reorder_release_next(
    buf: Option<&mut ReorderBuffer>,
    release: Option<&mut Release>,
    released: u16,
) -> i32 {
    let (Some(buf), Some(r)) = (buf, release) else { return RELEASE_STOP_TIMER };
    buf.num_stored = buf.num_stored.wrapping_sub(released);
    if !r.behind {
        if is_sn_less(r.next, r.nssn, buf.buf_size) {
            if let Some(slot) = buf.slot(r.next) {
                r.next = next_sn(r.next);
                return i32::from(slot);
            }
        }
        buf.head_sn = r.nssn;
    }
    if buf.num_stored != 0 && buf.removed == 0 {
        RELEASE_ARM_TIMER
    } else {
        RELEASE_STOP_TIMER
    }
}

/// The reorder timer: the sequence number to release up to, after the frames that waited too long and those that follow
/// them without a hole. False: none waited too long.
#[no_mangle]
pub extern "C" fn itl_reorder_expired(
    buf: Option<&ReorderBuffer>,
    used: Option<&SlotSet>,
    expired: Option<&SlotSet>,
    sn: Option<Out<u16>>,
) -> bool {
    let (Some(buf), Some(used), Some(expired), Some(sn)) = (buf, used, expired, sn) else { return false };
    match buf.expired(used, expired) {
        Some(v) => {
            sn.write(v);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::MaybeUninit;
    use core::ptr::null_mut;

    fn buffer(ssn: u16, size: u16) -> ReorderBuffer {
        let mut b = ReorderBuffer {
            head_sn: 9,
            num_stored: 9,
            buf_size: 9,
            last_amsdu: 9,
            last_sub_index: 9,
            timer: null_mut(),
            removed: 9,
            valid: 9,
            consec_oldsn_drops: 9,
            consec_oldsn_ampdu_gp2: 9,
            consec_oldsn_prev_drop: 9,
        };
        itl_reorder_init(Some(&mut b), ssn, size);
        b
    }

    fn data(sn: u16, nssn: u16) -> Mpdu {
        Mpdu {
            gp2: 0,
            sn,
            nssn,
            baid: 0,
            tid: 0,
            subframe: 0,
            amsdu: false,
            complete: true,
            old_sn: false,
            block_ack_request: false,
        }
    }

    fn release(b: &mut ReorderBuffer, nssn: u16, stored: &mut [u16; 64]) -> (Vec<i32>, i32) {
        let mut r = b.release(nssn);
        let (mut slots, mut n) = (vec![], 0);
        loop {
            let slot = itl_reorder_release_next(Some(b), Some(&mut r), n);
            if slot < 0 {
                return (slots, slot);
            }
            n = core::mem::take(&mut stored[slot as usize]);
            if n > 0 {
                slots.push(slot);
            }
        }
    }

    #[test]
    fn a_hole_is_filled() {
        let mut b = buffer(4094, 64);
        let mut stored = [0; 64];
        assert_eq!(b.place(&data(4094, 4095), false), PLACE_PASS);
        assert_eq!(b.head_sn, 4095);
        assert_eq!(b.place(&data(0, 4095), false), PLACE_STORE);
        stored[0] = 1;
        assert_eq!(release(&mut b, 4095, &mut stored), (vec![], RELEASE_ARM_TIMER));
        assert_eq!(b.place(&data(0, 4095), true), PLACE_DROP_DUPLICATE);
        assert_eq!(b.place(&data(4095, 1), false), PLACE_STORE);
        stored[63] = 1;
        assert_eq!(release(&mut b, 1, &mut stored), (vec![63, 0], RELEASE_STOP_TIMER));
        assert_eq!((b.head_sn, b.num_stored), (1, 0));
        assert_eq!(b.place(&data(0, 1), false), PLACE_DROP_OLD);
    }

    #[test]
    fn twenty_old_ampdus_end_the_agreement() {
        let mut b = buffer(100, 64);
        for gp2 in 1..=20 {
            let old = Mpdu { gp2, old_sn: true, ..data(50, 100) };
            assert_eq!(b.place(&old, false), if gp2 == 20 { PLACE_DROP_DELBA } else { PLACE_DROP_OLD });
        }
        assert_eq!(b.consec_oldsn_drops, 0);
    }

    #[test]
    fn no_window_takes_no_frame() {
        for size in [0, 257, 0xffff] {
            let mut b = buffer(1, size);
            let mut step = MaybeUninit::uninit();
            assert_eq!(itl_reorder_window(Some(&mut b), Some(&data(1, 2)), Some(&mut step)), WINDOW_PASS);
            assert_eq!(release(&mut b, 9, &mut [0; 64]).0, vec![]);
        }
    }

    #[test]
    fn expiry() {
        let b = buffer(62, 64);
        let set = |slots: &[usize]| {
            let mut s = SlotSet::default();
            slots.iter().for_each(|n| s.bits[n / 64] |= 1 << (n % 64));
            s
        };
        assert_eq!(b.expired(&set(&[63, 0, 3]), &set(&[63])), Some(65)); // 63 waited too long, 64 follows, 67 is after a hole
        assert_eq!(b.expired(&set(&[63, 0]), &set(&[0])), None); // the first frame didn't
        assert_eq!(b.expired(&set(&[]), &set(&[])), None);
        let b = buffer(4000, 256); // 4000 % 256 = 160; 4095 is slot 255 and 0 slot 0
        assert_eq!(b.expired(&set(&[255, 0, 1]), &set(&[255])), Some(2));
        assert_eq!(b.expired(&set(&[200]), &set(&[200])), Some(4041));
    }

    #[test]
    fn headers() {
        let mut f = [0u8; 32];
        f[0] = 0x88;
        f[24] = 5;
        f[30] = 6;
        assert_eq!(read_mpdu(&f, 0x8112_3456, 0, 0, 0).map(|m| (m.tid, m.baid, m.sn, m.nssn, m.old_sn)), Some((5, 1, 0x123, 0x456, true)));
        assert_eq!(read_mpdu(&f[..25], 0, 0, 0, 0), None);
        f[1] = 3;
        assert_eq!(read_mpdu(&f, 0, 0, 0, 0).map(|m| m.tid), Some(6));
        f[0] = 0x84;
        assert!(read_mpdu(&f[..10], 0, 0, 0, 0).is_some_and(|m| m.block_ack_request));
        for other in [0x08, 0xc8, 0x94, 0x80] {
            f[0] = other;
            assert_eq!(read_mpdu(&f, 0, 0, 0, 0), None);
        }
    }
}
