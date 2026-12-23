//! net80211's own Block Ack receive window, for the cards that leave reordering to it: ieee80211_input_ba(),
//! ieee80211_input_ba_seq(), ieee80211_input_ba_flush(), ieee80211_input_ba_gap_skip() and ieee80211_ba_move_window() in
//! ieee80211_input.c.
//!
//! The window is struct ieee80211_rx_ba, the buffer its 64 slots. Rust moves the window and takes the frames out of their
//! slots; an mbuf is a pointer that is only compared with null and handed on. C gives the frames to net80211 one by one:
//! it calls itl_rx_ba_next() until it returns false. A frame is out of its slot before C gets it, and the slots are passed
//! again with every call, so an agreement that ends in between is no problem.
//!
//! The sequence number of a stored frame isn't read from its header again: the head slot is that of WinStartB and both
//! move together, so the frame there has the number WinStartB.

use crate::ffi::Out;
use crate::reorder::seq_lt;
use core::ffi::c_void;
use core::ptr::null_mut;

/// IEEE80211_BA_MAX_WINSZ
pub const SLOTS: usize = 64;
const MAX_WINMISS: i32 = 8;
const RXI_AMPDU_DONE: u32 = 2;

/// itl_rx_ba_check() results: drop the frame, it is before the window
pub const CHECK_BELOW: u32 = 0;
/// drop it, there is no buffer
pub const CHECK_NO_BUFFER: u32 = 1;
/// drop it, it is far after the window
pub const CHECK_MISSED: u32 = 2;
/// store it after `work` is done: so many frames were far after the window that it moves there
pub const CHECK_JUMP: u32 = 3;
/// store it after `work` is done: the window moves on for it
pub const CHECK_SLIDE: u32 = 4;
/// store it
pub const CHECK_INSIDE: u32 = 5;

/// struct itl_rx_ba, struct ieee80211_rx_ba
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RxBa {
    ni: *mut c_void,
    buf: *mut c_void,
    to: *mut c_void,
    timeout_val: i32,
    state: i32,
    params: u16,
    winstart: u16,
    winend: u16,
    winsize: u16,
    head: u16,
    gap_to: *mut c_void,
    gapwait: i32,
    winmiss: i32,
    missedsn: u16,
    token: u8,
}

/// struct itl_rxinfo, struct ieee80211_rxinfo
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxInfo {
    flags: u32,
    tstamp: u32,
    rssi: i32,
    chan: u8,
}

/// struct itl_rx_ba_slot, struct ieee80211_ba_buf
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Slot {
    m: *mut c_void,
    rxi: RxInfo,
}

// Work::phase
const SEQ: u8 = 0;
const MOVE: u8 = 1;
const FLUSH: u8 = 2;
const DONE: u8 = 3;

/// struct itl_rx_ba_work: a move of the window that hands out frames
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Work {
    /// slots that were empty when the window moved over them
    pub lost: u32,
    /// how many slots are left to go over
    steps: u16,
    /// the sequence number to move to
    to: u16,
    phase: u8,
    /// frames were flushed: the gap timer must be stopped, and started again if there are more
    pub flushed: bool,
}

impl Work {
    fn new(phase: u8, steps: u16, to: u16) -> Work {
        Work { lost: 0, steps, to, phase, flushed: false }
    }
}

impl RxBa {
    fn head(&self) -> usize {
        usize::from(self.head) % SLOTS
    }

    fn advance_head(&mut self) {
        self.head = ((self.head() + 1) % SLOTS) as u16;
    }

    fn advance(&mut self) {
        self.advance_head();
        self.winstart = self.winstart.wrapping_add(1) & 0xfff;
    }

    fn set_end(&mut self) {
        self.winend = self.winstart.wrapping_add(self.winsize).wrapping_sub(1) & 0xfff;
    }

    /// Takes the frame out of the head slot
    fn take(&mut self, slots: &mut [Slot; SLOTS]) -> Option<Slot> {
        let slot = &mut slots[self.head()];
        if slot.m.is_null() {
            return None;
        }
        let frame = *slot;
        slot.m = null_mut();
        self.gapwait = self.gapwait.wrapping_sub(1);
        Some(frame)
    }

    /// ieee80211_ba_move_window(): over the whole window at most
    fn move_to(&self, ssn: u16) -> Work {
        let count = ssn.wrapping_sub(self.winstart) & 0xfff;
        Work::new(MOVE, count.min(self.winsize), ssn)
    }

    fn check(&mut self, has_buffer: bool, sn: u16) -> (u32, Work) {
        let nothing = Work::new(DONE, 0, 0);
        if seq_lt(sn, self.winstart) {
            return (CHECK_BELOW, nothing);
        }
        if !has_buffer {
            return (CHECK_NO_BUFFER, nothing);
        }
        if !seq_lt(self.winend, sn) {
            return (CHECK_INSIDE, nothing);
        }
        let count = sn.wrapping_sub(self.winend) & 0xfff;
        if count <= self.winsize {
            return (CHECK_SLIDE, Work::new(SEQ, self.winsize, self.winstart.wrapping_add(count) & 0xfff));
        }
        // Are we consistently behind the window? Then let it move.
        if self.winmiss < MAX_WINMISS {
            if self.missedsn == sn.wrapping_sub(1) & 0xfff {
                self.winmiss += 1;
            } else {
                self.winmiss = 0;
            }
            self.missedsn = sn;
            return (CHECK_MISSED, nothing);
        }
        self.winmiss = 0;
        self.missedsn = 0;
        (CHECK_JUMP, self.move_to(sn))
    }

    fn next(&mut self, slots: &mut [Slot; SLOTS], work: &mut Work) -> Option<Slot> {
        loop {
            match work.phase {
                // forward the frames before `to`; empty slots after that are passed over too
                SEQ => {
                    let used = !slots[self.head()].m.is_null();
                    if work.steps == 0 || (used && !seq_lt(self.winstart, work.to)) {
                        self.set_end();
                        work.phase = FLUSH;
                        continue;
                    }
                    work.steps -= 1;
                    let frame = self.take(slots);
                    self.advance();
                    if frame.is_some() {
                        return frame;
                    }
                    work.lost += 1;
                }
                MOVE => {
                    if work.steps == 0 {
                        self.winstart = work.to;
                        self.set_end();
                        work.phase = FLUSH;
                        continue;
                    }
                    work.steps -= 1;
                    let frame = self.take(slots);
                    self.advance_head();
                    if frame.is_some() {
                        return frame;
                    }
                    work.lost += 1;
                }
                // the frames that follow without a gap
                FLUSH => {
                    let frame = self.take(slots);
                    if frame.is_some() {
                        self.advance();
                        work.flushed = true;
                        return frame;
                    }
                    if work.flushed {
                        self.set_end();
                    }
                    work.phase = DONE;
                }
                _ => return None,
            }
        }
    }
}

/// The window of a new agreement; a size of 0 or more than 64 becomes 64
#[no_mangle]
pub extern "C" fn itl_rx_ba_init(ba: Option<&mut RxBa>, winsize: u16, ssn: u16) {
    let Some(ba) = ba else { return };
    ba.gapwait = 0;
    ba.winsize = if winsize == 0 || usize::from(winsize) > SLOTS { SLOTS as u16 } else { winsize };
    ba.winstart = ssn;
    ba.set_end();
    ba.head = 0;
}

/// Where the frame `sn` is in the window. `work` is written unless a pointer is null; it is empty except for CHECK_JUMP
/// and CHECK_SLIDE.
#[no_mangle]
pub extern "C" fn itl_rx_ba_check(ba: Option<&mut RxBa>, has_buffer: bool, sn: u16, work: Option<Out<Work>>) -> u32 {
    let (Some(ba), Some(work)) = (ba, work) else { return CHECK_NO_BUFFER };
    let (result, w) = ba.check(has_buffer, sn);
    work.write(w);
    result
}

/// Stores a frame that itl_rx_ba_check() let in. False: its slot is used, it is a duplicate. `gap`: it is the first one
/// that waits for a missing frame, start the gap timer.
#[no_mangle]
pub extern "C" fn itl_rx_ba_store(
    ba: Option<&mut RxBa>,
    slots: Option<&mut [Slot; SLOTS]>,
    sn: u16,
    m: *mut c_void,
    rxi: Option<&RxInfo>,
    gap: Option<Out<bool>>,
) -> bool {
    let (Some(ba), Some(slots), Some(rxi), Some(gap)) = (ba, slots, rxi, gap) else { return false };
    ba.winmiss = 0;
    ba.missedsn = 0;
    let offset = usize::from(sn.wrapping_sub(ba.winstart) & 0xfff);
    let slot = &mut slots[(ba.head() + offset) % SLOTS];
    if !slot.m.is_null() {
        return false;
    }
    *slot = Slot { m, rxi: RxInfo { flags: rxi.flags | RXI_AMPDU_DONE, ..*rxi } };
    ba.gapwait = ba.gapwait.wrapping_add(1);
    gap.write(slots[ba.head()].m.is_null() && ba.gapwait == 1);
    true
}

/// ieee80211_ba_move_window(): to `ssn`, for a BlockAckReq
#[no_mangle]
pub extern "C" fn itl_rx_ba_move(ba: Option<&RxBa>, ssn: u16, work: Option<Out<Work>>) {
    if let (Some(ba), Some(work)) = (ba, work) {
        work.write(ba.move_to(ssn));
    }
}

/// ieee80211_input_ba_flush(): the frames at the start of the window
#[no_mangle]
pub extern "C" fn itl_rx_ba_flush(work: Option<Out<Work>>) {
    if let Some(work) = work {
        work.write(Work::new(FLUSH, 0, 0));
    }
}

/// The next frame to give to net80211, or false when `work` is done (or the buffer is gone, then `work.flushed` is false)
#[no_mangle]
pub extern "C" fn itl_rx_ba_next(
    ba: Option<&mut RxBa>,
    slots: Option<&mut [Slot; SLOTS]>,
    work: Option<&mut Work>,
    frame: Option<Out<Slot>>,
) -> bool {
    let Some(work) = work else { return false };
    let (Some(ba), Some(slots), Some(frame)) = (ba, slots, frame) else {
        work.phase = DONE;
        work.flushed = false;
        return false;
    };
    match ba.next(slots, work) {
        Some(f) => {
            frame.write(f);
            true
        }
        None => false,
    }
}

/// ieee80211_input_ba_gap_skip(): moves the window to the first stored frame; how many slots that were
#[no_mangle]
pub extern "C" fn itl_rx_ba_skip_gap(ba: Option<&mut RxBa>, slots: Option<&[Slot; SLOTS]>) -> i32 {
    let (Some(ba), Some(slots)) = (ba, slots) else { return 0 };
    let mut skipped = 0;
    while skipped < ba.winsize && slots[ba.head()].m.is_null() {
        ba.advance();
        skipped += 1;
    }
    if skipped > 0 {
        ba.set_end();
    }
    i32::from(skipped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::MaybeUninit;

    struct Window(RxBa, [Slot; SLOTS]);

    impl Window {
        fn new(winsize: u16, ssn: u16) -> Window {
            let mut ba = RxBa {
                ni: null_mut(),
                buf: null_mut(),
                to: null_mut(),
                timeout_val: 0,
                state: 0,
                params: 0,
                winstart: 0,
                winend: 0,
                winsize: 0,
                head: 7,
                gap_to: null_mut(),
                gapwait: 7,
                winmiss: 0,
                missedsn: 0,
                token: 0,
            };
            itl_rx_ba_init(Some(&mut ba), winsize, ssn);
            Window(ba, [Slot { m: null_mut(), rxi: RxInfo { flags: 0, tstamp: 0, rssi: 0, chan: 0 } }; SLOTS])
        }

        fn run(&mut self, mut work: Work) -> (Vec<usize>, Work) {
            let mut out = vec![];
            while let Some(f) = self.0.next(&mut self.1, &mut work) {
                assert_eq!(f.rxi.flags, RXI_AMPDU_DONE);
                out.push(f.m as usize - 1);
            }
            (out, work)
        }

        /// the "mbuf" is the sequence number + 1
        fn input(&mut self, sn: u16) -> (u32, Vec<usize>) {
            let (result, work) = self.0.check(true, sn);
            let mut out = self.run(work).0;
            if result >= CHECK_JUMP {
                let rxi = RxInfo { flags: 0, tstamp: 0, rssi: 0, chan: 0 };
                let m = (usize::from(sn) + 1) as *mut c_void;
                itl_rx_ba_store(Some(&mut self.0), Some(&mut self.1), sn, m, Some(&rxi), Some(&mut MaybeUninit::uninit()));
                out.extend(self.run(Work::new(FLUSH, 0, 0)).0);
            }
            (result, out)
        }
    }

    #[test]
    fn a_hole_is_filled() {
        let mut w = Window::new(0, 4095);
        assert_eq!(w.0.winsize, 64);
        assert_eq!(w.input(1), (CHECK_INSIDE, vec![]));
        assert_eq!(w.input(0), (CHECK_INSIDE, vec![]));
        assert_eq!(w.input(4095), (CHECK_INSIDE, vec![4095, 0, 1]));
        assert_eq!((w.0.winstart, w.0.winend, w.0.gapwait), (2, 65, 0));
        assert_eq!(w.input(1), (CHECK_BELOW, vec![]));
    }

    #[test]
    fn slide_and_jump() {
        let mut w = Window::new(8, 0);
        assert_eq!(w.input(1), (CHECK_INSIDE, vec![]));
        assert_eq!(w.input(3), (CHECK_INSIDE, vec![]));
        // the empty slot 2 is passed over although 9 only needs the window to start at 2
        assert_eq!(w.input(9), (CHECK_SLIDE, vec![1, 3]));
        assert_eq!((w.0.winstart, w.0.gapwait), (4, 1));
        for sn in 1000..1009 {
            assert_eq!(w.input(sn).0, CHECK_MISSED);
        }
        assert_eq!(w.input(1009), (CHECK_JUMP, vec![9, 1009]));
        assert_eq!((w.0.winstart, w.0.winend, w.0.gapwait), (1010, 1017, 0));
    }

    #[test]
    fn gap_and_move() {
        let mut w = Window::new(16, 10);
        w.input(13);
        assert_eq!(itl_rx_ba_skip_gap(Some(&mut w.0), Some(&w.1)), 3);
        let (out, work) = w.run(Work::new(FLUSH, 0, 0));
        assert!(out == [13] && work.flushed);
        w.input(16);
        let (out, work) = w.run(w.0.move_to(2000));
        assert_eq!((out, work.lost, w.0.winstart), (vec![16], 15, 2000));
    }

    #[test]
    fn the_buffer_is_gone() {
        let mut w = Window::new(16, 10);
        let mut work = Work { flushed: true, ..w.0.move_to(12) };
        assert!(!itl_rx_ba_next(Some(&mut w.0), None, Some(&mut work), Some(&mut MaybeUninit::uninit())));
        assert!(!work.flushed);
        assert_eq!(itl_rx_ba_skip_gap(Some(&mut w.0), None), 0);
    }
}
