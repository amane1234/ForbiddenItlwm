//! BTLEAdvFixup's readers for HCI traffic between bluetoothd and the Bluetooth controller: the Rust form of
//! translateIrkCommand() and irkCompletionStatus() (BTLEAdvIrk.hpp) and extractAdvRpas() (BTLEAdvSwIrk.hpp), step for
//! step. HCI commands are opcode (little-endian), a length byte and the parameters; events are code, length, then the
//! parameters.

use crate::ffi::{bytes, bytes_mut};

const OP_VENDOR_LE_META: u16 = 0xfce9;
const OP_RESOLVING_ADD: u16 = 0x2027;
const OP_RESOLVING_REMOVE: u16 = 0x2028;
const OP_RESOLVING_CLEAR: u16 = 0x2029;
const OP_PRIVACY_MODE: u16 = 0x204e;
const EVT_COMMAND_COMPLETE: u8 = 0x0e;
const SUB_ADD: u8 = 0x02;
const SUB_REMOVE: u8 = 0x03;
const SUB_CLEAR: u8 = 0x04;
const PRIVACY_MODE_DEVICE: u8 = 0x01;

const KIND_NONE: u8 = 0;
const KIND_ADD: u8 = 1;
const KIND_REMOVE: u8 = 2;
const KIND_CLEAR: u8 = 3;
const KIND_UNKNOWN: u8 = 4;
const KIND_SKIP: u8 = 5;

/// IrkTranslation (BTLEAdvIrk.hpp); the header checks that the layout is the same
#[repr(C)]
pub struct IrkTranslation {
    kind: u8,
    command: [u8; 3 + 39],
    length: usize,
    privacy_command: [u8; 3 + 8],
    privacy_length: usize,
}

fn opcode(cmd: &[u8]) -> u16 {
    if cmd.len() >= 2 {
        u16::from(cmd[0]) | (u16::from(cmd[1]) << 8)
    } else {
        0
    }
}

fn translate_irk_command(cmd: &[u8]) -> IrkTranslation {
    let mut t = IrkTranslation { kind: KIND_NONE, command: [0; 42], length: 0, privacy_command: [0; 11], privacy_length: 0 };
    if cmd.len() < 3 || opcode(cmd) != OP_VENDOR_LE_META {
        return t;
    }
    let plen = usize::from(cmd[2]);
    t.kind = KIND_UNKNOWN;
    if plen < 1 || cmd.len() < 3 + plen {
        return t;
    }
    let p = &cmd[3..];
    match p[0] {
        SUB_ADD => {
            if plen != 24 {
                return t;
            }
            // an all-zero peer IRK resolves no address: answered with success, nothing sent
            if p[1..17].iter().all(|&b| b == 0) {
                t.kind = KIND_SKIP;
                return t;
            }
            t.command[..3].copy_from_slice(&[OP_RESOLVING_ADD as u8, (OP_RESOLVING_ADD >> 8) as u8, 39]);
            t.command[3] = u8::from(p[17] != 0);
            t.command[4..10].copy_from_slice(&p[18..24]);
            t.command[10..26].copy_from_slice(&p[1..17]);
            // the local IRK (26..42) stays zero
            t.length = 3 + 39;
            t.privacy_command[..3].copy_from_slice(&[OP_PRIVACY_MODE as u8, (OP_PRIVACY_MODE >> 8) as u8, 8]);
            t.privacy_command[3] = t.command[3];
            let address: [u8; 6] = [p[18], p[19], p[20], p[21], p[22], p[23]];
            t.privacy_command[4..10].copy_from_slice(&address);
            t.privacy_command[10] = PRIVACY_MODE_DEVICE;
            t.privacy_length = 3 + 8;
            t.kind = KIND_ADD;
        }
        SUB_REMOVE => {
            if plen != 8 {
                return t;
            }
            t.command[..3].copy_from_slice(&[OP_RESOLVING_REMOVE as u8, (OP_RESOLVING_REMOVE >> 8) as u8, 7]);
            t.command[3] = u8::from(p[1] != 0);
            t.command[4..10].copy_from_slice(&p[2..8]);
            t.length = 3 + 7;
            t.kind = KIND_REMOVE;
        }
        SUB_CLEAR => {
            if plen != 1 {
                return t;
            }
            t.command[..3].copy_from_slice(&[OP_RESOLVING_CLEAR as u8, (OP_RESOLVING_CLEAR >> 8) as u8, 0]);
            t.length = 3;
            t.kind = KIND_CLEAR;
        }
        _ => {}
    }
    t
}

/// translateIrkCommand(): `out` is always written (all zero when the command is none of ours)
#[no_mangle]
pub unsafe extern "C" fn itl_btle_translate_irk_command(cmd: *const u8, len: usize, out: *mut IrkTranslation) {
    if out.is_null() {
        return;
    }
    // SAFETY: the caller passes `len` readable bytes at `cmd` and a writable struct at `out`
    unsafe { out.write(translate_irk_command(bytes(cmd, len))) };
}

/// irkCompletionStatus(): the status of a Command Complete for `op`, or -1
#[no_mangle]
pub unsafe extern "C" fn itl_btle_irk_completion_status(event: *const u8, length: usize, op: u16) -> i32 {
    // SAFETY: the caller passes `length` readable bytes at `event`
    let e = unsafe { bytes(event, length) };
    if e.len() < 6 || e[0] != EVT_COMMAND_COMPLETE || e[1] < 4 {
        return -1;
    }
    if u16::from(e[3]) | (u16::from(e[4]) << 8) == op {
        i32::from(e[5])
    } else {
        -1
    }
}

const EVT_LE_META: u8 = 0x3e;
const SUB_ADV_REPORT: u8 = 0x02;
const SUB_EXT_ADV_REPORT: u8 = 0x0d;

fn is_rpa(addr: &[u8]) -> bool {
    addr[5] & 0xc0 == 0x40
}

/// the connectable random resolvable private addresses of an LE (Extended) Advertising Report, at most `rpas.len()`
fn extract_adv_rpas(event: &[u8], rpas: &mut [[u8; 6]]) -> usize {
    let size = event.len();
    if rpas.is_empty() || size < 4 || event[0] != EVT_LE_META {
        return 0;
    }
    let num_reports = event[3];
    if num_reports == 0 {
        return 0;
    }
    let mut found = 0;
    let mut off = 4;
    if event[2] == SUB_EXT_ADV_REPORT {
        for _ in 0..num_reports {
            if found >= rpas.len() || off + 9 > size {
                break;
            }
            let event_type = u16::from(event[off]) | (u16::from(event[off + 1]) << 8);
            let addr = &event[off + 3..off + 9];
            if event_type & 1 != 0 && event[off + 2] == 0x01 && is_rpa(addr) {
                rpas[found].copy_from_slice(addr);
                found += 1;
            }
            if off + 24 > size {
                break;
            }
            let data_len = usize::from(event[off + 23]);
            if off + 24 + data_len > size {
                break;
            }
            off += 24 + data_len;
        }
    } else if event[2] == SUB_ADV_REPORT {
        for _ in 0..num_reports {
            if found >= rpas.len() || off + 8 > size {
                break;
            }
            let addr = &event[off + 2..off + 8];
            if event[off] <= 1 && event[off + 1] == 0x01 && is_rpa(addr) {
                rpas[found].copy_from_slice(addr);
                found += 1;
            }
            if off + 9 > size {
                break;
            }
            let data_len = usize::from(event[off + 8]);
            if off + 9 + data_len + 1 > size {
                break;
            }
            off += 9 + data_len + 1;
        }
    }
    found
}

/// extractAdvRpas(): `rpas` has room for `max_rpas` 6-byte addresses; returns how many were written
#[no_mangle]
pub unsafe extern "C" fn itl_btle_extract_adv_rpas(event: *const u8, size: usize, rpas: *mut u8, max_rpas: usize) -> usize {
    if event.is_null() || rpas.is_null() || max_rpas == 0 {
        return 0;
    }
    let Some(total) = max_rpas.checked_mul(6) else { return 0 };
    // SAFETY: the caller passes `size` readable bytes at `event` and room for `max_rpas` addresses at `rpas`
    let (event, out) = unsafe { (bytes(event, size), bytes_mut(rpas, total)) };
    // SAFETY: `out` is `max_rpas` * 6 bytes, and [u8; 6] has the alignment of u8
    let out = unsafe { core::slice::from_raw_parts_mut(out.as_mut_ptr().cast::<[u8; 6]>(), max_rpas) };
    extract_adv_rpas(event, out)
}
