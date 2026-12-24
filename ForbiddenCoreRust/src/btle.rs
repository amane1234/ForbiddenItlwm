//! BTLEAdvFixup's readers for HCI traffic between bluetoothd and the Bluetooth controller: the Rust form of
//! translateIrkCommand() and irkCompletionStatus() (BTLEAdvIrk.hpp) and extractAdvRpas() (BTLEAdvSwIrk.hpp), step for
//! step. HCI commands are opcode (little-endian), a length byte and the parameters; events are code, length, then the
//! parameters.

use crate::ffi::{Bytes, Out, Slice};
use core::cell::Cell;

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

fn translate_irk_command(cmd: &[u8]) -> IrkTranslation {
    let mut t = IrkTranslation { kind: KIND_NONE, command: [0; 42], length: 0, privacy_command: [0; 11], privacy_length: 0 };
    let Some((&[low, high, plen], p)) = cmd.split_first_chunk() else { return t };
    if u16::from_le_bytes([low, high]) != OP_VENDOR_LE_META {
        return t;
    }
    t.kind = KIND_UNKNOWN;
    let Some((&sub, p)) = p.get(..usize::from(plen)).and_then(|p| p.split_first()) else { return t };
    match sub {
        SUB_ADD => {
            // the peer's IRK, the type of its address, the address
            let Ok(p) = <&[u8; 23]>::try_from(p) else { return t };
            // an all-zero peer IRK resolves no address: answered with success, nothing sent
            if p[..16].iter().all(|&b| b == 0) {
                t.kind = KIND_SKIP;
                return t;
            }
            t.command[..3].copy_from_slice(&[OP_RESOLVING_ADD as u8, (OP_RESOLVING_ADD >> 8) as u8, 39]);
            t.command[3] = u8::from(p[16] != 0);
            t.command[4..10].copy_from_slice(&p[17..23]);
            t.command[10..26].copy_from_slice(&p[..16]);
            // the local IRK (26..42) stays zero
            t.length = 3 + 39;
            t.privacy_command[..3].copy_from_slice(&[OP_PRIVACY_MODE as u8, (OP_PRIVACY_MODE >> 8) as u8, 8]);
            t.privacy_command[3] = t.command[3];
            t.privacy_command[4..10].copy_from_slice(&p[17..23]);
            t.privacy_command[10] = PRIVACY_MODE_DEVICE;
            t.privacy_length = 3 + 8;
            t.kind = KIND_ADD;
        }
        SUB_REMOVE => {
            let Ok(p) = <&[u8; 7]>::try_from(p) else { return t };
            t.command[..3].copy_from_slice(&[OP_RESOLVING_REMOVE as u8, (OP_RESOLVING_REMOVE >> 8) as u8, 7]);
            t.command[3] = u8::from(p[0] != 0);
            t.command[4..10].copy_from_slice(&p[1..7]);
            t.length = 3 + 7;
            t.kind = KIND_REMOVE;
        }
        SUB_CLEAR => {
            if !p.is_empty() {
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
pub extern "C" fn itl_btle_translate_irk_command(cmd: Bytes, out: Option<Out<IrkTranslation>>) {
    let Some(out) = out else { return };
    let cmd = cmd.or_empty();
    out.write(translate_irk_command(cmd));
}

/// irkCompletionStatus(): the status of a Command Complete for `op`, or -1
#[no_mangle]
pub extern "C" fn itl_btle_irk_completion_status(event: Bytes, op: u16) -> i32 {
    match *event.or_empty() {
        [EVT_COMMAND_COMPLETE, length, _, low, high, status, ..]
            if length >= 4 && u16::from_le_bytes([low, high]) == op =>
        {
            i32::from(status)
        }
        _ => -1,
    }
}

const EVT_LE_META: u8 = 0x3e;
const SUB_ADV_REPORT: u8 = 0x02;
const SUB_EXT_ADV_REPORT: u8 = 0x0d;

fn is_rpa(addr: &[u8; 6]) -> bool {
    addr[5] & 0xc0 == 0x40
}

/// the connectable random resolvable private addresses of an LE (Extended) Advertising Report, at most `rpas.len()`
fn extract_adv_rpas(event: &[u8], rpas: &[Cell<[u8; 6]>]) -> usize {
    let Some((&[EVT_LE_META, _, sub, num_reports], mut rest)) = event.split_first_chunk() else { return 0 };
    let mut found = 0;
    for _ in 0..num_reports {
        let Some(slot) = rpas.get(found) else { break };
        // the address if the report is of a connectable device with a random one, where the length of the data is, and
        // how many bytes follow the data
        let (address, length_at, after) = match sub {
            SUB_EXT_ADV_REPORT => {
                let Some(&[event_type, _, address_type, ref address @ ..]) = rest.first_chunk::<9>() else { break };
                (Some(address).filter(|_| event_type & 1 != 0 && address_type == 0x01), 23, 0)
            }
            SUB_ADV_REPORT => {
                let Some(&[event_type, address_type, ref address @ ..]) = rest.first_chunk::<8>() else { break };
                (Some(address).filter(|_| event_type <= 1 && address_type == 0x01), 8, 1)
            }
            _ => break,
        };
        if let Some(address) = address.filter(|a| is_rpa(a)) {
            slot.set(*address);
            found += 1;
        }
        let Some(&data_len) = rest.get(length_at) else { break };
        let Some(next) = rest.get(length_at + 1 + usize::from(data_len) + after..) else { break };
        rest = next;
    }
    found
}

/// extractAdvRpas(): `rpas` has room for `max_rpas` 6-byte addresses; returns how many were written
#[no_mangle]
pub extern "C" fn itl_btle_extract_adv_rpas(event: Bytes, rpas: Slice<Cell<[u8; 6]>>) -> usize {
    rpas.get().map_or(0, |rpas| extract_adv_rpas(event.or_empty(), rpas))
}
