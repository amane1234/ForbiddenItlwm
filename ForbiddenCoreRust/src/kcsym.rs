//! BTLEAdvFixup's lookup of one symbol of one kext in the Boot kernel collection (BTLEAdvKcSymbol.hpp), step for step:
//! Mach-O load commands read from memory that is not ours, so every address and size is checked before it is read.
//! The memory comes from a callback (the kernel's own KC in the kext, a mapped KC file in the tests).

use crate::ffi::{Bytes, Out};
use core::ffi::c_void;

/// struct itl_btle_kc_reader: where the memory comes from.
///
/// Invariant: `read` may be called with `ctx`, any address and any length, and returns that many bytes, readable for 'a,
/// or null. Safe code can't make one: the fields are private, and C code that passes one promises this.
#[repr(C)]
pub struct KcReader<'a> {
    read: Option<extern "C" fn(ctx: *mut c_void, addr: u64, len: u64) -> Bytes<'a>>,
    ctx: *mut c_void,
}

const FOUND: u32 = 1;
const NO_HEADER: u32 = 2;
const NO_ENTRY: u32 = 3;
const BAD_ENTRY: u32 = 4;
const NO_SYMTAB: u32 = 5;
const BAD_SYMTAB: u32 = 6;
const NO_SYMBOL: u32 = 7;
const BAD_SYMBOL: u32 = 8;

const MAGIC64: u32 = 0xfeedfacf;
const FILESET: u32 = 0xc;
const KEXT_BUNDLE: u32 = 0xb;
const SEGMENT64: u32 = 0x19;
const SYMTAB: u32 = 0x2;
const FILESET_ENTRY: u32 = 0x8000_0035;
const MAX_COMMAND_BYTES: u32 = 1 << 20;
const MAX_SYMBOLS: u32 = 4 << 20;

fn le32_at(p: &[u8], at: usize) -> Option<u32> {
    p.get(at..)?.first_chunk().map(|b| u32::from_le_bytes(*b))
}
fn le64_at(p: &[u8], at: usize) -> Option<u64> {
    p.get(at..)?.first_chunk().map(|b| u64::from_le_bytes(*b))
}

impl<'a> KcReader<'a> {
    /// `len` bytes at `addr`, or None
    fn get(&self, addr: u64, len: u64) -> Option<&'a [u8]> {
        let bytes = self.read?(self.ctx, addr, len).get()?;
        (u64::try_from(bytes.len()) == Ok(len)).then_some(bytes)
    }
}

/// a Mach-O's load commands (the bytes after its 32-byte header), checked once by `commands()`
struct Commands<'a> {
    p: &'a [u8],
    n: u32,
}

/// walks the commands, calling f(cmd, bytes of the command) for each until it returns false; false if one is malformed
fn each_command<'a>(c: &Commands<'a>, mut f: impl FnMut(u32, &'a [u8]) -> bool) -> bool {
    let mut rest = c.p;
    for _ in 0..c.n {
        let (Some(cmd), Some(cmdsize)) = (le32_at(rest, 0), le32_at(rest, 4)) else { return false };
        let Some((command, after)) = rest.split_at_checked(cmdsize as usize) else { return false };
        if command.len() < 8 {
            return false;
        }
        if !f(cmd, command) {
            return true;
        }
        rest = after;
    }
    true
}

/// the load commands of the Mach-O at `addr` with the given file type, all well formed
fn commands<'a>(r: &KcReader<'a>, addr: u64, filetype: u32) -> Option<Commands<'a>> {
    let h = r.get(addr, 32)?;
    if le32_at(h, 0)? != MAGIC64 || le32_at(h, 12)? != filetype {
        return None;
    }
    let n = le32_at(h, 16)?;
    let size = le32_at(h, 20)?;
    if size > MAX_COMMAND_BYTES || n > size / 8 {
        return None;
    }
    let c = Commands { p: r.get(addr, 32 + u64::from(size))?.get(32..)?, n };
    each_command(&c, |_, _| true).then_some(c)
}

/// the segment command `p` is __LINKEDIT's
fn is_linkedit(p: &[u8]) -> bool {
    p.get(8..19) == Some(b"__LINKEDIT\0")
}

/// `p` has `name` and its NUL at `at`
fn has_name(p: &[u8], at: u32, name: &[u8]) -> bool {
    p.get(at as usize..).and_then(|p| p.strip_prefix(name)).is_some_and(|after| after.first() == Some(&0))
}

/// [start, start + len) inside one segment of `c` (not __LINKEDIT when `code`, and then executable)?
fn in_segment(c: &Commands, start: u64, len: u64, code: bool) -> bool {
    if start.wrapping_add(len) < start {
        return false;
    }
    let mut inside = false;
    each_command(c, |cmd, p| {
        if cmd != SEGMENT64 || p.len() < 72 {
            return true;
        }
        let (Some(vm), Some(size), Some(protection)) = (le64_at(p, 24), le64_at(p, 32), le32_at(p, 60)) else { return true };
        if code && (protection & 4 == 0 || is_linkedit(p)) {
            return true;
        }
        if vm.wrapping_add(size) >= vm && start >= vm && start.wrapping_add(len) <= vm.wrapping_add(size) {
            inside = true;
            return false;
        }
        true
    });
    inside
}

fn find_symbol(r: &KcReader, kc_header: u64, entry_id: &[u8], symbol: &[u8]) -> Result<u64, u32> {
    let kc = commands(r, kc_header, FILESET).ok_or(NO_HEADER)?;
    let mut entry: u64 = 0;
    each_command(&kc, |cmd, c| {
        if cmd != FILESET_ENTRY || c.len() < 32 {
            return true;
        }
        let (Some(address), Some(id_off)) = (le64_at(c, 8), le32_at(c, 24)) else { return true };
        // the id and its NUL must be inside the command
        if id_off >= 32 && has_name(c, id_off, entry_id) {
            entry = address;
            return false;
        }
        true
    });
    if entry == 0 {
        return Err(NO_ENTRY);
    }
    if !in_segment(&kc, entry, 32, false) {
        return Err(BAD_ENTRY);
    }
    // the kext's header is read only once its first 32 bytes are known to be inside the KC; its commands only once
    // they are too
    let kh = r.get(entry, 32).ok_or(BAD_ENTRY)?;
    let size = le32_at(kh, 20).ok_or(BAD_ENTRY)?;
    if le32_at(kh, 0) != Some(MAGIC64)
        || le32_at(kh, 12) != Some(KEXT_BUNDLE)
        || !in_segment(&kc, entry, 32 + u64::from(size), false)
    {
        return Err(BAD_ENTRY);
    }
    let kext = commands(r, entry, KEXT_BUNDLE).ok_or(BAD_ENTRY)?;
    // the first of each: (address, size, file offset) and (symoff, nsyms, stroff, strsize)
    let (mut linkedit, mut symtab) = (None, None);
    each_command(&kext, |cmd, c| {
        if cmd == SEGMENT64 && c.len() >= 72 && linkedit.is_none() && is_linkedit(c) {
            linkedit = le64_at(c, 24).zip(le64_at(c, 32)).zip(le64_at(c, 40));
        } else if cmd == SYMTAB && symtab.is_none() {
            symtab = le32_at(c, 8).zip(le32_at(c, 12)).zip(le32_at(c, 16).zip(le32_at(c, 20)));
        }
        true
    });
    let (Some(((le_vm, le_size), le_file)), Some(((symoff, nsyms), (stroff, strsize)))) = (linkedit, symtab) else {
        return Err(NO_SYMTAB);
    };
    if nsyms == 0 || strsize == 0 {
        return Err(NO_SYMTAB);
    }
    // offsets are file offsets of the whole KC; __LINKEDIT's fileoff maps them to its addresses
    let sym_bytes = u64::from(nsyms) * 16;
    let (symoff64, stroff64) = (u64::from(symoff), u64::from(stroff));
    if nsyms > MAX_SYMBOLS
        || symoff64 < le_file
        || stroff64 < le_file
        || symoff64 - le_file > le_size
        || sym_bytes > le_size - (symoff64 - le_file)
        || stroff64 - le_file > le_size
        || u64::from(strsize) > le_size - (stroff64 - le_file)
    {
        return Err(BAD_SYMTAB);
    }
    let sym_addr = le_vm.wrapping_add(symoff64 - le_file);
    let str_addr = le_vm.wrapping_add(stroff64 - le_file);
    if !in_segment(&kc, sym_addr, sym_bytes, false) || !in_segment(&kc, str_addr, u64::from(strsize), false) {
        return Err(BAD_SYMTAB);
    }
    let syms = r.get(sym_addr, sym_bytes).ok_or(BAD_SYMTAB)?;
    let strs = r.get(str_addr, u64::from(strsize)).ok_or(BAD_SYMTAB)?;
    for s in syms.chunks_exact(16) {
        let (Some(strx), Some(&ty), Some(v)) = (le32_at(s, 0), s.get(4), le64_at(s, 8)) else { continue };
        if ty & 0xe0 != 0 || ty & 0x0e != 0x0e {
            continue; // debugging entries; only symbols defined in a section
        }
        if !has_name(strs, strx, symbol) {
            continue;
        }
        if !in_segment(&kext, v, 1, true) {
            return Err(BAD_SYMBOL);
        }
        return Ok(v);
    }
    Err(NO_SYMBOL)
}

/// kcFindSymbol(): looks up `symbol` in the fileset entry `entry_id` of the MH_FILESET KC whose header is at
/// `kc_header`. Stores its value in `*value` (0 unless found) and returns KcFound, or why it couldn't (the KcLookup
/// values, KcFound = 1).
#[no_mangle]
pub extern "C" fn itl_btle_kc_find_symbol(
    reader: KcReader,
    kc_header: u64,
    entry_id: Bytes,
    symbol: Bytes,
    value: Option<Out<u64>>,
) -> u32 {
    let (Some(id), Some(name), Some(value)) = (entry_id.get(), symbol.get(), value) else { return NO_HEADER };
    let (result, found) = match find_symbol(&reader, kc_header, id, name) {
        Ok(v) => (FOUND, v),
        Err(why) => (why, 0),
    };
    value.write(found);
    result
}

/// routeByAddressWouldPanic(): `code` is the function's first 6 bytes
#[no_mangle]
pub extern "C" fn itl_btle_route_by_address_would_panic(code: Option<&[u8; 6]>) -> bool {
    match code {
        Some([0xe9, ..]) => true,
        Some([0xff, 0x25, disp @ ..]) => u32::from_le_bytes(*disp) != 0,
        _ => false,
    }
}

/// multiRouteWouldPanic(): a short jump (E9) already at the function
#[no_mangle]
pub extern "C" fn itl_btle_multi_route_would_panic(code: Option<&u8>) -> bool {
    code == Some(&0xe9)
}
