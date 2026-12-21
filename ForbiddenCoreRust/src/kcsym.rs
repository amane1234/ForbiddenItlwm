//! BTLEAdvFixup's lookup of one symbol of one kext in the Boot kernel collection (BTLEAdvKcSymbol.hpp), step for step:
//! Mach-O load commands read from memory that is not ours, so every address and size is checked before it is read.
//! The memory comes from a callback (the kernel's own KC in the kext, a mapped KC file in the tests).

use crate::ffi::{bytes, cstr};
use core::ffi::c_void;

/// `len` readable bytes at `addr`, or null
pub type KcReader = unsafe extern "C" fn(ctx: *mut c_void, addr: u64, len: u64) -> *const u8;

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

fn rd32(p: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
}
fn rd64(p: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&p[at..at + 8]);
    u64::from_le_bytes(b)
}

struct Reader {
    ctx: *mut c_void,
    read: KcReader,
}

impl Reader {
    /// `len` bytes at `addr`, or None
    fn get<'a>(&self, addr: u64, len: u64) -> Option<&'a [u8]> {
        // SAFETY: the callback's contract: null, or `len` readable bytes at the address that stay mapped meanwhile
        let p = unsafe { (self.read)(self.ctx, addr, len) };
        if p.is_null() {
            return None;
        }
        let len = usize::try_from(len).ok()?;
        // SAFETY: as above
        Some(unsafe { bytes(p, len) })
    }
}

/// a Mach-O's load commands (the bytes after its 32-byte header), checked once by `commands()`
struct Commands<'a> {
    p: &'a [u8],
    n: u32,
    size: u32,
}

/// walks the commands, calling f(cmd, bytes of the command) for each until it returns false; false if one is malformed
fn each_command<'a>(c: &Commands<'a>, mut f: impl FnMut(u32, &'a [u8]) -> bool) -> bool {
    let mut off: u32 = 0;
    for _ in 0..c.n {
        if c.size - off < 8 {
            return false;
        }
        let cmd = rd32(c.p, off as usize);
        let cmdsize = rd32(c.p, off as usize + 4);
        if cmdsize < 8 || cmdsize > c.size - off {
            return false;
        }
        if !f(cmd, &c.p[off as usize..(off + cmdsize) as usize]) {
            return true;
        }
        off += cmdsize;
    }
    true
}

/// the load commands of the Mach-O at `addr` with the given file type, all well formed
fn commands<'a>(r: &Reader, addr: u64, filetype: u32) -> Option<Commands<'a>> {
    let h = r.get(addr, 32)?;
    if rd32(h, 0) != MAGIC64 || rd32(h, 12) != filetype {
        return None;
    }
    let n = rd32(h, 16);
    let size = rd32(h, 20);
    if size > MAX_COMMAND_BYTES || n > size / 8 {
        return None;
    }
    let all = r.get(addr, 32 + u64::from(size))?;
    let c = Commands { p: &all[32..], n, size };
    if each_command(&c, |_, _| true) {
        Some(c)
    } else {
        None
    }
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
        let vm = rd64(p, 24);
        let size = rd64(p, 32);
        if code && (rd32(p, 60) & 4 == 0 || p[8..19] == *b"__LINKEDIT\0") {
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

fn find_symbol(r: &Reader, kc_header: u64, entry_id: &[u8], symbol: &[u8]) -> Result<u64, u32> {
    let kc = commands(r, kc_header, FILESET).ok_or(NO_HEADER)?;
    let mut entry: u64 = 0;
    each_command(&kc, |cmd, c| {
        if cmd != FILESET_ENTRY || c.len() < 32 {
            return true;
        }
        let id_off = rd32(c, 24) as usize;
        // the id and its NUL must be inside the command
        if id_off >= 32 && id_off < c.len() && c.len() - id_off > entry_id.len() && c[id_off..id_off + entry_id.len()] == *entry_id && c[id_off + entry_id.len()] == 0 {
            entry = rd64(c, 8);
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
    if rd32(kh, 0) != MAGIC64 || rd32(kh, 12) != KEXT_BUNDLE || !in_segment(&kc, entry, 32 + u64::from(rd32(kh, 20)), false) {
        return Err(BAD_ENTRY);
    }
    let kext = commands(r, entry, KEXT_BUNDLE).ok_or(BAD_ENTRY)?;
    let (mut have_linkedit, mut have_symtab) = (false, false);
    let (mut le_vm, mut le_size, mut le_file) = (0u64, 0u64, 0u64);
    let (mut symoff, mut nsyms, mut stroff, mut strsize) = (0u32, 0u32, 0u32, 0u32);
    each_command(&kext, |cmd, c| {
        if cmd == SEGMENT64 && c.len() >= 72 && !have_linkedit && c[8..19] == *b"__LINKEDIT\0" {
            have_linkedit = true;
            le_vm = rd64(c, 24);
            le_size = rd64(c, 32);
            le_file = rd64(c, 40);
        } else if cmd == SYMTAB && c.len() >= 24 && !have_symtab {
            have_symtab = true;
            symoff = rd32(c, 8);
            nsyms = rd32(c, 12);
            stroff = rd32(c, 16);
            strsize = rd32(c, 20);
        }
        true
    });
    if !have_linkedit || !have_symtab || nsyms == 0 || strsize == 0 {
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
    for i in 0..nsyms as usize {
        let s = &syms[i * 16..i * 16 + 16];
        let strx = rd32(s, 0) as usize;
        let ty = s[4];
        if ty & 0xe0 != 0 || ty & 0x0e != 0x0e {
            continue; // debugging entries; only symbols defined in a section
        }
        if strx >= strs.len() || strs.len() - strx <= symbol.len() || strs[strx..strx + symbol.len()] != *symbol || strs[strx + symbol.len()] != 0 {
            continue;
        }
        let v = rd64(s, 8);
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
pub unsafe extern "C" fn itl_btle_kc_find_symbol(
    ctx: *mut c_void,
    read: Option<KcReader>,
    kc_header: u64,
    entry_id: *const u8,
    symbol: *const u8,
    value: *mut u64,
) -> u32 {
    let (Some(read), false, false, false) = (read, entry_id.is_null(), symbol.is_null(), value.is_null()) else {
        return NO_HEADER;
    };
    // SAFETY: the caller passes writable `value`, NUL-terminated strings, and a reader that keeps its contract
    let (id, name) = unsafe { (cstr(entry_id), cstr(symbol)) };
    unsafe { value.write(0) };
    match find_symbol(&Reader { ctx, read }, kc_header, id, name) {
        Ok(v) => {
            // SAFETY: as above
            unsafe { value.write(v) };
            FOUND
        }
        Err(why) => why,
    }
}

/// routeByAddressWouldPanic(): `code` is the function's first 6 bytes (only as many as needed are read)
#[no_mangle]
pub unsafe extern "C" fn itl_btle_route_by_address_would_panic(code: *const u8) -> bool {
    // SAFETY: the caller passes the function's code: 1 readable byte, and 6 when the first is 0xff
    let first = unsafe { bytes(code, 1) };
    match first.first() {
        Some(0xe9) => true,
        Some(0xff) => {
            // SAFETY: as above
            let c = unsafe { bytes(code, 6) };
            c[1] == 0x25 && u32::from_le_bytes([c[2], c[3], c[4], c[5]]) != 0
        }
        _ => false,
    }
}

/// multiRouteWouldPanic(): a short jump (E9) already at the function
#[no_mangle]
pub unsafe extern "C" fn itl_btle_multi_route_would_panic(code: *const u8) -> bool {
    // SAFETY: the caller passes the function's code: 1 readable byte
    unsafe { bytes(code, 1) }.first() == Some(&0xe9)
}
