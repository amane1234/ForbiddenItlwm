//! The two ways a C buffer becomes a Rust slice. Every entry point in the crate goes through these (or through a
//! reference made from a pointer it checked), so the rest of each module is safe code on slices.

/// `len` bytes at `p`; empty for a null pointer or a zero length
///
/// # Safety
/// Unless `p` is null or `len` is 0, `p` points to `len` readable bytes that nothing writes while the slice is used.
pub(crate) unsafe fn bytes<'a>(p: *const u8, len: usize) -> &'a [u8] {
    if p.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: the caller's contract above
        unsafe { core::slice::from_raw_parts(p, len) }
    }
}

/// `len` writable bytes at `p`; empty for a null pointer or a zero length
///
/// # Safety
/// Unless `p` is null or `len` is 0, `p` points to `len` writable bytes that nothing else reads or writes while the
/// slice is used.
pub(crate) unsafe fn bytes_mut<'a>(p: *mut u8, len: usize) -> &'a mut [u8] {
    if p.is_null() || len == 0 {
        &mut []
    } else {
        // SAFETY: the caller's contract above
        unsafe { core::slice::from_raw_parts_mut(p, len) }
    }
}

/// the bytes of the NUL-terminated string at `p`, without the NUL; empty for a null pointer
///
/// # Safety
/// Unless `p` is null, `p` points to a NUL-terminated string that nothing writes while the slice is used.
pub(crate) unsafe fn cstr<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    let mut n = 0;
    // SAFETY: the caller's contract above: the string ends at its NUL, so every byte read is inside it
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: the same `n` bytes were just read
    unsafe { core::slice::from_raw_parts(p, n) }
}
