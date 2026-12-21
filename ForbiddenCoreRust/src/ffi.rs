//! Where the C ABI meets safe Rust. A C pointer to one object needs no unsafe code: an entry point takes it as
//! `Option<&T>`, `Option<&[T; N]>` or, for a result, `Option<Out<T>>`, which have the ABI of a C pointer with null as
//! `None`. Only a pointer with a separate length does, and becomes a slice here, so the rest of each module is safe code.

use core::mem::MaybeUninit;

/// A result the caller has room for but need not have initialised: a non-null `T *` in C. It must not overlap another
/// argument's memory.
pub(crate) type Out<'a, T> = &'a mut MaybeUninit<T>;

/// `len` values at `p`, or None for a null pointer
///
/// # Safety
/// Unless `p` is null or `len` is 0, `p` is aligned and points to `len` readable values that nothing writes while the
/// slice is used.
pub(crate) unsafe fn slice<'a, T>(p: *const T, len: usize) -> Option<&'a [T]> {
    if p.is_null() {
        None
    } else if len == 0 {
        Some(&[])
    } else {
        // SAFETY: the caller's contract above
        Some(unsafe { core::slice::from_raw_parts(p, len) })
    }
}

/// `len` writable values at `p`, or None for a null pointer
///
/// # Safety
/// Unless `p` is null or `len` is 0, `p` is aligned and points to `len` writable values that nothing else reads or
/// writes while the slice is used.
pub(crate) unsafe fn slice_mut<'a, T>(p: *mut T, len: usize) -> Option<&'a mut [T]> {
    if p.is_null() {
        None
    } else if len == 0 {
        Some(&mut [])
    } else {
        // SAFETY: the caller's contract above
        Some(unsafe { core::slice::from_raw_parts_mut(p, len) })
    }
}

/// `len` bytes at `p`; empty for a null pointer
///
/// # Safety
/// As `slice()`.
pub(crate) unsafe fn bytes<'a>(p: *const u8, len: usize) -> &'a [u8] {
    // SAFETY: the caller's contract above
    unsafe { slice(p, len) }.unwrap_or(&[])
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
    // SAFETY: the caller's contract above: the string ends at its NUL, so every byte read is inside it, and the slice
    // is the `n` bytes just read
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    }
}
