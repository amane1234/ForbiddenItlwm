//! Where the C ABI meets safe Rust. What a C caller promises is in the parameter types, so the entry points are safe
//! functions: a pointer to one object is `Option<&T>`, `Option<&[T; N]>` or, for a result, `Option<Out<T>>`, which have the
//! ABI of a C pointer with null as `None`; a buffer is a `Slice` or `SliceMut`, a pointer and a length in one struct. Those
//! two are the only place where a C buffer becomes a Rust slice, and their `get()` have the only `unsafe` of the crate
//! (a test in lib.rs checks that).

use core::marker::PhantomData;
use core::mem::{size_of, MaybeUninit};

/// A result the caller has room for but need not have initialised: a non-null `T *` in C. It must not overlap another
/// argument's memory.
pub(crate) type Out<'a, T> = &'a mut MaybeUninit<T>;

/// `len` elements of T fit in the largest object Rust allows, which `from_raw_parts` requires
fn fits<T>(len: usize) -> bool {
    len.checked_mul(size_of::<T>()).is_some_and(|n| n <= isize::MAX as usize)
}

/// struct itl_bytes, struct itl_sizes: a buffer to read.
///
/// Invariant: `data` is null, or it is aligned and points to `len` (possibly 0) initialised values that nothing writes
/// during 'a. Safe code can only make one from a slice; C code that passes one promises this, as it does for a
/// reference. The fields are private to keep it that way.
#[repr(C)]
pub struct Slice<'a, T> {
    data: *const T,
    len: usize,
    life: PhantomData<&'a [T]>,
}

pub type Bytes<'a> = Slice<'a, u8>;

impl<T> Clone for Slice<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for Slice<'_, T> {}

impl<'a, T> From<&'a [T]> for Slice<'a, T> {
    fn from(s: &'a [T]) -> Self {
        Slice { data: s.as_ptr(), len: s.len(), life: PhantomData }
    }
}

/// No buffer: {NULL, 0}
impl<T> Default for Slice<'_, T> {
    fn default() -> Self {
        Slice { data: core::ptr::null(), len: 0, life: PhantomData }
    }
}

impl<'a, T> Slice<'a, T> {
    /// The elements, or None for a null pointer (or a length no buffer can have). An empty slice keeps the address.
    pub(crate) fn get(self) -> Option<&'a [T]> {
        if self.data.is_null() || !fits::<T>(self.len) {
            None
        } else {
            // SAFETY: the invariant, and the checks above
            Some(unsafe { core::slice::from_raw_parts(self.data, self.len) })
        }
    }

    /// The elements; none for a null pointer
    pub(crate) fn or_empty(self) -> &'a [T] {
        self.get().unwrap_or(&[])
    }

    /// The length as passed, also with a null pointer
    pub(crate) fn len(self) -> usize {
        self.len
    }
}

/// struct itl_bytes_mut, struct itl_addresses_mut: a buffer to write.
///
/// Invariant: as `Slice`, and `data` is writable and nothing else reads or writes it during 'a.
#[repr(C)]
pub struct SliceMut<'a, T> {
    data: *mut T,
    len: usize,
    life: PhantomData<&'a mut [T]>,
}

pub type BytesMut<'a> = SliceMut<'a, u8>;

#[cfg(test)]
impl<'a, T> From<&'a mut [T]> for SliceMut<'a, T> {
    fn from(s: &'a mut [T]) -> Self {
        SliceMut { data: s.as_mut_ptr(), len: s.len(), life: PhantomData }
    }
}

impl<'a, T> SliceMut<'a, T> {
    /// The elements, or None for a null pointer (or a length no buffer can have)
    pub(crate) fn get(self) -> Option<&'a mut [T]> {
        if self.data.is_null() || !fits::<T>(self.len) {
            None
        } else {
            // SAFETY: the invariant, and the checks above
            Some(unsafe { core::slice::from_raw_parts_mut(self.data, self.len) })
        }
    }
}
