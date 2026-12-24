//! Where the C ABI meets safe Rust. What a C caller promises is in the parameter types, so the entry points are safe
//! functions: a pointer to one object is `Option<&T>`, `Option<&[T; N]>` or, for a result, `Option<Out<T>>`, which have the
//! ABI of a C pointer with null as `None`; a buffer is a `Slice`, a pointer and a length in one struct, of `Cell`s if it is
//! to be written. `Slice::get()` is the only place where a C buffer becomes a Rust slice and has the only `unsafe` of the
//! crate (a test in lib.rs checks that). There is no safe way to make a slice from an address, so one has to stay.

use core::cell::Cell;
use core::marker::PhantomData;
use core::mem::{size_of, MaybeUninit};

/// A result the caller has room for but need not have initialised: a non-null `T *` in C. It must not overlap another
/// argument's memory.
pub(crate) type Out<'a, T> = &'a mut MaybeUninit<T>;

/// `len` elements of T fit in the largest object Rust allows, which `from_raw_parts` requires
fn fits<T>(len: usize) -> bool {
    len.checked_mul(size_of::<T>()).is_some_and(|n| n <= isize::MAX as usize)
}

/// struct itl_bytes, struct itl_sizes and the like: a buffer.
///
/// Invariant: `data` is null, or it is aligned and points to `len` (possibly 0) initialised values, which nothing writes
/// during 'a unless T is a `Cell`; then they are writable. Safe code can only make one from a slice; C code that passes one promises this, as it does for a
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

/// struct itl_bytes_mut: a buffer to write, as cells. Unlike a `&mut [u8]` it promises nothing about who else reads or
/// writes the bytes (on this thread), and it needs no conversion of its own.
pub type BytesMut<'a> = Slice<'a, Cell<u8>>;

/// The first N bytes, copied
pub(crate) fn read<const N: usize>(from: &[Cell<u8>]) -> Option<[u8; N]> {
    from.first_chunk::<N>().map(|c| c.each_ref().map(Cell::get))
}

/// Copies `from` to the start of `to`; None, with nothing written, when it doesn't fit.
pub(crate) fn write(to: &[Cell<u8>], from: &[u8]) -> Option<()> {
    for (to, from) in to.get(..from.len())?.iter().zip(from) {
        to.set(*from);
    }
    Some(())
}

/// A buffer of a test as C would pass it
#[cfg(test)]
pub(crate) fn cells<T>(s: &mut [T]) -> &[Cell<T>] {
    Cell::from_mut(s).as_slice_of_cells()
}
