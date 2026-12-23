//! The framing of the TLV firmware images that hal_iwm and hal_iwx read: the file header and the walk from one TLV to the
//! next. This module only does the length arithmetic, so a cut or lying image can't take the walk outside the buffer; what
//! the TLVs mean is in iwm_fw.rs and iwx_fw.rs.
//!
//! The entry points are the walk on its own, which tests/fw_walk_diff.cpp compares with the C loop. `itl_fw_tlv_read` takes
//! the type and length, `itl_fw_tlv_skip` moves on; the skip takes a length because the command versions TLV shortens it.

use crate::ffi::{Bytes, Out};

pub(crate) const EINVAL: i32 = 22;
const TLV_MAGIC: u32 = 0x0a4c_5749;
/// sizeof(struct iwx_tlv_ucode_header): zero, magic, 64 bytes of text, ver, build, 8 ignored bytes
pub const HEADER_SIZE: usize = 88;
pub(crate) const TLV_HEADER: usize = 8;

/// itl_fw_tlv_read() results
pub const TLV_OK: i32 = 0;
/// fewer bytes left than a TLV header: the walk is over
pub const TLV_END: i32 = 1;
/// the TLV claims more bytes than are left
pub const TLV_TOO_SHORT: i32 = 2;

pub(crate) fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// The `ver` field of a valid header, or None: a non-zero first word (the old v1/v2 header) or a wrong magic
pub(crate) fn check_header(h: &[u8; HEADER_SIZE]) -> Option<u32> {
    if le32(&h[0..]) != 0 || le32(&h[4..]) != TLV_MAGIC {
        return None;
    }
    Some(le32(&h[72..]))
}

/// The type and length in a TLV header
pub(crate) fn tlv_header(h: &[u8; TLV_HEADER]) -> (u32, usize) {
    (le32(&h[0..]), le32(&h[4..]) as usize)
}

/// How far to move past a value of `tlv_len` bytes (padded to 4) with `len` bytes left, or None if it doesn't fit
pub(crate) fn skip_length(tlv_len: usize, len: usize) -> Option<usize> {
    let padded = tlv_len.checked_add(3)? & !3;
    if padded > len {
        return None;
    }
    Some(padded)
}

/// Checks the file header. Returns 0 and the `ver` field (major/minor/API) or EINVAL: an image shorter than the header, a
/// non-zero first word (the old v1/v2 header) or a wrong magic. The body starts at HEADER_SIZE.
#[no_mangle]
pub extern "C" fn itl_fw_check_header(raw: Bytes, ver: Option<Out<u32>>) -> i32 {
    let Some(ver) = ver else { return EINVAL };
    let image = raw.or_empty();
    match image.first_chunk().and_then(check_header) {
        Some(v) => {
            ver.write(v);
            0
        }
        None => EINVAL,
    }
}

/// Reads the TLV header at the cursor, which then describes what follows the header (the value and the bytes after it),
/// as in the C loop. On TLV_TOO_SHORT it moves too, so the caller can log the remaining length.
#[no_mangle]
pub extern "C" fn itl_fw_tlv_read(
    cursor: Option<&mut Bytes>,
    tlv_type: Option<Out<u32>>,
    tlv_len: Option<Out<usize>>,
) -> i32 {
    let (Some(cursor), Some(tlv_type), Some(tlv_len)) = (cursor, tlv_type, tlv_len) else { return TLV_END };
    let Some((header, rest)) = cursor.or_empty().split_first_chunk() else { return TLV_END };
    let (ty, length) = tlv_header(header);
    tlv_type.write(ty);
    tlv_len.write(length);
    *cursor = rest.into();
    if rest.len() < length {
        return TLV_TOO_SHORT;
    }
    TLV_OK
}

/// Moves past the value, padded to 4 bytes. False when the padded length doesn't fit (a missing pad at the end of the
/// file is fine): the walk is over.
#[no_mangle]
pub extern "C" fn itl_fw_tlv_skip(cursor: Option<&mut Bytes>, tlv_len: usize) -> bool {
    let Some(cursor) = cursor else { return false };
    let left = cursor.or_empty();
    let Some(rest) = skip_length(tlv_len, left.len()).and_then(|padded| left.get(padded..)) else { return false };
    *cursor = rest.into();
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::MaybeUninit;

    fn image(tlvs: &[(u32, &[u8])]) -> Vec<u8> {
        let mut v = vec![0u8; HEADER_SIZE];
        v[4..8].copy_from_slice(&TLV_MAGIC.to_le_bytes());
        v[72..76].copy_from_slice(&0x0102_0304u32.to_le_bytes());
        for (t, d) in tlvs {
            v.extend_from_slice(&t.to_le_bytes());
            v.extend_from_slice(&(d.len() as u32).to_le_bytes());
            v.extend_from_slice(d);
            while v.len() % 4 != 0 {
                v.push(0);
            }
        }
        v
    }

    /// the two walk functions on a cursor into `img`
    fn read(img: &[u8]) -> (i32, u32, usize, &[u8]) {
        let mut cursor = Bytes::from(img);
        let (mut t, mut l) = (MaybeUninit::new(0), MaybeUninit::new(0));
        let status = itl_fw_tlv_read(Some(&mut cursor), Some(&mut t), Some(&mut l));
        // SAFETY: both are initialised above
        let (t, l) = unsafe { (t.assume_init(), l.assume_init()) };
        (status, t, l, cursor.or_empty())
    }

    fn skip(img: &[u8], tlv_len: usize) -> Option<&[u8]> {
        let mut cursor = Bytes::from(img);
        itl_fw_tlv_skip(Some(&mut cursor), tlv_len).then(|| cursor.or_empty())
    }

    #[test]
    fn walk() {
        let img = image(&[(1, &[1, 2, 3]), (2, &[9; 8])]);
        assert_eq!(check_header(img.first_chunk().unwrap()), Some(0x0102_0304));
        let (status, t, l, rest) = read(&img[HEADER_SIZE..]);
        assert_eq!((status, t, l), (TLV_OK, 1, 3));
        let (status, t, l, rest) = read(skip(rest, l).unwrap());
        assert_eq!((status, t, l), (TLV_OK, 2, 8));
        assert_eq!(read(skip(rest, l).unwrap()).0, TLV_END);
    }

    #[test]
    fn the_cursor_stays_in_the_image() {
        let img = image(&[(1, &[])]);
        let (status, _, l, rest) = read(&img[HEADER_SIZE..]);
        assert_eq!((status, l, rest.len()), (TLV_OK, 0, 0));
        let end = skip(rest, l).unwrap();
        assert_eq!(end.as_ptr(), img.as_ptr_range().end);
    }

    #[test]
    fn short_and_lying() {
        let img = image(&[(1, &[0; 4])]);
        for n in 0..HEADER_SIZE {
            let mut ver = MaybeUninit::uninit();
            assert_eq!(itl_fw_check_header(img[..n].into(), Some(&mut ver)), EINVAL);
        }
        let mut bad = img.clone();
        bad[HEADER_SIZE + 4..HEADER_SIZE + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        let (status, _, _, rest) = read(&bad[HEADER_SIZE..]);
        assert_eq!(status, TLV_TOO_SHORT);
        assert!(skip(rest, usize::MAX).is_none());
    }
}
