//! The framing of the TLV firmware image that iwx_read_firmware() (itlwm/hal_iwx/ItlIwx.cpp) reads: the file header
//! and the walk from one TLV to the next. What each TLV means stays in C; this module only does the pointer and length
//! arithmetic, so a cut or lying image can't take the walk outside the buffer.
//!
//! The C loop keeps its shape: `itl_fw_tlv_read` takes the type and length, `itl_fw_tlv_skip` moves on. The C may
//! shorten `tlv_len` before it skips (the command versions TLV does), so the skip takes the length as the C leaves it.

const EINVAL: i32 = 22;
const TLV_MAGIC: u32 = 0x0a4c_5749;
/// sizeof(struct iwx_tlv_ucode_header): zero, magic, 64 bytes of text, ver, build, 8 ignored bytes
pub const HEADER_SIZE: usize = 88;
const TLV_HEADER: usize = 8;

/// itl_fw_tlv_read() results
pub const TLV_OK: i32 = 0;
/// fewer bytes left than a TLV header: the walk is over
pub const TLV_END: i32 = 1;
/// the TLV claims more bytes than are left
pub const TLV_TOO_SHORT: i32 = 2;

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// The `ver` field of a valid header, or None: a non-zero first word (the old v1/v2 header) or a wrong magic
fn check_header(h: &[u8; HEADER_SIZE]) -> Option<u32> {
    if le32(&h[0..]) != 0 || le32(&h[4..]) != TLV_MAGIC {
        return None;
    }
    Some(le32(&h[72..]))
}

/// The type and length in a TLV header
fn tlv_header(h: &[u8; TLV_HEADER]) -> (u32, usize) {
    (le32(&h[0..]), le32(&h[4..]) as usize)
}

/// How far to move past a value of `tlv_len` bytes (padded to 4) with `len` bytes left, or None if it doesn't fit
fn skip_length(tlv_len: usize, len: usize) -> Option<usize> {
    let padded = tlv_len.checked_add(3)? & !3;
    if padded > len {
        return None;
    }
    Some(padded)
}

/// Checks the file header. Returns 0 and the `ver` field (major/minor/API) or EINVAL: an image shorter than the header, a
/// non-zero first word (the old v1/v2 header) or a wrong magic. The body starts at HEADER_SIZE.
#[no_mangle]
pub unsafe extern "C" fn itl_fw_check_header(raw: *const u8, size: usize, ver: *mut u32) -> i32 {
    if raw.is_null() || ver.is_null() || size < HEADER_SIZE {
        return EINVAL;
    }
    // SAFETY: the caller passes `size` (>= HEADER_SIZE) readable bytes at `raw`
    let h = unsafe { &*raw.cast::<[u8; HEADER_SIZE]>() };
    match check_header(h) {
        Some(v) => {
            // SAFETY: the caller passes a writable u32
            unsafe { *ver = v };
            0
        }
        None => EINVAL,
    }
}

/// Reads the TLV header at `*data`. `*data` and `*len` then describe what follows the header (the value and the bytes
/// after it), as in the C loop. On TLV_TOO_SHORT they are updated too, so the caller can log the remaining length.
#[no_mangle]
pub unsafe extern "C" fn itl_fw_tlv_read(data: *mut *const u8, len: *mut usize, tlv_type: *mut u32, tlv_len: *mut usize) -> i32 {
    if data.is_null() || len.is_null() || tlv_type.is_null() || tlv_len.is_null() {
        return TLV_END;
    }
    // SAFETY: the caller passes the C loop's cursor: `*data` points to `*len` readable bytes
    let (at, left) = unsafe { (*data, *len) };
    if left < TLV_HEADER || at.is_null() {
        return TLV_END;
    }
    // SAFETY: as above, and left >= TLV_HEADER
    let (ty, length) = tlv_header(unsafe { &*at.cast::<[u8; TLV_HEADER]>() });
    let left = left - TLV_HEADER;
    // SAFETY: the four out pointers are writable; the cursor stays inside the image
    unsafe {
        *tlv_type = ty;
        *tlv_len = length;
        *len = left;
        *data = at.add(TLV_HEADER);
    }
    if left < length {
        return TLV_TOO_SHORT;
    }
    TLV_OK
}

/// Moves past the value, padded to 4 bytes. False when the padded length doesn't fit (a missing pad at the end of the
/// file is fine): the walk is over.
#[no_mangle]
pub unsafe extern "C" fn itl_fw_tlv_skip(data: *mut *const u8, len: *mut usize, tlv_len: usize) -> bool {
    if data.is_null() || len.is_null() {
        return false;
    }
    // SAFETY: the caller passes the C loop's cursor
    let left = unsafe { *len };
    let Some(padded) = skip_length(tlv_len, left) else { return false };
    // SAFETY: padded <= *len, so the cursor stays inside the image
    unsafe {
        *len = left - padded;
        *data = (*data).add(padded);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn walk() {
        let img = image(&[(1, &[1, 2, 3]), (2, &[9; 8])]);
        let mut ver = 0;
        unsafe {
            assert_eq!(itl_fw_check_header(img.as_ptr(), img.len(), &mut ver), 0);
            assert_eq!(ver, 0x0102_0304);
            let mut data = img.as_ptr().add(HEADER_SIZE);
            let mut len = img.len() - HEADER_SIZE;
            let (mut t, mut l) = (0u32, 0usize);
            assert_eq!(itl_fw_tlv_read(&mut data, &mut len, &mut t, &mut l), TLV_OK);
            assert_eq!((t, l), (1, 3));
            assert!(itl_fw_tlv_skip(&mut data, &mut len, l));
            assert_eq!(itl_fw_tlv_read(&mut data, &mut len, &mut t, &mut l), TLV_OK);
            assert_eq!((t, l), (2, 8));
            assert!(itl_fw_tlv_skip(&mut data, &mut len, l));
            assert_eq!(itl_fw_tlv_read(&mut data, &mut len, &mut t, &mut l), TLV_END);
        }
    }

    #[test]
    fn short_and_lying() {
        let mut ver = 0;
        let img = image(&[(1, &[0; 4])]);
        unsafe {
            for n in 0..HEADER_SIZE {
                assert_eq!(itl_fw_check_header(img.as_ptr(), n, &mut ver), EINVAL);
            }
            let mut bad = img.clone();
            bad[HEADER_SIZE + 4..HEADER_SIZE + 8].copy_from_slice(&u32::MAX.to_le_bytes());
            let mut data = bad.as_ptr().add(HEADER_SIZE);
            let mut len = bad.len() - HEADER_SIZE;
            let (mut t, mut l) = (0u32, 0usize);
            assert_eq!(itl_fw_tlv_read(&mut data, &mut len, &mut t, &mut l), TLV_TOO_SHORT);
            assert!(!itl_fw_tlv_skip(&mut data, &mut len, usize::MAX));
        }
    }
}
