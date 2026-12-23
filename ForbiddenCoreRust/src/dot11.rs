//! What the readers of received 802.11 frames share: the length of the MAC header and the little endian fields.

pub(crate) const TYPE_MASK: u8 = 0x0c;
pub(crate) const TYPE_MGT: u8 = 0x00;
pub(crate) const TYPE_DATA: u8 = 0x08;
const SUBTYPE_QOS: u8 = 0x80;
const DIR_MASK: u8 = 0x03;
pub(crate) const FC1_RETRY: u8 = 0x08;
pub(crate) const FC1_PWR_MGT: u8 = 0x10;
pub(crate) const FC1_MORE_DATA: u8 = 0x20;
pub(crate) const FC1_PROTECTED: u8 = 0x40;
const FC1_ORDER: u8 = 0x80;

/// The length of a header without address 4, QoS and HT control fields
pub(crate) const HEADER: usize = 24;

/// The 16-bit field at `at`, or None when the bytes end before
pub(crate) fn le16_at(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..)?.first_chunk::<2>().map(|b| u16::from_le_bytes(*b))
}

/// ieee80211_has_qos() on the two bytes of the frame control field
pub(crate) fn has_qos(fc: [u8; 2]) -> bool {
    fc[0] & (TYPE_MASK | SUBTYPE_QOS) == TYPE_DATA | SUBTYPE_QOS
}

/// ieee80211_has_addr4()
pub(crate) fn has_addr4(fc: [u8; 2]) -> bool {
    fc[1] & DIR_MASK == DIR_MASK
}

/// ieee80211_get_hdrlen(); not for control frames
pub(crate) fn header_length(fc: [u8; 2]) -> usize {
    let qos = has_qos(fc);
    let ht_control = fc[1] & FC1_ORDER != 0 && (qos || fc[0] & TYPE_MASK == TYPE_MGT);
    HEADER + if has_addr4(fc) { 6 } else { 0 } + if qos { 2 } else { 0 } + if ht_control { 4 } else { 0 }
}

/// Where the QoS control field is
pub(crate) fn qos_offset(fc: [u8; 2]) -> usize {
    if has_addr4(fc) {
        HEADER + 6
    } else {
        HEADER
    }
}

/// The TID of a frame: 0 without a QoS field. None when the frame ends before it.
pub(crate) fn tid(frame: &[u8]) -> Option<u8> {
    let fc = *frame.first_chunk::<2>()?;
    if has_qos(fc) {
        Some(frame.get(qos_offset(fc))? & 0x0f)
    } else {
        Some(0)
    }
}
