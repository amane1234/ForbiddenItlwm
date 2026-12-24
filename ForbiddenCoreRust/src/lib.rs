//! The parts of ForbiddenItlwm that decode bytes received from other devices, in Rust, with the C ABI of
//! include/ItlCore.h:
//!   - awdl.rs: AWDL action frames (include/AWDLFrameParser.hpp)
//!   - awdl_build.rs: AWDL frame construction and the IPv6 data payload codec (AWDLFrameBuilder.hpp, AWDLSyncPrefix.hpp,
//!     AWDLDataPayload.hpp, AWDLDataFrame.hpp)
//!   - fw.rs: the framing of the TLV firmware image (header check, walk from TLV to TLV) for the two parsers below
//!   - iwx_fw.rs: the firmware image and the PNVM file of the hal_iwx cards (iwx_read_firmware(), iwx_read_pnvm())
//!   - iwm_fw.rs, iwm_nvm.rs: the firmware image and the NVM of the hal_iwm cards (iwm_read_firmware(), iwm_parse_nvm_sections())
//!   - iwx_nvm.rs: the answers of the hal_iwx firmware with the NVM and the channel map (iwx_nvm_get(), iwx_init_channel_map())
//!   - iwx_notif.rs, iwx_he.rs: the reports of the hal_iwx firmware on sent frames, its FIFO sizes and rates; the command
//!     with an access point's Wi-Fi 6 parameters (iwx_rx_tx_ba_notif(), iwx_get_shared_mem(), iwx_build_he_sta())
//!   - sar.rs: the BIOS's transmit power tables (ItlSar.hpp)
//!   - roam.rs: 802.11k neighbor reports and 802.11v transition requests (ItlRoam.hpp)
//!   - rx_desc.rs: receive buffers, frame descriptors and duplicates in hal_iwm and hal_iwx (iwx_rx_pkt(), iwx_rx_mpdu_mq())
//!   - reorder.rs: the reordering of received A-MPDUs in hal_iwm and hal_iwx (iwm_rx_reorder(), iwx_rx_reorder())
//!   - rx_ba.rs: net80211's Block Ack receive window (ieee80211_input_ba())
//!   - mgmt.rs, eapol.rs: the fixed fields of management, control and EAPOL-Key frames for net80211
//!   - caps.rs: the HT, VHT and HE elements and the rate set of an access point (ieee80211_node.c)
//!   - rx_crypto.rs, msdu.rs: packet numbers and the BIP element of protected frames; 802.11 data to Ethernet, A-MSDUs
//!   - awdl_tlv.rs: the TLV readers of AWDLObservation.hpp, AWDLPeerSchedule.hpp and AWDLPeerProbe.hpp
//!   - amsdu.rs: AWDL A-MSDU packing and checking (AWDLAmsdu.hpp)
//!   - rsn.rs: the RSN/WPA element (ieee80211_parse_rsn_body() in ieee80211_input.c)
//!   - ie.rs: the information element collectors of ieee80211_recv_probe_resp() and ieee80211_recv_assoc_resp()
//!   - keydata.rs: the key data of EAPOL-Key frames (the element walks of ieee80211_pae_input.c)
//!   - ba.rs: ADDBA request/answer and DELBA frames (AWDLBlockAck.hpp)
//!   - btle.rs, kcsym.rs: BTLEAdvFixup's HCI readers (BTLEAdvIrk.hpp, BTLEAdvSwIrk.hpp) and the Boot KC symbol lookup
//!     (BTLEAdvKcSymbol.hpp)
//!
//! `no_std`, no allocation, no globals; the object needs nothing from the kernel except memcpy/memset, and no code in it can
//! panic (build-object.sh checks both). The only `unsafe` code is what makes slices from the buffers of C, in ffi.rs.
//! tests/awdl_parser_diff.cpp compares it with the C++ it replaced.

#![cfg_attr(not(test), no_std)]
#![allow(clippy::missing_safety_doc)]

pub mod amsdu;
pub mod awdl;
pub mod awdl_build;
pub mod awdl_tlv;
pub mod ba;
pub mod btle;
pub mod caps;
mod dot11;
pub mod eapol;
mod ffi;
pub mod fw;
pub mod ie;
pub mod iwm_fw;
pub mod iwm_nvm;
pub mod iwx_fw;
pub mod iwx_he;
pub mod iwx_notif;
pub mod iwx_nvm;
pub mod kcsym;
pub mod keydata;
pub mod mgmt;
pub mod msdu;
pub mod reorder;
pub mod roam;
pub mod rsn;
pub mod rx_ba;
pub mod rx_crypto;
pub mod rx_desc;
pub mod sar;

/// Never part of the object for the kernel: build-object.sh refuses one that has a panic left in it.
#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(test)]
mod tests {
    /// The two in ffi.rs that make slices from what C passes are all there is
    #[test]
    fn unsafe_code_is_only_in_ffi() {
        let word = concat!("un", "safe");
        for file in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src")).unwrap() {
            let path = file.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            let code = text.lines().map(|l| l.split("//").next().unwrap());
            let found = code.flat_map(|l| l.split(|c: char| !c.is_alphanumeric() && c != '_')).filter(|w| *w == word).count();
            let allowed = if path.ends_with("ffi.rs") { 2 } else { 0 };
            assert_eq!(found, allowed, "{}", path.display());
        }
    }
}
