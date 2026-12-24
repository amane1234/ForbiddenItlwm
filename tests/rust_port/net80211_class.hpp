// What net80211.cpp needs of net80211 and the kernel. No include guard: once per version.
struct ieee80211_node;
struct ieee80211com;
struct _ifnet { uint64_t if_ibytes, if_imcasts; int if_flags; const char *if_xname; };
// every counter that the code under test touches
struct Stats {
    uint32_t is_ccmp_replays, is_tkip_replays, is_cmac_replays, is_cmac_icv_errs, is_rx_decap, is_rx_elem_toosmall,
        is_rx_auth_unsupported, is_rx_bad_auth, is_rx_deauth, is_rx_disassoc, is_ht_rx_ba_unauth, is_ht_rx_ba_agreements,
        is_ht_tx_ba_agreements, is_pbac_errs, is_rx_nombuf, is_rx_eapol_key, is_rx_rstoobig;
};
struct Sae { int sae_state, sae_h2e; uint8_t sae_token[IEEE80211_SAE_TOKEN_MAX_LEN]; size_t sae_token_len; };
struct ieee80211_node {
    ieee80211com *ni_ic;
    uint8_t ni_macaddr[6], ni_bssid[6];
    uint32_t ni_flags;
    ItlPeerLimit::Limit ni_limit;
    int ni_state, ni_port_valid, ni_chw;
    uint16_t ni_rsncaps, ni_sa_query_trid;
    uint32_t ni_rsnprotos, ni_rsnakms;
    ieee80211_cipher ni_rsncipher, ni_rsngroupcipher;
    ieee80211_channel *ni_chan;
    ieee80211_rx_ba ni_rx_ba[16];
    ieee80211_tx_ba ni_tx_ba[16];
    uint16_t ni_qos_txseqs[16];
    int ni_addba_req_intval[16];
    CTimeout *ni_sa_query_to;
    Sae ni_sae;
    // what the elements set, up to ni_rates
    uint16_t ni_htcaps; uint8_t ni_ampdu_param, ni_rxmcs[10]; uint16_t ni_max_rxrate; uint8_t ni_tx_mcs_set;
    uint8_t ni_neighbor_reports; uint16_t ni_htxcaps; uint32_t ni_txbfcaps; uint8_t ni_aselcaps, ni_primary_chan, ni_htop0; uint16_t ni_htop1, ni_htop2;
    uint8_t ni_basic_mcs[16]; uint32_t ni_vhtcaps; uint8_t ni_vht_peer_max_mpdu; uint16_t ni_vht_basicmcs; ieee80211_vht_mcs_info ni_vht_mcsinfo;
    uint8_t ni_vht_chan1, ni_vht_chan2, ni_vht_chanwidth; ieee80211_he_cap_elem ni_he_cap_elem;
    ieee80211_he_mcs_nss_supp ni_he_mcs_nss_supp; uint8_t ni_ppe_thres[IEEE80211_HE_PPE_THRES_MAX_LEN];
    uint32_t ni_he_oper_params; uint16_t ni_he_oper_nss_set; uint8_t ni_he_optional[9]; ieee80211_rateset ni_rates;
};
struct ieee80211com {
    _ifnet ic_if;
    Stats ic_stats;
    int ic_opmode, ic_state;
    uint32_t ic_flags, ic_xflags, ic_userflags, ic_caps, ic_vhtcaps, ic_tid_noack;
    ItlRoam::State ic_roam;
    struct { bool enabled, fast; } ic_ft;    // off here: tests/ft.py
    void (*ic_update_peer_limit)(ieee80211com *);
    uint16_t ic_rx_ba_max, ic_htcaps, ic_vht_rx_mcs_map, ic_vht_tx_mcs_map, ic_deauth_reason, ic_assoc_status;
    ieee80211_node *ic_bss;
    uint8_t ic_myaddr[6];
    uint32_t ic_edca_updtcount;
    ieee80211_edca_ac_params ic_edca_ac[4];
    int ic_csa_pending;
    ieee80211_channel ic_channels[256];
    uint8_t ic_chan_active[32];
    void (*ic_updateedca)(ieee80211com *);
    void (*ic_chanswitch)(ieee80211com *, ieee80211_channel *, uint8_t, uint8_t);
    void (*ic_event_handler)(ieee80211com *, int, void *);
    int (*ic_send_mgmt)(ieee80211com *, ieee80211_node *, int, int, int);
    int (*ic_ampdu_rx_start)(ieee80211com *, ieee80211_node *, uint8_t);
    void (*ic_ampdu_rx_stop)(ieee80211com *, ieee80211_node *, uint8_t);
    int (*ic_ampdu_tx_start)(ieee80211com *, ieee80211_node *, uint8_t);
    void (*ic_ampdu_tx_stop)(ieee80211com *, ieee80211_node *, uint8_t);
};
struct ieee80211_key { int k_cipher; uint64_t k_rsc[16], k_mgmt_rsc; void *k_priv; };
struct AES_CMAC_CTX { int unused; };
struct ieee80211_bip_ctx { AES_CMAC_CTX cmac; };

static ieee80211_key *gKey;
static uint8_t gMic[16];
static uint8_t *elements(ieee80211_node *ni) { return (uint8_t *)&ni->ni_htcaps; }
static const size_t ELEMENTS = offsetof(ieee80211_node, ni_rates) + sizeof(ieee80211_rateset) - offsetof(ieee80211_node, ni_htcaps);
static bool gWpa3;
static int gDriverAnswer;
static ieee80211_key *ieee80211_get_rxkey(ieee80211com *, mbuf_t, ieee80211_node *) { return gKey; }
static void AES_CMAC_Init(AES_CMAC_CTX *) {}
static void AES_CMAC_Update(AES_CMAC_CTX *, const uint8_t *p, size_t n) { note({'m', n}); noteBytes(p, n); }
static void AES_CMAC_Final(uint8_t *mic, AES_CMAC_CTX *) { memcpy(mic, gMic, 16); }
static int timingsafe_bcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n) != 0; }
static void explicit_bzero(void *p, size_t n) { memset(p, 0, n); }
static char *ether_sprintf(const uint8_t *a) {
    static char text[18];
    snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x", a[0], a[1], a[2], a[3], a[4], a[5]);
    return text;
}
static void ieee80211_enqueue_data(ieee80211com *, mbuf_t m, ieee80211_node *, int mcast, mbuf_list *) {
    noteFrame('d', m); note({uint64_t(mcast)}); releaseFrame(m);
}
static void ieee80211_new_state(ieee80211com *, int state, int arg) { note({'S', uint64_t(state), uint64_t(arg)}); }
static void ieee80211_node_leave(ieee80211com *, ieee80211_node *) { note({'l'}); }
static bool ieee80211_node_allow_wpa3(ieee80211com *, const ieee80211_node *) { return gWpa3; }
static void ieee80211_auth_sae(ieee80211com *, const ieee80211_frame *, const uint8_t *data, size_t length, ieee80211_node *,
                               ieee80211_rxinfo *, uint16_t seq, uint16_t status) {
    note({'s', seq, status, length}); noteBytes(data, length);
}
static void ieee80211_auth_open(ieee80211com *, const ieee80211_frame *, ieee80211_node *, ieee80211_rxinfo *, uint16_t seq,
                                uint16_t status) { note({'o', seq, status}); }
static int ieee80211_fix_rate(ieee80211com *, ieee80211_node *, int flags) { note({'r', uint64_t(flags)}); return flags; }
static void ieee80211_rx_ba_timeout(void *) {}
static void ieee80211_input_ba_gap_timeout(void *) {}
static void ieee80211_ba_move_window(ieee80211com *, ieee80211_node *, uint8_t tid, uint16_t ssn, mbuf_list *) {
    note({'w', tid, ssn});
}
static void ieee80211_auth_ft(ieee80211com *, const uint8_t *, size_t, ieee80211_node *, uint16_t, uint16_t) { note({'F'}); }
static void ieee80211_set_peer_limit(ieee80211com *, const ItlPeerLimit::Limit *) { note({'L'}); }
static void if_input(_ifnet *, mbuf_list *) { note({'i'}); }
static void ieee80211_addba_req_accept(ieee80211com *, ieee80211_node *, uint8_t);
static void ieee80211_addba_req_refuse(ieee80211com *, ieee80211_node *, uint8_t);
static void ieee80211_addba_resp_accept(ieee80211com *, ieee80211_node *, uint8_t);
static void ieee80211_addba_resp_refuse(ieee80211com *, ieee80211_node *, uint8_t, uint16_t);
static void ieee80211_bar_tid(ieee80211com *, ieee80211_node *, uint8_t, uint16_t);
static int ieee80211_parse_edca_params_body(ieee80211com *, const uint8_t *);
static int ieee80211_amsdu_decap_validate(ieee80211com *, mbuf_t, ieee80211_node *);
static int ieee80211_ccmp_get_pn(uint64_t *, uint64_t **, mbuf_t, ieee80211_key *);
static int ieee80211_tkip_get_tsc(uint64_t *, uint64_t **, mbuf_t, ieee80211_key *);

#define MESSAGE(name, letter) static void name(ieee80211com *, ieee80211_eapol_key *key, ieee80211_node *) \
    { note({'K', letter}); noteBytes(key, sizeof(*key) + BE_READ_2(key->paylen)); }
MESSAGE(ieee80211_recv_4way_msg1, 1)
MESSAGE(ieee80211_recv_4way_msg3, 3)
MESSAGE(ieee80211_recv_4way_msg2or4, 2)
MESSAGE(ieee80211_recv_wpa_group_msg1, 5)
MESSAGE(ieee80211_recv_rsn_group_msg1, 6)
MESSAGE(ieee80211_recv_group_msg2, 7)
MESSAGE(ieee80211_recv_eapol_key_req, 8)
#undef MESSAGE
// tests/roam_driver.py has the frames about moving
static int ieee80211_roam_action(ieee80211com *, const u_int8_t *, size_t, ieee80211_node *) { return 0; }
