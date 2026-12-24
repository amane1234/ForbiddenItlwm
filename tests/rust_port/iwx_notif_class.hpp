// What the functions of iwx_notif.cpp need; they come from the source. No include guard: once per version.
struct ieee80211_node {
    uint32_t ni_flags, ni_he_oper_params;
    struct { uint8_t mac_cap_info[6], phy_cap_info[11]; } ni_he_cap_elem;
    uint8_t ni_ppe_thres[25], ni_he_mu_edca[13];
};
