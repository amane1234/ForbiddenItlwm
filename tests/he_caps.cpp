// The HE capabilities the Mac announces (ItlHeCaps.hpp): the bits of ieee80211.h, and what Linux announces.
#include <ItlHeCaps.hpp>
#include <assert.h>
#include <stdio.h>

int main()
{
    using namespace ItlHeCaps;
    uint8_t mac[kMacBytes], phy[kPhyBytes];
    Card ax200 = {true, true, true, true, true, false};
    fill(ax200, mac, phy);
    const uint8_t wantMac[] = {0x03, 0x78, 0x20, 0x82, 0xc0, 0xab};
    const uint8_t oldMac[] = {0x03, 0x08, 0x20, 0x00, 0x40, 0x00};
    // Octet by octet as iwl_iftype_cap with two antennas at 5 GHz and no 1024-QAM on small RUs, but for the 40 MHz
    // bit of 2.4 GHz (one element for both bands).
    const uint8_t wantPhy[] = {0x0e, 0x3f, 0x0e, 0x09, 0xfd, 0x09, 0x8c, 0x16, 0x0e, 0xf0, 0x40};
    assert(!memcmp(mac, wantMac, sizeof(mac)) && !memcmp(phy, wantPhy, sizeof(phy)));

    // One antenna: no second stream to send STBC with or to sound.
    Card one = ax200;
    one.twoChains = false;
    fill(one, mac, phy);
    assert(phy[2] == 0x0a && phy[5] == 0 && phy[7] == 0x0e && (phy[4] & PHY4_SU_BEAMFORMEE));
    // Without 160 MHz nothing about it is announced.
    Card narrow = ax200;
    narrow.width160 = false;
    fill(narrow, mac, phy);
    assert(phy[0] == 0x06 && phy[8] == 0x02);

    // -itlwmhebasic: exactly the bytes of before.
    Card basic = ax200;
    basic.basic = true;
    fill(basic, mac, phy);
    const uint8_t oldPhy[] = {0x0e, 0x30, 0x02, 0, 0, 0, 0, 0x04, 0, 0xb0, 0};
    assert(!memcmp(mac, oldMac, sizeof(mac)) && !memcmp(phy, oldPhy, sizeof(phy)));
    basic.twt = false;
    fill(basic, mac, phy);
    assert(mac[0] == 0x01);
    assert(ampduExtension(true) == 0x08 && ampduExtension(false) == 0x18);
    puts("HE capabilities: passed (host only)");
}
