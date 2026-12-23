#include <cassert>
#include <cstdio>
#include <cstring>
#include "../BTLEAdvFixup/BTLEAdvSwIrk.hpp"

int main() {
    // 1. FIPS-197 AES-128 test vector.
    const uint8_t fipsKey[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    const uint8_t fipsIn[16] = {
        0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,
        0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
    };
    const uint8_t fipsExpected[16] = {
        0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,
        0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
    };
    uint8_t out[16] = {};
    BTLEAdv::aes128EncryptBlock(fipsKey, fipsIn, out);
    assert(memcmp(out, fipsExpected, 16) == 0);

    // 2. ah(IRK, prand) RPA match and mismatch.
    const uint8_t irkLe[16] = {
        0x9b,0x7d,0x39,0x0a,0xa6,0x10,0x10,0x34,
        0x05,0xad,0xc8,0x57,0xa3,0x34,0x02,0xec
    };
    const uint8_t rpaLe[6] = {0xaa, 0xfb, 0x0d, 0x94, 0x81, 0x70};
    assert(BTLEAdv::matchRpa(irkLe, rpaLe));

    uint8_t badRpa[6] = {0xab, 0xfb, 0x0d, 0x94, 0x81, 0x70};
    assert(!BTLEAdv::matchRpa(irkLe, badRpa));

    // Construct a second valid RPA for the same IRK (for rotation tests).
    uint8_t keyBe[16];
    for (int i = 0; i < 16; ++i) keyBe[i] = irkLe[15 - i];
    uint8_t pt[16] = {};
    pt[13] = 0x55; pt[14] = 0x44; pt[15] = 0x33;
    uint8_t ct[16] = {};
    BTLEAdv::aes128EncryptBlock(keyBe, pt, ct);
    const uint8_t rpa2Le[6] = {ct[15], ct[14], ct[13], 0x33, 0x44, 0x55};
    assert(BTLEAdv::matchRpa(irkLe, rpa2Le));

    // 3. Split-lock resolution (findCachedRpa / snapshotKeys / matchSnapshot / commitResolvedRpa).
    BTLEAdv::SwIrkTable tbl{};
    const uint8_t idAddr[6] = {0x86, 0x9c, 0x44, 0x39, 0xd0, 0x60};
    assert(tbl.add(0x00, idAddr, irkLe));
    assert(tbl.count() == 1);
    assert(tbl.findCachedRpa(rpaLe) == nullptr);

    BTLEAdv::SwIrkKeySnapshot keys[BTLEAdv::SwIrkTable::kCap];
    const size_t keyCount = tbl.snapshotKeys(keys, BTLEAdv::SwIrkTable::kCap);
    assert(keyCount == 1);
    const int idx = BTLEAdv::SwIrkTable::matchSnapshot(keys, keyCount, rpaLe);
    assert(idx == 0);
    assert(tbl.commitResolvedRpa(keys[idx].idType, keys[idx].idAddr, rpaLe));
    assert(!tbl.commitResolvedRpa(keys[idx].idType, keys[idx].idAddr, rpaLe));  // already cached
    assert(tbl.findCachedRpa(rpaLe) != nullptr);

    // 4. FAL state machine: prepareFalAdd -> commitFalAdd, duplicate suppressed, rotation returns old RPA, remove returns FAL RPA.
    uint8_t falRpa[6] = {}, oldRpa[6] = {};
    bool needRemoveOld = false;
    assert(tbl.prepareFalAdd(0x00, idAddr, falRpa, &needRemoveOld, oldRpa));
    assert(!needRemoveOld && memcmp(falRpa, rpaLe, 6) == 0);
    // Simulate sendExtra failure: injectedInFal stays false so a retry still prepares cleanly.
    assert(tbl.prepareFalAdd(0x00, idAddr, falRpa, &needRemoveOld, oldRpa));
    assert(!needRemoveOld);
    // Now commit success; duplicate prepareFalAdd is suppressed.
    tbl.commitFalAdd(0x00, idAddr, falRpa);
    assert(!tbl.prepareFalAdd(0x00, idAddr, falRpa, &needRemoveOld, oldRpa));
    // RPA rotates to rpa2Le: prepareFalAdd returns oldRpa for removal and new rpa2Le for add.
    assert(tbl.commitResolvedRpa(0x00, idAddr, rpa2Le));
    assert(tbl.prepareFalAdd(0x00, idAddr, falRpa, &needRemoveOld, oldRpa));
    assert(needRemoveOld && memcmp(oldRpa, rpaLe, 6) == 0 && memcmp(falRpa, rpa2Le, 6) == 0);
    tbl.commitFalAdd(0x00, idAddr, falRpa);
    // Remove returns wasInFal == true and the current falRpa.
    // Also test snapshotFalRpas across multiple peers (one injected, one not) before clear().
    const uint8_t idAddr2[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    assert(tbl.add(0x01, idAddr2, irkLe));
    uint8_t snapRpas[BTLEAdv::SwIrkTable::kCap][6] = {};
    assert(tbl.snapshotFalRpas(snapRpas, BTLEAdv::SwIrkTable::kCap) == 1);
    assert(memcmp(snapRpas[0], rpa2Le, 6) == 0);
    assert(tbl.remove(0x01, idAddr2));

    bool wasInFal = false;
    uint8_t removedFal[6] = {};
    assert(tbl.remove(0x00, idAddr, &wasInFal, removedFal));
    assert(wasInFal && memcmp(removedFal, rpa2Le, 6) == 0);
    assert(tbl.snapshotFalRpas(snapRpas, BTLEAdv::SwIrkTable::kCap) == 0);
    // Commit after remove fails cleanly (no stale entry resurrected).
    assert(!tbl.commitResolvedRpa(0x00, idAddr, rpaLe));

    // 5. Multi-report 0x0D and 0x02 advertising events + Num_Reports == 0 + truncated bounds.
    assert(tbl.add(0x00, idAddr, irkLe));
    uint8_t multiExt[4 + 26 + 24] = {};
    multiExt[0] = 0x3e;
    multiExt[1] = sizeof(multiExt) - 2;
    multiExt[2] = 0x0d;
    multiExt[3] = 2;  // 2 reports
    // Report 0: non-matching RPA, 2 bytes of adv data -> 26 bytes total.
    multiExt[4] = 0x13; multiExt[5] = 0x00; multiExt[6] = 0x01;
    memcpy(multiExt + 7, badRpa, 6);
    multiExt[4 + 23] = 2;
    // Report 1 at offset 30: matching RPA, 0 bytes of adv data -> 24 bytes total.
    multiExt[30] = 0x13; multiExt[31] = 0x00; multiExt[32] = 0x01;
    memcpy(multiExt + 33, rpaLe, 6);
    multiExt[30 + 23] = 0;

    uint8_t extracted[8][6] = {};
    assert(BTLEAdv::extractAdvRpas(multiExt, sizeof(multiExt), extracted, 8) == 2);
    assert(memcmp(extracted[0], badRpa, 6) == 0 && memcmp(extracted[1], rpaLe, 6) == 0);
    bool newly = false;
    auto *found = tbl.observeAdvEvent(multiExt, sizeof(multiExt), &newly);
    assert(found != nullptr && newly && memcmp(found->lastRpa, rpaLe, 6) == 0);

    // Num_Reports == 0 must return 0.
    multiExt[3] = 0;
    assert(BTLEAdv::extractAdvRpas(multiExt, sizeof(multiExt), extracted, 8) == 0);

    // Multi-report legacy 0x02 event (report 1 has rpa2Le).
    uint8_t multiLeg[4 + 12 + 10] = {};
    multiLeg[0] = 0x3e;
    multiLeg[1] = sizeof(multiLeg) - 2;
    multiLeg[2] = 0x02;
    multiLeg[3] = 2;
    multiLeg[4] = 0x00; multiLeg[5] = 0x01;
    memcpy(multiLeg + 6, badRpa, 6);
    multiLeg[4 + 8] = 2;  // dataLen=2 -> 9 + 2 + 1 = 12 bytes
    multiLeg[16] = 0x00; multiLeg[17] = 0x01;
    memcpy(multiLeg + 18, rpa2Le, 6);
    multiLeg[16 + 8] = 0;  // dataLen=0 -> 10 bytes
    assert(BTLEAdv::extractAdvRpas(multiLeg, sizeof(multiLeg), extracted, 8) == 2);
    assert(memcmp(extracted[1], rpa2Le, 6) == 0);

    // 6. Enhanced Connection Complete rewrite.
    uint8_t connEvt[33] = {};
    connEvt[0] = 0x3e;
    connEvt[1] = 31;
    connEvt[2] = 0x0a;
    connEvt[3] = 0x00;
    connEvt[7] = 0x01;
    memcpy(connEvt + 8, rpaLe, 6);
    assert(tbl.rewriteEnhancedConnComplete(connEvt, sizeof(connEvt)));
    assert(connEvt[7] == 0x02);
    assert(memcmp(connEvt + 8, idAddr, 6) == 0);
    assert(memcmp(connEvt + 20, rpaLe, 6) == 0);

    // 7. Table capacity: 16 entries succeed, 17th returns false.
    tbl.clear();
    for (uint8_t i = 0; i < BTLEAdv::SwIrkTable::kCap; ++i) {
        uint8_t addr[6] = {i, 1, 2, 3, 4, 5};
        assert(tbl.add(0x00, addr, irkLe));
    }
    uint8_t extraAddr[6] = {99, 1, 2, 3, 4, 5};
    assert(!tbl.add(0x00, extraAddr, irkLe));
    assert(tbl.count() == BTLEAdv::SwIrkTable::kCap);

    // 8. FAL Command Completes: ours are swallowed (opcode 0x0000), bluetoothd's pass, in send order per opcode.
    {
        BTLEAdv::FalCommandQueue q {};
        const uint8_t id[6] = {1, 2, 3, 4, 5, 6};
        const uint8_t rpa[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
        // bluetoothd's 0x2011 already in flight, then ours, then bluetoothd's next one.
        assert(q.push(BTLEAdv::kOpFalAdd, false, 100));
        assert(q.push(BTLEAdv::kOpFalAdd, true, 110, 0, id, rpa));
        assert(q.push(BTLEAdv::kOpFalRemove, true, 115, 0, id, rpa));
        assert(q.push(BTLEAdv::kOpFalAdd, false, 120));
        assert(q.oursPending() == 2);
        BTLEAdv::FalCommandQueue::Item own {};
        uint8_t st = 0xff;
        uint8_t cc[6] = {0x0e, 0x04, 0x01, 0x11, 0x20, 0x00};
        size_t len = 6;
        assert(q.take(cc, &len, 130, &own, &st) == 1 && len == 6 && cc[3] == 0x11);   // bluetoothd's first
        uint8_t cc2[6] = {0x0e, 0x04, 0x01, 0x11, 0x20, 0x07};
        len = 6;
        assert(q.take(cc2, &len, 131, &own, &st) == 2);                                // ours, refused
        assert(len == 5 && cc2[1] == 3 && cc2[3] == 0 && cc2[4] == 0 && cc2[2] == 0x01);
        assert(st == 0x07 && own.op == BTLEAdv::kOpFalAdd && memcmp(own.rpa, rpa, 6) == 0 && own.ours);
        uint8_t cc3[6] = {0x0e, 0x04, 0x01, 0x12, 0x20, 0x00};
        len = 6;
        assert(q.take(cc3, &len, 132, &own, &st) == 2 && st == 0);                     // our remove
        uint8_t cc4[6] = {0x0e, 0x04, 0x01, 0x11, 0x20, 0x00};
        len = 6;
        assert(q.take(cc4, &len, 133, &own, &st) == 1);                                // bluetoothd's second
        assert(q.count == 0 && q.swallowed == 2 && q.refused == 1);
        len = 6;
        assert(q.take(cc4, &len, 134, &own, &st) == 0);                                // nothing queued: passes
        uint8_t other[6] = {0x0e, 0x04, 0x01, 0x27, 0x20, 0x00};
        len = 6;
        assert(q.take(other, &len, 134, &own, &st) == 0);
        // A send that failed leaves the queue; unanswered ones expire.
        assert(q.push(BTLEAdv::kOpFalRemove, true, 200, 0, id, rpa));
        q.dropNewest(BTLEAdv::kOpFalRemove, true);
        assert(q.count == 0);
        assert(q.push(BTLEAdv::kOpFalAdd, true, 300, 0, id, rpa));
        q.expire(300 + BTLEAdv::FalCommandQueue::kExpiryNs + 1);
        assert(q.count == 0 && q.expired == 1);
        // Full: ours refused, bluetoothd's push out the oldest.
        for (uint8_t i = 0; i < BTLEAdv::FalCommandQueue::kCap; ++i)
            assert(q.push(BTLEAdv::kOpFalAdd, false, 400));
        assert(!q.push(BTLEAdv::kOpFalAdd, true, 401, 0, id, rpa));
        assert(q.push(BTLEAdv::kOpFalAdd, false, 401) && q.overflow == 1);
        q.reset();
        assert(q.count == 0 && q.swallowed == 2 && q.overflow == 1);
        // clearFalEntryIf only undoes the RPA it was given.
        BTLEAdv::SwIrkTable t {};
        assert(t.add(0, id, irkLe));
        t.commitFalAdd(0, id, rpa);
        const uint8_t newer[6] = {0x99, 0x22, 0x33, 0x44, 0x55, 0x66};
        t.clearFalEntryIf(0, id, newer);
        assert(t.findByIdentity(0, id)->injectedInFal);
        t.clearFalEntryIf(0, id, rpa);
        assert(!t.findByIdentity(0, id)->injectedInFal);
    }

    // 9. The Filter Accept List follows the RPA without another add from bluetoothd.
    {
        BTLEAdv::SwIrkTable t {};
        const uint8_t id[6] = {1, 2, 3, 4, 5, 6}, id2[6] = {9, 2, 3, 4, 5, 6};
        const uint8_t r1[6] = {1, 1, 1, 1, 1, 0x41}, r2[6] = {2, 2, 2, 2, 2, 0x42};
        uint8_t type = 0xff, addr[6] = {}, rpa[6] = {}, old[6] = {};
        bool removeOld = false;
        size_t at = 0;
        auto stale = [&] { at = 0; return t.nextStaleFal(at, type, addr, rpa, &removeOld, old); };
        // bluetoothd's add comes first, then the key, then the device's first RPA.
        t.noteFalIdentity(true, 0, id);
        t.noteFalIdentity(true, 0, id);
        assert(t.add(0, id, irkLe) && t.add(1, id2, irkLe) && !stale());
        t.commitResolvedRpa(0, id, r1);
        t.commitResolvedRpa(1, id2, r1);                                // not in bluetoothd's list: never offered
        assert(stale() && type == 0 && !memcmp(addr, id, 6) && !memcmp(rpa, r1, 6) && !removeOld);
        assert(!t.nextStaleFal(at, type, addr, rpa, &removeOld, old));  // each entry once per pass
        t.commitFalAdd(0, id, r1);
        assert(!stale());
        // The RPA changes.
        t.commitResolvedRpa(0, id, r2);
        assert(stale() && removeOld && !memcmp(old, r1, 6) && !memcmp(rpa, r2, 6));
        t.commitFalAdd(0, id, r2);
        // Refused with 0x0c: offered again. Refused for good (0x07, list full): only once something changes.
        t.falAddRefused(0, id, r2, 0x0c);
        assert(stale() && !removeOld && !memcmp(rpa, r2, 6));
        t.commitFalAdd(0, id, r2);
        t.falAddRefused(0, id, r2, 0x07);
        assert(!stale());
        t.noteFalIdentity(true, 1, id2);
        t.noteFalIdentity(false, 1, id2);                               // a place is free
        assert(stale());
        t.commitFalAdd(0, id, r2);
        t.falAddRefused(0, id, r2, 0x07);
        t.commitResolvedRpa(0, id, r1);                                 // a new RPA
        assert(stale());
        // The key is replaced: the address is still in the list. bluetoothd takes it out: nothing to follow.
        assert(t.remove(0, id) && t.add(0, id, irkLe) && t.commitResolvedRpa(0, id, r1) && stale());
        t.noteFalIdentity(false, 0, id);
        assert(!stale());
        // RPAs whose remove was refused stay owed, once each, unless they're wanted again.
        uint8_t left[BTLEAdv::SwIrkTable::kLeftoverCap][6] = {};
        t.addLeftover(r2);
        t.addLeftover(r2);
        t.addLeftover(r1);
        t.commitFalAdd(0, id, r2);
        t.addLeftover(r2);
        assert(t.takeLeftovers(left) == 1 && !memcmp(left[0], r1, 6) && t.takeLeftovers(left) == 0);
        for (uint8_t i = 0; i < BTLEAdv::SwIrkTable::kLeftoverCap + 2; ++i) {
            const uint8_t x[6] = {i, 7, 7, 7, 7, 0x47};
            t.addLeftover(x);
        }
        assert(t.takeLeftovers(left) == BTLEAdv::SwIrkTable::kLeftoverCap);
        // Emptying the list forgets the addresses but not the keys; clearing the keys not the addresses.
        t.noteFalIdentity(true, 0, id);
        t.addLeftover(r1);
        t.clearFal();
        assert(!t.identityInFal(0, id) && !t.leftoverCount && t.count() == 2 && !t.findByIdentity(0, id)->injectedInFal);
        t.noteFalIdentity(true, 0, id);
        t.clear();
        assert(t.identityInFal(0, id) && !t.count());
        t.reset();
        assert(!t.identityInFal(0, id));
        // More addresses than places: the extra one isn't followed, nothing else breaks.
        for (uint8_t i = 0; i <= BTLEAdv::SwIrkTable::kFalCap; ++i) {
            const uint8_t x[6] = {i, 8, 8, 8, 8, 8};
            t.noteFalIdentity(true, 0, x);
            assert(t.identityInFal(0, x) == (i < BTLEAdv::SwIrkTable::kFalCap));
        }
        // The queue hands bluetoothd's own entries back with their address and status, and never expires early.
        BTLEAdv::FalCommandQueue q {};
        assert(q.push(BTLEAdv::kOpFalAdd, false, 100, 1, id) && q.push(BTLEAdv::kOpFalAdd, false, 100));
        q.expire(99);
        assert(q.count == 2 && q.expired == 0);
        uint8_t cc[6] = {0x0e, 0x04, 0x01, 0x11, 0x20, 0x0c}, st = 0;
        size_t len = 6;
        BTLEAdv::FalCommandQueue::Item own {};
        assert(q.take(cc, &len, 101, &own, &st) == 1 && len == 6 && cc[3] == 0x11 && st == 0x0c);
        assert(!own.ours && own.hasIdentity && own.idType == 1 && !memcmp(own.idAddr, id, 6) && q.refused == 0);
        assert(q.take(cc, &len, 101, &own, &st) == 1 && !own.hasIdentity);
    }

    // 10. An address that belongs to no key is tried once, until there is a new key.
    {
        BTLEAdv::SwIrkTable t {};
        const uint8_t id[6] = {1, 2, 3, 4, 5, 6}, id2[6] = {9, 2, 3, 4, 5, 6};
        uint8_t other[16];
        for (int i = 0; i < 16; ++i)
            other[i] = uint8_t(irkLe[i] ^ 0x5a);
        const uint8_t a[6] = {1, 1, 1, 1, 1, 0x41}, notRpa[6] = {1, 1, 1, 1, 1, 0xc1}, zero[6] = {};
        assert(!t.misses.contains(a) && t.add(0, id, irkLe));
        t.misses.note(a, t.misses.generation);
        t.misses.note(notRpa, t.misses.generation);
        t.misses.note(zero, t.misses.generation);
        assert(t.misses.contains(a) && !t.misses.contains(notRpa));
        // The same key again changes nothing. A new key, or a new value of a key, may fit the address after all.
        uint32_t before = t.misses.generation;
        assert(t.add(0, id, irkLe) && t.misses.contains(a) && t.misses.generation == before);
        assert(t.add(0, id, other) && !t.misses.contains(a) && t.misses.generation != before);
        // An answer from the keys before that comes too late to count.
        t.misses.note(a, before);
        assert(!t.misses.contains(a));
        t.misses.note(a, t.misses.generation);
        before = t.misses.generation;
        assert(t.add(1, id2, irkLe) && !t.misses.contains(a) && t.misses.generation != before);
        // A key less can't make an address fit.
        t.misses.note(a, t.misses.generation);
        assert(t.remove(1, id2) && t.misses.contains(a));
        t.clear();
        assert(!t.misses.contains(a));
        // Each of the 128 places is used, the oldest of a set goes first, and noting one twice takes one place.
        for (unsigned set = 0; set < BTLEAdv::RpaMisses::kSets; ++set)
            for (unsigned way = 0; way < BTLEAdv::RpaMisses::kWays; ++way) {
                const uint8_t x[6] = {uint8_t(set), uint8_t(way), 7, 7, 7, 0x47};
                t.misses.note(x, t.misses.generation);
                t.misses.note(x, t.misses.generation);
            }
        for (unsigned set = 0; set < BTLEAdv::RpaMisses::kSets; ++set)
            for (unsigned way = 0; way < BTLEAdv::RpaMisses::kWays; ++way) {
                const uint8_t x[6] = {uint8_t(set), uint8_t(way), 7, 7, 7, 0x47};
                assert(t.misses.contains(x));
            }
        const uint8_t fifth[6] = {3, 200, 7, 7, 7, 0x47}, oldest[6] = {3, 0, 7, 7, 7, 0x47}, next[6] = {3, 1, 7, 7, 7, 0x47};
        t.misses.note(fifth, t.misses.generation);
        assert(t.misses.contains(fifth) && !t.misses.contains(oldest) && t.misses.contains(next));
        // It never hides a device: only addresses that fit no key are noted.
        assert(t.add(0, id, irkLe) && t.commitResolvedRpa(0, id, a) && t.findCachedRpa(a) && !t.misses.contains(a));
    }

    std::puts("PASS: btleadv_swirk");
    return 0;
}
