#!/usr/bin/env python3
"""Regression checks on BTLEAdvFixup/kern_start.cpp -btleadvswirk locking and fast paths.

Verifies:
- matchSnapshot / AES-128 RPA matching never runs while lengthLock is held
- rewriteCompletion skips acquiring lengthLock when !patchIrkList && !delayed->lengthWrapped
- swConnRewrote checks buffer->writeBytes(0, event, size) == size before bumping counter
- table-full add settles marker with 0x07 (Memory Capacity Exceeded) and bumps BTLEAdvSwIrkFull
"""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
src = (root / "BTLEAdvFixup/kern_start.cpp").read_text()

def extract(sig: str) -> str:
    pos = 0
    while True:
        start = src.index(sig, pos)
        semi = src.find(";", start)
        brace = src.find("{", start)
        if brace != -1 and (semi == -1 or brace < semi):
            break
        pos = start + len(sig)
    depth = 0
    for i in range(start, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start:i + 1]
    raise RuntimeError(f"failed to extract {sig}")

rc = extract("static void rewriteCompletion(")

# 1. No observeAdvEvent or matchRpa under lengthLock in rewriteCompletion.
assert "observeAdvEvent(" not in rc, "observeAdvEvent must not be called in rewriteCompletion (use unlocked matchSnapshot)"
assert "matchSnapshot(" in rc
# Every matchSnapshot call in rewriteCompletion must happen when lengthLock is NOT held.
lock_depth = 0
for line in rc.splitlines():
    if "IOSimpleLockLock(lengthLock)" in line:
        lock_depth += 1
    if "matchSnapshot(" in line:
        assert lock_depth == 0, f"matchSnapshot called while lengthLock held: {line}"
    if "IOSimpleLockUnlock(lengthLock)" in line:
        lock_depth -= 1
        assert lock_depth >= 0

# 2. Fast-path: default -btleadv (!patchIrkList && !delayed->lengthWrapped) skips lengthLock.
assert "if (!falSwallowed && (patchIrkList || delayed->lengthWrapped))" in rc
assert "bool look = delayed->lengthWrapped || ((patchScanning || patchSwIrk) && status == kIOReturnSuccess);" in rc

# 3. swConnRewrote checks writeBytes return value before bumping BTLEAdvSwIrkConnRewrites.
assert "if (buffer->writeBytes(0, event, size) == size)" in rc

# 4. Table-full handling and kIrkClear FAL cleanup in sendIrkTranslation.
sit = extract("static IOReturn sendIrkTranslation(")
assert "settleIrkMarker(irkQueue, slot, 0x07, BTLEAdv::kOpReadLocalVersion)" in sit
assert 'noteHook("BTLEAdvSwIrkFull", bumpCounter(swIrkFull))' in sit
assert sit.index("snapshotFalRpas(") < sit.index("swIrkTable.clear();")

# 5. FAL add uses prepareFalAdd / commitFalAdd and gates clearFalEntry on removedOld.
pdr = extract("static IOReturn patched_device_request(")
assert "swIrkTable.prepareFalAdd(" in pdr
inj = extract("static void injectOwnFal(")
assert "injectOwnFal(" in pdr
# commitFalAdd before the add goes out (its Command Complete can arrive first), refused adds undone by RPA.
assert inj.index("BTLEAdv::kOpFalRemove") < inj.index("swIrkTable.commitFalAdd(") < inj.index("BTLEAdv::kOpFalAdd")
assert "swIrkTable.clearFalEntryIf(idType, idAddr, rpa)" in inj

# 6. Every own FAL command is queued before it goes out; bluetoothd's own FAL commands are queued too.
own = extract("static bool sendOwnFal(")
assert own.index("waitOwnFalAnswered()") < own.index("falQueue.push(") < own.index("sendExtra(")
assert "falQueue.dropNewest(op, true)" in own
assert "sendExtra(that, provider, request, falCmd" not in src, "raw FAL extras bypass FalCommandQueue"
assert "sendExtra(that, provider, request, rmCmd" not in src
assert pdr.index("falQueue.push(forwardOp, false") < pdr.index("result = FunctionCast(patched_device_request, orig_device_request)(that, provider, request, data")
assert "falQueue.take(event, &rewritten" in rc
assert "swIrkTable.falAddRefused(own.idType, own.idAddr, own.rpa, falStatus)" in rc
# 7. IRK clear removes are paced and the marker waits for them.
assert sit.index("removeOwnFal(") < sit.index("waitOwnFalAnswered();") < sit.index("kIrkMarker")

# 8. Owed commands go out before bluetoothd's own scan, connection or advertising start.
forward = pdr.index("result = FunctionCast(patched_device_request, orig_device_request)(that, provider, request, data")
assert pdr.index("BTLEAdv::startsActivity(") < pdr.index("refreshOwnFal(") < pdr.index("retryResolution(") < forward
assert forward < pdr.index("BTLEAdv::noteScan(")
retry = extract("static void retryResolution(")
assert retry.index("resolutionRetry.begin(") < retry.index("&irkResolutionOn, true") < retry.index("sendExtra(")
assert "irkWantsEvents(irkQueue) || resolutionRetry.inFlight" in rc, "the retry's own answer must be looked at"
# 9. The clock for an expiry is read with lengthLock held, or it can be older than what it's compared with.
io = extract("static IOReturn patched_pipe_io(")
assert io.index("IOSimpleLockLock(lengthLock)") < io.index("nowNanoseconds()") < io.index("BTLEAdv::wrapRead(")
assert "extraRemoteReads(lengthState, hci, hciLength, nowNanoseconds())" in pdr
# 10. An address no key fits is looked up before the keys are tried, and noted with the generation of the keys it was
# tried with, read in the same hold of the lock as the keys.
first = rc[:rc.index("matchSnapshot(")]
assert first.index("IOSimpleLockLock(lengthLock);\n                        const uint32_t generation") \
    < first.index("misses.contains(rpas[ri])") < first.index("snapshotKeys(")
assert "swIrkTable.misses.note(rpas[ri], generation)" in rc
# 11. The controller's pipe: forgotten before any pipe is made at its address, kept only when making it worked.
for sig in ("static bool patched_init_pipe(", "static bool patched_init_pipe_config("):
    made = extract(sig)
    assert made.index("forgetInterruptPipe(that);") < made.index("FunctionCast(") < made.index("if (result)") \
        < made.index("captureInterruptPipe(that, descriptor, device);")
assert "__atomic_compare_exchange_n(&interruptPipe, &expected, nullptr" in extract("static void forgetInterruptPipe(")
assert src.count("interruptPipe") == src.count("&interruptPipe,") + 1, "interruptPipe is only touched atomically"

print("btleadv_swirk_locking: unlocked AES-128, fast-path lock skip, FAL state machine, table-full, FAL answer ownership and pacing passed")
