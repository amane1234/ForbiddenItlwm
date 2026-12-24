#!/usr/bin/env python3
"""sendSetup() of BTLEAdvFixup/kern_start.cpp, run as it is in the source with a simulated controller: Linux's defaults go
out one at a time, each answered before the next, and where patched_device_request and rewriteCompletion use them."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
src = (root / "BTLEAdvFixup/kern_start.cpp").read_text()
start = src.index("static void sendSetup(")
code = src[start:src.index("\n}\n", start) + 3]
request = src[src.index("    bool legacyScanAddress = false;\n    unsigned remoteReads"):]
# bluetoothd's command is noted first, the defaults go out next, then everything else and the command itself
assert request.index("BTLEAdv::setupCommand(") < request.index("sendSetup(that, provider, request, timeout);") < \
    request.index("retryResolution(that") < request.index("result = FunctionCast(patched_device_request, orig_device_request)(that, provider, request, data")
assert request.index("const int product = usbProduct(that);") < request.index("IOSimpleLockLock(lengthLock);")   # it takes a lock
done = src[src.index("static void rewriteCompletion("):]
assert done.index("BTLEAdv::setupEvent(") < done.index("if (bytesTransferred >= 6) {") and \
    done.index("BTLEAdv::rewriteEvent(") < done.index("BTLEAdv::setupRealValues(")
assert 'linuxSetup = !checkKernelArgument("-btleadvnolinux");' in src

program = r'''
#include <BTLEAdvSetup.hpp>
#include <cassert>
#include <cstdio>
#include <map>
#include <string>
#include <vector>
typedef int IOReturn;
enum { kIOReturnSuccess = 0 };
struct IOService {};
namespace StandardUSB { struct DeviceRequest {}; }
static bool locked;
static int lockObject, *lengthLock = &lockObject;
static void IOSimpleLockLock(int *) { assert(!locked); locked = true; }
static void IOSimpleLockUnlock(int *) { assert(locked); locked = false; }
static std::map<std::string, uint32_t> notes;
static void noteHook(const char *key, uint32_t value) { assert(!locked); notes[key] = value; }
static uint32_t bumpCounter(uint32_t &c) { return ++c; }
static uint32_t extraFailures, setupTimeouts;
static uint64_t now = 5000000000ULL;
static uint64_t nowNanoseconds() { return now; }
static BTLEAdv::SetupState setupState;
static std::vector<uint16_t> sent;
static int answerAfter, usbFails;
static void answer() {
    uint8_t e[6] = {0x0e, 4, 1, uint8_t(setupState.waiting), uint8_t(setupState.waiting >> 8), 0}; size_t n = 6;
    assert(BTLEAdv::setupEvent(setupState, e, &n, now) && n == 5);
}
static int pending = -1;
static void IOSleep(unsigned ms) { assert(!locked); now += ms * 1000000ULL; if (pending > 0 && !--pending) answer(); }
static IOReturn sendExtra(void *, IOService *, const StandardUSB::DeviceRequest &, const uint8_t *b, size_t n, uint32_t) {
    assert(!locked && n == size_t(b[2]) + 3);
    if (usbFails) return -1;
    assert(pending <= 0); sent.push_back(uint16_t(b[0] | b[1] << 8)); pending = answerAfter;
    return kIOReturnSuccess;
}
@CODE@
int main() {
    typedef std::vector<uint16_t> Sent;
    StandardUSB::DeviceRequest r;
    const auto go = [&] { sent.clear(); pending = -1; sendSetup(nullptr, nullptr, r, 0); return sent; };
    BTLEAdv::setupStart(setupState, true, 0x26);
    answerAfter = 3; assert(go() == (Sent{0x2024, 0x2031, 0x080f, 0x0c16}) && go().empty() && !setupTimeouts);
    // no answer: only one out, and the rest once it is given up
    BTLEAdv::setupReset(setupState); answerAfter = 1000;
    uint64_t before = now; assert(go() == Sent{0x2024} && now - before == 30000000ULL && setupTimeouts == 1 && go().empty());
    now += 2000000000ULL; uint8_t e[6] = {0x3e, 4, 2}; size_t n = 6; BTLEAdv::setupEvent(setupState, e, &n, now);
    answerAfter = 1; assert(go() == (Sent{0x2031, 0x080f, 0x0c16}));
    // refused by USB: nothing is waited for
    BTLEAdv::setupReset(setupState); usbFails = 1; before = now; assert(go().empty() && now == before && extraFailures == 4 && !setupState.waiting);
    usbFails = 0; BTLEAdv::setupReset(setupState); const uint8_t theirs[7] = {0x24, 0x20, 4, 27, 0, 0x48, 1};
    BTLEAdv::setupCommand(setupState, theirs, 7); assert(go() == (Sent{0x2031, 0x080f, 0x0c16}) && notes["BTLEAdvSetupTheirs"] == 1);
    BTLEAdv::setupStart(setupState, false, 0x26); assert(go().empty());
    puts("Linux's defaults on their way to the controller: passed (host only)");
}
'''
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-btsetup-") as directory:
    test, output = Path(directory) / "test.cpp", Path(directory) / "test"
    test.write_text(program.replace("@CODE@", code))
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-w", "-I" + str(root / "BTLEAdvFixup"), "-fsanitize=address,undefined",
                    str(test), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)

# A command without LE Coded PHY goes instead of the original, never beside it, and its buffer is freed exactly once
assert request.index("sendReplaced(that, provider, request, without") < request.index("if (!replaced)\n        result = ")
swap = src[src.index("static bool sendReplaced("):]
swap = swap[:swap.index("\n}\n")]
assert swap.index("if (!ctx || result != kIOReturnSuccess) {") < swap.index("IOFree(ctx, sizeof(*ctx));", swap.index("FunctionCast("))
assert "ctx->originalLength = uint32_t(originalLength);" in swap and "length = uint32_t(originalLength);" in swap

# -btleadvusbidle: off without its flag, asked before each read, and never with a lock held across a call into the USB stack
idle = src[src.index("static void applyIdlePolicy("):]
idle = idle[:idle.index("\n}\n")]
for call in ("pipe->getIdlePolicy()", "->setIdlePolicy(BTLEAdv::kIdleInterfaceMS)", "pipe->setIdlePolicy(policy)"):
    before = idle[:idle.index(call)]
    assert before.count("IOSimpleLockLock(lengthLock);") == before.count("IOSimpleLockUnlock(lengthLock);")
assert 'usbIdle = checkKernelArgument("-btleadvusbidle");' in src
io = src[src.index("static IOReturn patched_pipe_io("):]
assert io.index("if (usbIdle && completion && dataBuffer && lengthLock)\n        applyIdlePolicy(that);") < io.index("FunctionCast(patched_pipe_io")
# Every page of every program: the file's name before its whole path
page = src[src.index("static void patched_cs_validate_page("):]
assert page.index("vnode_getname(vp)") < page.index("vnode_putname(name)") < page.index("vn_getpath(vp")
