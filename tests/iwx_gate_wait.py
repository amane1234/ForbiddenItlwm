"""iwx_wait_notification: one more turn for the interrupt handler after a late wakeup (#215)."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
start = source.index("int ItlIwx::\niwx_wait_notification(")
body = source[start:source.index("\n}\n", start) + 3]

program = r'''
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <deque>

using AbsoluteTime = uint64_t;
enum { THREAD_AWAKENED, THREAD_TIMED_OUT, THREAD_INTERRUPTED };
enum { THREAD_UNINT, kMillisecondScale };
static void clock_interval_to_deadline(uint32_t, int, uint64_t *) {}
struct iwx_softc { int sc_generation = 1; };

struct Wake { int result; bool answers; bool restarts; };
struct Gate {
    iwx_softc *sc; int *value; std::deque<Wake> wakes; unsigned sleeps = 0;
    int commandSleep(void *, AbsoluteTime, int) {
        assert(!wakes.empty());
        const Wake w = wakes.front();
        wakes.pop_front();
        ++sleeps;
        if (w.answers) *value |= 1;
        if (w.restarts) ++sc->sc_generation;
        return w.result;
    }
};
struct ItlIwx {
    Gate gate;
    Gate *getMainCommandGate() { return &gate; }
    int iwx_wait_notification(iwx_softc *, int *, int, uint32_t);
};
''' + body + r'''
static void check(std::deque<Wake> wakes, int expected, unsigned sleeps) {
    iwx_softc sc;
    int value = 0;
    ItlIwx driver{{&sc, &value, wakes}};
    assert(driver.iwx_wait_notification(&sc, &value, 1, 3000) == expected);
    assert(driver.gate.sleeps == sleeps);
}

int main() {
    const Wake late{THREAD_TIMED_OUT, false, false};
    check({{THREAD_AWAKENED, true, false}}, 0, 1);
    check({late, {THREAD_AWAKENED, true, false}}, 0, 2);   // the pending interrupt gets its turn
    check({late, late}, EWOULDBLOCK, 2);                   // a silent card: one extra sleep only
    check({{THREAD_TIMED_OUT, true, false}}, 0, 1);
    check({late, {THREAD_AWAKENED, false, true}}, ENXIO, 2);
    check({{THREAD_INTERRUPTED, false, false}}, EINTR, 1);
    puts("iwx command gate wait: passed");
}
'''

with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-gatewait-") as directory:
    src = Path(directory) / "test.cpp"
    src.write_text(program)
    output = Path(directory) / "test"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-fsanitize=address,undefined", str(src), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True, timeout=10)
