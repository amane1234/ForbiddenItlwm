#!/usr/bin/env python3
"""The card stopped because it was too hot starts again after 5 s, unless Wi-Fi was turned off or restarted meanwhile."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()


def function(marker):
    at = source.index(marker)
    return source[at:source.index("\n}\n", at) + 3]


note = source[source.index("IWX_CT_KILL_NOTIFICATION): {"):]
note = note[:note.index("break;")]
assert note.index("IWX_FLAG_HW_ERR") < note.index("&sc->init_task") < note.index("ctKillRest(sc)")
assert "timeout_free(&ctKillTimer)" in source and "timeout_set(&ctKillTimer, ctKillTimeout, sc)" in source

program = r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#define IFF_UP 1
#define IFF_RUNNING 0x40
#define IWX_FLAG_HW_ERR 1
#define IWX_FLAG_RFKILL 2
#define IWX_FLAG_SHUTDOWN 4
#define XYLog(...) ((void)0)
#define DEVNAME(sc) ""
#define ENXIO 6
struct ItlIwx;
struct _ifnet { int if_flags; };
struct iwx_softc { ItlIwx *that; int sc_flags, sc_generation, init_task; struct { _ifnet ic_if; } sc_ic; };
struct IORegistryEntry { static IORegistryEntry *getRegistryRoot() { static IORegistryEntry e; return &e; } void setProperty(const char *, uint64_t, unsigned) {} };
typedef int CTimeout;
static CTimeout *ctKillTimer;
static uint32_t ctKills;
static bool awdlStopping;
static int armed, queued, systq;
static void timeout_add_msec(CTimeout **, int ms) { armed = ms; }
static void task_add(int, int *) { queued++; }
struct ItlIwx { static void ctKillTimeout(void *); };
@CODE@
int main() {
    iwx_softc s = {}; CTimeout timer; int &flags = s.sc_ic.ic_if.if_flags;
    ctKillRest(&s); assert(!armed);             // not attached yet
    ctKillTimer = &timer; ctKillRest(&s); assert(armed == 5000 && ctKills == 2);
    flags = IFF_UP; ItlIwx::ctKillTimeout(&s); assert(queued == 1);
    flags = 0; ItlIwx::ctKillTimeout(&s);
    flags = IFF_UP | IFF_RUNNING; ItlIwx::ctKillTimeout(&s);
    flags = IFF_UP; s.sc_flags = IWX_FLAG_SHUTDOWN; ItlIwx::ctKillTimeout(&s);
    s.sc_flags = IWX_FLAG_RFKILL; ItlIwx::ctKillTimeout(&s);
    s.sc_flags = 0; awdlStopping = true; ItlIwx::ctKillTimeout(&s); assert(queued == 1);
    armed = 0; ctKillRest(&s); assert(!armed);
    puts("rest after the critical temperature: passed (host only)");
}
"""
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-heat-") as directory:
    test, output = Path(directory) / "test.cpp", Path(directory) / "test"
    test.write_text(program.replace("@CODE@", function("static void ctKillRest(struct iwx_softc *sc)") +
                                    function("void ItlIwx::\nctKillTimeout(")))
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-w", "-fsanitize=address,undefined", str(test), "-o", str(output)], check=True)
    subprocess.run([str(output)], check=True)
