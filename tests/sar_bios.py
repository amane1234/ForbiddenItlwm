#!/usr/bin/env python3
"""The controller's readers of the BIOS's transmit power tables (AirportItlwmV2.cpp) on ACPI packages as IOKit hands them
over: the right package is picked, one with something else than numbers in it is refused, and nothing is half read."""
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
source = Path(sys.argv[1] if len(sys.argv) > 1 else root / "ForbiddenItlwm/AirportItlwmV2.cpp").read_text()
start = source.index("extern void itlSarSetBios(")
code = source[start:source.index("#endif", start)]

program = r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>
#include <ItlSar.hpp>
typedef int IOReturn;
#define kIOReturnSuccess 0
struct OSObject { virtual ~OSObject() {} void release() { --released; } static int released; };
int OSObject::released;
struct OSNumber : OSObject { uint64_t v; explicit OSNumber(uint64_t n) : v(n) {} uint64_t unsigned64BitValue() const { return v; } };
struct OSArray : OSObject {
    std::vector<OSObject *> items;
    unsigned getCount() const { return unsigned(items.size()); }
    OSObject *getObject(unsigned i) const { return i < items.size() ? items[i] : nullptr; }
};
#define OSDynamicCast(type, object) (dynamic_cast<type *>(static_cast<OSObject *>(object)))
struct IOACPIPlatformDevice : OSObject {
    OSObject *wrds = nullptr, *wgds = nullptr;
    IOReturn evaluateObject(const char *name, OSObject **out) {
        OSObject *o = !strcmp(name, "WRDS") ? wrds : wgds;
        if (!o) return -1;
        ++released;
        *out = o;
        return kIOReturnSuccess;
    }
};
struct IOPCIDevice {
    IOACPIPlatformDevice *acpi = nullptr;
    std::string power;
    OSObject *getProperty(const char *) { return acpi; }
    void setProperty(const char *, const char *text) { power = text; }
};
static bool PE_parse_boot_argn(const char *, void *, size_t) { return false; }
@CODE@
static uint8_t limits[2][5];
static ItlSar::Geo region;
static int limitCalls, geoCalls;
void itlSarSetBios(const uint8_t sub[2][5]) { memcpy(limits, sub, 10); ++limitCalls; }
void itlSarSetGeo(const ItlSar::Geo &geo) { region = geo; ++geoCalls; }

static std::vector<std::unique_ptr<OSObject>> all;
template <typename T, typename... A> static T *make(A... a) { T *t = new T(a...); all.emplace_back(t); return t; }
static OSArray *package(std::vector<OSObject *> items) { OSArray *a = make<OSArray>(); a->items = items; return a; }
static OSArray *numbers(std::vector<uint64_t> head, unsigned counting, uint64_t first = 1) {
    OSArray *a = make<OSArray>();
    for (uint64_t v : head) a->items.push_back(make<OSNumber>(v));
    for (unsigned i = 0; i < counting; i++) a->items.push_back(make<OSNumber>(first + i));
    return a;
}
static OSNumber *n(uint64_t v) { return make<OSNumber>(v); }
static std::string read(OSObject *wrds, OSObject *wgds = nullptr) {
    static IOACPIPlatformDevice acpi;
    IOPCIDevice pci;
    acpi.wrds = wrds; acpi.wgds = wgds; pci.acpi = &acpi;
    memset(limits, 0, sizeof(limits)); region = {}; limitCalls = geoCalls = 0;
    itlSarReadBios(&pci);
    assert(OSObject::released == 0 && limitCalls == int(!pci.power.empty()));
    return pci.power;
}

int main() {
    // every revision; another domain's package in front of it is passed over
    const unsigned values[] = {10, 22, 44, 48}, second[] = {6, 12, 12, 13};
    for (unsigned rev = 0; rev < 4; rev++) {
        const std::string text = "limits (WRDS revision " + std::to_string(rev) + "), corrections per region (WGDS) none: -1";
        assert(read(package({n(rev), numbers({9, 1}, values[rev], 100), numbers({7, 1}, values[rev])})) == text);
        assert(limits[0][0] == 1 && limits[0][4] == 5 && limits[1][0] == second[rev] && !geoCalls);
        assert(read(package({n(rev + 1), numbers({7, 1}, values[rev])})).empty() && read(package({n(rev), numbers({7, 0}, values[rev])})).empty());
    }
    // the first of two; the one with more values decides, also when the table's revision is not its own
    assert(!read(package({n(0), numbers({7, 1}, 10), numbers({7, 1}, 10, 50)})).empty() && limits[0][0] == 1);
    assert(read(package({n(0), numbers({7, 1}, 10), numbers({7, 1}, 22)})).empty());
    // not a number: in the values, the flags, the domain, the revision; too long; no packages; no table
    for (unsigned at : {0u, 1u, 2u, 11u}) {
        OSArray *bad = numbers({7, 1}, 10);
        bad->items[at] = make<OSArray>();
        assert(read(package({n(0), bad})).empty());
    }
    assert(read(package({make<OSArray>(), numbers({7, 1}, 10)})).empty() && read(package({n(0), numbers({7, 1}, 90)})).empty());
    assert(read(package({n(0), n(7)})).empty() && read(package({n(0)})).empty() && read(package({})).empty() && read(n(0)).empty() && read(nullptr).empty());
    assert(read(package({n(0), numbers({7, 1}, 10, 250)})).empty());
    // the corrections: the first package that can be read
    OSArray *wrds = package({n(0), numbers({7, 1}, 10)}), *broken = numbers({7}, 18);
    broken->items[4] = make<OSArray>();
    assert(read(wrds, package({n(1), broken, numbers({1}, 18), numbers({7}, 18, 30)})) ==
           "limits (WRDS revision 0), corrections per region (WGDS) revision 1" && geoCalls == 1 && region.count == 3 && region.profiles[0][0].max == 30);
    assert(read(wrds, package({n(4), numbers({7, 8}, 96)})).back() == '4' && region.count == 8);
    assert(read(wrds, package({n(4), numbers({7, 8}, 97)})).back() == '1' && !geoCalls);
    puts("BIOS transmit power tables from ACPI packages: passed (host only)");
}
"""
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-bios-") as directory:
    test = Path(directory) / "test.cpp"
    test.write_text(program.replace("@CODE@", code))
    for name, flags in (("c", []), ("rust", ["-DITL_RUST", str(root / "ForbiddenCoreRust/target/obj/itl_core.o")])):
        output = Path(directory) / name
        subprocess.run(["xcrun", "clang++", "-std=c++14", "-w", "-I" + str(root / "include"), "-fsanitize=address,undefined",
                        str(test), *flags, "-o", str(output)], check=True)
        subprocess.run([str(output)], check=True)
