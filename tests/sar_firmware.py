#!/usr/bin/env python3
"""The BIOS's transmit power limits reach the firmware: ItlSar::commandV5() against the version each bundled firmware
names for REDUCE_TX_POWER_CMD. The driver once took "the firmware names a version" for "unknown layout" and never sent
them."""
from pathlib import Path
import struct
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
assert "if (!ItlSar::commandV5(version, isset(sc->sc_ucode_api, IWX_UCODE_TLV_API_REDUCE_TX_POWER_BIT)))" in source


def tlvs(image):
    at = 88
    while at + 8 <= len(image):
        kind, size = struct.unpack_from("<II", image, at)
        yield kind, image[at + 8:at + 8 + size]
        at += 8 + (size + 3 & ~3)


def command(image):
    """The version of REDUCE_TX_POWER_CMD (group 1, 0x9f; 99: none named) and whether API bit 45 is set"""
    version, api = 99, False
    for kind, body in tlvs(image):
        if kind == 48:
            for i in range(0, len(body) - 3, 4):
                if body[i] == 0x9f and body[i + 1] == 1:
                    version = body[i + 2]
        elif kind == 29 and struct.unpack_from("<I", body)[0] == 1:
            api = bool(struct.unpack_from("<I", body, 4)[0] >> 13 & 1)
    return version, api


cases = {path.name: command(path.read_bytes()) for path in sorted((root / "itlwm/firmware").glob("iwlwifi-*.ucode"))
         if path.name.split("-")[1] in ("cc", "Qu", "QuZ", "so", "ty")}
assert "iwlwifi-cc-a0-68.ucode" in cases
with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-sar-") as directory:
    src, out = Path(directory) / "test.cpp", Path(directory) / "test"
    src.write_text("#include <ItlSar.hpp>\n#include <cassert>\nint main() {\n" + "".join(
        f"    assert(ItlSar::commandV5({version}, {str(api).lower()}) == {str(version == 5).lower()});   // {name}\n"
        for name, (version, api) in cases.items()) +
        "    assert(ItlSar::commandV5(99, true) && !ItlSar::commandV5(99, false) && !ItlSar::commandV5(5, false));\n}\n")
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"), str(src), "-o", str(out)], check=True)
    subprocess.run([str(out)], check=True)
sent = [name for name, (version, _) in cases.items() if version == 5]
print(f"BIOS transmit power limits: sent to {len(sent)} of {len(cases)} bundled firmware files, the AX200's among them")
