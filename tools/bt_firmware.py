#!/usr/bin/env python3
"""Puts Linux's current Bluetooth firmware into a source tree of IntelBluetoothFirmware, the kext that loads it.

    git clone https://github.com/OpenIntelWireless/IntelBluetoothFirmware
    python3 tools/bt_firmware.py IntelBluetoothFirmware            # the AX201 (files ibt-19-*)
    python3 tools/bt_firmware.py IntelBluetoothFirmware --check    # only compare

Then build that project's IntelBluetoothFirmware target with Xcode, as its own instructions say. Its tree has the AX201's
firmware from the end of 2019. The files come from linux-firmware (Intel's, under the license named there). Every one is
read through before it is written: it has to be a whole firmware for the same loader, and newer than the one it replaces.
`git checkout IntelBluetoothFirmware/fw` in that tree undoes it. Not tested on hardware: keep the kext you have now."""
import argparse
import re
import struct
import sys
import urllib.request
import zlib
from pathlib import Path

SOURCE = "https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain"
HEADER = 644        # the signed header in front of the commands (RSA_HEADER_LEN)
WRITE_BOOT_PARAMS = 0xfc0e


class Bad(Exception):
    pass


def firmware_version(data):
    """(year, week, build) of an .sfi file: a run of HCI commands, one of which names the version."""
    at, version = 0, None
    if len(data) <= HEADER:
        raise Bad("too short for a firmware")
    while at + 3 <= len(data):
        opcode, length = struct.unpack_from("<HB", data, at)
        if opcode == WRITE_BOOT_PARAMS and version is None:
            if length < 7 or at + 10 > len(data):
                raise Bad("no version in it")
            build, week, year = data[at + 7:at + 10]
            if not (1 <= week <= 53 and 15 <= year <= 60):
                raise Bad("no version in it")
            version = (2000 + year, week, build)
        at += 3 + length
    if version is None:
        raise Bad("no version in it")
    # What is sent after the header has to be whole commands, in groups that fill up 4 bytes, as the loader sends them.
    at = HEADER
    while at + 3 <= len(data):
        at += 3 + data[at + 2]
    if at != len(data) or (len(data) - HEADER) % 4:
        raise Bad("it ends in the middle of a command")
    return version


def check_settings(data):
    """A .ddc file: records of a length, an ID of two bytes and a value."""
    at = 0
    while at < len(data):
        if data[at] < 2:
            raise Bad("a settings record without an ID")
        at += 1 + data[at]
    if not data or at != len(data):
        raise Bad("it ends in the middle of a settings record")


def check_unpacks(data):
    # The kext makes a buffer of 4 times the compressed size.
    if len(data) > 4 * len(zlib.compress(data)):
        raise Bad("too large for the kext's buffer once unpacked")


def catalog(whence):
    """File names of intel/ibt-* and the file each one really is (links are followed)."""
    names = {}
    for kind, name, target in re.findall(r'^(File|Link): "?intel/(ibt-[\w.-]+)"?(?: -> ([\w./-]+))?\s*$', whence, re.M):
        names[name] = Path(target).name if kind == "Link" else name
    def real(name):
        for _ in range(8):
            if names.get(name) in (None, name):
                return names.get(name)
            name = names[name]
        return None
    return {name: real(name) for name in names}


def opener(source):
    def read(path):
        if re.match(r"https?://", source):
            request = urllib.request.Request(f"{source.rstrip('/')}/{path}", headers={"User-Agent": "bt_firmware"})
            with urllib.request.urlopen(request, timeout=120) as answer:
                return answer.read()
        return (Path(source) / path).read_bytes()
    return read


def text(version):
    return "build {2}, week {1} of {0}".format(*version)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("tree", type=Path, help="the IntelBluetoothFirmware source tree")
    parser.add_argument("--prefix", default="ibt-19-", help="which files (default ibt-19-: AX201; ibt-20-: AX200; ibt-: all)")
    parser.add_argument("--check", action="store_true", help="compare, change nothing")
    parser.add_argument("--source", default=SOURCE, help="another copy of linux-firmware: an address or a folder")
    options = parser.parse_args(argv)
    folder = options.tree / "IntelBluetoothFirmware/fw"
    old = sorted(p for p in folder.glob(options.prefix + "*") if p.suffix in (".sfi", ".ddc")) if folder.is_dir() else []
    if not old:
        sys.exit(f"{folder} has no {options.prefix}* firmware: is this the IntelBluetoothFirmware source tree?")
    read = opener(options.source)
    loaded, plan, problems = {}, {}, 0
    try:
        known = catalog(read("WHENCE").decode("utf-8", "replace"))
    except OSError as error:
        sys.exit(f"linux-firmware can't be read: {error}")

    def fetch(name):
        if name not in loaded:
            loaded[name] = read("intel/" + name)
        return loaded[name]

    # A firmware and its settings belong together: both change, or neither.
    for path in (p for p in old if p.suffix == ".sfi"):
        name, settings = path.name, path.with_suffix(".ddc")
        try:
            if not known.get(name):
                print(f"  {name}: not in linux-firmware, left alone")
                continue
            data = fetch(known[name])
            new, now = firmware_version(data), firmware_version(path.read_bytes())
            if new <= now:
                print(f"  {name}: {text(now)}, up to date")
                continue
            if not known.get(settings.name):
                raise Bad("linux-firmware has no settings for it")
            record = fetch(known[settings.name])
            check_unpacks(data)
            check_settings(record)
        except (Bad, OSError) as error:
            print(f"  {name}: left alone: {error}")
            problems += 1
            continue
        print(f"  {name}: {text(now)} -> {text(new)}")
        plan[path], plan[settings] = data, record
    if options.check:
        print(f"{len(plan) // 2} firmware files can be updated.")
    else:
        for path, data in plan.items():
            path.write_bytes(data)
        print(f"{len(plan) // 2} firmware files updated in {folder}. Build the IntelBluetoothFirmware target next.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
