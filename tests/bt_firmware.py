#!/usr/bin/env python3
"""tools/bt_firmware.py with a made-up linux-firmware: links are followed, only newer and whole files are taken, a firmware
and its settings change together, and --check changes nothing."""
import contextlib
import io
import random
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bt_firmware as tool


def command(opcode, body):
    return opcode.to_bytes(2, "little") + bytes([len(body)]) + body


def firmware(build, week, year, seed=0):
    chance = random.Random(seed)
    noise = lambda n: bytes(chance.randrange(256) for _ in range(n))
    head = b""
    while len(head) < tool.HEADER:      # the header reads as commands too
        head += command(0xfc00, noise(min(249, tool.HEADER - len(head) - 3)))
    return head + command(0xfc0e, bytes([0, 8, 4, 0, build, week, year]) + b"\0" * 2) + b"".join(command(0xfc09, noise(249)) for _ in range(5))


def run(*arguments):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = tool.main([str(a) for a in arguments])
    return code, out.getvalue()


assert tool.firmware_version(firmware(111, 53, 19)) == (2019, 53, 111)
good, ddc_old, ddc_new = firmware(83, 7, 26, 1), bytes([3, 0x28, 1, 0x18, 4, 0x42, 1, 0x45, 0x80]), bytes([3, 0x28, 1, 0x18, 4, 0x29, 1, 3, 0])
for bad in (b"", good[:600], good[:-1], good[:-4], firmware(1, 60, 26), firmware(1, 7, 99), good[:tool.HEADER] + command(0xfc09, b"abcd") * 4, b"<html>" * 400):
    try:
        tool.firmware_version(bad)
    except tool.Bad:
        continue
    raise AssertionError("taken: %r" % bad[:20])
for bad in (b"", b"\x03\x28\x01", b"\x01\x28", b"\x00"):
    try:
        tool.check_settings(bad)
    except tool.Bad:
        continue
    raise AssertionError(bad)
tool.check_settings(ddc_old)

with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-btfw-") as directory:
    linux, tree = Path(directory) / "linux", Path(directory) / "tree"
    fw = tree / "IntelBluetoothFirmware/fw"
    (linux / "intel").mkdir(parents=True)
    fw.mkdir(parents=True)
    (linux / "WHENCE").write_text("Driver: btusb\nFile: intel/ibt-19-0-4.sfi\nVersion: x\nFile: intel/ibt-19-0-4.ddc\n"
                                  "Link: intel/ibt-19-0-0.sfi -> ibt-19-0-4.sfi\nLink: intel/ibt-19-0-0.ddc -> ibt-19-0-4.ddc\n"
                                  "File: intel/ibt-19-9-9.sfi\nFile: intel/ibt-20-1-3.sfi\nFile: intel/ibt-20-1-3.ddc\nLink: intel/ibt-19-7-7.sfi -> ibt-19-7-7.sfi\n")
    for name, data in {"ibt-19-0-4.sfi": good, "ibt-19-0-4.ddc": ddc_new, "ibt-19-9-9.sfi": good, "ibt-20-1-3.sfi": good, "ibt-20-1-3.ddc": ddc_new}.items():
        (linux / "intel" / name).write_bytes(data)
    old = firmware(111, 53, 19)
    names = ("ibt-19-0-0", "ibt-19-0-4", "ibt-19-9-9", "ibt-19-5-5", "ibt-20-1-3")
    def reset():
        for name in names:
            (fw / (name + ".sfi")).write_bytes(old)
            (fw / (name + ".ddc")).write_bytes(ddc_old)
    changed = lambda: sorted(p.name for p in fw.iterdir() if p.read_bytes() not in (old, ddc_old))
    reset()
    code, out = run(tree, "--source", linux, "--check")
    assert code == 1 and not changed() and "ibt-19-0-0.sfi: build 111, week 53 of 2019 -> build 83, week 7 of 2026" in out
    assert "ibt-19-9-9.sfi: left alone: linux-firmware has no settings" in out and "ibt-19-5-5.sfi: not in linux-firmware" in out and "ibt-20" not in out
    code, out = run(tree, "--source", linux)
    assert changed() == ["ibt-19-0-0.ddc", "ibt-19-0-0.sfi", "ibt-19-0-4.ddc", "ibt-19-0-4.sfi"] and (fw / "ibt-19-0-0.sfi").read_bytes() == good
    code, out = run(tree, "--source", linux)
    assert out.count("up to date") == 2 and "0 firmware files updated" in out
    # a damaged download changes nothing
    reset()
    (linux / "intel/ibt-19-0-4.sfi").write_bytes(good[:-3])
    code, out = run(tree, "--source", linux, "--prefix", "ibt-19-0-")
    assert code == 1 and not changed()
    code, out = run(tree, "--source", linux, "--prefix", "ibt-20-")
    assert code == 0 and changed() == ["ibt-20-1-3.ddc", "ibt-20-1-3.sfi"]
    try:
        run(Path(directory) / "nothing", "--source", linux)
    except SystemExit as stopped:
        assert "source tree" in str(stopped.code)
    else:
        raise AssertionError("no tree, no complaint")
print("Bluetooth firmware from linux-firmware: passed (host only)")
