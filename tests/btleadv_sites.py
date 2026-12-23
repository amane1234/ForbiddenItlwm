#!/usr/bin/env python3
"""tools/btleadv_sites.py against made-up bluetoothd files that hold the real patterns.

Every known build of each macOS version is hidden in turn: its bytes go into a file, its patterns are taken out of the
table, and the finder has to make the same patterns again from the other builds' (or, when a version has only one, from
its own with every distance changed).
"""
import contextlib, importlib.util, io, random, re, struct, sys, tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('btleadv_sites', str(root / 'tools/btleadv_sites.py'))
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)
HEADER = T.HEADER.read_text()
MAJOR = {f: m for m, f in T.FAMILIES.items()}
SIZE = 0x100000
FILLER = random.Random(1).randbytes(SIZE) if hasattr(random.Random, 'randbytes') else \
    bytes(random.Random(1).getrandbits(8) for _ in range(SIZE))


def macho(family):
    """A thin x86_64 file of random bytes with an LC_BUILD_VERSION."""
    image = bytearray(FILLER)
    image[:32] = struct.pack('<IIIIIIII', 0xfeedfacf, 0x1000007, 3, 2, 1, 24, 0, 0)
    image[32:56] = struct.pack('<IIIIII', 0x32, 24, 1, MAJOR[family] << 16 | 7 << 8, MAJOR[family] << 16, 0)
    return image


def vary(rng, code):
    """The same code with other distances."""
    out = bytearray(code)
    for a, b in T.distances(code):
        out[a:b] = struct.pack('<i', rng.randrange(-0x700000, 0x700000))
    return bytes(out)


AT = {'advertising': 0x10100, 'scanning': 0x12100, 'extendedConnection': 0x14100, 'randomAddress': 0x143d2,
      'dupFilter': 0x16100, 'advertisingSets': 0x18100, 'localKeys': 0x1a100, 'irkVsc': 0x1c100,
      'irkAdd': 0x80100, 'irkRemove': 0x80182, 'irkClear': 0x80203}


# Ordinary code to go on with after a site: mov, xor, lea, call.
AFTER = bytes.fromhex('4889c7 4c89e6 31d2 4989c4 488d75b0 e811223344 4889c3')


def put(image, at, data):
    image[at:at + len(data)] = data


def put_code(image, at, data):
    put(image, at, data + AFTER)


def put_irk(image, wrappers):
    """The wrappers at their places, and the Broadcom functions where their replacements point. Returns nothing."""
    for n, (site, find, replace) in enumerate(wrappers):
        put_code(image, AT[site], find)
        target = AT[site] + 7 + struct.unpack_from('<i', replace, 3)[0]
        text = 0xf0000 + 0x100 * n
        put(image, text, b'OI_STATUS _BCM_LEMeta%sIrk(int)\0' % site[3:].encode())
        put(image, target, b'\x55\x48\x89\xe5' + b'\x90' * 12 + b'\x48\x8d\x3d' + struct.pack('<i', text - target - 23) +
            bytes([0xc6, 4, 1, 2 + n]) + b'\xbf\xe9\x00\x00\x00\xc3')


def builds(known):
    """{site: pattern} of made-up builds that together use every pattern. The wrappers' three belong together."""
    by_site = {site: [p for p in known if p.site == site] for site in T.SITES}
    assert len({len(by_site[site]) for site in T.IRK}) == 1
    return [{site: ps[min(i, len(ps) - 1)] for site, ps in by_site.items()}
            for i in range(max(map(len, by_site.values())))]


def run(*args):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        code = T.main([str(a) for a in args])
    return code, out.getvalue()


# 1. Instruction lengths, against what an assembler and disassembler say.
for code, want in (('0f8438010000', (6, [(2, 6)])), ('e80878f8ff', (5, [(1, 5)])), ('ff9118090000', (6, [])),
                   ('488b052e2f9400', (7, [(3, 7)])), ('41c7879801000001010101', (11, [])), ('7514', (2, [])),
                   ('6641c7877c0100000101', (10, [])), ('0fb6bd5effffff', (7, [])), ('4889e5', (3, [])),
                   ('48b80102030405060708', (10, [])), ('8b0425 01020304'.replace(' ', ''), (7, [])),
                   ('c5f877', (3, [])), ('c5f82805 01020304'.replace(' ', ''), (8, [(4, 8)])),
                   ('660f3a0fc108', (6, [])), ('f6050102030407', (7, [(2, 6)])), ('833d0102030407', (7, [(2, 6)])),
                   ('66b80100', (4, [])), ('f7d8', (2, [])), ('f7c001000000', (6, []))):
    assert T.instruction(bytes.fromhex(code), 0) == want, (code, T.instruction(bytes.fromhex(code), 0))
for code in ('06', '62f17c4828c0', 'e80102', '0f', '66', ''):
    assert T.instruction(bytes.fromhex(code), 0) is None, code

rng, hidden, remade = random.Random(7), set(), 0
for family in sorted(MAJOR):
    known = T.patterns(HEADER, family)
    assert {p.site for p in known} == set(T.SITES), family
    for p in known:
        assert len(p.find) == len(p.replace) and T.distances(p.find) is not None
    for build in builds(known):
        image = macho(family)
        for site, p in build.items():
            if site not in T.IRK:
                put_code(image, AT[site], p.find)
        put_irk(image, [(s, build[s].find, build[s].replace) for s in T.IRK])
        image = bytes(image)
        # 2. With its patterns in the table, every site is known and the finder comes to the same edits.
        result = T.examine(image, known)
        for site, e in result.items():
            assert e['exact'] and e['exact'].at == AT[site] and e['agrees'] is True, (family, site, e)
        # Nothing else in the file is like a site, so each has a window that works without its distances.
        assert all(e['loose'] >= len(build[s].find) for s, e in result.items()), result
        # 3. Hidden: the same patterns come out of the other builds'.
        for site, p in build.items():
            others = [q for q in known if q.find != p.find or q.site != site]
            like = [q for q in others if q.site == site and T.every_like(p.find, q.find)]
            if not like:
                continue
            hidden.add((family, p.name))
            e = T.examine(image, others)[site]
            assert not e['exact'] and e['found'], (family, site, p.name, e['why'])
            at, find, replace = e['found']
            assert (at, find, replace) == (AT[site], p.find, p.replace), (family, p.name, find.hex(), replace.hex())

    # 4. A build nobody has seen: every distance is another one.
    build = builds(known)[0]
    image = macho(family)
    fresh = {}
    for site, p in build.items():
        if site not in T.IRK:
            fresh[site] = vary(rng, p.find)
            put_code(image, AT[site], fresh[site])
    irk = []
    slot = 0xa10000
    for n, site in enumerate(T.IRK):
        find = b'\x48\x8b\x05' + struct.pack('<i', slot + 8 * n - AT[site] - 7) + build[site].find[7:]
        irk.append((site, find, b'\x48\x8d\x05' + struct.pack('<i', 0xc0000 + 0x1000 * n - AT[site] - 7) + find[7:]))
    put_irk(image, irk)
    with tempfile.TemporaryDirectory() as directory:
        binary, header = Path(directory) / 'bluetoothd', Path(directory) / 'patches.hpp'
        binary.write_bytes(image)
        header.write_text(HEADER)
        code, out = run('--binary', binary, '--header', header)
        same = [s for s, f in fresh.items() if f == build[s].find]      # no distance in it
        assert code == 2 and out.count(' NEW ') == len(build) - len(same), out
        assert header.read_text() == HEADER
        code, out = run('--binary', binary, '--header', header, '--emit', '--name', '99001')
        assert code == 2 and 'irkAddFind99001' in out and header.read_text() == HEADER
        code, out = run('--binary', binary, '--header', header, '--apply', '--name', '99001')
        assert code == 2 and 'wrote' in out, out
        text = header.read_text()
        code, out = run('--binary', binary, '--header', header)
        assert code == 0, out
        # Only additions, all in this macOS version's two parts.
        added = [l for l in text.split('\n') if '99001' in l or 'made by tools/btleadv_sites.py' in l]
        assert '\n'.join(l for l in text.split('\n') if l not in added) == HEADER
        for other in MAJOR:
            assert (T.patterns(text, other) == T.patterns(HEADER, other)) == (other != family)
        table = text[text.index('static const Patch kPatches[] = {'):]
        part = table[:table.index(T.ENDS[family])]
        assert part.count('99001') and part.rfind('99001') > part.rfind('#') and table.count('99001') == part.count('99001')
        for site, e in T.examine(bytes(image), T.patterns(text, family)).items():
            p = e['exact'].pattern
            remade += 1
            if site in fresh:
                assert p.find == fresh[site]
                old = build[site]
                if site == 'irkVsc' and family != 'tahoe':
                    # The added stores are the known ones, and the load after them still reads the same address.
                    moved = 5 + old.replace[4]
                    assert p.replace[:moved + 3] == old.replace[:moved + 3] and p.replace[moved + 7:] == old.replace[moved + 7:]
                    assert struct.unpack_from('<i', p.replace, moved + 3)[0] + moved == struct.unpack_from('<i', p.find, 3)[0]
                else:
                    # Byte by byte: what the known patch leaves alone is this build's, what it writes is the same.
                    assert all(p.replace[i] == (p.find[i] if old.find[i] == old.replace[i] else old.replace[i])
                               for i in range(len(p.find))), site
            else:
                assert (site, p.find, p.replace) in irk
        # The same name again is refused, and nothing is written.
        image2 = bytearray(image)
        put(image2, AT['advertising'], vary(rng, build['advertising'].find))
        binary.write_bytes(image2)
        try:
            run('--binary', binary, '--header', header, '--apply', '--name', '99001')
            raise AssertionError('name taken, but accepted')
        except SystemExit as e:
            assert 'taken' in str(e)
        assert header.read_text() == text

# 5. What must not become a pattern.
known = T.patterns(HEADER, 'tahoe')
build = {p.site: p for p in reversed(known)}
base = macho('tahoe')
advertising = vary(rng, build['advertising'].find)
two = bytearray(base)
put(two, AT['advertising'], advertising)
put(two, 0xa0100, vary(rng, build['advertising'].find))
e = T.examine(bytes(two), known)['advertising']
assert not e['found'] and '2 places' in e['why'], e
crossing = bytearray(base)
put(crossing, 0xa0ff8, advertising)
e = T.examine(bytes(crossing), known)['advertising']
assert not e['found'] and 'crosses a page' in e['why'], e
changed = bytearray(base)
put(changed, AT['advertising'], advertising.replace(b'\xff\x91\x18\x09', b'\xff\x91\x20\x09'))   # another vtable slot
e = T.examine(bytes(changed), known)['advertising']
assert not e['found'] and 'it changed' in e['why'], e
# extendedConnection is a short piece of code found in many places: only the one before randomAddress counts.
connection = bytearray(base)
put(connection, AT['randomAddress'], vary(rng, build['randomAddress'].find))
for at in (0xa8100, AT['extendedConnection'], 0xb0100):
    put(connection, at, vary(rng, next(p for p in known if p.name == 'extendedConnectionFind').find))
e = T.examine(bytes(connection), known)['extendedConnection']
assert e['found'] and e['found'][0] == AT['extendedConnection'], e
assert e['loose'] == 0 or e['loose'] > len(e['found'][1])       # without distances it needs more code around it
# A short pattern that is there twice, byte for byte, grows until it is the only one.
twice = bytearray(base)
short = next(p for p in known if p.name == 'extendedConnectionFind')
code = vary(rng, short.find)
put(twice, AT['randomAddress'], vary(rng, build['randomAddress'].find))
put(twice, AT['extendedConnection'], code + bytes.fromhex('4889c7'))
put(twice, 0xb0100, code + bytes.fromhex('4889c3'))
e = T.examine(bytes(twice), known)['extendedConnection']
assert e['found'] and e['found'][1] == code + bytes.fromhex('4889c7'), e
assert e['found'][2] == short.replace[:7] + code[7:] + bytes.fromhex('4889c7')
# IRK wrappers whose Broadcom function isn't what it was.
for spoil in (b'\xbf\xe9\x00\x00\x00', b'\xc6\x04\x01\x03', b'OI_STATUS _BCM_LEMetaClearIrk('):
    image = macho('tahoe')
    put_irk(image, [(s, build[s].find, build[s].replace) for s in T.IRK])
    good = T.examine(bytes(image), known)
    assert all(good[s]['agrees'] is True for s in T.IRK)
    at = bytes(image).index(spoil)
    image[at + len(spoil) - 1] ^= 0x40
    if spoil[0] == 0xbf:
        image[at] ^= 1
    bad = T.examine(bytes(image), known)
    assert all(bad[s]['found'] is None and bad[s]['why'] for s in T.IRK), spoil

# 6. A page the running kext has patched already, and a wrong pattern in the table.
image = bytearray(base)
put(image, AT['advertising'], build['advertising'].replace)
e = T.examine(bytes(image), known)['advertising']
assert e['patched'] and e['exact'] and e['agrees'] is True, e
wrong = [p._replace(replace=p.replace[:2] + b'\xcc' + p.replace[3:]) if p.name == 'advertisingFind' else p for p in known]
image = bytearray(base)
put(image, AT['advertising'], next(p for p in known if p.name == 'advertisingFind').find)
other = [p for p in wrong if p.name != 'advertisingFind'] + [p for p in wrong if p.name == 'advertisingFind']
assert T.examine(bytes(image), other)['advertising']['agrees'] is False

# 7. Files that aren't a supported bluetoothd.
fat = struct.pack('>II', 0xcafebabe, 2) + struct.pack('>5I', 0x100000c, 0, 0x1000, 16, 12) + \
    struct.pack('>5I', 0x1000007, 3, 0x4000, len(base), 14)
assert T.x86_64(fat.ljust(0x4000, b'\0') + bytes(base)) == bytes(base)
assert T.macos_version(bytes(base)) == (26, 7, 0)
for raw in (b'', b'\x7fELF' + bytes(60), struct.pack('>II', 0xcafebabe, 0), bytes.fromhex('cffaedfe0c000001') + bytes(40)):
    try:
        T.x86_64(raw)
        raise AssertionError('accepted %r' % raw[:8])
    except SystemExit:
        pass
assert T.macos_version(bytes.fromhex('cffaedfe07000001') + bytes(8) + struct.pack('<I', 9) + bytes(12)) is None
assert len(hidden) > 40 and remade == 44, (len(hidden), remade)
print('btleadv_sites: %d hidden patterns found again, %d made for unseen builds, ambiguous places refused' % (len(hidden), remade))
