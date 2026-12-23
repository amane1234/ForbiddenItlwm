#!/usr/bin/env python3
"""Find BTLEAdvFixup's patch sites in a bluetoothd and make the patterns a new macOS build needs.

  python3 tools/btleadv_sites.py                       this Mac's /usr/sbin/bluetoothd
  python3 tools/btleadv_sites.py --binary FILE         another one (universal or x86_64)
  python3 tools/btleadv_sites.py --emit --name 2675    also print the C++ for the sites without a pattern
  python3 tools/btleadv_sites.py --apply --name 2675   put it into BTLEAdvPatches.hpp and tools/check-my-mac.pl

It only reads the bluetoothd; --apply changes files of this repository and nothing else.

Between builds of one macOS version the code around a site mostly stays the same and only the distances in it change
(calls, long jumps, rip-relative addresses). The finder looks for the known patterns with those left out, and takes a
place only when it is the only one. Every new pattern has to match exactly once, inside one page. On a build that has
patterns already, the finder must come to the same bytes by itself, which is the check that it works.

A match shows that the code looks the same, not that the controller then works: test a new pattern on the hardware.

Exit status: 0 every site has a pattern, 1 a site was not found, 2 new patterns were found for all that had none,
3 the finder disagrees with a known pattern (a bug here).
"""
import argparse, hashlib, re, struct, subprocess, sys
from collections import namedtuple
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEADER = ROOT / 'BTLEAdvFixup/BTLEAdvPatches.hpp'
PAGE = 4096
FAMILIES = {26: 'tahoe', 15: 'sequoia', 14: 'sonoma', 13: 'ventura'}
FIRST = '#if !defined(BTLEADV_SEQUOIA) && !defined(BTLEADV_SONOMA) && !defined(BTLEADV_VENTURA)'
# What ends each macOS version's part of the header, both of the arrays and of kPatches.
ENDS = {'tahoe': '\n#elif defined(BTLEADV_SEQUOIA)\n', 'sequoia': '\n#elif defined(BTLEADV_VENTURA)\n',
        'ventura': '\n#else\n', 'sonoma': '\n#endif'}
SITES = ('advertising', 'scanning', 'randomAddress', 'extendedConnection', 'dupFilter', 'advertisingSets', 'localKeys',
         'irkAdd', 'irkRemove', 'irkClear', 'irkVsc')
IRK = ('irkAdd', 'irkRemove', 'irkClear')
# A pattern with the distances left out needs at least this many other bytes to mean anything.
MIN_FIXED = 12

Pattern = namedtuple('Pattern', 'site name find replace')
Hit = namedtuple('Hit', 'at pattern')


# ---------------------------------------------------------------- x86-64 instruction lengths

def _set(text):
    out = set()
    for part in text.split():
        a, _, b = part.partition('-')
        out |= set(range(int(a, 16), int(b or a, 16) + 1))
    return out


_MODRM = _set('63 69 6b 80 81 83-8f c0 c1 c6 c7 d0-d3 d8-df f6 f7 fe ff') | {o for o in range(0x40) if o & 7 < 4}
_IMM8 = _set('6a 6b 70-7f 80 83 a8 b0-b7 c0 c1 c6 cd e0-e7 eb') | {o for o in range(0x40) if o & 7 == 4}
_IMMZ = _set('68 69 81 a9 c7') | {o for o in range(0x40) if o & 7 == 5}
_INVALID = _set('60-62 82 9a ce d4-d6 ea') | {o for o in range(0x40) if o & 7 > 5}
_NO_MODRM_0F = _set('05-09 0b 0e 30-37 77 80-8f a0-a2 a8-aa c8-cf')
_IMM8_0F = _set('70-73 a4 ac ba c2 c4-c6')


def instruction(code, at):
    """(length, [(start, end)]) of the instruction at `at`, the second the parts that are distances to other code or
    data, or None when it isn't one this knows."""
    start, wide, short, rex = at, False, False, 0
    try:
        while code[at] in (0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3):
            short |= code[at] == 0x66
            at += 1
        if code[at] & 0xf0 == 0x40:
            rex = code[at]
            at += 1
        wide = bool(rex & 8)
        op = code[at]
        at += 1
        far = []
        table = 0
        if op in (0xc4, 0xc5):
            if rex:
                return None
            table = 1 if op == 0xc5 else code[at] & 0x1f
            at += 1 if op == 0xc5 else 2
            op = code[at]
            at += 1
        elif op == 0x0f:
            table, op = 1, code[at]
            at += 1
            if op in (0x38, 0x3a):
                table, op = (2 if op == 0x38 else 3), code[at]
                at += 1
        if table > 3 or (table == 0 and op in _INVALID):
            return None
        modrm = table > 1 or (table == 1 and op not in _NO_MODRM_0F) or (table == 0 and op in _MODRM)
        reg = 0
        if modrm:
            m = code[at]
            at += 1
            mod, reg, rm = m >> 6, m >> 3 & 7, m & 7
            if mod != 3:
                base = rm
                if rm == 4:
                    base = code[at] & 7
                    at += 1
                if mod == 0 and base == 5:
                    if rm == 5:
                        far.append((at, at + 4))
                    at += 4
                elif mod:
                    at += 1 if mod == 1 else 4
        size = 2 if short and not wide else 4
        if table == 0:
            if op in (0xe8, 0xe9):
                far.append((at, at + 4))
                at += 4
            elif op in _IMM8 or (op == 0xf6 and reg < 2):
                at += 1
            elif op in _IMMZ or (op == 0xf7 and reg < 2):
                at += size
            elif 0xb8 <= op <= 0xbf:
                at += 8 if wide else size
            elif 0xa0 <= op <= 0xa3:
                at += 8
            elif op in (0xc2, 0xca):
                at += 2
            elif op == 0xc8:
                at += 3
        elif table == 1 and 0x80 <= op <= 0x8f:
            far.append((at, at + 4))
            at += 4
        elif table == 3 or (table == 1 and op in _IMM8_0F):
            at += 1
    except IndexError:
        return None
    if at > len(code) or at - start > 15:
        return None
    return at - start, [(a - start, b - start) for a, b in far]


def distances(code):
    """The parts of `code` that change with the build, [(start, end)]. Every instruction has to be known."""
    at, out = 0, []
    while at < len(code):
        one = instruction(code, at)
        if one is None:
            raise ValueError('unknown instruction at +%d in %s' % (at, code.hex()))
        out += [(at + a, at + b) for a, b in one[1]]
        at += one[0]
    return out


# ---------------------------------------------------------------- the patterns in the header

def sections(text):
    """{family: (start, end)} of each macOS version's arrays in the header."""
    at, out = text.index(FIRST), {}
    for family, end in ENDS.items():
        stop = text.index(end, at)
        out[family] = (at, stop)
        at = stop + 1
    return out


def patterns(text, family):
    a, b = sections(text)[family]
    arrays = {name: bytes(int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]{2})\b', body))
              for name, body in re.findall(r'static const uint8_t (\w+)\[\] = \{(.*?)\};', text[a:b], re.S)}
    out = []
    for name, find in arrays.items():
        if 'Find' in name:
            site = re.sub(r'Port\d+$', '', name.split('Find')[0])
            out.append(Pattern(site, name, find, arrays[name.replace('Find', 'Replace')]))
    return out


# ---------------------------------------------------------------- the binary

def x86_64(raw):
    if raw[:4] == bytes.fromhex('cafebabe'):
        for i in range(int.from_bytes(raw[4:8], 'big')):
            cpu, _, offset, size, _ = struct.unpack_from('>5I', raw, 8 + 20 * i)
            if cpu == 0x1000007:
                raw = raw[offset:offset + size]
                break
        else:
            raise SystemExit('no x86_64 code in this file')
    if len(raw) < 32 or raw[:4] != bytes.fromhex('cffaedfe') or struct.unpack_from('<I', raw, 4)[0] != 0x1000007:
        raise SystemExit('not an x86_64 Mach-O file')
    return raw


def macos_version(binary):
    """The macOS version the file was built for, as (26, 7, 1), or None."""
    count, at = struct.unpack_from('<I', binary, 16)[0], 32
    for _ in range(count):
        if at + 16 > len(binary):
            break
        command, size = struct.unpack_from('<II', binary, at)
        if command == 0x32:     # LC_BUILD_VERSION
            v = struct.unpack_from('<I', binary, at + 12)[0]
            return v >> 16, v >> 8 & 0xff, v & 0xff
        if size < 8:
            break
        at += size
    return None


def every(binary, data):
    out, at = [], binary.find(data)
    while at >= 0:
        out.append(at)
        at = binary.find(data, at + 1)
    return out


def every_like(binary, data, limit=0):
    """Where `data` is, whatever the distances in it are."""
    expression, last = b'', 0
    for a, b in distances(data):
        expression += re.escape(data[last:a]) + b'.' * (b - a)
        last = b
    search = re.compile(expression + re.escape(data[last:]), re.S).search
    out, m = [], search(binary)
    while m and not (limit and len(out) >= limit):
        out.append(m.start())
        m = search(binary, m.start() + 1)
    return out


def one_page(at, size):
    return at // PAGE == (at + size - 1) // PAGE


# ---------------------------------------------------------------- the finder

def move(pattern, code):
    """The replacement for `code`, the same instructions as pattern.find with other distances."""
    find, out = pattern.find, bytearray(pattern.replace)
    for a, b in distances(find):
        if pattern.replace[a:b] == find[a:b]:
            out[a:b] = code[a:b]        # kept by the patch
        # else the patch overwrites it, with bytes that don't depend on the build
    if pattern.site == 'irkVsc' and find[:3] != b'\x41\x81\xfe':
        # Up to macOS 15 the block's first instruction, a rip-relative load, comes again after the added stores.
        # test r14d, r14d; jne +n; n bytes of stores; the load, that much further on.
        moved = 5 + pattern.replace[4]
        assert pattern.replace[:4] == b'\x45\x85\xf6\x75' and pattern.replace[moved:moved + 3] == find[:3]
        out[moved + 3:moved + 7] = struct.pack('<i', struct.unpack_from('<i', code, 3)[0] - moved)
    return bytes(out)


def logging_function(binary, text):
    """The start of the function that logs `text`, when there is only one."""
    where = every(binary, text)
    if len(where) != 1:
        return None
    starts = set()
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', binary):
        at = m.start()
        if at + 7 <= len(binary) and at + 7 + struct.unpack_from('<i', binary, at + 3)[0] == where[0]:
            starts.add(binary.rfind(b'\x55\x48\x89\xe5', 0, at))
    return starts.pop() if len(starts) == 1 and -1 not in starts else None


def find_irk(binary, known):
    """The three wrappers: they load three neighbouring slots, and get the address of the Broadcom function instead."""
    hits = {}
    for site in IRK:
        hits[site] = {}
        for p in known:
            if p.site == site:
                for at in every_like(binary, p.find):
                    slot = at + 7 + struct.unpack_from('<i', binary, at + 3)[0]
                    hits[site][slot] = hits[site].get(slot, []) + [(at, p)]
    sets = []
    for slot, adds in hits['irkAdd'].items():
        for add in adds:
            for remove in hits['irkRemove'].get(slot + 8, []):
                for clear in hits['irkClear'].get(slot + 16, []):
                    places = (add[0], remove[0], clear[0])
                    if max(places) - min(places) < 0x400 and places not in [s[0] for s in sets]:
                        sets.append((places, (add[1], remove[1], clear[1])))
    if len(sets) != 1:
        return {}, '%d sets of three wrappers' % len(sets)
    out = {}
    for site, at, p, sub in zip(IRK, *sets[0], (2, 3, 4)):
        target = logging_function(binary, b'OI_STATUS _BCM_LEMeta%sIrk(' % site[3:].encode())
        if target is None:
            return {}, 'no single function that logs _BCM_LEMeta%sIrk' % site[3:]
        after = binary.find(b'\x55\x48\x89\xe5', target + 4)      # the next function
        body = binary[target:min(after if after > 0 else len(binary), target + 0x400)]
        if b'\xbf\xe9\x00\x00\x00' not in body or not (bytes([0xc6, 4, 1, sub]) in body or bytes([0xc6, 4, 8, sub]) in body):
            return {}, '_BCM_LEMeta%sIrk does not send what it did' % site[3:]
        find = binary[at:at + len(p.find)]
        out[site] = (at, find, b'\x48\x8d\x05' + struct.pack('<i', target - at - 7) + find[7:])
    return out, ''


def widen(binary, at, size, count):
    """How long a window from `at` has to be for count(window) to be true, up to the end of the page. 0: never."""
    while one_page(at, size):
        if count(binary[at:at + size]):
            return size
        one = instruction(binary, at + size)
        if one is None:
            return 0
        size += one[0]
    return 0


def find_site(binary, known, site, near=None):
    """(at, find, replace) of one site from the known patterns with the distances left out, or (None, why)."""
    hits = {}
    for p in known:
        if p.site == site:
            for at in every_like(binary, p.find):
                hits.setdefault(at, p)
    if not hits:
        return None, 'no code like it: it changed'
    if len(hits) > 1 and site == 'extendedConnection' and near is not None:
        # A short pattern that is in many places. In every build so far it's 0x265 to 0x3d2 before randomAddress.
        hits = {at: p for at, p in hits.items() if 0 < near - at < 0x800}
    if len(hits) != 1:
        return None, '%d places look like it' % len(hits)
    (at, p), = hits.items()
    size = len(p.find)
    if not one_page(at, size):
        return None, 'at 0x%x it crosses a page, which the page hook can not patch' % at
    window = widen(binary, at, size, lambda code: binary.count(code) == 1)
    if not window:
        return None, 'at 0x%x, but no window of it in that page is unique' % at
    find = binary[at:at + window]
    return (at, find, move(p, find[:size]) + find[size:]), ''


def examine(binary, known):
    """{site: dict} with `exact` (Hit or None), `found` ((at, find, replace) or None), `why`, `patched` and `loose`."""
    result = {}
    # With the kext loaded a read can return pages it already patched: put the original bytes back first.
    for p in known:
        patched = binary.count(p.find) == 0 and p.replace != p.find and binary.count(p.replace) == 1
        if patched:
            binary = binary.replace(p.replace, p.find)
            result.setdefault(p.site, {})['patched'] = True
    sites = [s for s in SITES if any(p.site == s for p in known)]
    for site in sites:
        exact = [Hit(at, p) for p in known if p.site == site for at in every(binary, p.find)]
        entry = result.setdefault(site, {})
        entry.setdefault('patched', False)
        entry['exact'] = exact[0] if len(exact) == 1 and one_page(exact[0].at, len(exact[0].pattern.find)) else None
        entry['matches'] = len(exact)
    irk, why = find_irk(binary, known) if all(s in sites for s in IRK) else ({}, 'no known wrappers')
    near = None
    for site in sites:
        entry = result[site]
        if site in IRK:
            entry['found'], entry['why'] = irk.get(site), why
            if entry['found'] and not (one_page(entry['found'][0], 12) and binary.count(entry['found'][1]) == 1):
                entry['found'], entry['why'] = None, 'not once in one page'
        else:
            entry['found'], entry['why'] = find_site(binary, known, site, near)
        if site == 'randomAddress':
            near = entry['found'][0] if entry['found'] else entry['exact'].at if entry['exact'] else None
        # Would this window, without its distances, still be the only one? That's what a pattern that survives an
        # update needs.
        entry['loose'] = 0
        place = (entry['exact'].at, len(entry['exact'].pattern.find)) if entry['exact'] else \
            (entry['found'][0], len(entry['found'][1])) if entry['found'] else None
        if place:
            def alone(code):
                fixed = len(code) - sum(b - a for a, b in distances(code))
                return fixed >= MIN_FIXED and len(every_like(binary, code, 2)) == 1
            entry['loose'] = widen(binary, place[0], place[1], alone)
        entry['agrees'] = agrees(entry)
    return result


def agrees(entry):
    """True or False when a known pattern and the finder both have an answer, else None."""
    if not entry['exact'] or not entry['found']:
        return None
    at, p = entry['exact']
    found_at, find, replace = entry['found']
    # One of the two windows can start earlier or be longer: compare what they make of the same bytes.
    low, high = min(at, found_at), max(at + len(p.find), found_at + len(find))
    if high - low > 256 or at + len(p.find) <= found_at or found_at + len(find) <= at:
        return False
    def edits(start, old, new):
        return {start + i: new[i] for i in range(len(old)) if old[i] != new[i]}
    return edits(at, p.find, p.replace) == edits(found_at, find, replace)


# ---------------------------------------------------------------- C++

def array(data):
    return '{ ' + ','.join('0x%02x' % b for b in data) + ' }'


def cpp(new, name, label):
    """(arrays, kPatches lines) for {site: (at, find, replace)}."""
    arrays, table = [], []
    for site, (at, find, replace) in new.items():
        f, r = '%sFind%s' % (site, name), '%sReplace%s' % (site, name)
        arrays += ['// %s @ 0x%x, made by tools/btleadv_sites.py.' % (label, at),
                   'static const uint8_t %s[] = %s;' % (f, array(find)),
                   'static const uint8_t %s[] = %s;' % (r, array(replace)),
                   'static_assert(sizeof(%s) == sizeof(%s), "patch size");' % (f, r)]
        if site.startswith('irk'):
            table.append('    BTLEADV_IRK(%s, %s),' % (f, r))
        elif site == 'dupFilter':
            table.append('    Patch{%s, %s, sizeof(%s), true, true, false},' % (f, r, f))
        elif site == 'localKeys':
            table.append('    Patch{%s, %s, sizeof(%s), false, false, true},' % (f, r, f))
        else:
            table.append('    BTLEADV_PATCH(%s, %s, %s),' % (f, r, 'true' if site == 'scanning' else 'false'))
    return arrays, table


def with_patterns(text, family, arrays, table):
    """The header with the new patterns at the end of the family's two parts."""
    _, stop = sections(text)[family]
    listed = text.index(ENDS[family], text.index('static const Patch kPatches[] = {'))
    assert listed > stop
    text = text[:listed] + '\n' + '\n'.join(table) + text[listed:]
    return text[:stop] + '\n' + '\n'.join(arrays) + text[stop:]


# ---------------------------------------------------------------- command line

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--binary', type=Path, default=Path('/usr/sbin/bluetoothd'))
    parser.add_argument('--family', choices=sorted(FAMILIES.values()), help='default: from the file itself')
    parser.add_argument('--emit', action='store_true', help='print the C++ for the sites without a pattern')
    parser.add_argument('--apply', action='store_true', help='put it into the header and regenerate check-my-mac.pl')
    parser.add_argument('--name', default='', help='suffix of the new arrays, digits, for example 2675')
    parser.add_argument('--header', type=Path, default=HEADER, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if (args.emit or args.apply) and not re.fullmatch(r'\d{3,8}', args.name):
        parser.error('--emit and --apply need --name with 3 to 8 digits, for example --name 2675')
    try:
        binary = x86_64(args.binary.read_bytes())
    except OSError as e:
        raise SystemExit("can't read %s: %s" % (args.binary, e.strerror))
    version = macos_version(binary)
    family = args.family or (FAMILIES.get(version[0]) if version else None)
    if not family:
        raise SystemExit('BTLEAdvFixup has no patterns for this macOS version (%s)' %
                         ('.'.join(map(str, version)) if version else 'unknown; --family names one'))
    text = args.header.read_text()
    known = patterns(text, family)
    label = 'macOS %s' % ('.'.join(map(str, version)) if version else family)
    if args.binary == Path('/usr/sbin/bluetoothd'):
        try:
            label = subprocess.run(['sw_vers', '-productVersion'], capture_output=True, text=True, check=True).stdout.strip() + \
                ' ' + subprocess.run(['sw_vers', '-buildVersion'], capture_output=True, text=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            pass
    print('%s: %s, %s patterns, SHA-256 %s' % (args.binary, label, family, hashlib.sha256(binary).hexdigest()[:16]))
    result = examine(binary, known)
    new, lost, wrong = {}, [], []
    for site, e in result.items():
        if e['agrees'] is False:
            wrong.append(site)
        if e['exact']:
            state = 'known    0x%-7x %s' % (e['exact'].at, e['exact'].pattern.name)
            state += '; finder ' + {True: 'agrees', False: 'DISAGREES', None: 'undecided: ' + e['why']}[e['agrees']]
        elif e['matches'] > 1:
            state = 'PROBLEM  known patterns match %d times' % e['matches']
            lost.append(site)
        elif e['found']:
            state = 'NEW      0x%-7x %d bytes' % (e['found'][0], len(e['found'][1]))
            new[site] = e['found']
        else:
            state = 'MISSING  ' + (e['why'] or 'known pattern crosses a page')
            lost.append(site)
        if e['exact'] or e['found']:
            state += '; without distances ' + ('unique in %d bytes' % e['loose'] if e['loose'] else 'never unique')
        print('  %-19s%s%s' % (site, state, ' (patched in memory now)' if e['patched'] else ''))
    if new and (args.emit or args.apply):
        arrays, table = cpp(new, args.name, label)
        if args.apply and not wrong:
            taken = [w for w in re.findall(r'uint8_t (\w+)\[\]', '\n'.join(arrays)) if re.search(r'\b%s\b' % w, text)]
            if taken:
                raise SystemExit('%s is taken: use another --name' % taken[0])
            changed = with_patterns(text, family, arrays, table)
            again = examine(binary, patterns(changed, family))
            if any(not again[s]['exact'] or again[s]['agrees'] is False for s in new):
                raise SystemExit('the new patterns do not match on their own: nothing written')
            args.header.write_text(changed)
            print('wrote %d pattern%s to %s' % (len(new), 's' * (len(new) != 1), args.header))
            if args.header == HEADER:
                subprocess.run([sys.executable, str(ROOT / 'tools/gen_check_my_mac.py')], check=True)
        else:
            print('\n' + '\n'.join(arrays) + '\n\n// in kPatches\n' + '\n'.join(table))
    if wrong:
        print('RESULT: the finder disagrees with a known pattern: ' + ', '.join(wrong))
        return 3
    if lost:
        print('RESULT: no pattern, and none found: ' + ', '.join(lost))
        return 1
    if new:
        print('RESULT: new patterns for ' + ', '.join(new) + ('' if args.emit or args.apply else ' (--emit --name N prints them)'))
        return 2
    print('RESULT: every site has a pattern')
    return 0


if __name__ == '__main__':
    sys.exit(main())
