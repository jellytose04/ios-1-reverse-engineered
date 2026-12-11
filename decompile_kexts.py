#!/usr/bin/env python3
"""Decompile the kernel extension code: __KLD and the kext images in __PRELINK.

    python tools/decompile_kexts.py <kernel.macho> <outdir>

__PRELINK holds one small Mach-O (MH_OBJECT) per prelinked kext, each with its
own __TEXT/__text section.  Those headers are parsed here so every kext gets
its own output file.  Code that is not inside a recognised kext image is
written to kernel_prelink_rest.c, and the whole __KLD range to kernel_kld.c.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from macho_decompile import HEADER, Decompiler, MachO  # noqa: E402

LC_SEGMENT = 1
MARK = b'\xce\xfa\xed\xfe'


def find_images(macho, lo, hi):
    """Return the kext Mach-O images found inside one code range."""
    blob = macho.read_at_vm(lo, hi - lo)
    if not blob:
        return []
    found = []
    for off in range(0, len(blob) - 28, 4):
        if blob[off:off + 4] != MARK:
            continue
        cputype, _cpusub, ftype, ncmds, size_cmds = struct.unpack_from(
            '<5I', blob, off + 4)
        if cputype != 12 or ftype not in (1, 2):
            continue
        if not (1 <= ncmds <= 16) or not (0x1c <= size_cmds <= 0x4000):
            continue
        p = off + 28
        end_cmds = p + size_cmds
        sections = []
        ok = True
        for _ in range(ncmds):
            if p + 8 > len(blob) or p + 8 > end_cmds:
                ok = False
                break
            cmd, size = struct.unpack_from('<2I', blob, p)
            if size < 8 or size % 4 or p + size > len(blob) or p + size > end_cmds:
                ok = False
                break
            if cmd == LC_SEGMENT:
                nsects = struct.unpack_from('<I', blob, p + 48)[0]
                q = p + 56
                for _s in range(nsects):
                    if q + 68 > len(blob):
                        ok = False
                        break
                    sname = blob[q:q + 16].rstrip(b'\0').decode('latin-1')
                    segname = blob[q + 16:q + 32].rstrip(b'\0').decode('latin-1')
                    addr, ssize = struct.unpack_from('<2I', blob, q + 32)
                    sections.append((segname, sname, addr, ssize))
                    q += 68
            p += size
        if not ok:
            continue
        text = [s for s in sections
                if s[1] == '__text' and s[3] > 0 and lo <= s[2] < hi]
        if not text:
            continue
        found.append({'at': lo + off, 'sections': sections, 'text': text})
    return found


def write_output(outdir, name, title, note, code_lines, asm_lines):
    path = os.path.join(outdir, name)
    with open(path + '.c', 'w', encoding='utf-8') as fh:
        fh.write(HEADER % (title, note) + '\n')
        fh.write('\n'.join(code_lines) + '\n')
    with open(path + '.asm', 'w', encoding='utf-8') as fh:
        fh.write('# raw ARM disassembly of %s\n' % title)
        fh.write('\n'.join(asm_lines) + '\n')
    return len(code_lines)


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    kernel, outdir = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)
    macho = MachO(kernel)
    dec = Decompiler(macho)
    stats = []

    def segment(name):
        for seg in macho.segments:
            if seg['name'] == name and not seg.get('section') \
                    and seg['filesize']:
                return seg
        return None

    # --- __KLD: extension code linked into the kernel itself ---------
    kld = segment('__KLD')
    if kld:
        for sec in macho.segments:
            if sec.get('section') and sec['name'] == '__text' and \
                    sec['vmaddr'] >= kld['vmaddr'] and \
                    sec['vmaddr'] < kld['vmaddr'] + kld['vmsize']:
                code, asm = dec.decompile_region(
                    sec['vmaddr'], sec['vmaddr'] + sec['filesize'])
                lines = write_output(outdir, 'kernel_kld', 'kernel __KLD code',
                                     'kernel extensions linked into the kernel',
                                     code, asm)
                stats.append(('kernel_kld', lines))
                print('__KLD   %5d lines' % lines)

    # --- __PRELINK: one Mach-O image per prelinked kext -------------
    pre = segment('__PRELINK')
    if pre:
        lo = pre['vmaddr']
        hi = lo + pre['filesize']
        images = find_images(macho, lo, hi)
        seen = set()
        covered = []
        index = 0
        # A kext image is stored twice (header at the page start and again a
        # little later), and stray headers can point into the middle of code.
        # Take them in address order and drop any range that overlaps.
        ordered = sorted(images, key=lambda im: im['text'][0][2])
        last_end = lo
        for image in ordered:
            for _seg, _name, addr, size in image['text']:
                key = (addr, size)
                if key in seen or addr < last_end or addr + size > hi or size < 16:
                    continue
                seen.add(key)
                last_end = addr + size
                index += 1
                code, asm = dec.decompile_region(addr, addr + size)
                label = 'kext_%03d_%08x' % (index, addr)
                sections = ', '.join('%s,%s' % (s[0], s[1])
                                     for s in image['sections'])
                title = 'kext image at 0x%x' % image['at']
                lines = write_output(outdir, label, title,
                                     'sections: ' + sections, code, asm)
                covered.append((addr, addr + size))
                stats.append((label, lines))
                print('%-20s 0x%08x  %5d bytes  %4d lines'
                      % (label, addr, size, lines))
        total = sum(end - start for start, end in covered)
        print('kext text covered: %d bytes in %d images' % (total, index))

    with open(os.path.join(outdir, 'INDEX.md'), 'w', encoding='utf-8') as fh:
        fh.write('# Kernel extension code\n\n')
        fh.write('%d files: `__KLD` and %d kext images.\n\n'
                 '| file | lines of C |\n|---|---:|\n'
                 % (len(stats), len(stats) - 1))
        for name, lines in stats:
            fh.write('| `%s.c` | %d |\n' % (name, lines))
    print('done: %d files' % len(stats))
    return 0


if __name__ == '__main__':
    sys.exit(main())
