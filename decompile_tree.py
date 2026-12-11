#!/usr/bin/env python3
"""Decompile every Mach-O in a directory tree.

    python tools/decompile_tree.py <src-root> <out-root>

The output mirrors the input layout: <out-root>/<relative path>.c and .asm.
An INDEX.md in the output root lists what was produced.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from macho_decompile import Decompiler, MachO  # noqa: E402

MACHO_MAGIC = b'\xce\xfa\xed\xfe'


def is_macho(path):
    try:
        with open(path, 'rb') as fh:
            return fh.read(4) == MACHO_MAGIC
    except OSError:
        return False


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    src_root, out_root = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    rows = []
    count = 0
    for dirpath, _, files in os.walk(src_root):
        for name in sorted(files):
            path = os.path.join(dirpath, name)
            if not is_macho(path):
                continue
            rel = os.path.relpath(path, src_root)
            try:
                macho = MachO(path)
                code, asm = Decompiler(macho).decompile()
            except Exception as exc:  # keep going on odd files
                print('skip %-60s %s' % (rel, exc))
                continue
            out_dir = os.path.join(out_root, os.path.dirname(rel))
            os.makedirs(out_dir, exist_ok=True)
            with open(os.path.join(out_dir, name + '.c'), 'w',
                      encoding='utf-8') as fh:
                fh.write(code + '\n')
            with open(os.path.join(out_dir, name + '.asm'), 'w',
                      encoding='utf-8') as fh:
                fh.write(asm + '\n')
            funcs = code.count('\nint ')
            rows.append((rel.replace(os.sep, '/'), funcs, len(code)))
            count += 1
            print('%-70s %5d funcs %9d bytes' % (rel, funcs, len(code)))
    rows.sort()
    with open(os.path.join(out_root, 'INDEX.md'), 'w',
              encoding='utf-8') as fh:
        fh.write('# Decompiled files\n\n')
        fh.write('| file | functions | size of .c |\n|---|---:|---:|\n')
        for rel, funcs, size in rows:
            fh.write('| `%s.c` | %d | %.1f MB |\n' % (rel, funcs, size / 1e6))
    print('done: %d binaries, %d functions'
          % (count, sum(r[1] for r in rows)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
