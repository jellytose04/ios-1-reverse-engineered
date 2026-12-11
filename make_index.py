"""Write INDEX.md for a folder of decompiled .c files.

Usage: python tools/make_index.py decompiled
"""

import os
import sys


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else 'decompiled'
    rows = []
    for name in sorted(os.listdir(outdir)):
        if not name.endswith('.c'):
            continue
        path = os.path.join(outdir, name)
        with open(path, encoding='utf-8', errors='replace') as fh:
            text = fh.read()
        funcs = text.count('\nint ') + int(text.startswith('int '))
        rows.append((name, funcs, os.path.getsize(path)))
    total = sum(f for _n, f, _s in rows)
    lines = ['# Decompiled files', '',
             '%d files, %d functions.' % (len(rows), total), '',
             '| file | functions | size of .c |', '|---|---:|---:|']
    for name, funcs, size in rows:
        lines.append('| `%s` | %d | %.1f MB |' % (name, funcs, size / 1e6))
    with open(os.path.join(outdir, 'INDEX.md'), 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(lines) + '\n')
    print('index: %d files, %d functions' % (len(rows), total))


if __name__ == '__main__':
    main()
