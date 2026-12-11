#!/usr/bin/env python3
"""Unpack a UDIF (.dmg) image into a flat disk image.

    python tools/unpack_udif.py <dmg> <out.img>

The koly trailer points at an XML plist that holds the "blkx" block table.
Each table lists runs of the disk: stored raw, zlib, bzip2, or filled with
zeros.  This restores the original byte layout of the disk.
"""
import plistlib
import struct
import sys
import zlib

CHUNK_ZERO = 0x00000000
CHUNK_RAW = 0x00000001
CHUNK_IGNORE = 0x00000002
CHUNK_ZLIB = 0x80000005
CHUNK_BZIP2 = 0x80000006
CHUNK_COMMENT = 0x7FFFFFFE
CHUNK_END = 0xFFFFFFFF


def find_xml(data):
    """The plist of a 2007-era UDIF sits right after the data fork."""
    idx = data.find(b'<?xml')
    if idx < 0:
        idx = data.find(b'<plist')
    return idx


def parse_mish(blob):
    magic, version, first_sector, sector_count = struct.unpack_from(
        '>4sIQQ', blob, 0)
    if magic != b'mish':
        raise ValueError('bad blkx magic %r' % magic)
    data_start = struct.unpack_from('>Q', blob, 0x18)[0]
    blocks = struct.unpack_from('>I', blob, 0xC8)[0]
    runs = []
    off = 0xCC
    for _ in range(blocks):
        ctype, _comment, sector, count, coff, clen = struct.unpack_from(
            '>2I4Q', blob, off)
        off += 40
        runs.append((ctype, sector, count, coff, clen))
    return first_sector, runs


def unpack(path, out_path):
    data = open(path, 'rb').read()
    trailer = data[-512:]
    if trailer[:4] != b'koly':
        raise ValueError('no koly trailer')
    data_len = struct.unpack_from('>Q', trailer, 0x20)[0]
    xml_off = find_xml(data)
    if xml_off < 0:
        raise ValueError('no plist')
    end = data.find(b'</plist>', xml_off)
    if end < 0:
        raise ValueError('plist is not closed')
    plist = plistlib.loads(data[xml_off:end + 8])
    blkx = plist['resource-fork']['blkx']
    out = bytearray()
    total = 0
    for entry in blkx:
        first_sector, runs = parse_mish(entry['Data'])
        for ctype, sector, count, coff, clen in runs:
            if ctype in (CHUNK_COMMENT,):
                continue
            if ctype == CHUNK_END:
                break
            raw = data[coff:coff + clen]
            if ctype == CHUNK_ZLIB:
                piece = zlib.decompress(raw)
            elif ctype == CHUNK_RAW:
                piece = raw
            elif ctype in (CHUNK_ZERO, CHUNK_IGNORE):
                piece = b'\0' * (count * 512)
            elif ctype == CHUNK_BZIP2:
                import bz2
                piece = bz2.decompress(raw)
            else:
                raise ValueError('unknown chunk type 0x%x' % ctype)
            out += piece
            total += len(piece)
            print('  %-10s sector %8d count %6d -> %8d bytes'
                  % ({CHUNK_ZLIB: 'zlib', CHUNK_RAW: 'raw',
                      CHUNK_ZERO: 'zero', CHUNK_IGNORE: 'zero'}.get(ctype,
                                                                    hex(ctype)),
                     sector, count, len(piece)))
    open(out_path, 'wb').write(bytes(out))
    print('wrote %s (%d bytes, %d chunks)'
          % (out_path, len(out), len(blkx)))
    return 0


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    return unpack(sys.argv[1], sys.argv[2])


if __name__ == '__main__':
    sys.exit(main())
