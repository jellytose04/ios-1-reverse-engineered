#!/usr/bin/env python3
"""Unwrap an iPhone OS 1.0 kernel cache and undo its complzss stream.

    python tools/unpack_img.py <in> <out>

Container (iPhone OS 1.x, "8900" files):
    0x000  '8900' + version + load addresses
    0x800  'complzss' + adler32 + uncompressed size + compressed size (BE)
    0x980  LZSS stream            (header is 0x180 bytes)

LZSS is Okumura's algorithm: a ring buffer of 4096 bytes that starts filled
with spaces and is written from index 4078 onward, one flag byte per 8 items
(1 = literal), and a 2-byte back-reference (12-bit ring index, 4-bit length
minus 2).  A back-reference indexes the ring, not the output, so it must not
be treated as a plain distance.
"""
import struct
import sys
import zlib

MAGIC = b'complzss'
HEADER_SIZE = 0x180
N = 4096
F = 18
THRESHOLD = 2


def lzss_decompress(src, out_size):
    ring = bytearray(b' ' * (N - F) + b'\0' * F)
    out = bytearray()
    r = N - F
    flags = 0
    pos = 0
    n = len(src)
    while len(out) < out_size:
        flags >>= 1
        if flags & 0x100 == 0:
            if pos >= n:
                break
            flags = src[pos] | 0xFF00
            pos += 1
        if flags & 1:
            if pos >= n:
                break
            byte = src[pos]
            pos += 1
            out.append(byte)
            ring[r & (N - 1)] = byte
            r += 1
        else:
            if pos + 1 >= n:
                break
            i = src[pos]
            j = src[pos + 1]
            pos += 2
            index = i | ((j & 0xF0) << 4)
            length = (j & 0x0F) + THRESHOLD
            for k in range(length + 1):
                byte = ring[(index + k) & (N - 1)]
                out.append(byte)
                ring[r & (N - 1)] = byte
                r += 1
    return bytes(out[:out_size])


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    src_path, out_path = sys.argv[1], sys.argv[2]
    data = open(src_path, 'rb').read()
    idx = data.find(MAGIC)
    if idx < 0:
        print('%s: no complzss payload' % src_path)
        return 0
    adler, out_size, comp_size = struct.unpack_from('>3I', data, idx + 8)
    start = idx + HEADER_SIZE
    print('%s: complzss at 0x%x, stream at 0x%x, %d -> %d bytes'
          % (src_path, idx, start, comp_size, out_size))
    out = lzss_decompress(data[start:start + comp_size], out_size)
    open(out_path, 'wb').write(out)
    ok_adler = zlib.adler32(out) & 0xFFFFFFFF == adler
    print('wrote %s (%d bytes), magic %s, adler32 %s'
          % (out_path, len(out), out[:4].hex(),
             'matches' if ok_adler else 'MISMATCH'))
    return 0 if ok_adler else 1


if __name__ == '__main__':
    sys.exit(main())
