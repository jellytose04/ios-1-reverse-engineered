#!/usr/bin/env python3
"""Decrypt an iPhone OS 1.x "encrcdsa" root file system DMG.

    python tools/unencrypt_dmg.py <dmg> <vfdecrypt-key-hex> <out>

Format (v2 header, big-endian fields):
    0x00 "encrcdsa"     0x08 version      0x34 block size
    0x38 data size      0x40 data offset
The vfdecrypt key is 36 bytes: a 16-byte AES-128 key and a 20-byte HMAC-SHA1
key.  For each 4096-byte chunk N:
    IV = HMAC-SHA1(hmac_key, BE32(N))[0:16]
    plaintext = AES-128-CBC-decrypt(chunk, aes_key, IV)
The plaintext is itself a UDIF disk image (it ends with a "koly" trailer).
"""
import hashlib
import hmac
import struct
import sys

from Crypto.Cipher import AES

CHUNK = 4096


def read_header(data):
    if data[:8] != b'encrcdsa':
        raise ValueError('not an encrcdsa image')
    version, iv_size = struct.unpack_from('>2I', data, 8)
    blocksize = struct.unpack_from('>I', data, 0x34)[0]
    datasize, dataoffset = struct.unpack_from('>2Q', data, 0x38)
    return {'version': version, 'iv_size': iv_size, 'blocksize': blocksize,
            'datasize': datasize, 'dataoffset': dataoffset}


def decrypt(data, key, header):
    aes_key = key[:16]
    mac_key = key[16:36]
    chunk = header['blocksize'] or CHUNK
    start = header['dataoffset']
    size = header['datasize']
    body = data[start:start + size]
    if len(body) < size:
        print('warning: file ends %d bytes before the declared data size'
              % (size - len(body)))
        size = len(body) - (len(body) % chunk)
        body = body[:size]
    out = bytearray(size)
    for index in range(size // chunk):
        iv = hmac.new(mac_key, struct.pack('>I', index),
                      hashlib.sha1).digest()[:16]
        block = body[index * chunk:(index + 1) * chunk]
        out[index * chunk:(index + 1) * chunk] = \
            AES.new(aes_key, AES.MODE_CBC, iv).decrypt(block)
        if (index + 1) % 5000 == 0:
            print('  %d chunks' % (index + 1))
    return bytes(out)


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 1
    src, key_hex, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
    key = bytes.fromhex(key_hex)
    if len(key) != 36:
        print('warning: key is %d bytes, the format expects 36' % len(key))
    data = open(src, 'rb').read()
    header = read_header(data)
    print('header: version %d, block %d, data %d bytes at 0x%x'
          % (header['version'], header['blocksize'], header['datasize'],
             header['dataoffset']))
    plain = decrypt(data, key, header)
    open(out_path, 'wb').write(plain)
    trailer = plain[-512:]
    print('wrote %s (%d bytes), trailer magic %r, koly at %s'
          % (out_path, len(plain), trailer[:4],
             hex(plain.rfind(b'koly')) if plain.rfind(b'koly') >= 0 else 'none'))
    return 0


if __name__ == '__main__':
    sys.exit(main())
