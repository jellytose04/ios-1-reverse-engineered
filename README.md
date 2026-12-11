# WARNING, AI SLOP
# iPhone OS 1.0 restore tools

Tools that open Apple's iPhone OS 1.0 restore file (an `.ipsw`) and turn the
ARM binaries inside it into C-like listings.

This repository holds the tools only. It has no firmware and no listings:
use your own copy of the restore file (for a device you own) and run the
steps below.

## One command

```sh
python tools/ios1dump.py iPhone1,1_1.0_1A543a_Restore.ipsw --out ios1-out
```

It unzips the IPSW, unpacks the kernel cache, and writes the listings of the
kernel, of the kexts in `__KLD` and `__PRELINK`, and of the restore ramdisk.
The root file system stays closed until you pass its key:

```sh
python tools/ios1dump.py iPhone1,1_1.0_1A543a_Restore.ipsw --out ios1-out \
  --key <36-byte-key-hex>
```

`--no-rootfs` stops after the ramdisk. `--seven-zip <path>` names the 7-Zip
program when it is not on `PATH`. Intermediates stay in `<out>/work`.

Write the command on **one line**. The `\` at the end of a line only works
in bash and sh. In cmd and PowerShell it is an extra argument, and the
program stops with `unrecognized arguments: \`.

The program only reads your own file, on your own machine. There is no
network access in it.

## What the restore file holds

| item | what it is | how to open it |
|---|---|---|
| `kernelcache.restore.release.s5l8900xrb` | the XNU kernel, `8900` container + `complzss` LZSS | `tools/unpack_img.py` |
| `694-5262-39.dmg` | the root file system, `encrcdsa` AES + UDIF | `tools/unencrypt_dmg.py`, then `tools/unpack_udif.py` |
| `694-5259-38.dmg` | the restore ramdisk, plain HFS | any HFS tool |
| `Firmware/all_flash/.../iBoot`, `LLB` | bootloaders, `8900` + IMG2 | plain ARM code, no header, no symbols |

The build used here is iPhone1,1 `1.0` (`1A543a`).

## The kernel container

`8900` is a small header in front of a `complzss` stream at `0x980`. The LZSS
is Okumura's algorithm with a **ring buffer**, not a distance window:
4096 bytes pre-filled with spaces, written from index 4078, one flag byte per
8 items, and a two-byte back-reference of a 12-bit ring index and a 4-bit
length minus 2. Say so in the code: reading the back-reference as a distance
fails on the first structure.

`tools/unpack_img.py` prints the size and checks the Adler-32 from the
header.

## The encrypted root file system

The DMG header says `encrcdsa`, version 2:

```
0x00 "encrcdsa"   0x08 version 2   0x34 block size 4096
0x38 data size    0x40 data offset 0x1e000
```

The key is 36 bytes: a 16-byte AES-128 key, then a 20-byte HMAC-SHA1 key. For
each 4096-byte chunk N:

```
IV        = HMAC-SHA1(hmac_key, BE32(N))[0:16]
plaintext = AES-128-CBC-decrypt(chunk, aes_key, IV)
```

The result is a UDIF disk image. Its plist holds the `blkx` chunk table, so
`tools/unpack_udif.py` writes the chunks back to their disk offsets. The HFSX
volume then starts at `0x9000` and any HFS tool can extract the files.

The key is not in this repository. Supply your own.

## Kernel extensions

The kernel has more code than its main `__text`:

| segment | what it is |
|---|---|
| `__KLD` | the kernel linker |
| `__PRELINK` | the prelinked kexts, back to back |

`__KLD` has a symbol table. `__PRELINK` is one flat block where each kext is
its own small 32-bit Mach-O (`MH_OBJECT`) at a page boundary. The driver
scans for `0xfeedface`, keeps the headers whose load commands fit and point
at a sensible `__text`, and skips the second copy of each header. Kext
`LC_SYMTAB` has `nsyms = 0`, so their functions come out as `sub_<address>`.

## The tools

* `tools/ios1dump.py <ipsw> [--out DIR] [--key HEX]` — the whole pipeline in
  one command; runs the tools below.
* `tools/unencrypt_dmg.py <dmg> <key-hex> <out>` — decrypts an `encrcdsa` image.
* `tools/unpack_udif.py <dmg> <out>` — restores a UDIF image to a flat disk image.
* `tools/unpack_img.py <img> <out>` — unwraps `8900` + `complzss`.
* `tools/macho_decompile.py <macho> <outdir>` — 32-bit ARM Mach-O to a C-like
  listing: function starts from the symbol table, `bl` targets and prologues;
  stub calls resolved to imported names; `[pc, …]` literals resolved to
  symbols and strings; ARM or Thumb picked per range; decoding steps over
  literal pools.
* `tools/decompile_tree.py <src> <out>` — the above over a whole tree, plus an
  index.
* `tools/decompile_kexts.py <kernel> <outdir>` — the kext images in `__KLD`
  and `__PRELINK`.
* `tools/make_index.py <dir>` — writes `INDEX.md` for a folder of listings.

Python 3 with `capstone` and `pycryptodome`:

```sh
pip install capstone pycryptodome
```

## What the output looks like

```c
int lookup(int a) {
    // push {r4, r7, lr}
    r7 = sp + 4;
    r4 = r0;
    r0 = *(u32 *)(r4 + 0x10);
    if (r0 == 0) goto L_8000a1c;
    ((void (*)())r0)();
L_8000a1c:
    // pop {r4, r7, pc}
    return r0;
}
```

* Registers are variables `r0`…`r12`, `lr`, `sp`. Arguments arrive in
  `r0`–`r3`, the result leaves in `r0`.
* Every signature is `int f()`: arguments have no names.
* `goto L_x` is a branch. Loops are not rebuilt.
* `(u32)&name` is a symbol address, `(u32)"text"` a string address,
  `*(u32 *)0x1234` a fixed memory address.

## Limits

* It reads like assembly with C syntax, in program order. There is no
  control-flow graph, no types and no struct layout.
* Data inside `__text` can show up as odd functions; starts come from
  patterns.
* Only `__text` is decompiled.
* The listings are not buildable source. Do not expect to compile them back
  into firmware.

## Use

Take the firmware from your own device and keep it to yourself. Do not
publish the IPSW, the disk images, the key or the listings.
