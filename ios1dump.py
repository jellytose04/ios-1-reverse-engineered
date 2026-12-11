#!/usr/bin/env python3
"""Turn an iPhone OS 1.0 restore file (IPSW) into C-like listings.

    python tools/ios1dump.py <ipsw> [--out DIR] [--key HEX] [--no-rootfs]

The program works only on your own file, on your own machine. It writes the
listings to DIR (default ./ios1-out) and keeps the intermediate images in
DIR/work. Nothing is sent anywhere.

Steps:
    1. unzip the IPSW                      -> work/extracted
    2. kernel cache  -> flat Mach-O        -> work/kernel.macho
    3. kernel and its kexts                -> listings/kernel.macho.c,
                                              listings/kexts/
    4. restore ramdisk (HFS)               -> listings/ramdisk/
    5. root file system, if --key is given -> listings/rootfs/

Step 5 needs the 36-byte key for this build's root file system. Without it,
the program still does the kernel, the kexts and the ramdisk. Steps 4 and 5
need 7-Zip to read HFS ("7z" on PATH, or --seven-zip).
"""
import argparse
import os
import shutil
import subprocess
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
MACHO_MAGIC = b'\xce\xfa\xed\xfe'


def seven_zip(explicit):
    if explicit:
        return explicit if os.path.exists(explicit) else shutil.which(explicit)
    for name in ('7z', '7za', '7z.exe'):
        found = shutil.which(name)
        if found:
            return found
    for path in (r'C:\Program Files\7-Zip\7z.exe',
                 r'C:\Program Files (x86)\7-Zip\7z.exe'):
        if os.path.exists(path):
            return path
    return None


def run(script, args, shown=None):
    """Run one of the sibling tools; returns True when it succeeds."""
    cmd = [sys.executable, os.path.join(HERE, script)] + [str(a) for a in args]
    print('  $ %s %s' % (script, ' '.join(shown or args)))
    return subprocess.call(cmd) == 0


def extract_seven(zip_path, image, out_dir):
    """Unpack with 7-Zip. Success = files came out, not exit status 0.

    On Windows 7-Zip cannot make the symbolic links in an iPhone volume, so
    it reports errors and a nonzero status even when every real file is out.
    """
    os.makedirs(out_dir, exist_ok=True)
    cmd = [zip_path, 'x', '-y', '-o' + out_dir, image]
    proc = subprocess.run(cmd, capture_output=True, text=True, errors='replace')
    files = sum(len(names) for _root, _dirs, names in os.walk(out_dir))
    if not files:
        print('  7-Zip wrote no files from %s' % os.path.basename(image))
        return False
    # Windows cannot make the symbolic links in an iPhone volume without a
    # special privilege. Those links hold no code, so the run continues.
    errors = [line for line in proc.stderr.splitlines() if 'ERROR' in line]
    links = [line for line in errors if 'symbolic link' in line]
    if links:
        print('  %d symbolic link(s) skipped: Windows needs a privilege for '
              'these, and their targets are extracted anyway' % len(links))
    for line in errors:
        if line not in links:
            print('  ' + line)
    print('  7-Zip wrote %d files' % files)
    return True


def find_hfs_volume(data):
    """Return (start, size) of the first HFS or HFSX volume in a disk image."""
    limit = min(len(data) - 2048, 16 << 20)
    for off in range(0, limit, 512):
        if data[off:off + 2] not in (b'HX', b'H+'):
            continue
        start = off - 1024
        if start < 0:
            continue
        block_size = int.from_bytes(data[off + 0x28:off + 0x2c], 'big')
        blocks = int.from_bytes(data[off + 0x2c:off + 0x30], 'big')
        if block_size < 512 or block_size > 1 << 16 or block_size & (block_size - 1):
            continue
        size = block_size * blocks
        if 0 < size <= len(data) - start:
            return start, size
    return None


def is_hfs(path):
    try:
        with open(path, 'rb') as fh:
            head = fh.read(16 << 20)
    except OSError:
        return False
    return find_hfs_volume(head) is not None


def extract_tree(zip_path, image, tree):
    """Open a DMG or a bare HFS image; return the folder that holds the files.

    7-Zip sometimes stops at the HFS volume and sometimes goes all the way to
    the files, so check what came out.
    """
    stage = tree + '.stage'
    if not extract_seven(zip_path, image, stage):
        return None
    found = []
    for root, _dirs, files in os.walk(stage):
        for name in files:
            found.append(os.path.join(root, name))
    if len(found) == 1 and is_hfs(found[0]):
        print('  HFS volume inside: %s' % os.path.basename(found[0]))
        return tree if extract_seven(zip_path, found[0], tree) else None
    return stage


def mark(step, text):
    print('\n== %s: %s' % (step, text))


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument('ipsw', help='the .ipsw file you own')
    ap.add_argument('--out', default='ios1-out', help='output folder')
    ap.add_argument('--key', default=os.environ.get('IOS1_ROOTFS_KEY', ''),
                    help='36-byte root file system key as hex')
    ap.add_argument('--no-rootfs', action='store_true',
                    help='stop after the ramdisk')
    ap.add_argument('--seven-zip', default=None, help='path to the 7z program')
    args = ap.parse_args()

    if not os.path.isfile(args.ipsw):
        print('no such file: %s' % args.ipsw)
        return 1
    out = os.path.abspath(args.out)
    work = os.path.join(out, 'work')
    listings = os.path.join(out, 'listings')
    os.makedirs(work, exist_ok=True)
    os.makedirs(listings, exist_ok=True)
    sz = seven_zip(args.seven_zip)

    mark('1/5', 'unzip %s' % os.path.basename(args.ipsw))
    extracted = os.path.join(work, 'extracted')
    os.makedirs(extracted, exist_ok=True)
    with zipfile.ZipFile(args.ipsw) as zf:
        zf.extractall(extracted)
    names = []
    for root, _dirs, files in os.walk(extracted):
        for name in files:
            names.append(os.path.join(root, name))
    kernel_src = next((n for n in names
                       if os.path.basename(n).startswith('kernelcache')), None)
    dmgs = sorted((n for n in names if n.lower().endswith('.dmg')),
                  key=os.path.getsize)
    print('  %d files, %d DMG, kernel %s'
          % (len(names), len(dmgs),
             os.path.basename(kernel_src) if kernel_src else 'MISSING'))

    mark('2/5', 'unpack the kernel cache')
    kernel = os.path.join(work, 'kernel.macho')
    if kernel_src and run('unpack_img.py', [kernel_src, kernel]):
        ok = run('macho_decompile.py', [kernel, listings])
    else:
        print('  kernel cache not found, stopping')
        return 1

    mark('3/5', 'kernel extensions in __KLD and __PRELINK')
    run('decompile_kexts.py', [kernel, os.path.join(listings, 'kexts')])

    ramdisk = next((d for d in dmgs if 'ramdisk' in d.lower()
                    or os.path.getsize(d) < 40 << 20), None)
    mark('4/5', 'restore ramdisk')
    if not ramdisk:
        print('  no ramdisk image in this IPSW')
    elif not sz:
        print('  no 7-Zip found, so the HFS images stay closed; '
              'pass --seven-zip')
    else:
        tree = os.path.join(work, 'ramdisk')
        src = extract_tree(sz, ramdisk, tree)
        if src:
            run('decompile_tree.py', [src, os.path.join(listings, 'ramdisk')])

    mark('5/5', 'root file system')
    root = next((d for d in dmgs if d != ramdisk), None)
    if args.no_rootfs:
        print('  skipped (--no-rootfs)')
    elif not args.key:
        print('  skipped: no --key, so the encrypted image stays closed')
    elif not root:
        print('  no root file system image in this IPSW')
    elif not sz:
        print('  skipped: no 7-Zip for the HFS volume')
    else:
        plain = os.path.join(work, 'rootfs.dmg')
        if run('unencrypt_dmg.py', [root, args.key, plain],
               shown=[root, '<key>', plain]):
            if b'koly' not in open(plain, 'rb').read()[-4096:]:
                print('  the decrypted image has no UDIF trailer: the key is '
                      'probably wrong for this build')
                plain = None
        if plain and os.path.exists(plain):
            disk = os.path.join(work, 'rootfs_disk.img')
            volume = os.path.join(work, 'rootfs_volume.img')
            if run('unpack_udif.py', [plain, disk]):
                data = open(disk, 'rb').read()
                found = find_hfs_volume(data)
                if not found:
                    print('  no HFS volume found in the disk image')
                else:
                    start, size = found
                    print('  HFS volume at 0x%x, %d bytes' % (start, size))
                    with open(volume, 'wb') as fh:
                        fh.write(data[start:start + size])
                    tree = os.path.join(work, 'rootfs')
                    src = extract_tree(sz, volume, tree)
                    if src:
                        run('decompile_tree.py',
                            [src, os.path.join(listings, 'rootfs')])

    mark('done', 'what was written')
    total_files = total_funcs = total_bytes = 0
    for root_dir, _dirs, files in os.walk(listings):
        for name in files:
            if not name.endswith('.c'):
                continue
            path = os.path.join(root_dir, name)
            text = open(path, encoding='utf-8', errors='replace').read()
            total_files += 1
            total_funcs += text.count('\nint ') + int(text.startswith('int '))
            total_bytes += len(text)
    print('  %s' % listings)
    print('  %d files, %d functions, %.1f MB of listings'
          % (total_files, total_funcs, total_bytes / 1e6))
    print('  work files stay in %s; delete that folder to free the space'
          % work)
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
