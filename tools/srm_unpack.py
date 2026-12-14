#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Explore/unpack the Marvel SRM/PALcode MOP console image (deflate-packed)."""
import sys, zlib, struct

MARKERS = [b"double error halt", b"operator initiated halt",
           b"machine check while in PAL", b"HWRPB", b"P00>>>",
           b"halt code", b"PALcode", b"console"]

def score(b):
    return sum(b.count(m) for m in MARKERS)

def try_inflate(data, off, raw):
    try:
        d = zlib.decompressobj(-15 if raw else 15)
        out = d.decompress(data[off:], 8 << 20)
        out += d.flush()
        return out
    except Exception as e:
        return None

def main():
    path = sys.argv[1]
    data = open(path, "rb").read()
    print(f"file={path} size={len(data)} (0x{len(data):x})")
    # Scan for any offset that inflates to something string-rich.
    best = None
    for raw in (True, False):
        for off in range(0, min(len(data), 0x4000)):
            out = try_inflate(data, off, raw)
            if out and len(out) > 0x10000:
                s = score(out)
                if s > 0 and (best is None or s > best[0]):
                    best = (s, off, raw, len(out), out)
                    print(f"  hit off=0x{off:x} raw={raw} -> {len(out)} bytes score={s}")
    if best:
        s, off, raw, n, out = best
        outpath = path + ".inflated"
        open(outpath, "wb").write(out)
        print(f"BEST off=0x{off:x} raw={raw} size={n} score={s} -> {outpath}")
        for m in MARKERS:
            c = out.count(m)
            if c:
                print(f"  {m!r}: {c}")
    else:
        print("no string-rich inflate found; container likely segmented/other codec")

if __name__ == "__main__":
    main()
