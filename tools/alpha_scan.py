#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Scan inflated Alpha image for `lda rX, 0x100x(r31)` (halt-code loads) and
nearby stores, to locate the PALcode mchk handler that writes logout halt_code."""
import sys, struct

def words(data):
    n = len(data) // 4
    return struct.unpack("<%dI" % n, data[:n*4])

# Alpha LDA: opcode 0x08 (6 bits) | Ra(5) | Rb(5) | disp(16)
def is_lda(w, rb=None, disp=None):
    if (w >> 26) != 0x08:
        return False
    if rb is not None and ((w >> 16) & 0x1f) != rb:
        return False
    if disp is not None and (w & 0xffff) != disp:
        return False
    return True

def dec(w):
    op = w >> 26
    ra = (w >> 21) & 0x1f
    rb = (w >> 16) & 0x1f
    disp = w & 0xffff
    names = {0x08:"lda",0x09:"ldah",0x28:"ldl",0x29:"ldq",0x2c:"stl",0x2d:"stq",
             0x30:"br",0x34:"bsr",0x38:"blbc",0x39:"beq",0x3a:"blt",0x3b:"ble",
             0x3c:"blbs",0x3d:"bne",0x3e:"bge",0x3f:"bgt"}
    nm = names.get(op, f"op{op:#x}")
    sd = disp-0x10000 if disp >= 0x8000 else disp
    return f"{nm} r{ra},{sd:#x}(r{rb})"

def main():
    data = open(sys.argv[1],"rb").read()
    ws = words(data)
    for target in (0x1001, 0x1002):
        print(f"=== lda rX,{target:#x}(r31) ===")
        for i,w in enumerate(ws):
            if is_lda(w, rb=31, disp=target):
                off = i*4
                print(f"off=0x{off:x}: {dec(w)}")
                for j in range(i-4, i+6):
                    if 0 <= j < len(ws):
                        mark = " <--" if j==i else ""
                        print(f"   0x{j*4:08x}: {ws[j]:08x}  {dec(ws[j])}{mark}")
                print()

if __name__ == "__main__":
    main()
