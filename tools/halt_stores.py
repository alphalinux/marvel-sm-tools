#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Find every PAL store to logout frame+0x50 (halt_code) and the immediate
values (lda rX,imm(r31)) that feed it within the preceding window."""
import sys, struct

data = open(sys.argv[1], "rb").read()
ws = struct.unpack("<%dI" % (len(data)//4), data[:len(data)//4*4])

def hw_st(w):  # opcode 0x1f
    return (w >> 26) == 0x1f
def hw_ld(w):  # opcode 0x1b
    return (w >> 26) == 0x1b
def disp12(w):
    d = w & 0xfff
    return d - 0x1000 if d >= 0x800 else d
def lda_imm(w):  # lda rX, imm(r31)
    if (w >> 26) == 0x08 and ((w >> 16) & 0x1f) == 31:
        return w & 0xffff
    return None
def ra(w): return (w >> 21) & 0x1f
def rb(w): return (w >> 16) & 0x1f

WIN = 10
seen = {}
for i, w in enumerate(ws):
    if (hw_st(w)) and (w & 0xfff) == 0x50:
        # storing register ra(w) to (rb+0x50). collect lda immediates feeding ra in window
        target = ra(w)
        vals = []
        for j in range(max(0, i-WIN), i):
            v = lda_imm(ws[j])
            if v is not None and ra(ws[j]) == target:
                vals.append(v)
        if vals:
            key = tuple(sorted(set(vals)))
            seen.setdefault(key, []).append(i*4)

print("halt_code values written to frame+0x50 (by feeding lda imm sets):")
for key, offs in sorted(seen.items()):
    hexkey = [hex(v) for v in key]
    print(f"  values={hexkey}  sites={len(offs)}  e.g. {[hex(o) for o in offs[:4]]}")

# Also: any store to +0x50 whose source isn't an obvious lda (computed value)
print("\nAll +0x50 store sites (context dump of first 3):")
sites = [i for i, w in enumerate(ws) if hw_st(w) and (w & 0xfff) == 0x50]
print(f"total +0x50 stores: {len(sites)}")
