#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Minimal Alpha disassembler, enough to read PALcode mchk flow."""
import sys, struct

R = [f"r{i}" for i in range(32)]; R[31]="zero"
MEM = {0x08:"lda",0x09:"ldah",0x0a:"ldbu",0x0b:"ldq_u",0x0c:"ldwu",0x0d:"stw",
       0x0e:"stb",0x0f:"stq_u",0x28:"ldl",0x29:"ldq",0x2a:"ldl_l",0x2b:"ldq_l",
       0x2c:"stl",0x2d:"stq",0x2e:"stl_c",0x2f:"stq_c"}
BR = {0x30:"br",0x34:"bsr",0x38:"blbc",0x39:"beq",0x3a:"blt",0x3b:"ble",
      0x3c:"blbs",0x3d:"bne",0x3e:"bge",0x3f:"bgt",0x31:"fbeq",0x35:"fbne"}
OP10={0x00:"addl",0x09:"subl",0x0f:"cmpbge",0x12:"s4addl",0x1b:"s4subl",0x1d:"cmpult",
      0x20:"addq",0x29:"subq",0x2d:"cmpeq",0x32:"s8addl",0x3b:"s8subl",0x3d:"cmpule",
      0x4d:"cmplt",0x6d:"cmple"}
OP11={0x00:"and",0x08:"bic",0x14:"cmovlbs",0x16:"cmovlbc",0x20:"bis",0x24:"cmoveq",
      0x26:"cmovne",0x28:"ornot",0x40:"xor",0x44:"cmovlt",0x46:"cmovge",0x48:"eqv",
      0x64:"cmovle",0x66:"cmovgt"}
OP12={0x30:"zap",0x31:"zapnot",0x34:"srl",0x39:"sll",0x3c:"sra",0x06:"extbl",
      0x16:"extwl",0x26:"extll",0x36:"extql",0x1b:"insql",0x57:"insql2"}

def sx(v,b): return v-(1<<b) if v>>(b-1) else v
def dis(w,pc):
    op=w>>26; ra=(w>>21)&31; rb=(w>>16)&31
    if op in MEM:
        d=sx(w&0xffff,16); return f"{MEM[op]} {R[ra]},{d:#x}({R[rb]})"
    if op in BR:
        d=sx(w&0x1fffff,21); return f"{BR[op]} {R[ra]},0x{pc+4+d*4:x}"
    if op==0x1a:
        d=(w>>14)&3; sub={0:'jmp',1:'jsr',2:'ret',3:'jsr_co'}[d]
        return f"{sub} {R[ra]},({R[rb]})"
    if op in (0x10,0x11,0x12,0x13):
        fn=(w>>5)&0x7f; lit=(w>>13)&1
        tab={0x10:OP10,0x11:OP11,0x12:OP12,0x13:{0:'mull',0x20:'umulh'}}[op]
        nm=tab.get(fn,f"{op:#x}.{fn:#x}"); rc=w&31
        src2=f"#{(w>>13)&0xff:#x}" if lit else R[rb]
        return f"{nm} {R[ra]},{src2},{R[rc]}"
    if op==0x18: return f"misc 0x{w&0xffff:x}"
    if op==0x19: return f"hw_mfpr {R[ra]},0x{w&0xffff:x}"
    if op==0x1d: return f"hw_mtpr {R[ra]},0x{w&0xffff:x}"
    if op==0x1b: return f"hw_ld {R[ra]},{sx(w&0xfff,12):#x}({R[rb]}) [f{(w>>12)&0xf:x}]"
    if op==0x1f: return f"hw_st {R[ra]},{sx(w&0xfff,12):#x}({R[rb]}) [f{(w>>12)&0xf:x}]"
    if op==0x1e: return f"hw_ret ({R[rb]})"
    if op==0x00: return f"call_pal 0x{w&0x3ffffff:x}"
    return f".long 0x{w:08x} (op{op:#x})"

def main():
    data=open(sys.argv[1],"rb").read()
    start=int(sys.argv[2],0); end=int(sys.argv[3],0)
    for pc in range(start,end,4):
        w=struct.unpack_from("<I",data,pc)[0]
        print(f"  0x{pc:06x}: {w:08x}  {dis(w,pc)}")

if __name__=="__main__": main()
