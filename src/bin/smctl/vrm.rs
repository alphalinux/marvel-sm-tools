// SPDX-License-Identifier: GPL-3.0-or-later

// smctl vrm: Get VRM Status (0x090F). The CMM implements it as
// smlan_handler_get_ev7_status; the MBM must have a PMUS table entry for
// the opcode (patch 0006 in mbm-decompiler) or it answers status 0x0005.
//
// Reply body, 8 bytes of little-endian u16s:
//   +0 presence mask  bits 0..11 = EV7 slot present, bit 12 = extra CPU flag
//   +2 power status   1 = DUO powered
//   +4 not written by the handler (reads as zero)
//   +6 VRM ok mask    13 bits, ~DAT_0003000c & 0x1fff. The CMM clears
//                     DAT_0003000c at power on and env_poll sets a slot's
//                     bit when it reports that slot's VRM as faulted, so a
//                     clear bit here means a fault was reported and 0x1fff
//                     is the healthy value. Reads 0x1fff when powered off.

//
// The SM destination is the CMM (10.0.1.0) unless --to names another.

use crate::common::{Global, R};
use marvel_sm::{CMM_NODE_IP, OPCODE_GET_VRM_STATUS, fmt_ip, rd_u16};

pub fn run(g: &Global, args: &[String]) -> R<()> {
    if let Some(a) = args.first() {
        return Err(
            format!("vrm takes no arguments, got {a:?}; use --to for the destination").into(),
        );
    }
    let dst_ip = g.to.unwrap_or(CMM_NODE_IP);

    let sm = g.connect(10)?;
    eprintln!(
        "src: {}  udp_dst: {}  pkt_dst: {}  opcode: 0x{OPCODE_GET_VRM_STATUS:04x}",
        fmt_ip(sm.src_ip),
        fmt_ip(sm.dst_ip),
        fmt_ip(dst_ip)
    );

    let resp = sm.request_to(OPCODE_GET_VRM_STATUS, dst_ip, &[])?;
    eprintln!(
        "response: opcode=0x{:04x} result=0x{:04x} payload={} bytes",
        resp.opcode,
        resp.result,
        resp.payload.len()
    );
    if resp.result != 0 {
        eprintln!("error status: 0x{:04x}", resp.result);
        std::process::exit(1);
    }

    let p = &resp.payload;
    eprintln!("payload: {p:02x?}");
    if p.len() < 8 {
        eprintln!("response too short: {p:02x?}");
        std::process::exit(1);
    }
    let w = |i: usize| rd_u16(p, i);
    let (presence, power, faults) = (w(0), w(2), w(6));

    let slots: Vec<String> = (0..12)
        .filter(|b| presence >> b & 1 != 0)
        .map(|b| b.to_string())
        .collect();
    println!(
        "EV7 present:  0x{presence:04x}  slots [{}]{}",
        slots.join(" "),
        if presence & 0x1000 != 0 {
            "  +extra"
        } else {
            ""
        }
    );
    println!("DUO power:    {}", if power != 0 { "on" } else { "off" });
    let bad: Vec<String> = (0..13)
        .filter(|b| faults >> b & 1 == 0)
        .map(|b| b.to_string())
        .collect();
    println!(
        "VRM ok mask:  0x{faults:04x}  faulted slots [{}]",
        bad.join(" ")
    );
    Ok(())
}
