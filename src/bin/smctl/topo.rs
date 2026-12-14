// SPDX-License-Identifier: GPL-3.0-or-later

// smctl topo: GET SYSTEM TOPOLOGY (0x0330). The PMUS answers it itself
// (pmus_gettopology), one reply per node, then END OF LIST.

use crate::common::{Global, R};
use marvel_sm::{
    OPCODE_DISCOVERY_CHANGE, OPCODE_END_OF_LIST, OPCODE_GET_SYSTEM_TOPOLOGY, choose_dst, fmt_ip,
};

pub fn run(g: &Global, args: &[String]) -> R<()> {
    if let Some(a) = args.first() {
        return Err(format!("topo takes no arguments, got {a:?}").into());
    }
    let sm = g.connect(5)?;
    let dst = choose_dst(OPCODE_GET_SYSTEM_TOPOLOGY, g.to, None, sm.dst_ip)?;
    eprintln!(
        "src: {}  udp_dst: {}  pkt_dst: {}",
        fmt_ip(sm.src_ip),
        fmt_ip(sm.dst_ip),
        fmt_ip(dst)
    );

    sm.send_request_to(OPCODE_GET_SYSTEM_TOPOLOGY, dst, &[])?;

    let mut n = 0usize;
    println!(
        "{:<5} {:>8}  {:>4}  {:<6}  raw bytes",
        "entry", "ip", "type", "result"
    );
    println!("{}", "-".repeat(70));

    loop {
        let resp = match sm.recv() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("recv error after {n} entries: {e}");
                break;
            }
        };

        match resp.opcode {
            OPCODE_END_OF_LIST => {
                eprintln!("end of list after {n} entries");
                break;
            }
            OPCODE_DISCOVERY_CHANGE => {
                eprintln!("discovery change, restarting");
                sm.send_request_to(OPCODE_GET_SYSTEM_TOPOLOGY, dst, &[])?;
                n = 0;
                continue;
            }
            _ => {}
        }

        let payload_hex: String = resp
            .payload
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");

        println!(
            "[{n:<3}] opcode=0x{:04x}  result=0x{:04x}  src={}  payload: {payload_hex}",
            resp.opcode,
            resp.result,
            fmt_ip(resp.src_ip),
        );
        n += 1;
    }

    Ok(())
}
