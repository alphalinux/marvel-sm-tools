// SPDX-License-Identifier: GPL-3.0-or-later

// smctl memread: read EV7 IPR, CSR or memory space through the CPU's SROM
// mailbox. The request is SM opcode 0x0E05 addressed to an EV7 IP. The CMM's
// smlan_rx routes 0x0E05 by the header destination: an EV7 IP (10.0.1.1 for
// CPU 0, 10.0.1.2 for CPU 1) goes to smlan_ev7_dispatch and then
// srom_send_cpu_direct, which hands the request to the EV7 over the mailbox.
// Any other destination reads the CMM's own memory instead.
//
// The EV7 answers only after a pulsed reset (cli_dumpEv7 with scan_flag=0 from
// the MBM VxWorks shell does one). A CPU running the SRM console or Linux, or
// one that just went through a partition reset, never services the mailbox and
// the reply is status 0x0004. Do not pulse-reset a CPU on a healthy running
// box: doing it to CPU 1 crashed CPU 0. A malformed request leaves the mailbox
// dead until the next pulsed reset.
//
// The stock MBM does not forward 0x0E05; mbm-decompiler patch 0005 adds it.
//
// Usage:
//   memread [--cpu N] [--space ipr|csr|mem|rambus]
//           [--elem 1|2|4|8] --addr 0xADDR --len 0xN
//   memread ... --raw            # dump the first raw SM reply
//
// --cpu picks the EV7 (default 0, header destination 10.0.1.<cpu+1>); --to
// overrides the destination outright.

use crate::common::{Global, R, dump_at, num};
use marvel_sm::{
    EV7_READ_MAX_BYTES, EV7_READ_MAX_COUNT, EV7_SPACE_CSR, EV7_SPACE_IPR, EV7_SPACE_MEM,
    EV7_SPACE_RAMBUS, OPCODE_EV7_READ, choose_dst, ev7_ip, ev7_read_payload, fmt_ip,
};

pub fn run(g: &Global, args: &[String]) -> R<()> {
    let mut args = args.iter().cloned();
    let mut cpu: u8 = 0;
    let mut space = EV7_SPACE_MEM;
    let mut elem: u8 = 1;
    let mut addr: u64 = 0;
    let mut len: u64 = 0x40;
    let mut raw = false;

    while let Some(a) = args.next() {
        let mut next = || args.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--cpu" => cpu = num(&next()?)?,
            "--space" => {
                space = match next()?.as_str() {
                    "ipr" => EV7_SPACE_IPR,
                    "csr" => EV7_SPACE_CSR,
                    "mem" => EV7_SPACE_MEM,
                    "rambus" => EV7_SPACE_RAMBUS,
                    other => return Err(format!("bad --space {other}").into()),
                }
            }
            "--elem" => elem = num(&next()?)?,
            "--addr" => addr = num(&next()?)?,
            "--len" => len = num(&next()?)?,
            "--raw" => raw = true,
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    if !matches!(elem, 1 | 2 | 4 | 8) {
        return Err(format!("bad --elem {elem}: must be 1, 2, 4 or 8").into());
    }
    if len % elem as u64 != 0 {
        return Err(format!("--len 0x{len:x} is not a multiple of --elem {elem}").into());
    }

    let sm = g.connect(10)?;
    let ev7 = choose_dst(OPCODE_EV7_READ, g.to, Some(ev7_ip(cpu)), sm.dst_ip)?;
    eprintln!(
        "memread: space={space} elem={elem} addr=0x{addr:x} len=0x{len:x} via MBM {} -> EV7 {}",
        fmt_ip(sm.dst_ip),
        fmt_ip(ev7),
    );

    // The CMM performs `count` reads per request and returns at most
    // EV7_READ_MAX_COUNT elements in one reply, and the firmware caps a request
    // at EV7_READ_MAX_BYTES.
    let max_chunk = (EV7_READ_MAX_COUNT * elem as usize).min(EV7_READ_MAX_BYTES) as u64;
    let mut out: Vec<u8> = Vec::new();
    let mut cur = addr;
    let mut remaining = len;
    while remaining > 0 {
        let chunk = remaining.min(max_chunk);
        let count = (chunk / elem as u64) as u32;
        let payload = ev7_read_payload(space, cur, elem, count);
        let resp = sm.request_to(OPCODE_EV7_READ, ev7, &payload)?;
        if raw {
            eprintln!(
                "raw resp: opcode=0x{:04x} result=0x{:04x} payload_len={}",
                resp.opcode,
                resp.result,
                resp.payload.len()
            );
            dump_at(0, &resp.payload);
            return Ok(());
        }
        if resp.result == 0x0004 {
            return Err(format!(
                "read @0x{cur:x}: status 0x0004, the EV7 did not service the mailbox \
                 (it answers only after a pulsed reset)"
            )
            .into());
        }
        if resp.result != 0 {
            return Err(format!("read @0x{cur:x} failed: result=0x{:04x}", resp.result).into());
        }
        // The data starts at the beginning of the reply payload, as verified on
        // hardware with GS1280 scripts/ev7read.py against OCLA0_CTL.
        let take = (chunk as usize).min(resp.payload.len());
        if take < chunk as usize {
            eprintln!(
                "memread: short reply @0x{cur:x}: {} of {chunk} bytes",
                resp.payload.len()
            );
        }
        out.extend_from_slice(&resp.payload[..take]);
        cur += chunk;
        remaining -= chunk;
    }
    dump_at(addr, &out);
    Ok(())
}
