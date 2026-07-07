// memread: read EV7 memory/CSR space via the CMM SROM-mailbox examine
// primitive (SM opcode 0x050e -> smlan_ev7 -> smlan_ev7_read). Requires a
// RESPONSIVE EV7 (the SROM mailbox is serviced by the CPU); a fully wedged CPU
// needs the port-driven scan dump instead.
//
// Usage:
//   memread [--mbm IP] [--ev7-ip 10.0.1.1] [--space mem|csr|io|rambus]
//           [--elem 1|2|4|8] --addr 0xPHYS --len 0xN
//   memread ... --raw            # dump full raw SM response (offset calibration)
//
// dst_ip = --ev7-ip routes the SM packet through PMUS to the CMM owning that
// drawer (same routing as scandump's 0x50a).
use std::time::Duration;

use marvel_sm::{
    ev7_read_payload, fmt_ip, parse_ipv4, SmSocket, EV7_READ_MAX_BYTES, EV7_SPACE_CSR,
    EV7_SPACE_IO, EV7_SPACE_MEM, EV7_SPACE_RAMBUS, OPCODE_EV7_READ,
};

fn parse_num(s: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Ok(u64::from_str_radix(h, 16)?)
    } else {
        Ok(s.parse()?)
    }
}

fn hexdump(base: u64, data: &[u8]) {
    for (i, chunk) in data.chunks(16).enumerate() {
        let off = base + (i * 16) as u64;
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' })
            .collect();
        println!("{off:012x}  {:<47}  {ascii}", hex.join(" "));
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let mut mbm = "10.0.0.1".to_string();
    let mut ev7_ip = "10.0.1.1".to_string();
    let mut space = EV7_SPACE_MEM;
    let mut elem: u8 = 1;
    let mut addr: u64 = 0;
    let mut len: u64 = 0x40;
    let mut raw = false;

    let mut next = || -> Result<String, Box<dyn std::error::Error>> {
        args.next().ok_or_else(|| "missing argument".into())
    };
    while let Some(a) = next().ok() {
        match a.as_str() {
            "--mbm" => mbm = next()?,
            "--ev7-ip" => ev7_ip = next()?,
            "--space" => {
                space = match next()?.as_str() {
                    "mem" => EV7_SPACE_MEM,
                    "csr" => EV7_SPACE_CSR,
                    "io" => EV7_SPACE_IO,
                    "rambus" => EV7_SPACE_RAMBUS,
                    other => return Err(format!("bad --space {other}").into()),
                }
            }
            "--elem" => elem = parse_num(&next()?)? as u8,
            "--addr" => addr = parse_num(&next()?)?,
            "--len" => len = parse_num(&next()?)?,
            "--raw" => raw = true,
            other => return Err(format!("unknown arg {other}").into()),
        }
    }

    let ev7 = parse_ipv4(&ev7_ip)?;
    let sm = SmSocket::connect(&mbm, Duration::from_secs(10))?;
    eprintln!(
        "memread: space={space} elem={elem} addr=0x{addr:x} len=0x{len:x} via MBM {} -> EV7 {}",
        fmt_ip(sm.dst_ip),
        fmt_ip(ev7),
    );

    let mut out: Vec<u8> = Vec::new();
    let mut cur = addr;
    let mut remaining = len;
    while remaining > 0 {
        let chunk = remaining.min(EV7_READ_MAX_BYTES as u64);
        let count = (chunk / elem as u64) as u32;
        let payload = ev7_read_payload(space, cur, elem, count);
        sm.send_request_to(OPCODE_EV7_READ, ev7, &payload)?;
        let resp = sm.recv()?;
        if raw {
            eprintln!(
                "raw resp: opcode=0x{:04x} result=0x{:04x} payload_len={}",
                resp.opcode,
                resp.result,
                resp.payload.len()
            );
            hexdump(0, &resp.payload);
            return Ok(());
        }
        if resp.result != 0 {
            return Err(format!("read @0x{cur:x} failed: result=0x{:04x}", resp.result).into());
        }
        // Data offset within the response payload is calibrated empirically via
        // --raw; the EV7 read echoes the request body then appends data. For now
        // assume data trails the 0x14-byte echoed body. Adjust DATA_OFF below
        // once calibrated against a known read (HWRPB @ phys 0x10000).
        const DATA_OFF: usize = 0x14;
        let data = resp.payload.get(DATA_OFF..).unwrap_or(&[]);
        let take = (chunk as usize).min(data.len());
        out.extend_from_slice(&data[..take]);
        cur += chunk;
        remaining -= chunk;
    }
    hexdump(addr, &out);
    Ok(())
}
