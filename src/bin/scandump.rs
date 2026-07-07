// scandump: trigger an EV7 JTAG scan dump via the CMM (SM opcode 0x50a ->
// smlan_ev7 -> ev7_scandump). The scan chain is port-driven (cpu_scan_dump_block),
// independent of the EV7 executing, so it works on a HALTED/wedged CPU (gated
// only on EV7 power). The CMM TFTPs the dump out as <name>NNN.sd (sprintf
// "%s%03d.sd") to the given TFTP host.
//
// SM payload (handler reads, body+0x10 = payload[0]):
//   payload[0]      cpu (u8)            -> ev7_scandump param_1
//   payload[4..6]   count (u16 LE)      -> number of scan blocks (0 => default 4)
//   payload[8..12]  tftp host IP octets -> param_3 (CMM byte-reverses internally)
//   payload[12..]   base filename (nul-terminated) -> param_2
//
// Usage:
//   scandump [--mbm IP] [--ev7-ip 10.0.1.1] [--cpu N] [--count N]
//            [--tftp 10.253.0.254] [--name BASE]
//   scandump --decode FILE [--cpu N]
//   scandump --sd FILE
//   scandump --sd-diff FILE_A FILE_B
//   scandump --sd-decode FILE --map MAP.tsv
//
// dst_ip = --ev7-ip routes the SM packet through PMUS to the CMM owning that
// drawer; --cpu selects which EV7 in the dump call.
//
// --sd FILE: parse a captured ".sd" scan-dump (ASCII "R: NN xx xx..." blocks)
// and report block/bit counts. The CMM emits no register map, so this just
// normalizes the latch bitstream for later correlation.
//
// --sd-diff A B: parse two .sd dumps and list scan-chain bit positions that
// differ (block index, bit offset). Dump with a register set to value A, again
// to value B, and diff to locate that register's latches, the practical way to
// build an EV7 scan-ring map empirically (no map exists in CMM firmware).
//
// --sd-decode FILE --map MAP: reconstruct named register values from a (hung)
// scan dump using a scan-ring map (TSV: label, reg_bit, block, bit) built by the
// correlation procedure. See SCANRING-CORRELATION.md.
//
// --decode FILE: offline decode of a captured per-CPU PAL impure (CNS) image.
// On a fatal machine check the PALcode writes NO logout frame; it saves the
// halt state into the per-CPU CNS area instead. Given that area's bytes (sliced
// from a memory/scan image), this prints the halt code, reason, WHAMI, and the
// saved GPRs (incl. r21=impure base and r22=mchk summary, whose bit 63 selects
// logout halt_code 0x1000 vs 0x1001). The file may hold several CPUs back to
// back (stride CNS_SIZE); --cpu N selects which slot.

use marvel_sm::{
    ev7_scan_mode_payload, fmt_ip, parse_ipv4, CnsArea, ScanDump, ScanRingMap, SmSocket,
    OPCODE_EV7_SCAN_MODE, OPCODE_SCAN_DUMP,
};
use std::time::Duration;

fn parse_num(s: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Ok(u64::from_str_radix(h, 16)?)
    } else {
        Ok(s.parse::<u64>()?)
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let mut mbm = "10.253.0.1".to_string();
    let mut ev7_ip = "10.0.1.1".to_string();
    let mut cpu: u8 = 0;
    let mut count: u16 = 0;
    let mut tftp = "10.253.0.254".to_string();
    let mut name = "megalith-scan".to_string();
    let mut decode: Option<String> = None;
    let mut sd: Option<String> = None;
    let mut sd_diff: Option<(String, String)> = None;
    let mut sd_decode: Option<String> = None;
    let mut map: Option<String> = None;
    let mut scan_on: Option<u8> = None;
    let mut scan_off: Option<u8> = None;

    while let Some(a) = args.next() {
        let mut next = || args.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--mbm" => mbm = next()?,
            "--ev7-ip" => ev7_ip = next()?,
            "--cpu" => cpu = parse_num(&next()?)? as u8,
            "--count" => count = parse_num(&next()?)? as u16,
            "--tftp" => tftp = next()?,
            "--name" => name = next()?,
            "--decode" => decode = Some(next()?),
            "--sd" => sd = Some(next()?),
            "--sd-diff" => sd_diff = Some((next()?, next()?)),
            "--sd-decode" => sd_decode = Some(next()?),
            "--map" => map = Some(next()?),
            "--scan-on" => scan_on = Some(parse_num(&next()?)? as u8),
            "--scan-off" => scan_off = Some(parse_num(&next()?)? as u8),
            s => return Err(format!("unknown argument {s}").into()),
        }
    }

    if let Some(c) = scan_on {
        return scan_mode(&mbm, &ev7_ip, c, true);
    }
    if let Some(c) = scan_off {
        return scan_mode(&mbm, &ev7_ip, c, false);
    }

    if let Some(path) = decode {
        return decode_cns(&path, cpu);
    }
    if let Some(path) = sd {
        return summarize_sd(&path);
    }
    if let Some((a, b)) = sd_diff {
        return diff_sd(&a, &b);
    }
    if let Some(path) = sd_decode {
        let map = map.ok_or("--sd-decode requires --map MAP.tsv")?;
        return decode_sd(&path, &map);
    }

    let ev7 = parse_ipv4(&ev7_ip)?;
    let tftp_octets: std::net::Ipv4Addr = tftp.parse()?;
    let nb = name.as_bytes();

    // 12 header bytes + filename + nul terminator.
    let mut payload = vec![0u8; 12 + nb.len() + 1];
    payload[0] = cpu;
    payload[4..6].copy_from_slice(&count.to_le_bytes());
    // TFTP host: store octets in order; the CMM byte-reverses internally.
    payload[8..12].copy_from_slice(&tftp_octets.octets());
    payload[12..12 + nb.len()].copy_from_slice(nb);

    let sm = SmSocket::connect(&mbm, Duration::from_secs(10))?;
    eprintln!(
        "scandump: cpu={cpu} count={} (0=default 4) tftp={tftp} name={name} via MBM {} -> EV7 {}",
        count, fmt_ip(sm.dst_ip), fmt_ip(ev7),
    );
    eprintln!("watch serial for: 'Scanning N blocks from cpu' ... 'starting tftp' ... 'Finished tftp put'");
    eprintln!("expect file(s) {name}NNN.sd in the TFTP root");

    sm.send_request_to(OPCODE_SCAN_DUMP, ev7, &payload)?;
    match sm.recv() {
        Ok(resp) => println!(
            "CMM replied opcode=0x{:04x} result=0x{:04x} (0=ok, 0xf=scan failed)",
            resp.opcode, resp.result,
        ),
        Err(e) => {
            if let Some(io) = e.downcast_ref::<std::io::Error>() {
                if matches!(io.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) {
                    println!("no CMM reply yet (scan+tftp can take a while; watch serial)");
                    return Ok(());
                }
            }
            return Err(e);
        }
    }
    Ok(())
}

/// Send SM opcode 0x0503 to scan-enable (halt-scan) or disable an EV7.
fn scan_mode(mbm: &str, ev7_ip: &str, cpu: u8, enable: bool) -> Result<(), Box<dyn std::error::Error>> {
    let ev7 = parse_ipv4(ev7_ip)?;
    let sm = SmSocket::connect(mbm, Duration::from_secs(10))?;
    let payload = ev7_scan_mode_payload(cpu, enable);
    eprintln!(
        "scan-mode: cpu={cpu} {} via MBM {} -> EV7 {}",
        if enable { "ENABLE (halt-scan)" } else { "DISABLE" },
        fmt_ip(sm.dst_ip),
        fmt_ip(ev7),
    );
    sm.send_request_to(OPCODE_EV7_SCAN_MODE, ev7, &payload)?;
    match sm.recv() {
        Ok(resp) => println!(
            "CMM replied opcode=0x{:04x} result=0x{:04x} (0=ok)",
            resp.opcode, resp.result
        ),
        Err(e) => {
            if let Some(io) = e.downcast_ref::<std::io::Error>() {
                if matches!(io.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) {
                    println!("no CMM reply yet (watch serial)");
                    return Ok(());
                }
            }
            return Err(e);
        }
    }
    Ok(())
}

/// Offline decode of a captured per-CPU CNS (PAL impure) image.
fn decode_cns(path: &str, cpu: u8) -> Result<(), Box<dyn std::error::Error>> {
    let img = std::fs::read(path)?;
    let off = CnsArea::cpu_offset(cpu as usize);
    let cns = CnsArea::parse(&img, off).ok_or_else(|| {
        format!(
            "file {} too short for CPU {} CNS (need offset 0x{:x}+0x{:x}, have 0x{:x})",
            path,
            cpu,
            off,
            marvel_sm::CNS_SIZE,
            img.len()
        )
    })?;

    println!("CNS image {path}  CPU {cpu}  (offset 0x{off:x}, stride 0x{:x})", marvel_sm::CNS_SIZE);
    println!("  flag       0x{:016x}", cns.flag);
    println!("  whami      0x{:016x}", cns.whami);
    println!(
        "  halt       0x{:016x}  ({})",
        cns.halt,
        CnsArea::halt_reason_name(cns.halt)
    );
    let halt_code_note = match cns.halt_code {
        marvel_sm::HALT_CODE_MCHK => "machine check (logged)",
        marvel_sm::HALT_CODE_MCHK_SEVERE => "machine check (severe/non-retryable)",
        _ => "-",
    };
    println!("  halt_code  0x{:016x}  ({halt_code_note})", cns.halt_code);
    let summ = cns.mchk_summary();
    println!(
        "  r22 (mchk summary) 0x{:016x}  -> logout halt_code {}",
        summ,
        if (summ as i64) < 0 { "0x1001 (severe)" } else { "0x1000 (logged)" }
    );
    println!("  r21 (impure base)  0x{:016x}", cns.gpr[21]);
    println!("  GPRs:");
    for row in 0..8 {
        let mut line = String::new();
        for col in 0..4 {
            let r = row * 4 + col;
            line.push_str(&format!("    r{r:<2}=0x{:016x}", cns.gpr[r]));
        }
        println!("{line}");
    }

    if cns.flag == 0 && cns.halt == 0 && cns.whami == 0 && summ == 0 {
        eprintln!(
            "note: all key fields zero: wrong CPU slot, wrong base offset, or a never-populated area."
        );
    }
    Ok(())
}

/// Parse and summarize a captured .sd scan dump.
fn summarize_sd(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(path)?;
    let dump = ScanDump::parse(&text)?;
    println!("scan dump {path}: {} block(s), {} total bits", dump.blocks.len(), dump.total_bits());
    for b in &dump.blocks {
        println!("  block 0x{:02x}: {} octets ({} bits)", b.index, b.data.len(), b.bit_count());
    }
    eprintln!("note: bit->register mapping is not in CMM firmware; use --sd-diff to correlate.");
    Ok(())
}

/// Diff two .sd dumps; print scan-chain bit positions that changed.
fn diff_sd(a: &str, b: &str) -> Result<(), Box<dyn std::error::Error>> {
    let da = ScanDump::parse(&std::fs::read_to_string(a)?)?;
    let db = ScanDump::parse(&std::fs::read_to_string(b)?)?;
    let diffs = da.diff(&db);
    println!("{} differing bit(s) between {a} and {b}:", diffs.len());
    for (blk, bit) in &diffs {
        println!("  block 0x{blk:02x} bit {bit}");
    }
    Ok(())
}

/// Reconstruct named register values from a scan dump using a scan-ring map.
fn decode_sd(sd_path: &str, map_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let dump = ScanDump::parse(&std::fs::read_to_string(sd_path)?)?;
    let map = ScanRingMap::parse(&std::fs::read_to_string(map_path)?)?;
    println!("decoded registers from {sd_path} via {map_path}:");
    for label in map.labels() {
        match map.decode(&dump, &label) {
            Some(v) => println!("  {label:<6} = 0x{v:016x}"),
            None => println!("  {label:<6} = <map references a block not in dump>"),
        }
    }
    Ok(())
}
