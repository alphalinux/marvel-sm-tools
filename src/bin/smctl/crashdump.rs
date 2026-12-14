// SPDX-License-Identifier: GPL-3.0-or-later

// smctl crashdump: drain the logout frames the PMUS holds over the SM protocol
// (UDP:711, opcode 0xB05) and write a raw + decoded archive.
//
// 0xB05 returns only the environmental frames the CMM synthesizes in
// env_gen_680 (HALT_CODE 0x1002). It never returns the real machine-check
// logout frames (HALT_CODE 0x1000/0x1001). Those are in the MBM flash log and
// are read on the MBM VxWorks shell (TCP port 322, at 10.253.0.1 from the
// management LAN or 10.0.0.1 from the MBM's subnet) with err_find_next_logout
// and cli_plogout, called by name with comma-separated arguments. This tool
// does not talk to that shell.
//
// On-demand, single-shot: connect -> enumerate every stored frame -> for each,
// write frame_NNN.bin (raw) and append a decoded report -> exit. Pass --clear to
// drain the MBM log (0xB06) afterwards.
//
// Usage:
//   crashdump [--out DIR] [--raw-only] [--clear]      (--clear needs --yes)
//   crashdump --replay FILE [--out DIR] [--raw-only]   (offline, no network)
//
// --replay decodes a captured 0xB05 response payload from FILE without touching
// the network. FILE may be raw bytes (e.g. a frame_NNN.bin) or a hexdump (with
// or without "offset:" prefixes); the parser keeps only hex digit pairs.
//
// Defaults: out=./crashdump, decode on. The MBM is the one --mbm names.

use crate::common::{Global, R};
use marvel_sm::{LogoutCursor, LogoutFrame, LogoutResult, clear_cdl, fmt_ip, get_next_logout};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

/// Printed whenever crashdump talks to the MBM, so nobody mistakes an empty or
/// 0x1002-only result for "no machine checks".
const BLIND_NOTE: &str = "0x0B05 returns only CMM environmental frames (HALT_CODE 0x1002); \
real machine-check frames are read with err_find_next_logout + cli_plogout on the MBM \
VxWorks shell (port 322)";

pub fn run(g: &Global, args: &[String]) -> R<()> {
    let mut out_dir = PathBuf::from("crashdump");
    let mut raw_only = false;
    let mut do_clear = false;
    let mut replay: Option<PathBuf> = None;

    let mut args = args.iter().cloned();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--out" => {
                out_dir = PathBuf::from(args.next().ok_or("--out requires a directory argument")?);
            }
            "--replay" => {
                replay = Some(PathBuf::from(
                    args.next().ok_or("--replay requires a file argument")?,
                ));
            }
            "--raw-only" => raw_only = true,
            "--clear" => do_clear = true,
            "-h" | "--help" => {
                eprintln!("usage: smctl crashdump [--out DIR] [--raw-only] [--clear]");
                eprintln!("       smctl crashdump --replay FILE [--out DIR] [--raw-only]");
                eprintln!();
                eprintln!("{BLIND_NOTE}");
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }

    if let Some(path) = replay {
        return run_replay(&path, &out_dir, raw_only);
    }

    if do_clear {
        g.gate("crashdump --clear");
    }

    let sm = g.connect(5)?;
    eprintln!("src: {}  mbm: {}", fmt_ip(sm.src_ip), fmt_ip(sm.dst_ip));
    eprintln!("note: {BLIND_NOTE}");

    fs::create_dir_all(&out_dir)?;
    let report_path = out_dir.join("logout-report.txt");
    let mut report = fs::File::create(&report_path)?;

    let mut cursor = LogoutCursor::default();
    let mut n = 0usize;
    let mut drained_ok = false;

    loop {
        match get_next_logout(&sm, &cursor) {
            Ok(LogoutResult::Done) => {
                eprintln!("end of log after {n} frame(s)");
                drained_ok = true;
                break;
            }
            Ok(LogoutResult::Frame { raw, decoded, next }) => {
                let raw_path = out_dir.join(format!("frame_{n:03}.bin"));
                fs::write(&raw_path, &raw)?;

                let summary = summarize(n, decoded.as_ref());
                println!("{summary}");

                if !raw_only {
                    writeln!(report, "{}", "=".repeat(72))?;
                    writeln!(report, "{summary}")?;
                    write_decode(&mut report, decoded.as_ref(), &raw)?;
                }

                cursor = next;
                n += 1;

                // Safety stop: the MBM throttles at a handful of frames per CPU;
                // a very large count means the cursor isn't advancing.
                if n >= 4096 {
                    eprintln!("stopping at {n} frames (cursor may not be advancing)");
                    break;
                }
            }
            Err(e) => {
                eprintln!("retrieval error after {n} frame(s): {e}");
                break;
            }
        }
    }

    eprintln!("wrote {n} frame(s) to {}", out_dir.display());
    eprintln!("report: {}", report_path.display());

    if do_clear {
        if drained_ok {
            clear_cdl(&sm)?;
            eprintln!("cleared MBM CDL log (0xB06)");
        } else {
            eprintln!("skipping --clear: drain did not complete cleanly");
        }
    }

    Ok(())
}

/// Offline: decode a captured 0xB05 response payload from a file, no network.
fn run_replay(
    path: &PathBuf,
    out_dir: &PathBuf,
    raw_only: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = fs::read(path)?;
    let raw = load_payload(&bytes);
    eprintln!(
        "replay: {} -> {} payload byte(s)",
        path.display(),
        raw.len()
    );

    let decoded = LogoutFrame::parse(&raw);
    let summary = summarize(0, decoded.as_ref());
    println!("{summary}");

    if !raw_only {
        fs::create_dir_all(out_dir)?;
        let report_path = out_dir.join("logout-report.txt");
        let mut report = fs::File::create(&report_path)?;
        writeln!(report, "{}", "=".repeat(72))?;
        writeln!(report, "replay of {}", path.display())?;
        writeln!(report, "{summary}")?;
        write_decode(&mut report, decoded.as_ref(), &raw)?;
        eprintln!("report: {}", report_path.display());
    }

    Ok(())
}

/// Accept either raw bytes or a hexdump. Heuristic: if the content is entirely
/// printable ASCII it is treated as a hexdump (offset prefixes and any
/// non-hex-pair tokens are dropped); otherwise it is used verbatim.
fn load_payload(bytes: &[u8]) -> Vec<u8> {
    let looks_textual = bytes
        .iter()
        .all(|&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b));
    if !looks_textual {
        return bytes.to_vec();
    }
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim_start().starts_with('#') {
            continue; // comment line
        }
        for tok in line.split_whitespace() {
            // "0000:" style offset labels are addresses, not data; skip them.
            if tok.ends_with(':') {
                continue;
            }
            // A clean byte token is exactly two hex digits.
            if tok.len() == 2 {
                if let Ok(b) = u8::from_str_radix(tok, 16) {
                    out.push(b);
                }
                continue;
            }
            // Accept grouped runs like "aabb" / "aabbccdd" -> split into bytes.
            if tok.len() >= 4 && tok.len() % 2 == 0 && tok.bytes().all(|c| c.is_ascii_hexdigit()) {
                for pair in tok.as_bytes().chunks(2) {
                    out.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
                }
            }
        }
    }
    out
}

fn summarize(n: usize, decoded: Option<&LogoutFrame>) -> String {
    match decoded {
        Some(f) => format!(
            "[{n:03}] type=0x{:04x} ver={} WHAMI=0x{:016x} HALT=0x{:x} ({}) \
             EXC_ADDR=0x{:016x} subpkts={} ts=0x{:x}",
            f.frame_type,
            f.version,
            f.whami,
            f.halt_code,
            f.halt_code_name(),
            f.exc_addr,
            f.subpkt_count,
            f.timestamp,
        ),
        None => format!("[{n:03}] (no frame marker found, raw bytes saved)"),
    }
}

fn write_decode(
    w: &mut impl Write,
    decoded: Option<&LogoutFrame>,
    raw: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    match decoded {
        None => {
            writeln!(w, "  undecoded; raw payload {} bytes:", raw.len())?;
            write_hex(w, raw)?;
        }
        Some(f) => {
            writeln!(
                w,
                "  frame_off    = 0x{:x} (within response payload)",
                f.frame_off
            )?;
            writeln!(w, "  WHAMI        = 0x{:016x}", f.whami)?;
            writeln!(w, "  RBOX_WHOAMI  = 0x{:016x}", f.rbox_whoami)?;
            writeln!(w, "  RBOX_INT     = 0x{:016x}", f.rbox_int)?;
            writeln!(w, "  EXC_ADDR     = 0x{:016x}", f.exc_addr)?;
            writeln!(w, "  TIMESTAMP    = 0x{:016x}", f.timestamp)?;
            writeln!(
                w,
                "  HALT_CODE    = 0x{:x} ({})",
                f.halt_code,
                f.halt_code_name()
            )?;
            if f.subpkt_off_in_range {
                writeln!(
                    w,
                    "  subpackets   = {} (list @ frame+0x{:x})",
                    f.subpkt_count, f.subpkt_off
                )?;
                for sp in &f.subpackets {
                    writeln!(
                        w,
                        "    - {} len=0x{:x} rev={} @ frame+0x{:x}",
                        subpkt_name(sp.kind),
                        sp.length,
                        sp.revision,
                        sp.offset
                    )?;
                }
            } else {
                writeln!(
                    w,
                    "  subpackets   = none (list offset 0x{:x} out of range; \
                    expected for a double-error abort)",
                    f.subpkt_off
                )?;
            }
        }
    }
    Ok(())
}

fn subpkt_name(kind: u16) -> String {
    match kind {
        4 => "EV7 processor".into(),
        5 => "EV7 ZBox".into(),
        6 => "EV7 RBox".into(),
        7 => "IO7".into(),
        other => format!("type 0x{other:x}"),
    }
}

fn write_hex(w: &mut impl Write, b: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    for (i, chunk) in b.chunks(16).enumerate() {
        let hex: String = chunk.iter().map(|x| format!("{x:02x} ")).collect();
        writeln!(w, "    {:04x}: {hex}", i * 16)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::load_payload;
    use marvel_sm::{HALT_CODE_MCHK_CONSOLE, LOGOUT_FRAME_TYPE_EV7, LogoutFrame};

    #[test]
    fn skips_comments_and_offset_labels() {
        let dump = b"# comment line\n0000: de ad be ef\n0004: 01 02 03 04\n";
        assert_eq!(
            load_payload(dump),
            vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]
        );
    }

    #[test]
    fn splits_grouped_runs() {
        // xxd-style grouped pairs, no offsets.
        assert_eq!(load_payload(b"dead beef\n"), vec![0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn raw_binary_passthrough() {
        // Non-textual input (has a 0x00) is used verbatim.
        let raw = [0x00u8, 0xff, 0x10, 0x80];
        assert_eq!(load_payload(&raw), raw.to_vec());
    }

    #[test]
    fn decodes_sample_fixture() {
        // The synthetic 0xB05 reply --replay would read from a hexdump file.
        let payload = load_payload(include_bytes!(
            "../../../tests/fixtures/logout_b05_sample.hex"
        ));
        assert_eq!(payload.len(), 0x60);
        let f = LogoutFrame::parse(&payload).expect("frame should be located");
        assert_eq!(f.frame_off, 0);
        assert_eq!(f.frame_type, LOGOUT_FRAME_TYPE_EV7);
        assert_eq!(f.version, 1);
        assert_eq!(f.whami, 0xdead_beef);
        assert_eq!(f.exc_addr, 0x1234_5678_9abc);
        assert_eq!(f.halt_code, HALT_CODE_MCHK_CONSOLE);
        assert_eq!(f.halt_code_name(), "machine check (console PHYS mode)");
        assert!(f.subpkt_off_in_range);
        assert_eq!(f.subpkt_count, 1);
        assert_eq!(f.subpackets.len(), 1);
        assert_eq!(f.subpackets[0].kind, 4);
        assert_eq!(f.subpackets[0].length, 8);
        assert_eq!(f.subpackets[0].revision, 1);
        assert_eq!(f.subpackets[0].offset, 0x58);
    }
}
