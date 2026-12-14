// SPDX-License-Identifier: GPL-3.0-or-later

// smctl: system management commands for a Marvel (EV7 AlphaServer) box, sent
// over the SM protocol (UDP port 711) to the PMUS on the MBM.
//
// The command list is USAGE below; `smctl help` prints it. Each subcommand's
// module header has the details.
//
// Layouts are from sm-protocol.md and the CMM firmware; replies whose layout
// is not known are dumped raw.

mod common;
mod crashdump;
mod env;
mod memread;
mod part;
mod partition;
mod rtc;
mod scandump;
mod sysevent;
mod topo;
mod vrm;

use common::{Global, R, dump, hex, hex_bytes, num};
use marvel_sm::*;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const USAGE: &str = "\
usage: smctl [--mbm IP] [--to IP] [--timeout N] [--yes] <command> ...

Management:
  errlog count                       0x0B02 index range and last timestamp
  errlog entry <n>                   0x0B04 one flash log entry
  errlog dump                        every entry from min to max
  errlog clear                       0x0B03 (changes state)
  pmu subscribe|renew|unsubscribe    0x0B07/08/09 alert subscription
  pmu watch                          subscribe, renew before the 300 s TTL, print pushes
  fwver [cab drw]                    0x0801 firmware version
  query cmmstate|cpuinfo|post|mbmcfg|pbmcfg|partdb [hex bytes...]
                                     0x0310/0311/050B/0321/0322/0323, response dumped raw
                                     (post needs MBM patch 0006, which drops pbmcfg)
  fru <device> [offset] [len]        0x0A01 FRU/EEROM read from the CMM (len < 0x200)
  echo [len]                         0x0E07 liveness check; the CMM (--to 10.0.1.0) answers
  knob get <name>                    0x0E01 read an SMV (needs MBM patch 0007)
  knob set <name> <value>            0x0E02 write one (changes state)
  vcons port|create [hp sp]          0x0701 look up the console address and port
                                     (create is an alias; 0x0703 has no handler)
  vcons attach [hp sp]               look up, then connect (line mode, EOF to leave)
  vcons disconnect <port>            0x0E0B (changes state)
  resetmicro cmm|mbm|all|<ip>        0x0E0A reset a micro (changes state)
  topo                               0x0330 system topology
  raw <opcode> [hex bytes...]        anything else (changes state)

Environment:
  env voltages                       0x0901 voltage rails (--to 10.0.1.0 for the CMM's)
  env temps                          0x0902 temperature sensors
  env fans                           0x0903 fan RPMs
  env fans set <idx> <speed>         0x0904 set a fan speed, 0=slow (changes state)
  env switch                         0x0907 switch state (off, on, secure)
  env psstate                        0x0908 power supply state
  env attn <type> <idx>              0x0909 attention LED state
  env attn set <type> <idx> <mask> <state>  0x0906 set attention LEDs (changes state)
  env ocp <text>                     0x0905 set the OCP display text (changes state)
  env intrusion                      0x090D intrusion sensors
  env pstray                         0x090E power supply tray info
  vrm                                0x090F VRM status from the CMM (needs MBM patch 0006)
  rtc                                0x0D01 base time
  rtc set <sec> <min> <hour> <day> <month> <year>  0x0D02 (changes state)
  rtc delta <hp> <sp>                0x0D05 partition delta time
  rtc setdelta <hp> <sp> <days> <hh> <mm> <ss>     0x0D04 (changes state)
  rtc distribute                     0x0D03 redistribute the base time (changes state)
  rtc uptime                         0x0D06 micro uptime (the MBM answers 0x0005)

Partitions (all change state except hpmem and partnum):
  part reset|poweron|poweroff|halt|test|abort [--hp N] [--skip-diag]
                                     hard-partition hardware action
  part hpmem <hp> <sp>               0x0418 memory assignments
  part partnum <hp_name> <sp_name>   0x041D partition numbers by name
  part create <hp> <sp> <name> <max_sps> <flags>   0x0401
  part setattr <hp> <sp> <attrs>     0x0402
  part move <hp> <sp> <cab>:<drw>... 0x0403
  part remove <hp> <sp> <cab>:<drw>...             0x0404
  part save <hp>                     0x0405
  part start <hp> <sp>               0x0406
  part destroy <hp> <sp>             0x040E
  part power <component> on|off      0x0415
  part assignmem <hp> <sp> <mem_sp> <addr0> <addr1>  0x0419
  part assignio7 <hp> <sp> <slot> <cab> <drw>      0x041A
  part raw <opcode> [hex bytes...]   any partition opcode

EV7 and crash analysis:
  ev7 reset <cpu> on|off             0x0501 (changes state)
  ev7 pulse <cpu>                    0x0502 (changes state)
  ev7 halt <cpu> on|off              0x0503 scan-mode halt (needs MBM patch 0004)
                                     (changes state)
  crashdump [--out DIR] [--raw-only] [--clear]
                                     0x0B05 drain the PMUS logout frames; --clear
                                     empties the log (changes state). Returns only
                                     CMM environmental frames (HALT_CODE 0x1002),
                                     never real machine-check frames: read those
                                     with err_find_next_logout + cli_plogout on
                                     the MBM VxWorks shell (port 322)
  crashdump --replay FILE [--out DIR] [--raw-only]  decode a capture offline
  memread [--cpu N] [--space ipr|csr|mem|rambus] [--elem 1|2|4|8]
          --addr ADDR --len LEN [--raw]
                                     0x0E05 read EV7 IPRs, CSRs or memory through
                                     the SROM mailbox (needs MBM patch 0005; the
                                     EV7 answers only after a pulsed reset)
  scandump [--cpu N] [--count N] [--tftp IP] [--name BASE]
                                     0x050A JTAG scan dump, sent out over TFTP
                                     (needs MBM patch 0004)
  scandump --decode FILE [--cpu N] | --sd FILE | --sd-diff A B
         | --sd-decode FILE --map MAP.tsv          offline analysis
  sysevent --to IP [--module-type N] [--unit-id N] [--condition N]
           [--cabinet N] [--drawer N] [--count N]
                                     0x0416 inject a 0x680 machine check (changes state)

Options:
  --mbm IP      PMUS to send through (default 10.253.0.1)
  --to IP       SM header destination; PMUS forwards to it. Defaults: the CMM
                (10.0.1.0) for cmmstate/cpuinfo/post/fru/vrm, the EV7
                (10.0.1.<cpu+1>) for ev7 commands and memread, CPU 0's EV7
                (10.0.1.1) for scandump, the PMUS (10.253.0.1) for opcodes it
                services itself, otherwise the MBM node (10.0.0.1). sysevent
                requires it; rtc, part, crashdump and env commands other than
                voltages and temps refuse it. A forwarded opcode aimed at the
                PMUS loops forever on the MBM, so smctl refuses that.
  --timeout N   seconds to wait for a reply (default depends on the command)
  --yes         required for anything marked \"changes state\"
";

struct Ctx<'a> {
    sm: SmSocket,
    g: &'a Global,
}

impl Ctx<'_> {
    /// Send and print the status line. `default_to` applies when --to is absent.
    fn call(&self, opcode: u16, default_to: Option<u32>, payload: &[u8]) -> R<SmPacket> {
        let dst = match choose_dst(opcode, self.g.to, default_to, self.sm.dst_ip) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("REFUSING: {e}");
                std::process::exit(2);
            }
        };
        eprintln!("0x{opcode:04x} -> {} payload={}", fmt_ip(dst), hex(payload));
        let resp = self.sm.request_to(opcode, dst, payload)?;
        eprintln!(
            "response: opcode=0x{:04x} result=0x{:04x}  {} payload bytes",
            resp.opcode,
            resp.result,
            resp.payload.len()
        );
        Ok(resp)
    }

    /// Dump the reply payload, then exit 1 if it carries an error status.
    fn show(&self, resp: &SmPacket) {
        if !resp.payload.is_empty() {
            dump(&resp.payload);
        }
        fail_on(resp);
    }
}

/// Exit 1 when a reply carries an error status.
fn fail_on(resp: &SmPacket) {
    if resp.result != 0 {
        std::process::exit(1);
    }
}

fn errlog(c: &Ctx, a: &[String]) -> R<()> {
    match a.first().map(String::as_str) {
        Some("count") => {
            let r = c.call(OPCODE_ERR_LOG_COUNT, None, &[])?;
            if let Some(range) = ErrLogRange::parse(&r.payload) {
                println!(
                    "entries {}..{}  last timestamp {}",
                    range.min,
                    range.max,
                    fmt_log_timestamp(&range.last_timestamp)
                );
            }
            c.show(&r);
        }
        Some("entry") => {
            let idx: u16 = num(a.get(1).ok_or("errlog entry <n>")?)?;
            let r = c.call(OPCODE_ERR_LOG_ENTRY, None, &err_log_entry_payload(idx))?;
            match ErrLogEntry::parse(&r.payload) {
                Some(e) => println!(
                    "#{} {} kind={} {}",
                    e.index,
                    fmt_log_timestamp(&e.timestamp),
                    e.kind,
                    e.text
                ),
                None => dump(&r.payload),
            }
            fail_on(&r);
        }
        Some("dump") => {
            let r = c.call(OPCODE_ERR_LOG_COUNT, None, &[])?;
            let range = ErrLogRange::parse(&r.payload).ok_or("short 0x0B02 reply")?;
            for idx in range.min..=range.max {
                // One request at a time; a timeout aborts the dump (no retries).
                std::thread::sleep(Duration::from_millis(500));
                let e = c.call(OPCODE_ERR_LOG_ENTRY, None, &err_log_entry_payload(idx))?;
                match ErrLogEntry::parse(&e.payload) {
                    Some(en) if e.result == 0 => {
                        println!(
                            "#{} {} kind={} {}",
                            en.index,
                            fmt_log_timestamp(&en.timestamp),
                            en.kind,
                            en.text
                        )
                    }
                    _ => {
                        println!(
                            "--- entry {idx}: result=0x{:04x}, {} bytes",
                            e.result,
                            e.payload.len()
                        );
                        dump(&e.payload);
                    }
                }
            }
        }
        Some("clear") => {
            c.g.gate("errlog clear");
            let r = c.call(OPCODE_ERR_LOG_CLEAR, None, &[])?;
            c.show(&r);
        }
        _ => return Err("errlog count|entry <n>|dump|clear".into()),
    }
    Ok(())
}

fn pmu(c: &Ctx, a: &[String]) -> R<()> {
    match a.first().map(String::as_str) {
        Some("subscribe") => c.show(&c.call(OPCODE_PMU_SUBSCRIBE, None, &[])?),
        Some("renew") => c.show(&c.call(OPCODE_PMU_RENEW, None, &[])?),
        Some("unsubscribe") => c.show(&c.call(OPCODE_PMU_UNSUBSCRIBE, None, &[])?),
        Some("watch") => {
            let r = c.call(OPCODE_PMU_SUBSCRIBE, None, &[])?;
            // Subscribe answers 0xb00d rather than 0 on success, so report the
            // result and carry on.
            println!("subscribe: result=0x{:04x} {}", r.result, hex(&r.payload));
            let mut last = Instant::now();
            let renew_every = Duration::from_secs(PMU_TTL_SECS * 4 / 5);
            loop {
                match c.sm.recv() {
                    Ok(p) => {
                        let sub = p.payload.first().copied();
                        println!(
                            "push: opcode=0x{:04x} result=0x{:04x} from {} subtype={:?} {} bytes",
                            p.opcode,
                            p.result,
                            fmt_ip(p.src_ip),
                            sub,
                            p.payload.len()
                        );
                        dump(&p.payload);
                    }
                    Err(e) if is_timeout(&*e) => {}
                    Err(e) => return Err(e),
                }
                if last.elapsed() >= renew_every {
                    let r = c.call(OPCODE_PMU_RENEW, None, &[])?;
                    println!("renew: result=0x{:04x}", r.result);
                    last = Instant::now();
                }
            }
        }
        _ => return Err("pmu subscribe|renew|unsubscribe|watch".into()),
    }
    Ok(())
}

fn vcons(c: &Ctx, a: &[String]) -> R<()> {
    let lookup = |hp: u8, sp: u8| -> R<(u32, u16)> {
        let r = c.call(OPCODE_GET_TELNET_ADDR, None, &telnet_lookup_payload(hp, sp))?;
        dump(&r.payload);
        if r.result != 0 {
            return Err(format!("console lookup failed: result 0x{:04x}", r.result).into());
        }
        telnet_addr_from_response(&r.payload)
            .ok_or_else(|| "no console address in the reply".into())
    };
    let hp_sp = |a: &[String]| -> R<(u8, u8)> {
        Ok((
            a.get(1).map(|s| num(s)).transpose()?.unwrap_or(0),
            a.get(2).map(|s| num(s)).transpose()?.unwrap_or(0),
        ))
    };
    match a.first().map(String::as_str) {
        // `create` is an alias: the firmware assigns the console port when the
        // sub-partition is created and nothing services 0x0703 (CreateTelnet), so
        // asking for the port is the whole job.
        Some("port") | Some("create") => {
            let (hp, sp) = hp_sp(a)?;
            let (ip, port) = lookup(hp, sp)?;
            println!("virtual console for hp {hp} sp {sp}: {}:{port}", fmt_ip(ip));
        }
        Some("attach") => {
            let (hp, sp) = hp_sp(a)?;
            let (ip, port) = lookup(hp, sp)?;
            eprintln!("connecting to {}:{port}; EOF (Ctrl-D) to leave", fmt_ip(ip));
            attach(&fmt_ip(ip), port)?;
        }
        Some("disconnect") => {
            c.g.gate("vcons disconnect");
            let port: u16 = num(a.get(1).ok_or("vcons disconnect <port>")?)?;
            c.show(&c.call(OPCODE_DISCONNECT_PORT, None, &disconnect_port_payload(port))?);
        }
        _ => return Err("vcons port|create|attach [hp sp] | disconnect <port>".into()),
    }
    Ok(())
}

/// Line-mode telnet: stdin to the socket, socket to stdout, options refused.
fn attach(host: &str, port: u16) -> R<()> {
    let mut sock = TcpStream::connect((host, port))?;
    let mut rx = sock.try_clone()?;
    let mut tx = sock.try_clone()?;
    let reader = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut out = std::io::stdout();
        while let Ok(n) = rx.read(&mut buf) {
            if n == 0 {
                break;
            }
            let (text, reply) = telnet_filter(&buf[..n]);
            let _ = out.write_all(&text);
            let _ = out.flush();
            if !reply.is_empty() && tx.write_all(&reply).is_err() {
                break;
            }
        }
    });
    let mut stdin = std::io::stdin();
    let mut buf = [0u8; 1024];
    while let Ok(n) = stdin.read(&mut buf) {
        if n == 0 || sock.write_all(&buf[..n]).is_err() {
            break;
        }
    }
    let _ = sock.shutdown(std::net::Shutdown::Both);
    let _ = reader.join();
    Ok(())
}

fn main() -> R<()> {
    // The global options may appear anywhere on the line; everything else,
    // including a subcommand's own flags, is passed through in order.
    let mut g = Global {
        mbm: "10.253.0.1".to_string(),
        to: None,
        yes: false,
        timeout: None,
    };
    let mut rest: Vec<String> = Vec::new();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--mbm" => g.mbm = it.next().ok_or("--mbm needs a value")?,
            "--to" => g.to = Some(parse_ipv4(&it.next().ok_or("--to needs a value")?)?),
            "--yes" => g.yes = true,
            "--timeout" => g.timeout = Some(num(&it.next().ok_or("--timeout needs seconds")?)?),
            _ => rest.push(a),
        }
    }
    let Some(cmd) = rest.first().cloned() else {
        eprint!("{USAGE}");
        std::process::exit(1);
    };
    let args = &rest[1..];

    // These subcommands open their own socket, or none for the offline modes.
    match cmd.as_str() {
        "help" | "-h" | "--help" => {
            print!("{USAGE}");
            return Ok(());
        }
        "env" => return env::run(&g, args),
        "vrm" => return vrm::run(&g, args),
        "rtc" => {
            g.no_to("rtc")?;
            return rtc::run(&g, args);
        }
        "topo" => return topo::run(&g, args),
        "part" => {
            g.no_to("part")?;
            return match args.first().map(String::as_str) {
                Some(a) if partition::ACTIONS.contains(&a) => partition::run(&g, args),
                _ => part::run(&g, args),
            };
        }
        "crashdump" => {
            g.no_to("crashdump")?;
            return crashdump::run(&g, args);
        }
        "memread" => return memread::run(&g, args),
        "scandump" => return scandump::run(&g, args),
        "sysevent" => return sysevent::run(&g, args),
        _ => {}
    }

    let sm = g.connect(15)?;
    let c = Ctx { sm, g: &g };

    match cmd.as_str() {
        "errlog" => errlog(&c, args)?,
        "pmu" => pmu(&c, args)?,
        "vcons" => vcons(&c, args)?,
        "fwver" => {
            let cab: u8 = args.first().map(|s| num(s)).transpose()?.unwrap_or(0);
            let drw: u8 = args.get(1).map(|s| num(s)).transpose()?.unwrap_or(0);
            let r = c.call(OPCODE_GET_FW_VERSION, None, &fw_version_payload(cab, drw))?;
            if let Some(v) = longest_ascii_run(&r.payload) {
                println!("version: {v}");
            }
            c.show(&r);
        }
        "query" => {
            let which = args
                .first()
                .map(String::as_str)
                .ok_or("query <what> [hex bytes...]")?;
            let (op, def) = match which {
                "cmmstate" => (OPCODE_GET_CMM_STATE, Some(CMM_NODE_IP)),
                "cpuinfo" => (OPCODE_GET_CPU_INFO, Some(CMM_NODE_IP)),
                "post" => (OPCODE_EV7_POST_STATUS, Some(CMM_NODE_IP)),
                "mbmcfg" => (OPCODE_GET_MBM_CONFIG, None),
                "pbmcfg" => (OPCODE_GET_PBM_CONFIG, None),
                "partdb" => (OPCODE_GET_PART_DB, None),
                other => return Err(format!("unknown query {other:?}").into()),
            };
            c.show(&c.call(op, def, &hex_bytes(&args[1..])?)?);
        }
        "fru" => {
            // fru <device> [offset] [len]; the CMM answers (--to overrides).
            let dev: u16 = num(args.first().ok_or("fru <device> [offset] [len]")?)?;
            let off: u16 = args.get(1).map(|s| num(s)).transpose()?.unwrap_or(0);
            let len: u16 = args.get(2).map(|s| num(s)).transpose()?.unwrap_or(64);
            let r = c.call(
                OPCODE_GET_EEROM,
                Some(CMM_NODE_IP),
                &fru_read_payload(dev, off, len)?,
            )?;
            match fru_read_reply(&r.payload) {
                Some(data) => {
                    println!("{} bytes from device {dev} offset {off}:", data.len());
                    dump(data);
                }
                None => dump(&r.payload),
            }
            fail_on(&r);
        }
        "echo" => {
            let len: usize = args.first().map(|s| num(s)).transpose()?.unwrap_or(32);
            let want = echo_payload(len);
            let r = c.call(OPCODE_ECHO, None, &want)?;
            // The CMM sends the same length and bytes back.
            let echoed = r.payload.starts_with(&want);
            let ok = r.result == 0 && echoed;
            println!(
                "echo {} ({} bytes sent, echoed back: {echoed})",
                if ok { "OK" } else { "FAILED" },
                want.len()
            );
            if !ok {
                c.show(&r);
                std::process::exit(1);
            }
        }
        "knob" => match args.first().map(String::as_str) {
            Some("get") => {
                let name = args.get(1).ok_or("knob get <name>")?;
                let r = c.call(OPCODE_GET_KNOB, None, &get_knob_payload(name)?)?;
                match knob_value(&r.payload) {
                    Some(v) => println!("{name} = {v}"),
                    None => {
                        for s in c_strings(&r.payload) {
                            println!("string: {s}");
                        }
                    }
                }
                fail_on(&r);
            }
            Some("set") => {
                c.g.gate("knob set");
                let (name, val) = (
                    args.get(1).ok_or("knob set <name> <value>")?,
                    args.get(2).ok_or("knob set <name> <value>")?,
                );
                c.show(&c.call(OPCODE_SET_KNOB, None, &set_knob_payload(name, val)?)?);
            }
            _ => return Err("knob get <name> | set <name> <value>".into()),
        },
        "ev7" => {
            let sub = args
                .first()
                .map(String::as_str)
                .ok_or("ev7 reset|pulse|halt <cpu> ...")?;
            let cpu: u8 = num(args.get(1).ok_or("ev7: missing <cpu>")?)?;
            let onoff = |i: usize| -> R<bool> {
                match args.get(i).map(String::as_str) {
                    Some("on") => Ok(true),
                    Some("off") => Ok(false),
                    _ => Err("expected on|off".into()),
                }
            };
            let (op, payload) = match sub {
                "reset" => (OPCODE_EV7_RESET, ev7_reset_payload(cpu, onoff(2)?)),
                "pulse" => (OPCODE_EV7_PULSED_RESET, ev7_reset_payload(cpu, true)),
                "halt" => (OPCODE_EV7_SCAN_MODE, ev7_scan_mode_payload(cpu, onoff(2)?)),
                other => return Err(format!("unknown ev7 command {other:?}").into()),
            };
            c.g.gate(&format!("ev7 {sub} {cpu}"));
            c.show(&c.call(op, Some(ev7_ip(cpu)), &payload)?);
        }
        "resetmicro" => {
            // Targets: cmm, mbm, all (CMM first so the MBM reset cannot cut it
            // short), or a micro's IP. The micro to reset is the packet's
            // destination; the CMM handles 0x0E0A with smlan_reboot.
            let what = args
                .first()
                .map(String::as_str)
                .ok_or("resetmicro cmm|mbm|all|<ip>")?;
            let targets: Vec<u32> = match what {
                "cmm" => vec![CMM_NODE_IP],
                "mbm" => vec![MBM_NODE_IP],
                "all" => vec![CMM_NODE_IP, MBM_NODE_IP],
                ip => vec![parse_ipv4(ip)?],
            };
            c.g.gate(&format!("resetmicro {what}"));
            for (i, ip) in targets.iter().enumerate() {
                if i > 0 {
                    std::thread::sleep(Duration::from_secs(2));
                }
                // A micro that resets before it answers never acks, so a
                // timeout here is expected, not a failure.
                match c.call(OPCODE_RESET_MICRO, Some(*ip), &[]) {
                    Ok(r) if r.result == 0 => println!("{}: reset acknowledged", fmt_ip(*ip)),
                    Ok(r) => println!("{}: result 0x{:04x}", fmt_ip(*ip), r.result),
                    Err(e) => println!(
                        "{}: no ack ({e}); it may have reset before replying",
                        fmt_ip(*ip)
                    ),
                }
            }
            if targets.contains(&MBM_NODE_IP) {
                println!(
                    "MBM reset: allow about 2 minutes, and wait for MBM> on the console before sending anything."
                );
                println!(
                    "Whether the MBM services 0x0E0A for itself is unconfirmed; check the console."
                );
            }
        }
        "raw" => {
            c.g.gate("raw");
            let op: u16 = num(args.first().ok_or("raw <opcode> [bytes]")?)?;
            c.show(&c.call(op, None, &hex_bytes(&args[1..])?)?);
        }
        other => return Err(format!("unknown command {other:?}; see smctl help").into()),
    }
    Ok(())
}
