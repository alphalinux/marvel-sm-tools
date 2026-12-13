// smctl sysevent: inject a 0x680 system-event machine check onto a target EV7 via
// the CMM (SM opcode 0x416 -> smlan_ev7 -> srom_logout_rsp).
//
// Purpose: prove the only signal that can reach an EV7 wedged at IPL 7 (irqs
// off). On a RUNNING kernel a successful injection prints
//   *System Event (Vector 0x680) reported on CPU N
// (arch/alpha/kernel/err_marvel.c); watch netconsole. On a WEDGED CPU this is
// the candidate forced-dump trigger (gated in the CMM on EV7 state==4 &&
// ready-bit; only confirmable during a real hang).
//
// Usage:
//   sysevent <ev7_ip> [--module-type N] [--unit-id N]
//            [--condition N] [--cabinet N] [--drawer N] [--count N]
//
//   <ev7_ip>   target EV7's mgmt-LAN IP (SM dst_ip; CMM resolves the EV7 from it)
//   --count N  fire N times (default 1)
//
// Injecting changes state, so it needs --yes.
//
// Numeric args accept decimal or 0x-hex.

use crate::common::{num as parse_num, Global, R};
use marvel_sm::{fmt_ip, inject_sysevent, parse_ipv4, SysEvent};

pub fn run(g: &Global, args: &[String]) -> R<()> {
    let mut args = args.iter().cloned();

    let mut ev7_ip: Option<String> = None;
    let mut ev = SysEvent::default();
    let mut count: u64 = 1;

    while let Some(a) = args.next() {
        let mut next = || args.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--module-type" => ev.module_type = parse_num(&next()?)? as u8,
            "--unit-id" => ev.unit_id = parse_num(&next()?)? as u8,
            "--condition" => ev.condition = parse_num(&next()?)? as u8,
            "--cabinet" => ev.cabinet = parse_num(&next()?)? as u16,
            "--drawer" => ev.drawer = parse_num(&next()?)? as u16,
            "--count" => count = parse_num(&next()?)?,
            "-h" | "--help" => {
                eprintln!("usage: smctl sysevent <ev7_ip> [--module-type N] \
                           [--unit-id N] [--condition N] [--cabinet N] [--drawer N] [--count N]");
                return Ok(());
            }
            s if s.starts_with("--") => return Err(format!("unknown flag {s}").into()),
            s => {
                if ev7_ip.is_some() {
                    return Err(format!("unexpected argument {s}").into());
                }
                ev7_ip = Some(s.to_string());
            }
        }
    }

    let ev7_ip = ev7_ip.ok_or("missing <ev7_ip> (target EV7 mgmt IP)")?;
    let ev7 = parse_ipv4(&ev7_ip)?;

    g.gate("sysevent");
    let sm = g.connect(3)?;
    eprintln!(
        "inject 0x680: via MBM {}  ->  EV7 {}  (module_type=0x{:02x} unit_id=0x{:02x} condition=0x{:02x} cabinet={} drawer={})",
        fmt_ip(sm.dst_ip), fmt_ip(ev7),
        ev.module_type, ev.unit_id, ev.condition, ev.cabinet, ev.drawer,
    );
    eprintln!("watch netconsole for: *System Event (Vector 0x680) reported on CPU N");

    for i in 0..count {
        match inject_sysevent(&sm, ev7, &ev)? {
            Some(resp) => println!(
                "[{i}] sent; CMM replied opcode=0x{:04x} result=0x{:04x} ({} payload bytes)",
                resp.opcode, resp.result, resp.payload.len(),
            ),
            None => println!("[{i}] sent; no CMM ack (expected for fire-and-forget inject)"),
        }
    }

    Ok(())
}
