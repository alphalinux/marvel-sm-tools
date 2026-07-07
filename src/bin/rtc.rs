use marvel_sm::{
    distribute_base_time, fmt_ip, get_base_time, get_micro_uptime, get_part_delta_time, set_base_time, set_part_delta_time, BaseTime, PartDelta,
    SmSocket,
};
use std::time::Duration;

// Date/Time group (0x0DXX). Get/set the system base time, read partition delta
// time and microprocessor uptime.
//
// Usage:
//   rtc [pmus_ip]                                  get base time (0x0D01)
//   rtc [pmus_ip] set <sec> <min> <hour> <day> <month> <year>  set (0x0D02)
//   rtc [pmus_ip] delta <hp> <sp>                  partition delta (0x0D05)
//   rtc [pmus_ip] distribute                       redistribute current base time (0x0D03)
//   rtc [pmus_ip] setdelta <hp> <sp> <days> <hh> <mm> <ss>  set partition delta (0x0D04)
//   rtc [pmus_ip] uptime                           micro uptime (0x0D06)
//
// year is the raw firmware byte; the display assumes a 2000 epoch.

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let pmus_ip = args.get(1).map(|s| s.as_str()).unwrap_or("10.253.0.1");
    let sub = args.get(2).map(|s| s.as_str());

    let sm = SmSocket::connect(pmus_ip, Duration::from_secs(30))?;
    eprintln!("src: {}  udp_dst: {}", fmt_ip(sm.src_ip), fmt_ip(sm.dst_ip));

    match sub {
        Some("set") => {
            let f = |i: usize| -> Result<u8, Box<dyn std::error::Error>> {
                Ok(args
                    .get(i)
                    .ok_or("usage: rtc <pmus_ip> set <sec> <min> <hour> <day> <month> <year>")?
                    .parse()?)
            };
            let bt = BaseTime {
                second: f(3)?,
                minute: f(4)?,
                hour: f(5)?,
                day: f(6)?,
                month: f(7)?,
                year: f(8)?,
            };
            eprintln!("SET BASE TIME (0x0d02): {bt}  payload={}", hex(&bt.to_payload()));
            let resp = set_base_time(&sm, &bt)?;
            eprintln!("response: result=0x{:04x}  payload={}", resp.result, hex(&resp.payload));
            println!("ok");
        }
        Some("delta") => {
            let hp: u8 = args.get(3).ok_or("usage: rtc <pmus_ip> delta <hp> <sp>")?.parse()?;
            let sp: u8 = args.get(4).ok_or("usage: rtc <pmus_ip> delta <hp> <sp>")?.parse()?;
            eprintln!("GET PARTITION DELTA TIME (0x0d05): hp={hp} sp={sp}");
            let (delta, resp) = get_part_delta_time(&sm, hp, sp)?;
            eprintln!("response: result=0x{:04x}  payload={}", resp.result, hex(&resp.payload));
            println!("delta: {delta}  ({} s)", delta.total_seconds());
        }
        Some("setdelta") => {
            let usage = "usage: rtc <pmus_ip> setdelta <hp> <sp> <days> <hours> <minutes> <seconds>";
            let hp: u8 = args.get(3).ok_or(usage)?.parse()?;
            let sp: u8 = args.get(4).ok_or(usage)?.parse()?;
            let delta = PartDelta {
                days: args.get(5).ok_or(usage)?.parse()?,
                hours: args.get(6).ok_or(usage)?.parse()?,
                minutes: args.get(7).ok_or(usage)?.parse()?,
                seconds: args.get(8).ok_or(usage)?.parse()?,
            };
            eprintln!("SET PARTITION DELTA TIME (0x0d04): hp={hp} sp={sp} delta={delta}");
            let resp = set_part_delta_time(&sm, hp, sp, &delta)?;
            eprintln!("response: result=0x{:04x}  payload={}", resp.result, hex(&resp.payload));
            let (now, _) = get_part_delta_time(&sm, hp, sp)?;
            println!("delta now: {now}");
        }
        Some("distribute") => {
            let (bt, _) = get_base_time(&sm)?;
            eprintln!("DISTRIBUTE BASE TIME CHANGE (0x0d03): {bt}");
            let resp = distribute_base_time(&sm, &bt)?;
            eprintln!("response: result=0x{:04x}  payload={}", resp.result, hex(&resp.payload));
            if resp.result != 0 {
                return Err(format!("0x0D03 rejected: status 0x{:04x}", resp.result).into());
            }
            println!("ok");
        }
        Some("uptime") => {
            eprintln!("GET MICRO UPTIME (0x0d06)");
            let (uptime, resp) = get_micro_uptime(&sm)?;
            eprintln!("response: result=0x{:04x}  payload={}", resp.result, hex(&resp.payload));
            let (d, r) = (uptime / 86400, uptime % 86400);
            let (h, r) = (r / 3600, r % 3600);
            println!("uptime: {uptime} s  ({d}d {h}h {}m {}s)", r / 60, r % 60);
        }
        Some(other) => {
            return Err(format!("unknown subcommand {other:?}; use get/set/delta/setdelta/distribute/uptime").into());
        }
        None => {
            eprintln!("GET BASE TIME (0x0d01)");
            let (bt, resp) = get_base_time(&sm)?;
            eprintln!("response: result=0x{:04x}  payload={}", resp.result, hex(&resp.payload));
            println!("base time: {bt}");
        }
    }

    Ok(())
}
