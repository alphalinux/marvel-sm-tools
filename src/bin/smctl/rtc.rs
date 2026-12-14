// SPDX-License-Identifier: GPL-3.0-or-later

// smctl rtc: Date/Time group (0x0DXX). Get/set the system base time, read
// partition delta time and microprocessor uptime.
//
//   rtc                                            get base time (0x0D01)
//   rtc set <sec> <min> <hour> <day> <month> <year>  set (0x0D02)
//   rtc delta <hp> <sp>                            partition delta (0x0D05)
//   rtc distribute                                 redistribute current base time (0x0D03)
//   rtc setdelta <hp> <sp> <days> <hh> <mm> <ss>   set partition delta (0x0D04)
//   rtc uptime                                     micro uptime (0x0D06)
//
// year is the raw firmware byte; the display assumes a 2000 epoch.

use crate::common::{Global, R, hex};
use marvel_sm::{
    BaseTime, PartDelta, distribute_base_time, fmt_ip, get_base_time, get_micro_uptime,
    get_part_delta_time, set_base_time, set_part_delta_time,
};

pub fn run(g: &Global, args: &[String]) -> R<()> {
    let sub = args.first().map(|s| s.as_str());
    if let Some(s @ ("set" | "setdelta" | "distribute")) = sub {
        g.gate(&format!("rtc {s}"));
    }

    let sm = g.connect(30)?;
    eprintln!("src: {}  udp_dst: {}", fmt_ip(sm.src_ip), fmt_ip(sm.dst_ip));

    match sub {
        Some("set") => {
            let f = |i: usize| -> R<u8> {
                Ok(args
                    .get(i)
                    .ok_or("usage: smctl rtc set <sec> <min> <hour> <day> <month> <year>")?
                    .parse()?)
            };
            let bt = BaseTime {
                second: f(1)?,
                minute: f(2)?,
                hour: f(3)?,
                day: f(4)?,
                month: f(5)?,
                year: f(6)?,
            };
            eprintln!(
                "SET BASE TIME (0x0d02): {bt}  payload={}",
                hex(&bt.to_payload())
            );
            let resp = set_base_time(&sm, &bt)?;
            eprintln!(
                "response: result=0x{:04x}  payload={}",
                resp.result,
                hex(&resp.payload)
            );
            println!("ok");
        }
        Some("delta") => {
            let hp: u8 = args
                .get(1)
                .ok_or("usage: smctl rtc delta <hp> <sp>")?
                .parse()?;
            let sp: u8 = args
                .get(2)
                .ok_or("usage: smctl rtc delta <hp> <sp>")?
                .parse()?;
            eprintln!("GET PARTITION DELTA TIME (0x0d05): hp={hp} sp={sp}");
            let (delta, resp) = get_part_delta_time(&sm, hp, sp)?;
            eprintln!(
                "response: result=0x{:04x}  payload={}",
                resp.result,
                hex(&resp.payload)
            );
            println!("delta: {delta}  ({} s)", delta.total_seconds());
        }
        Some("setdelta") => {
            let usage = "usage: smctl rtc setdelta <hp> <sp> <days> <hours> <minutes> <seconds>";
            let hp: u8 = args.get(1).ok_or(usage)?.parse()?;
            let sp: u8 = args.get(2).ok_or(usage)?.parse()?;
            let delta = PartDelta {
                days: args.get(3).ok_or(usage)?.parse()?,
                hours: args.get(4).ok_or(usage)?.parse()?,
                minutes: args.get(5).ok_or(usage)?.parse()?,
                seconds: args.get(6).ok_or(usage)?.parse()?,
            };
            eprintln!("SET PARTITION DELTA TIME (0x0d04): hp={hp} sp={sp} delta={delta}");
            let resp = set_part_delta_time(&sm, hp, sp, &delta)?;
            eprintln!(
                "response: result=0x{:04x}  payload={}",
                resp.result,
                hex(&resp.payload)
            );
            let (now, _) = get_part_delta_time(&sm, hp, sp)?;
            println!("delta now: {now}");
        }
        Some("distribute") => {
            let (bt, _) = get_base_time(&sm)?;
            eprintln!("DISTRIBUTE BASE TIME CHANGE (0x0d03): {bt}");
            let resp = distribute_base_time(&sm, &bt)?;
            eprintln!(
                "response: result=0x{:04x}  payload={}",
                resp.result,
                hex(&resp.payload)
            );
            if resp.result != 0 {
                return Err(format!("0x0D03 rejected: status 0x{:04x}", resp.result).into());
            }
            println!("ok");
        }
        Some("uptime") => {
            eprintln!("GET MICRO UPTIME (0x0d06)");
            let (uptime, resp) = get_micro_uptime(&sm)?;
            eprintln!(
                "response: result=0x{:04x}  payload={}",
                resp.result,
                hex(&resp.payload)
            );
            let (d, r) = (uptime / 86400, uptime % 86400);
            let (h, r) = (r / 3600, r % 3600);
            println!("uptime: {uptime} s  ({d}d {h}h {}m {}s)", r / 60, r % 60);
        }
        Some(other) => {
            return Err(format!(
                "unknown subcommand {other:?}; use get/set/delta/setdelta/distribute/uptime"
            )
            .into());
        }
        None => {
            eprintln!("GET BASE TIME (0x0d01)");
            let (bt, resp) = get_base_time(&sm)?;
            eprintln!(
                "response: result=0x{:04x}  payload={}",
                resp.result,
                hex(&resp.payload)
            );
            println!("base time: {bt}");
        }
    }

    Ok(())
}
