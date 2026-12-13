// smctl env: environmental sensors and controls on the MBM and CMM
// (0x0901-0x090E). `--to` picks the micro that answers voltages and temps.

use crate::common::{Global, R};
use marvel_sm::{
    fmt_ip, rd_i16, rd_u16, rd_u32, SmSocket,
    OPCODE_GET_VOLTAGE, OPCODE_GET_TEMPERATURE, OPCODE_GET_FAN_RPM,
    OPCODE_SET_FAN_SPEED, OPCODE_SET_OCP_DISPLAY, OPCODE_SET_ATTENTION,
    OPCODE_GET_SWITCH_STATE, OPCODE_GET_PS_STATE, OPCODE_GET_ATTENTION,
    OPCODE_GET_INTRUSION, OPCODE_GET_PS_TRAY,
};

const FAN_NAMES: &[&str] = &[
    "Back Fan 0", "Back Fan 1", "Front Fan 2", "Front Fan 3",
    "PCI Fan", "PS0 Fan", "PS1 Fan",
];

const USAGE: &str = "env voltages|temps|fans [set <idx> <speed>]|switch|psstate|\
attn [set] <type> <idx> ...|ocp <text>|intrusion|pstray; see smctl help";

fn die_on_error(resp_result: u16) {
    if resp_result != 0 {
        eprintln!("error: result=0x{resp_result:04x}");
        std::process::exit(1);
    }
}

fn send_recv(sm: &SmSocket, opcode: u16, payload: &[u8]) -> Vec<u8> {
    sm.send_request(opcode, payload).unwrap_or_else(|e| {
        eprintln!("send failed: {e}");
        std::process::exit(1);
    });
    let resp = sm.recv().unwrap_or_else(|e| {
        eprintln!("recv failed: {e}");
        std::process::exit(1);
    });
    die_on_error(resp.result);
    resp.payload
}

/// Rails reported by the MBM (dst 10.0.0.1), in index order: board and
/// backplane supplies. See mbm-environment.md.
const MBM_VOLTAGE_NAMES: &[&str] = &[
    "MBM 2.5V", "MBM 3.3V", "MBM 5.0V", "MBM 12V",
    "BP 1.5V", "BP 1.8V", "BP 2.5V", "BP 3.3V", "BP 5.0V", "BP 12V",
    "BP -12V", "BP 5.0V",
];

/// Rails reported by the CMM (dst 10.0.1.0): EV7 core, Term, RIMM, the DUO
/// daughterboard rail (EV79, EV7z boards only, else status "unread"), and
/// CMM. From env_check_voltages / get_voltage_limits in the CMM firmware.
/// The reply's entry count field is always 12 regardless of destination (the
/// MBM and CMM share the on-wire array shape); entries past the CMM's real 5
/// rails are stale buffer contents, not data, so they're not printed.
const CMM_VOLTAGE_NAMES: &[&str] = &["EV7 Core", "Term", "RIMM", "EV79", "CMM"];

fn voltage_names(target: &str) -> &'static [&'static str] {
    match target {
        "10.0.1.0" => CMM_VOLTAGE_NAMES,
        _ => MBM_VOLTAGE_NAMES,
    }
}

/// Sensors reported by the MBM (dst 10.0.0.1): PCI bus, OCP, and the two
/// power supplies. From env_GetTempName's string table (0x1565d0, indexed
/// via a 6-entry board table at 0x293948) in the MBM firmware.
const MBM_TEMP_NAMES: &[&str] = &["PBM", "PCI_0", "PCI_1", "OCP", "PS0", "PS1"];

/// The CMM (dst 10.0.1.0) reports 3 temperature sensors but the firmware
/// never names them anywhere (env_check_temps/show_env_readings print by
/// bare index only). idx0 has its own tighter warn/fail limits (43/47C);
/// idx1 and idx2 share identical limits (59/69C). Inferred, unconfirmed by
/// any string: idx0 = board/ambient (CMM), idx1/idx2 = the two EV7 cores.
/// "?" marks the guess.
const CMM_TEMP_NAMES: &[&str] = &["CMM?", "EV7?0", "EV7?1"];

fn temp_name(target: &str, idx: u16) -> &'static str {
    match target {
        "10.0.0.1" => MBM_TEMP_NAMES.get(idx as usize).copied().unwrap_or("-"),
        "10.0.1.0" => CMM_TEMP_NAMES.get(idx as usize).copied().unwrap_or("-"),
        _ => "-",
    }
}

fn env_status(status: i16) -> &'static str {
    match status {
        0 => "ok",
        1 => "WARN",
        2 => "FAIL",
        -2 => "unread",
        _ => "?",
    }
}

/// Send with an explicit SM destination when one is given, so a single micro
/// can be addressed once `pmuscmdtbl` routes these opcodes with `pmus_forward`
/// again (patch 0003 in mbm-decompiler). Until that is flashed the destination
/// is ignored: `pmus_direct` overwrites it with the MBM's own address.
fn send_recv_to(sm: &SmSocket, opcode: u16, dst: Option<u32>) -> Vec<u8> {
    let Some(ip) = dst else { return send_recv(sm, opcode, &[]) };
    sm.send_request_to(opcode, ip, &[]).unwrap_or_else(|e| {
        eprintln!("send failed: {e}");
        std::process::exit(1);
    });
    let resp = sm.recv().unwrap_or_else(|e| {
        eprintln!("recv failed: {e}");
        std::process::exit(1);
    });
    die_on_error(resp.result);
    resp.payload
}

fn cmd_voltages(sm: &SmSocket, dst: Option<u32>) {
    let p = send_recv_to(sm, OPCODE_GET_VOLTAGE, dst);
    if p.len() < 4 { eprintln!("short response"); std::process::exit(1); }
    // The rails answered depend on which micro actually replies: dst, if the
    // caller addressed one explicitly, else whichever micro the socket is
    // connected to (--mbm).
    let names = voltage_names(&fmt_ip(dst.unwrap_or(sm.dst_ip)));
    let count = (rd_u32(&p, 0) as usize).min(names.len());
    // Entry: [idx:u16 status:i16][value][nominal][warn_hi][warn_lo]
    //        [fail_hi][fail_lo], millivolts, signed. Written by
    // envmon_voltages() in the MBM and copied out verbatim by
    // envgrp_getVoltage(), so this is a snapshot refreshed about every 10s,
    // not a live sensor read.
    println!("{:<4}  {:<10}  {:>6}  {:>8}  {:>8}  {:>17}  {:>17}",
        "idx", "rail", "status", "value", "nominal", "warn lo..hi", "fail lo..hi");
    println!("{}", "-".repeat(84));
    for i in 0..count {
        let off = 4 + i * 28;
        if off + 28 > p.len() { break; }
        let idx = rd_u16(&p, off);
        let status = rd_i16(&p, off + 2);
        let v: [i32; 6] = std::array::from_fn(|j| rd_u32(&p, off + 4 + j * 4) as i32);
        let (value, nominal, warn_hi, warn_lo, fail_hi, fail_lo) =
            (v[0], v[1], v[2], v[3], v[4], v[5]);
        let name = names.get(idx as usize).copied().unwrap_or("-");
        println!("{:<4}  {:<10}  {:>6}  {:>8}  {:>8}  {:>8}{:>9}  {:>8}{:>9}",
            idx, name, env_status(status), value, nominal,
            warn_lo, warn_hi, fail_lo, fail_hi);
    }
}

fn cmd_temps(sm: &SmSocket, dst: Option<u32>) {
    let p = send_recv_to(sm, OPCODE_GET_TEMPERATURE, dst);
    if p.len() < 4 { eprintln!("short response"); std::process::exit(1); }
    let target = &fmt_ip(dst.unwrap_or(sm.dst_ip));
    let count = rd_u32(&p, 0) as usize;
    // entry: [idx:u16 status:i16][value:u32][f2:u32][f3:u32]
    println!("{:<4}  {:<6}  {:>6}  {:>6}  {:>10}  {:>10}",
        "idx", "sensor", "status", "value", "f2", "f3");
    println!("{}", "-".repeat(56));
    for i in 0..count {
        let off = 4 + i * 16;
        if off + 16 > p.len() { break; }
        let w: [u32; 4] = std::array::from_fn(|j| rd_u32(&p, off + j * 4));
        let idx = (w[0] & 0xffff) as u16;
        let status = ((w[0] >> 16) & 0xffff) as i16;
        let name = temp_name(target, idx);
        println!("{:<4}  {:<6}  {:>6}  {:>6}  {:>10}  {:>10}",
            idx, name, status, w[1], w[2], w[3]);
    }
}

fn cmd_fans(sm: &SmSocket) {
    let p = send_recv(sm, OPCODE_GET_FAN_RPM, &[]);
    if p.len() < 4 { eprintln!("short response"); std::process::exit(1); }
    let count = rd_u32(&p, 0) as usize;
    // entry: [idx][rpm][warn][fail]
    println!("{:<12}  {:>6}  {:>5}  {:>5}",
        "fan", "rpm", "warn", "fail");
    println!("{}", "-".repeat(36));
    for i in 0..count {
        let off = 4 + i * 16;
        if off + 16 > p.len() { break; }
        let w: [u32; 4] = std::array::from_fn(|j| rd_u32(&p, off + j * 4));
        let name = FAN_NAMES.get(i).copied().unwrap_or("?");
        println!("{:<12}  {:>6}  {:>5}  {:>5}",
            name, w[1], w[2], w[3]);
    }
}

fn cmd_set_fan(sm: &SmSocket, fan_idx: u16, speed: u16) {
    let mut payload = [0u8; 4];
    payload[0..2].copy_from_slice(&fan_idx.to_le_bytes());
    payload[2..4].copy_from_slice(&speed.to_le_bytes());
    send_recv(sm, OPCODE_SET_FAN_SPEED, &payload);
    println!("ok");
}

fn cmd_switch(sm: &SmSocket) {
    let p = send_recv(sm, OPCODE_GET_SWITCH_STATE, &[]);
    let state = p.first().copied().unwrap_or(0xff);
    let label = match state {
        0 => "off",
        1 => "on",
        2 => "secure",
        _ => "unknown",
    };
    println!("{label} ({state})");
}

fn cmd_psstate(sm: &SmSocket) {
    let p = send_recv(sm, OPCODE_GET_PS_STATE, &[]);
    if p.len() < 4 { eprintln!("short response"); std::process::exit(1); }
    let count = rd_u32(&p, 0) as usize;
    println!("{:<4}  {:>10}  {:>10}  {:>10}  {:>10}", "idx", "f0", "f1", "f2", "f3");
    println!("{}", "-".repeat(52));
    for i in 0..count {
        let off = 4 + i * 16;
        if off + 16 > p.len() { break; }
        let w: [u32; 4] = std::array::from_fn(|j| rd_u32(&p, off + j * 4));
        println!("{:<4}  {:>10}  {:>10}  {:>10}  {:>10}", i, w[0], w[1], w[2], w[3]);
    }
}

fn cmd_get_attn(sm: &SmSocket, node_type: u8, node_idx: u8) {
    let payload = [node_type, node_idx];
    let p = send_recv(sm, OPCODE_GET_ATTENTION, &payload);
    let state = p.first().copied().unwrap_or(0xff);
    println!("type={node_type} idx={node_idx} state=0x{state:02x}");
}

fn cmd_set_attn(sm: &SmSocket, node_type: u8, node_inst: u8, led_mask: u8, led_state: u8) {
    let payload = [node_type, node_inst, led_mask, led_state];
    send_recv(sm, OPCODE_SET_ATTENTION, &payload);
    println!("ok");
}

fn cmd_ocp(sm: &SmSocket, text: &str) {
    let mut payload = text.as_bytes().to_vec();
    payload.push(0); // null-terminate
    send_recv(sm, OPCODE_SET_OCP_DISPLAY, &payload);
    println!("ok");
}

fn cmd_intrusion(sm: &SmSocket) {
    let p = send_recv(sm, OPCODE_GET_INTRUSION, &[]);
    if p.len() < 4 { eprintln!("short response"); std::process::exit(1); }
    let count = rd_u32(&p, 0) as usize;
    println!("{:<4}  {:>10}", "idx", "state");
    println!("{}", "-".repeat(18));
    for i in 0..count {
        let off = 4 + i * 4;
        if off + 4 > p.len() { break; }
        let state = rd_u32(&p, off);
        println!("{:<4}  0x{state:08x}", i);
    }
}

fn cmd_pstray(sm: &SmSocket) {
    let p = send_recv(sm, OPCODE_GET_PS_TRAY, &[]);
    if p.len() < 4 { eprintln!("short response"); std::process::exit(1); }
    let count = rd_u32(&p, 0) as usize;
    println!("{:<4}  {:>10}  {:>10}  {:>10}", "idx", "f0", "f1", "f2");
    println!("{}", "-".repeat(40));
    for i in 0..count {
        let off = 4 + i * 12;
        if off + 12 > p.len() { break; }
        let w: [u32; 3] = std::array::from_fn(|j| rd_u32(&p, off + j * 4));
        println!("{:<4}  {:>10}  {:>10}  {:>10}", i, w[0], w[1], w[2]);
    }
}

pub fn run(g: &Global, args: &[String]) -> R<()> {
    let arg = |i: usize| args.get(i).map(String::as_str);
    let sub = arg(0).ok_or(USAGE)?;
    // Check the arguments and --yes before touching the network.
    match sub {
        "fans" if arg(1) == Some("set") => g.gate("env fans set"),
        "attn" if arg(1) == Some("set") => g.gate("env attn set"),
        "ocp" => g.gate("env ocp"),
        "voltages" | "temps" | "fans" | "switch" | "psstate" | "attn" | "intrusion" | "pstray" => {}
        other => return Err(format!("unknown env command {other:?}; {USAGE}").into()),
    }
    if !matches!(sub, "voltages" | "temps") {
        g.no_to(&format!("env {sub}"))?;
    }

    let sm = g.connect(30)?;

    match sub {
        "voltages" => cmd_voltages(&sm, g.to),
        "temps" => cmd_temps(&sm, g.to),
        "fans" => match arg(1) {
            Some("set") => {
                let idx: u16 = arg(2).ok_or("env fans set <idx> <speed>")?.parse()?;
                let speed: u16 = arg(3).ok_or("env fans set <idx> <speed>")?.parse()?;
                cmd_set_fan(&sm, idx, speed);
            }
            None => cmd_fans(&sm),
            Some(other) => return Err(format!("unknown env fans argument {other:?}").into()),
        },
        "switch" => cmd_switch(&sm),
        "psstate" => cmd_psstate(&sm),
        "attn" => match arg(1) {
            Some("set") => {
                let t: u8 = arg(2).ok_or("missing type")?.parse()?;
                let i: u8 = arg(3).ok_or("missing inst")?.parse()?;
                let m: u8 = arg(4).ok_or("missing mask")?.parse()?;
                let s: u8 = arg(5).ok_or("missing state")?.parse()?;
                cmd_set_attn(&sm, t, i, m, s);
            }
            Some(t_str) => {
                let t: u8 = t_str.parse()?;
                let i: u8 = arg(2).ok_or("missing idx")?.parse()?;
                cmd_get_attn(&sm, t, i);
            }
            None => return Err("env attn <type> <idx> | attn set <type> <idx> <mask> <state>".into()),
        },
        "ocp" => cmd_ocp(&sm, arg(1).ok_or("env ocp <text>")?),
        "intrusion" => cmd_intrusion(&sm),
        "pstray" => cmd_pstray(&sm),
        _ => unreachable!(),
    }

    Ok(())
}
