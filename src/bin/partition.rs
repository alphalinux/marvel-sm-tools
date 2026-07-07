// partition: issue a hard-partition hardware action to the MBM
// (pco_hwAction_pkt): reset / power on / power off / halt / test / abort.
//
// RESET is the remote-recovery lever for a wedged GS1280 that the CMM HALT
// watchdog has not reset on its own (e.g. our forced-crash-dump 0x680 panic
// leaves the box rebooting, but a true wedge with no watchdog action needs
// this).
//
// Usage:
//   partition <action> [--hp N] [--mbm IP] [--skip-diag] [--yes]
//
//     action     reset | poweron | poweroff | halt | test | abort
//     --hp N     hard-partition id (default 0)
//     --mbm IP   MBM/PMUS address (default 10.253.0.1)
//     --skip-diag  reset only: skip power-on diagnostics (faster)
//     --yes      required to actually perform a destructive action
//
// Result codes seen from the firmware: 0=ok, 0x5003=not powered,
// 0x4017=OCP switch off, 0x4018=busy/locked.

use marvel_sm::{
    partition_action, SmSocket, OPCODE_PART_ABORT, OPCODE_PART_HALT, OPCODE_PART_POWER_OFF,
    OPCODE_PART_POWER_ON, OPCODE_PART_RESET, OPCODE_PART_TEST,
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

fn result_name(r: u16) -> &'static str {
    match r {
        0x0000 => "ok",
        0x5003 => "partition not powered",
        0x4017 => "cabinet OCP switch is off",
        0x4018 => "busy / locked",
        _ => "error",
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let action = args.next().unwrap_or_default();

    let mut hp: u8 = 0;
    let mut mbm = "10.253.0.1".to_string();
    let mut skip_diag = false;
    let mut yes = false;

    while let Some(a) = args.next() {
        let mut next = || args.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--hp" => hp = parse_num(&next()?)? as u8,
            "--mbm" => mbm = next()?,
            "--skip-diag" => skip_diag = true,
            "--yes" => yes = true,
            s => return Err(format!("unknown argument {s}").into()),
        }
    }

    // (opcode, human label, destructive?)
    let (opcode, label, destructive) = match action.as_str() {
        "reset" => (OPCODE_PART_RESET, "RESET", true),
        "poweron" => (OPCODE_PART_POWER_ON, "POWER ON", true),
        "poweroff" => (OPCODE_PART_POWER_OFF, "POWER OFF", true),
        "halt" => (OPCODE_PART_HALT, "HALT", true),
        "abort" => (OPCODE_PART_ABORT, "ABORT", true),
        // TEST runs diagnostics on the partition -- disruptive to a running OS.
        "test" => (OPCODE_PART_TEST, "TEST", true),
        "" => return Err("missing <action> (reset|poweron|poweroff|halt|test|abort)".into()),
        s => return Err(format!("unknown action {s}").into()),
    };

    if destructive && !yes {
        eprintln!(
            "REFUSING: '{action}' ({label}) on HP {hp} via {mbm} is destructive.\n\
             Re-run with --yes to proceed."
        );
        std::process::exit(2);
    }

    let sm = SmSocket::connect(&mbm, Duration::from_secs(10))?;
    eprintln!("partition {label}: HP {hp} via MBM {mbm}{}",
        if opcode == OPCODE_PART_RESET && skip_diag { " (skip diagnostics)" } else { "" });

    let resp = partition_action(&sm, opcode, hp, skip_diag)?;
    let r = resp.result;
    println!(
        "{label} HP {hp}: opcode=0x{:04x} result=0x{:04x} ({})",
        resp.opcode, r, result_name(r),
    );
    if r != 0 {
        std::process::exit(1);
    }
    Ok(())
}
