// SPDX-License-Identifier: GPL-3.0-or-later

// smctl part <action>: issue a hard-partition hardware action to the MBM
// (pco_hwAction_pkt): reset / power on / power off / halt / test / abort.
//
// RESET is the remote-recovery lever for a wedged Marvel that the CMM HALT
// watchdog has not reset on its own (e.g. our forced-crash-dump 0x680 panic
// leaves the box rebooting, but a true wedge with no watchdog action needs
// this).
//
//   part <action> [--hp N] [--skip-diag]
//
//     action       reset | poweron | poweroff | halt | test | abort
//     --hp N       hard-partition id (default 0)
//     --skip-diag  reset only: skip power-on diagnostics (faster)
//
// Every action needs --yes.
//
// Result codes seen from the firmware: 0=ok, 0x5003=not powered,
// 0x4017=OCP switch off, 0x4018=busy/locked.

use crate::common::{Global, R, num};
use marvel_sm::{
    OPCODE_PART_ABORT, OPCODE_PART_HALT, OPCODE_PART_POWER_OFF, OPCODE_PART_POWER_ON,
    OPCODE_PART_RESET, OPCODE_PART_TEST, partition_action,
};

/// The actions this module handles; `part` sends anything else to part.rs.
pub const ACTIONS: &[&str] = &["reset", "poweron", "poweroff", "halt", "test", "abort"];

fn result_name(r: u16) -> &'static str {
    match r {
        0x0000 => "ok",
        0x5003 => "partition not powered",
        0x4017 => "cabinet OCP switch is off",
        0x4018 => "busy / locked",
        _ => "error",
    }
}

pub fn run(g: &Global, args: &[String]) -> R<()> {
    let mut args = args.iter().cloned();
    let action = args.next().unwrap_or_default();

    let mut hp: u8 = 0;
    let mut skip_diag = false;

    while let Some(a) = args.next() {
        let mut next = || args.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--hp" => hp = num(&next()?)?,
            "--skip-diag" => skip_diag = true,
            s => return Err(format!("unknown argument {s}").into()),
        }
    }
    let mbm = &g.mbm;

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

    if destructive {
        g.gate(&format!("{action} ({label}) on HP {hp} via {mbm}"));
    }

    let sm = g.connect(10)?;
    eprintln!(
        "partition {label}: HP {hp} via MBM {mbm}{}",
        if opcode == OPCODE_PART_RESET && skip_diag {
            " (skip diagnostics)"
        } else {
            ""
        }
    );

    let resp = partition_action(&sm, opcode, hp, skip_diag)?;
    let r = resp.result;
    println!(
        "{label} HP {hp}: opcode=0x{:04x} result=0x{:04x} ({})",
        resp.opcode,
        r,
        result_name(r),
    );
    if r != 0 {
        std::process::exit(1);
    }
    Ok(())
}
