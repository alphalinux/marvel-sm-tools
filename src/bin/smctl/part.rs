// SPDX-License-Identifier: GPL-3.0-or-later

// smctl part: the rest of the partition control group (0x04XX) that
// partition.rs does not cover. Read-only queries run as given; anything that
// changes MBM or partition state needs --yes.
//
//   Read-only:
//     hpmem <hp> <sp>                       0x0418 memory assignments (hex dump)
//     partnum <hp_name> <sp_name>           0x041D partition numbers by name
//   Changes state (--yes required):
//     create <hp> <sp> <name> <max_sps> <flags>        0x0401
//     setattr <hp> <sp> <attrs>                        0x0402
//     move <hp> <sp> <cab>:<drw> [<cab>:<drw> ...]    0x0403
//     remove <hp> <sp> <cab>:<drw> [...]               0x0404 (move layout, unverified)
//     save <hp>                                        0x0405
//     start <hp> <sp>                                  0x0406 (hp/sp layout, unverified)
//     destroy <hp> <sp>                                0x040E
//     power <component> <on|off>                       0x0415
//     assignmem <hp> <sp> <mem_sp> <addr0> <addr1>     0x0419
//     assignio7 <hp> <sp> <slot> <cab> <drw>           0x041A
//     raw <opcode> [hex bytes ...]                     any opcode, for probing
//
// Only 0x0418 and 0x041D have been checked against a live MBM. The other
// payload layouts come from sm-protocol.md and are unverified. Opcodes the MBM
// does not register (0x040B-0x040D, 0x040F, 0x0411-0x0414, 0x0417, 0x041B,
// 0x041C, 0x0421) answer 0x0005; `raw` shows that.

use crate::common::{Global, R, dump, hex, hex_bytes, num};
use marvel_sm::*;

fn pair(s: &str) -> R<(u8, u8)> {
    let (a, b) = s
        .split_once(':')
        .ok_or_else(|| format!("expected <cab>:<drw>, got {s:?}"))?;
    Ok((num(a)?, num(b)?))
}

pub fn run(g: &Global, rest: &[String]) -> R<()> {
    let cmd = rest
        .first()
        .map(String::as_str)
        .ok_or("part <command>; see smctl help")?;
    let arg = |i: usize| -> R<&str> {
        rest.get(i)
            .map(String::as_str)
            .ok_or_else(|| format!("{cmd}: missing argument {i}").into())
    };
    let n = |i: usize| num(arg(i)?);

    // (opcode, payload, changes state?)
    let (opcode, payload, mutating): (u16, Vec<u8>, bool) = match cmd {
        "hpmem" => (OPCODE_GET_HP_MEM, get_hp_mem_payload(n(1)?, n(2)?), false),
        "partnum" => (
            OPCODE_GET_PART_NUM,
            get_part_num_payload(arg(1)?, arg(2)?)?,
            false,
        ),
        "create" => (
            OPCODE_PART_CREATE,
            create_partition_payload(n(1)?, n(2)?, arg(3)?, n(4)?, num(arg(5)?)?)?,
            true,
        ),
        "setattr" => (
            OPCODE_PART_SET_ATTRS,
            set_partition_attrs_payload(n(1)?, n(2)?, num(arg(3)?)?),
            true,
        ),
        "move" | "remove" => {
            let pairs = rest[3.min(rest.len())..]
                .iter()
                .map(|s| pair(s))
                .collect::<R<Vec<_>>>()?;
            let op = if cmd == "move" {
                OPCODE_PART_MOVE_EV7S
            } else {
                OPCODE_PART_REMOVE_EV7S
            };
            (op, move_ev7s_payload(n(1)?, n(2)?, &pairs), true)
        }
        "save" => (OPCODE_PART_SAVE, save_partition_payload(n(1)?), true),
        "start" => (OPCODE_PART_START, vec![n(1)?, n(2)?, 0, 0], true),
        "destroy" => (
            OPCODE_PART_DESTROY,
            destroy_partition_payload(n(1)?, n(2)?),
            true,
        ),
        "power" => {
            let on = match arg(2)? {
                "on" => true,
                "off" => false,
                s => return Err(format!("power: expected on|off, got {s:?}").into()),
            };
            (
                OPCODE_POWER_COMPONENT,
                power_component_payload(n(1)?, on),
                true,
            )
        }
        "assignmem" => (
            OPCODE_ASSIGN_MEM,
            assign_mem_payload(n(1)?, n(2)?, n(3)?, num(arg(4)?)?, num(arg(5)?)?),
            true,
        ),
        "assignio7" => (
            OPCODE_ASSIGN_IO7,
            assign_io7_payload(n(1)?, n(2)?, n(3)?, n(4)?, n(5)?),
            true,
        ),
        "raw" => {
            let op: u16 = num(arg(1)?)?;
            (op, hex_bytes(&rest[2..])?, true)
        }
        other => return Err(format!("unknown part command {other:?}").into()),
    };

    if mutating {
        g.gate(&format!(
            "{cmd} (opcode 0x{opcode:04x}, payload {})",
            hex(&payload)
        ));
    }

    let sm = g.connect(10)?;
    eprintln!("0x{opcode:04x} via {}: payload={}", g.mbm, hex(&payload));
    let resp = part_request(&sm, opcode, &payload)?;
    eprintln!(
        "response: result=0x{:04x}  {} payload bytes",
        resp.result,
        resp.payload.len()
    );
    if !resp.payload.is_empty() {
        dump(&resp.payload);
    }
    if resp.result != 0 {
        std::process::exit(1);
    }
    Ok(())
}
