// SPDX-License-Identifier: GPL-3.0-or-later

//! Management-plane opcodes for a single-partition box: error log, PMU alert
//! subscription, firmware version, EV7 reset, SMV knobs, echo, virtual console
//! and micro reset.
//!
//! Layouts come from `sm-protocol.md` (patent figures plus firmware RE). Payload
//! offsets are relative to the SM payload, so the document's `+0x10` is
//! `payload[0]`. Where the document gives only a total size, the builder pads
//! with zeros and says so. Nothing here has been checked against a live box
//! unless the doc comment says so.

use crate::{field, rd_ip, rd_u16, rd_u32};

type R<T> = Result<T, Box<dyn std::error::Error>>;

pub const OPCODE_GET_CMM_STATE: u16 = 0x0310;
pub const OPCODE_GET_CPU_INFO: u16 = 0x0311;
pub const OPCODE_GET_MBM_CONFIG: u16 = 0x0321;
pub const OPCODE_GET_PBM_CONFIG: u16 = 0x0322;
pub const OPCODE_GET_PART_DB: u16 = 0x0323;

pub const OPCODE_EV7_RESET: u16 = 0x0501;
pub const OPCODE_EV7_PULSED_RESET: u16 = 0x0502;
pub const OPCODE_EV7_POST_STATUS: u16 = 0x050b;

pub const OPCODE_GET_TELNET_ADDR: u16 = 0x0701;

pub const OPCODE_GET_FW_VERSION: u16 = 0x0801;
pub const OPCODE_GET_EEROM: u16 = 0x0a01;

pub const OPCODE_ERR_LOG_COUNT: u16 = 0x0b02;
pub const OPCODE_ERR_LOG_CLEAR: u16 = 0x0b03;
pub const OPCODE_ERR_LOG_ENTRY: u16 = 0x0b04;
pub const OPCODE_PMU_SUBSCRIBE: u16 = 0x0b07;
pub const OPCODE_PMU_RENEW: u16 = 0x0b08;
pub const OPCODE_PMU_UNSUBSCRIBE: u16 = 0x0b09;

pub const OPCODE_GET_KNOB: u16 = 0x0e01;
pub const OPCODE_SET_KNOB: u16 = 0x0e02;
pub const OPCODE_ECHO: u16 = 0x0e07;
pub const OPCODE_RESET_MICRO: u16 = 0x0e0a;
pub const OPCODE_DISCONNECT_PORT: u16 = 0x0e0b;

/// Each PMU subscription lives 300 s; renew well inside that.
pub const PMU_TTL_SECS: u64 = 300;

/// Telnet ports the MBM hands out for virtual consoles (`assign_telnet_port`).
pub const VCONS_PORT_MIN: u16 = 323;
pub const VCONS_PORT_MAX: u16 = 579;

/// The MBM's own node address, where forwarded MBM requests must be aimed.
pub const MBM_NODE_IP: u32 = 0x0a00_0001; // 10.0.0.1
/// The CMM's node address.
pub const CMM_NODE_IP: u32 = 0x0a00_0100; // 10.0.1.0

/// Opcodes the MBM's `pmuscmdtbl` services itself (handler classes 1, 3 and 4:
/// `pmus_direct`, `pmus_totrain`, `pmus_partcoord`, `pmus_cdl` and friends).
/// These are safe to send with the PMUS address (10.253.0.1) as the header
/// destination. Every other opcode goes through `pmus_forward`, which takes the
/// packet's destination as the forwarding target: aimed at the PMUS itself it
/// loops back through `pmus_server_task` forever and floods the console with
/// `~SMG-W Timed out waiting for response`. See `sm-protocol.md`, "PMUS
/// Dispatch".
pub fn pmus_handles_locally(opcode: u16) -> bool {
    matches!(
        opcode,
        0x0323 | 0x0335 | 0x0418 | 0x0907 | 0x0d01 | 0x0d04 | 0x0d05 | 0x0b07 | 0x0b08 | 0x0b09 | 0x0e0b // pmus_direct
        | 0x041d // pmus_get_part_num
        | 0x0701 // pmus_get_telnet_port
        | 0x0605..=0x0609 // pmus_cable
        | 0x0325 | 0x0405 | 0x0d02 | 0x0e02 // pmus_totrain
        | 0x0401..=0x0404 | 0x0406..=0x040a | 0x040e | 0x0410 | 0x0419 | 0x041a | 0x0420 // pmus_partcoord
        | 0x0330 // pmus_gettopology
        | 0x0b01 // pmus_mverralert
        | 0x0b05 | 0x0b06 // pmus_cdl
        | 0x0e08 // pmus_spray_issue_parallel
    )
}

/// Pick the header destination for `opcode`. `explicit` is a user-chosen
/// address, `node_default` the node that normally handles the opcode, and
/// `pmus` the PMUS address the socket talks to. Returns the destination, or an
/// error when the choice would send a forwarded opcode to the PMUS itself.
pub fn choose_dst(
    opcode: u16,
    explicit: Option<u32>,
    node_default: Option<u32>,
    pmus: u32,
) -> R<u32> {
    let local = pmus_handles_locally(opcode);
    let dst = explicit
        .or(node_default)
        .unwrap_or(if local { pmus } else { MBM_NODE_IP });
    if dst == pmus && !local {
        return Err(format!(
            "opcode 0x{opcode:04x} is forwarded by the MBM; destination {} is the PMUS itself, \
             which makes it loop forever. Use --to 10.0.0.1 (MBM) or 10.0.1.0 (CMM).",
            crate::fmt_ip(dst)
        )
        .into());
    }
    Ok(dst)
}

// ---------------------------------------------------------------------------
// Error log (0x0B02 / 0x0B03 / 0x0B04)
// ---------------------------------------------------------------------------

/// Response to GET ERROR LOG COUNT (0x0B02): `+0x10` u16 min index, `+0x12`
/// u16 max index, `+0x14` six-byte timestamp of the last entry.
#[derive(Debug, PartialEq, Eq)]
pub struct ErrLogRange {
    pub min: u16,
    pub max: u16,
    pub last_timestamp: [u8; 6],
}

impl ErrLogRange {
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.len() < 10 {
            return None;
        }
        Some(Self {
            min: rd_u16(payload, 0),
            max: rd_u16(payload, 2),
            last_timestamp: field(payload, 4),
        })
    }
}

/// Log timestamps are six bytes: second, minute, hour, day, month, year since
/// 2000 (checked live: `06 01 00 01 01 00` matched a console line stamped
/// 2000/01/01 00:01:06).
pub fn fmt_log_timestamp(t: &[u8; 6]) -> String {
    format!(
        "{:04}/{:02}/{:02} {:02}:{:02}:{:02}",
        2000 + t[5] as u32,
        t[4],
        t[3],
        t[2],
        t[1],
        t[0]
    )
}

/// One reply to GET ERROR LOG ENTRY (0x0B04), as seen live: u16 index, six-byte
/// timestamp, a u32 kind (1 for the environmental events seen), a u16 text
/// length (including the NUL) at +0x0c, then the message text at +0x0e.
#[derive(Debug, PartialEq, Eq)]
pub struct ErrLogEntry {
    pub index: u16,
    pub timestamp: [u8; 6],
    pub kind: u32,
    pub text: String,
}

impl ErrLogEntry {
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.len() < 0x0e {
            return None;
        }
        let len = rd_u16(payload, 0xc) as usize;
        let body = &payload[0x0e..];
        let body = &body[..len.min(body.len())];
        let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
        Some(Self {
            index: rd_u16(payload, 0),
            timestamp: field(payload, 2),
            kind: rd_u32(payload, 8),
            text: String::from_utf8_lossy(&body[..end]).into_owned(),
        })
    }
}

/// GET ERROR LOG ENTRY (0x0B04): `+0x10` u16 sequential index, padded to 4.
pub fn err_log_entry_payload(index: u16) -> Vec<u8> {
    let mut p = vec![0u8; 4];
    p[..2].copy_from_slice(&index.to_le_bytes());
    p
}

// ---------------------------------------------------------------------------
// Firmware version (0x0801)
// ---------------------------------------------------------------------------

/// GET FIRMWARE VERSION (0x0801): 20-byte request, so a 4-byte body. The doc
/// says it "includes cabinet and drawer coordinates" without offsets; this
/// places cabinet at payload[0] and drawer at payload[1].
pub fn fw_version_payload(cabinet: u8, drawer: u8) -> Vec<u8> {
    vec![cabinet, drawer, 0, 0]
}

/// The longest run of printable ASCII (at least 4 bytes) in a response, which
/// is how the version string shows up whatever its offset.
pub fn longest_ascii_run(buf: &[u8]) -> Option<String> {
    let mut best: &[u8] = &[];
    let mut start = 0;
    for i in 0..=buf.len() {
        let printable = i < buf.len() && (0x20..0x7f).contains(&buf[i]);
        if !printable {
            if i - start > best.len() {
                best = &buf[start..i];
            }
            start = i + 1;
        }
    }
    (best.len() >= 4).then(|| String::from_utf8_lossy(best).into_owned())
}

// ---------------------------------------------------------------------------
// EV7 reset (0x0501 / 0x0502)
// ---------------------------------------------------------------------------

/// Body for EV7 RESET ON/OFF (0x0501) and EV7 PULSED RESET (0x0502).
///
/// Layout read from the CMM's `smlan_handler_ev7_reset` (CMM3_V2_7_5 at
/// 0x03fb5067): cpu at payload[0]; payload[4] must be 0 or 1 (else the reply is
/// 0x5001 for 0x0501); payload[5] must be 0 or 1 (else 0x5002), and selects the
/// reset mode (0, or 4 for 1). For 0x0502 payload[4] alone picks the mode. The
/// handler calls `ev7_reset(cpu, mode, flag)` and replies 0x5003 when that
/// returns 0, which it does with the string "Can't reset EV7 with power off."
/// when the EV7 is not powered. This builder leaves payload[5] at 0.
pub fn ev7_reset_payload(cpu: u8, assert_reset: bool) -> Vec<u8> {
    let mut p = vec![0u8; 8];
    p[0] = cpu;
    p[4] = assert_reset as u8;
    p
}

/// The default EV7 SM address for a CPU: 10.0.1.(cpu+1).
pub fn ev7_ip(cpu: u8) -> u32 {
    u32::from_be_bytes([10, 0, 1, cpu.wrapping_add(1)])
}

// ---------------------------------------------------------------------------
// FRU / EEROM read (0x0A01)
// ---------------------------------------------------------------------------

/// Largest read the CMM's `smlan_handler_fru_read` accepts (length >= 0x200
/// replies 0x000f).
pub const FRU_MAX_READ: u16 = 0x1ff;

/// FRU READ (0x0A01), layout from the CMM's `smlan_handler_fru_read`
/// (0x03fb4bea): three little-endian u16 values, device, offset and length.
/// Device 0 and 1 are CMM-local images, 2..=0x15 the per-slot FRUs and
/// 0x16..=0x21 a third group (invalid devices reply 0xa002, absent ones 0xa003).
pub fn fru_read_payload(device: u16, offset: u16, len: u16) -> R<Vec<u8>> {
    if len > FRU_MAX_READ {
        return Err(format!("length {len} exceeds the firmware limit {FRU_MAX_READ}").into());
    }
    let mut p = Vec::with_capacity(6);
    for v in [device, offset, len] {
        p.extend_from_slice(&v.to_le_bytes());
    }
    Ok(p)
}

/// A FRU read reply: a u16 byte count, then that many bytes.
pub fn fru_read_reply(payload: &[u8]) -> Option<&[u8]> {
    let n = u16::from_le_bytes([*payload.first()?, *payload.get(1)?]) as usize;
    payload.get(2..2 + n)
}

// ---------------------------------------------------------------------------
// SMV knobs (0x0E01 / 0x0E02)
// ---------------------------------------------------------------------------

pub const KNOB_NAME_LEN: usize = 32;
pub const KNOB_VALUE_LEN: usize = 128;

fn put_str(dst: &mut [u8], s: &str, what: &str) -> R<()> {
    if s.len() >= dst.len() {
        return Err(format!("{what} {s:?} too long (max {} bytes)", dst.len() - 1).into());
    }
    dst[..s.len()].copy_from_slice(s.as_bytes());
    Ok(())
}

/// GET KNOB (0x0E01): 48-byte request, a 32-byte NUL-padded SMV name.
pub fn get_knob_payload(name: &str) -> R<Vec<u8>> {
    let mut p = vec![0u8; KNOB_NAME_LEN];
    put_str(&mut p, name, "knob name")?;
    Ok(p)
}

/// SET KNOB (0x0E02): 176-byte request, a 32-byte name then a 128-byte value.
pub fn set_knob_payload(name: &str, value: &str) -> R<Vec<u8>> {
    let mut p = vec![0u8; KNOB_NAME_LEN + KNOB_VALUE_LEN];
    put_str(&mut p[..KNOB_NAME_LEN], name, "knob name")?;
    put_str(&mut p[KNOB_NAME_LEN..], value, "knob value")?;
    Ok(p)
}

/// GET KNOB reply, as seen live once the MBM table row exists (patch 0007 in
/// mbm-decompiler): a little-endian u16 length including the NUL, then the
/// value text (`05 00 45 53 34 37 00` is "ES47").
pub fn knob_value(payload: &[u8]) -> Option<String> {
    let n = u16::from_le_bytes([*payload.first()?, *payload.get(1)?]) as usize;
    let body = payload.get(2..2 + n)?;
    let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
    Some(String::from_utf8_lossy(&body[..end]).into_owned())
}

/// NUL-terminated strings found in a response, in order. The doc says the GET
/// KNOB reply "contains" the value without giving an offset (the name may be
/// echoed first), so show every string and let the reader pick.
pub fn c_strings(buf: &[u8]) -> Vec<String> {
    buf.split(|&b| b == 0)
        .filter(|s| !s.is_empty() && s.iter().all(|c| (0x20..0x7f).contains(c)))
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

// ---------------------------------------------------------------------------
// Echo (0x0E07)
// ---------------------------------------------------------------------------

/// ECHO (0x0E07), layout from the CMM's `sm_handle_echo` (0x03fa7e4c): a
/// little-endian u16 length `n` (0..=0x9d0), then `n` bytes. The reply carries the
/// same `n + 2` bytes back; a length outside that range gets status 0x0e01.
pub const ECHO_MAX: usize = 0x9d0;

pub fn echo_payload(len: usize) -> Vec<u8> {
    let len = len.min(ECHO_MAX);
    let mut p = (len as u16).to_le_bytes().to_vec();
    p.extend((0..len).map(|i| b'A' + (i % 26) as u8));
    p
}

// ---------------------------------------------------------------------------
// Virtual console (0x0701 / 0x0E0B)
// ---------------------------------------------------------------------------

/// GET TELNET IP ADDRESS/PORT (0x0701): hp and sp, padded to the 4-byte
/// minimum.
pub fn telnet_lookup_payload(hp: u8, sp: u8) -> Vec<u8> {
    vec![hp, sp, 0, 0]
}

/// GET TELNET IP ADDRESS/PORT (0x0701), checked live: the reply is the console
/// host as four big-endian IP bytes, then the port as a little-endian u16
/// (`0a fd 00 01 43 01 00 00` is 10.253.0.1 port 323).
pub fn telnet_addr_from_response(payload: &[u8]) -> Option<(u32, u16)> {
    if payload.len() < 6 {
        return None;
    }
    let ip = rd_ip(payload, 0);
    let port = rd_u16(payload, 4);
    (VCONS_PORT_MIN..=VCONS_PORT_MAX)
        .contains(&port)
        .then_some((ip, port))
}

/// DISCONNECT PORT (0x0E0B): 20-byte request, a u16 port padded to 4.
pub fn disconnect_port_payload(port: u16) -> Vec<u8> {
    let mut p = vec![0u8; 4];
    p[..2].copy_from_slice(&port.to_le_bytes());
    p
}

/// Strip telnet IAC sequences from `data` and return the plain bytes plus the
/// replies that refuse every option (DO -> WONT, WILL -> DONT), so a raw
/// virtual console session works without negotiating anything.
pub fn telnet_filter(data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    const IAC: u8 = 255;
    const SB: u8 = 250;
    const SE: u8 = 240;
    let (mut out, mut reply) = (Vec::new(), Vec::new());
    let mut i = 0;
    while i < data.len() {
        if data[i] != IAC {
            out.push(data[i]);
            i += 1;
            continue;
        }
        match data.get(i + 1) {
            Some(&IAC) => {
                out.push(IAC);
                i += 2;
            }
            Some(&cmd @ 251..=254) => {
                if let Some(&opt) = data.get(i + 2) {
                    match cmd {
                        253 => reply.extend_from_slice(&[IAC, 252, opt]), // DO -> WONT
                        251 => reply.extend_from_slice(&[IAC, 254, opt]), // WILL -> DONT
                        _ => {}
                    }
                }
                i += 3;
            }
            Some(&SB) => {
                // Skip to IAC SE.
                i += 2;
                while i + 1 < data.len() && !(data[i] == IAC && data[i + 1] == SE) {
                    i += 1;
                }
                i += 2;
            }
            _ => i += 2,
        }
    }
    (out, reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn err_log_range_parses() {
        let p = [2, 0, 9, 0, 1, 2, 3, 4, 5, 6, 0xff];
        let r = ErrLogRange::parse(&p).unwrap();
        assert_eq!((r.min, r.max), (2, 9));
        assert_eq!(r.last_timestamp, [1, 2, 3, 4, 5, 6]);
        assert!(ErrLogRange::parse(&p[..9]).is_none());
    }

    #[test]
    fn err_log_entry_decodes_the_live_reply() {
        let mut p = vec![0x6d, 0, 6, 1, 0, 1, 1, 0, 1, 0, 0, 0, 0x41, 0];
        p.extend_from_slice(b"~ENV-W-(envmon) MBM(cab:00, drw:0) PCI Expander Cover was opened\0");
        assert_eq!(p.len(), 79);
        let e = ErrLogEntry::parse(&p).unwrap();
        assert_eq!((e.index, e.kind), (109, 1));
        assert_eq!(fmt_log_timestamp(&e.timestamp), "2000/01/01 00:01:06");
        assert_eq!(
            e.text,
            "~ENV-W-(envmon) MBM(cab:00, drw:0) PCI Expander Cover was opened"
        );
        assert!(ErrLogEntry::parse(&p[..10]).is_none());
    }

    #[test]
    fn err_log_entry_index_is_le16() {
        assert_eq!(err_log_entry_payload(0x0102), vec![2, 1, 0, 0]);
    }

    #[test]
    fn knob_sizes_match_the_doc() {
        // Requests are 48 and 176 bytes including the 16-byte header.
        assert_eq!(16 + get_knob_payload("auto_action").unwrap().len(), 48);
        assert_eq!(16 + set_knob_payload("a", "b").unwrap().len(), 176);
        let p = set_knob_payload("name", "value").unwrap();
        assert_eq!(&p[..5], b"name\0");
        assert_eq!(&p[32..38], b"value\0");
        assert!(get_knob_payload(&"x".repeat(32)).is_err());
        assert!(set_knob_payload("n", &"v".repeat(128)).is_err());
    }

    #[test]
    fn knob_value_decodes_the_live_reply() {
        assert_eq!(
            knob_value(&[5, 0, 0x45, 0x53, 0x34, 0x37, 0, 0, 0]).as_deref(),
            Some("ES47")
        );
        assert_eq!(knob_value(&[9, 0, 1]), None);
        assert_eq!(knob_value(&[]), None);
    }

    #[test]
    fn c_strings_skips_binary() {
        assert_eq!(c_strings(b"abc\0\x01\x02\0value\0\0"), vec!["abc", "value"]);
    }

    #[test]
    fn fru_read_layout() {
        assert_eq!(
            fru_read_payload(3, 0x10, 64).unwrap(),
            vec![3, 0, 0x10, 0, 64, 0]
        );
        assert!(fru_read_payload(0, 0, 0x200).is_err());
        assert_eq!(
            fru_read_reply(&[2, 0, 0xaa, 0xbb, 0xcc]),
            Some(&[0xaa, 0xbb][..])
        );
        assert_eq!(fru_read_reply(&[5, 0, 1]), None);
        assert_eq!(fru_read_reply(&[]), None);
    }

    #[test]
    fn echo_body_is_a_length_then_the_pattern() {
        let p = echo_payload(30);
        assert_eq!(&p[..2], &[30, 0]);
        assert_eq!(&p[2..5], b"ABC");
        assert_eq!(p[2 + 26], b'A');
        assert_eq!(p.len(), 32);
        assert_eq!(echo_payload(100000).len(), 2 + ECHO_MAX);
    }

    #[test]
    fn telnet_request_is_20_bytes() {
        assert_eq!(16 + telnet_lookup_payload(0, 0).len(), 20);
        assert_eq!(16 + disconnect_port_payload(323).len(), 20);
        assert_eq!(disconnect_port_payload(323), vec![0x43, 0x01, 0, 0]);
    }

    #[test]
    fn telnet_addr_decodes_the_live_reply() {
        let r = [0x0a, 0xfd, 0x00, 0x01, 0x43, 0x01, 0, 0];
        assert_eq!(
            telnet_addr_from_response(&r),
            Some((u32::from_be_bytes([10, 253, 0, 1]), 323))
        );
        assert_eq!(telnet_addr_from_response(&r[..5]), None);
        assert_eq!(
            telnet_addr_from_response(&[10, 253, 0, 1, 0x41, 0x01]),
            None
        );
    }

    #[test]
    fn telnet_filter_refuses_options_and_unescapes() {
        let (out, reply) = telnet_filter(&[b'h', 255, 253, 1, b'i', 255, 255, 255, 251, 3]);
        assert_eq!(out, vec![b'h', b'i', 255]);
        assert_eq!(reply, vec![255, 252, 1, 255, 254, 3]);
        let (out, _) = telnet_filter(&[b'a', 255, 250, 24, 1, 255, 240, b'b']);
        assert_eq!(out, b"ab");
    }

    #[test]
    fn ev7_addresses_follow_cpu_number() {
        assert_eq!(ev7_ip(0), u32::from_be_bytes([10, 0, 1, 1]));
        assert_eq!(ev7_ip(1), u32::from_be_bytes([10, 0, 1, 2]));
        assert_eq!(ev7_reset_payload(1, true), vec![1, 0, 0, 0, 1, 0, 0, 0]);
    }

    #[test]
    fn forwarded_opcodes_never_target_the_pmus() {
        let pmus = u32::from_be_bytes([10, 253, 0, 1]);
        let mbm = MBM_NODE_IP;
        // Forwarded opcodes default to the MBM node, and refuse the PMUS.
        assert_eq!(
            choose_dst(OPCODE_ERR_LOG_COUNT, None, None, pmus).unwrap(),
            mbm
        );
        assert!(choose_dst(OPCODE_ERR_LOG_COUNT, Some(pmus), None, pmus).is_err());
        assert!(choose_dst(OPCODE_RESET_MICRO, Some(pmus), None, pmus).is_err());
        // Locally serviced opcodes keep the PMUS.
        assert_eq!(
            choose_dst(OPCODE_PMU_SUBSCRIBE, None, None, pmus).unwrap(),
            pmus
        );
        assert_eq!(choose_dst(0x0407, None, None, pmus).unwrap(), pmus);
        // An explicit node wins.
        let cmm = CMM_NODE_IP;
        assert_eq!(choose_dst(OPCODE_ECHO, Some(cmm), None, pmus).unwrap(), cmm);
    }

    #[test]
    fn local_table_matches_the_doc() {
        for op in [
            0x0323, 0x0b07, 0x0e0b, 0x0e02, 0x0407, 0x0b05, 0x0330, 0x0701,
        ] {
            assert!(pmus_handles_locally(op), "{op:04x}");
        }
        for op in [
            0x0b02, 0x0b04, 0x0801, 0x0e01, 0x0e07, 0x0e0a, 0x0703, 0x0a01, 0x0310,
        ] {
            assert!(!pmus_handles_locally(op), "{op:04x}");
        }
    }

    #[test]
    fn ascii_run_picks_the_version_string() {
        let mut b = vec![0u8, 1, 2, b'a', 0];
        b.extend_from_slice(b"V2.7.6 (MBM)");
        b.push(0);
        assert_eq!(longest_ascii_run(&b).as_deref(), Some("V2.7.6 (MBM)"));
        assert_eq!(longest_ascii_run(&[0, b'a', b'b', 0]), None);
    }
}
