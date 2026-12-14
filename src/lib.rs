// SPDX-License-Identifier: GPL-3.0-or-later

use std::net::{IpAddr, UdpSocket};
use std::time::Duration;

mod mgmt;
pub use mgmt::*;

pub const SM_PORT: u16 = 711;
pub const SM_MAGIC: u32 = 0xFEED_FACE;

/// Shortest request body the MBM and CMM answer: requests under 20 bytes (the
/// 16-byte header plus 4) are dropped, so short bodies are padded with zeros.
pub const MIN_BODY: usize = 4;

pub const OPCODE_GET_SYSTEM_TOPOLOGY: u16 = 0x0330;
pub const OPCODE_END_OF_LIST: u16 = 0x3003;
pub const OPCODE_DISCOVERY_CHANGE: u16 = 0x3002;
pub const OPCODE_GET_VOLTAGE: u16 = 0x0901;
pub const OPCODE_GET_TEMPERATURE: u16 = 0x0902;
pub const OPCODE_GET_FAN_RPM: u16 = 0x0903;
pub const OPCODE_SET_FAN_SPEED: u16 = 0x0904;
pub const OPCODE_SET_OCP_DISPLAY: u16 = 0x0905;
pub const OPCODE_SET_ATTENTION: u16 = 0x0906;
pub const OPCODE_GET_SWITCH_STATE: u16 = 0x0907;
pub const OPCODE_GET_PS_STATE: u16 = 0x0908;
pub const OPCODE_GET_ATTENTION: u16 = 0x0909;
pub const OPCODE_GET_INTRUSION: u16 = 0x090d;
pub const OPCODE_GET_PS_TRAY: u16 = 0x090e;
pub const OPCODE_GET_VRM_STATUS: u16 = 0x090f;

// Correctable/machine-check device-log (CDL) retrieval.
// 0xB05 -> pmus_cdl -> pmus_find_next_logout (MBM 0x00128620): cursor-based
// enumeration of the frames the PMUS holds. 0xB06 -> pmus_clear_cdl drains them.
// In practice this returns only the CMM-synthesized environmental frames
// (HALT_CODE 0x1002), never the real machine-check logout frames; see below.
pub const OPCODE_GET_NEXT_LOGOUT: u16 = 0x0b05;
pub const OPCODE_CLEAR_CDL: u16 = 0x0b06;

// EV7-targeted SM ops handled by the CMM dispatcher smlan_ev7 (CMM 0x03fa8572),
// reached by forwarding an SM packet whose dst_ip is an EV7 (PMUS routes it to
// the owning CMM, which dispatches on the opcode at packet+0x40).
//
// 0x416 -> srom_logout_rsp (CMM 0x03fbd502): injects a sysevent that the EV7
// PALcode delivers to the OS as a 0x680 (SCB_Q_SYSEVENT) machine check. The CMM
// reads the target EV7 IP from the SM packet dst_ip (handler body +0x04) and
// copies 24 bytes of env-subpacket payload (handler body +0x10 == SM payload[0])
// into the per-CPU mailbox, then srom_poll raises the interrupt on the EV7.
//
// This is a non-maskable machine check: the only signal that reaches an EV7
// wedged at IPL 7 (irqs off). The Linux handler marvel_machine_check() routes
// 0x680 -> marvel_process_680_frame and always prints
//   *System Event (Vector 0x680) reported on CPU N
// (err_marvel.c) even when the env subpacket is unrecognized, so a successful
// injection is observable on netconsole regardless of payload fidelity.
pub const OPCODE_INJECT_SYSEVENT: u16 = 0x0416;
pub const OPCODE_OCLA_DUMP: u16 = 0x0509;
pub const OPCODE_SCAN_DUMP: u16 = 0x050a;

// Partition (hard-partition / "HP") hardware actions, handled by the MBM
// dispatcher pco_hwAction_pkt (MBM 0x0014cee0), which self-routes the opcode at
// SM packet +0x0c. Request body: +0x10 = HP id (byte); for RESET, +0x12 = diag
// flag (0 = run diagnostics, 1 = skip). Response result lands in the SmPacket
// `result` field (body +0x0e). Handlers: pco_Reset/PowerOn/PowerOff/Halt/Test/
// Abort_Partition_pkt.
//
// These are destructive: RESET pulses EV7 reset, POWER_OFF drops partition
// power. RESET is the useful remote-recovery lever for a wedged box that the CMM
// HALT watchdog hasn't reset on its own.
pub const OPCODE_PART_RESET: u16 = 0x0407;
pub const OPCODE_PART_POWER_ON: u16 = 0x0408; // gated on the cabinet OCP switch being on
pub const OPCODE_PART_POWER_OFF: u16 = 0x0409;
pub const OPCODE_PART_HALT: u16 = 0x040a;
pub const OPCODE_PART_TEST: u16 = 0x0410;
pub const OPCODE_PART_ABORT: u16 = 0x0420;

// Node types returned by GET_SYSTEM_TOPOLOGY
pub const NODE_TYPE_CMM: u8 = 0x01;
pub const NODE_TYPE_EV7: u8 = 0x02;
pub const NODE_TYPE_PBM: u8 = 0x04;
pub const NODE_TYPE_MBM: u8 = 0x05;

pub fn fmt_ip(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    )
}

pub fn parse_ipv4(s: &str) -> Result<u32, Box<dyn std::error::Error>> {
    Ok(u32::from(s.parse::<std::net::Ipv4Addr>()?))
}

pub struct SmSocket {
    pub socket: UdpSocket,
    pub src_ip: u32,
    pub dst_ip: u32,
}

impl SmSocket {
    pub fn connect(target_ip: &str, timeout: Duration) -> Result<Self, Box<dyn std::error::Error>> {
        // Bind to SM_PORT so the MBM's response (always sent to port 711) reaches us.
        let socket = UdpSocket::bind(format!("0.0.0.0:{SM_PORT}"))?;
        socket.connect(format!("{target_ip}:{SM_PORT}"))?;
        socket.set_read_timeout(Some(timeout))?;

        let local_addr = socket.local_addr()?;
        let src_ip = match local_addr.ip() {
            IpAddr::V4(v4) => u32::from(v4),
            IpAddr::V6(_) => return Err("IPv6 not supported".into()),
        };
        let dst_ip = parse_ipv4(target_ip)?;

        Ok(Self {
            socket,
            src_ip,
            dst_ip,
        })
    }

    pub fn send_request(
        &self,
        opcode: u16,
        payload: &[u8],
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.send_request_to(opcode, self.dst_ip, payload)
    }

    /// Send to PMUS socket but with a different dst_ip in the SM header,
    /// so PMUS forwards to the intended target (e.g. CMM).
    pub fn send_request_to(
        &self,
        opcode: u16,
        pkt_dst_ip: u32,
        payload: &[u8],
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut body = payload.to_vec();
        if body.len() < MIN_BODY {
            body.resize(MIN_BODY, 0);
        }
        let pkt = SmPacket::request(self.src_ip, pkt_dst_ip, opcode, &body);
        self.socket.send(&pkt.to_bytes())?;
        Ok(())
    }

    pub fn recv(&self) -> Result<SmPacket, Box<dyn std::error::Error>> {
        let mut buf = [0u8; 12000];
        let n = self.socket.recv(&mut buf)?;
        SmPacket::parse(&buf[..n]).ok_or_else(|| "response parse failed".into())
    }

    /// Send a request to the socket's own destination and return its reply.
    pub fn request(
        &self,
        opcode: u16,
        payload: &[u8],
    ) -> Result<SmPacket, Box<dyn std::error::Error>> {
        self.request_to(opcode, self.dst_ip, payload)
    }

    /// Send a request with `pkt_dst_ip` in the header and return its reply.
    /// Replies can arrive seconds late, and a late reply lands in whichever
    /// process holds port 711 next, so replies to other opcodes are skipped.
    pub fn request_to(
        &self,
        opcode: u16,
        pkt_dst_ip: u32,
        payload: &[u8],
    ) -> Result<SmPacket, Box<dyn std::error::Error>> {
        self.send_request_to(opcode, pkt_dst_ip, payload)?;
        loop {
            let resp = self.recv()?;
            if resp.opcode & 0x7fff == opcode {
                return Ok(resp);
            }
        }
    }
}

/// True when `e` is a socket read timeout: no reply arrived in time.
pub fn is_timeout(e: &(dyn std::error::Error + 'static)) -> bool {
    e.downcast_ref::<std::io::Error>().is_some_and(|e| {
        matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        )
    })
}

#[derive(Debug)]
pub struct SmPacket {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub identifier: u32,
    pub opcode: u16,
    pub result: u16,
    pub payload: Vec<u8>,
}

impl SmPacket {
    pub fn request(src_ip: u32, dst_ip: u32, opcode: u16, payload: &[u8]) -> Self {
        Self {
            src_ip,
            dst_ip,
            identifier: SM_MAGIC,
            opcode,
            result: 0,
            payload: payload.to_vec(),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(16 + self.payload.len());
        // IPs: network byte order (big-endian), used by socket layer
        buf.extend_from_slice(&self.src_ip.to_be_bytes());
        buf.extend_from_slice(&self.dst_ip.to_be_bytes());
        // Application fields: host byte order (little-endian on x86 vxWorks)
        buf.extend_from_slice(&self.identifier.to_le_bytes());
        buf.extend_from_slice(&self.opcode.to_le_bytes());
        buf.extend_from_slice(&self.result.to_le_bytes());
        buf.extend_from_slice(&self.payload);
        buf
    }

    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 16 {
            return None;
        }
        Some(Self {
            src_ip: rd_ip(buf, 0),
            dst_ip: rd_ip(buf, 4),
            identifier: rd_u32(buf, 8),
            opcode: rd_u16(buf, 12),
            result: rd_u16(buf, 14),
            payload: buf[16..].to_vec(),
        })
    }
}

// Each topology entry is 32 bytes per the SM protocol docs.
// Field layout TBD from live responses; display raw for now.
#[derive(Debug)]
pub struct TopologyNode {
    pub ip: u32,
    pub node_type: u8,
    pub raw: [u8; 32],
}

impl TopologyNode {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 32 {
            return None;
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&data[..32]);
        // IP and type offsets are guesses pending live data; adjust after first run
        let ip = rd_ip(&raw, 0);
        let node_type = raw[4];
        Some(Self { ip, node_type, raw })
    }

    pub fn type_name(&self) -> &'static str {
        match self.node_type {
            NODE_TYPE_CMM => "CMM",
            NODE_TYPE_EV7 => "EV7",
            NODE_TYPE_PBM => "PBM",
            NODE_TYPE_MBM => "MBM",
            _ => "???",
        }
    }
}

pub fn get_topology(mbm_ip: &str) -> Result<Vec<TopologyNode>, Box<dyn std::error::Error>> {
    let sm = SmSocket::connect(mbm_ip, Duration::from_secs(5))?;
    let mut nodes = Vec::new();

    // GET_SYSTEM_TOPOLOGY: 20-byte request (16-byte header + 4 bytes padding)
    sm.send_request(OPCODE_GET_SYSTEM_TOPOLOGY, &[0u8; 4])?;

    loop {
        let resp = sm.recv()?;
        match resp.opcode {
            OPCODE_END_OF_LIST => break,
            OPCODE_DISCOVERY_CHANGE => {
                // Topology changed mid-enumeration; restart
                nodes.clear();
                sm.send_request(OPCODE_GET_SYSTEM_TOPOLOGY, &[0u8; 4])?;
                continue;
            }
            _ => {}
        }
        if resp.result != 0 {
            eprintln!("topology entry error: 0x{:04x}", resp.result);
            continue;
        }
        // Response payload contains one node entry (16 bytes payload = 32 bytes total - 16 header)
        if let Some(node) = TopologyNode::parse(&resp.payload) {
            nodes.push(node);
        }
    }

    Ok(nodes)
}

// ---------------------------------------------------------------------------
// EV7 machine-check logout-frame retrieval (opcode 0xB05).
//
// LIMITATION: 0xB05 is blind to real machine checks. Every frame it has ever
// returned is the synthetic environmental frame that CMM env_gen_680 builds
// (HALT_CODE 0x1002, see HALT_CODE_SYS_EVENT). The real machine-check logout
// frames (HALT_CODE 0x1000/0x1001, with EXC_ADDR) are kept in the MBM flash log
// and are read on the MBM VxWorks shell (TCP port 322, at 10.253.0.1 from the
// management LAN or 10.0.0.1 from the MBM's subnet) with err_find_next_logout
// and cli_plogout, called by name with comma-separated arguments.
//
// Wire flow (MBM-side, from decompilation):
//   0xB05 -> pmus_cdl (0x00128580) -> pmus_find_next_logout (0x00128620)
//   -> pmus_forward(pkt, 0x1c, ..) fetches one stored frame from the holding
//   node and returns it in the response payload.
//
// The request carries a cursor in the leading payload words; each response
// yields one frame plus the advanced cursor; the firmware signals exhaustion
// by returning 0xffffffff and zeroing the response data_type word.
//
// NOTE: the exact byte offsets of cursor / data_type / frame-start within the
// 0xB05 *response payload* are inferred from the documented CMM frame layout
// and MUST be confirmed against a live MBM (see plan "wire-format
// confirmation"). To stay robust until then, LogoutFrame::parse locates the
// frame by scanning for the type==0xE / version==1 marker, and we always keep
// the raw response bytes regardless of decode success.
// ---------------------------------------------------------------------------

// HALT_CODE values (logout frame +0x50), from the V7.3-11 UNIX (OSF) PALcode
// machine-check handler (PAL image file offset 0x17ec0):
//
//     halt_code = (t8 < 0) ? 0x1001 : 0x1000;   // blt = bit 63
//
// In the UNIX PAL, t8 (r22) holds p_misc while PALcode runs (OSF_P_MISC_DEFS in
// ev6_osf_pal_defs.mar): bit 63 PHYS (console 1-1 mapping), bit 62 SWITCH, the
// machine-check code from bit 40, MCES in bits 16..23 and PS in the low bits.
// Console init sets PHYS and the PAL clears it just before handing off to the
// OS. So 0x1001 means the machine check hit while the SRM console was running
// in PHYS mode and 0x1000 means the OS was running. It is not a severity, and it
// does not come from the machine-check summary. Cross-checked on 48 unique
// frames: every 0x1001 had an SRM EXC_ADDR and every 0x1000 a Linux one. This
// field is NOT the architected mchk code (those are 16-bit, 0x0080..0x0206,
// MCHK_K_* in OSF PALcode).
pub const HALT_CODE_MCHK: u64 = 0x1000; // machine check while the OS was running
pub const HALT_CODE_MCHK_CONSOLE: u64 = 0x1001; // machine check in console PHYS mode (p_misc bit 63)
pub const HALT_CODE_SYS_EVENT: u64 = 0x1002; // synthetic CMM environmental system-event frame
//
// There is NO 0x1002 "double error abort" halt code. In the UNIX PALcode (file
// offset 0x10000 of the inflated SRM V7.3-11 image; MCHK vector 0x10500
// branches to the handler at 0x17cc0), a double machine check never reaches
// the logout builder: 0x17ce0/0x17ce4 test p_misc<16>, the machine check in
// progress flag, and branch to 0x19e4c, which saves state (bsr 0x1b5f0),
// records reason-for-halt 6 (double error) and halts through 0x14cc0 with no
// logout frame written. A machine check taken in PAL mode (0x17ce8) is
// different: 0x19e5c stores reason-for-halt 7 in the impure area at
// 0xc0(r21), builds a logout frame, copies that slot into the frame's
// HALT_CODE (0x19f78/0x19f7c, the same +0x50 store the normal path uses), and
// then halts through 0x14cc0 (0x1a240). So such a frame would carry
// HALT_CODE 7, not 0x100x. Static reading only; no such frame has been seen
// in this machine's log.
//
// 0x1002 frames are not stale RAM either (an earlier note here said so): they are
// synthetic frames manufactured by the *CMM*, not by PALcode at all. CMM
// `env_gen_680` (0x03fad955, reached from `env_poll` / `env_check_voltages`)
// builds an EV7-format frame for every environmental system event (the same
// events that print "*System Event (Vector 0x680) reported on CPU n" on the
// console) and hardcodes 0x1002 in the HALT_CODE slot:
//
//     0x03fadc1e:  c7 45 d8 02 10 00 00   mov dword [ebp-0x28], 0x1002
//
// The copied block starts at ebp-0x78, so that store lands at frame +0x50. The
// rest of the frame is constant in the same function and matches what we observe
// on megalith exactly: type 0xe @+0x1a, version 1 @+0x1c, WHAMI from a CMM global,
// subpacket count 1 @+0x24, EXC_ADDR 0 @+0x40, TIMESTAMP from a CMM global @+0x48.
// The single subpacket is the event record (module type / unit id / condition).
//
// So a 0x1002 frame means "environmental event was logged", NOT "the CPU machine
// checked" and NOT "the CPU halted". On a box with a power supply unplugged these
// are generated every ~30 min. Trust the HWRPB reason-for-halt for fatal
// classification.

pub const LOGOUT_FRAME_TYPE_EV7: u16 = 0x000e;

/// Opaque cursor echoed back to the firmware to advance enumeration.
/// The firmware reads/writes the leading payload bytes (addr/seq/hp); we round-
/// trip them verbatim rather than interpreting each field.
#[derive(Clone, Debug, Default)]
pub struct LogoutCursor {
    pub bytes: [u8; 12],
}

impl LogoutCursor {
    fn payload(&self) -> [u8; 12] {
        self.bytes
    }
}

/// One decoded subpacket header (types 4=processor, 5=ZBox, 6=RBox, 7=IO7).
/// Layout per cli_plogout (MBM 0x00174b90): length:u16 @+0, kind:u16 @+4,
/// revision:u16 @+6; the firmware advances by `length` and stops when kind==0.
#[derive(Debug)]
pub struct Subpacket {
    pub length: u16,
    pub kind: u16,
    pub revision: u16,
    pub offset: usize, // offset of this subpacket within the frame
}

/// A decoded EV7 machine-check logout frame plus its raw bytes.
///
/// Header offsets are confirmed against cli_plogout (MBM 0x00174b90), which
/// reads type@+0x1a, ver@+0x1c, WHAMI@+0x28, RBOX_WHOAMI@+0x30, RBOX_INT@+0x38,
/// EXC_ADDR@+0x40, TIMESTAMP@+0x48, HALT_CODE@+0x50, count@+0x24, and walks the
/// subpacket list at frame + *(frame+0x10). The firmware does NOT read +0x00 or
/// +0x04; those belong to an outer error-log wrapper, so they are not exposed.
#[derive(Debug)]
pub struct LogoutFrame {
    pub raw: Vec<u8>,              // full response payload, never discarded
    pub frame_off: usize,          // located start of the frame within `raw`
    pub subpkt_off: u32,           // frame +0x10 (subpacket-list offset, frame-relative)
    pub frame_type: u16,           // frame +0x1a (0x000e for EV7)
    pub version: u16,              // frame +0x1c
    pub subpkt_count: u32,         // frame +0x24 (advisory; degenerate/stale frames leave it stale)
    pub whami: u64,                // frame +0x28
    pub rbox_whoami: u64,          // frame +0x30
    pub rbox_int: u64,             // frame +0x38
    pub exc_addr: u64,             // frame +0x40 (kernel PC at halt)
    pub timestamp: u64,            // frame +0x48
    pub halt_code: u64,            // frame +0x50
    pub subpkt_off_in_range: bool, // false => degenerate frame (e.g. double-error)
    pub subpackets: Vec<Subpacket>,
}

// Field readers for packets and reply payloads. Multi-byte fields are little
// endian except IPv4 addresses. They panic past the end of `b`, so check the
// length first.
pub(crate) fn field<const N: usize>(b: &[u8], off: usize) -> [u8; N] {
    *b[off..]
        .first_chunk()
        .expect("field past the end of the buffer")
}
pub fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(field(b, off))
}
pub fn rd_i16(b: &[u8], off: usize) -> i16 {
    i16::from_le_bytes(field(b, off))
}
pub fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(field(b, off))
}
pub fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(field(b, off))
}
pub fn rd_ip(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(field(b, off))
}

impl LogoutFrame {
    /// Robustly locate the frame within a response payload by scanning for the
    /// type==0xE (frame +0x1a) / version==1 (frame +0x1c) marker, then decode
    /// the documented header. Returns None if no frame marker is present.
    pub fn parse(payload: &[u8]) -> Option<Self> {
        // A frame needs at least up to HALT_CODE (+0x50 .. +0x58).
        const MIN: usize = 0x58;
        // Candidate frame start `f` satisfies: type@f+0x1a == 0x000e, ver@f+0x1c == 1.
        let mut frame_off = None;
        if payload.len() >= MIN {
            for f in 0..=payload.len() - MIN {
                if rd_u16(payload, f + 0x1a) == LOGOUT_FRAME_TYPE_EV7
                    && rd_u16(payload, f + 0x1c) == 1
                {
                    frame_off = Some(f);
                    break;
                }
            }
        }
        let f = frame_off?;
        let b = payload;

        let subpkt_count = rd_u32(b, f + 0x24);
        let subpkt_off = rd_u32(b, f + 0x10);

        // Walk the subpacket list exactly as cli_plogout does: start at
        // frame + *(frame+0x10); each entry is length:u16 @+0, kind:u16 @+4,
        // rev:u16 @+6; advance by `length`; stop when kind==0 or count reached.
        // A degenerate or stale frame can leave the list offset out of range, so
        // first check it lands inside the payload.
        let list_start = f.checked_add(subpkt_off as usize);
        let subpkt_off_in_range = list_start.map(|p| p + 8 <= b.len()).unwrap_or(false);

        let mut subpackets = Vec::new();
        if subpkt_off_in_range {
            let mut p = list_start.unwrap();
            for _ in 0..subpkt_count {
                if p + 8 > b.len() {
                    break;
                }
                let length = rd_u16(b, p);
                let kind = rd_u16(b, p + 4);
                let revision = rd_u16(b, p + 6);
                if kind == 0 {
                    break; // firmware terminator
                }
                subpackets.push(Subpacket {
                    length,
                    kind,
                    revision,
                    offset: p - f,
                });
                if length == 0 {
                    break; // avoid infinite loop on a bad length
                }
                p += length as usize;
            }
        }

        Some(Self {
            raw: payload.to_vec(),
            frame_off: f,
            subpkt_off,
            frame_type: rd_u16(b, f + 0x1a),
            version: rd_u16(b, f + 0x1c),
            subpkt_count,
            whami: rd_u64(b, f + 0x28),
            rbox_whoami: rd_u64(b, f + 0x30),
            rbox_int: rd_u64(b, f + 0x38),
            exc_addr: rd_u64(b, f + 0x40),
            timestamp: rd_u64(b, f + 0x48),
            halt_code: rd_u64(b, f + 0x50),
            subpkt_off_in_range,
            subpackets,
        })
    }

    pub fn halt_code_name(&self) -> &'static str {
        match self.halt_code {
            HALT_CODE_MCHK => "machine check (OS running)",
            HALT_CODE_MCHK_CONSOLE => "machine check (console PHYS mode)",
            HALT_CODE_SYS_EVENT => "environmental system event (synthetic, CMM env_gen_680)",
            _ => "other/synthetic (not written by this PALcode)",
        }
    }
}

// ---------------------------------------------------------------------------
// Per-CPU PAL console-save / impure area (CNS).
//
// On a FATAL machine check (double error, or mchk-in-PAL) the PALcode does NOT
// build a 0xB05 logout frame. Instead the handler records an architected
// reason-for-halt and saves processor state into the per-CPU PAL impure area in
// memory (state-save at inflated 0x5c80 / 0xe180), then halts. So when the
// logout-frame path comes up empty, the halt evidence lives here.
//
// `r21` holds the impure base throughout PAL execution. It is a kseg pointer set
// ONCE at PAL init (inflated 0xe780) from the per-CPU base IPR 0x1010:
//     r21 = align(IPR_0x1010) + 0x8000 + cpu_offset      (0x8000 = kseg bias)
// The layout below is the CNS structure from the OSF PALcode (impure.h); the
// GPR-restore block at inflated 0x6400 confirms R20..R23 at 0xb0/0xb8/0xc0/0xc8.
//
// This decodes a captured CNS image (sliced from a memory or scan image) so the
// halt state is recoverable with no logout frame. The exact source of the bytes
// (scan-dump latch decode, OCLA, or a future memory-read opcode) is out of scope
// here; given the bytes, CnsArea::parse pulls the documented fields.
// ---------------------------------------------------------------------------

pub const CNS_FLAG: usize = 0x0; // dump flag
pub const CNS_HALT: usize = 0x8; // halt code
pub const CNS_GPR_BASE: usize = 0x10; // R0..R31, 8 bytes each (R31 @ 0x108)
pub const CNS_IMPURE: usize = 0x218; // paltemps base
pub const CNS_WHAMI: usize = 0x220;
pub const CNS_HALT_CODE: usize = 0x248;
pub const CNS_SIZE: usize = 0x3c0; // per-CPU stride

/// Decoded per-CPU CNS (console-save / PAL impure) area.
#[derive(Debug, Clone)]
pub struct CnsArea {
    pub flag: u64,      // +0x0   dump flag
    pub halt: u64,      // +0x8   halt code
    pub gpr: [u64; 32], // +0x10  R0..R31 (R21=impure base, R22=p_misc in PAL)
    pub impure: u64,    // +0x218 paltemps base
    pub whami: u64,     // +0x220 WHAMI
    pub halt_code: u64, // +0x248 halt code (secondary field)
}

impl CnsArea {
    /// Decode one CNS area from `b` starting at `off` (needs `CNS_SIZE` bytes).
    pub fn parse(b: &[u8], off: usize) -> Option<Self> {
        if off.checked_add(CNS_SIZE)? > b.len() {
            return None;
        }
        let q = |o: usize| rd_u64(b, off + o);
        let mut gpr = [0u64; 32];
        for (i, g) in gpr.iter_mut().enumerate() {
            *g = rd_u64(b, off + CNS_GPR_BASE + i * 8);
        }
        Some(Self {
            flag: q(CNS_FLAG),
            halt: q(CNS_HALT),
            gpr,
            impure: q(CNS_IMPURE),
            whami: q(CNS_WHAMI),
            halt_code: q(CNS_HALT_CODE),
        })
    }

    /// Byte offset of CPU `n`'s CNS area within a multi-CPU image (stride `CNS_SIZE`).
    pub fn cpu_offset(n: usize) -> usize {
        n * CNS_SIZE
    }

    /// Architected reason-for-halt name. Codes 6 (double error) and 7
    /// (machine-check in PAL) are confirmed from this firmware's fatal mchk path
    /// (inflated 0xcacc / 0xcadc); others follow the SRM console convention.
    pub fn halt_reason_name(code: u64) -> &'static str {
        match code {
            0 => "reset / powerup",
            1 => "halt instruction (CALL_PAL HALT)",
            2 => "console / ^P halt",
            3 => "OS-requested crash",
            5 => "kernel-mode halt",
            6 => "double error (machine check during machine check)",
            7 => "machine check in PAL mode",
            _ => "unknown",
        }
    }

    /// Saved r22. In the UNIX PAL, r22 (t8) holds p_misc while PALcode runs, and
    /// its bit 63 (PHYS, console 1-1 mapping) selects the logout halt_code: set
    /// => 0x1001 (console), clear => 0x1000 (OS). Meaningful only if the save
    /// captured r22 in PAL mode. See [`HALT_CODE_MCHK`].
    pub fn p_misc(&self) -> u64 {
        self.gpr[22]
    }
}

// ---------------------------------------------------------------------------
// EV7 SROM-mailbox reads and writes.
//
// SM opcodes 0x0E05 (read) and 0x0E06 (write) are routed by the CMM's smlan_rx
// (CMM 0x03fa77a2) according to the header destination. A destination that is
// an EV7 IP (10.0.1.1 for CPU 0, 10.0.1.2 for CPU 1; see `ev7_ip`) goes to
// smlan_ev7_dispatch (CMM 0x03fa8364) and then srom_send_cpu_direct
// (CMM 0x03fb9199), which drops the request in the per-CPU SROM mailbox and
// waits for the EV7 to service it. Any other destination reaches smlan_memread,
// which reads the CMM's own memory. 0x050e is the internal mailbox command the
// CMM sends to the CPU, not a host opcode: smlan_rx has no 0x050e case.
//
// IMPORTANT: the EV7 services the mailbox only after a pulsed reset
// (cli_dumpEv7 with scan_flag=0 from the MBM VxWorks shell). A CPU running the
// SRM console or Linux, or one in SROM after a partition reset, never answers
// and the reply is status 0x0004. A malformed request leaves the mailbox dead
// until the next pulsed reset. For a wedged CPU, the port-driven scan dump
// (ScanDump below) is the only option.
//
// The stock MBM pmuscmdtbl forwards neither opcode; mbm-decompiler patch 0005
// adds both. Verified on hardware by reading, clearing and restoring bit 63 of
// OCLA0_CTL.
/// SM opcode 0x0503, "EV7 HALT ON/OFF", puts an EV7 in scan mode.
/// Handler `smlan_handler_ev7_scan_mode` (CMM 0x03fb518e) -> `set_cpu_scan_enable`
/// (CMM 0x03fb3e85): enable sets bit 0x8 of port 0x508 (cpu0)/0x50a (cpu1), the
/// scan clock, so a subsequent 0x050a scandump can shift latch state out of a
/// wedged/halted CPU. Body: cpu @ body+0x10 (=payload[0]), mode @ body+0x14
/// (=payload[4]; 1=enable/halt-scan, 0=disable+un-halt). This is the ONLY way to
/// scan-enable an EV7 over the network; the CMM `halt` CLI is on the physical
/// CMM> console, unreachable via SM/PPP.
pub const OPCODE_EV7_SCAN_MODE: u16 = 0x0503;

/// Build the SM payload for opcode 0x0503 (scan mode). `enable` true = halt-scan.
pub fn ev7_scan_mode_payload(cpu: u8, enable: bool) -> Vec<u8> {
    let mut p = vec![0u8; 8];
    p[0] = cpu;
    p[4] = if enable { 1 } else { 0 };
    p
}

/// SM opcode 0x0E05: read EV7 space through the SROM mailbox when addressed to
/// an EV7 IP, or the CMM's own memory when addressed to the CMM.
pub const OPCODE_EV7_READ: u16 = 0x0e05;
/// SM opcode 0x0E06: write EV7 space through the SROM mailbox (EV7 IP only).
pub const OPCODE_EV7_WRITE: u16 = 0x0e06;

/// Space numbers, as the CMM's own smlan_ev7_read callers use them.
pub const EV7_SPACE_IPR: u8 = 3; // internal processor registers (I_CTL at 0x11)
pub const EV7_SPACE_CSR: u8 = 4; // Cbox and OCLA CSRs (OCLA0_CTL at 0x26020)
pub const EV7_SPACE_MEM: u8 = 5; // main memory
pub const EV7_SPACE_RAMBUS: u8 = 6; // Rambus

/// Per-request transfer cap the firmware enforces (elem_size * count <= 0x400).
pub const EV7_READ_MAX_BYTES: usize = 0x400;
/// Most elements the CMM returns in one reply.
pub const EV7_READ_MAX_COUNT: usize = 63;

/// Build the SM payload for an EV7 mailbox read (opcode 0x0E05).
/// Layout (payload[0] == firmware body+0x10): space@0, addr_lo@4, addr_hi@8,
/// elem_size@0xc, count@0x10. `space` is one of `EV7_SPACE_*`. The reply
/// payload carries the data from offset 0.
pub fn ev7_read_payload(space: u8, addr: u64, elem_size: u8, count: u32) -> Vec<u8> {
    let mut p = vec![0u8; 0x14];
    p[0] = space;
    p[4..8].copy_from_slice(&((addr & 0xffff_ffff) as u32).to_le_bytes());
    p[8..12].copy_from_slice(&((addr >> 32) as u32).to_le_bytes());
    p[0xc] = elem_size;
    p[0x10..0x14].copy_from_slice(&count.to_le_bytes());
    p
}

// ---------------------------------------------------------------------------
// JTAG scan-dump (.sd) file parsing.
//
// `scandump` (SM opcode 0x050a) makes the CMM shift the EV7 scan chain out and
// TFTP it as "<name>NNN.sd". The dump is port-driven (CMM 0x03fb3efd
// cpu_scan_dump_block), independent of EV7 execution, so it captures a HALTED /
// wedged CPU. File format (verified): ASCII text, one line per block:
//     "R: NN xx xx xx ... xx\r\n"
// where NN is the block index and each "xx" is one of 4096 hex octets (= 32768
// scan-chain bits, packed LSB-first within each byte: bit i of octet k is
// scan-bit k*8+i). Default 4 blocks. The firmware assigns NO meaning to the
// latches; recovering r0..r31 / IPRs needs an external EV7 scan-ring map or
// empirical correlation (write known GPRs via examine, dump, diff bit positions:
// see `ScanDump::diff`).
// ---------------------------------------------------------------------------

pub const SCAN_BLOCK_BYTES: usize = 4096;

#[derive(Debug, Clone)]
pub struct ScanBlock {
    pub index: u8,
    pub data: Vec<u8>, // latch octets, LSB-first within each byte
}

impl ScanBlock {
    /// Value of scan-chain bit `bit` (0-based, LSB-first packing).
    pub fn bit(&self, bit: usize) -> Option<bool> {
        let byte = self.data.get(bit / 8)?;
        Some((byte >> (bit % 8)) & 1 != 0)
    }

    pub fn bit_count(&self) -> usize {
        self.data.len() * 8
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScanDump {
    pub blocks: Vec<ScanBlock>,
}

impl ScanDump {
    /// Parse a `.sd` text dump. Tolerant of CRLF/LF and extra whitespace; lines
    /// that do not start with "R:" are ignored.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut blocks = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            let rest = match line.strip_prefix("R:") {
                Some(r) => r.trim_start(),
                None => continue,
            };
            let mut toks = rest.split_whitespace();
            let index = match toks.next() {
                Some(t) => {
                    u8::from_str_radix(t, 16).map_err(|_| format!("bad block index {t:?}"))?
                }
                None => continue,
            };
            let mut data = Vec::with_capacity(SCAN_BLOCK_BYTES);
            for t in toks {
                data.push(u8::from_str_radix(t, 16).map_err(|_| format!("bad octet {t:?}"))?);
            }
            blocks.push(ScanBlock { index, data });
        }
        if blocks.is_empty() {
            return Err("no 'R:' scan blocks found".into());
        }
        Ok(Self { blocks })
    }

    pub fn total_bits(&self) -> usize {
        self.blocks.iter().map(|b| b.bit_count()).sum()
    }

    /// Bit positions that differ between two dumps, as (block_index, bit_offset).
    /// Used for empirical scan-ring correlation: dump with a known register set
    /// to value A, again with value B, and diff to locate that register's bits.
    pub fn diff(&self, other: &ScanDump) -> Vec<(u8, usize)> {
        let mut out = Vec::new();
        for (a, b) in self.blocks.iter().zip(other.blocks.iter()) {
            let n = a.data.len().min(b.data.len());
            for byte in 0..n {
                let x = a.data[byte] ^ b.data[byte];
                if x != 0 {
                    for bit in 0..8 {
                        if (x >> bit) & 1 != 0 {
                            out.push((a.index, byte * 8 + bit));
                        }
                    }
                }
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Scan-ring map: external bit->register definition built by correlation (dump
// with a register at value A, again at value B, and diff; see ScanDump::diff).
// Maps each bit of a named register to a scan-chain position so a hung CPU's .sd
// can be decoded. No complete map exists yet.
// ---------------------------------------------------------------------------

/// One mapped bit: register `label` bit `reg_bit` lives at scan (block, bit).
#[derive(Debug, Clone)]
pub struct ScanRingEntry {
    pub label: String,
    pub reg_bit: u32,
    pub block: u8,
    pub bit: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ScanRingMap {
    pub entries: Vec<ScanRingEntry>,
}

impl ScanRingMap {
    /// Parse a TSV map: `label<TAB>reg_bit<TAB>block(hex)<TAB>bit`. Blank lines
    /// and `#` comments are ignored.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut entries = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() != 4 {
                return Err(format!("line {}: expected 4 tab-separated fields", n + 1));
            }
            let reg_bit = f[1]
                .parse::<u32>()
                .map_err(|_| format!("line {}: bad reg_bit", n + 1))?;
            let block = u8::from_str_radix(f[2].trim_start_matches("0x"), 16)
                .map_err(|_| format!("line {}: bad block", n + 1))?;
            let bit = f[3]
                .parse::<usize>()
                .map_err(|_| format!("line {}: bad bit", n + 1))?;
            entries.push(ScanRingEntry {
                label: f[0].to_string(),
                reg_bit,
                block,
                bit,
            });
        }
        if entries.is_empty() {
            return Err("no map entries".into());
        }
        Ok(Self { entries })
    }

    /// Distinct register labels in file order.
    pub fn labels(&self) -> Vec<String> {
        let mut seen = Vec::new();
        for e in &self.entries {
            if !seen.contains(&e.label) {
                seen.push(e.label.clone());
            }
        }
        seen
    }

    /// Reconstruct `label`'s value from a scan dump by OR-ing each mapped bit
    /// into its `reg_bit` position. Returns None if the map references a block
    /// not present in the dump.
    pub fn decode(&self, dump: &ScanDump, label: &str) -> Option<u64> {
        let mut val: u64 = 0;
        for e in self.entries.iter().filter(|e| e.label == label) {
            let blk = dump.blocks.iter().find(|b| b.index == e.block)?;
            if blk.bit(e.bit)? {
                val |= 1u64 << e.reg_bit;
            }
        }
        Some(val)
    }
}

/// Outcome of a single 0xB05 request.
pub enum LogoutResult {
    /// A frame (decoded if possible) plus the cursor to use for the next call.
    Frame {
        raw: Vec<u8>,
        decoded: Option<LogoutFrame>,
        next: LogoutCursor,
    },
    /// Firmware reported no more frames (exhaustion sentinel).
    Done,
}

/// Issue one 0xB05 request with the given cursor and classify the response.
///
/// Exhaustion is detected by the firmware's 0xffffffff sentinel surfacing in
/// the response `result` field, or by a response that carries no frame marker.
/// (Confirm the precise sentinel position on live hardware.)
pub fn get_next_logout(
    sm: &SmSocket,
    cursor: &LogoutCursor,
) -> Result<LogoutResult, Box<dyn std::error::Error>> {
    let resp = sm.request(OPCODE_GET_NEXT_LOGOUT, &cursor.payload())?;

    // Firmware returns 0xffffffff (-> low 16 bits 0xffff in the result field)
    // when no further logout is available.
    if resp.result == 0xffff {
        return Ok(LogoutResult::Done);
    }

    let decoded = LogoutFrame::parse(&resp.payload);
    if decoded.is_none() {
        // No frame marker -> treat as end of enumeration.
        return Ok(LogoutResult::Done);
    }

    // Advance the cursor: echo the leading response bytes back to the firmware.
    let mut next = LogoutCursor::default();
    let n = resp.payload.len().min(12);
    next.bytes[..n].copy_from_slice(&resp.payload[..n]);

    Ok(LogoutResult::Frame {
        raw: resp.payload,
        decoded,
        next,
    })
}

/// Acknowledge / clear the stored CDL log (opcode 0xB06). Call only after a
/// successful, confirmed drain.
pub fn clear_cdl(sm: &SmSocket) -> Result<(), Box<dyn std::error::Error>> {
    sm.request(OPCODE_CLEAR_CDL, &[0u8; 12])?; // best-effort ack
    Ok(())
}

// ---------------------------------------------------------------------------
// 0x680 system-event injection (opcode 0x416).
// ---------------------------------------------------------------------------

/// Fields of the 24-byte env-subpacket payload the CMM copies to the EV7
/// mailbox. Mirrors `struct ev7_pal_environmental_subpacket` (Linux
/// arch/alpha/include/asm/err_ev7.h): cabinet/drawer/module_type/unit_id/
/// condition are what the kernel prints. `module_type`/`condition` are the free
/// bytes we use to tag an injection as a debug "dump request".
///
/// NOTE: the exact PALcode framing of these 24 bytes (whether an el_subpacket
/// header precedes the env body) is unconfirmed on hardware. The fields are
/// placed at the env-struct offsets; the leading-marker test only needs the
/// CMM to raise the 0x680 at all (kernel prints the vector line regardless).
#[derive(Clone, Debug)]
pub struct SysEvent {
    pub cabinet: u16,
    pub drawer: u16,
    pub module_type: u8,
    pub unit_id: u8,
    pub condition: u8,
}

impl Default for SysEvent {
    fn default() -> Self {
        // 0xDB = recognizable "debug" tag in module_type/condition.
        Self {
            cabinet: 0,
            drawer: 0,
            module_type: 0xDB,
            unit_id: 0,
            condition: 0xDB,
        }
    }
}

impl SysEvent {
    /// 24-byte payload, env fields at the ev7_pal_environmental_subpacket
    /// offsets (cabinet@0, drawer@2, reserved1@4..8, module_type@8, unit_id@9,
    /// reserved2@10, condition@11), zero-padded to 24.
    pub fn to_payload(&self) -> [u8; 24] {
        let mut p = [0u8; 24];
        p[0..2].copy_from_slice(&self.cabinet.to_le_bytes());
        p[2..4].copy_from_slice(&self.drawer.to_le_bytes());
        p[8] = self.module_type;
        p[9] = self.unit_id;
        p[11] = self.condition;
        p
    }
}

/// Inject a 0x680 system event onto `ev7_ip` via the CMM (opcode 0x416). Sends
/// to the MBM/PMUS socket but stamps the SM dst_ip with the EV7 so PMUS forwards
/// to the owning CMM. Returns the response packet if the CMM replies (it may
/// not; the inject path is fire-and-forget on some firmware).
pub fn inject_sysevent(
    sm: &SmSocket,
    ev7_ip: u32,
    ev: &SysEvent,
) -> Result<Option<SmPacket>, Box<dyn std::error::Error>> {
    match sm.request_to(OPCODE_INJECT_SYSEVENT, ev7_ip, &ev.to_payload()) {
        Ok(resp) => Ok(Some(resp)),
        // A read timeout is expected if the firmware does not ack.
        Err(e) if is_timeout(&*e) => Ok(None),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// Partition hardware actions (reset / power on / power off / halt).
// ---------------------------------------------------------------------------

/// Issue a partition hardware action to the MBM. `hp` is the hard-partition id
/// (body +0x10); `diag` is the RESET diagnostics flag (body +0x12: false => run
/// diagnostics, true => skip). Returns the response packet; the action result is
/// in `resp.result` (0 = success; e.g. 0x5003 = partition not powered,
/// 0x4017 = OCP switch off, 0x4018 = busy/locked).
pub fn partition_action(
    sm: &SmSocket,
    opcode: u16,
    hp: u8,
    diag_skip: bool,
) -> Result<SmPacket, Box<dyn std::error::Error>> {
    // pco_*_pkt asserts sndsiz >= 0x13, i.e. payload must reach body+0x12.
    let mut payload = [0u8; 16];
    payload[0] = hp; // body +0x10
    if opcode == OPCODE_PART_RESET {
        payload[2] = if diag_skip { 1 } else { 0 }; // body +0x12
    }
    sm.request(opcode, &payload)
}

// ---------------------------------------------------------------------------
// Date/Time group (0x0DXX). Host-facing MBM CLI handlers:
//   0x0D01 GET BASE TIME          cli_getBaseTime     (MBM 0x00170a10)
//   0x0D02 SET BASE TIME          cli_setBaseTime     (MBM 0x00170b10)
//   0x0D03 DISTRIBUTE BASE TIME   (member fan-out; not registered in pmuscmdtbl)
//   0x0D04 SET PARTITION DELTA    (pmus_direct; no MBM console command)
//   0x0D05 GET PARTITION DELTA    cli_getPartDeltaTime(MBM 0x00170c20)
//   0x0D06 GET MICRO UPTIME       cli_getMicroUptime  (MBM 0x00170cf0)
//
// Wire layout per sm-protocol.md / patent US6973517 FIG.109. The base-time
// value is 6 bytes ordered second, minute, hour, day, month, year (same order
// as the 0x0336 TimeSync payload). payload[0] == firmware body +0x10.
// Byte-exact response offsets are documented but UNconfirmed on live hardware,
// so the bin also prints the raw payload for verification.
// ---------------------------------------------------------------------------

pub const OPCODE_GET_BASE_TIME: u16 = 0x0d01;
pub const OPCODE_SET_BASE_TIME: u16 = 0x0d02;
pub const OPCODE_DISTRIBUTE_BASE_TIME: u16 = 0x0d03;
pub const OPCODE_SET_PART_DELTA_TIME: u16 = 0x0d04;
pub const OPCODE_GET_PART_DELTA_TIME: u16 = 0x0d05;
pub const OPCODE_GET_MICRO_UPTIME: u16 = 0x0d06;

/// System base time carried in the 0x0D01/0x0D02 payload body: second, minute,
/// hour, day, month, year (each 1 byte, at body +0x10..+0x16).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BaseTime {
    pub second: u8,
    pub minute: u8,
    pub hour: u8,
    pub day: u8,
    pub month: u8,
    pub year: u8,
}

impl BaseTime {
    /// Decode the 6 date bytes from a response payload (body +0x10 == payload[0]).
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.len() < 6 {
            return None;
        }
        Some(Self {
            second: payload[0],
            minute: payload[1],
            hour: payload[2],
            day: payload[3],
            month: payload[4],
            year: payload[5],
        })
    }

    /// 8-byte SET BASE TIME payload body (6 date bytes + 2 pad) so the request
    /// reaches the documented 24-byte (0x18) size.
    pub fn to_payload(&self) -> [u8; 8] {
        let mut p = [0u8; 8];
        p[0] = self.second;
        p[1] = self.minute;
        p[2] = self.hour;
        p[3] = self.day;
        p[4] = self.month;
        p[5] = self.year;
        p
    }
}

impl std::fmt::Display for BaseTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Year byte is the raw firmware value (base epoch unconfirmed); print as-is.
        write!(
            f,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            2000 + self.year as u32,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second
        )
    }
}

/// GET BASE TIME (0x0D01). Empty request body; response carries the 6 date bytes.
pub fn get_base_time(sm: &SmSocket) -> Result<(BaseTime, SmPacket), Box<dyn std::error::Error>> {
    let resp = sm.request(OPCODE_GET_BASE_TIME, &[])?;
    if resp.result != 0 {
        return Err(format!("GET BASE TIME error: 0x{:04x}", resp.result).into());
    }
    let bt = BaseTime::parse(&resp.payload).ok_or("GET BASE TIME payload too short")?;
    Ok((bt, resp))
}

/// SET BASE TIME (0x0D02). Sends the 6 date bytes; returns the response packet
/// (action result in `resp.result`, 0 = success).
pub fn set_base_time(sm: &SmSocket, bt: &BaseTime) -> Result<SmPacket, Box<dyn std::error::Error>> {
    let resp = sm.request(OPCODE_SET_BASE_TIME, &bt.to_payload())?;
    if resp.result != 0 {
        return Err(format!("SET BASE TIME error: 0x{:04x}", resp.result).into());
    }
    Ok(resp)
}

/// Partition delta time as the MBM stores it: a signed day count plus signed
/// hour, minute and second fields (the console prints `+7725 -01:-49:-19`).
/// The OS-visible partition time is the common base time plus this delta.
///
/// Wire layout in the 0x0D05 response payload (and the tail of the 0x0D04
/// request, which puts it right after hp and sp): second, minute, hour (each
/// i8), one unused byte, then the day count as a little-endian i16.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PartDelta {
    pub days: i16,
    pub hours: i8,
    pub minutes: i8,
    pub seconds: i8,
}

impl PartDelta {
    pub fn parse(p: &[u8]) -> Option<Self> {
        if p.len() < 6 {
            return None;
        }
        Some(Self {
            seconds: p[0] as i8,
            minutes: p[1] as i8,
            hours: p[2] as i8,
            days: rd_i16(p, 4),
        })
    }

    pub fn to_bytes(&self) -> [u8; 6] {
        let d = self.days.to_le_bytes();
        [
            self.seconds as u8,
            self.minutes as u8,
            self.hours as u8,
            0,
            d[0],
            d[1],
        ]
    }

    /// Total offset in seconds.
    pub fn total_seconds(&self) -> i64 {
        self.days as i64 * 86400
            + self.hours as i64 * 3600
            + self.minutes as i64 * 60
            + self.seconds as i64
    }
}

impl std::fmt::Display for PartDelta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:+} {:+03}:{:+03}:{:+03}",
            self.days, self.hours, self.minutes, self.seconds
        )
    }
}

/// GET PARTITION DELTA TIME (0x0D05). Request body: hp @+0x10, sp @+0x11.
/// Returns the decoded delta plus the response packet.
pub fn get_part_delta_time(
    sm: &SmSocket,
    hp: u8,
    sp: u8,
) -> Result<(PartDelta, SmPacket), Box<dyn std::error::Error>> {
    let mut payload = [0u8; 4];
    payload[0] = hp;
    payload[1] = sp;
    let resp = sm.request(OPCODE_GET_PART_DELTA_TIME, &payload)?;
    if resp.result != 0 {
        return Err(format!("GET PARTITION DELTA TIME error: 0x{:04x}", resp.result).into());
    }
    let delta =
        PartDelta::parse(&resp.payload).ok_or("GET PARTITION DELTA TIME payload too short")?;
    Ok((delta, resp))
}

/// DISTRIBUTE BASE TIME CHANGE (0x0D03). Sends the 6 base-time bytes, the same
/// body as SET BASE TIME; the patent describes it as the fan-out of a changed
/// base time to the member micros.
///
/// Not externally dispatchable on stock MBM firmware: `pmuscmdtbl` registers
/// only 0x0D01, 0x0D02, 0x0D04 and 0x0D05, so a host-sent 0x0D03 is expected to
/// come back with an error status (see `get_micro_uptime`). The result is
/// returned in `resp.result` rather than turned into an error so callers can
/// report the status the MBM actually gave.
pub fn distribute_base_time(
    sm: &SmSocket,
    bt: &BaseTime,
) -> Result<SmPacket, Box<dyn std::error::Error>> {
    sm.request(OPCODE_DISTRIBUTE_BASE_TIME, &bt.to_payload())
}

/// SET PARTITION DELTA TIME (0x0D04). Request body: hp @+0x10, sp @+0x11, then
/// the delta in the same 6-byte layout GET returns, starting at +0x12. Confirmed
/// on live hardware: zeroing the delta clears the console's `show time` delta,
/// and non-zero values read back through `get_part_delta_time` as sent.
pub fn set_part_delta_time(
    sm: &SmSocket,
    hp: u8,
    sp: u8,
    delta: &PartDelta,
) -> Result<SmPacket, Box<dyn std::error::Error>> {
    let mut payload = [0u8; 8];
    payload[0] = hp;
    payload[1] = sp;
    payload[2..8].copy_from_slice(&delta.to_bytes());
    let resp = sm.request(OPCODE_SET_PART_DELTA_TIME, &payload)?;
    if resp.result != 0 {
        return Err(format!("SET PARTITION DELTA TIME error: 0x{:04x}", resp.result).into());
    }
    Ok(resp)
}

/// GET MICRO UPTIME (0x0D06). Empty request body; returns the raw 4-byte uptime
/// value (little-endian, seconds) plus the response packet.
///
/// NOT externally dispatchable on stock firmware: a host-sent 0x0D06 comes back
/// with status 0x0005 ("unregistered opcode"). The handler exists
/// (tmgrp_getMicroUptime @ MBM 0x001c48dc, difftime(now, boot)) and the console
/// command cli_getMicroUptime reaches it via a locally-originated request, but the
/// master command table pmuscmdtbl (0x00292604, searched by lkup_cmd) registers
/// only 0x0D01/0x0D02/0x0D04/0x0D05, not 0x0D06, so lkup_cmd returns -1 and the
/// dispatcher (0x00125691) stamps result=0x0005. mbm-decompiler has no patch for
/// it: one that inserted a table entry hung the MBM at boot and was dropped, and
/// a working one has to take over a row that is not needed. This helper still
/// issues the request; expect the 0x0005 error. See sm-protocol.md
/// "GetMicroUptime (0x0D06)".
pub fn get_micro_uptime(sm: &SmSocket) -> Result<(u32, SmPacket), Box<dyn std::error::Error>> {
    let resp = sm.request(OPCODE_GET_MICRO_UPTIME, &[])?;
    if resp.result != 0 {
        return Err(format!("GET MICRO UPTIME error: 0x{:04x}", resp.result).into());
    }
    if resp.payload.len() < 4 {
        return Err("GET MICRO UPTIME payload too short".into());
    }
    let uptime = rd_u32(&resp.payload, 0);
    Ok((uptime, resp))
}

// ---------------------------------------------------------------------------
// Partition control group (0x04XX), beyond the hardware actions above.
//
// Only opcodes the MBM registers in pmuscmdtbl are reachable from a host:
// 0x0401-0x0406, 0x040E, 0x0415, 0x0418-0x041A, 0x041D (and those handled
// above). 0x040B-0x040D, 0x040F, 0x0411-0x0414, 0x0417, 0x041B, 0x041C and
// 0x0421 are not registered; use `part_request` to probe them.
//
// Payload layouts come from sm-protocol.md (patent FIG.100 plus firmware
// request sizes; payload length is request size minus the 16-byte header).
// Multi-byte fields are little-endian like the 0x0D0x payloads. Only the two
// read-only requests (0x0418, 0x041D) have been checked against a live MBM;
// the builders for the state-changing requests are unverified.
// ---------------------------------------------------------------------------

pub const OPCODE_PART_CREATE: u16 = 0x0401;
pub const OPCODE_PART_SET_ATTRS: u16 = 0x0402;
pub const OPCODE_PART_MOVE_EV7S: u16 = 0x0403;
pub const OPCODE_PART_REMOVE_EV7S: u16 = 0x0404;
pub const OPCODE_PART_SAVE: u16 = 0x0405;
pub const OPCODE_PART_START: u16 = 0x0406;
pub const OPCODE_PART_DESTROY: u16 = 0x040e;
pub const OPCODE_POWER_COMPONENT: u16 = 0x0415;
pub const OPCODE_GET_HP_MEM: u16 = 0x0418;
pub const OPCODE_ASSIGN_MEM: u16 = 0x0419;
pub const OPCODE_ASSIGN_IO7: u16 = 0x041a;
pub const OPCODE_GET_PART_NUM: u16 = 0x041d;

/// Send an arbitrary request and return the raw response, whatever its status.
/// The building block for every 0x04XX helper, and for probing opcodes the
/// MBM does not register (those come back with status 0x0005).
pub fn part_request(
    sm: &SmSocket,
    opcode: u16,
    payload: &[u8],
) -> Result<SmPacket, Box<dyn std::error::Error>> {
    sm.request(opcode, payload)
}

fn put_name(buf: &mut [u8], name: &str) -> Result<(), Box<dyn std::error::Error>> {
    // Names are NUL-terminated 20-byte fields.
    if name.len() >= buf.len() {
        return Err(format!("name {name:?} too long (max {} bytes)", buf.len() - 1).into());
    }
    buf[..name.len()].copy_from_slice(name.as_bytes());
    Ok(())
}

/// CREATE PARTITION (0x0401), 28-byte body: hp, sp, name[20], max_sps, flags LE16.
pub fn create_partition_payload(
    hp: u8,
    sp: u8,
    name: &str,
    max_sps: u8,
    flags: u16,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut p = vec![0u8; 28];
    p[0] = hp;
    p[1] = sp;
    put_name(&mut p[2..22], name)?;
    p[22] = max_sps;
    p[23..25].copy_from_slice(&flags.to_le_bytes());
    Ok(p)
}

/// SET PARTITION ATTRIBUTES (0x0402), 8-byte body: hp, sp, attributes LE16.
pub fn set_partition_attrs_payload(hp: u8, sp: u8, attrs: u16) -> Vec<u8> {
    let mut p = vec![0u8; 8];
    p[0] = hp;
    p[1] = sp;
    p[2..4].copy_from_slice(&attrs.to_le_bytes());
    p
}

/// MOVE EV7S TO PARTITION (0x0403), 6 + 2n byte body: hp, sp, count, then a
/// (cabinet, drawer) pair per EV7.
pub fn move_ev7s_payload(hp: u8, sp: u8, ev7s: &[(u8, u8)]) -> Vec<u8> {
    let mut p = vec![0u8; 6 + 2 * ev7s.len()];
    p[0] = hp;
    p[1] = sp;
    p[2] = ev7s.len() as u8;
    for (i, (cab, drw)) in ev7s.iter().enumerate() {
        p[3 + 2 * i] = *cab;
        p[4 + 2 * i] = *drw;
    }
    p
}

/// SAVE PARTITION ASSIGNMENT (0x0405), 4-byte body: hp.
pub fn save_partition_payload(hp: u8) -> Vec<u8> {
    vec![hp, 0, 0, 0]
}

/// DESTROY PARTITION (0x040E), 4-byte body: hp, sp.
pub fn destroy_partition_payload(hp: u8, sp: u8) -> Vec<u8> {
    vec![hp, sp, 0, 0]
}

/// POWER ON/OFF component (0x0415), 4-byte body: component, state.
pub fn power_component_payload(component: u8, on: bool) -> Vec<u8> {
    vec![component, on as u8, 0, 0]
}

/// GET HARD PARTITION MEMORY ASSIGNMENTS (0x0418), 4-byte body: hp, sp.
pub fn get_hp_mem_payload(hp: u8, sp: u8) -> Vec<u8> {
    vec![hp, sp, 0, 0]
}

/// ASSIGN MEMORY BLOCK TO SUB PARTITION (0x0419), 12-byte body: hp, sp,
/// mem_sp, pad, then two LE32 memory address fields.
pub fn assign_mem_payload(hp: u8, sp: u8, mem_sp: u8, addr0: u32, addr1: u32) -> Vec<u8> {
    let mut p = vec![0u8; 12];
    p[0] = hp;
    p[1] = sp;
    p[2] = mem_sp;
    p[4..8].copy_from_slice(&addr0.to_le_bytes());
    p[8..12].copy_from_slice(&addr1.to_le_bytes());
    p
}

/// ASSIGN IO7 TO SUB PARTITION (0x041A), 8-byte body: hp, sp, io7_slot,
/// cabinet, drawer.
pub fn assign_io7_payload(hp: u8, sp: u8, io7_slot: u8, cabinet: u8, drawer: u8) -> Vec<u8> {
    let mut p = vec![0u8; 8];
    p[0] = hp;
    p[1] = sp;
    p[2] = io7_slot;
    p[3] = cabinet;
    p[4] = drawer;
    p
}

/// GET PARTITION NUMBER (0x041D), 40-byte body: hp_name[20], sp_name[20].
pub fn get_part_num_payload(
    hp_name: &str,
    sp_name: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut p = vec![0u8; 40];
    put_name(&mut p[0..20], hp_name)?;
    put_name(&mut p[20..40], sp_name)?;
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_payload_sizes_match_documented_requests() {
        // Request size (header 16 + body) per sm-protocol.md.
        assert_eq!(
            16 + create_partition_payload(1, 2, "HP", 3, 0x0102)
                .unwrap()
                .len(),
            0x2c
        );
        assert_eq!(16 + set_partition_attrs_payload(0, 0, 1).len(), 0x18);
        assert_eq!(
            16 + move_ev7s_payload(0, 0, &[(0, 0), (0, 1)]).len(),
            22 + 2 * 2
        );
        assert_eq!(16 + save_partition_payload(0).len(), 0x14);
        assert_eq!(16 + destroy_partition_payload(0, 0).len(), 0x14);
        assert_eq!(16 + power_component_payload(1, true).len(), 0x14);
        assert_eq!(16 + get_hp_mem_payload(0, 0).len(), 0x14);
        assert_eq!(16 + assign_mem_payload(0, 0, 0, 0, 0).len(), 0x1c);
        assert_eq!(16 + assign_io7_payload(0, 0, 0, 0, 0).len(), 0x18);
        assert_eq!(16 + get_part_num_payload("a", "b").unwrap().len(), 0x38);
    }

    #[test]
    fn partition_payload_fields() {
        let p = create_partition_payload(1, 2, "Default_HP", 4, 0x0102).unwrap();
        assert_eq!(&p[0..2], &[1, 2]);
        assert_eq!(&p[2..12], b"Default_HP");
        assert_eq!(p[12], 0);
        assert_eq!((p[22], p[23], p[24]), (4, 0x02, 0x01));
        assert!(create_partition_payload(0, 0, "this_name_is_way_too_long", 1, 0).is_err());
        let m = move_ev7s_payload(3, 4, &[(5, 6), (7, 8)]);
        assert_eq!(&m[0..7], &[3, 4, 2, 5, 6, 7, 8]);
        let a = assign_mem_payload(0, 1, 2, 0x11223344, 0x55667788);
        assert_eq!(&a[4..8], &0x11223344u32.to_le_bytes());
        assert_eq!(&a[8..12], &0x55667788u32.to_le_bytes());
    }

    #[test]
    fn part_delta_decodes_live_response() {
        // Captured 0x0D05 response matching the console's "+7725 -01:-49:-19".
        let d = PartDelta::parse(&[0xed, 0xcf, 0xff, 0xec, 0x2d, 0x1e, 0, 0]).unwrap();
        assert_eq!(
            d,
            PartDelta {
                days: 7725,
                hours: -1,
                minutes: -49,
                seconds: -19
            }
        );
        assert_eq!(d.total_seconds(), 7725 * 86400 - 3600 - 49 * 60 - 19);
        assert_eq!(d.to_bytes(), [0xed, 0xcf, 0xff, 0, 0x2d, 0x1e]);
        assert!(PartDelta::parse(&[0; 5]).is_none());
    }

    #[test]
    fn part_payload_reaches_diag_offset() {
        // payload must be long enough that body+0x12 (payload[2]) is present.
        let mut payload = [0u8; 16];
        payload[0] = 0;
        payload[2] = 1;
        assert!(16 + payload.len() >= 0x13);
    }

    #[test]
    fn sysevent_payload_layout() {
        let ev = SysEvent {
            cabinet: 0x0102,
            drawer: 0x0304,
            module_type: 0xDB,
            unit_id: 0x07,
            condition: 0xDB,
        };
        let p = ev.to_payload();
        assert_eq!(p.len(), 24);
        assert_eq!(&p[0..2], &0x0102u16.to_le_bytes());
        assert_eq!(&p[2..4], &0x0304u16.to_le_bytes());
        assert_eq!(p[8], 0xDB);
        assert_eq!(p[9], 0x07);
        assert_eq!(p[11], 0xDB);
    }

    // Build a synthetic EV7 logout frame at a non-zero offset within a payload
    // and assert the scanner locates it and decodes the documented fields.
    fn synth_payload(lead: usize) -> Vec<u8> {
        let mut frame = vec![0u8; 0x60];
        let put32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        let put16 = |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
        let put64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
        put32(&mut frame, 0x10, 0x58); // subpacket list offset (-> one subpkt at frame+0x58)
        put16(&mut frame, 0x1a, LOGOUT_FRAME_TYPE_EV7);
        put16(&mut frame, 0x1c, 1); // version
        put32(&mut frame, 0x24, 1); // subpacket count
        put64(&mut frame, 0x28, 0xdead_beef);
        put64(&mut frame, 0x40, 0x1234_5678_9abc); // EXC_ADDR
        put64(&mut frame, 0x50, HALT_CODE_MCHK);
        // one subpacket header at frame+0x58: length:u16 @+0, kind=4 @+4, rev=1 @+6
        put16(&mut frame, 0x58, 8);
        put16(&mut frame, 0x5c, 4);
        put16(&mut frame, 0x5e, 1);

        let mut payload = vec![0xaau8; lead];
        payload.extend_from_slice(&frame);
        payload
    }

    #[test]
    fn decodes_frame_at_offset() {
        let payload = synth_payload(0x14);
        let f = LogoutFrame::parse(&payload).expect("frame should be located");
        assert_eq!(f.frame_off, 0x14);
        assert_eq!(f.frame_type, LOGOUT_FRAME_TYPE_EV7);
        assert_eq!(f.version, 1);
        assert_eq!(f.halt_code, HALT_CODE_MCHK);
        assert_eq!(f.halt_code_name(), "machine check (OS running)");
        assert_eq!(f.exc_addr, 0x1234_5678_9abc);
        assert_eq!(f.whami, 0xdead_beef);
        assert!(f.subpkt_off_in_range);
        assert_eq!(f.subpkt_count, 1);
        assert_eq!(f.subpackets.len(), 1);
        assert_eq!(f.subpackets[0].kind, 4);
        assert_eq!(f.subpackets[0].length, 8);
    }

    #[test]
    fn degenerate_frame_no_subpackets() {
        // A degenerate/stale frame with an out-of-range subpacket-list offset:
        // the header still decodes, but no subpackets are walked. The 0x1002
        // here is the CMM's synthetic system-event marker (see HALT_CODE_SYS_EVENT;
        // no PALcode ever writes it), and
        // halt_code_name() must classify it as not-firmware-produced.
        let mut payload = synth_payload(0);
        payload[0x10..0x14].copy_from_slice(&0x16670u32.to_le_bytes());
        payload[0x50..0x58].copy_from_slice(&0x1002u64.to_le_bytes());
        let f = LogoutFrame::parse(&payload).expect("frame should be located");
        assert_eq!(f.halt_code, 0x1002);
        assert_eq!(
            f.halt_code_name(),
            "environmental system event (synthetic, CMM env_gen_680)"
        );
        assert!(!f.subpkt_off_in_range);
        assert!(f.subpackets.is_empty());
    }

    #[test]
    fn cns_decodes_halt_and_gprs() {
        // Two CPUs' CNS areas back to back; check CPU 1 decodes at stride.
        let put64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
        let mut img = vec![0u8; CNS_SIZE * 2];
        let base = CnsArea::cpu_offset(1);
        put64(&mut img, base + CNS_HALT, 6); // double error
        put64(
            &mut img,
            base + CNS_GPR_BASE + 21 * 8,
            0xffff_8000_0010_0000,
        ); // r21 = impure base
        put64(
            &mut img,
            base + CNS_GPR_BASE + 22 * 8,
            0x8000_0000_dead_beef,
        ); // r22, bit 63 set
        put64(&mut img, base + CNS_WHAMI, 1);
        put64(&mut img, base + CNS_HALT_CODE, 0x1001);

        let c = CnsArea::parse(&img, base).expect("CNS should decode");
        assert_eq!(c.halt, 6);
        assert_eq!(
            CnsArea::halt_reason_name(c.halt),
            "double error (machine check during machine check)"
        );
        assert_eq!(c.whami, 1);
        assert_eq!(c.gpr[21], 0xffff_8000_0010_0000);
        assert_eq!(c.p_misc(), 0x8000_0000_dead_beef);
        assert!(
            (c.p_misc() as i64) < 0,
            "bit63 set => console PHYS mode (0x1001)"
        );
        assert_eq!(c.halt_code, 0x1001);
        // out-of-range slice rejected
        assert!(CnsArea::parse(&img, CNS_SIZE * 2 - 8).is_none());
    }

    #[test]
    fn ev7_read_payload_layout() {
        let p = ev7_read_payload(EV7_SPACE_MEM, 0x1_2345_6789, 8, 0x40);
        assert_eq!(p.len(), 0x14);
        assert_eq!(p[0], EV7_SPACE_MEM);
        assert_eq!(&p[4..8], &0x2345_6789u32.to_le_bytes());
        assert_eq!(&p[8..12], &1u32.to_le_bytes());
        assert_eq!(p[0xc], 8);
        assert_eq!(&p[0x10..0x14], &0x40u32.to_le_bytes());
    }

    #[test]
    fn ev7_mailbox_opcodes_and_spaces() {
        // smlan_rx has 0x0E05/0x0E06 cases and no 0x050E case.
        assert_eq!(OPCODE_EV7_READ, 0x0e05);
        assert_eq!(OPCODE_EV7_WRITE, 0x0e06);
        // Space numbers from the CMM's smlan_ev7_read callers.
        assert_eq!(EV7_SPACE_IPR, 3);
        assert_eq!(EV7_SPACE_CSR, 4);
        // Both are forwarded, never serviced by the PMUS itself.
        assert!(!pmus_handles_locally(OPCODE_EV7_READ));
        assert!(!pmus_handles_locally(OPCODE_EV7_WRITE));
        assert_eq!(ev7_ip(1), 0x0a00_0102);
    }

    #[test]
    fn scandump_parse_bits_and_diff() {
        let a = "junk header\nR: 00 01 02 ff\nR: 01 00 00 00\n";
        let b = "R: 00 01 03 ff\nR: 01 00 80 00\n";
        let da = ScanDump::parse(a).expect("a parses");
        let db = ScanDump::parse(b).expect("b parses");
        assert_eq!(da.blocks.len(), 2);
        assert_eq!(da.blocks[0].index, 0);
        assert_eq!(da.total_bits(), 2 * 3 * 8);
        // octet 0 = 0x01 => bit 0 set, bit 1 clear
        assert_eq!(da.blocks[0].bit(0), Some(true));
        assert_eq!(da.blocks[0].bit(1), Some(false));
        // diffs: block0 octet1 0x02^0x03=0x01 -> bit (1*8+0)=8;
        //        block1 octet1 0x00^0x80=0x80 -> bit (1*8+7)=15
        let d = da.diff(&db);
        assert_eq!(d, vec![(0, 8), (1, 15)]);
        assert!(ScanDump::parse("no blocks here").is_err());
    }

    #[test]
    fn scanring_map_decodes_register() {
        // block 0 octet0 = 0x05 (bits 0,2 set); map reg bits 0,1,2 -> those.
        let dump = ScanDump::parse("R: 00 05 00\nR: 01 00 00\n").unwrap();
        // r_test bit0<-blk0 bit0(=1), bit1<-blk0 bit1(=0), bit2<-blk0 bit2(=1)
        let map = ScanRingMap::parse(
            "# label\treg_bit\tblock\tbit\nr_test\t0\t0x00\t0\nr_test\t1\t0x00\t1\nr_test\t2\t0x00\t2\n",
        )
        .unwrap();
        assert_eq!(map.labels(), vec!["r_test"]);
        assert_eq!(map.decode(&dump, "r_test"), Some(0b101));
        // bit beyond the dump's blocks -> None
        let bad = ScanRingMap::parse("x\t0\t0x09\t0\n").unwrap();
        assert_eq!(bad.decode(&dump, "x"), None);
    }

    #[test]
    fn no_marker_returns_none() {
        let payload = vec![0u8; 0x80];
        assert!(LogoutFrame::parse(&payload).is_none());
    }

    #[test]
    fn base_time_roundtrip() {
        let bt = BaseTime {
            second: 59,
            minute: 30,
            hour: 13,
            day: 2,
            month: 7,
            year: 26,
        };
        let p = bt.to_payload();
        assert_eq!(p.len(), 8);
        // 6 date bytes at [0..6], ordered sec,min,hour,day,month,year; [6..8] pad.
        assert_eq!(&p[0..6], &[59, 30, 13, 2, 7, 26]);
        assert_eq!(&p[6..8], &[0, 0]);
        // request reaches the documented 0x18-byte size (16 header + 8 body).
        assert_eq!(16 + p.len(), 0x18);
        assert_eq!(BaseTime::parse(&p), Some(bt));
        // 2000-epoch display of the year byte.
        assert_eq!(bt.to_string(), "2026-07-02 13:30:59");
    }

    #[test]
    fn base_time_parse_short() {
        assert!(BaseTime::parse(&[1, 2, 3]).is_none());
    }
}
