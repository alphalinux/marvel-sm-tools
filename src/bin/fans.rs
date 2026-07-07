use marvel_sm::{fmt_ip, SmSocket, OPCODE_GET_FAN_RPM, OPCODE_SET_FAN_SPEED};
use std::time::Duration;

const FAN_NAMES: &[&str] = &[
    "Back Fan 0", "Back Fan 1", "Front Fan 2", "Front Fan 3",
    "PCI Fan", "PS0 Fan", "PS1 Fan",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    // Usage:
    //   fans [pmus_ip]                      list fan RPMs, speeds
    //   fans [pmus_ip] set <fan_idx> <speed>  set fan speed
    let pmus_ip = args.get(1).map(|s| s.as_str()).unwrap_or("10.253.0.1");

    let sm = SmSocket::connect(pmus_ip, Duration::from_secs(30))?;

    if args.get(2).map(|s| s.as_str()) == Some("set") {
        let fan_idx: u16 = args.get(3)
            .ok_or("usage: fans <pmus_ip> set <fan_idx> <speed>")?
            .parse()?;
        let speed: u16 = args.get(4)
            .ok_or("usage: fans <pmus_ip> set <fan_idx> <speed>")?
            .parse()?;

        let mut payload = [0u8; 4];
        payload[0..2].copy_from_slice(&fan_idx.to_le_bytes());
        payload[2..4].copy_from_slice(&speed.to_le_bytes());

        eprintln!("src: {}  udp_dst: {}  opcode: 0x{OPCODE_SET_FAN_SPEED:04x}  fan={fan_idx}  speed={speed}",
            fmt_ip(sm.src_ip), fmt_ip(sm.dst_ip));

        sm.send_request_to(OPCODE_SET_FAN_SPEED, sm.dst_ip, &payload)?;

        let resp = sm.recv()?;
        eprintln!("response: opcode=0x{:04x} result=0x{:04x}", resp.opcode, resp.result);

        if resp.result != 0 {
            eprintln!("error: 0x{:04x}", resp.result);
            std::process::exit(1);
        }
        eprintln!("ok");
        return Ok(());
    }

    let pkt_dst_ip = sm.dst_ip;

    eprintln!("src: {}  udp_dst: {}  pkt_dst: {}  opcode: 0x{OPCODE_GET_FAN_RPM:04x}",
        fmt_ip(sm.src_ip), fmt_ip(sm.dst_ip), fmt_ip(pkt_dst_ip));

    sm.send_request_to(OPCODE_GET_FAN_RPM, pkt_dst_ip, &[])?;

    let resp = sm.recv()?;

    eprintln!("response: opcode=0x{:04x} result=0x{:04x} payload={} bytes",
        resp.opcode, resp.result, resp.payload.len());

    if resp.result != 0 {
        eprintln!("error status: 0x{:04x}", resp.result);
        std::process::exit(1);
    }

    let payload = &resp.payload;
    if payload.len() < 4 {
        eprintln!("response too short");
        std::process::exit(1);
    }

    // Payload: [fan_count u32][fan entries × 24 bytes]
    // Each entry: [index u32][rpm u32][warn u32][fail u32][num_speeds u32][curr_speed u32]
    let fan_count = u32::from_le_bytes(payload[0..4].try_into().unwrap());
    eprintln!("{fan_count} fans");

    println!();
    println!("{:<12}  {:>6}  {:>5}  {:>5}  {:>7}  {:>5}", "fan", "rpm", "warn", "fail", "speeds", "speed");
    println!("{}", "-".repeat(52));

    for i in 0..fan_count as usize {
        let off = 4 + i * 24;
        if off + 24 > payload.len() { break; }
        let w: [u32; 6] = std::array::from_fn(|j| {
            u32::from_le_bytes(payload[off+j*4..off+j*4+4].try_into().unwrap())
        });
        let name = FAN_NAMES.get(i).copied().unwrap_or("?");
        println!("{:<12}  {:>6}  {:>5}  {:>5}  {:>7}  {:>5}", name, w[1], w[2], w[3], w[4], w[5]);
    }

    Ok(())
}
