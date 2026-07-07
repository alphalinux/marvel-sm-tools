use marvel_sm::{
    fmt_ip, SmSocket, OPCODE_DISCOVERY_CHANGE, OPCODE_END_OF_LIST,
    OPCODE_GET_SYSTEM_TOPOLOGY,
};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target_ip = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "10.0.0.1".to_string());

    let sm = SmSocket::connect(&target_ip, Duration::from_secs(5))?;
    eprintln!("src: {}  dst: {}", fmt_ip(sm.src_ip), fmt_ip(sm.dst_ip));

    // 20-byte request: 16-byte header + 4 bytes padding
    sm.send_request(OPCODE_GET_SYSTEM_TOPOLOGY, &[0u8; 4])?;

    let mut n = 0usize;
    println!("{:<5} {:>8}  {:>4}  {:<6}  raw bytes", "entry", "ip", "type", "result");
    println!("{}", "-".repeat(70));

    loop {
        let resp = match sm.recv() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("recv error after {n} entries: {e}");
                break;
            }
        };

        match resp.opcode {
            OPCODE_END_OF_LIST => {
                eprintln!("end of list after {n} entries");
                break;
            }
            OPCODE_DISCOVERY_CHANGE => {
                eprintln!("discovery change, restarting");
                sm.send_request(OPCODE_GET_SYSTEM_TOPOLOGY, &[0u8; 4])?;
                n = 0;
                continue;
            }
            _ => {}
        }

        let payload_hex: String = resp.payload.iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");

        println!(
            "[{n:<3}] opcode=0x{:04x}  result=0x{:04x}  src={}  payload: {payload_hex}",
            resp.opcode, resp.result, fmt_ip(resp.src_ip),
        );
        n += 1;
    }

    Ok(())
}
