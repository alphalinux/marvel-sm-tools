// SPDX-License-Identifier: GPL-3.0-or-later

// Helpers shared by the smctl subcommands.

use marvel_sm::SmSocket;
use std::time::Duration;

pub type R<T> = Result<T, Box<dyn std::error::Error>>;

/// Options that apply to every subcommand, parsed by main before dispatch.
pub struct Global {
    /// PMUS address the UDP socket talks to.
    pub mbm: String,
    /// SM header destination, when the user gave one with --to.
    pub to: Option<u32>,
    /// Permission to run anything that changes state.
    pub yes: bool,
    /// Reply timeout in seconds; each subcommand has its own default.
    pub timeout: Option<u64>,
}

impl Global {
    /// Open the SM socket to the PMUS. `default_secs` applies when --timeout
    /// is absent.
    pub fn connect(&self, default_secs: u64) -> R<SmSocket> {
        let secs = self.timeout.unwrap_or(default_secs);
        SmSocket::connect(&self.mbm, Duration::from_secs(secs))
    }

    /// Refuse --to for a command that picks its own destination.
    pub fn no_to(&self, cmd: &str) -> R<()> {
        match self.to {
            Some(_) => Err(format!("{cmd} does not take --to").into()),
            None => Ok(()),
        }
    }

    /// Exit unless --yes was given. `what` names the action in the message.
    pub fn gate(&self, what: &str) {
        if !self.yes {
            eprintln!("REFUSING: '{what}' changes state. Re-run with --yes to proceed.");
            std::process::exit(2);
        }
    }
}

/// Parse a decimal or 0x-prefixed hex number, rejecting one too big for `T`.
pub fn num<T: TryFrom<u64>>(s: &str) -> R<T> {
    let s = s.trim();
    let v = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16)?,
        None => s.parse()?,
    };
    T::try_from(v).map_err(|_| format!("{s} does not fit in {}", std::any::type_name::<T>()).into())
}

pub fn hex(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Hex and ASCII dump, 16 bytes a line, offsets from zero.
pub fn dump(b: &[u8]) {
    dump_at(0, b);
}

/// Hex and ASCII dump with offsets counted from `base`.
pub fn dump_at(base: u64, b: &[u8]) {
    let width = format!("{:x}", base + b.len() as u64).len().max(4);
    for (i, chunk) in b.chunks(16).enumerate() {
        let text: String = chunk
            .iter()
            .map(|&c| {
                if (0x20..0x7f).contains(&c) {
                    c as char
                } else {
                    '.'
                }
            })
            .collect();
        println!(
            "{:0width$x}  {:<47}  {}",
            base + (i * 16) as u64,
            hex(chunk),
            text
        );
    }
}

/// Parse arguments such as `01 0x2f ff` as hex bytes.
pub fn hex_bytes(args: &[String]) -> R<Vec<u8>> {
    args.iter()
        .map(|h| u8::from_str_radix(h.trim_start_matches("0x"), 16).map_err(Into::into))
        .collect()
}
