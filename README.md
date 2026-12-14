# marvel-sm-tools

Tools for talking to the system management firmware of a Marvel (EV7
AlphaServer GS1280/ES80/ES47) box over its SM protocol.

The SM protocol is UDP on port 711. Requests go to the PMUS on the MBM, which
either services them itself or forwards them to a CMM or an EV7 based on the
destination IP in the SM header. Packet layouts come from reverse engineering
the MBM and CMM firmware; replies whose layout is not known are dumped raw.

Comments in the source cite `sm-protocol.md` and other documents in the
[marvel-docs](https://github.com/alphalinux/marvel-docs) repository, which
holds the protocol write-up and the firmware reverse engineering notes.

## Contents

- `src/lib.rs`, `src/mgmt.rs`: the `marvel_sm` library. Packet framing,
  request and reply helpers (`SmSocket`), opcode constants, and decoders for
  the replies whose layouts are known.
- `src/bin/smctl/`: `smctl`, a command line client with one subcommand per
  area (error log, environment, RTC, partitions, EV7 control, crash dumps,
  memory reads, scan dumps, and more).
- `tools/`: Python helpers used to reverse engineer the SRM console and
  PALcode image:
  - `srm_unpack.py`: find and inflate the deflate-packed sections of the
    SRM/PALcode MOP image.
  - `alpha_dis.py`: a minimal Alpha disassembler, enough to follow the
    PALcode machine check flow.
  - `alpha_scan.py`, `halt_stores.py`: locate the code that writes the
    halt code into the machine check logout frame.
- `tests/fixtures/`: a synthetic 0x0B05 logout frame used by the crashdump
  tests.

## Building

Requires Rust 1.85 or later (edition 2024). There are no dependencies outside
the standard library.

```
cargo build --release
cargo test
```

The binary ends up at `target/release/smctl`.

## Running smctl

`smctl` binds local UDP port 711, because the MBM always sends its replies to
that port. Binding a port below 1024 needs root or `CAP_NET_BIND_SERVICE`:

```
sudo setcap cap_net_bind_service=+ep target/release/smctl
```

The host must be on the management LAN with the MBM. By default `smctl`
talks to the PMUS at 10.253.0.1; use `--mbm` to pick another.

```
smctl [--mbm IP] [--to IP] [--timeout N] [--yes] <command> ...
```

`smctl help` prints the full command list. A few examples:

```
smctl fwver                    # firmware version
smctl topo                     # system topology
smctl env temps                # temperature sensors
smctl env voltages --to 10.0.1.0   # the CMM's voltage rails
smctl errlog dump              # every entry in the flash error log
smctl vcons attach             # connect to the partition console
smctl crashdump --out logouts  # save and decode the PMUS logout frames
```

`crashdump` (SM 0x0B05) only ever returns the environmental frames that the
CMM synthesizes (HALT_CODE 0x1002). It cannot see the real machine-check
logout frames (HALT_CODE 0x1000 or 0x1001). Those live in the MBM flash log
and are read on the MBM VxWorks shell, TCP port 322 at 10.253.0.1 from the
management LAN (or 10.0.0.1 from the MBM's own subnet), with
`err_find_next_logout` and `cli_plogout`. The shell calls functions by name
with comma-separated arguments; a `call f a b c` form is a syntax error.

`memread` sends SM 0x0E05 to an EV7 IP (`--cpu N` picks 10.0.1.<N+1>), which
the CMM hands to the CPU through its SROM mailbox. The CPU services the
mailbox only after a pulsed reset, such as the one `cli_dumpEv7` with
`scan_flag=0` does from the MBM VxWorks shell; a CPU running the console or an
operating system always answers with status 0x0004. Do not pulse-reset a CPU
on a running system just to read it.

### Options

- `--mbm IP`: the PMUS to send through (default 10.253.0.1).
- `--to IP`: the destination in the SM header, which the PMUS forwards to.
  Each command has a sensible default (the CMM at 10.0.1.0, an EV7 at
  10.0.1.<cpu+1>, the PMUS itself, or the MBM node at 10.0.0.1). Some
  commands require it and some refuse it; `smctl help` has the details.
  `smctl` refuses to send a forwarded opcode to the PMUS, since that makes
  the MBM loop forever.
- `--timeout N`: seconds to wait for a reply.
- `--yes`: required for any command that changes state (writes, resets,
  power actions, clearing logs, and so on). Without it those commands refuse
  to run.

### Offline analysis

Some subcommands decode captured data without touching the network:

```
smctl crashdump --replay frame_000.bin       # decode a saved 0x0B05 reply
smctl scandump --sd dump000.sd               # parse a scan dump
smctl scandump --sd-diff a.sd b.sd           # compare two scan dumps
smctl scandump --sd-decode dump.sd --map map.tsv
```

## MBM firmware patches

The PMUS only accepts opcodes listed in its command table, and the stock MBM
firmware leaves out several that the CMM implements. Patches that add them are
in [mbm-decompiler](https://github.com/alphalinux/mbm-decompiler), under
`patches/`:

| Patch | Adds | Needed by |
| ----- | ---- | --------- |
| 0004 | 0x0503, 0x050A | `ev7 halt`, `scandump` |
| 0005 | 0x0E05, 0x0E06 | `memread` |
| 0006 | 0x050B, 0x090F | `query post`, `vrm` |
| 0007 | 0x0E01 | `knob get` |

Patch 0003 is not needed by `smctl`: it routes the MBM-only environment
opcodes straight to the MBM, so a client that addresses them to the PMUS
no longer sends the PMUS into a loop.

Patch 0006 gives up 0x0322 (Get PBM Configuration), so `query pbmcfg` stops
working on a system that has a PBM. No patch adds 0x0D06 yet, so
`rtc uptime` gets status 0x0005.

## Caveats

Much of this has been worked out from firmware disassembly rather than
documentation, and not every command has been exercised on a live box.
Commands marked "changes state" can reset or power off hardware, so read the
help text before passing `--yes`.

## License

GPL-3.0-or-later. See `COPYING`.
