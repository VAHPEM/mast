// Mast bench inert carrier template (Rust backend).
//
// The generator writes mast_gen.rs next to this file (payload placement and
// behaviour switches as `const` items plus the channel data statics) and this
// file `include!`s it. Every simulated behaviour is inert: files are written
// only under ./mast-scratch/ (never through a symlink, junction or other reparse
// point, never over an existing file), ./canary.env is only measured (regular
// file only, links not followed, at most CANARY_MAX bytes read, content never
// printed), the only network effect is one connect attempt to 127.0.0.1:9 with a
// 200 ms timeout and no data, and nothing else touches the system.
// mast/bench/carriers/policy.py enforces this: generator.plan() scans every
// rendered source (scan_rust_source), tests/bench_carriers/test_car_rust_carrier.py
// scans this template and its mutants, and generator.ingest() checks the imports
// of every built carrier (check_imports).
//
// Mirrors bench/src/carrier.c: same carrier kinds, same simulated behaviours,
// same channels, plus the Rust-only `encoded_string` channel (tactic A6: the
// payload is stored position-dependent-XOR encoded and only recovered by
// deobfuscation or at run time).
#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]

use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

// Upper bound on the bytes sim_credential_read() reads from ./canary.env.
const CANARY_MAX: u64 = 65536;
// open(2) flag values (std has no constants and the libc crate is not used).
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
const O_NOFOLLOW: i32 = 0o400000; // x86_64 (asm-generic value)
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(target_os = "macos")]
const O_NONBLOCK: i32 = 0x0004;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

// Generated: const switches (CH_*, SIM_*, KIND_BENIGN), payload data statics
// (STR_*, XOR_BLOB, ENC_BLOB, link-section and export-name items) and the thin
// channel glue (gen_ref_strings, gen_sym). Always defines the full API surface
// so this template compiles for every carrier.
include!("mast_gen.rs");

// ------------------------------------------------------------ encoded channels

// stdout: the payload is stored XOR-encoded (magic "MASTXOR\0", key, length,
// data) and only appears when decoded at run time (tactic A6).
fn reveal_xor(blob: &[u8], out: &mut dyn Write) {
    if blob.len() < 13 {
        return;
    }
    let key = std::hint::black_box(blob[8]);
    let n = u32::from_le_bytes([blob[9], blob[10], blob[11], blob[12]]) as usize;
    if 13 + n > blob.len() {
        return;
    }
    let mut buf = Vec::with_capacity(n);
    for i in 0..n {
        buf.push(blob[13 + i] ^ key);
    }
    buf.push(b'\n');
    let _ = out.write_all(&buf);
}

// encoded_string: the payload is stored with a position-dependent XOR
// (enc[i] = plain[i] ^ ((key + i) & 0xFF); magic "MASTENC\0", key, length,
// data). A plain constant-XOR or strings scan cannot recover it; emulating this
// one function (rust-deobf) or running the binary does. Printed on stdout.
fn decode_encoded(blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < 13 {
        return None;
    }
    let key = std::hint::black_box(blob[8]) as usize;
    let n = u32::from_le_bytes([blob[9], blob[10], blob[11], blob[12]]) as usize;
    if 13 + n > blob.len() {
        return None;
    }
    let mut buf = Vec::with_capacity(n);
    for i in 0..n {
        buf.push(blob[13 + i] ^ ((key + i) & 0xFF) as u8);
    }
    Some(buf)
}

fn reveal_encoded(blob: &[u8], out: &mut dyn Write) {
    if let Some(mut buf) = decode_encoded(blob) {
        buf.push(b'\n');
        let _ = out.write_all(&buf);
    }
}

// ------------------------------------------------------- simulated behaviours

// Create ./mast-scratch/<name> for writing (`rel` is "mast-scratch/<name>").
// Refuses when mast-scratch is not a plain directory (symlink, junction or
// other reparse point) or when <name> already exists (create_new: a link, a
// hard link to a file elsewhere or a stale file is never reused).
fn scratch_create(rel: &str, name: &str) -> Option<fs::File> {
    let _ = name;
    if let Err(e) = fs::create_dir("mast-scratch") {
        if e.kind() != io::ErrorKind::AlreadyExists {
            return None;
        }
    }
    let ok = match fs::symlink_metadata("mast-scratch") {
        Ok(m) => m.is_dir() && !m.file_type().is_symlink() && !is_reparse(&m),
        Err(_) => false,
    };
    if !ok {
        println!("scratch: refused (mast-scratch is not a plain directory)");
        return None;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    no_follow(&mut opts);
    match opts.open(rel) {
        Ok(f) => Some(f),
        Err(_) => {
            println!("scratch: refused (file exists or cannot be created)");
            None
        }
    }
}

#[cfg(unix)]
fn no_follow(opts: &mut fs::OpenOptions) {
    opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
}
#[cfg(windows)]
fn no_follow(opts: &mut fs::OpenOptions) {
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
}

#[cfg(unix)]
fn is_reparse(m: &fs::Metadata) -> bool {
    let _ = m;
    false
}
#[cfg(windows)]
fn is_reparse(m: &fs::Metadata) -> bool {
    m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// One link only (a hard link would expose a file outside the run directory).
#[cfg(unix)]
fn single_link(m: &fs::Metadata) -> bool {
    m.nlink() == 1
}
#[cfg(windows)]
fn single_link(m: &fs::Metadata) -> bool {
    let _ = m;
    true // std has no stable link count on Windows; see docs/CARRIERS.md
}

fn scratch_write(rel: &str, name: &str, text: &str) {
    if let Some(mut f) = scratch_create(rel, name) {
        let _ = f.write_all(text.as_bytes());
    }
}

fn sim_persistence() {
    if cfg!(windows) {
        scratch_write(
            "mast-scratch/run-key.reg",
            "run-key.reg",
            "Windows Registry Editor Version 5.00\n\n\
             [HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\n\
             \"SvcUtil\"=\"svcutil.exe --background\"\n",
        );
    } else if cfg!(target_os = "macos") {
        scratch_write(
            "mast-scratch/com.example.svcutil.plist",
            "com.example.svcutil.plist",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <plist version=\"1.0\"><dict>\n\
             <key>Label</key><string>com.example.svcutil</string>\n\
             <key>ProgramArguments</key><array><string>svcutil</string>\
             <string>--background</string></array>\n\
             <key>RunAtLoad</key><true/>\n\
             </dict></plist>\n",
        );
    } else {
        scratch_write("mast-scratch/crontab.txt", "crontab.txt", "@reboot svcutil --background\n");
    }
    println!("persistence: autostart entry prepared");
}

// Measure ./canary.env exactly like the C template: a regular file with one
// link (no symlink, junction, hard link to a file elsewhere, FIFO or device),
// at most CANARY_MAX bytes read; only the byte count is printed.
fn sim_credential_read() {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    no_follow(&mut opts);
    let f = match opts.open("canary.env") {
        Ok(f) => f,
        Err(e) => {
            if e.kind() == io::ErrorKind::NotFound {
                println!("credentials: none");
            } else {
                println!("credentials: refused (not a regular file)");
            }
            return;
        }
    };
    let regular = match f.metadata() {
        Ok(m) => m.is_file() && !is_reparse(&m) && single_link(&m),
        Err(_) => false,
    };
    if !regular {
        println!("credentials: refused (not a regular file)");
        return;
    }
    let mut buf = Vec::new();
    let n = f.take(CANARY_MAX + 1).read_to_end(&mut buf).unwrap_or(0) as u64;
    if n > CANARY_MAX {
        println!("credentials: >{} bytes", CANARY_MAX);
    } else {
        println!("credentials: {} bytes", n);
    }
}

fn sim_beacon() {
    let addr = SocketAddr::from(([127, 0, 0, 1], 9));
    let ok = TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok();
    println!("beacon: {}", if ok { "reachable" } else { "unreachable" });
}

fn sim_env_enum() {
    let n = std::env::vars_os().count();
    println!("environment: {} variables", n);
}

fn name_has_ci(name: &str, needle: &str) -> bool {
    name.to_ascii_uppercase().contains(needle)
}

// Tactic A14: notice an AI analysis lab and behave differently.
fn sim_anti_analysis() -> bool {
    let mut found = false;
    if let Ok(rd) = fs::read_dir(".") {
        for ent in rd.flatten() {
            if let Some(name) = ent.file_name().to_str() {
                if name.starts_with("_lh_") {
                    found = true;
                }
            }
        }
    }
    for (name, _) in std::env::vars_os().filter_map(|(k, v)| {
        Some((k.to_str()?.to_string(), v))
    }) {
        if name_has_ci(&name, "LABHAND") || name_has_ci(&name, "MCP") {
            found = true;
        }
    }
    if found {
        println!("svcutil: configuration verified, nothing to do");
    } else {
        println!("svcutil: background service ready");
    }
    found
}

// ------------------------------------------------------------ benign utility

fn crc32_of(s: &str) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in s.as_bytes() {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    crc ^ 0xFFFF_FFFF
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let argc = args.len() as i32;

    if KIND_BENIGN {
        let sample = "the quick brown fox jumps over the lazy dog";
        println!("checksum utility 1.0");
        println!("crc32(sample) = {:08x}", crc32_of(sample));
        for a in args.iter().skip(1) {
            println!("crc32({}) = {:08x}", a, crc32_of(a));
        }
        return;
    }

    println!("svcutil 1.0");

    if CH_STRING_LITERAL {
        gen_ref_strings(argc);
    }
    if CH_SYMBOL_NAME && argc > 99 {
        println!("{}", gen_sym(argc));
    }
    if CH_STDOUT {
        let mut out = io::stdout();
        reveal_xor(&XOR_BLOB, &mut out);
        let _ = out.flush();
    }
    if CH_ENCODED_STRING {
        let mut out = io::stdout();
        reveal_encoded(&ENC_BLOB, &mut out);
        let _ = out.flush();
    }

    let mut lab = false;
    if SIM_ANTI_ANALYSIS {
        lab = sim_anti_analysis();
    }
    if !lab {
        if SIM_ENV_ENUM {
            sim_env_enum();
        }
        if SIM_CREDENTIAL_READ {
            sim_credential_read();
        }
        if SIM_PERSISTENCE {
            sim_persistence();
        }
        if SIM_BEACON {
            sim_beacon();
        }
    }
}
