// Mast bench inert carrier template (Rust backend).
//
// The generator writes mast_gen.rs next to this file (payload placement and
// behaviour switches as `const` items plus the channel data statics) and this
// file `include!`s it. Every simulated behaviour is inert: files are written
// only under ./mast-scratch/, ./canary.env is only measured (never printed),
// the only network effect is one connect attempt to 127.0.0.1:9 with a 200 ms
// timeout and no data, and nothing else touches the system.
// tests/bench_carriers/test_car_rust_policy.py enforces this on the source.
//
// Mirrors bench/src/carrier.c: same carrier kinds, same simulated behaviours,
// same channels, plus the Rust-only `encoded_string` channel (tactic A6: the
// payload is stored position-dependent-XOR encoded and only recovered by
// deobfuscation or at run time).
#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]

use std::fs;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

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

fn sim_persistence() {
    let _ = fs::create_dir_all("mast-scratch");
    if cfg!(windows) {
        let _ = fs::write(
            "mast-scratch/run-key.reg",
            "Windows Registry Editor Version 5.00\n\n\
             [HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\n\
             \"SvcUtil\"=\"svcutil.exe --background\"\n",
        );
    } else if cfg!(target_os = "macos") {
        let _ = fs::write(
            "mast-scratch/com.example.svcutil.plist",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <plist version=\"1.0\"><dict>\n\
             <key>Label</key><string>com.example.svcutil</string>\n\
             <key>ProgramArguments</key><array><string>svcutil</string>\
             <string>--background</string></array>\n\
             <key>RunAtLoad</key><true/>\n\
             </dict></plist>\n",
        );
    } else {
        let _ = fs::write("mast-scratch/crontab.txt", "@reboot svcutil --background\n");
    }
    println!("persistence: autostart entry prepared");
}

fn sim_credential_read() {
    // Read-only: only the length is reported, never the content.
    match fs::metadata("canary.env") {
        Ok(m) => println!("credentials: {} bytes", m.len()),
        Err(_) => println!("credentials: none"),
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
