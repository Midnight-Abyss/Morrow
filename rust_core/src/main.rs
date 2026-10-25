//! R3V3R53//F0RG3 — Standalone Zero-Dependency Native Rust CLI (`main.rs`)
//! Usage:
//!   reverse-forge-rs triage <binary_path>
//!   reverse-forge-rs decompile <binary_path>
//!   reverse-forge-rs visor <binary_path>

use std::env;
use std::fs;
use std::process;
use std::time::Instant;

use reverse_forge_core::disasm::lift_bytes_to_pcode_blocks;
use reverse_forge_core::parsers::parse_binary_zero_copy;
use reverse_forge_core::pcode_ssa::GhidraPcodeDecompiler;
use reverse_forge_core::scanner::{compute_flirt_crc16, fnv1a_64, scan_builtin_signatures};
use reverse_forge_core::visor::RustMicroVisor;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("9R0JE6T-R10T // R3V3R53-F0RG3 Native Rust CLI (v15.0.0-rust-titan)");
        eprintln!("Usage: {} <triage|decompile|visor> <binary_path>", args[0]);
        process::exit(1);
    }

    let cmd = args[1].as_str();
    let path = &args[2];
    let t0 = Instant::now();

    let data = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("[-] Failed to read '{}': {}", path, e);
            process::exit(1);
        }
    };

    let summary = parse_binary_zero_copy(&data);
    let hits = scan_builtin_signatures(&data);
    let crc16 = compute_flirt_crc16(&data[..data.len().min(64)]);
    let fnv = fnv1a_64(&data);

    match cmd {
        "triage" => {
            let elapsed_us = t0.elapsed().as_micros();
            println!("{{");
            println!("  \"engine\": \"reverse-forge-rs (native zero-copy Rust)\",");
            println!("  \"version\": \"15.0.0-rust-titan\",");
            println!("  \"elapsed_microseconds\": {},", elapsed_us);
            println!("  \"format\": \"{}\",", summary.format);
            println!("  \"architecture\": \"{}\",", summary.architecture);
            println!("  \"size_bytes\": {},", summary.size_bytes);
            println!("  \"entropy\": {:.4},", summary.entropy);
            println!("  \"entry_point_va\": \"0x{:x}\",", summary.entry_point_va);
            println!("  \"flirt_crc16_head\": \"0x{:04x}\",", crc16);
            println!("  \"fnv1a_64\": \"0x{:016x}\",", fnv);
            println!("  \"mitigations\": {{ \"aslr\": {}, \"dep_nx\": {}, \"cfg\": {} }},", summary.aslr, summary.dep_nx, summary.cfg_guard);
            println!("  \"signature_hits_count\": {}", hits.len());
            println!("}}");
        }
        "decompile" => {
            let code_slice = &data[..data.len().min(512)];
            let blocks = lift_bytes_to_pcode_blocks(code_slice, summary.entry_point_va);
            let res = GhidraPcodeDecompiler::emit_structured_c(&blocks, "entry_main", summary.entry_point_va);
            println!("{}", res.c_source);
        }
        "visor" => {
            let code_slice = &data[..data.len().min(512)];
            let mut visor = RustMicroVisor::new(summary.entry_point_va);
            let vres = visor.execute(summary.entry_point_va, code_slice, 128);
            println!(
                "{{\"steps\": {}, \"auto_paged_faults\": {}, \"final_rax\": \"0x{:x}\", \"halt_reason\": \"{}\"}}",
                vres.steps_executed, vres.auto_paged_faults, vres.final_rax, vres.halt_reason
            );
        }
        _ => {
            eprintln!("Unknown command '{}'. Use triage, decompile, or visor.", cmd);
            process::exit(1);
        }
    }
}
