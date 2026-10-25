//! R3V3R53//F0RG3 — Native Rust Library Root & C-ABI FFI Bridge (`lib.rs`)
//! Exposes both idiomatic Rust modules (`pcode_ssa`, `parsers`, `disasm`, `visor`, `scanner`)
//! and `#[no_mangle] pub extern "C"` FFI entry points so Python (`ctypes`) or C/C++ hosts
//! can invoke the zero-copy Rust engine directly with zero serialization overhead.

pub mod disasm;
pub mod parsers;
pub mod pcode_ssa;
pub mod scanner;
pub mod visor;

use std::slice;

/// C-ABI export: Compute 256-bin Shannon entropy over a raw byte buffer in O(N) with 0 heap allocations.
#[no_mangle]
pub unsafe extern "C" fn rf_rust_entropy(ptr: *const u8, len: usize) -> f64 {
    if ptr.is_null() || len == 0 {
        return 0.0;
    }
    let slice = slice::from_raw_parts(ptr, len);
    parsers::compute_shannon_entropy(slice)
}

/// C-ABI export: Compute IDA FLIRT-compatible X.25 CRC-16 over a raw byte buffer.
#[no_mangle]
pub unsafe extern "C" fn rf_rust_flirt_crc16(ptr: *const u8, len: usize) -> u16 {
    if ptr.is_null() || len == 0 {
        return 0;
    }
    let slice = slice::from_raw_parts(ptr, len);
    scanner::compute_flirt_crc16(slice)
}

/// C-ABI export: Compute 64-bit FNV-1a basic-block hash over a raw byte buffer.
#[no_mangle]
pub unsafe extern "C" fn rf_rust_fnv1a_64(ptr: *const u8, len: usize) -> u64 {
    if ptr.is_null() || len == 0 {
        return 0;
    }
    let slice = slice::from_raw_parts(ptr, len);
    scanner::fnv1a_64(slice)
}

/// C-ABI export: Execute the Under-Constrained Micro-Visor over `code_ptr` and return final RAX.
#[no_mangle]
pub unsafe extern "C" fn rf_rust_visor_exec(
    code_ptr: *const u8,
    code_len: usize,
    base_va: u64,
    max_steps: usize,
    out_steps: *mut usize,
    out_faults: *mut usize,
) -> u64 {
    if code_ptr.is_null() || code_len == 0 {
        return 0;
    }
    let code = slice::from_raw_parts(code_ptr, code_len);
    let mut v = visor::RustMicroVisor::new(base_va);
    let res = v.execute(base_va, code, max_steps);
    if !out_steps.is_null() {
        *out_steps = res.steps_executed;
    }
    if !out_faults.is_null() {
        *out_faults = res.auto_paged_faults;
    }
    res.final_rax
}

/// C-ABI export: Lift `code_ptr` to Ghidra P-Code, run Heritage SSA & Rule simplifications,
/// and write the structured C string into `out_buf`. Returns number of bytes written.
#[no_mangle]
pub unsafe extern "C" fn rf_rust_pcode_decompile(
    code_ptr: *const u8,
    code_len: usize,
    base_va: u64,
    out_buf: *mut u8,
    out_buf_cap: usize,
) -> usize {
    if code_ptr.is_null() || code_len == 0 || out_buf.is_null() || out_buf_cap == 0 {
        return 0;
    }
    let code = slice::from_raw_parts(code_ptr, code_len);
    let blocks = disasm::lift_bytes_to_pcode_blocks(code, base_va);
    let res = pcode_ssa::GhidraPcodeDecompiler::emit_structured_c(&blocks, "entry_main", base_va);
    let c_bytes = res.c_source.as_bytes();
    let copy_len = c_bytes.len().min(out_buf_cap - 1);
    std::ptr::copy_nonoverlapping(c_bytes.as_ptr(), out_buf, copy_len);
    *out_buf.add(copy_len) = 0;
    copy_len
}
