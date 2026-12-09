// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

//! Integration tests for pattern (signature) scanning and signature-based hook
//! resolution.

use std::sync::OnceLock;

use neohook::{
    DetourError, DetourTransaction, Pattern, get_module_handle, scan, scan_all, scan_module,
    scan_module_all, scan_module_by_name, scan_range, scan_range_all,
};
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleW};

// A local function whose prologue we turn into a signature, then hook.
#[inline(never)]
extern "system" fn add_numbers(a: i32, b: i32) -> i32 {
    std::hint::black_box(a) + std::hint::black_box(b) + std::hint::black_box(7)
}

type AddFn = extern "system" fn(i32, i32) -> i32;
static ORIG_ADD: OnceLock<AddFn> = OnceLock::new();

extern "system" fn add_detour(a: i32, b: i32) -> i32 {
    let original = ORIG_ADD.get().expect("original trampoline set");
    original(a, b) * 100
}

/// File name (without path) of the test executable, e.g. `pattern_scan-XXXX.exe`.
fn main_module_name() -> String {
    let mut buf = [0u16; 1024];
    let len =
        unsafe { GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) };
    assert!(len > 0, "GetModuleFileNameW failed");
    let full = String::from_utf16_lossy(&buf[..len as usize]);
    full.rsplit(['\\', '/']).next().unwrap_or(&full).to_string()
}

fn main_module() -> HMODULE {
    let h = unsafe { GetModuleHandleW(std::ptr::null()) };
    assert!(!h.is_null(), "main module handle must not be null");
    h
}

/// Builds an all-fixed signature from the first `len` bytes at `addr`.
fn signature_from(addr: *const u8, len: usize) -> Pattern {
    let prologue = unsafe { std::slice::from_raw_parts(addr, len) };
    let ida = prologue
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    Pattern::parse(&ida).expect("derived signature should parse")
}

#[test]
fn scan_finds_pattern_in_a_plain_slice() {
    let haystack = [0x90u8, 0x48, 0x8B, 0xC1, 0xE8, 0x11, 0x48, 0x8B, 0xD2, 0xE8];
    let pat = Pattern::parse("48 8B ?? E8").unwrap();

    assert_eq!(scan(&haystack, &pat), Some(1));
    assert_eq!(scan_all(&haystack, &pat), vec![1, 6]);
}

#[test]
fn scan_range_round_trips_a_local_function() {
    let target = add_numbers as *const u8;
    let pat = signature_from(target, 20);

    // Scan a window that starts before the function, so the match is not at
    // offset 0, and comfortably contains it.
    let start = unsafe { target.sub(64) };
    let found = unsafe { scan_range(start, 64 + 256, &pat) }.expect("signature should resolve");
    assert_eq!(
        found, target,
        "scan_range should land on the function start"
    );
}

#[test]
fn scan_range_finds_a_match_inside_the_range() {
    let mut haystack = [0x90u8; 128];
    haystack[37..41].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let pat = Pattern::parse("DE AD ? EF").unwrap();

    let found = unsafe { scan_range(haystack.as_ptr(), haystack.len(), &pat) };
    assert_eq!(found, Some(unsafe { haystack.as_ptr().add(37) }));

    // The range ends one byte short of the match.
    assert_eq!(unsafe { scan_range(haystack.as_ptr(), 40, &pat) }, None);
}

#[test]
fn scan_module_resolves_a_local_function() {
    let target = add_numbers as *const u8;
    let pat = signature_from(target, 20);

    let found = unsafe { scan_module(main_module(), &pat) }.expect("signature should resolve");
    assert_eq!(found, target);
}

#[test]
fn attach_pattern_hooks_a_local_function_end_to_end() {
    // Baseline behaviour before hooking.
    assert_eq!(add_numbers(2, 3), 12); // 2 + 3 + 7

    let module = main_module_name();
    let target = add_numbers as *const u8;
    // A 24-byte all-fixed signature is unique enough to land on exactly this
    // function within the test executable.
    let pat = signature_from(target, 24);
    let signature = (0..pat.len())
        .map(|i| {
            let byte = unsafe { *target.add(i) };
            format!("{byte:02X}")
        })
        .collect::<Vec<_>>()
        .join(" ");

    let mut tx = DetourTransaction::begin();
    let trampoline = tx
        .attach_pattern(&module, &signature, add_detour as *const u8)
        .expect("attach_pattern should resolve and queue the hook");
    ORIG_ADD
        .set(unsafe { std::mem::transmute::<*mut u8, AddFn>(trampoline) })
        .expect("trampoline should be set once");

    let hooks = tx.commit().expect("commit should succeed");

    // The detour multiplies the original result by 100.
    assert_eq!(add_numbers(2, 3), 1200); // (2 + 3 + 7) * 100

    drop(hooks); // RAII unhook restores the original bytes.
    assert_eq!(add_numbers(2, 3), 12);
}

#[test]
fn attach_pattern_reports_a_parse_error() {
    let mut tx = DetourTransaction::begin();
    let err = tx
        .attach_pattern("kernel32.dll", "48 ZZ", add_detour as *const u8)
        .expect_err("an invalid signature should fail");
    assert!(
        matches!(err, DetourError::Pattern(_)),
        "expected a Pattern error, got {err:?}"
    );
}

#[test]
fn attach_pattern_reports_not_found() {
    let mut tx = DetourTransaction::begin();
    let err = tx
        .attach_pattern(
            "kernel32.dll",
            "DE AD BE EF DE AD BE EF DE AD BE EF DE AD BE EF",
            add_detour as *const u8,
        )
        .expect_err("an absent signature should fail");
    assert!(
        matches!(err, DetourError::PatternNotFound),
        "expected PatternNotFound, got {err:?}"
    );
}

#[test]
fn scan_module_by_name_matches_get_module_handle_path() {
    // A signature taken from a real kernel32 export must resolve to that export.
    let target =
        neohook::find_function("kernel32.dll", "GetProcAddress").expect("GetProcAddress resolves");
    let pat = signature_from(target, 12);

    let by_name = scan_module_by_name("kernel32.dll", &pat).expect("signature resolves by name");
    assert_eq!(by_name, target);

    let h = get_module_handle("kernel32.dll").expect("kernel32 handle");
    let by_handle = unsafe { scan_module(h, &pat) }.expect("signature resolves in kernel32");
    assert_eq!(by_handle, by_name);
}

/// A buffer of `nop` with three matches of [`marker`]: near the start, in the
/// middle and in its last four bytes.
fn marked_haystack() -> [u8; 128] {
    let mut haystack = [0x90u8; 128];
    for offset in [3, 40, 124] {
        haystack[offset..offset + 4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    }
    // The wildcard position may hold anything.
    haystack[42] = 0x11;
    haystack
}

fn marker() -> Pattern {
    Pattern::parse("DE AD ? EF").unwrap()
}

#[test]
fn scan_range_all_reports_every_match() {
    let haystack = marked_haystack();
    let base = haystack.as_ptr();

    let found = unsafe { scan_range_all(base, haystack.len(), &marker()) };
    assert_eq!(
        found,
        unsafe { vec![base.add(3), base.add(40), base.add(124)] },
        "all three, the last one ending with the range"
    );
    assert_eq!(
        unsafe { scan_range(base, haystack.len(), &marker()) },
        Some(unsafe { base.add(3) })
    );

    // A range that starts behind the first match.
    let found = unsafe { scan_range_all(base.add(4), haystack.len() - 4, &marker()) };
    assert_eq!(found, unsafe { vec![base.add(40), base.add(124)] });
}

#[test]
fn scan_range_all_skips_a_match_that_straddles_the_end() {
    let haystack = marked_haystack();
    let base = haystack.as_ptr();
    let first_two = unsafe { vec![base.add(3), base.add(40)] };

    // One byte short of the last match.
    let found = unsafe { scan_range_all(base, haystack.len() - 1, &marker()) };
    assert_eq!(found, first_two);

    // The range ends exactly with the second match, then one byte before.
    assert_eq!(unsafe { scan_range_all(base, 44, &marker()) }, first_two);
    assert_eq!(unsafe { scan_range_all(base, 43, &marker()) }, unsafe {
        vec![base.add(3)]
    });
}

#[test]
fn scan_range_all_returns_nothing_without_a_match() {
    let haystack = marked_haystack();
    let base = haystack.as_ptr();

    let absent = Pattern::parse("DE AD BE EE").unwrap();
    assert!(unsafe { scan_range_all(base, haystack.len(), &absent) }.is_empty());

    // A null start and a range shorter than the pattern.
    assert!(unsafe { scan_range_all(std::ptr::null(), haystack.len(), &marker()) }.is_empty());
    assert!(unsafe { scan_range_all(base.add(3), 3, &marker()) }.is_empty());
}

/// Twelve bytes that occur nowhere else in the code of this binary; the
/// pattern below is text and lives in a data section.
#[unsafe(naked)]
extern "C" fn marked_a() {
    std::arch::naked_asm!(
        "ret",
        ".byte 0x4E, 0x65, 0x6F, 0x53, 0x63, 0x61, 0x6E, 0xA7, 0x5D, 0xC2, 0x19, 0xE4",
    )
}

/// The same marker, one byte further in.
#[unsafe(naked)]
extern "C" fn marked_b() {
    std::arch::naked_asm!(
        "nop",
        "ret",
        ".byte 0x4E, 0x65, 0x6F, 0x53, 0x63, 0x61, 0x6E, 0xA7, 0x5D, 0xC2, 0x19, 0xE4",
    )
}

#[test]
fn scan_module_all_reports_every_match_in_the_code() {
    let pat = Pattern::parse("4E 65 6F 53 63 61 6E A7 ?? C2 19 E4").unwrap();
    let mut expected = unsafe {
        vec![
            (marked_a as *const u8).add(1),
            (marked_b as *const u8).add(2),
        ]
    };
    expected.sort();

    let found = unsafe { scan_module_all(main_module(), &pat) };
    assert_eq!(found, expected);
    // The single-match scan returns the lower of the two.
    assert_eq!(
        unsafe { scan_module(main_module(), &pat) },
        Some(expected[0])
    );
}

#[test]
fn scan_module_all_returns_nothing_without_a_match() {
    let absent = Pattern::parse("4E 65 6F 53 63 61 6E A7 5D C2 19 E5").unwrap();
    assert!(unsafe { scan_module_all(main_module(), &absent) }.is_empty());

    // Not a module: the headers do not parse.
    let pat = Pattern::parse("4E 65 6F 53").unwrap();
    assert!(unsafe { scan_module_all(std::ptr::null_mut(), &pat) }.is_empty());
    let mut not_a_module = [0u8; 64];
    let fake = not_a_module.as_mut_ptr() as HMODULE;
    assert!(unsafe { scan_module_all(fake, &pat) }.is_empty());
}
