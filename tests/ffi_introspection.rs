// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

//! FFI coverage for the C entry points that wrap module / PE introspection,
//! signature scanning, relative-reference resolving, and the standalone hook
//! engines (VEH, INT3, mid-function, delay). These thin `extern "C"` shims are
//! exercised here the same way a C consumer would call them: through raw
//! pointers and NULL-terminated strings, including the null / invalid-UTF-8
//! rejection paths.

use neohook::api::*;
use neohook::{HookContext, MidHookHandler};
use std::ffi::{CStr, CString};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc, VirtualFree,
};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;

// --- shared targets ----------------------------------------------------------

#[inline(never)]
extern "system" fn scan_me(a: i32, b: i32) -> i32 {
    std::hint::black_box(a) + std::hint::black_box(b) + std::hint::black_box(7)
}

#[inline(never)]
extern "system" fn scan_detour(_a: i32, _b: i32) -> i32 {
    4242
}

#[inline(never)]
extern "system" fn veh_target() -> u32 {
    std::hint::black_box(1234)
}

extern "system" fn veh_detour() -> u32 {
    9999
}

#[inline(never)]
extern "system" fn int3_target() -> u32 {
    std::hint::black_box(7)
}

extern "system" fn int3_detour() -> u32 {
    77
}

#[inline(never)]
extern "system" fn mid_target(x: u64) -> u64 {
    std::hint::black_box(x).wrapping_add(1)
}

#[inline(never)]
extern "system" fn null_handler_target(x: u64) -> u64 {
    std::hint::black_box(x).wrapping_mul(3)
}

static MID_RAN: AtomicBool = AtomicBool::new(false);

unsafe extern "C" fn mid_handler(_ctx: *mut HookContext) {
    MID_RAN.store(true, Ordering::SeqCst);
}

/// A NUL-terminated C string whose body is not valid UTF-8, used to drive the
/// `CStr::to_str()` rejection branches of the FFI shims.
fn invalid_utf8_cstr() -> &'static CStr {
    c"\xff\xfe"
}

fn kernel32() -> HMODULE {
    let h = unsafe { GetModuleHandleW(windows_sys::core::w!("kernel32.dll")) };
    assert!(!h.is_null(), "kernel32 must be loaded");
    h
}

/// `AddressOfEntryPoint` of the image at `base`, read from its headers.
fn entry_point_from_headers(base: HMODULE) -> *mut u8 {
    let base = base as *mut u8;
    unsafe {
        let nt = base.add(base.add(0x3C).cast::<u32>().read_unaligned() as usize);
        // Signature (4) + file header (20), then 16 bytes into the optional
        // header, for PE32 and PE32+ alike.
        let rva = nt.add(4 + 20 + 16).cast::<u32>().read_unaligned();
        base.add(rva as usize)
    }
}

/// Builds an all-fixed IDA signature from the first `len` bytes at `addr`.
fn signature_from(addr: *const u8, len: usize) -> CString {
    let bytes = unsafe { std::slice::from_raw_parts(addr, len) };
    let ida = bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    CString::new(ida).unwrap()
}

// --- detours_code_from_pointer ----------------------------------------------

#[test]
fn ffi_code_from_pointer_follows_a_thunk_and_rejects_null() {
    unsafe {
        let real = detours_code_from_pointer(scan_me as *const u8);
        assert!(!real.is_null(), "a real code pointer must resolve");

        // `jmp [slot]` with the slot holding the function, as an import thunk.
        let stub = VirtualAlloc(
            ptr::null(),
            4096,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        ) as *mut u8;
        assert!(!stub.is_null());
        let slot = stub.add(16) as *mut usize;
        slot.write(scan_me as *const () as usize);
        stub.write(0xFF);
        stub.add(1).write(0x25);
        #[cfg(target_arch = "x86_64")]
        stub.add(2).cast::<i32>().write_unaligned(10); // slot - (stub + 6)
        #[cfg(target_arch = "x86")]
        stub.add(2).cast::<u32>().write_unaligned(slot as u32);

        let resolved = detours_code_from_pointer(stub);
        assert_ne!(resolved, stub, "the thunk must be followed");
        assert_eq!(resolved, real);
        let call: extern "system" fn(i32, i32) -> i32 = std::mem::transmute(resolved);
        assert_eq!(call(2, 3), 12);

        VirtualFree(stub.cast(), 0, MEM_RELEASE);
        assert!(detours_code_from_pointer(ptr::null()).is_null());
    }
}

// --- module enumeration ------------------------------------------------------

#[test]
fn ffi_enumerate_modules_exposes_fields_and_frees() {
    unsafe {
        let handle = detours_enumerate_modules();
        assert!(!handle.is_null());

        let len = detours_modules_len(handle);
        assert!(len > 0, "the process has at least one module");

        // Every entry must surface a base, a non-empty name, and a plausible size.
        let mut saw_named = false;
        for i in 0..len {
            let base = detours_modules_base(handle, i);
            assert!(!base.is_null());
            let _size = detours_modules_size(handle, i);
            let name = detours_modules_name(handle, i);
            assert!(!name.is_null());
            if !CStr::from_ptr(name).to_bytes().is_empty() {
                saw_named = true;
            }
        }
        assert!(saw_named);

        // Out-of-bounds index is a defined null / zero, not a panic.
        assert!(detours_modules_base(handle, len + 100).is_null());
        assert_eq!(detours_modules_size(handle, len + 100), 0);
        assert!(detours_modules_name(handle, len + 100).is_null());

        detours_modules_free(handle);

        // Null-handle guards.
        assert_eq!(detours_modules_len(ptr::null_mut()), 0);
        assert!(detours_modules_base(ptr::null_mut(), 0).is_null());
        assert_eq!(detours_modules_size(ptr::null_mut(), 0), 0);
        assert!(detours_modules_name(ptr::null_mut(), 0).is_null());
        detours_modules_free(ptr::null_mut()); // no-op, must not crash
    }
}

// --- entry point -------------------------------------------------------------

#[test]
fn ffi_get_entry_point_for_null_and_kernel32() {
    unsafe {
        // Null module => main executable entry point.
        let exe = GetModuleHandleW(ptr::null());
        assert_eq!(
            detours_get_entry_point(ptr::null_mut()),
            entry_point_from_headers(exe)
        );
        // A real module also has an entry point.
        assert_eq!(
            detours_get_entry_point(kernel32() as *mut _),
            entry_point_from_headers(kernel32())
        );
    }
}

// --- exports -----------------------------------------------------------------

#[test]
fn ffi_enumerate_exports_exposes_fields_and_frees() {
    unsafe {
        let handle = detours_enumerate_exports(kernel32() as *mut _);
        assert!(!handle.is_null());

        let len = detours_exports_len(handle);
        assert!(len > 0, "kernel32 exports a lot");

        let mut saw_name = false;
        let mut saw_address = false;
        for i in 0..len {
            let _ord = detours_exports_ordinal(handle, i);
            if !detours_exports_name(handle, i).is_null() {
                saw_name = true;
            }
            if !detours_exports_address(handle, i).is_null() {
                saw_address = true;
            }
            // forwarder is allowed to be null for most entries; just touch it.
            let _ = detours_exports_forwarder(handle, i);
        }
        assert!(saw_name && saw_address);

        // Out-of-bounds.
        assert_eq!(detours_exports_ordinal(handle, len + 100), 0);
        assert!(detours_exports_name(handle, len + 100).is_null());
        assert!(detours_exports_address(handle, len + 100).is_null());
        assert!(detours_exports_forwarder(handle, len + 100).is_null());

        detours_exports_free(handle);

        // Null guards.
        assert_eq!(detours_exports_len(ptr::null_mut()), 0);
        assert_eq!(detours_exports_ordinal(ptr::null_mut(), 0), 0);
        assert!(detours_exports_name(ptr::null_mut(), 0).is_null());
        assert!(detours_exports_address(ptr::null_mut(), 0).is_null());
        assert!(detours_exports_forwarder(ptr::null_mut(), 0).is_null());
        detours_exports_free(ptr::null_mut());
    }
}

#[test]
fn ffi_enumerate_exports_rejects_invalid_module() {
    let mut junk = [0u8; 64];
    unsafe {
        let handle = detours_enumerate_exports(junk.as_mut_ptr() as *mut _);
        assert!(handle.is_null(), "garbage PE headers must be rejected");
    }
}

// --- imports -----------------------------------------------------------------

#[test]
fn ffi_enumerate_imports_exposes_fields_and_frees() {
    let h_exe: HMODULE = unsafe { GetModuleHandleW(ptr::null()) };
    assert!(!h_exe.is_null());
    unsafe {
        let handle = detours_enumerate_imports(h_exe as *mut _);
        assert!(!handle.is_null());

        let len = detours_imports_len(handle);
        assert!(len > 0, "the test exe imports from at least one DLL");

        let mut saw_dll = false;
        for i in 0..len {
            let dll = detours_imports_dll(handle, i);
            assert!(!dll.is_null());
            if !CStr::from_ptr(dll).to_bytes().is_empty() {
                saw_dll = true;
            }
            // A given import is either by-name or by-ordinal.
            let ord = detours_imports_ordinal(handle, i);
            let name = detours_imports_name(handle, i);
            assert!(
                ord != u32::MAX || !name.is_null(),
                "an import must have a name or an ordinal"
            );
            let _ = detours_imports_address(handle, i);
        }
        assert!(saw_dll);

        // Out-of-bounds: ordinal sentinel is u32::MAX.
        assert!(detours_imports_dll(handle, len + 100).is_null());
        assert!(detours_imports_name(handle, len + 100).is_null());
        assert_eq!(detours_imports_ordinal(handle, len + 100), u32::MAX);
        assert!(detours_imports_address(handle, len + 100).is_null());

        detours_imports_free(handle);

        // Null guards.
        assert_eq!(detours_imports_len(ptr::null_mut()), 0);
        assert!(detours_imports_dll(ptr::null_mut(), 0).is_null());
        assert!(detours_imports_name(ptr::null_mut(), 0).is_null());
        assert_eq!(detours_imports_ordinal(ptr::null_mut(), 0), u32::MAX);
        assert!(detours_imports_address(ptr::null_mut(), 0).is_null());
        detours_imports_free(ptr::null_mut());
    }
}

#[test]
fn ffi_enumerate_imports_rejects_invalid_module() {
    let mut junk = [0u8; 64];
    unsafe {
        assert!(detours_enumerate_imports(junk.as_mut_ptr() as *mut _).is_null());
    }
}

// --- find_function / find_function_by_ordinal --------------------------------

#[test]
fn ffi_find_function_resolves_and_guards() {
    let module = CString::new("kernel32.dll").unwrap();
    let func = CString::new("GetProcAddress").unwrap();
    unsafe {
        let expected = GetProcAddress(kernel32(), func.as_ptr().cast()).expect("GetProcAddress");
        assert_eq!(
            detours_find_function(module.as_ptr(), func.as_ptr()),
            expected as usize as *const u8
        );

        // Null guards.
        assert!(detours_find_function(ptr::null(), func.as_ptr()).is_null());
        assert!(detours_find_function(module.as_ptr(), ptr::null()).is_null());

        // Invalid UTF-8 in either argument.
        assert!(detours_find_function(invalid_utf8_cstr().as_ptr(), func.as_ptr()).is_null());
        assert!(detours_find_function(module.as_ptr(), invalid_utf8_cstr().as_ptr()).is_null());

        // Missing export resolves to null.
        let missing = CString::new("NotAnExport_zzz").unwrap();
        assert!(detours_find_function(module.as_ptr(), missing.as_ptr()).is_null());
    }
}

#[test]
fn ffi_find_function_by_ordinal_resolves_and_guards() {
    let module = CString::new("kernel32.dll").unwrap();
    unsafe {
        // Resolve a real ordinal by walking the export table, then look it up.
        let handle = detours_enumerate_exports(kernel32() as *mut _);
        assert!(!handle.is_null());
        let len = detours_exports_len(handle);
        let mut resolved_any = false;
        for i in 0..len {
            if detours_exports_name(handle, i).is_null() {
                continue; // by-ordinal-only entries are fine too, but skip for stability
            }
            if !detours_exports_forwarder(handle, i).is_null() {
                continue; // a forwarder has no code of its own
            }
            let ord = detours_exports_ordinal(handle, i);
            if ord == 0 || ord > u16::MAX as u32 {
                continue;
            }
            let found = detours_find_function_by_ordinal(module.as_ptr(), ord as u16);
            if !found.is_null() {
                // An ordinal is passed to GetProcAddress in place of the name.
                let expected = GetProcAddress(kernel32(), ord as usize as *const u8)
                    .expect("GetProcAddress by ordinal");
                assert_eq!(found, expected as usize as *const u8, "ordinal {ord}");
                assert_eq!(found, detours_exports_address(handle, i));
                resolved_any = true;
                break;
            }
        }
        detours_exports_free(handle);
        assert!(resolved_any, "at least one kernel32 ordinal should resolve");

        // Guards.
        assert!(detours_find_function_by_ordinal(ptr::null(), 1).is_null());
        assert!(detours_find_function_by_ordinal(invalid_utf8_cstr().as_ptr(), 1).is_null());
        // An absurd ordinal does not resolve.
        assert!(detours_find_function_by_ordinal(module.as_ptr(), u16::MAX).is_null());
    }
}

// --- resolve_symbol (dbghelp) ------------------------------------------------

#[test]
fn ffi_resolve_symbol_resolves_export_and_guards() {
    let module = CString::new("kernel32.dll").unwrap();
    let symbol = CString::new("GetProcAddress").unwrap();
    unsafe {
        // Even without a PDB, dbghelp synthesizes export symbols, so this must
        // resolve to the same address as the export resolver.
        let via_sym = detours_resolve_symbol(module.as_ptr(), symbol.as_ptr());
        let via_export = detours_find_function(module.as_ptr(), symbol.as_ptr());
        assert!(
            !via_sym.is_null(),
            "a known export must resolve via dbghelp"
        );
        assert_eq!(via_sym, via_export, "symbol must match the export address");

        // Null / invalid-UTF-8 / unknown guards.
        assert!(detours_resolve_symbol(ptr::null(), symbol.as_ptr()).is_null());
        assert!(detours_resolve_symbol(module.as_ptr(), ptr::null()).is_null());
        assert!(detours_resolve_symbol(invalid_utf8_cstr().as_ptr(), symbol.as_ptr()).is_null());
        assert!(detours_resolve_symbol(module.as_ptr(), invalid_utf8_cstr().as_ptr()).is_null());
        let missing = CString::new("NotASymbol_zzz").unwrap();
        assert!(detours_resolve_symbol(module.as_ptr(), missing.as_ptr()).is_null());
    }
}

// --- scanning ----------------------------------------------------------------

#[test]
fn ffi_scan_range_finds_local_function_and_guards() {
    let target = scan_me as *const u8;
    let sig = signature_from(target, 16);
    unsafe {
        let found = detours_scan_range(target, 256, sig.as_ptr());
        assert_eq!(found, target);

        // A match that is not at the start of the range.
        let mut haystack = [0x90u8; 128];
        haystack[37..41].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let needle = CString::new("DE AD ? EF").unwrap();
        assert_eq!(
            detours_scan_range(haystack.as_ptr(), haystack.len(), needle.as_ptr()),
            haystack.as_ptr().add(37)
        );
        // Not found when the range ends inside the match.
        assert!(detours_scan_range(haystack.as_ptr(), 40, needle.as_ptr()).is_null());

        // Guards: null start, null pattern, invalid utf8, bad signature.
        assert!(detours_scan_range(ptr::null(), 256, sig.as_ptr()).is_null());
        assert!(detours_scan_range(target, 256, ptr::null()).is_null());
        assert!(detours_scan_range(target, 256, invalid_utf8_cstr().as_ptr()).is_null());
        let bad = CString::new("48 ZZ").unwrap();
        assert!(detours_scan_range(target, 256, bad.as_ptr()).is_null());
    }
}

#[test]
fn ffi_scan_module_finds_local_function_and_guards() {
    let h_exe: HMODULE = unsafe { GetModuleHandleW(ptr::null()) };
    let target = scan_me as *const u8;
    let sig = signature_from(target, 24);
    unsafe {
        let found = detours_scan_module(h_exe as *mut _, sig.as_ptr());
        assert_eq!(found, target);

        assert!(detours_scan_module(h_exe as *mut _, ptr::null()).is_null());
        assert!(detours_scan_module(h_exe as *mut _, invalid_utf8_cstr().as_ptr()).is_null());
        let bad = CString::new("48 ZZ").unwrap();
        assert!(detours_scan_module(h_exe as *mut _, bad.as_ptr()).is_null());
    }
}

#[test]
fn ffi_scan_module_by_name_finds_kernel32_export_and_guards() {
    let module = CString::new("kernel32.dll").unwrap();
    let target = neohook::find_function("kernel32.dll", "GetProcAddress").unwrap();
    let sig = signature_from(target, 12);
    unsafe {
        let found = detours_scan_module_by_name(module.as_ptr(), sig.as_ptr());
        assert_eq!(found, target);

        assert!(detours_scan_module_by_name(ptr::null(), sig.as_ptr()).is_null());
        assert!(detours_scan_module_by_name(module.as_ptr(), ptr::null()).is_null());
        assert!(detours_scan_module_by_name(invalid_utf8_cstr().as_ptr(), sig.as_ptr()).is_null());
        assert!(
            detours_scan_module_by_name(module.as_ptr(), invalid_utf8_cstr().as_ptr()).is_null()
        );
        let bad = CString::new("48 ZZ").unwrap();
        assert!(detours_scan_module_by_name(module.as_ptr(), bad.as_ptr()).is_null());
    }
}

// --- attach_pattern / attach_export (transaction shims) ----------------------

#[test]
fn ffi_attach_pattern_end_to_end_and_guards() {
    use std::sync::OnceLock;
    type AddFn = extern "system" fn(i32, i32) -> i32;
    static ORIG: OnceLock<AddFn> = OnceLock::new();

    extern "system" fn detour(a: i32, b: i32) -> i32 {
        ORIG.get().unwrap()(a, b) * 10
    }

    let mut buf = [0u16; 1024];
    let len = unsafe {
        windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW(
            ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
        )
    };
    let full = String::from_utf16_lossy(&buf[..len as usize]);
    let module_name = full.rsplit(['\\', '/']).next().unwrap().to_string();
    let module = CString::new(module_name).unwrap();

    let target = scan_me as *const u8;
    let sig = signature_from(target, 24);

    assert_eq!(scan_me(2, 3), 12); // 2 + 3 + 7

    unsafe {
        let tx = detours_transaction_begin();
        detours_transaction_update_all_threads(tx);
        let tramp = detours_transaction_attach_pattern(
            tx,
            module.as_ptr(),
            sig.as_ptr(),
            detour as *const u8,
        );
        assert!(!tramp.is_null());
        ORIG.set(std::mem::transmute::<*mut u8, AddFn>(tramp))
            .unwrap();
        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());

        assert_eq!(scan_me(2, 3), 120, "(2 + 3 + 7) * 10 via the patched body");

        detours_handle_unhook_and_free(handle);
        assert_eq!(scan_me(2, 3), 12, "restored");

        // Guards.
        assert!(
            detours_transaction_attach_pattern(
                ptr::null_mut(),
                module.as_ptr(),
                sig.as_ptr(),
                scan_detour as *const u8
            )
            .is_null()
        );
        let tx2 = detours_transaction_begin();
        assert!(
            detours_transaction_attach_pattern(
                tx2,
                invalid_utf8_cstr().as_ptr(),
                sig.as_ptr(),
                scan_detour as *const u8
            )
            .is_null()
        );
        assert!(
            detours_transaction_attach_pattern(
                tx2,
                module.as_ptr(),
                invalid_utf8_cstr().as_ptr(),
                scan_detour as *const u8
            )
            .is_null()
        );
        detours_transaction_abort(tx2);
    }
}

#[test]
fn ffi_attach_export_guards() {
    let module = CString::new("kernel32.dll").unwrap();
    let func = CString::new("GetProcAddress").unwrap();
    unsafe {
        // Null tx / null strings.
        assert!(
            detours_transaction_attach_export(
                ptr::null_mut(),
                module.as_ptr(),
                func.as_ptr(),
                scan_detour as *const u8
            )
            .is_null()
        );

        let tx = detours_transaction_begin();
        assert!(
            detours_transaction_attach_export(
                tx,
                invalid_utf8_cstr().as_ptr(),
                func.as_ptr(),
                scan_detour as *const u8
            )
            .is_null()
        );
        assert!(
            detours_transaction_attach_export(
                tx,
                module.as_ptr(),
                invalid_utf8_cstr().as_ptr(),
                scan_detour as *const u8
            )
            .is_null()
        );
        // Unknown export => null.
        let missing = CString::new("NoSuchExport_zzz").unwrap();
        assert!(
            detours_transaction_attach_export(
                tx,
                module.as_ptr(),
                missing.as_ptr(),
                scan_detour as *const u8
            )
            .is_null()
        );
        detours_transaction_abort(tx);
    }
}

// --- resolve -----------------------------------------------------------------

#[test]
fn ffi_resolve_call_and_rip_relative_guard_on_null() {
    unsafe {
        // Null / non-branch input resolves to null rather than crashing.
        assert!(detours_resolve_call_target(ptr::null()).is_null());
        assert!(detours_resolve_rip_relative(ptr::null()).is_null());
    }
}

#[test]
fn ffi_resolve_relative_decodes_a_synthetic_call() {
    // E8 rel32: a 5-byte near call whose displacement is +0 lands right after it.
    let code = [0xE8u8, 0x00, 0x00, 0x00, 0x00];
    unsafe {
        let target = detours_resolve_relative(code.as_ptr(), 1, 5);
        assert_eq!(target, code.as_ptr().add(5));

        // And the decoder path resolves the same near call.
        let decoded = detours_resolve_call_target(code.as_ptr());
        assert_eq!(decoded, code.as_ptr().add(5));
    }
}

// --- VEH ---------------------------------------------------------------------

#[test]
fn ffi_veh_install_redirects_and_unhooks() {
    fn call() -> u32 {
        let f = std::hint::black_box(veh_target as extern "system" fn() -> u32);
        f()
    }
    assert_eq!(call(), 1234);
    unsafe {
        let hook = detours_veh_install(veh_target as *const u8, veh_detour as *const u8);
        assert!(!hook.is_null());
        assert_eq!(call(), 9999, "VEH detour should win");
        assert_eq!(detours_veh_unhook(hook), 1);
        assert_eq!(call(), 1234, "restored after unhook");

        // Null guards.
        assert!(detours_veh_install(ptr::null(), veh_detour as *const u8).is_null());
        assert_eq!(detours_veh_unhook(ptr::null_mut()), 0);
    }
}

// --- INT3 --------------------------------------------------------------------

#[test]
fn ffi_int3_install_redirects_and_unhooks() {
    fn call() -> u32 {
        let f = std::hint::black_box(int3_target as extern "system" fn() -> u32);
        f()
    }
    assert_eq!(call(), 7);
    unsafe {
        let hook = detours_int3_install(int3_target as *const u8, int3_detour as *const u8);
        assert!(!hook.is_null());
        assert_eq!(call(), 77, "INT3 detour should win");
        assert_eq!(detours_int3_unhook(hook), 1);
        assert_eq!(call(), 7, "restored after unhook");

        // Null guard on unhook.
        assert_eq!(detours_int3_unhook(ptr::null_mut()), 0);
    }
}

// --- VEH / INT3 call-original gateways ---------------------------------------

#[test]
fn ffi_veh_install_with_original_forwards_and_guards() {
    use std::sync::OnceLock;

    #[inline(never)]
    extern "system" fn base() -> u32 {
        std::hint::black_box(200)
    }
    type Fn = extern "system" fn() -> u32;
    static ORIG: OnceLock<Fn> = OnceLock::new();
    extern "system" fn det() -> u32 {
        ORIG.get().unwrap()() + 1
    }
    fn call() -> u32 {
        std::hint::black_box(base as Fn)()
    }

    assert_eq!(call(), 200);
    unsafe {
        let hook = detours_veh_install_with_original(base as *const u8, det as *const u8);
        assert!(!hook.is_null());
        let orig = detours_veh_original(hook);
        assert!(!orig.is_null(), "gateway pointer must be exposed");
        ORIG.set(std::mem::transmute::<*const u8, Fn>(orig)).ok();

        assert_eq!(
            call(),
            201,
            "detour forwarded to the original via the gateway"
        );
        assert_eq!(detours_veh_unhook(hook), 1);
        assert_eq!(call(), 200, "restored after unhook");

        // Null guards.
        assert!(detours_veh_original(ptr::null()).is_null());
        assert!(detours_veh_install_with_original(ptr::null(), det as *const u8).is_null());
    }
}

#[test]
fn ffi_int3_install_with_original_forwards_and_guards() {
    use std::sync::OnceLock;

    #[inline(never)]
    extern "system" fn base() -> u32 {
        std::hint::black_box(300)
    }
    type Fn = extern "system" fn() -> u32;
    static ORIG: OnceLock<Fn> = OnceLock::new();
    extern "system" fn det() -> u32 {
        ORIG.get().unwrap()() + 1
    }
    fn call() -> u32 {
        std::hint::black_box(base as Fn)()
    }

    assert_eq!(call(), 300);
    unsafe {
        let hook = detours_int3_install_with_original(base as *const u8, det as *const u8);
        assert!(!hook.is_null());
        let orig = detours_int3_original(hook);
        assert!(!orig.is_null(), "gateway pointer must be exposed");
        ORIG.set(std::mem::transmute::<*const u8, Fn>(orig)).ok();

        assert_eq!(
            call(),
            301,
            "detour forwarded to the original via the gateway"
        );
        assert_eq!(detours_int3_unhook(hook), 1);
        assert_eq!(call(), 300, "restored after unhook");

        // Null guards.
        assert!(detours_int3_original(ptr::null()).is_null());
        assert!(detours_int3_install_with_original(ptr::null(), det as *const u8).is_null());
    }
}

// --- mid-function ------------------------------------------------------------

#[test]
fn ffi_midhook_install_runs_handler_and_unhooks() {
    MID_RAN.store(false, Ordering::SeqCst);
    let handler: MidHookHandler = mid_handler;
    unsafe {
        let hook = detours_midhook_install(mid_target as *const u8, Some(handler));
        assert!(!hook.is_null());

        let _ = mid_target(41);
        assert!(MID_RAN.load(Ordering::SeqCst), "handler must fire");

        assert_eq!(detours_midhook_unhook(hook), 1);

        MID_RAN.store(false, Ordering::SeqCst);
        let _ = mid_target(41);
        assert!(
            !MID_RAN.load(Ordering::SeqCst),
            "handler must not fire after unhook"
        );

        // Null guards.
        assert!(detours_midhook_install(ptr::null(), Some(handler)).is_null());
        assert_eq!(detours_midhook_unhook(ptr::null_mut()), 0);
    }
}

#[test]
fn ffi_midhook_install_rejects_null_handler() {
    // C callers can pass NULL for the handler; it must be rejected instead of
    // installing a hook that jumps to address zero.
    let install: unsafe extern "C" fn(*const u8, usize) -> *mut core::ffi::c_void =
        unsafe { core::mem::transmute(detours_midhook_install as *const ()) };
    let hook = unsafe { install(null_handler_target as *const u8, 0) };
    if !hook.is_null() {
        // Remove the bogus hook before failing so other tests are unaffected.
        unsafe { detours_midhook_unhook(hook.cast()) };
    }
    assert!(hook.is_null(), "a null handler must be rejected");
}

// --- delay / on-load ---------------------------------------------------------

extern "system" fn muldiv_detour(_number: i32, _numerator: i32, _denominator: i32) -> i32 {
    4242
}

#[test]
fn ffi_delay_register_for_loaded_module_and_guards() {
    // kernel32 is already loaded, so the delay hook installs immediately and
    // reports active. Nothing but this test calls MulDiv.
    let module = CString::new("kernel32.dll").unwrap();
    let func = CString::new("MulDiv").unwrap();
    unsafe {
        let muldiv = GetProcAddress(kernel32(), func.as_ptr().cast()).expect("MulDiv");
        let muldiv: extern "system" fn(i32, i32, i32) -> i32 = std::mem::transmute(muldiv);
        assert_eq!(muldiv(6, 4, 3), 8);

        let hook =
            detours_delay_register(module.as_ptr(), func.as_ptr(), muldiv_detour as *const u8);
        // Registration against an already-loaded module should succeed.
        assert!(!hook.is_null());
        assert_eq!(detours_delay_is_active(hook), 1, "loaded module => active");
        assert_eq!(muldiv(6, 4, 3), 4242);
        assert_eq!(detours_delay_unhook(hook), 1);
        assert_eq!(muldiv(6, 4, 3), 8, "restored");

        // Guards.
        assert!(
            detours_delay_register(ptr::null(), func.as_ptr(), scan_detour as *const u8).is_null()
        );
        assert!(
            detours_delay_register(module.as_ptr(), ptr::null(), scan_detour as *const u8)
                .is_null()
        );
        assert!(
            detours_delay_register(
                invalid_utf8_cstr().as_ptr(),
                func.as_ptr(),
                scan_detour as *const u8
            )
            .is_null()
        );
        assert!(
            detours_delay_register(
                module.as_ptr(),
                invalid_utf8_cstr().as_ptr(),
                scan_detour as *const u8
            )
            .is_null()
        );
        assert_eq!(detours_delay_is_active(ptr::null()), 0);
        assert_eq!(detours_delay_unhook(ptr::null_mut()), 0);
    }
}

// --- transaction detach via FFI ---------------------------------------------

#[test]
fn ffi_transaction_detach_guards() {
    unsafe {
        // Null tx / null handle are rejected.
        assert_eq!(
            detours_transaction_detach(ptr::null_mut(), ptr::null_mut(), 0),
            0
        );
        let tx = detours_transaction_begin();
        assert_eq!(detours_transaction_detach(tx, ptr::null_mut(), 0), 0);
        detours_transaction_abort(tx);
    }
}

// --- set_enabled / is_enabled out-of-bounds ----------------------------------

#[test]
fn ffi_handle_enable_helpers_guard_oob_and_null() {
    unsafe {
        let tx = detours_transaction_begin();
        let tramp = detours_transaction_attach(tx, scan_me as *mut u8, scan_detour as *const u8);
        assert!(!tramp.is_null());
        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());

        // Valid round-trip.
        assert_eq!(detours_handle_is_enabled(handle, 0), 1);
        assert_eq!(scan_me(2, 3), 4242);
        assert_eq!(detours_handle_set_enabled(handle, 0, 0), 1);
        assert_eq!(detours_handle_is_enabled(handle, 0), 0);
        assert_eq!(scan_me(2, 3), 12, "a disabled hook leaves the target alone");
        assert_eq!(detours_handle_set_enabled(handle, 0, 1), 1);
        assert_eq!(detours_handle_is_enabled(handle, 0), 1);
        assert_eq!(scan_me(2, 3), 4242);

        // Out-of-bounds index.
        assert_eq!(detours_handle_set_enabled(handle, 99, 1), 0);
        assert_eq!(detours_handle_is_enabled(handle, 99), 0);

        // Null handle.
        assert_eq!(detours_handle_set_enabled(ptr::null_mut(), 0, 1), 0);
        assert_eq!(detours_handle_is_enabled(ptr::null_mut(), 0), 0);

        detours_handle_unhook_and_free(handle);
        assert_eq!(scan_me(2, 3), 12);
    }
}

// --- signature inference -------------------------------------------------------

#[test]
fn ffi_infer_signature_rejects_null_arguments() {
    let mut sig = std::mem::MaybeUninit::<DetoursSignature>::uninit();
    let target = scan_me as *const u8;
    unsafe {
        assert_eq!(detours_infer_signature(ptr::null(), sig.as_mut_ptr()), 0);
        assert_eq!(detours_infer_signature(target, ptr::null_mut()), 0);
        assert_eq!(
            detours_infer_signature_by_name(ptr::null(), c"MulDiv".as_ptr(), sig.as_mut_ptr()),
            0
        );
        assert_eq!(
            detours_infer_signature_by_name(
                c"kernel32.dll".as_ptr(),
                c"NoSuchExportAnywhere".as_ptr(),
                sig.as_mut_ptr()
            ),
            0
        );
    }
}

#[test]
fn ffi_infer_signature_fills_the_struct() {
    let mut sig = std::mem::MaybeUninit::<DetoursSignature>::uninit();
    let ok = unsafe {
        detours_infer_signature_by_name(
            c"kernel32.dll".as_ptr(),
            c"MulDiv".as_ptr(),
            sig.as_mut_ptr(),
        )
    };
    assert_eq!(ok, 1);
    let sig = unsafe { sig.assume_init() };
    assert_eq!(sig.arg_count, 3);
    assert_eq!(sig.truncated, 0);
    assert_eq!(sig.has_return, 1);
    assert_eq!(sig.returns, DETOURS_VALUE_KIND_INT32);
    for arg in &sig.args[..3] {
        assert_eq!(arg.kind, DETOURS_VALUE_KIND_INT32);
    }

    #[cfg(target_arch = "x86_64")]
    {
        assert_eq!(sig.convention, DETOURS_CONVENTION_WIN64);
        let name = unsafe { CStr::from_ptr(sig.args[0].register_name.as_ptr()) };
        assert_eq!(name.to_str().unwrap(), "rcx");
        assert_eq!(sig.args[0].on_stack, 0);
    }
    #[cfg(target_arch = "x86")]
    {
        assert_eq!(sig.convention, DETOURS_CONVENTION_STDCALL);
        assert_eq!(sig.stack_cleanup, 12);
        assert_eq!(sig.args[0].on_stack, 1);
        assert_eq!(sig.args[0].stack_offset, 4);
        assert_eq!(sig.args[0].register_name[0], 0);
    }
}

// --- hook detection --------------------------------------------------------------

#[inline(never)]
extern "system" fn detect_target(a: u32) -> u32 {
    std::hint::black_box(a).wrapping_mul(13)
}

#[inline(never)]
extern "system" fn detect_detour(a: u32) -> u32 {
    std::hint::black_box(a).wrapping_add(1)
}

#[test]
fn ffi_check_function_and_export() {
    let mut out = std::mem::MaybeUninit::<DetoursDetectedHook>::uninit();
    unsafe {
        assert_eq!(detours_check_function(ptr::null(), out.as_mut_ptr()), -1);
        assert_eq!(
            detours_check_function(detect_target as *const u8, ptr::null_mut()),
            -1
        );
        assert_eq!(
            detours_check_function(detect_target as *const u8, out.as_mut_ptr()),
            0,
            "clean before the hook"
        );
        assert_eq!(
            detours_check_export(
                c"kernel32.dll".as_ptr(),
                c"GetTickCount".as_ptr(),
                out.as_mut_ptr()
            ),
            0
        );
        assert_eq!(
            detours_check_export(
                c"kernel32.dll".as_ptr(),
                c"NoSuchExportAnywhere".as_ptr(),
                out.as_mut_ptr()
            ),
            -1
        );
    }

    let mut tx = neohook::DetourTransaction::begin();
    tx.attach(detect_target as *mut u8, detect_detour as *const u8)
        .expect("attach");
    let hooks = tx.commit().expect("commit");
    let found = unsafe { detours_check_function(detect_target as *const u8, out.as_mut_ptr()) };
    drop(hooks);

    assert_eq!(found, 1);
    let hook = unsafe { out.assume_init() };
    assert_eq!(hook.kind, DETOURS_DETECTED_INLINE_JUMP);
    assert_eq!(hook.destination, unsafe {
        neohook::detour_code_from_pointer(detect_detour as *const u8)
    } as *const u8);
    let exe = std::env::current_exe().unwrap();
    let module = unsafe { CStr::from_ptr(hook.destination_module.as_ptr()) };
    assert_eq!(
        module.to_str().unwrap(),
        exe.file_name().unwrap().to_str().unwrap()
    );
}

#[test]
fn ffi_scan_module_hooks() {
    unsafe {
        assert!(detours_scan_module_hooks(ptr::null()).is_null());
        assert!(detours_scan_module_hooks(c"no_such_module_here.dll".as_ptr()).is_null());
        assert_eq!(detours_detected_hooks_len(ptr::null_mut()), 0);
        detours_detected_hooks_free(ptr::null_mut());
    }

    let exe = std::env::current_exe().unwrap();
    let name = CString::new(exe.file_name().unwrap().to_str().unwrap()).unwrap();
    let handle = unsafe { detours_scan_module_hooks(name.as_ptr()) };
    assert!(!handle.is_null());
    let mut out = std::mem::MaybeUninit::<DetoursDetectedHook>::uninit();
    unsafe {
        assert_eq!(
            detours_detected_hooks_len(handle),
            0,
            "nothing hooks the test binary"
        );
        assert_eq!(detours_detected_hooks_get(handle, 0, out.as_mut_ptr()), 0);
        detours_detected_hooks_free(handle);
    }

    // Redirect an import of the test binary and scan again. Calling the
    // function here makes the binary import it from kernel32.
    extern "system" fn pid_detour() -> u32 {
        4242
    }
    assert_ne!(unsafe { GetCurrentProcessId() }, 0);
    let h_exe: HMODULE = unsafe { GetModuleHandleW(ptr::null()) };
    let mut tx = neohook::DetourTransaction::begin();
    tx.attach_iat(
        h_exe,
        "KERNEL32.dll",
        "GetCurrentProcessId",
        pid_detour as *const u8,
    )
    .expect("attach_iat");
    let hooks = tx.commit().expect("commit");
    let handle = unsafe { detours_scan_module_hooks(name.as_ptr()) };
    drop(hooks);

    assert!(!handle.is_null());
    unsafe {
        assert_eq!(detours_detected_hooks_len(handle), 1);
        assert_eq!(detours_detected_hooks_get(handle, 0, ptr::null_mut()), 0);
        assert_eq!(detours_detected_hooks_get(handle, 1, out.as_mut_ptr()), 0);
        assert_eq!(detours_detected_hooks_get(handle, 0, out.as_mut_ptr()), 1);
        detours_detected_hooks_free(handle);

        let hook = out.assume_init();
        assert_eq!(hook.kind, DETOURS_DETECTED_IMPORT_REDIRECT);
        assert_eq!(hook.destination, pid_detour as *const u8);
        let function = CStr::from_ptr(hook.function.as_ptr()).to_str().unwrap();
        assert!(function.ends_with("!GetCurrentProcessId"), "{function}");
        let module = CStr::from_ptr(hook.destination_module.as_ptr());
        assert_eq!(module.to_bytes(), name.as_bytes());
    }
}
