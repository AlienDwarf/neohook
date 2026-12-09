// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The attach entry points of the C API that the other FFI tests do not call:
//! redirect-only, hot-patch, EAT and export hooks, plus `detours_reclaim`.

#![cfg(windows)]

use neohook::api::*;
use neohook::detour_code_from_pointer;
use std::arch::naked_asm;
use std::ffi::CStr;
use std::hint::black_box;
use std::ptr;
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_FREE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE,
    VirtualAlloc, VirtualQuery,
};

type Plain = extern "C" fn() -> u32;

/// Returns 7, followed by padding.
#[unsafe(naked)]
extern "C" fn plain_target() -> u32 {
    naked_asm!("mov eax, 7", "ret", ".fill 16, 1, 0xCC")
}

extern "C" fn plain_detour() -> u32 {
    black_box(99)
}

fn call(target: Plain) -> u32 {
    black_box(target)()
}

fn bytes(code: *const u8, len: usize) -> Vec<u8> {
    unsafe { std::slice::from_raw_parts(code, len).to_vec() }
}

const PAGE: usize = 4096;
/// Offset of the function inside a code page.
const ENTRY: usize = 64;
/// Offset of a detour in the same page, within rel32 reach.
const NEAR_DETOUR: usize = 256;

/// `mov eax, 42; ret`
const FUNCTION: [u8; 6] = [0xB8, 42, 0, 0, 0, 0xC3];
/// `mov eax, 7; ret`
const DETOUR: [u8; 6] = [0xB8, 7, 0, 0, 0, 0xC3];

/// Builds an executable page of `int3` that holds the function at [`ENTRY`]
/// and a detour at [`NEAR_DETOUR`]. The page is never freed.
fn code_page() -> *mut u8 {
    unsafe {
        let page = VirtualAlloc(
            ptr::null(),
            PAGE,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        ) as *mut u8;
        assert!(!page.is_null());
        ptr::write_bytes(page, 0xCC, PAGE);
        ptr::copy_nonoverlapping(FUNCTION.as_ptr(), page.add(ENTRY), FUNCTION.len());
        ptr::copy_nonoverlapping(DETOUR.as_ptr(), page.add(NEAR_DETOUR), DETOUR.len());
        page
    }
}

fn call_page(page: *mut u8) -> u32 {
    let function: Plain = unsafe { std::mem::transmute(page.add(ENTRY)) };
    call(function)
}

fn module(name: &CStr) -> HMODULE {
    let handle = unsafe { GetModuleHandleA(name.as_ptr().cast()) };
    assert!(!handle.is_null(), "{name:?} is loaded");
    handle
}

fn export(module: HMODULE, name: &CStr) -> *const u8 {
    unsafe { GetProcAddress(module, name.as_ptr().cast()) }
        .unwrap_or_else(|| panic!("{name:?} not exported")) as *const u8
}

// --- redirect-only -----------------------------------------------------------

#[test]
fn ffi_attach_patch_redirects_and_restores() {
    let target = plain_target as *const () as *mut u8;
    let code = unsafe { detour_code_from_pointer(target.cast_const()) };
    let before = bytes(code, 16);
    assert_eq!(call(plain_target), 7);

    unsafe {
        let tx = detours_transaction_begin();
        assert!(!tx.is_null());
        assert_eq!(
            detours_transaction_attach_patch(tx, target, plain_detour as *const u8),
            1
        );
        assert_eq!(
            call(plain_target),
            7,
            "nothing is patched before the commit"
        );
        assert_eq!(bytes(code, 16), before);

        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());
        assert_eq!(detours_handle_len(handle), 1);
        assert_eq!(call(plain_target), 99);
        assert_ne!(bytes(code, 16), before);
        // A redirect-only hook has no trampoline.
        assert!(detours_handle_get_original_ptr(handle, 0).is_null());

        assert_eq!(detours_handle_unhook_and_free(handle), 1);
    }
    assert_eq!(call(plain_target), 7);
    assert_eq!(bytes(code, 16), before);
}

#[test]
fn ffi_attach_patch_rejects_null_and_hooked_targets() {
    let page = code_page();
    let entry = unsafe { page.add(ENTRY) };
    let detour = unsafe { page.add(NEAR_DETOUR) };

    unsafe {
        assert_eq!(
            detours_transaction_attach_patch(ptr::null_mut(), entry, detour),
            0
        );

        let tx = detours_transaction_begin();
        assert_eq!(
            detours_transaction_attach_patch(tx, ptr::null_mut(), detour),
            0
        );
        assert_eq!(detours_transaction_attach_patch(tx, entry, ptr::null()), 0);
        assert_eq!(detours_transaction_attach_patch(tx, entry, detour), 1);
        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());
        assert_eq!(
            detours_handle_len(handle),
            1,
            "only the valid attach queued"
        );
        assert_eq!(call_page(page), 7);
        let patched = bytes(page, PAGE);

        // The function already carries an inline hook.
        let tx = detours_transaction_begin();
        assert_eq!(
            detours_transaction_attach_patch(tx, entry, plain_detour as *const u8),
            0
        );
        let refused = detours_transaction_commit(tx);
        assert!(!refused.is_null());
        assert_eq!(detours_handle_len(refused), 0);
        assert_eq!(detours_handle_unhook_and_free(refused), 1);
        assert_eq!(bytes(page, PAGE), patched);
        assert_eq!(call_page(page), 7);

        assert_eq!(detours_handle_unhook_and_free(handle), 1);
    }
    assert_eq!(call_page(page), 42);
}

// --- hot-patch ---------------------------------------------------------------

#[test]
fn ffi_attach_hotpatch_redirects_and_returns_a_trampoline() {
    let page = code_page();
    let before = bytes(page, PAGE);
    let entry = unsafe { page.add(ENTRY) };
    let detour = unsafe { page.add(NEAR_DETOUR) };

    unsafe {
        let tx = detours_transaction_begin();
        assert!(!tx.is_null());
        let trampoline = detours_transaction_attach_hotpatch(tx, entry, detour);
        assert!(!trampoline.is_null());
        assert_eq!(bytes(page, PAGE), before, "the commit writes the jumps");

        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());
        assert_eq!(detours_handle_len(handle), 1);
        assert_eq!(
            detours_handle_get_original_ptr(handle, 0),
            trampoline.cast_const()
        );

        // A near jump in the padding and a short jump back to it at the entry.
        let after = bytes(page, PAGE);
        let rel = (NEAR_DETOUR - ENTRY) as i32;
        assert_eq!(after[ENTRY - 5], 0xE9);
        assert_eq!(after[ENTRY - 4..ENTRY], rel.to_le_bytes());
        assert_eq!(after[ENTRY..ENTRY + 2], [0xEB, 0xF9]);
        assert_eq!(after[..ENTRY - 5], before[..ENTRY - 5]);
        assert_eq!(after[ENTRY + 2..], before[ENTRY + 2..]);

        assert_eq!(call_page(page), 7);
        let original: Plain = std::mem::transmute(trampoline);
        assert_eq!(call(original), 42);

        assert_eq!(detours_handle_unhook_and_free(handle), 1);
    }
    assert_eq!(bytes(page, PAGE), before);
    assert_eq!(call_page(page), 42);
}

#[test]
fn ffi_attach_hotpatch_rejects_null_tx_and_missing_padding() {
    let page = code_page();
    // A `ret` three bytes in front of the entry leaves too little padding.
    unsafe { *page.add(ENTRY - 3) = 0xC3 };
    let before = bytes(page, PAGE);
    let entry = unsafe { page.add(ENTRY) };
    let detour = unsafe { page.add(NEAR_DETOUR) };

    unsafe {
        assert!(detours_transaction_attach_hotpatch(ptr::null_mut(), entry, detour).is_null());

        let tx = detours_transaction_begin();
        assert!(detours_transaction_attach_hotpatch(tx, entry, detour).is_null());
        assert!(detours_transaction_attach_hotpatch(tx, ptr::null_mut(), detour).is_null());
        assert!(detours_transaction_attach_hotpatch(tx, entry, ptr::null()).is_null());

        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());
        assert_eq!(detours_handle_len(handle), 0);
        assert_eq!(detours_handle_unhook_and_free(handle), 1);
    }
    assert_eq!(bytes(page, PAGE), before);
    assert_eq!(call_page(page), 42);
}

// --- EAT ---------------------------------------------------------------------

const EAT_EXPORT: &CStr = c"RtlGetCurrentProcessorNumber";

unsafe extern "system" fn processor_detour() -> u32 {
    4242
}

#[test]
fn ffi_attach_eat_redirects_getprocaddress_and_restores() {
    let ntdll = module(c"ntdll.dll");
    let original = export(ntdll, EAT_EXPORT);

    unsafe {
        let tx = detours_transaction_begin();
        assert!(!tx.is_null());
        assert_eq!(
            detours_transaction_attach_eat(
                tx,
                ntdll.cast(),
                EAT_EXPORT.as_ptr(),
                processor_detour as *const u8,
            ),
            1
        );
        assert_eq!(
            export(ntdll, EAT_EXPORT),
            original,
            "the slot changes on commit"
        );

        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());
        assert_eq!(detours_handle_len(handle), 1);

        // A fresh lookup lands on the detour, directly or through a stub.
        let hooked = export(ntdll, EAT_EXPORT);
        assert_ne!(hooked, original);
        let hooked: unsafe extern "system" fn() -> u32 = std::mem::transmute(hooked);
        assert_eq!(hooked(), 4242);
        assert_eq!(detours_handle_get_original_ptr(handle, 0), original);

        assert_eq!(detours_handle_unhook_and_free(handle), 1);
    }
    assert_eq!(export(ntdll, EAT_EXPORT), original);
}

#[test]
fn ffi_attach_eat_rejects_null_arguments_and_missing_exports() {
    let ntdll = module(c"ntdll.dll");
    let original = export(ntdll, EAT_EXPORT);
    let detour = processor_detour as *const u8;

    unsafe {
        assert_eq!(
            detours_transaction_attach_eat(
                ptr::null_mut(),
                ntdll.cast(),
                EAT_EXPORT.as_ptr(),
                detour
            ),
            0
        );

        let tx = detours_transaction_begin();
        assert_eq!(
            detours_transaction_attach_eat(tx, ntdll.cast(), ptr::null(), detour),
            0
        );
        assert_eq!(
            detours_transaction_attach_eat(tx, ntdll.cast(), EAT_EXPORT.as_ptr(), ptr::null()),
            0
        );
        assert_eq!(
            detours_transaction_attach_eat(tx, ptr::null_mut(), EAT_EXPORT.as_ptr(), detour),
            0
        );
        assert_eq!(
            detours_transaction_attach_eat(
                tx,
                ntdll.cast(),
                c"DefinitelyNotARealExport_123".as_ptr(),
                detour
            ),
            0
        );

        // Nothing was queued.
        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());
        assert_eq!(detours_handle_len(handle), 0);
        assert_eq!(detours_handle_unhook_and_free(handle), 1);
    }
    assert_eq!(export(ntdll, EAT_EXPORT), original);
}

// --- export ------------------------------------------------------------------

type MulDiv = unsafe extern "system" fn(i32, i32, i32) -> i32;

unsafe extern "system" fn mul_div_detour(_a: i32, _b: i32, _c: i32) -> i32 {
    black_box(-777)
}

#[test]
fn ffi_attach_export_hooks_the_function_body() {
    // Resolved before the hook: the inline patch reaches every caller.
    let mul_div = export(module(c"kernel32.dll"), c"MulDiv");
    let mul_div: MulDiv = unsafe { std::mem::transmute(mul_div) };
    assert_eq!(unsafe { black_box(mul_div)(6, 7, 2) }, 21);

    unsafe {
        let tx = detours_transaction_begin();
        assert!(!tx.is_null());
        let trampoline = detours_transaction_attach_export(
            tx,
            c"kernel32.dll".as_ptr(),
            c"MulDiv".as_ptr(),
            mul_div_detour as *const u8,
        );
        assert!(!trampoline.is_null());
        assert_eq!(black_box(mul_div)(6, 7, 2), 21, "queued only");

        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());
        assert_eq!(detours_handle_len(handle), 1);
        assert_eq!(black_box(mul_div)(6, 7, 2), -777);

        assert_eq!(
            detours_handle_get_original_ptr(handle, 0),
            trampoline.cast_const()
        );
        let original: MulDiv = std::mem::transmute(trampoline);
        assert_eq!(black_box(original)(6, 7, 2), 21);

        assert_eq!(detours_handle_unhook_and_free(handle), 1);
        assert_eq!(black_box(mul_div)(6, 7, 2), 21);
    }
}

// --- reclaim -----------------------------------------------------------------

fn region_state(address: *const u8) -> u32 {
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
    assert_eq!(
        unsafe { VirtualQuery(address.cast(), &mut info, size) },
        size
    );
    info.State
}

#[test]
fn ffi_reclaim_releases_the_trampoline_of_a_removed_hook() {
    let page = code_page();
    let entry = unsafe { page.add(ENTRY) };

    unsafe {
        let tx = detours_transaction_begin();
        let trampoline = detours_transaction_attach(tx, entry, plain_detour as *const u8);
        assert!(!trampoline.is_null());
        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());
        assert_eq!(call_page(page), 99);
        assert_eq!(region_state(trampoline), MEM_COMMIT);

        assert_eq!(detours_handle_unhook_and_free(handle), 1);
        assert_eq!(call_page(page), 42);

        // The unhook only retires the trampoline; this pass frees it.
        detours_reclaim();
        assert_eq!(region_state(trampoline), MEM_FREE);
    }
}
