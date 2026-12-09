// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

//! Integration tests for EAT (Export Address Table) hooking.
//!
//! EAT hooks redirect the *exporting* module's export table, so only consumers
//! that resolve the export through `GetProcAddress` (or by walking the EAT)
//! after installation observe the detour. That makes these tests self-contained:
//! they only affect lookups they perform themselves.

use neohook::{
    DetourError, DetourTransaction, EatHookError, TransactionCore, enumerate_exports,
    find_function, get_module_handle,
};
use std::ffi::CString;
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

type GetTickCountFn = unsafe extern "system" fn() -> u32;

const SENTINEL: u32 = 0xDEAD_BEEF;

unsafe extern "system" fn get_tick_count_detour() -> u32 {
    SENTINEL
}

fn kernel32() -> HMODULE {
    get_module_handle("kernel32.dll").expect("kernel32.dll should be loaded")
}

/// Resolves an export freshly through GetProcAddress - the lookup an EAT hook
/// redirects.
unsafe fn resolve(module: HMODULE, name: &str) -> GetTickCountFn {
    let cname = CString::new(name).unwrap();
    let addr = unsafe { GetProcAddress(module, cname.as_ptr() as *const u8) }
        .expect("GetProcAddress should resolve the export") as *const u8;
    unsafe { std::mem::transmute::<*const u8, GetTickCountFn>(addr) }
}

#[test]
fn eat_hook_redirects_getprocaddress_and_restores() {
    let module = kernel32();

    let before = unsafe { resolve(module, "GetTickCount")() };
    assert_ne!(
        before, SENTINEL,
        "precondition: real function must not return the sentinel"
    );

    let mut tx = TransactionCore::begin();
    tx.attach_eat(module, "GetTickCount", get_tick_count_detour as *const u8)
        .expect("attach_eat should queue the hook");
    let hooks = tx.commit().expect("commit should install the EAT hook");

    // A fresh resolution now lands on the detour (directly or via the jump stub).
    let hooked = unsafe { resolve(module, "GetTickCount")() };
    assert_eq!(
        hooked, SENTINEL,
        "EAT lookup should hit the detour after commit"
    );

    // The recorded original pointer still reaches the real function body.
    let original =
        unsafe { std::mem::transmute::<*const u8, GetTickCountFn>(hooks[0].original_ptr()) };
    assert_ne!(
        unsafe { original() },
        SENTINEL,
        "original_ptr must bypass the detour"
    );

    for hook in hooks {
        hook.unhook().expect("unhook should succeed");
    }

    let after = unsafe { resolve(module, "GetTickCount")() };
    assert_ne!(
        after, SENTINEL,
        "EAT lookup should be restored after unhook"
    );
}

#[test]
fn eat_hook_disable_enable_round_trip() {
    let module = kernel32();

    let mut tx = TransactionCore::begin();
    tx.attach_eat(module, "GetTickCount", get_tick_count_detour as *const u8)
        .expect("attach_eat should queue the hook");
    let mut hooks = tx.commit().expect("commit should install the EAT hook");

    assert_eq!(unsafe { resolve(module, "GetTickCount")() }, SENTINEL);

    hooks[0]
        .disable()
        .expect("disable should restore the original RVA");
    assert_ne!(
        unsafe { resolve(module, "GetTickCount")() },
        SENTINEL,
        "disabled hook should expose the original export"
    );
    assert!(!hooks[0].is_enabled());

    hooks[0]
        .enable()
        .expect("enable should re-point at the detour");
    assert_eq!(
        unsafe { resolve(module, "GetTickCount")() },
        SENTINEL,
        "re-enabled hook should redirect again"
    );
    assert!(hooks[0].is_enabled());

    for hook in hooks {
        hook.unhook().expect("unhook should succeed");
    }
    assert_ne!(unsafe { resolve(module, "GetTickCount")() }, SENTINEL);
}

#[test]
fn attach_eat_rejects_missing_export() {
    let module = kernel32();
    let mut tx = TransactionCore::begin();
    let result = tx.attach_eat(
        module,
        "DefinitelyNotARealExport_123",
        get_tick_count_detour as *const u8,
    );
    assert!(
        matches!(result, Err(DetourError::Eat(EatHookError::TargetNotFound))),
        "missing export should be rejected at attach time: {result:?}"
    );
}

#[test]
fn attach_eat_rejects_invalid_module() {
    let mut stack_value = 0u32;
    let fake = (&mut stack_value as *mut u32).cast::<core::ffi::c_void>() as HMODULE;

    let mut tx = TransactionCore::begin();
    let result = tx.attach_eat(fake, "GetTickCount", get_tick_count_detour as *const u8);
    assert!(
        matches!(result, Err(DetourError::Eat(EatHookError::InvalidPeImage))),
        "invalid module should be rejected: {result:?}"
    );
}

#[test]
fn attach_eat_rejects_null_detour() {
    let module = kernel32();
    let mut tx = TransactionCore::begin();
    let result = tx.attach_eat(module, "GetTickCount", std::ptr::null());
    assert!(
        matches!(result, Err(DetourError::InvalidParameter)),
        "null detour should be rejected: {result:?}"
    );
}

#[test]
fn attach_eat_rejects_forwarder_export() {
    let module = kernel32();

    // kernel32 forwards HeapAlloc to ntdll!RtlAllocateHeap, so the export has
    // no code slot to redirect.
    let exports = unsafe { enumerate_exports(module) }.expect("kernel32 exports");
    let heap_alloc = exports
        .iter()
        .find(|e| e.name.as_deref() == Some("HeapAlloc"))
        .expect("kernel32 exports HeapAlloc");
    let forwarder = heap_alloc
        .forwarder
        .as_deref()
        .expect("HeapAlloc is a forwarder");
    assert!(
        forwarder.eq_ignore_ascii_case("NTDLL.RtlAllocateHeap"),
        "{forwarder}"
    );

    let mut tx = TransactionCore::begin();
    let result = tx.attach_eat(module, "HeapAlloc", get_tick_count_detour as *const u8);
    assert!(
        matches!(
            result,
            Err(DetourError::Eat(EatHookError::TargetIsForwarder))
        ),
        "{result:?}"
    );
}

#[test]
fn enumerate_exports_reports_a_hooked_export() {
    // On x86 the detour usually lies below the module, so the rewritten RVA
    // wraps around the 32-bit address space; listing the exports must follow
    // it, not overflow.
    let module = kernel32();
    let mut tx = TransactionCore::begin();
    tx.attach_eat(module, "GetTickCount", get_tick_count_detour as *const u8)
        .expect("attach_eat");
    let hooks = tx.commit().expect("commit");

    let exports = unsafe { enumerate_exports(module) }.expect("kernel32 exports");
    let listed = exports
        .iter()
        .find(|e| e.name.as_deref() == Some("GetTickCount"))
        .map(|e| e.address);
    let resolved = unsafe { resolve(module, "GetTickCount") } as *const u8;
    drop(hooks);

    assert_eq!(
        listed,
        Some(resolved),
        "the listed address is where GetProcAddress resolves the hooked export"
    );
}

/// Far enough from any module that the x64 slot needs a jump stub.
unsafe extern "system" fn processor_detour() -> u32 {
    4242
}

#[test]
fn address_resolved_while_hooked_survives_the_unhook() {
    let ntdll = get_module_handle("ntdll.dll").expect("ntdll is loaded");
    let mut tx = DetourTransaction::begin();
    tx.attach_eat(
        ntdll,
        "RtlGetCurrentProcessorNumber",
        processor_detour as *const u8,
    )
    .expect("attach_eat should succeed");
    let hooks = tx.commit().expect("commit should succeed");

    let cached = find_function("ntdll.dll", "RtlGetCurrentProcessorNumber").unwrap();
    let cached: GetTickCountFn = unsafe { std::mem::transmute(cached) };
    assert_eq!(unsafe { cached() }, 4242);

    drop(hooks);
    // Free retired stubs, so a released one would now be unmapped.
    neohook::reclaim();

    // On x86 the slot held the detour itself, so there is no stub and the
    // cached address keeps running the detour.
    let value = unsafe { cached() };
    if cfg!(target_arch = "x86_64") {
        assert_ne!(value, 4242, "the stub leads to the original export again");
    } else {
        assert_eq!(cached as usize, processor_detour as *const () as usize);
        assert_eq!(value, 4242);
    }

    let fresh = find_function("ntdll.dll", "RtlGetCurrentProcessorNumber").unwrap();
    let fresh: GetTickCountFn = unsafe { std::mem::transmute(fresh) };
    assert_ne!(unsafe { fresh() }, 4242, "a new lookup finds the export");
}
