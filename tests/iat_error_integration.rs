// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

use neohook::{DetourError, DetourTransaction, IatHookError};
use std::hint::black_box;
use std::ptr;
use std::sync::{Mutex, MutexGuard};
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::GetCurrentProcessId;

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

extern "system" fn dummy_detour() -> u32 {
    0
}

const FAKE_PID: u32 = 0x1234_5678;

#[inline(never)]
extern "system" fn pid_detour() -> u32 {
    black_box(FAKE_PID)
}

/// One of these tests redirects the `GetCurrentProcessId` import of the test
/// binary, and the others call or look up that same import. Running them in
/// parallel lets one observe the other's active hook, so the tests in this
/// file must run serially.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn iat_attach_rejects_invalid_module_handles() {
    let _guard = serial();
    let mut tx = DetourTransaction::begin();

    // Stack memory is not a valid PE module base.
    let mut dummy_data = 0u32;
    let fake_module = (&mut dummy_data as *mut u32).cast();

    let res_fake = tx.attach_iat(
        fake_module,
        "kernel32.dll",
        "GetTickCount",
        dummy_detour as *const u8,
    );
    assert!(
        matches!(
            res_fake,
            Err(DetourError::Iat(IatHookError::InvalidPeImage))
        ),
        "{res_fake:?}"
    );

    let res_null = tx.attach_iat(
        ptr::null_mut(),
        "kernel32.dll",
        "GetTickCount",
        dummy_detour as *const u8,
    );
    // A null handle fails the readability check before the PE is parsed.
    assert!(
        matches!(res_null, Err(DetourError::InvalidParameter)),
        "{res_null:?}"
    );
}

#[test]
fn iat_attach_rejects_nonexistent_import_name() {
    let _guard = serial();
    // Calling it here makes the test binary import it from kernel32.
    assert_ne!(unsafe { GetCurrentProcessId() }, 0);
    let h_exe: HMODULE = unsafe { GetModuleHandleW(ptr::null()) };
    assert!(!h_exe.is_null());

    let mut tx = DetourTransaction::begin();
    let res = tx.attach_iat(
        h_exe,
        "KERNEL32.dll",
        "FunctionThatDoesNotExist_123",
        dummy_detour as *const u8,
    );
    assert!(
        matches!(res, Err(DetourError::Iat(IatHookError::TargetNotFound))),
        "{res:?}"
    );

    // The DLL itself is imported, so the name is what was not found.
    tx.attach_iat(
        h_exe,
        "KERNEL32.dll",
        "GetCurrentProcessId",
        dummy_detour as *const u8,
    )
    .expect("an existing import of the same DLL attaches");
    tx.abort();
}

#[test]
fn iat_attach_rejects_dll_the_module_does_not_import() {
    let _guard = serial();
    let kernel32_w = wide_null("kernel32.dll");
    let h_k32 = unsafe { GetModuleHandleW(kernel32_w.as_ptr()) };
    assert!(!h_k32.is_null());

    // kernel32 does not import from itself.
    let mut tx = DetourTransaction::begin();
    let res = tx.attach_iat(
        h_k32,
        "kernel32.dll",
        "GetCurrentProcessId",
        dummy_detour as *const u8,
    );
    assert!(
        matches!(res, Err(DetourError::Iat(IatHookError::TargetNotFound))),
        "{res:?}"
    );
}

#[test]
fn iat_hook_redirects_an_import_and_restores_it() {
    let _guard = serial();
    // Calling it here makes the test binary import it from kernel32.
    let pid = unsafe { GetCurrentProcessId() };
    assert_ne!(pid, 0);
    assert_ne!(pid, FAKE_PID);

    let h_exe: HMODULE = unsafe { GetModuleHandleW(ptr::null()) };
    assert!(!h_exe.is_null());

    let mut tx = DetourTransaction::begin();
    tx.attach_iat(
        h_exe,
        "KERNEL32.dll",
        "GetCurrentProcessId",
        pid_detour as *const u8,
    )
    .expect("attach_iat failed");
    assert_eq!(
        unsafe { GetCurrentProcessId() },
        pid,
        "the slot changes on commit"
    );

    let mut hooks = tx.commit().expect("commit failed");
    assert_eq!(hooks.len(), 1);
    assert_eq!(unsafe { GetCurrentProcessId() }, FAKE_PID);

    let hook = hooks.pop().expect("missing installed IAT hook");
    let original: extern "system" fn() -> u32 = unsafe { std::mem::transmute(hook.original_ptr()) };
    assert_eq!(original(), pid);

    hook.unhook().expect("failed to unhook IAT hook");
    assert_eq!(unsafe { GetCurrentProcessId() }, pid);
}
