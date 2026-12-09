// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

use neohook::api::*;
use std::ffi::CString;
use std::hint::black_box;
use std::ptr;
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{GetCurrentProcessId, GetCurrentThreadId};

#[inline(never)]
extern "system" fn target_func(a: i32) -> i32 {
    let result = black_box(a) + black_box(1);
    black_box(result)
}

#[inline(never)]
extern "system" fn detour_func(a: i32) -> i32 {
    black_box(a) + 100
}

extern "system" fn dummy_iat_detour() -> u32 {
    0
}

const FAKE_PID: u32 = 0x1234_5678;

#[inline(never)]
extern "system" fn pid_detour() -> u32 {
    black_box(FAKE_PID)
}

#[inline(never)]
extern "system" fn vtable_target() -> i32 {
    1
}

#[inline(never)]
extern "system" fn vtable_detour() -> i32 {
    2
}

#[repr(C)]
struct InstanceDemoObject {
    vptr: *mut u8,
}

#[inline(never)]
extern "system" fn instance_target() -> i32 {
    1
}

#[inline(never)]
extern "system" fn instance_detour() -> i32 {
    2
}

#[test]
fn ffi_inline_transaction_happy_path_and_null_guards() {
    unsafe {
        assert_eq!(target_func(1), 2);

        let tx = detours_transaction_begin();
        assert!(!tx.is_null());

        let trampoline =
            detours_transaction_attach(tx, target_func as *mut u8, detour_func as *const u8);
        assert!(!trampoline.is_null());
        assert_eq!(target_func(1), 2, "nothing is patched before the commit");

        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());

        assert_eq!(detours_handle_len(handle), 1);
        assert_eq!(target_func(1), 101);

        let original = detours_handle_get_original_ptr(handle, 0);
        assert_eq!(original, trampoline.cast_const());
        let original: extern "system" fn(i32) -> i32 = std::mem::transmute(original);
        assert_eq!(original(1), 2);

        assert_eq!(detours_handle_unhook_and_free(handle), 1);
        assert_eq!(target_func(1), 2);

        assert!(
            detours_transaction_attach(ptr::null_mut(), ptr::null_mut(), ptr::null()).is_null()
        );
        assert!(detours_transaction_commit(ptr::null_mut()).is_null());
        assert_eq!(detours_handle_len(ptr::null_mut()), 0);
        assert!(detours_handle_get_original_ptr(ptr::null_mut(), 0).is_null());
        assert_eq!(detours_handle_unhook_and_free(ptr::null_mut()), 0);
    }
}

#[test]
fn ffi_get_original_ptr_returns_null_for_out_of_bounds_index() {
    let tx = detours_transaction_begin();
    assert!(!tx.is_null());
    unsafe {
        let tramp =
            detours_transaction_attach(tx, target_func as *mut u8, detour_func as *const u8);
        assert!(!tramp.is_null());
        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());
        assert_eq!(detours_handle_len(handle), 1);
        assert_eq!(target_func(1), 101);

        // The last valid index, the first one past it, and a far one.
        assert_eq!(
            detours_handle_get_original_ptr(handle, 0),
            tramp.cast_const()
        );
        assert!(detours_handle_get_original_ptr(handle, 1).is_null());
        assert!(detours_handle_get_original_ptr(handle, 99).is_null());

        assert_eq!(detours_handle_unhook_and_free(handle), 1);
        assert_eq!(target_func(1), 2);
    }
}

#[test]
fn ffi_update_thread_accepts_current_thread_id() {
    let tx = detours_transaction_begin();
    assert!(!tx.is_null());

    let current_tid = unsafe { GetCurrentThreadId() };
    unsafe {
        assert_eq!(detours_transaction_update_thread(tx, current_tid), 1);

        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());
        assert_eq!(detours_handle_unhook_and_free(handle), 1);
    }
}

#[test]
fn ffi_update_thread_rejects_null_transaction() {
    let current_tid = unsafe { GetCurrentThreadId() };
    assert_eq!(
        unsafe { detours_transaction_update_thread(ptr::null_mut(), current_tid) },
        0
    );
}

#[test]
fn ffi_update_all_threads_accepts_valid_transaction() {
    let tx = detours_transaction_begin();
    assert!(!tx.is_null());
    unsafe {
        assert_eq!(detours_transaction_update_all_threads(tx), 1);

        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());
        assert_eq!(detours_handle_unhook_and_free(handle), 1);
    }
}

#[test]
fn ffi_abort_consumes_transaction() {
    let tx = detours_transaction_begin();
    assert!(!tx.is_null());
    unsafe {
        let entry = std::slice::from_raw_parts(target_func as *const u8, 16);
        let before = entry.to_vec();

        let tramp =
            detours_transaction_attach(tx, target_func as *mut u8, detour_func as *const u8);
        assert!(!tramp.is_null());
        assert_eq!(detours_transaction_abort(tx), 1);

        // The queued hook was dropped, not installed.
        assert_eq!(entry, before.as_slice());
        assert_eq!(target_func(1), 2);

        assert_eq!(detours_transaction_abort(ptr::null_mut()), 0);
    }
}

#[test]
fn ffi_iat_attach_rejects_invalid_module_handles() {
    let tx = detours_transaction_begin();
    assert!(!tx.is_null());

    let dll = CString::new("kernel32.dll").unwrap();
    let func = CString::new("GetTickCount").unwrap();

    let mut dummy_data = 0u32;
    let fake_module = (&mut dummy_data as *mut u32).cast::<core::ffi::c_void>();
    unsafe {
        let res_fake = detours_transaction_attach_iat(
            tx,
            fake_module,
            dll.as_ptr(),
            func.as_ptr(),
            dummy_iat_detour as *const u8,
        );
        assert_eq!(res_fake, 0);

        let res_null = detours_transaction_attach_iat(
            tx,
            ptr::null_mut(),
            dll.as_ptr(),
            func.as_ptr(),
            dummy_iat_detour as *const u8,
        );
        assert_eq!(res_null, 0);

        assert_eq!(detours_transaction_abort(tx), 1);
    }
}

#[test]
fn ffi_iat_attach_redirects_an_import_and_restores_it() {
    // Calling it here makes the test binary import it from kernel32.
    let pid = unsafe { GetCurrentProcessId() };
    assert_ne!(pid, 0);
    assert_ne!(pid, FAKE_PID);

    let tx = detours_transaction_begin();
    assert!(!tx.is_null());

    let h_exe: HMODULE = unsafe { GetModuleHandleW(ptr::null()) };
    assert!(!h_exe.is_null());

    let dll = CString::new("KERNEL32.dll").unwrap();
    let func = CString::new("GetCurrentProcessId").unwrap();
    unsafe {
        assert_eq!(
            detours_transaction_attach_iat(
                tx,
                h_exe.cast(),
                dll.as_ptr(),
                func.as_ptr(),
                pid_detour as *const u8,
            ),
            1
        );
        assert_eq!(GetCurrentProcessId(), pid, "the slot changes on commit");

        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());
        assert_eq!(detours_handle_len(handle), 1);
        assert_eq!(GetCurrentProcessId(), FAKE_PID);

        let original = detours_handle_get_original_ptr(handle, 0);
        assert!(!original.is_null());
        let original: extern "system" fn() -> u32 = std::mem::transmute(original);
        assert_eq!(original(), pid);

        assert_eq!(detours_handle_unhook_and_free(handle), 1);
        assert_eq!(GetCurrentProcessId(), pid);
    }
}

#[test]
fn ffi_vtable_attach_happy_path_and_restore() {
    let mut vtable = [vtable_target as *mut u8];

    unsafe {
        let tx = detours_transaction_begin();
        assert!(!tx.is_null());

        let original = detours_transaction_attach_vtable(
            tx,
            vtable.as_mut_ptr(),
            0,
            vtable_detour as *const u8,
        );
        assert_eq!(original, vtable_target as *mut u8);

        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());

        let hooked: extern "system" fn() -> i32 = std::mem::transmute(vtable[0]);
        assert_eq!(hooked(), 2);

        assert_eq!(detours_handle_unhook_and_free(handle), 1);

        let restored: extern "system" fn() -> i32 = std::mem::transmute(vtable[0]);
        assert_eq!(restored(), 1);
    }
}

#[test]
fn ffi_vtable_instance_attach_happy_path_and_restore() {
    let mut vtable = [instance_target as *mut u8];

    let mut first = InstanceDemoObject {
        vptr: vtable.as_mut_ptr() as *mut u8,
    };
    let second = InstanceDemoObject {
        vptr: vtable.as_mut_ptr() as *mut u8,
    };

    unsafe {
        let tx = detours_transaction_begin();
        assert!(!tx.is_null());

        let original = detours_transaction_attach_vtable_instance(
            tx,
            &mut first.vptr as *mut *mut u8,
            0,
            1,
            instance_detour as *const u8,
        );
        assert_eq!(original, instance_target as *mut u8);

        let handle = detours_transaction_commit(tx);
        assert!(!handle.is_null());

        let first_fn: extern "system" fn() -> i32 =
            std::mem::transmute(*(first.vptr as *mut *mut u8));
        let second_fn: extern "system" fn() -> i32 =
            std::mem::transmute(*(second.vptr as *mut *mut u8));

        assert_eq!(first_fn(), 2);
        assert_eq!(second_fn(), 1);

        assert_eq!(detours_handle_unhook_and_free(handle), 1);

        let restored: extern "system" fn() -> i32 =
            std::mem::transmute(*(first.vptr as *mut *mut u8));
        assert_eq!(restored(), 1);
    }
}

/// Whether the process runs with Control Flow Guard, asked of the system.
fn process_enforces_cfg() -> bool {
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessMitigationPolicy, ProcessControlFlowGuardPolicy,
    };
    // PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY: bit 0 is
    // EnableControlFlowGuard.
    let mut flags = 0u32;
    let ok = unsafe {
        GetProcessMitigationPolicy(
            GetCurrentProcess(),
            ProcessControlFlowGuardPolicy,
            (&mut flags as *mut u32).cast(),
            std::mem::size_of::<u32>(),
        )
    };
    ok != 0 && flags & 1 != 0
}

/// Whether the system accepts `entry` as a valid call target within its page.
fn system_accepts_call_target(entry: *const u8) -> bool {
    use windows_sys::Win32::System::Memory::{CFG_CALL_TARGET_INFO, SetProcessValidCallTargets};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    const CFG_CALL_TARGET_VALID: usize = 1;
    let page = entry as usize & !0xFFF;
    let mut info = CFG_CALL_TARGET_INFO {
        Offset: entry as usize - page,
        Flags: CFG_CALL_TARGET_VALID,
    };
    unsafe { SetProcessValidCallTargets(GetCurrentProcess(), page as _, 4096, 1, &mut info) != 0 }
}

#[test]
fn cfg_ffi_enforcement_override_and_register() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, VirtualAlloc, VirtualFree,
    };
    unsafe {
        // An executable page of our own, as a stub would be.
        let page = VirtualAlloc(
            ptr::null(),
            4096,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READ,
        ) as *mut u8;
        assert!(!page.is_null());
        let accepted = system_accepts_call_target(page);

        // mode 0 forces handling off -> is_enforced reports 0 and registration is
        // skipped (returns 0); mode 1 forces it on.
        detours_cfg_set_enforcement(0);
        assert_eq!(detours_cfg_is_enforced(), 0);
        assert_eq!(
            detours_cfg_register_valid_target(target_func as *const u8),
            0,
            "registration must be skipped while forced off"
        );
        assert_eq!(detours_cfg_register_valid_target(page), 0);

        detours_cfg_set_enforcement(1);
        assert_eq!(detours_cfg_is_enforced(), 1);

        // Null entry is rejected regardless of enforcement.
        assert_eq!(detours_cfg_register_valid_target(ptr::null()), 0);
        // Forced on, the result is the system's answer for the page. A
        // process without CFG is refused; what a process with CFG gets is
        // checked in tests/cfg.rs (`a_registered_target_is_callable`).
        let enforced = process_enforces_cfg();
        if !enforced {
            assert_eq!(
                detours_cfg_register_valid_target(page),
                i32::from(accepted),
                "forced on, the result is the system's"
            );
        }

        // Auto-detection (mode < 0) follows the mitigation policy of the
        // process, and registers only under CFG. This also restores it for any
        // later test in this binary.
        detours_cfg_set_enforcement(-1);
        assert_eq!(detours_cfg_is_enforced(), i32::from(enforced));
        if !enforced {
            assert_eq!(detours_cfg_register_valid_target(page), 0);
        }

        assert_ne!(VirtualFree(page.cast(), 0, MEM_RELEASE), 0);
    }
}
