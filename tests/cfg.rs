// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end checks for CFG-aware hooking.
//!
//! The CI runs this file both normally and built with `-C control-flow-guard`
//! (see `.github/workflows/ci.yml`). Under the CFG build the process enforces
//! Control Flow Guard and every indirect call below (through a `fn` pointer or a
//! vtable slot) is instrumented, so these tests confirm that hooking - and
//! calling the original through the trampoline - stays correct while the call
//! targets are being registered through `SetProcessValidCallTargets`.
//!
//! Note: default (non-strict) CFG already permits private trampoline memory, so
//! the two hook tests are a no-regression guard rather than a demonstration of
//! a prevented fail-fast. The registration itself is checked on a page whose
//! call targets start out invalid: calling into it kills the process until
//! `cfg::register_valid_target` has run.
//!
//! The CFG job sets `NEOHOOK_EXPECT_CFG`, so a build that silently lost the
//! flag fails instead of skipping those checks.

use neohook::{DetourTransaction, cfg, detour_helper};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessMitigationPolicy, ProcessControlFlowGuardPolicy,
};

/// Set by the CI job that builds with `-C control-flow-guard`.
const EXPECT_CFG_ENV: &str = "NEOHOOK_EXPECT_CFG";
/// Marks the child process of the two guarded-page tests.
const CHILD_ENV: &str = "NEOHOOK_CFG_CHILD";
/// `VirtualAlloc` flag: no address in the pages is a valid call target.
const PAGE_TARGETS_INVALID: u32 = 0x4000_0000;
/// Exit code of a process the CFG check terminated (`__fastfail`).
const STATUS_STACK_BUFFER_OVERRUN: u32 = 0xC000_0409;

/// The process's Control Flow Guard policy, read without neohook.
fn os_enforces_cfg() -> bool {
    let mut flags: u32 = 0;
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

type AddFn = extern "system" fn(i32, i32) -> i32;
static ORIG_ADD: OnceLock<AddFn> = OnceLock::new();

#[inline(never)]
extern "system" fn add(a: i32, b: i32) -> i32 {
    std::hint::black_box(a) + std::hint::black_box(b)
}

extern "system" fn detour_add(a: i32, b: i32) -> i32 {
    // Calling the original through the stored trampoline pointer is an *indirect*
    // call - exactly the call a CFG build guards. It fail-fasts unless the
    // trampoline returned by the hook was registered as a valid call target.
    let orig = ORIG_ADD.get().expect("original not set");
    orig(a, b) * 10
}

#[test]
fn inline_original_call_survives_cfg() {
    let hooks = detour_helper!(ORIG_ADD, add, detour_add, AddFn).expect("inline hook");

    // (2 + 3) * 10, with the inner `orig(a, b)` reached via a guarded indirect
    // call into the registered trampoline.
    assert_eq!(add(2, 3), 50);

    drop(hooks);
    assert_eq!(add(2, 3), 5, "original restored after unhook");
}

type SlotFn = extern "system" fn() -> i32;

extern "system" fn original_method() -> i32 {
    1
}

extern "system" fn detour_method() -> i32 {
    2
}

#[test]
fn vtable_dispatch_survives_cfg() {
    let mut vtable = [original_method as *mut u8];

    let mut tx = DetourTransaction::begin();
    let original_ptr = tx
        .attach_vtable(vtable.as_mut_ptr(), 0, detour_method as *const u8)
        .expect("vtable attach");
    let _hooks = tx.commit().expect("commit");

    // Dispatch through the patched slot: a guarded indirect call to the detour.
    let current: SlotFn = unsafe { std::mem::transmute(vtable[0]) };
    assert_eq!(current(), 2);

    // The original is still reachable through the returned pointer.
    let original: SlotFn = unsafe { std::mem::transmute(original_ptr) };
    assert_eq!(original(), 1);
}

#[test]
fn enforcement_override_roundtrips() {
    cfg::set_enforcement(Some(true));
    assert!(cfg::is_enforced(), "forced-on override");

    cfg::set_enforcement(Some(false));
    assert!(!cfg::is_enforced(), "forced-off override");

    // Registration is a no-op (and reports false) while handling is forced off.
    assert!(!cfg::register_valid_target(add as *const u8));

    // Restore auto-detection so the other tests see the real process policy.
    cfg::set_enforcement(None);
}

#[test]
fn detection_matches_the_process_policy() {
    let enforced = os_enforces_cfg();
    if std::env::var(EXPECT_CFG_ENV).is_ok() {
        assert!(enforced, "this build was expected to enforce CFG");
    }
    assert_eq!(cfg::is_enforced(), enforced);
}

/// `mov eax, 7; ret` in a page without a single valid call target.
fn unregistered_function() -> *const u8 {
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE | PAGE_TARGETS_INVALID,
        )
    } as *mut u8;
    assert!(!page.is_null(), "allocate the guarded page");
    let code = [0xB8u8, 7, 0, 0, 0, 0xC3];
    unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len()) };
    page
}

/// Calls [`unregistered_function`] through a pointer, after registering it if
/// `register` is set.
fn call_guarded_page(register: bool) {
    let function = unregistered_function();
    if register {
        assert!(cfg::register_valid_target(function), "registration failed");
    }
    // A guarded indirect call: the pointer is only known at run time.
    let call: extern "system" fn() -> i32 =
        unsafe { std::mem::transmute(std::hint::black_box(function)) };
    assert_eq!(call(), 7);
}

/// Runs `test` again in a child process and returns its exit code and output.
fn in_child(test: &str) -> (u32, String) {
    let exe = std::env::current_exe().expect("current_exe");
    let output = Command::new(exe)
        .args([test, "--exact", "--include-ignored", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .stdin(Stdio::null())
        .output()
        .expect("run child test process");
    (
        output.status.code().expect("child exit code") as u32,
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

/// Whether the process enforces CFG. Fails if the CFG job runs without it.
fn cfg_is_live() -> bool {
    let enforced = os_enforces_cfg();
    assert!(
        enforced || std::env::var(EXPECT_CFG_ENV).is_err(),
        "this build was expected to enforce CFG"
    );
    enforced
}

/// Shows that the page really is guarded, so the test below proves something.
#[test]
fn an_unregistered_target_is_not_callable() {
    if std::env::var(CHILD_ENV).is_ok() {
        call_guarded_page(false);
        return;
    }
    if !cfg_is_live() {
        return;
    }

    let (code, output) = in_child("an_unregistered_target_is_not_callable");
    assert_eq!(
        code, STATUS_STACK_BUFFER_OVERRUN,
        "the call into the unregistered page was not stopped: {output}"
    );
}

#[test]
#[ignore = "register_valid_target registers nothing: SetProcessValidCallTargets is \
            looked up in kernel32, which does not export it"]
fn a_registered_target_is_callable() {
    if std::env::var(CHILD_ENV).is_ok() {
        call_guarded_page(true);
        return;
    }
    if !cfg_is_live() {
        // Nothing to register against: the call reports that it did nothing.
        assert!(!cfg::register_valid_target(add as *const u8));
        return;
    }

    let (code, output) = in_child("a_registered_target_is_callable");
    assert_eq!(code, 0, "the registered target was not callable: {output}");
    assert!(
        output.contains("test result: ok. 1 passed"),
        "the child did not run the test: {output}"
    );
}
