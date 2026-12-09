// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

//! Integration tests for mid-function / arbitrary-address detours.
//!
//! The strongest assertions (observing and rewriting a live argument register)
//! are x86_64-only, because on x86 `extern "system"` passes arguments on the
//! stack rather than in registers. The mechanism itself - snapshot, invoke,
//! restore, continue - is identical on both architectures and is covered by the
//! "called" and "unhook restores" tests on every target.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
// AtomicU64 backs the register-observation statics, which are x86_64-only.
#[cfg(target_arch = "x86_64")]
use std::sync::atomic::AtomicU64;

use neohook::{DetourError, HookContext, MidHook};

// Installing a MidHook suspends every other thread for the duration of the
// patch. The default test runner executes these tests in parallel, so two
// installs racing on the global suspend/relocate machinery (often on the same
// target function) can collide. Serialize the install/unhook sections so the
// suite is deterministic regardless of `--test-threads`.
static INSTALL_LOCK: Mutex<()> = Mutex::new(());

fn install_guard() -> std::sync::MutexGuard<'static, ()> {
    INSTALL_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// A function whose entry we treat as an arbitrary code address to detour.
// `black_box` keeps the compiler from constant-folding or inlining it away.
// Only the register-observing/rewriting tests use it, and those are x86_64-only
// (x86 passes integer arguments on the stack), so gate it to avoid dead code.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
extern "system" fn triple(x: u64) -> u64 {
    std::hint::black_box(x).wrapping_mul(3)
}

#[inline(never)]
extern "system" fn noop_work(x: u64) -> u64 {
    std::hint::black_box(x).wrapping_add(1)
}

static HANDLER_RAN: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "x86_64")]
static OBSERVED_ARG: AtomicU64 = AtomicU64::new(0);

unsafe extern "C" fn observe_handler(ctx: *mut HookContext) {
    HANDLER_RAN.store(true, Ordering::SeqCst);
    let ctx = unsafe { &*ctx };
    #[cfg(target_arch = "x86_64")]
    OBSERVED_ARG.store(ctx.rcx, Ordering::SeqCst); // Win64: first integer arg in RCX
    #[cfg(target_arch = "x86")]
    let _ = ctx;
}

#[cfg(target_arch = "x86_64")]
unsafe extern "C" fn add_to_arg_handler(ctx: *mut HookContext) {
    // Rewrite the first argument (RCX) in flight: x -> x + 10.
    let ctx = unsafe { &mut *ctx };
    ctx.rcx = ctx.rcx.wrapping_add(10);
}

// On Win64 the first floating-point argument arrives in XMM0, so a mid-hook at
// the entry of these functions can observe / rewrite it through `ctx.xmm[0]`.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
extern "system" fn scale(x: f64) -> f64 {
    std::hint::black_box(x) * 2.0
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
extern "system" fn add_half(x: f64) -> f64 {
    std::hint::black_box(x) + 0.5
}

#[cfg(target_arch = "x86_64")]
static OBSERVED_XMM: AtomicU64 = AtomicU64::new(0);

#[cfg(target_arch = "x86_64")]
unsafe extern "C" fn observe_xmm_handler(ctx: *mut HookContext) {
    let ctx = unsafe { &*ctx };
    OBSERVED_XMM.store(ctx.xmm[0].low, Ordering::SeqCst); // low 64 bits = the f64
}

#[cfg(target_arch = "x86_64")]
unsafe extern "C" fn bump_xmm0_handler(ctx: *mut HookContext) {
    // Rewrite the first floating-point argument (XMM0) in flight: x -> x + 100.
    let ctx = unsafe { &mut *ctx };
    let v = f64::from_bits(ctx.xmm[0].low);
    ctx.xmm[0].low = (v + 100.0).to_bits();
}

#[test]
fn handler_runs_and_function_still_returns_correctly() {
    let _serial = install_guard();
    HANDLER_RAN.store(false, Ordering::SeqCst);

    assert_eq!(noop_work(41), 42); // baseline

    let hook = unsafe { MidHook::install(noop_work as *const u8, observe_handler) }
        .expect("mid-function hook should install");

    // The detour fires, then the original instructions resume unchanged.
    let result = noop_work(41);
    assert!(HANDLER_RAN.load(Ordering::SeqCst), "handler must have run");
    assert_eq!(
        result, 42,
        "original computation must complete after the detour"
    );

    hook.unhook().expect("unhook should succeed");

    // After unhook the handler no longer fires.
    HANDLER_RAN.store(false, Ordering::SeqCst);
    assert_eq!(noop_work(41), 42);
    assert!(
        !HANDLER_RAN.load(Ordering::SeqCst),
        "handler must not run after unhook"
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn handler_observes_live_argument_register() {
    let _serial = install_guard();
    OBSERVED_ARG.store(0, Ordering::SeqCst);

    let hook = unsafe { MidHook::install(triple as *const u8, observe_handler) }.expect("install");

    let _ = triple(7);
    assert_eq!(
        OBSERVED_ARG.load(Ordering::SeqCst),
        7,
        "handler should see the argument in RCX"
    );

    hook.unhook().expect("unhook");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn handler_can_rewrite_a_register_in_flight() {
    let _serial = install_guard();
    assert_eq!(triple(5), 15); // baseline: 5 * 3

    let hook =
        unsafe { MidHook::install(triple as *const u8, add_to_arg_handler) }.expect("install");

    // Handler bumps RCX (the argument) by 10 before the body runs: (5 + 10) * 3.
    assert_eq!(triple(5), 45, "register edit must take effect");

    hook.unhook().expect("unhook");
    assert_eq!(triple(5), 15, "behaviour restored after unhook");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn handler_observes_live_xmm_argument() {
    let _serial = install_guard();
    OBSERVED_XMM.store(0, Ordering::SeqCst);

    let hook =
        unsafe { MidHook::install(scale as *const u8, observe_xmm_handler) }.expect("install");

    let _ = scale(3.5);
    assert_eq!(
        f64::from_bits(OBSERVED_XMM.load(Ordering::SeqCst)),
        3.5,
        "handler should see the f64 argument in XMM0"
    );

    hook.unhook().expect("unhook");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn handler_can_rewrite_an_xmm_register_in_flight() {
    let _serial = install_guard();
    assert_eq!(add_half(1.0), 1.5); // baseline: 1.0 + 0.5

    let hook =
        unsafe { MidHook::install(add_half as *const u8, bump_xmm0_handler) }.expect("install");

    // Handler bumps XMM0 (the argument) by 100 before the body runs:
    // (1.0 + 100.0) + 0.5.
    assert_eq!(add_half(1.0), 101.5, "XMM register edit must take effect");

    hook.unhook().expect("unhook");
    assert_eq!(add_half(1.0), 1.5, "behaviour restored after unhook");
}

// --- Control-flow redirect (works on both architectures) ---------------------

#[inline(never)]
extern "system" fn redir_original(x: u64) -> u64 {
    std::hint::black_box(x).wrapping_mul(3)
}

// A drop-in replacement with the same ABI. Redirecting `redir_original`'s entry
// here makes the call behave as if `redir_replacement` had been called: it runs
// with the same arguments/stack and returns to the original caller.
#[inline(never)]
extern "system" fn redir_replacement(x: u64) -> u64 {
    std::hint::black_box(x).wrapping_add(1000)
}

unsafe extern "C" fn redirect_handler(ctx: *mut HookContext) {
    let ctx = unsafe { &mut *ctx };
    #[cfg(target_arch = "x86_64")]
    {
        ctx.redirect_rip = redir_replacement as *const () as usize as u64;
    }
    #[cfg(target_arch = "x86")]
    {
        ctx.redirect_eip = redir_replacement as *const () as usize as u32;
    }
}

#[test]
fn handler_can_redirect_control_flow() {
    let _serial = install_guard();
    assert_eq!(redir_original(5), 15); // baseline: 5 * 3

    let hook = unsafe { MidHook::install(redir_original as *const u8, redirect_handler) }
        .expect("install");

    // The handler redirects to redir_replacement, skipping the original body:
    // 5 + 1000.
    assert_eq!(
        redir_original(5),
        1005,
        "control flow must be redirected to the replacement"
    );

    hook.unhook().expect("unhook");
    assert_eq!(redir_original(5), 15, "original restored after unhook");
}

// Code with known instruction lengths, the same on both architectures:
//
//    0: xor eax, eax    (2 bytes)
//    2: add eax, 10     (5 bytes)
//    7: add eax, 100    (3 bytes)
//   10: ret
//
// The stub is allocated near the target, so the patch is a 5-byte jump.
const RESUME_PROBE: [u8; 11] = [
    0x31, 0xC0, 0x05, 0x0A, 0x00, 0x00, 0x00, 0x83, 0xC0, 0x64, 0xC3,
];

/// Copies `RESUME_PROBE` to a fresh executable page.
fn resume_probe_page() -> *mut u8 {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc,
    };
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            4096,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        )
    } as *mut u8;
    assert!(!page.is_null());
    unsafe {
        std::ptr::write_bytes(page, 0xCC, 4096);
        std::ptr::copy_nonoverlapping(RESUME_PROBE.as_ptr(), page, RESUME_PROBE.len());
    }
    page
}

fn free_page(page: *mut u8) {
    use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
    assert_ne!(unsafe { VirtualFree(page.cast(), 0, MEM_RELEASE) }, 0);
}

#[test]
fn resume_address_is_past_the_stolen_instructions() {
    let _serial = install_guard();
    let page = resume_probe_page();
    let probe: extern "C" fn() -> u32 = unsafe { std::mem::transmute(page) };
    assert_eq!(probe(), 110, "baseline");

    // (hook site, bytes stolen): at the entry the jump ends inside the `add`,
    // which is stolen whole; at the `add` the jump covers exactly that.
    for (site, stolen) in [(0usize, 7usize), (2, 5)] {
        let target = unsafe { page.add(site) };
        let hook = unsafe { MidHook::install(target, noop_handler) }.expect("install");
        assert_eq!(hook.target(), target.cast_const());
        assert_eq!(
            hook.resume_address() as usize - target as usize,
            stolen,
            "hook at +{site}"
        );
        assert_eq!(probe(), 110, "hooked at +{site}");
        hook.unhook().expect("unhook");
    }

    assert_eq!(probe(), 110, "restored");
    free_page(page);
}

static RESUME_AT: AtomicUsize = AtomicUsize::new(0);

// Sets eax to 1 and continues at the resume address, skipping the stolen
// `xor eax, eax` and `add eax, 10`.
unsafe extern "C" fn skip_to_resume_handler(ctx: *mut HookContext) {
    let ctx = unsafe { &mut *ctx };
    let resume = RESUME_AT.load(Ordering::SeqCst);
    #[cfg(target_arch = "x86_64")]
    {
        ctx.rax = 1;
        ctx.redirect_rip = resume as u64;
    }
    #[cfg(target_arch = "x86")]
    {
        ctx.eax = 1;
        ctx.redirect_eip = resume as u32;
    }
}

#[test]
fn redirect_to_resume_address_skips_the_stolen_instructions() {
    let _serial = install_guard();
    let page = resume_probe_page();
    let probe: extern "C" fn() -> u32 = unsafe { std::mem::transmute(page) };
    assert_eq!(probe(), 110, "baseline");

    let hook = unsafe { MidHook::install(page, skip_to_resume_handler) }.expect("install");
    RESUME_AT.store(hook.resume_address() as usize, Ordering::SeqCst);

    // Only `add eax, 100` and `ret` still run, on the 1 the handler left:
    // the stolen instructions would have made it 110.
    assert_eq!(probe(), 101, "execution must continue right past the patch");

    hook.unhook().expect("unhook");
    assert_eq!(probe(), 110, "restored");
    free_page(page);
}

#[test]
fn install_rejects_null_target() {
    let result = unsafe { MidHook::install(std::ptr::null(), observe_handler) };
    assert!(
        matches!(result, Err(DetourError::InvalidParameter)),
        "null target must be rejected"
    );
}

#[test]
fn dropping_the_guard_unhooks() {
    let _serial = install_guard();
    HANDLER_RAN.store(false, Ordering::SeqCst);

    {
        let _hook =
            unsafe { MidHook::install(noop_work as *const u8, observe_handler) }.expect("install");
        let _ = noop_work(1);
        assert!(HANDLER_RAN.load(Ordering::SeqCst));
    } // _hook drops here -> original bytes restored

    HANDLER_RAN.store(false, Ordering::SeqCst);
    let _ = noop_work(1);
    assert!(
        !HANDLER_RAN.load(Ordering::SeqCst),
        "drop should have restored the original bytes"
    );
}

// Flag probes: set (or clear) CF and ZF, run through a 16-byte NOP pad (the
// hook site), then return the live flags register. The pad is long enough for
// either patch size, so the stolen bytes never contain a flag-sensitive
// instruction.
const CF: u32 = 1 << 0;
const ZF: u32 = 1 << 6;

macro_rules! flag_probe {
    ($name:ident, $($setup:literal),+) => {
        #[cfg(target_arch = "x86_64")]
        #[unsafe(naked)]
        extern "C" fn $name() -> u32 {
            std::arch::naked_asm!($($setup,)+ ".fill 16, 1, 0x90", "pushfq", "pop rax", "ret")
        }

        #[cfg(target_arch = "x86")]
        #[unsafe(naked)]
        extern "C" fn $name() -> u32 {
            std::arch::naked_asm!($($setup,)+ ".fill 16, 1, 0x90", "pushfd", "pop eax", "ret")
        }
    };
}

// `xor eax, eax` (2 bytes) + `stc` (1 byte): CF=1, ZF=1 at the hook site.
flag_probe!(flags_set_probe, "xor eax, eax", "stc");
const FLAGS_SET_SITE: usize = 3;

// `xor eax, eax` (2 bytes) + `or eax, 1` (3 bytes): CF=0, ZF=0 at the hook site.
flag_probe!(flags_clear_probe, "xor eax, eax", "or eax, 1");
const FLAGS_CLEAR_SITE: usize = 5;

fn probe_site(probe: extern "C" fn() -> u32, offset: usize) -> *const u8 {
    unsafe { (probe as *const u8).add(offset) }
}

static OBSERVED_FLAGS: Mutex<u32> = Mutex::new(0);

unsafe extern "C" fn noop_handler(_ctx: *mut HookContext) {}

unsafe extern "C" fn record_flags_handler(ctx: *mut HookContext) {
    let ctx = unsafe { &*ctx };
    #[cfg(target_arch = "x86_64")]
    let flags = ctx.rflags as u32;
    #[cfg(target_arch = "x86")]
    let flags = ctx.eflags;
    *OBSERVED_FLAGS.lock().unwrap() = flags;
}

unsafe extern "C" fn set_flags_handler(ctx: *mut HookContext) {
    let ctx = unsafe { &mut *ctx };
    #[cfg(target_arch = "x86_64")]
    {
        ctx.rflags |= u64::from(CF | ZF);
    }
    #[cfg(target_arch = "x86")]
    {
        ctx.eflags |= CF | ZF;
    }
}

#[test]
fn flags_survive_the_hook() {
    let _serial = install_guard();
    assert_eq!(flags_set_probe() & (CF | ZF), CF | ZF, "baseline");

    let site = probe_site(flags_set_probe, FLAGS_SET_SITE);
    let hook = unsafe { MidHook::install(site, noop_handler) }.expect("install");
    let flags = flags_set_probe();
    hook.unhook().expect("unhook");

    assert_eq!(
        flags & (CF | ZF),
        CF | ZF,
        "CF/ZF must reach the resumed code unchanged (got {flags:#x})"
    );
}

#[test]
fn handler_observes_live_flags() {
    let _serial = install_guard();
    *OBSERVED_FLAGS.lock().unwrap() = 0;

    let site = probe_site(flags_set_probe, FLAGS_SET_SITE);
    let hook = unsafe { MidHook::install(site, record_flags_handler) }.expect("install");
    let _ = flags_set_probe();
    hook.unhook().expect("unhook");

    let seen = *OBSERVED_FLAGS.lock().unwrap();
    assert_eq!(
        seen & (CF | ZF),
        CF | ZF,
        "context must hold the flags at the hook site (got {seen:#x})"
    );
}

#[test]
fn handler_can_rewrite_flags() {
    let _serial = install_guard();
    assert_eq!(flags_clear_probe() & (CF | ZF), 0, "baseline");

    let site = probe_site(flags_clear_probe, FLAGS_CLEAR_SITE);
    let hook = unsafe { MidHook::install(site, set_flags_handler) }.expect("install");
    let flags = flags_clear_probe();
    hook.unhook().expect("unhook");

    assert_eq!(
        flags & (CF | ZF),
        CF | ZF,
        "flags written by the handler must reach the resumed code (got {flags:#x})"
    );
}

// Direction-flag probe: `std` (1 byte) sets DF at the hook site, the live flags
// are captured after the pad, and `cld` clears DF again before returning to
// Rust code (the ABI requires DF=0 across calls).
const DF: u32 = 1 << 10;
const DF_SET_SITE: usize = 1;

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
extern "C" fn df_set_probe() -> u32 {
    std::arch::naked_asm!(
        "std",
        ".fill 16, 1, 0x90",
        "pushfq",
        "pop rax",
        "cld",
        "ret"
    )
}

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
extern "C" fn df_set_probe() -> u32 {
    std::arch::naked_asm!(
        "std",
        ".fill 16, 1, 0x90",
        "pushfd",
        "pop eax",
        "cld",
        "ret"
    )
}

static HANDLER_FLAGS: AtomicU32 = AtomicU32::new(0);

unsafe extern "C" fn record_live_flags_handler(_ctx: *mut HookContext) {
    let flags: usize;
    #[cfg(target_arch = "x86_64")]
    unsafe {
        std::arch::asm!("pushfq", "pop {}", out(reg) flags);
    }
    #[cfg(target_arch = "x86")]
    unsafe {
        std::arch::asm!("pushfd", "pop {}", out(reg) flags);
    }
    HANDLER_FLAGS.store(flags as u32, Ordering::SeqCst);
}

#[test]
fn handler_runs_with_direction_flag_clear() {
    let _serial = install_guard();
    assert_eq!(df_set_probe() & DF, DF, "baseline");
    HANDLER_FLAGS.store(DF, Ordering::SeqCst);

    let site = probe_site(df_set_probe, DF_SET_SITE);
    let hook = unsafe { MidHook::install(site, record_live_flags_handler) }.expect("install");
    let flags = df_set_probe();
    hook.unhook().expect("unhook");

    let seen = HANDLER_FLAGS.load(Ordering::SeqCst);
    assert_eq!(
        seen & DF,
        0,
        "handler must run with DF clear (got {seen:#x})"
    );
    assert_eq!(
        flags & DF,
        DF,
        "DF must reach the resumed code unchanged (got {flags:#x})"
    );
}

#[cfg(target_arch = "x86")]
mod x86_alignment {
    use neohook::{HookContext, MidHook};
    use std::hint::black_box;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static MISALIGNED: AtomicUsize = AtomicUsize::new(0);
    static CALLS: AtomicUsize = AtomicUsize::new(0);

    #[inline(never)]
    extern "C" fn target(x: u32) -> u32 {
        black_box(x)
            .wrapping_mul(black_box(3))
            .wrapping_add(black_box(2))
    }

    unsafe extern "C" fn handler(ctx: *mut HookContext) {
        CALLS.fetch_add(1, Ordering::SeqCst);
        if !(ctx as usize).is_multiple_of(std::mem::align_of::<HookContext>()) {
            MISALIGNED.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn handler_context_is_aligned_for_any_entry_esp() {
        let hook = unsafe { MidHook::install(target as *const u8, handler) }.unwrap();
        for shift in [0u32, 4, 8, 12] {
            let mut result: u32;
            unsafe {
                std::arch::asm!(
                    "sub esp, {s}",
                    "push 5",
                    "call {f}",
                    "add esp, 4",
                    "add esp, {s}",
                    s = in(reg) shift,
                    f = in(reg) target as *const () as usize,
                    out("eax") result,
                    out("ecx") _,
                    out("edx") _,
                );
            }
            assert_eq!(result, 17);
        }
        hook.unhook().unwrap();
        assert_eq!(CALLS.load(Ordering::SeqCst), 4);
        assert_eq!(MISALIGNED.load(Ordering::SeqCst), 0);
    }
}

/// The handler runs ordinary code, which may end in `vzeroupper` and wipe the
/// YMM upper halves the interrupted routine still needs.
mod ymm_upper_halves {
    use neohook::{HookContext, MidHook};
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc, VirtualFree,
    };

    unsafe extern "C" fn clobbering_handler(_: *mut HookContext) {
        unsafe { std::arch::asm!("vzeroupper") };
    }

    #[test]
    fn ymm_upper_halves_survive_the_handler() {
        if !std::arch::is_x86_feature_detected!("avx") {
            return;
        }
        // vmovdqu ymm1, [ecx/rcx] ; 3x nop5 (hooked at +4) ;
        // vmovdqu [edx/rdx], ymm1 ; vzeroupper ; ret
        let mut code = vec![0xC5, 0xFE, 0x6F, 0x09];
        for _ in 0..3 {
            code.extend_from_slice(&[0x0F, 0x1F, 0x44, 0x00, 0x00]);
        }
        code.extend_from_slice(&[0xC5, 0xFE, 0x7F, 0x0A, 0xC5, 0xF8, 0x77, 0xC3]);
        let page = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                4096,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        } as *mut u8;
        assert!(!page.is_null());
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len()) };

        #[cfg(target_arch = "x86_64")]
        let copy: extern "C" fn(*const u8, *mut u8) = unsafe { std::mem::transmute(page) };
        #[cfg(target_arch = "x86")]
        let copy: extern "fastcall" fn(*const u8, *mut u8) = unsafe { std::mem::transmute(page) };

        let src: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
        let mut dst = [0u8; 32];
        let hook = unsafe { MidHook::install(page.add(4), clobbering_handler) }.unwrap();
        copy(src.as_ptr(), dst.as_mut_ptr());
        hook.unhook().unwrap();
        assert_eq!(dst, src);

        unsafe { VirtualFree(page.cast(), 0, MEM_RELEASE) };
    }
}

#[test]
fn hook_site_a_loop_jumps_back_into_is_refused() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc, VirtualFree,
    };
    unsafe extern "C" fn handler(_: *mut neohook::HookContext) {}

    // xor eax,eax ; L: inc eax ; cmp eax,10 ; jne L ; ret - the patch at the
    // first byte would cover L.
    let code = [0x31, 0xC0, 0xFF, 0xC0, 0x83, 0xF8, 0x0A, 0x75, 0xF9, 0xC3];
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            4096,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        )
    } as *mut u8;
    assert!(!page.is_null());
    unsafe {
        std::ptr::write_bytes(page, 0xCC, 4096);
        std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len());
    }

    let refused = unsafe { MidHook::install(page, handler) };
    assert!(matches!(refused, Err(DetourError::InvalidParameter)));
    let count: extern "C" fn() -> u32 = unsafe { std::mem::transmute(page) };
    assert_eq!(count(), 10);

    // Control: the same loop on the same page, with five bytes the loop does
    // not jump into in front of it, takes a hook there.
    let free = unsafe { page.add(0x100) };
    unsafe {
        std::ptr::copy_nonoverlapping([0x90u8; 5].as_ptr(), free, 5);
        std::ptr::copy_nonoverlapping(code.as_ptr(), free.add(5), code.len());
    }
    let hook = unsafe { MidHook::install(free, handler) }.expect("a site the loop spares");
    let count: extern "C" fn() -> u32 = unsafe { std::mem::transmute(free) };
    assert_eq!(count(), 10);
    hook.unhook().expect("unhook");
    assert_eq!(count(), 10);
    unsafe { VirtualFree(page.cast(), 0, MEM_RELEASE) };
}
