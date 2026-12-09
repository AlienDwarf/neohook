// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

//! Exhaustive coverage of the `Display` / `From` / `Error::source` surfaces of
//! every public error type. These arms are otherwise only reached on rare OS
//! failures, so they are pinned here directly by constructing each variant.
//!
//! Each type has a `tick_*` function whose `match` has no wildcard arm: a new
//! variant does not compile until it gets a slot there, and the slot stays
//! empty - failing the test - until a case constructs that variant.

use neohook::{
    DelayHookError, DetectError, DetourError, EatHookError, HookKind, IatHookError, Int3HookError,
    PatternError, PeError, SignatureError, VTableHookError, VehHookError, WatchdogError,
};

fn io_err() -> std::io::Error {
    std::io::Error::from_raw_os_error(5) // ERROR_ACCESS_DENIED
}

/// Fails unless `cases` holds every variant `tick` knows, that is all `N`.
fn assert_every_variant<'a, E: 'a, const N: usize>(
    cases: impl IntoIterator<Item = &'a E>,
    tick: fn(&E, &mut [bool; N]),
) {
    let mut seen = [false; N];
    for case in cases {
        tick(case, &mut seen);
    }
    assert!(
        seen.iter().all(|&seen| seen),
        "variants without a case (by slot): {seen:?}"
    );
}

fn tick_hook_kind(kind: &HookKind, seen: &mut [bool; 6]) {
    match kind {
        HookKind::Inline => seen[0] = true,
        HookKind::Iat => seen[1] = true,
        HookKind::Eat => seen[2] = true,
        HookKind::Vtable => seen[3] = true,
        HookKind::VtableInstance => seen[4] = true,
        HookKind::Detach => seen[5] = true,
    }
}

fn tick_detour_error(err: &DetourError, seen: &mut [bool; 12]) {
    match err {
        DetourError::NotStarted => seen[0] = true,
        DetourError::AllocationFailed => seen[1] = true,
        DetourError::RelocationFailed => seen[2] = true,
        DetourError::InvalidParameter => seen[3] = true,
        DetourError::Pattern(_) => seen[4] = true,
        DetourError::PatternNotFound => seen[5] = true,
        DetourError::Iat(_) => seen[6] = true,
        DetourError::Eat(_) => seen[7] = true,
        DetourError::Vtable(_) => seen[8] = true,
        DetourError::CommitFailed { .. } => seen[9] = true,
        DetourError::ThreadContextUnavailable { .. } => seen[10] = true,
        DetourError::ThreadsNotFrozen => seen[11] = true,
    }
}

fn tick_iat_hook_error(err: &IatHookError, seen: &mut [bool; 6]) {
    match err {
        IatHookError::InvalidParameter => seen[0] = true,
        IatHookError::InvalidPeImage => seen[1] = true,
        IatHookError::ImportTableUnavailable => seen[2] = true,
        IatHookError::NameResolutionUnavailable => seen[3] = true,
        IatHookError::TargetNotFound => seen[4] = true,
        IatHookError::ProtectFailed(_) => seen[5] = true,
    }
}

fn tick_eat_hook_error(err: &EatHookError, seen: &mut [bool; 8]) {
    match err {
        EatHookError::InvalidParameter => seen[0] = true,
        EatHookError::InvalidPeImage => seen[1] = true,
        EatHookError::ExportTableUnavailable => seen[2] = true,
        EatHookError::TargetNotFound => seen[3] = true,
        EatHookError::TargetIsForwarder => seen[4] = true,
        EatHookError::DetourUnreachable => seen[5] = true,
        EatHookError::AllocationFailed => seen[6] = true,
        EatHookError::ProtectFailed(_) => seen[7] = true,
    }
}

fn tick_veh_hook_error(err: &VehHookError, seen: &mut [bool; 5]) {
    match err {
        VehHookError::InvalidParameter => seen[0] = true,
        VehHookError::NoFreeSlot => seen[1] = true,
        VehHookError::AlreadyHooked => seen[2] = true,
        VehHookError::HandlerRegistrationFailed => seen[3] = true,
        VehHookError::GatewayBuildFailed => seen[4] = true,
    }
}

fn tick_int3_hook_error(err: &Int3HookError, seen: &mut [bool; 6]) {
    match err {
        Int3HookError::InvalidParameter => seen[0] = true,
        Int3HookError::NoFreeSlot => seen[1] = true,
        Int3HookError::AlreadyHooked => seen[2] = true,
        Int3HookError::HandlerRegistrationFailed => seen[3] = true,
        Int3HookError::PatchFailed => seen[4] = true,
        Int3HookError::GatewayBuildFailed => seen[5] = true,
    }
}

fn tick_vtable_hook_error(err: &VTableHookError, seen: &mut [bool; 3]) {
    match err {
        VTableHookError::InvalidParameter => seen[0] = true,
        VTableHookError::AllocationFailed => seen[1] = true,
        VTableHookError::ProtectFailed(_) => seen[2] = true,
    }
}

fn tick_delay_hook_error(err: &DelayHookError, seen: &mut [bool; 3]) {
    match err {
        DelayHookError::InvalidParameter => seen[0] = true,
        DelayHookError::LdrHookFailed => seen[1] = true,
        DelayHookError::InstallFailed(_) => seen[2] = true,
    }
}

fn tick_pattern_error(err: &PatternError, seen: &mut [bool; 4]) {
    match err {
        PatternError::Empty => seen[0] = true,
        PatternError::InvalidToken(_) => seen[1] = true,
        PatternError::InvalidMaskChar(_) => seen[2] = true,
        PatternError::MaskLengthMismatch { .. } => seen[3] = true,
    }
}

fn tick_detect_error(err: &DetectError, seen: &mut [bool; 4]) {
    match err {
        DetectError::NullPointer => seen[0] = true,
        DetectError::NotFound => seen[1] = true,
        DetectError::NotInModule => seen[2] = true,
        DetectError::FileUnreadable => seen[3] = true,
    }
}

fn tick_signature_error(err: &SignatureError, seen: &mut [bool; 3]) {
    match err {
        SignatureError::NullPointer => seen[0] = true,
        SignatureError::NotFound => seen[1] = true,
        SignatureError::UnreadableCode => seen[2] = true,
    }
}

fn tick_watchdog_error(err: &WatchdogError, seen: &mut [bool; 1]) {
    match err {
        WatchdogError::InvalidParameter => seen[0] = true,
    }
}

fn tick_pe_error(err: &PeError, seen: &mut [bool; 5]) {
    match err {
        PeError::NullModule => seen[0] = true,
        PeError::InvalidDosHeader => seen[1] = true,
        PeError::InvalidNtHeader => seen[2] = true,
        PeError::InvalidNtSignature => seen[3] = true,
        PeError::InvalidOptionalHeader => seen[4] = true,
    }
}

#[test]
fn hook_kind_display_covers_every_variant() {
    let cases = [
        (HookKind::Inline, "inline"),
        (HookKind::Iat, "IAT"),
        (HookKind::Eat, "EAT"),
        (HookKind::Vtable, "VTable"),
        (HookKind::VtableInstance, "per-instance VTable"),
        (HookKind::Detach, "detach"),
    ];
    for (kind, text) in &cases {
        assert_eq!(kind.to_string(), *text, "{kind:?}");
    }
    assert_every_variant(cases.iter().map(|(kind, _)| kind), tick_hook_kind);
}

#[test]
fn detour_error_display_covers_every_variant() {
    let cases = [
        (
            DetourError::NotStarted,
            "Transaction not started or already finished",
        ),
        (
            DetourError::AllocationFailed,
            "Failed to allocate memory for trampoline",
        ),
        (
            DetourError::RelocationFailed,
            "Failed to relocate instructions to trampoline",
        ),
        (
            DetourError::InvalidParameter,
            "One or more parameters were invalid",
        ),
        (
            DetourError::Pattern(PatternError::Empty),
            "Signature parse error: signature is empty",
        ),
        (
            DetourError::PatternNotFound,
            "Signature did not match in the target module",
        ),
        (
            DetourError::Iat(IatHookError::TargetNotFound),
            "IAT hook error: target import not found",
        ),
        (
            DetourError::Eat(EatHookError::TargetIsForwarder),
            "EAT hook error: target export is a forwarder, not code",
        ),
        (
            DetourError::Vtable(VTableHookError::InvalidParameter),
            "VTable hook error: invalid VTable hook parameters",
        ),
        (
            DetourError::CommitFailed {
                index: 2,
                kind: HookKind::Inline,
                source: Box::new(DetourError::AllocationFailed),
            },
            "commit failed at inline hook #2 (rolled back): \
             Failed to allocate memory for trampoline",
        ),
        (
            DetourError::ThreadContextUnavailable { thread_id: 4711 },
            "Could not read the context of thread 4711",
        ),
        (
            DetourError::ThreadsNotFrozen,
            "Threads kept starting while the process was suspended",
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
    assert_every_variant(cases.iter().map(|(err, _)| err), tick_detour_error);

    // Error::source is Some only for CommitFailed.
    use std::error::Error;
    assert!(DetourError::NotStarted.source().is_none());
    let nested = DetourError::CommitFailed {
        index: 1,
        kind: HookKind::Eat,
        source: Box::new(DetourError::InvalidParameter),
    };
    let source = nested.source().expect("CommitFailed has a source");
    assert_eq!(source.to_string(), "One or more parameters were invalid");
}

#[test]
fn detour_error_from_conversions() {
    let from_iat: DetourError = IatHookError::InvalidParameter.into();
    assert!(matches!(from_iat, DetourError::Iat(_)));

    let from_pat: DetourError = PatternError::Empty.into();
    assert!(matches!(from_pat, DetourError::Pattern(_)));

    let from_eat: DetourError = EatHookError::TargetNotFound.into();
    assert!(matches!(from_eat, DetourError::Eat(_)));

    let from_vtable: DetourError = VTableHookError::AllocationFailed.into();
    assert!(matches!(from_vtable, DetourError::Vtable(_)));
}

#[test]
fn iat_hook_error_display() {
    let cases = [
        (
            IatHookError::InvalidParameter,
            "invalid IAT hook parameters".to_string(),
        ),
        (IatHookError::InvalidPeImage, "invalid PE image".to_string()),
        (
            IatHookError::ImportTableUnavailable,
            "import table unavailable".to_string(),
        ),
        (
            IatHookError::NameResolutionUnavailable,
            "name resolution unavailable".to_string(),
        ),
        (
            IatHookError::TargetNotFound,
            "target import not found".to_string(),
        ),
        (
            IatHookError::ProtectFailed(io_err()),
            format!("failed to change page protection: {}", io_err()),
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
    assert_every_variant(cases.iter().map(|(err, _)| err), tick_iat_hook_error);
}

#[test]
fn eat_hook_error_display() {
    let cases = [
        (
            EatHookError::InvalidParameter,
            "invalid EAT hook parameters".to_string(),
        ),
        (EatHookError::InvalidPeImage, "invalid PE image".to_string()),
        (
            EatHookError::ExportTableUnavailable,
            "export table unavailable".to_string(),
        ),
        (
            EatHookError::TargetNotFound,
            "target export not found".to_string(),
        ),
        (
            EatHookError::TargetIsForwarder,
            "target export is a forwarder, not code".to_string(),
        ),
        (
            EatHookError::DetourUnreachable,
            "detour is unreachable as a 32-bit export RVA".to_string(),
        ),
        (
            EatHookError::AllocationFailed,
            "failed to allocate jump stub for detour".to_string(),
        ),
        (
            EatHookError::ProtectFailed(io_err()),
            format!("failed to change page protection: {}", io_err()),
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
    assert_every_variant(cases.iter().map(|(err, _)| err), tick_eat_hook_error);
}

#[test]
fn veh_hook_error_display() {
    let cases = [
        (
            VehHookError::InvalidParameter,
            "invalid VEH hook parameters",
        ),
        (
            VehHookError::NoFreeSlot,
            "all four hardware breakpoint slots are in use",
        ),
        (
            VehHookError::AlreadyHooked,
            "target address is already VEH-hooked",
        ),
        (
            VehHookError::HandlerRegistrationFailed,
            "failed to register the vectored exception handler",
        ),
        (
            VehHookError::GatewayBuildFailed,
            "failed to build the call-original gateway for the target",
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
    assert_every_variant(cases.iter().map(|(err, _)| err), tick_veh_hook_error);
}

#[test]
fn int3_hook_error_display() {
    let cases = [
        (
            Int3HookError::InvalidParameter,
            "invalid INT3 hook parameters",
        ),
        (
            Int3HookError::NoFreeSlot,
            "all 256 INT3 hook slots are in use",
        ),
        (
            Int3HookError::AlreadyHooked,
            "target address is already hooked",
        ),
        (
            Int3HookError::HandlerRegistrationFailed,
            "failed to register the vectored exception handler",
        ),
        (
            Int3HookError::PatchFailed,
            "failed to write the INT3 byte into the target",
        ),
        (
            Int3HookError::GatewayBuildFailed,
            "failed to build the call-original gateway for the target",
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
    assert_every_variant(cases.iter().map(|(err, _)| err), tick_int3_hook_error);
}

#[test]
fn vtable_hook_error_display() {
    let cases = [
        (
            VTableHookError::InvalidParameter,
            "invalid VTable hook parameters".to_string(),
        ),
        (
            VTableHookError::AllocationFailed,
            "failed to allocate memory for cloned VTable".to_string(),
        ),
        (
            VTableHookError::ProtectFailed(io_err()),
            format!("failed to change page protection: {}", io_err()),
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
    assert_every_variant(cases.iter().map(|(err, _)| err), tick_vtable_hook_error);
}

#[test]
fn delay_hook_error_display() {
    let cases = [
        (
            DelayHookError::InvalidParameter,
            "invalid delay-hook parameters",
        ),
        (
            DelayHookError::LdrHookFailed,
            "failed to hook ntdll!LdrLoadDll",
        ),
        (
            DelayHookError::InstallFailed(Int3HookError::AlreadyHooked),
            "failed to hook the loaded export: target address is already hooked",
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
    assert_every_variant(cases.iter().map(|(err, _)| err), tick_delay_hook_error);
}

#[test]
fn pattern_error_display_covers_every_variant() {
    let cases = [
        (PatternError::Empty, "signature is empty"),
        (
            PatternError::InvalidToken("ZZ".to_string()),
            "invalid signature token 'ZZ' (expected a hex byte or '?')",
        ),
        (
            PatternError::InvalidMaskChar('q'),
            "invalid mask character 'q' (expected 'x' or '?')",
        ),
        (
            PatternError::MaskLengthMismatch { bytes: 3, mask: 2 },
            "mask length (2) does not match pattern length (3)",
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
    assert_every_variant(cases.iter().map(|(err, _)| err), tick_pattern_error);
}

#[test]
fn detect_error_display_covers_every_variant() {
    let cases = [
        (DetectError::NullPointer, "null pointer"),
        (DetectError::NotFound, "module or export not found"),
        (
            DetectError::NotInModule,
            "address is not inside a loaded module",
        ),
        (DetectError::FileUnreadable, "module file could not be read"),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
    assert_every_variant(cases.iter().map(|(err, _)| err), tick_detect_error);
}

#[test]
fn signature_error_display_covers_every_variant() {
    let cases = [
        (SignatureError::NullPointer, "null function pointer"),
        (SignatureError::NotFound, "module or export not found"),
        (
            SignatureError::UnreadableCode,
            "function code is not readable",
        ),
    ];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
    assert_every_variant(cases.iter().map(|(err, _)| err), tick_signature_error);
}

#[test]
fn watchdog_error_display_covers_every_variant() {
    let cases = [(
        WatchdogError::InvalidParameter,
        "invalid watchdog region (null target or zero len)",
    )];
    for (err, text) in &cases {
        assert_eq!(err.to_string(), *text, "{err:?}");
    }
    assert_every_variant(cases.iter().map(|(err, _)| err), tick_watchdog_error);
}

// `PeError` has no `Display`; its public surface is `Debug` and the
// conversion into `EatHookError`.
#[test]
fn pe_error_converts_into_eat_hook_error() {
    let cases = [
        (
            PeError::NullModule,
            "NullModule",
            "invalid EAT hook parameters",
        ),
        (
            PeError::InvalidDosHeader,
            "InvalidDosHeader",
            "invalid PE image",
        ),
        (
            PeError::InvalidNtHeader,
            "InvalidNtHeader",
            "invalid PE image",
        ),
        (
            PeError::InvalidNtSignature,
            "InvalidNtSignature",
            "invalid PE image",
        ),
        (
            PeError::InvalidOptionalHeader,
            "InvalidOptionalHeader",
            "invalid PE image",
        ),
    ];
    assert_every_variant(cases.iter().map(|(err, _, _)| err), tick_pe_error);
    for (err, debug, converted) in cases {
        assert_eq!(format!("{err:?}"), debug);
        assert_eq!(EatHookError::from(err).to_string(), converted, "{debug}");
    }
}
