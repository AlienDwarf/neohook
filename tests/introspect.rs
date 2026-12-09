// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(windows)]

//! Integration tests for the module / PE introspection API.

use neohook::{
    enumerate_exports, enumerate_imports, enumerate_modules, find_function,
    find_function_by_ordinal, get_entry_point, get_module_handle, get_module_size,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};

fn kernel32() -> HMODULE {
    get_module_handle("kernel32.dll").expect("kernel32.dll should be loaded")
}

/// A loaded module's handle, asked of the system. Null if it is not loaded.
fn loaded_module(name: &str) -> HMODULE {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe { GetModuleHandleW(wide.as_ptr()) }
}

/// What `GetProcAddress` resolves `name` to in `module`.
fn proc_address(module: HMODULE, name: &std::ffi::CStr) -> *const u8 {
    unsafe { GetProcAddress(module, name.as_ptr().cast()) }
        .unwrap_or_else(|| panic!("{name:?} does not resolve")) as *const u8
}

/// An export as the export directory of a module describes it.
struct RawExport {
    ordinal: u32,
    /// Where the directory points: the function, or its forwarder string.
    address: *const u8,
    /// The `"DLL.Name"` the export forwards to, if it does.
    forwarder: Option<String>,
}

/// The addresses the export directory of the image at `base` occupies, read
/// from its headers.
fn export_directory(base: HMODULE) -> std::ops::Range<usize> {
    let base = base as *const u8;
    let u32_at = |rva: usize| unsafe { base.add(rva).cast::<u32>().read_unaligned() } as usize;
    // The data directories follow 96 bytes of PE32 or 112 bytes of PE32+
    // optional header; the export directory is the first of them.
    let optional = u32_at(0x3C) + 4 + 20;
    let pe32_plus = unsafe { base.add(optional).cast::<u16>().read_unaligned() } == 0x20B;
    let directories = optional + if pe32_plus { 112 } else { 96 };
    let start = base as usize + u32_at(directories);
    start..start + u32_at(directories + 4)
}

/// Looks `name` up in the export directory of the image at `base` by hand.
fn raw_export(base: HMODULE, name: &str) -> RawExport {
    let directory = export_directory(base);
    let base = base as *const u8;
    let u32_at = |rva: usize| unsafe { base.add(rva).cast::<u32>().read_unaligned() } as usize;
    let u16_at = |rva: usize| unsafe { base.add(rva).cast::<u16>().read_unaligned() } as usize;
    let str_at = |rva: usize| {
        unsafe { std::ffi::CStr::from_ptr(base.add(rva).cast()) }
            .to_str()
            .expect("export string")
    };
    let dir = directory.start - base as usize;

    // IMAGE_EXPORT_DIRECTORY: Base at 16, NumberOfNames at 24, then the RVAs
    // of the function, name and name-ordinal tables.
    let ordinal_base = u32_at(dir + 16);
    let names = u32_at(dir + 24);
    let functions = u32_at(dir + 28);
    let name_table = u32_at(dir + 32);
    let index_table = u32_at(dir + 36);

    let slot = (0..names)
        .find(|&i| str_at(u32_at(name_table + 4 * i)) == name)
        .unwrap_or_else(|| panic!("{name} is not exported"));
    let index = u16_at(index_table + 2 * slot);
    let rva = u32_at(functions + 4 * index);
    RawExport {
        ordinal: (ordinal_base + index) as u32,
        address: unsafe { base.add(rva) },
        // An entry pointing back into the directory is a forwarder string.
        forwarder: directory
            .contains(&(base as usize + rva))
            .then(|| str_at(rva).to_owned()),
    }
}

#[test]
fn enumerate_modules_lists_kernel32() {
    let modules = enumerate_modules();
    assert!(!modules.is_empty(), "expected at least one loaded module");

    let found = modules
        .iter()
        .any(|m| m.name.eq_ignore_ascii_case("kernel32.dll") && !m.base.is_null());
    assert!(found, "kernel32.dll should appear in the module list");
}

#[test]
fn entry_point_lies_within_the_module_image() {
    let h = kernel32();
    let entry = get_entry_point(h).expect("kernel32 should have an entry point") as usize;

    let base = h as usize;
    let end = base + get_module_size(h) as usize;
    assert!(
        entry >= base && entry < end,
        "entry point {entry:#x} outside [{base:#x}, {end:#x})"
    );
}

#[test]
fn entry_point_of_null_resolves_main_executable() {
    // `AddressOfEntryPoint` of the test executable, read from its headers.
    let exe = unsafe { GetModuleHandleW(std::ptr::null()) } as *const u8;
    let expected = unsafe {
        let nt = exe.add(exe.add(0x3C).cast::<u32>().read_unaligned() as usize);
        // Signature (4) + file header (20), then 16 bytes into the optional
        // header, for PE32 and PE32+ alike.
        let rva = nt.add(4 + 20 + 16).cast::<u32>().read_unaligned();
        exe.add(rva as usize)
    };

    assert_eq!(
        get_entry_point(std::ptr::null_mut()),
        Some(expected),
        "null handle should resolve the main executable entry point"
    );
}

#[test]
fn exports_contain_getprocaddress() {
    let exports = unsafe { enumerate_exports(kernel32()) }.expect("kernel32 exports");
    assert!(!exports.is_empty());

    let gpa = exports
        .iter()
        .find(|e| e.name.as_deref() == Some("GetProcAddress"))
        .expect("GetProcAddress should be exported by kernel32");
    assert_eq!(gpa.address, proc_address(kernel32(), c"GetProcAddress"));
    assert_eq!(gpa.forwarder, None, "kernel32 implements it itself");

    // Ordinal, address and forwarder of each sampled export are those of the
    // export directory, read by hand.
    for name in ["GetProcAddress", "GetModuleHandleW", "HeapAlloc", "Sleep"] {
        let raw = raw_export(kernel32(), name);
        let export = exports
            .iter()
            .find(|e| e.name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("{name} should be exported by kernel32"));
        assert_eq!(export.ordinal, raw.ordinal, "{name}");
        assert_eq!(export.address, raw.address, "{name}");
        assert_eq!(export.forwarder, raw.forwarder, "{name}");
    }
}

#[test]
fn exports_report_forwarders() {
    let exports = unsafe { enumerate_exports(kernel32()) }.expect("kernel32 exports");

    // kernel32 has forwarded HeapAlloc to ntdll since Windows Vista.
    let heap_alloc = exports
        .iter()
        .find(|e| e.name.as_deref() == Some("HeapAlloc"))
        .expect("HeapAlloc should be exported by kernel32");
    assert_eq!(
        heap_alloc.forwarder.as_deref(),
        Some("NTDLL.RtlAllocateHeap")
    );
    // The loader follows the forwarder: the name resolves into ntdll.
    assert_eq!(
        proc_address(kernel32(), c"HeapAlloc"),
        proc_address(loaded_module("ntdll.dll"), c"RtlAllocateHeap")
    );
    // The entry itself points at the forwarder string, not at code.
    let text = unsafe { std::ffi::CStr::from_ptr(heap_alloc.address.cast()) };
    assert_eq!(text.to_str(), Ok("NTDLL.RtlAllocateHeap"));

    // An export is a forwarder exactly if the loader resolves its name to
    // something outside kernel32. Of the forwarders only those to ntdll are
    // asked for: they resolve without loading a module.
    let base = kernel32() as usize;
    let nt = base + unsafe { ((base + 0x3C) as *const u32).read_unaligned() } as usize;
    // SizeOfImage sits 0x50 bytes into the NT headers, PE32 and PE32+ alike.
    let size = unsafe { ((nt + 0x50) as *const u32).read_unaligned() } as usize;
    let image = base..base + size;
    // A forwarder string lies in the export directory, a function does not.
    let directory = export_directory(kernel32());
    let mut forwarded = 0;
    let mut own = 0;
    for export in &exports {
        assert_eq!(
            export.forwarder.is_some(),
            directory.contains(&(export.address as usize)),
            "{:?} (#{}) with forwarder {:?}",
            export.name,
            export.ordinal,
            export.forwarder
        );
        let Some(name) = &export.name else { continue };
        let to_ntdll = export
            .forwarder
            .as_deref()
            .is_some_and(|f| f.starts_with("NTDLL."));
        if export.forwarder.is_some() && !to_ntdll {
            continue;
        }
        let c_name = std::ffi::CString::new(name.as_str()).unwrap();
        let resolved = proc_address(kernel32(), &c_name);
        assert_eq!(
            export.forwarder.is_some(),
            !image.contains(&(resolved as usize)),
            "{name} with forwarder {:?} resolves to {resolved:p}",
            export.forwarder
        );
        if export.forwarder.is_some() {
            forwarded += 1;
        } else {
            assert_eq!(export.address, resolved, "{name}");
            own += 1;
        }
    }
    assert!(forwarded > 0 && own > 0, "{forwarded} forwarded, {own} own");
}

#[test]
fn imports_of_test_executable_are_non_empty() {
    let h = unsafe { GetModuleHandleW(std::ptr::null()) };
    assert!(!h.is_null());

    let imports = unsafe { enumerate_imports(h) }.expect("self imports");
    assert!(
        !imports.is_empty(),
        "the test executable should import from system DLLs"
    );
    // Every import names a source DLL.
    assert!(imports.iter().all(|i| !i.dll.is_empty()));

    // This test calls GetModuleHandleW itself, so the executable imports it
    // by name, bound to what the loader resolves the name to.
    let import = imports
        .iter()
        .find(|i| i.name.as_deref() == Some("GetModuleHandleW"))
        .expect("GetModuleHandleW is imported");
    assert!(
        import.dll.eq_ignore_ascii_case("kernel32.dll"),
        "imported from {}",
        import.dll
    );
    assert_eq!(import.ordinal, None);
    assert_eq!(
        import.address,
        proc_address(kernel32(), c"GetModuleHandleW")
    );

    // So is every other import by name from kernel32.
    let mut checked = 0;
    for import in &imports {
        let Some(name) = &import.name else {
            assert!(import.ordinal.is_some(), "neither name nor ordinal");
            continue;
        };
        assert_eq!(import.ordinal, None, "{name}");
        if import.dll.eq_ignore_ascii_case("kernel32.dll") {
            let c_name = std::ffi::CString::new(name.as_str()).unwrap();
            assert_eq!(import.address, proc_address(kernel32(), &c_name), "{name}");
            checked += 1;
        }
    }
    assert!(checked > 1, "only {checked} kernel32 imports");
}

#[test]
fn find_function_by_ordinal_matches_named_lookup() {
    // Pick a non-forwarded, named kernel32 export and round-trip it through the
    // ordinal-based resolver. For a non-forwarded export, GetProcAddress by name
    // and by ordinal must agree.
    let exports = unsafe { enumerate_exports(kernel32()) }.expect("kernel32 exports");

    let sample = exports
        .iter()
        .find(|e| e.name.is_some() && e.forwarder.is_none() && e.ordinal <= u16::MAX as u32)
        .expect("kernel32 should have a named, non-forwarded export");

    let name = sample.name.as_deref().unwrap();
    let by_name = find_function("kernel32.dll", name).expect("named lookup should resolve");
    let by_ordinal = find_function_by_ordinal("kernel32.dll", sample.ordinal as u16)
        .expect("ordinal lookup should resolve");

    assert_eq!(
        by_name, by_ordinal,
        "name and ordinal lookups should resolve to the same address for {name}"
    );

    // Both are where the export directory, read by hand, puts the function.
    let raw = raw_export(kernel32(), name);
    assert_eq!(raw.forwarder, None, "{name} was reported as not forwarded");
    assert_eq!(sample.ordinal, raw.ordinal, "{name}");
    assert_eq!(by_ordinal, raw.address, "{name}");

    // A fixed export, with nothing taken from the library: the ordinal from
    // the directory, the address from the loader.
    let raw = raw_export(kernel32(), "GetModuleHandleW");
    assert_eq!(raw.forwarder, None);
    let expected = proc_address(kernel32(), c"GetModuleHandleW");
    assert_eq!(raw.address, expected);
    assert_eq!(
        find_function_by_ordinal("kernel32.dll", raw.ordinal as u16),
        Some(expected)
    );
    assert_eq!(
        find_function("kernel32.dll", "GetModuleHandleW"),
        Some(expected)
    );

    // The ordinal of a forwarder resolves to the function it forwards to.
    let raw = raw_export(kernel32(), "HeapAlloc");
    assert_eq!(raw.forwarder.as_deref(), Some("NTDLL.RtlAllocateHeap"));
    assert_eq!(
        find_function_by_ordinal("kernel32.dll", raw.ordinal as u16),
        Some(proc_address(loaded_module("ntdll.dll"), c"RtlAllocateHeap"))
    );

    // An ordinal past the last export resolves to nothing.
    let last = exports.iter().map(|e| e.ordinal).max().unwrap();
    assert_eq!(
        find_function_by_ordinal("kernel32.dll", last as u16 + 1),
        None
    );
}

#[test]
fn introspection_rejects_invalid_module() {
    let mut stack_value = 0u32;
    let fake = (&mut stack_value as *mut u32).cast::<core::ffi::c_void>() as HMODULE;

    assert!(unsafe { enumerate_exports(fake) }.is_err());
    assert!(unsafe { enumerate_imports(fake) }.is_err());
    assert!(get_entry_point(fake).is_none());
}

#[test]
fn enumerate_modules_is_never_empty_while_modules_load() {
    // Snapshots fail transiently while another thread changes the module list.
    //
    // The list only changes if the libraries are not loaded yet: loading one
    // that is merely counts a reference.
    const CHURNED: [&str; 3] = ["version.dll", "winmm.dll", "msimg32.dll"];
    for dll in CHURNED {
        assert!(
            loaded_module(dll).is_null(),
            "{dll} is already loaded, loading it again would not change the module list"
        );
    }

    let stop = Arc::new(AtomicBool::new(false));
    let cycles = Arc::new(AtomicUsize::new(0));
    let churn = {
        let stop = Arc::clone(&stop);
        let cycles = Arc::clone(&cycles);
        std::thread::spawn(move || {
            let dlls: Vec<Vec<u16>> = CHURNED
                .iter()
                .map(|d| d.encode_utf16().chain(std::iter::once(0)).collect())
                .collect();
            while !stop.load(Ordering::Relaxed) {
                for dll in &dlls {
                    let h = unsafe { LoadLibraryW(dll.as_ptr()) };
                    assert!(!h.is_null(), "a churned library failed to load");
                    assert_ne!(unsafe { FreeLibrary(h) }, 0);
                }
                cycles.fetch_add(1, Ordering::Relaxed);
            }
        })
    };

    let start = Instant::now();
    let mut calls = 0;
    let mut empty = 0;
    while calls < 5000 && start.elapsed() < Duration::from_millis(2500) {
        if enumerate_modules().is_empty() {
            empty += 1;
        }
        calls += 1;
    }

    stop.store(true, Ordering::Relaxed);
    churn.join().expect("churn thread");
    let cycles = cycles.load(Ordering::Relaxed);
    eprintln!("{calls} snapshots, {empty} empty, {cycles} load/unload cycles");
    assert_eq!(empty, 0, "{empty} of {calls} snapshots were empty");

    // The libraries really came and went while the snapshots were taken.
    assert!(cycles >= 10, "only {cycles} load/unload cycles ran");
    for dll in CHURNED {
        assert!(loaded_module(dll).is_null(), "{dll} stayed loaded");
    }
}
