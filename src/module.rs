// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0
use std::ffi::CString;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::LibraryLoader::*;

pub fn get_module_size(h_module: HMODULE) -> u32 {
    // Read SizeOfImage from the PE headers instead of using VirtualQuery, which
    // can be unreliable for modules with non-standard memory layouts. The shared
    // parser validates the headers first, so a non-module address yields 0.
    crate::pe::parse_module_image(h_module)
        .map(|image| image.size as u32)
        .unwrap_or(0)
}

pub fn find_function(module_name: &str, function_name: &str) -> Option<*const u8> {
    // Encode the module and function names as UTF-16, which is required by Windows APIs.
    let module_name_wide: Vec<u16> = module_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // Get a handle to the module. This will return a handle to the module if it's already loaded in the process.
    let h_module = unsafe {
        let mut h = GetModuleHandleW(module_name_wide.as_ptr());
        if h.is_null() {
            // If the module is not already loaded, we can try to load it
            h = LoadLibraryW(module_name_wide.as_ptr());
        }
        h
    };

    if h_module.is_null() {
        return None; // Module not found
    }

    // Encode the function name as UTF-8, which is required by GetProcAddress.
    let function_name_cstr = match CString::new(function_name) {
        Ok(cstr) => cstr,
        Err(_) => return None, // Invalid function name
    };

    // Get the address of the function within the module.
    let func_address =
        unsafe { GetProcAddress(h_module, function_name_cstr.as_ptr() as *const u8) };

    // If the function is not found, GetProcAddress returns null. We return None in that case.
    // If the function is found, we return its address as a pointer to first byte of the function
    func_address.map(|addr| addr as *const u8)
}

/// Resolves an exported function by its ordinal rather than its name.
///
/// Loads the module if it is not already present (mirroring [`find_function`]),
/// then resolves the export through `GetProcAddress` using the
/// `MAKEINTRESOURCE` convention: when the high word of the name pointer is zero,
/// the low word is treated as the ordinal.
///
/// # Parameters
/// - `module_name`: The module (DLL) file name, e.g. `"kernel32.dll"`.
/// - `ordinal`: The export ordinal to resolve.
/// # Returns
/// `Some(*const u8)` pointing at the function, or `None` if the module could
/// not be found/loaded or the ordinal is not exported.
pub fn find_function_by_ordinal(module_name: &str, ordinal: u16) -> Option<*const u8> {
    let module_name_wide: Vec<u16> = module_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let h_module = unsafe {
        let mut h = GetModuleHandleW(module_name_wide.as_ptr());
        if h.is_null() {
            h = LoadLibraryW(module_name_wide.as_ptr());
        }
        h
    };

    if h_module.is_null() {
        return None;
    }

    // GetProcAddress accepts an ordinal when the pointer's high word is zero
    // (the MAKEINTRESOURCE convention). The low word carries the ordinal value.
    let func_address = unsafe { GetProcAddress(h_module, ordinal as usize as *const u8) };

    func_address.map(|addr| addr as *const u8)
}

/// Gets a (pseudo) handle to a loaded module by its name. This is a simple wrapper around `GetModuleHandleW` that returns an Option type for better error handling.
/// # Parameters
/// - `module_name`: The name of the module (DLL) to get the handle for. This should be the filename of the module, e.g., "kernel32.dll".
/// # Returns
/// `Some(HMODULE)` if the module is found, or `None` if the module is not loaded in the process.
pub fn get_module_handle(module_name: &str) -> Option<HMODULE> {
    unsafe {
        // Encode the module name as UTF-16, which is required by Windows APIs.
        let module_wide: Vec<u16> = module_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        // Get a handle to the module
        let h_module = GetModuleHandleW(module_wide.as_ptr());
        if !h_module.is_null() {
            // If the module is found, return its handle
            Some(h_module)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Foundation::HMODULE;
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

    use crate::module;

    #[test]
    fn get_module_size_returns_plausible_size_for_known_module() {
        let h_kernel32 =
            module::get_module_handle("kernel32.dll").expect("failed to get kernel32.dll handle");

        let size = module::get_module_size(h_kernel32);

        assert!(
            size > 0x10000,
            "kernel32.dll size looks implausibly small: {size}"
        );

        // SizeOfImage, read straight from the headers. It sits 0x50 bytes
        // into the NT headers for PE32 and PE32+ alike.
        let base = h_kernel32 as usize;
        let nt = base + unsafe { *((base + 0x3C) as *const u32) } as usize;
        assert_eq!(size, unsafe { *((nt + 0x50) as *const u32) });
    }

    #[test]
    fn get_module_size_returns_zero_for_invalid_handles() {
        let null_size = module::get_module_size(std::ptr::null_mut());
        assert_eq!(null_size, 0, "null module handle should return size 0");

        let mut stack_value = 0u32;
        let fake_module = (&mut stack_value as *mut u32).cast::<core::ffi::c_void>() as HMODULE;

        let fake_size = module::get_module_size(fake_module);
        assert_eq!(fake_size, 0, "non-module address should return size 0");
    }

    #[test]
    fn find_function_returns_address_for_existing_export() {
        let addr = module::find_function("kernel32.dll", "GetTickCount")
            .expect("expected GetTickCount to be found in kernel32.dll");

        assert_eq!(addr as usize, get_tick_count() as usize);
    }

    /// `kernel32!GetTickCount` as the loader resolves it.
    fn get_tick_count() -> *const u8 {
        let h_kernel32 =
            module::get_module_handle("kernel32.dll").expect("failed to get kernel32.dll handle");
        let addr = unsafe { GetProcAddress(h_kernel32, c"GetTickCount".as_ptr().cast()) };
        addr.expect("GetTickCount resolves") as *const u8
    }

    #[test]
    fn find_function_by_ordinal_resolves_the_export_with_that_ordinal() {
        let h_kernel32 =
            module::get_module_handle("kernel32.dll").expect("failed to get kernel32.dll handle");
        let exports =
            unsafe { crate::introspect::enumerate_exports(h_kernel32) }.expect("kernel32 exports");
        let ordinal = exports
            .iter()
            .find(|e| e.name.as_deref() == Some("GetTickCount"))
            .expect("GetTickCount is exported")
            .ordinal;

        let addr = module::find_function_by_ordinal("kernel32.dll", ordinal as u16)
            .expect("the ordinal of GetTickCount resolves");
        assert_eq!(addr as usize, get_tick_count() as usize);
    }

    #[test]
    fn find_function_returns_none_for_missing_export() {
        let addr = module::find_function("kernel32.dll", "DefinitelyNotARealWindowsExport_123");
        assert!(addr.is_none(), "missing export should return None");
    }

    #[test]
    fn find_function_returns_none_for_missing_module() {
        let addr = module::find_function("fantasy_dll_999.dll", "SomeFunc");
        assert!(addr.is_none(), "missing DLL should return None");
    }

    #[test]
    fn get_module_handle_returns_none_for_missing_module() {
        let handle = module::get_module_handle("fantasy_dll_999.dll");
        assert!(handle.is_none(), "missing DLL should return None");
    }

    #[test]
    fn find_function_by_ordinal_returns_none_for_missing_module() {
        let addr = module::find_function_by_ordinal("fantasy_dll_999.dll", 1);
        assert!(addr.is_none(), "missing DLL should return None");
    }

    #[test]
    fn find_function_by_ordinal_returns_none_for_absurd_ordinal() {
        let addr = module::find_function_by_ordinal("kernel32.dll", u16::MAX);
        assert!(addr.is_none(), "an out-of-range ordinal should not resolve");
    }

    #[test]
    fn find_function_returns_none_for_invalid_function_name_string() {
        let invalid_func_name = "Get\0TickCount";

        let addr = module::find_function("kernel32.dll", invalid_func_name);
        assert!(
            addr.is_none(),
            "embedded NUL in function name should return None"
        );
    }
}
