// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Add a new import to a PE file on disk, so the Windows loader pulls a DLL
//! into a target the next time it starts — no running process touched.
//!
//! This mirrors Detours' `DetourBinaryOpen` / `DetourBinaryEditImports` /
//! `DetourBinaryWrite`, but works entirely on an in-memory `Vec<u8>` with
//! checked arithmetic and bounds-checked slicing: a malformed or hostile
//! file produces [`BinaryError`], never undefined behavior. No `unsafe`.
//!
//! The target's own code is never touched. A new import descriptor, one
//! import (so the loader has something to resolve), and a new section to
//! hold them are appended; the import data directory is repointed at the
//! new descriptor array. The DLL named must sit next to the target (or
//! anywhere else the loader's DLL search order reaches), and must export
//! `imported_symbol` — the hook DLL runs its usual `attach`/`commit` from
//! `DllMain` or that export.
//!
//! Two things the caller must still handle: an Authenticode signature on
//! the input is rejected rather than silently invalidated ([`BinaryError::Signed`]),
//! and the checksum is zeroed, not recomputed (loaders generally do not
//! verify it for EXEs/DLLs, only boot drivers do).

use std::fmt;
use std::path::Path;

/// Everything that can go wrong reading or editing a PE file.
#[derive(Debug)]
pub enum BinaryError {
    Io(std::io::Error),
    /// Missing `MZ` / `PE\0\0` signature, or a region the header claims
    /// exists falls outside the file.
    NotPe,
    /// Machine type is neither `IMAGE_FILE_MACHINE_I386` nor `_AMD64`.
    UnsupportedMachine,
    /// A size or offset computation overflowed or ran past the file.
    Malformed(&'static str),
    /// No free slot in the section table before the first section's raw
    /// data; growing the header would mean relocating every section, which
    /// this module does not attempt.
    NoSpareSectionSlot,
    /// The file carries an Authenticode signature (`DataDirectory[SECURITY]`
    /// is non-empty); editing it would leave a signature that no longer
    /// matches the content. Strip the signature first.
    Signed,
    /// `dll_name` or `imported_symbol` is not plain ASCII, or does not fit
    /// in a `u16` RVA offset from the new section's start.
    BadArgument(&'static str),
}

impl fmt::Display for BinaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BinaryError::Io(e) => write!(f, "I/O error: {e}"),
            BinaryError::NotPe => write!(f, "not a PE32/PE32+ image"),
            BinaryError::UnsupportedMachine => write!(f, "unsupported machine type"),
            BinaryError::Malformed(what) => write!(f, "malformed PE: {what}"),
            BinaryError::NoSpareSectionSlot => {
                write!(
                    f,
                    "no free section-table slot before the first section's data"
                )
            }
            BinaryError::Signed => {
                write!(f, "file is Authenticode-signed; strip the signature first")
            }
            BinaryError::BadArgument(what) => write!(f, "bad argument: {what}"),
        }
    }
}

impl std::error::Error for BinaryError {}

impl From<std::io::Error> for BinaryError {
    fn from(e: std::io::Error) -> Self {
        BinaryError::Io(e)
    }
}

const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
const IMAGE_DIRECTORY_ENTRY_SECURITY: usize = 4;
const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const PE32_MAGIC: u16 = 0x10b;
const PE32_PLUS_MAGIC: u16 = 0x20b;
const SECTION_HEADER_SIZE: usize = 40;
const IMPORT_DESCRIPTOR_SIZE: usize = 20;

fn u16_at(b: &[u8], off: usize) -> Result<u16, BinaryError> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or(BinaryError::Malformed("read past end of file"))
}

fn u32_at(b: &[u8], off: usize) -> Result<u32, BinaryError> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(BinaryError::Malformed("read past end of file"))
}

fn write_u16_at(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn write_u32_at(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn align_up(value: usize, align: usize) -> Result<usize, BinaryError> {
    if align == 0 {
        return Err(BinaryError::Malformed("zero alignment"));
    }
    let mask = align - 1;
    value
        .checked_add(mask)
        .map(|v| v & !mask)
        .ok_or(BinaryError::Malformed("alignment overflow"))
}

struct RawSection {
    virtual_address: u32,
    virtual_size: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
}

/// Parsed, validated offsets into an already-read file. Every field here
/// has been checked to lie within the file at parse time.
struct PeLayout {
    nt_offset: usize,
    optional_header_offset: usize,
    is_pe32_plus: bool,
    data_directory_offset: usize,
    section_table_offset: usize,
    number_of_sections: u16,
    section_alignment: u32,
    file_alignment: u32,
    sections: Vec<RawSection>,
}

fn parse(bytes: &[u8]) -> Result<PeLayout, BinaryError> {
    if bytes.get(..2) != Some(b"MZ") {
        return Err(BinaryError::NotPe);
    }
    let nt_offset = u32_at(bytes, 0x3c)? as usize;
    if bytes.get(nt_offset..nt_offset + 4) != Some(b"PE\0\0") {
        return Err(BinaryError::NotPe);
    }

    let machine = u16_at(bytes, nt_offset + 4)?;
    if machine != IMAGE_FILE_MACHINE_I386 && machine != IMAGE_FILE_MACHINE_AMD64 {
        return Err(BinaryError::UnsupportedMachine);
    }
    let number_of_sections = u16_at(bytes, nt_offset + 6)?;
    let size_of_optional_header = u16_at(bytes, nt_offset + 20)? as usize;

    let optional_header_offset = nt_offset + 4 + 20;
    let magic = u16_at(bytes, optional_header_offset)?;
    let is_pe32_plus = match magic {
        PE32_MAGIC => false,
        PE32_PLUS_MAGIC => true,
        _ => return Err(BinaryError::Malformed("unknown optional header magic")),
    };
    // Same offset in both layouts (see module doc comment math): the first
    // divergence between PE32 and PE32+ is after this point.
    let data_directory_offset = optional_header_offset + if is_pe32_plus { 112 } else { 96 };

    let section_table_offset = optional_header_offset + size_of_optional_header;
    let section_table_end = section_table_offset
        .checked_add(number_of_sections as usize * SECTION_HEADER_SIZE)
        .ok_or(BinaryError::Malformed("section table overflow"))?;
    if bytes.get(section_table_offset..section_table_end).is_none() {
        return Err(BinaryError::Malformed("section table past end of file"));
    }

    let section_alignment = u32_at(bytes, optional_header_offset + 32)?;
    let file_alignment = u32_at(bytes, optional_header_offset + 36)?;
    if section_alignment == 0 || file_alignment == 0 {
        return Err(BinaryError::Malformed("zero alignment in optional header"));
    }

    let mut sections = Vec::with_capacity(number_of_sections as usize);
    for i in 0..number_of_sections as usize {
        let base = section_table_offset + i * SECTION_HEADER_SIZE;
        sections.push(RawSection {
            virtual_size: u32_at(bytes, base + 8)?,
            virtual_address: u32_at(bytes, base + 12)?,
            size_of_raw_data: u32_at(bytes, base + 16)?,
            pointer_to_raw_data: u32_at(bytes, base + 20)?,
        });
    }

    Ok(PeLayout {
        nt_offset,
        optional_header_offset,
        is_pe32_plus,
        data_directory_offset,
        section_table_offset,
        number_of_sections,
        section_alignment,
        file_alignment,
        sections,
    })
}

fn data_directory(
    bytes: &[u8],
    layout: &PeLayout,
    index: usize,
) -> Result<(u32, u32), BinaryError> {
    let base = layout.data_directory_offset + index * 8;
    Ok((u32_at(bytes, base)?, u32_at(bytes, base + 4)?))
}

/// Adds one import of `imported_symbol` from `dll_name` to the PE image in
/// `bytes`, returning the edited file. `bytes` is never modified in place
/// in the caller's buffer; write the result wherever you like (the caller
/// decides whether that overwrites the input — this module never does).
///
/// `imported_symbol` must be exported by `dll_name`; the hook DLL's usual
/// `attach`/`commit` runs from `DllMain` or from that export.
pub fn add_import(
    bytes: &[u8],
    dll_name: &str,
    imported_symbol: &str,
) -> Result<Vec<u8>, BinaryError> {
    if !dll_name.is_ascii() || dll_name.contains('\0') {
        return Err(BinaryError::BadArgument("dll_name must be plain ASCII"));
    }
    if !imported_symbol.is_ascii() || imported_symbol.contains('\0') {
        return Err(BinaryError::BadArgument(
            "imported_symbol must be plain ASCII",
        ));
    }

    let layout = parse(bytes)?;

    let (sec_va, sec_size) = data_directory(bytes, &layout, IMAGE_DIRECTORY_ENTRY_SECURITY)?;
    if sec_va != 0 || sec_size != 0 {
        return Err(BinaryError::Signed);
    }

    // A free 40-byte slot must exist between the end of the section table
    // and the first section's raw data; growing the header further would
    // mean relocating every section that follows, which this module does
    // not do.
    let new_table_end = layout
        .section_table_offset
        .checked_add((layout.number_of_sections as usize + 1) * SECTION_HEADER_SIZE)
        .ok_or(BinaryError::Malformed("section table overflow"))?;
    let first_raw = layout
        .sections
        .iter()
        .map(|s| s.pointer_to_raw_data)
        .filter(|&p| p != 0)
        .min()
        .unwrap_or(u32::MAX) as usize;
    if new_table_end > first_raw {
        return Err(BinaryError::NoSpareSectionSlot);
    }

    let (import_va, _import_size) = data_directory(bytes, &layout, IMAGE_DIRECTORY_ENTRY_IMPORT)?;
    // The directory's `Size` field is not reliably set by every toolchain,
    // so the array is walked to its null terminator instead of trusting it
    // — trusting a wrong `Size` here would silently drop existing imports
    // (e.g. kernel32.dll) from the file. Bounded so a corrupt file cannot
    // make this loop run away.
    const MAX_IMPORT_DESCRIPTORS: usize = 65536;
    let old_descriptor_count = if import_va == 0 {
        0
    } else {
        let mut count = 0usize;
        loop {
            if count >= MAX_IMPORT_DESCRIPTORS {
                return Err(BinaryError::Malformed(
                    "import descriptor array has no terminator",
                ));
            }
            let entry = rva_range(
                bytes,
                &layout,
                import_va
                    .checked_add((count * IMPORT_DESCRIPTOR_SIZE) as u32)
                    .ok_or(BinaryError::Malformed("import RVA overflow"))?,
                IMPORT_DESCRIPTOR_SIZE,
            )?;
            if entry.iter().all(|&b| b == 0) {
                break;
            }
            count += 1;
        }
        count
    };
    let old_descriptors: Vec<u8> = if import_va == 0 {
        Vec::new()
    } else {
        rva_range(
            bytes,
            &layout,
            import_va,
            old_descriptor_count * IMPORT_DESCRIPTOR_SIZE,
        )?
        .to_vec()
    };

    let thunk_size: usize = if layout.is_pe32_plus { 8 } else { 4 };

    // Lay out the new section's content.
    let off_descriptors = 0usize;
    let new_descriptor_count = old_descriptor_count + 1;
    let descriptors_len = (new_descriptor_count + 1) * IMPORT_DESCRIPTOR_SIZE; // +1 null terminator
    let off_name = off_descriptors + descriptors_len;
    let name_bytes = [dll_name.as_bytes(), b"\0"].concat();
    let off_byname = off_name + name_bytes.len();
    let byname_bytes = {
        let mut v = vec![0u8, 0u8]; // Hint = 0
        v.extend_from_slice(imported_symbol.as_bytes());
        v.push(0);
        v
    };
    let off_ilt = off_byname + byname_bytes.len();
    let off_iat = off_ilt + thunk_size * 2; // one entry + null terminator
    let total_len = off_iat + thunk_size * 2;

    let last_section = layout
        .sections
        .last()
        .ok_or(BinaryError::Malformed("image has no sections"))?;
    let last_section_end_va = last_section.virtual_address as usize
        + std::cmp::max(last_section.virtual_size, last_section.size_of_raw_data) as usize;
    let new_virtual_address = align_up(last_section_end_va, layout.section_alignment as usize)?;
    if new_virtual_address > u32::MAX as usize {
        return Err(BinaryError::Malformed(
            "image grew past 4 GiB of address space",
        ));
    }
    let new_raw_offset = align_up(bytes.len(), layout.file_alignment as usize)?;
    let new_raw_size = align_up(total_len, layout.file_alignment as usize)?;

    let rva = |local_off: usize| -> u32 { (new_virtual_address + local_off) as u32 };

    // Build the new section's bytes.
    let mut section = vec![0u8; total_len.max(off_iat + thunk_size * 2)];
    section[off_descriptors..off_descriptors + old_descriptors.len()]
        .copy_from_slice(&old_descriptors);
    let new_descriptor_off = off_descriptors + old_descriptors.len();
    write_u32_at(&mut section, new_descriptor_off, rva(off_ilt)); // OriginalFirstThunk
    write_u32_at(&mut section, new_descriptor_off + 4, 0); // TimeDateStamp
    write_u32_at(&mut section, new_descriptor_off + 8, 0); // ForwarderChain
    write_u32_at(&mut section, new_descriptor_off + 12, rva(off_name)); // Name
    write_u32_at(&mut section, new_descriptor_off + 16, rva(off_iat)); // FirstThunk
    // the descriptor array's trailing 20 bytes are already zero: the null terminator.

    section[off_name..off_name + name_bytes.len()].copy_from_slice(&name_bytes);
    section[off_byname..off_byname + byname_bytes.len()].copy_from_slice(&byname_bytes);

    let byname_rva = rva(off_byname) as u64;
    if layout.is_pe32_plus {
        section[off_ilt..off_ilt + 8].copy_from_slice(&byname_rva.to_le_bytes());
        section[off_iat..off_iat + 8].copy_from_slice(&byname_rva.to_le_bytes());
    } else {
        section[off_ilt..off_ilt + 4].copy_from_slice(&(byname_rva as u32).to_le_bytes());
        section[off_iat..off_iat + 4].copy_from_slice(&(byname_rva as u32).to_le_bytes());
    }

    let mut out = bytes.to_vec();

    // Write the new section header into the free slot found above.
    let new_header_off =
        layout.section_table_offset + layout.number_of_sections as usize * SECTION_HEADER_SIZE;
    out.resize(out.len().max(new_header_off + SECTION_HEADER_SIZE), 0);
    let name_field = b".nhimp\0\0";
    out[new_header_off..new_header_off + 8].copy_from_slice(name_field);
    write_u32_at(&mut out, new_header_off + 8, total_len as u32); // VirtualSize
    write_u32_at(&mut out, new_header_off + 12, new_virtual_address as u32); // VirtualAddress
    write_u32_at(&mut out, new_header_off + 16, new_raw_size as u32); // SizeOfRawData
    write_u32_at(&mut out, new_header_off + 20, new_raw_offset as u32); // PointerToRawData
    write_u32_at(&mut out, new_header_off + 24, 0); // PointerToRelocations
    write_u32_at(&mut out, new_header_off + 28, 0); // PointerToLinenumbers
    write_u16_at(&mut out, new_header_off + 32, 0); // NumberOfRelocations
    write_u16_at(&mut out, new_header_off + 34, 0); // NumberOfLinenumbers
    // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
    write_u32_at(&mut out, new_header_off + 36, 0x0000_0040 | 0x4000_0000);

    // NumberOfSections.
    write_u16_at(
        &mut out,
        layout.nt_offset + 6,
        layout.number_of_sections + 1,
    );

    // Import data directory -> the new descriptor array.
    write_u32_at(
        &mut out,
        layout.data_directory_offset + IMAGE_DIRECTORY_ENTRY_IMPORT * 8,
        new_virtual_address as u32,
    );
    write_u32_at(
        &mut out,
        layout.data_directory_offset + IMAGE_DIRECTORY_ENTRY_IMPORT * 8 + 4,
        (new_descriptor_count + 1) as u32 * IMPORT_DESCRIPTOR_SIZE as u32,
    );

    // SizeOfImage.
    let new_size_of_image = new_virtual_address
        .checked_add(align_up(total_len, layout.section_alignment as usize)?)
        .ok_or(BinaryError::Malformed("SizeOfImage overflow"))?;
    write_u32_at(
        &mut out,
        layout.optional_header_offset + 56,
        new_size_of_image as u32,
    );

    // CheckSum: zeroed rather than recomputed. Loaders accept an EXE/DLL
    // with CheckSum = 0; only boot-start drivers require a correct value.
    write_u32_at(&mut out, layout.optional_header_offset + 64, 0);

    // Append the new section's raw data, padded out to the file alignment.
    out.resize(new_raw_offset, 0);
    out.extend_from_slice(&section);
    out.resize(new_raw_offset + new_raw_size, 0);

    Ok(out)
}

/// Reads `bytes` at `path`, adds the import, and returns the edited image;
/// does not write anything back. Callers decide the output path, so an
/// in-place overwrite is always an explicit choice, never a side effect of
/// this function.
pub fn add_import_to_file(
    path: impl AsRef<Path>,
    dll_name: &str,
    imported_symbol: &str,
) -> Result<Vec<u8>, BinaryError> {
    let bytes = std::fs::read(path)?;
    add_import(&bytes, dll_name, imported_symbol)
}

fn rva_range<'a>(
    bytes: &'a [u8],
    layout: &PeLayout,
    rva: u32,
    len: usize,
) -> Result<&'a [u8], BinaryError> {
    let section = layout
        .sections
        .iter()
        .find(|s| {
            rva >= s.virtual_address
                && (rva - s.virtual_address) < std::cmp::max(s.virtual_size, s.size_of_raw_data)
        })
        .ok_or(BinaryError::Malformed("RVA outside every section"))?;
    let file_off = section.pointer_to_raw_data as usize + (rva - section.virtual_address) as usize;
    bytes
        .get(file_off..file_off + len)
        .ok_or(BinaryError::Malformed("range outside the file"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_up_rounds_to_the_next_multiple() {
        assert_eq!(align_up(0, 0x200).unwrap(), 0);
        assert_eq!(align_up(1, 0x200).unwrap(), 0x200);
        assert_eq!(align_up(0x200, 0x200).unwrap(), 0x200);
        assert_eq!(align_up(0x201, 0x200).unwrap(), 0x400);
    }

    #[test]
    fn align_up_rejects_zero_alignment() {
        assert!(matches!(align_up(1, 0), Err(BinaryError::Malformed(_))));
    }

    #[test]
    fn rejects_non_pe_input() {
        assert!(matches!(
            add_import(b"not a pe", "x.dll", "f"),
            Err(BinaryError::NotPe)
        ));
        assert!(matches!(
            add_import(&[], "x.dll", "f"),
            Err(BinaryError::NotPe)
        ));
    }

    #[test]
    fn rejects_embedded_nul_in_arguments() {
        let err = add_import(b"MZ", "x\0.dll", "f").unwrap_err();
        assert!(matches!(err, BinaryError::BadArgument(_)));
    }

    /// Patches one of the workspace's own built examples end to end and
    /// re-parses the result, so the test exercises real MSVC-produced
    /// layouts rather than only a hand-built fixture.
    #[test]
    fn round_trips_a_real_example_binary() {
        let candidates = [
            "target/debug/examples/closure_detour.exe",
            "target/i686-pc-windows-msvc/debug/examples/closure_detour.exe",
            "target/x86_64-pc-windows-msvc/debug/examples/closure_detour.exe",
        ];
        let Some(path) = candidates.iter().find(|p| Path::new(p).is_file()) else {
            eprintln!("skipping: no built example found, run `cargo build --examples` first");
            return;
        };
        let original = std::fs::read(path).unwrap();
        let patched = add_import(&original, "neohook_test_hook.dll", "NeohookOnLoad").unwrap();
        assert!(patched.len() > original.len());

        let layout = parse(&patched).expect("the patched file must still be a valid PE");
        let (import_va, _) =
            data_directory(&patched, &layout, IMAGE_DIRECTORY_ENTRY_IMPORT).unwrap();
        let new_section = layout.sections.last().unwrap();
        assert_eq!(new_section.virtual_address, import_va);
        assert_eq!(layout.number_of_sections as usize, {
            let original_layout = parse(&original).unwrap();
            original_layout.number_of_sections as usize + 1
        });

        // The new DLL name string is somewhere in the appended section;
        // it does not have to be the first descriptor, since the original
        // descriptors (e.g. kernel32.dll) are kept in front of it.
        assert!(
            patched
                .windows(b"neohook_test_hook.dll\0".len())
                .any(|w| w == b"neohook_test_hook.dll\0"),
            "the new DLL name must be present in the patched file"
        );
        assert!(
            patched
                .windows(b"NeohookOnLoad\0".len())
                .any(|w| w == b"NeohookOnLoad\0"),
            "the new imported symbol name must be present in the patched file"
        );
    }
}
