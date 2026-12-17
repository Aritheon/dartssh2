//! The C header is the frozen contract (spec §5.2). This test keeps it and the crate in step.

use helix_ssh_crypto::consts::ALL;
use helix_ssh_crypto::ffi::{EXPORTS, TEST_EXPORTS};
use std::collections::BTreeSet;

const HEADER: &str = include_str!("../include/helix_ssh_crypto.h");

fn header_defines() -> Vec<(String, i64)> {
    HEADER
        .lines()
        .filter_map(|l| l.trim().strip_prefix("#define HSC_"))
        .filter(|l| !l.starts_with("TEST_VECTORS") && !l.starts_with("H_"))
        .map(|l| {
            let mut it = l.split_whitespace();
            let name = format!("HSC_{}", it.next().unwrap_or_default());
            let raw = it.next().unwrap_or_default().trim_end_matches('u');
            (name, raw.parse::<i64>().unwrap_or(i64::MIN))
        })
        .collect()
}

#[test]
fn header_matches_consts() {
    let header: BTreeSet<(String, i64)> = header_defines().into_iter().collect();
    let rust: BTreeSet<(String, i64)> = ALL.iter().map(|(n, v)| ((*n).to_string(), *v)).collect();
    assert_eq!(header, rust, "header #defines and consts::ALL differ");
}

#[test]
fn header_declares_exactly_the_exports() {
    let declared: BTreeSet<String> = HEADER
        .lines()
        .filter(|l| !l.trim_start().starts_with("//") && !l.trim_start().starts_with('*'))
        .filter_map(|l| {
            let open = l.find('(')?;
            let name = l
                .get(..open)?
                .split_whitespace()
                .last()?
                .trim_start_matches('*');
            name.starts_with("hsc_").then(|| name.to_string())
        })
        .collect();
    let exported: BTreeSet<String> = EXPORTS
        .iter()
        .chain(TEST_EXPORTS)
        .map(|s| (*s).to_string())
        .collect();
    assert_eq!(declared, exported);
}

#[test]
fn abi_version_is_1() {
    assert_eq!(helix_ssh_crypto::ffi::hsc_abi_version(), 1);
    assert!(HEADER.contains("#define HSC_ABI_VERSION 1u"));
}

/// Every `no_mangle` item is a declared ABI function, and every declared function is exported:
/// a stray `#[unsafe(no_mangle)]` on a helper would put an undeclared symbol in the frozen ABI.
#[test]
fn no_mangle_items_are_exactly_the_declared_exports() {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/ffi.rs")).unwrap();
    let lines: Vec<&str> = src.lines().map(str::trim).collect();
    let mut found = BTreeSet::new();
    for (i, l) in lines.iter().enumerate() {
        if l.contains("no_mangle") && !l.starts_with("//") {
            let item = lines[i + 1..]
                .iter()
                .find(|l| !l.starts_with("#["))
                .unwrap();
            let name = item
                .strip_prefix("pub extern \"C\" fn ")
                .unwrap_or_else(|| panic!("no_mangle on a non-ABI item: {item}"));
            found.insert(name.split('(').next().unwrap().to_string());
        }
    }
    let declared: BTreeSet<String> = EXPORTS
        .iter()
        .chain(TEST_EXPORTS)
        .map(|s| s.to_string())
        .collect();
    assert_eq!(found, declared);
}

/// M5: raw handle pointers become references only inside `handle()` (NULL + alignment checked).
#[test]
fn handles_are_dereferenced_only_through_handle() {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/ffi.rs")).unwrap();
    let code: String = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(code.matches(".as_ref()").count(), 0, "use handle()");
    assert_eq!(
        code.matches(".as_mut()").count(),
        1,
        "only handle() may call as_mut"
    );
}
