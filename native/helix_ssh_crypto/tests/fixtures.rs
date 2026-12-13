//! Every pinned fixture must still hash to the sha256 its README records.

mod common;

use aws_lc_rs::digest::{SHA256, digest};

fn rows(readme: &str) -> Vec<(String, String)> {
    let text = std::fs::read_to_string(common::fixture(readme)).expect("read README");
    text.lines()
        .filter(|l| l.starts_with("| `"))
        .map(|l| {
            let cells: Vec<&str> = l.split('|').map(|c| c.trim().trim_matches('`')).collect();
            // | file | sha256 |  or  | file | git blob | sha256 |
            (cells[1].to_string(), cells[cells.len() - 2].to_string())
        })
        .collect()
}

fn check(dir: &str) -> usize {
    let rows = rows(&format!("{dir}/README.md"));
    assert!(!rows.is_empty(), "{dir}/README.md has no rows");
    for (file, want) in &rows {
        let bytes = std::fs::read(common::fixture(&format!("{dir}/{file}")))
            .unwrap_or_else(|e| panic!("{dir}/{file}: {e}"));
        let got = common::to_hex(digest(&SHA256, &bytes).as_ref());
        assert_eq!(&got, want, "sha256 of {dir}/{file}");
    }
    rows.len()
}

#[test]
fn acvp_fixture_hashes_match_readme() {
    assert_eq!(check("acvp"), 12); // 2 ML-KEM (existing) + 10 native-crate files
}

#[test]
fn wycheproof_fixture_hashes_match_readme() {
    assert_eq!(check("wycheproof"), 15);
}
