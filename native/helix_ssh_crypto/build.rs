//! Android: 16 KB page alignment for every LOAD segment of the cdylib (spec §8 R2, Play's
//! 16 KB requirement), set here so it holds however the library is built (hook or by hand).
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,max-page-size=16384");
    }
}
