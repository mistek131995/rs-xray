fn main() {
    println!("cargo:rerun-if-changed=macos");
    // Cross-target cargo check on non-Apple hosts only checks the Rust side.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") || !cfg!(target_os = "macos")
    {
        return;
    }
    cc::Build::new()
        .file("macos/Network.m")
        .file("macos/Tunnel.m")
        .flag("-fobjc-arc")
        .flag("-fblocks")
        .flag("-mmacosx-version-min=11.0")
        .compile("rsnetwork");
    for name in [
        "Foundation",
        "SystemConfiguration",
        "Security",
        "NetworkExtension",
        "SystemExtensions",
    ] {
        println!("cargo:rustc-link-lib=framework={name}");
    }
}
