fn main() {
    println!("cargo:rerun-if-changed=assets/vpnerrr.ico");
    println!("cargo:rerun-if-changed=build.rs");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/vpnerrr.ico");
        res.set("ProductName", "VPnErrr");
        res.set(
            "FileDescription",
            "One-shot Windows IKEv2 VPN toggle with automatic TOTP generation",
        );
        res.compile().expect("failed to embed Windows resources");
    }
}
