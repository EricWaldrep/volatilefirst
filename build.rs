fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let mut resource = winresource::WindowsResource::new();
    resource.set("ProductName", "VolatileFirst");
    resource.set("ProductVersion", "1.0.0");
    resource.set("FileVersion", "1.0.0");
    resource.set(
        "FileDescription",
        "VolatileFirst Windows On-Scene Live-Response Collector",
    );
    resource.set("CompanyName", "The Waldrep Company LLC");
    resource.set("LegalCopyright", "Copyright (c) 2026-2027 Eric L. Waldrep / The Waldrep Company LLC");
    resource.set("OriginalFilename", "volatilefirst.exe");

    let target = std::env::var("TARGET").unwrap_or_default();
    if target.contains("windows-gnu") {
        resource.set_toolkit_path("/usr/bin");
        if target.starts_with("x86_64") {
            std::env::set_var("WINDRES", "x86_64-w64-mingw32-windres");
            std::env::set_var("AR", "x86_64-w64-mingw32-ar");
        }
    }

    if let Err(err) = resource.compile() {
        panic!("failed to embed Windows Portable Executable version metadata: {err}");
    }
}
