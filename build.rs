fn main() {
    slint_build::compile("ui/app.slint").expect("Failed to compile Slint UI file");

    #[cfg(target_os = "windows")]
    {
        println!("cargo:rerun-if-changed=assets/icon.ico");
        let mut res = winres::WindowsResource::new();
        res.set_icon("assets/icon.ico");
        res.compile()
            .expect("Failed to embed Windows executable icon");
    }
}
