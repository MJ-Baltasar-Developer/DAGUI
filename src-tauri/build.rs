fn main() {
    #[cfg(target_os = "windows")]
    {
        // Ensures Windows unit-test binaries linking `tauri-plugin-dialog` (`rfd` -> `comctl32.dll` v6)
        // resolve `TaskDialogIndirect` cleanly alongside `tauri_build::build()`.
        println!(
            "cargo:rustc-link-arg=/MANIFESTDEPENDENCY:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'"
        );
    }
    tauri_build::build()
}
