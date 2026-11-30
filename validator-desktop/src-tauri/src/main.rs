#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    let mut args = std::env::args().skip(1);
    if let Some(flag) = args.next() {
        if flag == "--build-info" || flag == "--diagnostics" {
            let path = args.next();
            std::process::exit(creg_validator_desktop_lib::run_headless(
                &flag,
                path.as_deref(),
            ));
        }
    }
    creg_validator_desktop_lib::run();
}
