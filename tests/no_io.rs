//! `dove-core` is a library: it takes resolved inputs and reports progress
//! through the `Progress` callback (see `src/progress.rs`), and it must never
//! talk to a terminal directly — that's the CLI's (or a future GUI's) job.
//! This guards the boundary with a plain grep so a stray `println!` doesn't
//! silently creep back in.

#[test]
fn dove_core_has_no_terminal_io() {
    let out = std::process::Command::new("grep")
        .args(["-rEl", r"println!|eprintln!|print!\(|std::io::stdin", "src"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        out.stdout.is_empty(),
        "terminal I/O found in dove-core: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}
