//! A library keeps no process-wide state, and this one holds no `unsafe` but in the module that
//! calls Windows' CNG: neither appears elsewhere in `src/`.

use std::fs;
use std::path::Path;

const MARKERS: &[&str] = &["static", "OnceLock", "LazyLock", "thread_local", "unsafe"];
/// The one file whose `unsafe` is allowed, built for ARM64 Windows alone.
const SYSTEM_CIPHER: &str = "cng.rs";

fn scan(directory: &Path, found: &mut Vec<String>) {
    for entry in fs::read_dir(directory).expect("the directory is readable") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            scan(&path, found);
            continue;
        }
        let text = fs::read_to_string(&path).expect("a source file is UTF-8");
        for line in text.lines() {
            let code = line.split("//").next().unwrap_or_default();
            // Whole words, so `remote_static` is not state; `&'static` is a lifetime.
            let hit = code
                .replace("'static", "")
                .split(|character: char| !character.is_alphanumeric() && character != '_')
                .any(|word| {
                    MARKERS.contains(&word)
                        && !(word == "unsafe"
                            && path.file_name().is_some_and(|name| name == SYSTEM_CIPHER))
                });
            if hit {
                found.push(format!("{}: {}", path.display(), line.trim()));
            }
        }
    }
}

#[test]
fn the_source_holds_no_process_wide_state_and_no_unsafe_outside_the_system_cipher() {
    let mut found = Vec::new();
    scan(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn the_system_cipher_is_built_for_arm64_windows_alone() {
    let noise = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/noise.rs"))
        .expect("src/noise.rs is readable");
    let lines: Vec<&str> = noise.lines().collect();
    let declaration = lines
        .iter()
        .position(|line| line.trim() == "mod cng;")
        .expect("the module is declared");
    let gates = &lines[declaration.saturating_sub(2)..declaration];
    assert!(
        gates.contains(&r#"#[cfg(all(windows, target_arch = "aarch64"))]"#),
        "{gates:?}"
    );
}
