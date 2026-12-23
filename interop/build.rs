use std::{
    env,
    fs,
    path::{Path, PathBuf},
};

/// Mechanically strips ONLY Rattle-specific verification annotations from `.rt` source
/// so the exact `.rt` algorithm implementations can be compiled and empirically executed
/// by `rustc` under `cargo test`. No executable Rust logic is altered.
fn strip_rattle_annotations(src: &str) -> String {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;

    while i < n {
        // Preserve line comments verbatim
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }

        // Preserve block comments verbatim
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i + 1 < n && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push_str(&src[start..i]);
            continue;
        }

        // Preserve string literals verbatim (including b"...")
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push_str(&src[start..i]);
            continue;
        }

        // Preserve char / byte literals (e.g. 'a', '\n')
        if bytes[i] == b'\'' {
            let start = i;
            // Distinguish lifetime `'a` from char literal `'a'`
            if i + 2 < n && bytes[i + 1] == b'\\' {
                i += 2;
                while i < n && bytes[i] != b'\'' {
                    i += 1;
                }
                if i < n {
                    i += 1;
                }
                out.push_str(&src[start..i]);
                continue;
            } else if i + 2 < n && bytes[i + 2] == b'\'' {
                i += 3;
                out.push_str(&src[start..i]);
                continue;
            }
        }

        // Strip Rattle-only attributes: #![targets(...)], #![never_panics], #[total], #[never_panics]
        if bytes[i] == b'#' {
            let rest = &src[i..];
            if let Some(skip) = match_rattle_attr(rest) {
                i += skip;
                continue;
            }
        }

        // Strip Rattle-only keyword clauses at identifier boundaries
        let prev_is_ident = i > 0 && is_ident_char(bytes[i - 1]);
        if !prev_is_ident && is_ident_start(bytes[i]) {
            let id_start = i;
            let mut id_end = i + 1;
            while id_end < n && is_ident_char(bytes[id_end]) {
                id_end += 1;
            }
            let ident = &src[id_start..id_end];

            if matches!(ident, "requires" | "ensures" | "invariant" | "decreases") {
                let mut j = skip_ws(bytes, id_end);
                if j < n && bytes[j] == b'{' {
                    j = skip_balanced_braces(src, j);
                    i = j;
                    continue;
                }
            }

            if ident == "ghost" {
                let mut j = skip_ws(bytes, id_end);
                // Form 1: `ghost { ... };` or `ghost { ... }`
                if j < n && bytes[j] == b'{' {
                    j = skip_balanced_braces(src, j);
                    j = skip_ws(bytes, j);
                    if j < n && bytes[j] == b';' {
                        j += 1;
                    }
                    i = j;
                    continue;
                }
                // Form 2: `ghost <ident> (:|=) { ... };`
                if j < n && is_ident_start(bytes[j]) {
                    while j < n && is_ident_char(bytes[j]) {
                        j += 1;
                    }
                    j = skip_ws(bytes, j);
                    if j < n && (bytes[j] == b':' || bytes[j] == b'=') {
                        j += 1;
                        j = skip_ws(bytes, j);
                        if j < n && bytes[j] == b'{' {
                            j = skip_balanced_braces(src, j);
                            j = skip_ws(bytes, j);
                            if j < n && bytes[j] == b';' {
                                j += 1;
                            }
                            i = j;
                            continue;
                        }
                    }
                }
            }
        }

        // Copy UTF-8 char
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn match_rattle_attr(rest: &str) -> Option<usize> {
    for prefix in [
        "#![targets(",
        "#![never_panics]",
        "#[total]",
        "#[never_panics]",
        "#[derive(Drop)]",
    ] {
        if rest.starts_with(prefix) {
            if prefix.ends_with(']') {
                return Some(prefix.len());
            }
            // Find matching closing `]`
            if let Some(end) = rest.find(']') {
                return Some(end + 1);
            }
        }
    }
    None
}

fn skip_balanced_braces(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = start;
    let mut depth = 0usize;
    while i < n {
        if bytes[i] == b'{' {
            depth += 1;
            i += 1;
        } else if bytes[i] == b'}' {
            depth -= 1;
            i += 1;
            if depth == 0 {
                break;
            }
        } else {
            let ch = src[i..].chars().next().unwrap();
            i += ch.len_utf8();
        }
    }
    i
}

fn process_file(src_path: &Path, dst_path: &Path, preamble: &str, rewrite_crate_to_super: bool) {
    println!("cargo:rerun-if-changed={}", src_path.display());
    let raw = fs::read_to_string(src_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", src_path.display(), e));
    let mut stripped = strip_rattle_annotations(&raw);
    if rewrite_crate_to_super {
        stripped = stripped.replace("use crate::", "use super::");
    }

    // Place preamble AFTER any leading `//!` inner doc comments so Rust accepts them
    let mut final_src = String::with_capacity(stripped.len() + preamble.len() + 64);
    let mut inserted = false;
    for line in stripped.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if !inserted
            && !trimmed.is_empty()
            && !trimmed.starts_with("//")
        {
            final_src.push_str(preamble);
            inserted = true;
        }
        final_src.push_str(line);
    }
    if !inserted {
        final_src.push_str(preamble);
    }

    if let Some(parent) = dst_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(dst_path, final_src).unwrap();
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir.parent().unwrap();
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap()).join("rattle_rt");
    fs::create_dir_all(&out_dir).unwrap();

    // 1. Pure-Rattle crypto crates
    for name in ["chacha20poly1305", "sha256", "blake2s", "x25519"] {
        process_file(
            &repo_root.join("crypto").join(name).join("src/lib.rt"),
            &out_dir.join(format!("{}.rs", name)),
            "",
            false,
        );
    }

    // 2. Pure-Rattle core crates
    process_file(
        &repo_root.join("core/traits/src/lib.rt"),
        &out_dir.join("traits.rs"),
        "",
        false,
    );

    process_file(
        &repo_root.join("core/cipher_state/src/lib.rt"),
        &out_dir.join("cipher_state.rs"),
        "use super::traits;\n",
        false,
    );

    process_file(
        &repo_root.join("core/symmetric_state/src/lib.rt"),
        &out_dir.join("symmetric_state.rs"),
        "use super::{cipher_state, traits};\n",
        false,
    );

    // 3. handshake_state + submodules
    let hs_dir = out_dir.join("handshake_state");
    fs::create_dir_all(&hs_dir).unwrap();

    process_file(
        &repo_root.join("core/handshake_state/src/lib.rt"),
        &hs_dir.join("mod.rs"),
        "use super::{blake2s, chacha20poly1305, cipher_state, sha256, symmetric_state, traits, x25519};\n",
        false,
    );

    process_file(
        &repo_root.join("core/handshake_state/src/patterns.rt"),
        &hs_dir.join("patterns.rs"),
        "use super::super::traits;\n",
        true,
    );

    process_file(
        &repo_root.join("core/handshake_state/src/transport.rt"),
        &hs_dir.join("transport.rs"),
        "use super::super::{cipher_state, traits};\n",
        true,
    );

    process_file(
        &repo_root.join("core/handshake_state/src/suites.rt"),
        &hs_dir.join("suites.rs"),
        "use super::super::{blake2s, chacha20poly1305, sha256, traits, x25519};\n",
        true,
    );

    // Root module glue file
    let root_mod = format!(
        r#"#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
#[path = "{0}/chacha20poly1305.rs"]
pub mod chacha20poly1305;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
#[path = "{0}/sha256.rs"]
pub mod sha256;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
#[path = "{0}/blake2s.rs"]
pub mod blake2s;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
#[path = "{0}/x25519.rs"]
pub mod x25519;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
#[path = "{0}/traits.rs"]
pub mod traits;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
#[path = "{0}/cipher_state.rs"]
pub mod cipher_state;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
#[path = "{0}/symmetric_state.rs"]
pub mod symmetric_state;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
#[path = "{0}/handshake_state/mod.rs"]
pub mod handshake_state;
"#,
        out_dir.display()
    );

    fs::write(
        PathBuf::from(env::var("OUT_DIR").unwrap()).join("rattle_rt_root.rs"),
        root_mod,
    )
    .unwrap();
}
