use std::fs;
use std::path::{Path, PathBuf};

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(name_str.as_ref(), "target" | ".git" | "dist") {
            continue;
        }
        if path.is_dir() {
            collect_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn find_rust_comment(src: &str) -> Option<(usize, &'static str)> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut line = 1usize;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < len {
            if bytes[i + 1] == b'/' {
                return Some((line, "//"));
            }
            if bytes[i + 1] == b'*' {
                return Some((line, "/*"));
            }
        }
        if (b == b'r' || b == b'b') && i + 1 < len {
            let mut j = i + 1;
            if b == b'b' && bytes[j] == b'r' && j + 1 < len {
                j += 1;
            }
            if b == b'r' || (b == b'b' && j == i + 2) {
                let mut hashes = 0usize;
                while j < len && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < len && bytes[j] == b'"' {
                    j += 1;
                    while j < len {
                        if bytes[j] == b'\n' {
                            line += 1;
                        }
                        if bytes[j] == b'"' {
                            let mut matched = 0usize;
                            while matched < hashes
                                && j + 1 + matched < len
                                && bytes[j + 1 + matched] == b'#'
                            {
                                matched += 1;
                            }
                            if matched == hashes {
                                j += 1 + hashes;
                                break;
                            }
                        }
                        j += 1;
                    }
                    i = j;
                    continue;
                }
            }
        }
        if b == b'"' {
            i += 1;
            while i < len {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'\'' {
            if i + 1 < len && bytes[i + 1] == b'\\' {
                let mut j = i + 2;
                while j < len && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < len && bytes[j] == b'\'' {
                    i = j + 1;
                    continue;
                }
            } else if i + 2 < len && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    None
}

fn find_sql_comment(src: &str) -> Option<(usize, &'static str)> {
    for (idx, line) in src.lines().enumerate() {
        let mut in_single = false;
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                in_single = !in_single;
                i += 1;
                continue;
            }
            if !in_single && i + 1 < bytes.len() {
                if bytes[i] == b'-' && bytes[i + 1] == b'-' {
                    return Some((idx + 1, "--"));
                }
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    return Some((idx + 1, "/*"));
                }
            }
            i += 1;
        }
    }
    None
}

#[test]
fn workspace_contains_zero_code_comments() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir.parent().unwrap().parent().unwrap();
    let mut files = Vec::new();
    collect_files(root, &mut files);

    let mut violations = Vec::new();
    for file in files {
        let ext = file.extension().and_then(|s| s.to_str()).unwrap_or("");
        let Ok(content) = fs::read_to_string(&file) else {
            continue;
        };
        let rel = file.strip_prefix(root).unwrap_or(&file);
        match ext {
            "rs" => {
                if let Some((line, kind)) = find_rust_comment(&content) {
                    violations.push(format!(
                        "{}:{line}: forbidden Rust comment ({kind})",
                        rel.display()
                    ));
                }
            }
            "sql" => {
                if let Some((line, kind)) = find_sql_comment(&content) {
                    violations.push(format!(
                        "{}:{line}: forbidden SQL comment ({kind})",
                        rel.display()
                    ));
                }
            }
            _ => {}
        }
    }

    assert!(
        violations.is_empty(),
        "Code comments are forbidden by repo lint:\n{}",
        violations.join("\n")
    );
}
