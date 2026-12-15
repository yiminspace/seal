use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const COMPRESS_THRESHOLD: usize = 4096;

#[derive(Debug, Clone)]
pub struct StoredBlob {
    pub sha256: String,
    pub raw_bytes: u64,
    pub stored_bytes: u64,
    pub compression: String,
    pub media_type: String,
}

fn should_compress(media_type: &str, raw_len: usize) -> bool {
    if raw_len < COMPRESS_THRESHOLD {
        return false;
    }
    let mt = media_type.to_ascii_lowercase();
    !(mt.starts_with("image/")
        || mt.starts_with("video/")
        || mt.starts_with("audio/")
        || mt.contains("gzip")
        || mt.contains("zip")
        || mt.contains("zstd"))
}

pub fn guess_media_type(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".json") || lower.ends_with(".jsonl") {
        "application/json"
    } else if lower.ends_with(".txt") || lower.ends_with(".log") || lower.ends_with(".diff") {
        "text/plain"
    } else if lower.ends_with(".md") {
        "text/markdown"
    } else if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".tar.gz") || lower.ends_with(".gz") {
        "application/gzip"
    } else {
        "application/octet-stream"
    }
}

pub fn blob_path(blobs_dir: &Path, sha256: &str, compression: &str) -> PathBuf {
    let prefix = &sha256[..sha256.len().min(2)];
    let ext = match compression {
        "gzip" => ".gz",
        "zstd" => ".zst",
        _ => "",
    };
    blobs_dir.join(prefix).join(format!("{sha256}{ext}"))
}

pub fn write_blob(blobs_dir: &Path, data: &[u8], media_type: &str) -> std::io::Result<StoredBlob> {
    let sha256 = hex::encode(Sha256::digest(data));
    let raw_bytes = data.len() as u64;

    let (compression, payload): (&str, Vec<u8>) = if should_compress(media_type, data.len()) {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(data)?;
        let compressed = encoder.finish()?;
        if compressed.len() < data.len() {
            ("gzip", compressed)
        } else {
            ("none", data.to_vec())
        }
    } else {
        ("none", data.to_vec())
    };

    let target = blob_path(blobs_dir, &sha256, compression);
    if !target.exists() {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = unique_tmp(&target);
        fs::write(&tmp, &payload)?;
        fs::rename(&tmp, &target)?;
    }

    let stored_bytes = fs::metadata(&target)
        .map(|m| m.len())
        .unwrap_or(payload.len() as u64);

    Ok(StoredBlob {
        sha256,
        raw_bytes,
        stored_bytes,
        compression: compression.to_string(),
        media_type: media_type.to_string(),
    })
}

pub fn read_blob(blobs_dir: &Path, sha256: &str, compression: &str) -> std::io::Result<Vec<u8>> {
    let target = blob_path(blobs_dir, sha256, compression);
    let raw = fs::read(&target)?;
    match compression {
        "gzip" => {
            let mut decoder = GzDecoder::new(&raw[..]);
            let mut out = Vec::new();
            decoder.read_to_end(&mut out)?;
            Ok(out)
        }
        "none" => Ok(raw),
        other => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("unsupported blob compression: {other}"),
        )),
    }
}

fn unique_tmp(target: &Path) -> PathBuf {
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "blob".to_string());
    target.with_file_name(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ))
}

fn hash_file(path: &Path) -> std::io::Result<(String, u64)> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

pub fn write_blob_from_path(
    blobs_dir: &Path,
    src: &Path,
    media_type: &str,
) -> std::io::Result<StoredBlob> {
    let (sha256, raw_bytes) = hash_file(src)?;
    let prefix_dir = blobs_dir.join(&sha256[..sha256.len().min(2)]);
    fs::create_dir_all(&prefix_dir)?;

    for compression in ["gzip", "none"] {
        let existing = blob_path(blobs_dir, &sha256, compression);
        if existing.exists() {
            let stored_bytes = fs::metadata(&existing)
                .map(|m| m.len())
                .unwrap_or(raw_bytes);
            return Ok(StoredBlob {
                sha256,
                raw_bytes,
                stored_bytes,
                compression: compression.to_string(),
                media_type: media_type.to_string(),
            });
        }
    }

    let mut compression = "none";
    let mut staged: Option<PathBuf> = None;
    if should_compress(media_type, raw_bytes as usize) {
        let gz_target = blob_path(blobs_dir, &sha256, "gzip");
        let tmp = unique_tmp(&gz_target);
        {
            let mut input = fs::File::open(src)?;
            let output = fs::File::create(&tmp)?;
            let mut encoder = GzEncoder::new(output, Compression::fast());
            std::io::copy(&mut input, &mut encoder)?;
            encoder.finish()?.sync_all()?;
        }
        let compressed_len = fs::metadata(&tmp)?.len();
        if compressed_len < raw_bytes {
            compression = "gzip";
            staged = Some(tmp);
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }
    let target = blob_path(blobs_dir, &sha256, compression);
    let tmp = match staged {
        Some(tmp) => tmp,
        None => {
            let tmp = unique_tmp(&target);
            fs::copy(src, &tmp)?;
            tmp
        }
    };
    if target.exists() {
        let _ = fs::remove_file(&tmp);
    } else {
        fs::rename(&tmp, &target)?;
    }
    let stored_bytes = fs::metadata(&target).map(|m| m.len()).unwrap_or(raw_bytes);
    Ok(StoredBlob {
        sha256,
        raw_bytes,
        stored_bytes,
        compression: compression.to_string(),
        media_type: media_type.to_string(),
    })
}

pub fn remove_blob_file(blobs_dir: &Path, sha256: &str, compression: &str) {
    let target = blob_path(blobs_dir, sha256, compression);
    let _ = fs::remove_file(target);
}
