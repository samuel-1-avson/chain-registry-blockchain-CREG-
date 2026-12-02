//! Filesystem snapshots and diffs for sandbox phases (P3-04, SBX-10).
//!
//! The host snapshots the writable work/home/tmp trees before and after every
//! phase. The diff records added, modified and deleted paths with size, SHA-256,
//! executable bit and a small file-kind classification. The graph receives the
//! added/modified lists; the full diff is kept on the outcome for evidence.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const MAX_SNAPSHOT_FILES: usize = 50_000;
pub const MAX_CANARY_FILE_BYTES: usize = 1024 * 1024;
/// Files larger than this are recorded by size/mode/kind but not hashed. The
/// sandbox's file-size rlimit permits 256 MiB files; hashing a disk-fill case
/// would turn the snapshot itself into a multi-gigabyte read.
pub const MAX_HASHED_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFingerprint {
    pub size: u64,
    pub sha256: String,
    pub executable: bool,
    /// `elf`, `script`, `symlink`, `file` or `other`.
    pub kind: String,
}

pub type Snapshot = BTreeMap<String, FileFingerprint>;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsDiff {
    /// Guest path -> fingerprint for files that did not exist before the phase.
    pub added: BTreeMap<String, FileFingerprint>,
    /// Guest path -> new fingerprint for files whose content or mode changed.
    pub modified: BTreeMap<String, FileFingerprint>,
    /// Guest paths that existed before but not after.
    pub deleted: BTreeMap<String, FileFingerprint>,
}

impl FsDiff {
    pub fn overlay_added(&self) -> Vec<String> {
        self.added.keys().cloned().collect()
    }

    pub fn overlay_modified(&self) -> Vec<String> {
        self.modified.keys().cloned().collect()
    }

    pub fn merge(&mut self, other: FsDiff) {
        for (path, fingerprint) in other.added {
            self.added.entry(path).or_insert(fingerprint);
        }
        for (path, fingerprint) in other.modified {
            self.modified.entry(path).or_insert(fingerprint);
        }
        self.deleted.extend(other.deleted);
    }

    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.modified.is_empty() && self.deleted.is_empty()
    }
}

/// Snapshot one host tree, mapping paths under `guest_prefix` (for example
/// `/work` or `/home/sandbox`).
pub fn snapshot_tree(root: &Path, guest_prefix: &str) -> Result<Snapshot> {
    snapshot_tree_with_prefix(root, guest_prefix)
}

/// Snapshot several host trees with their guest path prefixes.
pub fn snapshot_roots(roots: &[(PathBuf, &str)]) -> Result<Snapshot> {
    let mut merged = Snapshot::new();
    for (root, prefix) in roots {
        let tree = snapshot_tree_with_prefix(root, prefix)?;
        merged.extend(tree);
    }
    Ok(merged)
}

fn snapshot_tree_with_prefix(root: &Path, prefix: &str) -> Result<Snapshot> {
    let mut snapshot = Snapshot::new();
    if !root.is_dir() {
        return Ok(snapshot);
    }
    let mut budget = MAX_SNAPSHOT_FILES;
    walk(
        root,
        root,
        prefix.trim_end_matches('/'),
        &mut snapshot,
        &mut budget,
    )?;
    Ok(snapshot)
}

fn walk(
    root: &Path,
    directory: &Path,
    guest_prefix: &str,
    snapshot: &mut Snapshot,
    budget: &mut usize,
) -> Result<()> {
    for entry in std::fs::read_dir(directory)
        .with_context(|| format!("read snapshot directory {}", directory.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            walk(root, &path, guest_prefix, snapshot, budget)?;
            continue;
        }
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let guest_path = format!("{guest_prefix}/{relative}");
        snapshot.insert(guest_path, fingerprint(&path, &file_type)?);
    }
    Ok(())
}

fn fingerprint(path: &Path, file_type: &std::fs::FileType) -> Result<FileFingerprint> {
    let metadata = std::fs::symlink_metadata(path)?;
    if file_type.is_symlink() {
        let target = std::fs::read_link(path)?;
        let target = target.to_string_lossy().into_owned();
        return Ok(FileFingerprint {
            size: target.len() as u64,
            sha256: hex::encode(Sha256::digest(target.as_bytes())),
            executable: false,
            kind: "symlink".into(),
        });
    }

    let executable = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            false
        }
    };
    let mut magic = [0u8; 4];
    let magic_len = std::fs::File::open(path)?
        .take(4)
        .read(&mut magic)
        .unwrap_or(0);
    let kind = if magic_len == 4 && &magic[..4] == b"\x7fELF" {
        "elf"
    } else if magic_len >= 2 && &magic[..2] == b"#!" {
        "script"
    } else if file_type.is_file() {
        "file"
    } else {
        "other"
    };
    if metadata.len() > MAX_HASHED_FILE_BYTES {
        return Ok(FileFingerprint {
            size: metadata.len(),
            sha256: String::new(),
            executable,
            kind: format!("large:{kind}"),
        });
    }

    let mut file = std::fs::File::open(path)
        .with_context(|| format!("open snapshot file {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        size = size.saturating_add(read as u64);
        hasher.update(&buffer[..read]);
    }
    Ok(FileFingerprint {
        size: size.max(metadata.len()),
        sha256: hex::encode(hasher.finalize()),
        executable,
        kind: kind.into(),
    })
}

pub fn diff_snapshots(before: &Snapshot, after: &Snapshot) -> FsDiff {
    let mut diff = FsDiff::default();
    for (path, fingerprint) in after {
        match before.get(path) {
            None => {
                diff.added.insert(path.clone(), fingerprint.clone());
            }
            Some(previous) if previous != fingerprint => {
                diff.modified.insert(path.clone(), fingerprint.clone());
            }
            _ => {}
        }
    }
    for path in before.keys() {
        if !after.contains_key(path) {
            diff.deleted.insert(path.clone(), before[path].clone());
        }
    }
    diff
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_diff_records_add_modify_delete_and_exec_bits() {
        let root = std::env::temp_dir().join(format!("creg-p304-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("gone.txt"), b"gone").unwrap();
        std::fs::write(root.join("same.txt"), b"same").unwrap();
        std::fs::write(root.join("change.txt"), b"before").unwrap();
        let before = snapshot_tree(&root, "/work").unwrap();

        std::fs::remove_file(root.join("gone.txt")).unwrap();
        std::fs::write(root.join("change.txt"), b"after").unwrap();
        std::fs::write(root.join("added.sh"), b"#!/bin/sh\necho hi\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                root.join("added.sh"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        let after = snapshot_tree(&root, "/work").unwrap();
        let diff = diff_snapshots(&before, &after);
        assert!(diff.added.contains_key("/work/added.sh"));
        assert_eq!(diff.added["/work/added.sh"].kind, "script");
        assert!(diff.modified.contains_key("/work/change.txt"));
        assert!(diff.deleted.contains_key("/work/gone.txt"));
        assert!(diff.overlay_added().contains(&"/work/added.sh".to_string()));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn snapshot_merges_multiple_trees() {
        let root = std::env::temp_dir().join(format!("creg-p304-multi-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("home")).unwrap();
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        std::fs::write(root.join("home/a"), b"a").unwrap();
        std::fs::write(root.join("tmp/b"), b"b").unwrap();
        let snapshot = snapshot_roots(&[
            (root.join("home"), "/home/sandbox"),
            (root.join("tmp"), "/tmp"),
        ])
        .unwrap();
        assert!(snapshot.contains_key("/home/sandbox/a"));
        assert!(snapshot.contains_key("/tmp/b"));
        let _ = std::fs::remove_dir_all(root);
    }
}
