//! System-level costs: the storage and process environment the chain runs on.
//!
//! Disk numbers are page-cache-sensitive on purpose: a rewrite benchmark of a
//! 8 MiB file measures the same path the vault and RocksDB use for warm data.

use crate::Ctx;
use serde_json::json;
use std::hint::black_box;
use std::io::{Read, Write};

const PAYLOAD: usize = 8 * 1024 * 1024;

pub fn run(ctx: &mut Ctx) {
    let profile = ctx.profile;
    let directory = std::env::temp_dir().join("creg-bench-io");
    std::fs::create_dir_all(&directory).expect("create benchmark io dir");
    let path = directory.join("payload.bin");
    let payload = vec![0x5Au8; PAYLOAD];

    ctx.throughput(
        "system",
        "disk_write_8mib",
        profile.iters(1, 3),
        profile.samples(5, 10),
        || {
            let mut file = std::fs::File::create(&path).expect("create payload");
            file.write_all(black_box(&payload)).expect("write payload");
            file.sync_all().expect("flush payload");
            payload.len()
        },
    );
    ctx.annotate(json!({
        "payload_bytes": PAYLOAD,
        "note": "write + fsync, page-cache affected"
    }));

    let mut buffer = Vec::with_capacity(PAYLOAD);
    ctx.throughput(
        "system",
        "disk_read_8mib",
        profile.iters(1, 3),
        profile.samples(5, 10),
        || {
            let mut file = std::fs::File::open(&path).expect("open payload");
            buffer.clear();
            file.read_to_end(&mut buffer).expect("read payload");
            buffer.len()
        },
    );
    ctx.annotate(json!({"payload_bytes": PAYLOAD, "note": "page-cache affected"}));

    ctx.check(
        "system",
        "disk_roundtrip_bytes_match",
        buffer.len() == PAYLOAD && buffer.iter().all(|byte| *byte == 0x5A),
        format!("read back {} bytes and compared contents", buffer.len()),
    );

    std::fs::remove_file(&path).ok();
    std::fs::remove_dir(&directory).ok();

    // Record the environment the numbers are valid for.
    ctx.scalar(
        "system",
        "available_parallelism",
        "cores",
        std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(1.0),
        json!({"source": "std::thread::available_parallelism"}),
    );
}
