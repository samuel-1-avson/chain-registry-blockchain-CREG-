# CREG benchmark run

- **Run id**: `20261202T063336Z-quick`
- **Label**: reference-quick
- **Profile**: quick · **Started**: 2026-12-02T06:33:36.550130200+00:00 · **Duration**: 17.9s
- **Host**: AMD Ryzen 7 8845HS w/ Radeon 780M Graphics · 16 cores · 15599 MiB RAM
- **Build**: release · rustc 1.98.1 (48a229cea 2026-09-01)
- **Git**: fix/console-cli-path-order @ 8fb13a61c481 · 68 dirty file(s)

## chain

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `transaction_hash` | 484.1 ns | 478.6 ns | 519.3 ns | 4.4% | 2065500/s | `{"variant":"Revoke"}` |
| `transaction_encode` | 185.9 ns | 181.0 ns | 201.1 ns | 5.3% | 5378252/s | `{"encoded_bytes":200,"encoding":"json"}` |
| `transaction_decode` | 617.0 ns | 593.7 ns | 761.7 ns | 11.0% | 1620621/s | `{"encoded_bytes":200,"encoding":"json"}` |
| `block_hash_1000_tx` | 1.12 us | 1.19 us | 1.29 us | 12.8% | 894481/s | `{"transactions":1000}` |
| `block_encode_1000_tx` | 273.21 us | 271.01 us | 300.95 us | 5.9% | 3660/s | `{"encoded_bytes":203311,"transactions":1000}` |
| `block_decode_1000_tx` | 1.81 ms | 1.81 ms | 2.05 ms | 8.8% | 554/s | `{"encoded_bytes":203311,"transaction_enum_size_bytes":2920,"transactions":1000}` |
| `block_decode_from_str_1000_tx` | 1.41 ms | 1.37 ms | 1.59 ms | 8.1% | 712/s | `{"note":"same decode as block_decode_1000_tx but without per-call UTF-8 validation","transactions":1000}` |
| `transactions_decode_1000` | 1.56 ms | 1.53 ms | 1.89 ms | 12.5% | 640/s | `{"encoded_bytes":202891,"transactions":1000}` |
| `transactions_decode_boxed_1000` | 1.81 ms | 1.76 ms | 2.12 ms | 11.2% | 554/s | `{"note":"same JSON with boxed elements: isolates Vec growth over a large enum","transactions":1000}` |
| `header_decode` | 628.0 ns | 582.0 ns | 796.4 ns | 15.4% | 1592418/s | `{"encoded_bytes":372}` |
| `json_dom_parse_1000_tx` | 1.33 ms | 1.20 ms | 2.00 ms | 28.8% | 753/s | `{"note":"parses into Value: no enum dispatch, no struct mapping","transactions":1000}` |
| `publisher_signature_verify` | 39.16 us | 38.49 us | 44.83 us | 8.1% | 25533/s | `{"note":"paid once per publish transaction on import; compare with transaction_decode","scheme":"ed25519"}` |
| `merkle_root_1000_tx` | 957.02 us | 931.33 us | 1.10 ms | 8.2% | 1045/s | `{"leaves":1000}` |
| `merkle_tree_build_10k` | 6.00 ms | 5.87 ms | 6.68 ms | 7.0% | 167/s | `{"leaves":10000}` |
| `merkle_proof_generate_10k` | 5.73 ms | 5.52 ms | 7.17 ms | 15.7% | 175/s | `{"leaves":10000,"note":"includes tree construction"}` |
| `merkle_proof_verify_10k` | 4.10 us | 4.12 us | 4.25 us | 2.4% | 243784/s | `{"audit_path_len":14,"leaves":10000}` |
| `header_chain_link_10k` | 13.35 ms | 13.38 ms | 13.72 ms | 2.2% | 75/s | `{"blocks":10000}` |

## consensus

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `pbft_round_n4` | 413.29 us | 405.31 us | 458.31 us | 6.0% | 2420/s | `{"note":"all validators run in-process","quorum":3,"scheme":"ed25519","signatures_per_round":8,"validators":4}` |
| `pbft_round_n7` | 756.46 us | 750.17 us | 796.50 us | 3.1% | 1322/s | `{"note":"all validators run in-process","quorum":5,"scheme":"ed25519","signatures_per_round":14,"validators":7}` |
| `pbft_round_n10` | 998.51 us | 991.17 us | 1.03 ms | 2.4% | 1001/s | `{"note":"all validators run in-process","quorum":7,"scheme":"ed25519","signatures_per_round":20,"validators":10}` |
| `pbft_round_n4_hybrid` | 7.87 ms | 8.15 ms | 9.70 ms | 17.3% | 127/s | `{"activation_height":0,"note":"all validators run in-process","quorum":3,"scheme":"hybrid-ed25519-mldsa44-v1","signatures_per_round":8,"validators":4}` |
| `pbft_verify_phase_signature` | 37.32 us | 37.08 us | 40.05 us | 4.5% | 26793/s | `{"phase":"prepare","scheme":"ed25519","validators":4}` |
| `pbft_verify_phase_signature_hybrid` | 218.39 us | 218.30 us | 230.66 us | 3.6% | 4579/s | `{"phase":"prepare","scheme":"hybrid-ed25519-mldsa44-v1","validators":4}` |
| `validator_set_hash_100` | 7.95 us | 7.60 us | 9.36 us | 11.3% | 125797/s | `{"validators":100}` |

## crypto

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `sha256_1kib` | 549.0 ns | 523.9 ns | 667.9 ns | 13.3% | 1821610/s | `{"algorithm":"sha256","payload_bytes":1024}` |
| `sha256_1mib` | 495.79 us | 492.66 us | 527.22 us | 3.7% | 2017/s | `{"payload_bytes":1048576}` |
| `sha256_bulk` | 2047.3 MiB/s | 2083.9 MiB/s | 2116.1 MiB/s | 4.9% | - | `{"payload_bytes":1048576}` |
| `ed25519_keygen` | 16.63 us | 15.53 us | 20.15 us | 12.6% | 60129/s | `{"key_bits":256,"scheme":"ed25519","seed_bytes":32}` |
| `ed25519_sign` | 18.07 us | 17.71 us | 20.26 us | 6.0% | 55335/s | `{"message_bytes":64,"scheme":"ed25519"}` |
| `ed25519_verify` | 38.12 us | 38.07 us | 41.53 us | 5.8% | 26236/s | `{"mode":"strict","scheme":"ed25519"}` |
| `ed25519_verify_reject` | 44.43 us | 39.27 us | 63.05 us | 25.0% | 22506/s | `{"expected":"reject","scheme":"ed25519"}` |
| `hybrid_keygen` | 221.64 us | 224.64 us | 234.60 us | 5.6% | 4512/s | `{"key_bits":512,"public_key_bytes":1344,"scheme":"hybrid-ed25519-mldsa44-v1","signature_bytes":2484}` |
| `hybrid_sign` | 917.97 us | 886.77 us | 1.14 ms | 15.9% | 1089/s | `{"message_bytes":64,"scheme":"hybrid-ed25519-mldsa44-v1"}` |
| `hybrid_verify` | 129.36 us | 127.91 us | 142.32 us | 6.3% | 7730/s | `{"scheme":"hybrid-ed25519-mldsa44-v1"}` |
| `aes256gcm_seal_1kib` | 718.1 ns | 697.4 ns | 789.1 ns | 6.5% | 1392645/s | `{"algorithm":"aes-256-gcm","payload_bytes":1024}` |
| `aes256gcm_open_1kib` | 746.3 ns | 744.8 ns | 783.6 ns | 4.1% | 1339925/s | `{"algorithm":"aes-256-gcm","payload_bytes":1024}` |
| `aes256gcm_seal_bulk` | 1125.5 MiB/s | 1138.0 MiB/s | 1187.8 MiB/s | 4.9% | - | `{"algorithm":"aes-256-gcm","payload_bytes":1048576}` |
| `aes256gcm_open_bulk` | 1120.3 MiB/s | 1129.3 MiB/s | 1185.5 MiB/s | 5.3% | - | `{"algorithm":"aes-256-gcm","payload_bytes":1048576}` |
| `x25519_dh` | 44.60 us | 43.97 us | 49.40 us | 5.3% | 22422/s | `{"curve":"x25519","security_bits":128}` |
| `secp256k1_ecdh` | 48.77 us | 48.11 us | 52.35 us | 4.5% | 20504/s | `{"compressed_public_key_bytes":33,"curve":"secp256k1","security_bits":128}` |
| `pbkdf2_sha256_100k` | 10.34 ms | 10.33 ms | 10.40 ms | 0.5% | 97/s | `{"algorithm":"pbkdf2-hmac-sha256","iterations":100000}` |

## key_strength

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `rng_min_entropy` | 7.9519 bits/byte | 7.9519 bits/byte | 7.9519 bits/byte | 0.0% | - | `{"estimator":"NIST SP 800-90B most-common-value","sample_bytes":1048576}` |
| `rng_shannon_entropy` | 7.9998 bits/byte | 7.9998 bits/byte | 7.9998 bits/byte | 0.0% | - | `{"estimator":"byte-frequency Shannon","sample_bytes":1048576}` |
| `rng_chi_square` | 229.9 | 229.9 | 229.9 | 0.0% | - | `{"degrees_of_freedom":255,"uniform_expectation":255.0}` |
| `kdf_cost_per_derivation` | 8.88 ms | 8.88 ms | 8.97 ms | 1.0% | 113/s | `{"algorithm":"pbkdf2-hmac-sha256","iterations":100000,"metric_alias":"pbkdf2_sha256_100k"}` |

## network

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `tcp_echo_rtt` | 27.17 us | 27.06 us | 31.34 us | 9.3% | 36800/s | `{"nodelay":true,"payload_bytes":64,"transport":"tcp-loopback"}` |
| `tcp_connect` | 172.99 us | 172.67 us | 200.07 us | 10.9% | 5781/s | `{"note":"connect + close","transport":"tcp-loopback"}` |
| `tcp_bulk_roundtrip` | 968.1 MiB/s | 890.0 MiB/s | 1306.6 MiB/s | 22.4% | - | `{"note":"MiB/s counts one direction; the wire carries 2x","payload_bytes":65536,"transport":"tcp-loopback"}` |
| `tcp_echo_rtt_concurrent_1c` | 30.42 us | 23.60 us | 51.16 us | 84.2% | 32871/s | `{"aggregate_requests_per_sec":23813.953488372095,"concurrency":1,"note":"per-request RTT distribution; aggregate is derived from wall clock, not gated","requests":64,"transport":"tcp-loopback"}` |
| `tcp_echo_rtt_concurrent_8c` | 44.24 us | 36.50 us | 66.90 us | 81.2% | 22602/s | `{"aggregate_requests_per_sec":132190.43684808427,"concurrency":8,"note":"per-request RTT distribution; aggregate is derived from wall clock, not gated","requests":512,"transport":"tcp-loopback"}` |

## pipeline

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `block_pipeline_1000_tx` | 2.84 ms | 2.80 ms | 3.27 ms | 9.8% | 352/s | `{"excluded":["networking","disk persistence","mempool admission"],"scope":"block assembly + merkle root + block hash + full pbft round, in-process","transactions":1000,"validators":4}` |
| `block_pipeline_tps` | 351955.29 tx/s | 351955.29 tx/s | 351955.29 tx/s | 0.0% | - | `{"derived_from":"block_pipeline_1000_tx","note":"throughput, not latency: 1000 / mean block time","transactions_per_block":1000,"validators":4}` |

## system

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `disk_write_8mib` | 826.3 MiB/s | 704.4 MiB/s | 1156.9 MiB/s | 34.2% | - | `{"note":"write + fsync, page-cache affected","payload_bytes":8388608}` |
| `disk_read_8mib` | 4203.4 MiB/s | 4049.4 MiB/s | 4721.3 MiB/s | 10.4% | - | `{"note":"page-cache affected","payload_bytes":8388608}` |
| `available_parallelism` | 16.00 cores | 16.00 cores | 16.00 cores | 0.0% | - | `{"source":"std::thread::available_parallelism"}` |

## threshold

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `shamir_split_3of5` | 4.97 us | 4.90 us | 5.26 us | 3.8% | 201088/s | `{"seed_bytes":32,"threshold":3,"total":5}` |
| `shamir_reconstruct_3of5` | 2.35 us | 2.33 us | 2.41 us | 1.4% | 426050/s | `{"threshold":3,"total":5}` |
| `threshold_encrypt_1kib` | 518.36 us | 515.90 us | 534.68 us | 2.0% | 1929/s | `{"payload_bytes":1024,"threshold":3,"total":5,"wrap":"secp256k1-ecies"}` |
| `threshold_share_unwrap` | 53.46 us | 52.80 us | 57.42 us | 4.3% | 18705/s | `{"wrap":"secp256k1-ecies"}` |
| `threshold_decrypt_1kib` | 5.00 us | 4.98 us | 5.08 us | 1.0% | 200184/s | `{"payload_bytes":1024,"shares_used":3,"threshold":3}` |

## Correctness checks

| Check | Result | Detail |
| --- | --- | --- |
| `system.disk_roundtrip_bytes_match` | PASS | read back 8388608 bytes and compared contents |
| `crypto.ed25519_rejects_modified_message` | PASS | verification of a modified message must fail |
| `crypto.hybrid_rejects_modified_message` | PASS | hybrid verification of a modified message must fail |
| `crypto.aes256gcm_rejects_tampered_ciphertext` | PASS | a modified ciphertext must fail authentication |
| `crypto.pbkdf2_meets_100ms_floor` | PASS | 100000 iterations in the quick profile (10 ms); floor enforced by --profile full |
| `key_strength.rng_min_entropy_above_7_9` | PASS | 7.9519 bits/byte over 1048576 bytes |
| `key_strength.rng_byte_distribution_uniform` | PASS | chi-square 229.9 (df 255, accepted 196..310) |
| `key_strength.kdf_rounds_meet_owasp_floor` | PASS | 100000 iterations in the quick profile; the 600,000 floor is enforced by --profile full |
| `threshold.shamir_roundtrip_matches` | PASS | reconstructing from 3 of 5 shares must return the original 32-byte seed |
| `threshold.shamir_below_threshold_rejected` | PASS | 2 of 5 shares must not reconstruct the seed |
| `threshold.threshold_roundtrip_matches` | PASS | 3-of-5 decrypt must return the original 1 KiB payload |
| `chain.block_hash_is_deterministic` | PASS | hashing the same block twice must give the same digest |
| `chain.merkle_proof_verifies` | PASS | a generated inclusion proof must verify against the computed root |
| `chain.merkle_proof_rejects_wrong_leaf` | PASS | a proof must not verify for a different leaf |
| `consensus.pbft_rejects_forged_signature` | PASS | forged signature for validator-1 must be rejected |
| `consensus.pbft_rejects_forged_hybrid_signature` | PASS | a modified ML-DSA-44 component must be rejected |
| `consensus.pbft_rejects_pq_downgrade` | PASS | hybrid verification must not accept a stripped ML-DSA-44 component |
| `network.tcp_concurrent_echo_integrity_1c` | PASS | every echoed payload must match with 1 concurrent clients |
| `network.tcp_concurrent_echo_integrity_8c` | PASS | every echoed payload must match with 8 concurrent clients |
| `network.http_endpoint_measured` | PASS | skipped: pass --node-url http://host:port to measure HTTP latency |

## Key strength (reference parameters)

Published security levels for the primitives this build uses. This is a reference table from the cited standards, not a certification of this build's implementation.

| Algorithm | Key/digest bits | Classical bits | Quantum | Source |
| --- | ---: | ---: | --- | --- |
| Ed25519 | 256 | 128 | broken by Shor (no post-quantum security) | RFC 8032; NIST SP 800-57 Pt1 Rev5 |
| ML-DSA-44 | 256 | 128 | designed for post-quantum security (FIPS 204 category 2) | FIPS 204 |
| Hybrid Ed25519 + ML-DSA-44 | 512 | 128 | at least the ML-DSA-44 component, since both must verify | FIPS 204; RFC 8032; ADR-017 |
| AES-256-GCM | 256 | 256 | Grover bound ~128 bits, with impractical memory requirements | FIPS 197; NIST SP 800-38D |
| SHA-256 | 256 | 128 | preimage ~128 bits under Grover; collision resistance weaker under BHT | FIPS 180-4 |
| secp256k1 ECDH | 256 | 128 | broken by Shor (no post-quantum security) | SEC 2; NIST SP 800-57 Pt1 Rev5 |
| X25519 | 255 | 128 | broken by Shor (no post-quantum security) | RFC 7748 |
| Shamir 3-of-5 share split | 256 | 256 | information-theoretic: fewer than 3 shares reveal nothing | Shamir 1979 |

## Derived models (estimates, not measurements)

| Model | Value | Assumption |
| --- | ---: | --- |
| `offline_guess_rate_single_core` | 1.126e2 guesses/s | measured PBKDF2-HMAC-SHA256 (100000 iterations, 8.9 ms/derivation) on one core |
| `offline_guess_rate_farm` | 1.126e5 guesses/s | 1000x the measured single-core rate |
| `exhaust_8_char_lowercase` | 5.878e-2 years | 26^8 = 2.09e11 candidates at the modelled farm rate |
| `exhaust_12_char_alnum` | 9.08e8 years | 62^12 = 3.23e21 candidates at the modelled farm rate |
| `brute_force_128_bit_key` | 9.58e25 years | 2^128 candidates at the modelled farm rate |
