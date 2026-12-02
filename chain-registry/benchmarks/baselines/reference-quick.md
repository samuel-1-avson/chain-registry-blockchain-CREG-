# CREG benchmark run

- **Run id**: `20261202T115146Z-quick`
- **Profile**: quick · **Started**: 2026-12-02T11:51:46.536887+00:00 · **Duration**: 23.2s
- **Host**: AMD Ryzen 7 8845HS w/ Radeon 780M Graphics · 16 cores · 15599 MiB RAM
- **Build**: release · rustc 1.98.1 (48a229cea 2026-09-01)
- **Git**: fix/console-cli-path-order @ 9dea7bb72b7d · 62 dirty file(s)

## chain

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `transaction_hash` | 749.0 ns | 760.4 ns | 834.5 ns | 7.9% | 1335168/s | `{"variant":"Revoke"}` |
| `transaction_encode` | 222.7 ns | 212.0 ns | 301.0 ns | 17.3% | 4489413/s | `{"encoded_bytes":200,"encoding":"json"}` |
| `transaction_decode` | 742.5 ns | 730.3 ns | 848.2 ns | 9.9% | 1346723/s | `{"encoded_bytes":200,"encoding":"json"}` |
| `block_hash_1000_tx` | 1.14 us | 1.17 us | 1.45 us | 18.8% | 880566/s | `{"transactions":1000}` |
| `block_encode_1000_tx` | 394.42 us | 408.18 us | 443.16 us | 10.8% | 2535/s | `{"encoded_bytes":203311,"transactions":1000}` |
| `block_decode_1000_tx` | 3.28 ms | 3.08 ms | 4.21 ms | 17.7% | 305/s | `{"encoded_bytes":203311,"transaction_enum_size_bytes":2920,"transactions":1000}` |
| `block_to_value_1000_tx` | 2.65 ms | 2.63 ms | 3.08 ms | 10.2% | 378/s | `{"note":"the identity DOM insert_block builds before it knows whether it is needed","transactions":1000}` |
| `block_decode_from_str_1000_tx` | 4.15 ms | 4.06 ms | 4.99 ms | 13.8% | 241/s | `{"note":"same decode as block_decode_1000_tx but without per-call UTF-8 validation","transactions":1000}` |
| `transactions_decode_1000` | 4.32 ms | 4.13 ms | 5.83 ms | 22.3% | 231/s | `{"encoded_bytes":202891,"transactions":1000}` |
| `transactions_decode_boxed_1000` | 2.19 ms | 2.17 ms | 2.69 ms | 15.1% | 456/s | `{"note":"same JSON with boxed elements: isolates Vec growth over a large enum","transactions":1000}` |
| `header_decode` | 899.6 ns | 898.2 ns | 1.13 us | 17.7% | 1111567/s | `{"encoded_bytes":372}` |
| `json_dom_parse_1000_tx` | 1.53 ms | 1.46 ms | 2.07 ms | 20.5% | 652/s | `{"note":"parses into Value: no enum dispatch, no struct mapping","transactions":1000}` |
| `publisher_signature_verify` | 50.67 us | 49.38 us | 58.02 us | 9.3% | 19736/s | `{"note":"paid once per publish transaction on import; compare with transaction_decode","scheme":"ed25519"}` |
| `transaction_hash_publish` | 3.29 us | 2.62 us | 6.89 us | 60.4% | 303699/s | `{"note":"insert_block hashes the whole transaction to key the finalized-work delete"}` |
| `record_encode` | 2.58 us | 2.46 us | 3.94 us | 30.2% | 387827/s | `{"note":"insert_block serialises the record again after setting block_hash"}` |
| `record_clone` | 446.9 ns | 461.9 ns | 561.5 ns | 25.0% | 2237871/s | `{"note":"clone before rewriting block_hash"}` |
| `merkle_root_1000_tx` | 1.16 ms | 1.15 ms | 1.27 ms | 6.1% | 865/s | `{"leaves":1000}` |
| `merkle_tree_build_10k` | 7.17 ms | 7.22 ms | 8.00 ms | 10.8% | 139/s | `{"leaves":10000}` |
| `merkle_proof_generate_10k` | 8.21 ms | 7.77 ms | 10.87 ms | 20.4% | 122/s | `{"leaves":10000,"note":"includes tree construction"}` |
| `merkle_proof_verify_10k` | 4.70 us | 4.59 us | 5.10 us | 7.2% | 212711/s | `{"audit_path_len":14,"leaves":10000}` |
| `header_chain_link_10k` | 14.90 ms | 15.03 ms | 15.64 ms | 4.8% | 67/s | `{"blocks":10000}` |

## consensus

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `pbft_round_n4` | 453.22 us | 441.69 us | 509.18 us | 7.6% | 2206/s | `{"note":"all validators run in-process","quorum":3,"scheme":"ed25519","signatures_per_round":8,"validators":4}` |
| `pbft_round_n7` | 762.50 us | 752.57 us | 811.28 us | 4.2% | 1311/s | `{"note":"all validators run in-process","quorum":5,"scheme":"ed25519","signatures_per_round":14,"validators":7}` |
| `pbft_round_n10` | 1.22 ms | 1.22 ms | 1.43 ms | 12.5% | 822/s | `{"note":"all validators run in-process","quorum":7,"scheme":"ed25519","signatures_per_round":20,"validators":10}` |
| `pbft_round_n4_hybrid` | 7.29 ms | 7.36 ms | 8.28 ms | 11.5% | 137/s | `{"activation_height":0,"note":"all validators run in-process","quorum":3,"scheme":"hybrid-ed25519-mldsa44-v1","signatures_per_round":8,"validators":4}` |
| `pbft_verify_phase_signature` | 41.50 us | 40.48 us | 48.21 us | 7.4% | 24099/s | `{"phase":"prepare","scheme":"ed25519","validators":4}` |
| `pbft_verify_phase_signature_hybrid` | 237.84 us | 233.00 us | 254.63 us | 4.3% | 4204/s | `{"phase":"prepare","scheme":"hybrid-ed25519-mldsa44-v1","validators":4}` |
| `validator_set_hash_100` | 8.34 us | 8.06 us | 9.70 us | 8.6% | 119946/s | `{"validators":100}` |

## crypto

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `sha256_1kib` | 638.3 ns | 636.1 ns | 673.6 ns | 2.8% | 1566590/s | `{"algorithm":"sha256","payload_bytes":1024}` |
| `sha256_1mib` | 577.93 us | 577.64 us | 585.57 us | 1.1% | 1730/s | `{"payload_bytes":1048576}` |
| `sha256_bulk` | 1774.3 MiB/s | 1719.4 MiB/s | 1935.3 MiB/s | 6.6% | - | `{"payload_bytes":1048576}` |
| `ed25519_keygen` | 22.73 us | 22.46 us | 24.99 us | 8.3% | 43990/s | `{"key_bits":256,"scheme":"ed25519","seed_bytes":32}` |
| `ed25519_sign` | 24.14 us | 23.90 us | 26.33 us | 5.0% | 41432/s | `{"message_bytes":64,"scheme":"ed25519"}` |
| `ed25519_verify` | 45.02 us | 44.91 us | 47.77 us | 4.4% | 22212/s | `{"mode":"strict","scheme":"ed25519"}` |
| `ed25519_verify_reject` | 44.40 us | 43.97 us | 45.80 us | 2.3% | 22521/s | `{"expected":"reject","scheme":"ed25519"}` |
| `hybrid_keygen` | 287.39 us | 284.44 us | 308.99 us | 4.5% | 3480/s | `{"key_bits":512,"public_key_bytes":1344,"scheme":"hybrid-ed25519-mldsa44-v1","signature_bytes":2484}` |
| `hybrid_sign` | 1.13 ms | 1.10 ms | 1.32 ms | 11.0% | 887/s | `{"message_bytes":64,"scheme":"hybrid-ed25519-mldsa44-v1"}` |
| `hybrid_verify` | 166.13 us | 166.20 us | 178.27 us | 5.5% | 6019/s | `{"scheme":"hybrid-ed25519-mldsa44-v1"}` |
| `aes256gcm_seal_1kib` | 881.0 ns | 881.0 ns | 938.4 ns | 5.7% | 1135016/s | `{"algorithm":"aes-256-gcm","payload_bytes":1024}` |
| `aes256gcm_open_1kib` | 1.00 us | 999.3 ns | 1.04 us | 2.8% | 999302/s | `{"algorithm":"aes-256-gcm","payload_bytes":1024}` |
| `aes256gcm_seal_bulk` | 940.9 MiB/s | 943.8 MiB/s | 990.5 MiB/s | 3.9% | - | `{"algorithm":"aes-256-gcm","payload_bytes":1048576}` |
| `aes256gcm_open_bulk` | 943.4 MiB/s | 943.2 MiB/s | 996.0 MiB/s | 3.8% | - | `{"algorithm":"aes-256-gcm","payload_bytes":1048576}` |
| `x25519_dh` | 68.09 us | 67.36 us | 71.48 us | 3.6% | 14687/s | `{"curve":"x25519","security_bits":128}` |
| `secp256k1_ecdh` | 76.02 us | 74.81 us | 82.54 us | 5.3% | 13154/s | `{"compressed_public_key_bytes":33,"curve":"secp256k1","security_bits":128}` |
| `pbkdf2_sha256_100k` | 11.97 ms | 12.15 ms | 12.16 ms | 2.3% | 84/s | `{"algorithm":"pbkdf2-hmac-sha256","iterations":100000}` |

## key_strength

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `rng_min_entropy` | 7.9512 bits/byte | 7.9512 bits/byte | 7.9512 bits/byte | 0.0% | - | `{"estimator":"NIST SP 800-90B most-common-value","sample_bytes":1048576}` |
| `rng_shannon_entropy` | 7.9998 bits/byte | 7.9998 bits/byte | 7.9998 bits/byte | 0.0% | - | `{"estimator":"byte-frequency Shannon","sample_bytes":1048576}` |
| `rng_chi_square` | 296.7 | 296.7 | 296.7 | 0.0% | - | `{"degrees_of_freedom":255,"uniform_expectation":255.0}` |
| `kdf_cost_per_derivation` | 11.72 ms | 11.57 ms | 12.08 ms | 3.2% | 85/s | `{"algorithm":"pbkdf2-hmac-sha256","iterations":100000,"metric_alias":"pbkdf2_sha256_100k"}` |

## network

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `tcp_echo_rtt` | 35.28 us | 33.89 us | 52.03 us | 28.2% | 28346/s | `{"nodelay":true,"payload_bytes":64,"transport":"tcp-loopback"}` |
| `tcp_connect` | 301.39 us | 287.97 us | 376.12 us | 15.0% | 3318/s | `{"note":"connect + close","transport":"tcp-loopback"}` |
| `tcp_bulk_roundtrip` | 450.1 MiB/s | 501.8 MiB/s | 922.0 MiB/s | 82.0% | - | `{"note":"MiB/s counts one direction; the wire carries 2x","payload_bytes":65536,"transport":"tcp-loopback"}` |
| `tcp_echo_rtt_concurrent_1c` | 56.02 us | 49.10 us | 85.87 us | 74.9% | 17850/s | `{"aggregate_requests_per_sec":12901.6651211547,"concurrency":1,"note":"per-request RTT distribution; aggregate is derived from wall clock, not gated","requests":64,"transport":"tcp-loopback"}` |
| `tcp_echo_rtt_concurrent_8c` | 64.89 us | 44.20 us | 71.22 us | 271.1% | 15412/s | `{"aggregate_requests_per_sec":75388.35308841935,"concurrency":8,"note":"per-request RTT distribution; aggregate is derived from wall clock, not gated","requests":512,"transport":"tcp-loopback"}` |

## pipeline

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `block_pipeline_1000_tx` | 2.70 ms | 2.71 ms | 2.93 ms | 6.2% | 370/s | `{"excluded":["networking","disk persistence","mempool admission"],"scope":"block assembly + merkle root + block hash + full pbft round, in-process","transactions":1000,"validators":4}` |
| `block_pipeline_tps` | 370135.40 tx/s | 370135.40 tx/s | 370135.40 tx/s | 0.0% | - | `{"derived_from":"block_pipeline_1000_tx","note":"throughput, not latency: 1000 / mean block time","transactions_per_block":1000,"validators":4}` |

## system

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `disk_write_8mib` | 638.0 MiB/s | 633.4 MiB/s | 654.3 MiB/s | 2.2% | - | `{"note":"write + fsync, page-cache affected","payload_bytes":8388608}` |
| `disk_read_8mib` | 5018.1 MiB/s | 5115.7 MiB/s | 5490.4 MiB/s | 8.4% | - | `{"note":"page-cache affected","payload_bytes":8388608}` |
| `available_parallelism` | 16.00 cores | 16.00 cores | 16.00 cores | 0.0% | - | `{"source":"std::thread::available_parallelism"}` |

## threshold

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `shamir_split_3of5` | 7.61 us | 7.58 us | 8.18 us | 5.2% | 131403/s | `{"seed_bytes":32,"threshold":3,"total":5}` |
| `shamir_reconstruct_3of5` | 3.50 us | 3.50 us | 3.87 us | 7.6% | 285835/s | `{"threshold":3,"total":5}` |
| `threshold_encrypt_1kib` | 864.09 us | 849.92 us | 985.42 us | 9.1% | 1157/s | `{"payload_bytes":1024,"threshold":3,"total":5,"wrap":"secp256k1-ecies"}` |
| `threshold_share_unwrap` | 82.80 us | 83.00 us | 90.85 us | 7.6% | 12077/s | `{"wrap":"secp256k1-ecies"}` |
| `threshold_decrypt_1kib` | 5.74 us | 5.56 us | 6.90 us | 12.7% | 174107/s | `{"payload_bytes":1024,"shares_used":3,"threshold":3}` |

## Correctness checks

| Check | Result | Detail |
| --- | --- | --- |
| `system.disk_roundtrip_bytes_match` | PASS | read back 8388608 bytes and compared contents |
| `crypto.ed25519_rejects_modified_message` | PASS | verification of a modified message must fail |
| `crypto.hybrid_rejects_modified_message` | PASS | hybrid verification of a modified message must fail |
| `crypto.aes256gcm_rejects_tampered_ciphertext` | PASS | a modified ciphertext must fail authentication |
| `crypto.pbkdf2_meets_100ms_floor` | PASS | 100000 iterations in the quick profile (12 ms); floor enforced by --profile full |
| `key_strength.rng_min_entropy_above_7_9` | PASS | 7.9512 bits/byte over 1048576 bytes |
| `key_strength.rng_byte_distribution_uniform` | PASS | chi-square 296.7 (df 255, accepted 196..310) |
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
| `offline_guess_rate_single_core` | 8.536e1 guesses/s | measured PBKDF2-HMAC-SHA256 (100000 iterations, 11.7 ms/derivation) on one core |
| `offline_guess_rate_farm` | 8.536e4 guesses/s | 1000x the measured single-core rate |
| `exhaust_8_char_lowercase` | 7.753e-2 years | 26^8 = 2.09e11 candidates at the modelled farm rate |
| `exhaust_12_char_alnum` | 1.20e9 years | 62^12 = 3.23e21 candidates at the modelled farm rate |
| `brute_force_128_bit_key` | 1.26e26 years | 2^128 candidates at the modelled farm rate |
