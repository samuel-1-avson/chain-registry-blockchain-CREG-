# CREG benchmark run

- **Run id**: `20261202T161440Z-quick`
- **Label**: post-c1-c2-store
- **Profile**: quick · **Started**: 2026-12-02T16:14:40.177181600+00:00 · **Duration**: 21.1s
- **Host**: AMD Ryzen 7 8845HS w/ Radeon 780M Graphics · 16 cores · 15599 MiB RAM
- **Build**: release · rustc 1.98.1 (48a229cea 2026-09-01)
- **Git**: fix/console-cli-path-order @ a8daf6c1cbef · 64 dirty file(s)

## chain

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `transaction_hash` | 489.5 ns | 486.0 ns | 522.6 ns | 3.0% | 2042948/s | `{"variant":"Revoke"}` |
| `transaction_encode` | 184.6 ns | 181.4 ns | 203.3 ns | 5.0% | 5416715/s | `{"encoding":"json","encoded_bytes":200}` |
| `transaction_decode` | 568.3 ns | 558.7 ns | 590.5 ns | 6.8% | 1759584/s | `{"encoding":"json","encoded_bytes":200}` |
| `block_hash_1000_tx` | 1.31 us | 1.23 us | 1.74 us | 19.7% | 761537/s | `{"transactions":1000}` |
| `block_encode_1000_tx` | 200.78 us | 221.96 us | 280.88 us | 34.8% | 4981/s | `{"transactions":1000,"encoded_bytes":203311}` |
| `block_decode_1000_tx` | 1.55 ms | 1.56 ms | 1.66 ms | 4.6% | 644/s | `{"transactions":1000,"encoded_bytes":203311,"transaction_enum_size_bytes":2920}` |
| `block_to_value_1000_tx` | 1.00 ms | 982.80 us | 1.14 ms | 8.2% | 996/s | `{"transactions":1000,"note":"the identity DOM insert_block builds before it knows whether it is needed"}` |
| `block_decode_from_str_1000_tx` | 1.42 ms | 1.40 ms | 1.52 ms | 4.5% | 704/s | `{"transactions":1000,"note":"same decode as block_decode_1000_tx but without per-call UTF-8 validation"}` |
| `transactions_decode_1000` | 1.82 ms | 1.82 ms | 2.27 ms | 18.9% | 549/s | `{"transactions":1000,"encoded_bytes":202891}` |
| `transactions_decode_boxed_1000` | 1.09 ms | 1.10 ms | 1.21 ms | 8.3% | 917/s | `{"transactions":1000,"note":"same JSON with boxed elements: isolates Vec growth over a large enum"}` |
| `header_decode` | 547.8 ns | 542.3 ns | 574.4 ns | 3.7% | 1825555/s | `{"encoded_bytes":372}` |
| `json_dom_parse_1000_tx` | 1.10 ms | 1.10 ms | 1.23 ms | 7.6% | 905/s | `{"transactions":1000,"note":"parses into Value: no enum dispatch, no struct mapping"}` |
| `publisher_signature_verify` | 35.98 us | 35.81 us | 38.10 us | 3.6% | 27796/s | `{"scheme":"ed25519","note":"paid once per publish transaction on import; compare with transaction_decode"}` |
| `transaction_hash_publish` | 2.07 us | 2.00 us | 2.56 us | 14.2% | 481974/s | `{"note":"insert_block hashes the whole transaction to key the finalized-work delete"}` |
| `record_encode` | 1.22 us | 1.12 us | 1.61 us | 16.3% | 818241/s | `{"note":"insert_block serialises the record again after setting block_hash"}` |
| `record_clone` | 290.4 ns | 269.6 ns | 410.5 ns | 17.7% | 3443052/s | `{"note":"clone before rewriting block_hash"}` |
| `merkle_root_1000_tx` | 883.18 us | 885.27 us | 904.83 us | 1.8% | 1132/s | `{"leaves":1000}` |
| `merkle_tree_build_10k` | 4.89 ms | 4.87 ms | 5.51 ms | 8.8% | 205/s | `{"leaves":10000}` |
| `merkle_proof_generate_10k` | 4.83 ms | 4.81 ms | 5.25 ms | 6.8% | 207/s | `{"leaves":10000,"note":"includes tree construction"}` |
| `merkle_proof_verify_10k` | 4.14 us | 4.17 us | 4.29 us | 2.6% | 241472/s | `{"leaves":10000,"audit_path_len":14}` |
| `header_chain_link_10k` | 13.10 ms | 13.08 ms | 13.32 ms | 1.6% | 76/s | `{"blocks":10000}` |

## consensus

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `pbft_round_n4` | 404.10 us | 400.68 us | 423.86 us | 3.1% | 2475/s | `{"validators":4,"quorum":3,"signatures_per_round":8,"scheme":"ed25519","note":"all validators run in-process"}` |
| `pbft_round_n7` | 681.40 us | 681.82 us | 698.15 us | 2.3% | 1468/s | `{"validators":7,"quorum":5,"signatures_per_round":14,"scheme":"ed25519","note":"all validators run in-process"}` |
| `pbft_round_n10` | 1.13 ms | 1.13 ms | 1.31 ms | 11.2% | 884/s | `{"validators":10,"quorum":7,"signatures_per_round":20,"scheme":"ed25519","note":"all validators run in-process"}` |
| `pbft_round_n4_hybrid` | 7.46 ms | 7.51 ms | 8.92 ms | 14.0% | 134/s | `{"validators":4,"quorum":3,"signatures_per_round":8,"scheme":"hybrid-ed25519-mldsa44-v1","activation_height":0,"note":"all validators run in-process"}` |
| `pbft_verify_phase_signature` | 39.78 us | 38.39 us | 44.35 us | 7.8% | 25141/s | `{"phase":"prepare","scheme":"ed25519","validators":4}` |
| `pbft_verify_phase_signature_hybrid` | 212.86 us | 211.69 us | 221.68 us | 2.7% | 4698/s | `{"phase":"prepare","scheme":"hybrid-ed25519-mldsa44-v1","validators":4}` |
| `validator_set_hash_100` | 7.04 us | 6.94 us | 7.39 us | 3.3% | 142066/s | `{"validators":100}` |

## crypto

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `sha256_1kib` | 694.5 ns | 546.9 ns | 1.29 us | 39.7% | 1439923/s | `{"algorithm":"sha256","payload_bytes":1024}` |
| `sha256_1mib` | 467.64 us | 462.48 us | 482.50 us | 2.0% | 2138/s | `{"payload_bytes":1048576}` |
| `sha256_bulk` | 2161.3 MiB/s | 2168.4 MiB/s | 2177.1 MiB/s | 0.8% | - | `{"payload_bytes":1048576}` |
| `ed25519_keygen` | 15.02 us | 15.06 us | 15.44 us | 2.2% | 66558/s | `{"scheme":"ed25519","key_bits":256,"seed_bytes":32}` |
| `ed25519_sign` | 17.16 us | 17.25 us | 18.84 us | 6.8% | 58280/s | `{"scheme":"ed25519","message_bytes":64}` |
| `ed25519_verify` | 32.05 us | 31.92 us | 34.00 us | 3.3% | 31206/s | `{"scheme":"ed25519","mode":"strict"}` |
| `ed25519_verify_reject` | 31.98 us | 31.49 us | 34.71 us | 5.5% | 31272/s | `{"scheme":"ed25519","expected":"reject"}` |
| `hybrid_keygen` | 201.80 us | 201.67 us | 209.41 us | 2.7% | 4955/s | `{"scheme":"hybrid-ed25519-mldsa44-v1","key_bits":512,"public_key_bytes":1344,"signature_bytes":2484}` |
| `hybrid_sign` | 885.01 us | 885.05 us | 1.05 ms | 12.8% | 1130/s | `{"scheme":"hybrid-ed25519-mldsa44-v1","message_bytes":64}` |
| `hybrid_verify` | 141.24 us | 142.53 us | 147.10 us | 3.5% | 7080/s | `{"scheme":"hybrid-ed25519-mldsa44-v1"}` |
| `aes256gcm_seal_1kib` | 699.1 ns | 678.6 ns | 777.2 ns | 6.8% | 1430502/s | `{"algorithm":"aes-256-gcm","payload_bytes":1024}` |
| `aes256gcm_open_1kib` | 749.2 ns | 751.3 ns | 780.0 ns | 2.6% | 1334745/s | `{"algorithm":"aes-256-gcm","payload_bytes":1024}` |
| `aes256gcm_seal_bulk` | 1123.5 MiB/s | 1122.3 MiB/s | 1198.6 MiB/s | 4.6% | - | `{"algorithm":"aes-256-gcm","payload_bytes":1048576}` |
| `aes256gcm_open_bulk` | 1135.4 MiB/s | 1151.4 MiB/s | 1209.0 MiB/s | 6.2% | - | `{"algorithm":"aes-256-gcm","payload_bytes":1048576}` |
| `x25519_dh` | 49.31 us | 49.03 us | 56.71 us | 9.9% | 20282/s | `{"curve":"x25519","security_bits":128}` |
| `secp256k1_ecdh` | 53.25 us | 51.93 us | 59.19 us | 7.7% | 18781/s | `{"curve":"secp256k1","security_bits":128,"compressed_public_key_bytes":33}` |
| `pbkdf2_sha256_100k` | 9.26 ms | 9.24 ms | 9.37 ms | 1.2% | 108/s | `{"algorithm":"pbkdf2-hmac-sha256","iterations":100000}` |

## import

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `block_validate_1000_tx` | 3.34 ms | 3.38 ms | 3.52 ms | 5.4% | 299/s | `{"transactions":1000,"note":"legacy Publish records under the default (pre-activation) config: body and transition checks only"}` |
| `block_store_1000_tx` | 31.74 ms | 31.28 ms | 33.96 ms | 5.9% | 32/s | `{"transactions":1000,"note":"allocation probe: one insert_block call, counters reset after the block was built"}` |
| `alloc_bytes_per_tx` | 26161.80 B/tx | 26161.80 B/tx | 26161.80 B/tx | 0.0% | - | `{"allocations":78430,"bytes":26161804,"transactions":1000}` |
| `alloc_count_per_tx` | 78.43 allocs/tx | 78.43 allocs/tx | 78.43 allocs/tx | 0.0% | - | `{"allocations":78430,"transactions":1000}` |
| `insert_probe_ms` | 30.08 ms/op | 30.08 ms/op | 30.08 ms/op | 0.0% | - | `{"note":"single wall-time sample of the allocation probe insert, not a distribution"}` |
| `rss_peak_mib` | 87.59 MiB | 87.59 MiB | 87.59 MiB | 0.0% | - | `{"note":"process peak working set after the import suite"}` |
| `block_store_100_tx` | 3.49 ms | 3.45 ms | 3.86 ms | 7.2% | 287/s | `{"transactions":100,"note":"insert_block re-validates the block, does per-transaction index work, then writes with sync=true (fsync)"}` |
| `block_validate_1000_tx_authorized` | 42.98 ms | 41.12 ms | 47.72 ms | 11.2% | 23/s | `{"transactions":1000,"note":"PublishAuthorizedV1: Ed25519 verify + EVM personal-sign recovery + record binding; pre-activation skips only the authority certificate"}` |
| `evm_recover_k256` | 193.55 us | 183.05 us | 216.51 us | 8.9% | 5167/s |  |
| `evm_recover_libsecp256k1` | 52.67 us | 53.12 us | 53.57 us | 2.2% | 18986/s |  |
| `authorized_sig_verify_1000_serial` | 238.85 ms | 237.46 ms | 245.05 ms | 2.7% | 4/s |  |
| `authorized_sig_verify_1000_parallel` | 41.22 ms | 41.79 ms | 44.62 ms | 9.8% | 24/s | `{"transactions":1000,"workers":16,"note":"Ed25519 keyset verification plus EVM recovery, with and without OS threads; excludes binding and state checks"}` |

## key_strength

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `rng_min_entropy` | 7.9188 bits/byte | 7.9188 bits/byte | 7.9188 bits/byte | 0.0% | - | `{"sample_bytes":1048576,"estimator":"NIST SP 800-90B most-common-value"}` |
| `rng_shannon_entropy` | 7.9998 bits/byte | 7.9998 bits/byte | 7.9998 bits/byte | 0.0% | - | `{"sample_bytes":1048576,"estimator":"byte-frequency Shannon"}` |
| `rng_chi_square` | 291.0 | 291.0 | 291.0 | 0.0% | - | `{"degrees_of_freedom":255,"uniform_expectation":255.0}` |
| `kdf_cost_per_derivation` | 9.51 ms | 9.47 ms | 9.60 ms | 0.9% | 105/s | `{"algorithm":"pbkdf2-hmac-sha256","iterations":100000,"metric_alias":"pbkdf2_sha256_100k"}` |

## network

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `tcp_echo_rtt` | 31.70 us | 31.81 us | 34.50 us | 5.9% | 31549/s | `{"transport":"tcp-loopback","payload_bytes":64,"nodelay":true}` |
| `tcp_connect` | 165.85 us | 159.72 us | 204.27 us | 15.3% | 6030/s | `{"transport":"tcp-loopback","note":"connect + close"}` |
| `tcp_bulk_roundtrip` | 1040.7 MiB/s | 970.4 MiB/s | 1469.3 MiB/s | 29.6% | - | `{"transport":"tcp-loopback","payload_bytes":65536,"note":"MiB/s counts one direction; the wire carries 2x"}` |
| `tcp_echo_rtt_concurrent_1c` | 24.42 us | 20.70 us | 35.62 us | 56.0% | 40947/s | `{"transport":"tcp-loopback","concurrency":1,"requests":64,"aggregate_requests_per_sec":33631.108775617446,"note":"per-request RTT distribution; aggregate is derived from wall clock, not gated"}` |
| `tcp_echo_rtt_concurrent_8c` | 38.24 us | 32.70 us | 51.99 us | 87.2% | 26150/s | `{"transport":"tcp-loopback","concurrency":8,"requests":512,"aggregate_requests_per_sec":160996.16376328532,"note":"per-request RTT distribution; aggregate is derived from wall clock, not gated"}` |

## pipeline

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `block_pipeline_1000_tx` | 3.26 ms | 3.26 ms | 3.56 ms | 7.4% | 306/s | `{"transactions":1000,"validators":4,"scope":"block assembly + merkle root + block hash + full pbft round, in-process","excluded":["networking","disk persistence","mempool admission"]}` |
| `block_pipeline_tps` | 306436.01 tx/s | 306436.01 tx/s | 306436.01 tx/s | 0.0% | - | `{"transactions_per_block":1000,"validators":4,"derived_from":"block_pipeline_1000_tx","note":"throughput, not latency: 1000 / mean block time"}` |

## system

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `disk_write_8mib` | 940.9 MiB/s | 1002.3 MiB/s | 1180.1 MiB/s | 22.9% | - | `{"payload_bytes":8388608,"note":"write + fsync, page-cache affected"}` |
| `disk_read_8mib` | 3297.1 MiB/s | 3264.6 MiB/s | 3492.9 MiB/s | 5.3% | - | `{"payload_bytes":8388608,"note":"page-cache affected"}` |
| `available_parallelism` | 16.00 cores | 16.00 cores | 16.00 cores | 0.0% | - | `{"source":"std::thread::available_parallelism"}` |

## threshold

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `shamir_split_3of5` | 6.04 us | 5.77 us | 7.18 us | 12.5% | 165630/s | `{"threshold":3,"total":5,"seed_bytes":32}` |
| `shamir_reconstruct_3of5` | 2.63 us | 2.56 us | 2.95 us | 7.1% | 380071/s | `{"threshold":3,"total":5}` |
| `threshold_encrypt_1kib` | 521.55 us | 522.56 us | 553.47 us | 4.3% | 1917/s | `{"threshold":3,"total":5,"payload_bytes":1024,"wrap":"secp256k1-ecies"}` |
| `threshold_share_unwrap` | 52.95 us | 52.80 us | 54.99 us | 2.8% | 18887/s | `{"wrap":"secp256k1-ecies"}` |
| `threshold_decrypt_1kib` | 3.84 us | 3.82 us | 3.93 us | 1.3% | 260119/s | `{"threshold":3,"shares_used":3,"payload_bytes":1024}` |

## Correctness checks

| Check | Result | Detail |
| --- | --- | --- |
| `system.disk_roundtrip_bytes_match` | PASS | read back 8388608 bytes and compared contents |
| `crypto.ed25519_rejects_modified_message` | PASS | verification of a modified message must fail |
| `crypto.hybrid_rejects_modified_message` | PASS | hybrid verification of a modified message must fail |
| `crypto.aes256gcm_rejects_tampered_ciphertext` | PASS | a modified ciphertext must fail authentication |
| `crypto.pbkdf2_meets_100ms_floor` | PASS | 100000 iterations in the quick profile (9 ms); floor enforced by --profile full |
| `key_strength.rng_min_entropy_above_7_9` | PASS | 7.9188 bits/byte over 1048576 bytes |
| `key_strength.rng_byte_distribution_uniform` | PASS | chi-square 291.0 (df 255, accepted 196..310) |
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
| `import.parallel_error_attribution` | PASS | invalid CR-07 transaction at block index 50: publisher multisig threshold or controller signature is missing |
| `import.evm_recoverers_agree` | PASS | both recoverers return the address the block was signed with |
| `import.authorized_signatures_all_valid` | PASS | 1000/1000 signatures verify serially and in parallel |
| `import.stored_block_reads_back` | PASS | block at height 111 must be retrievable after insert |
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
| `offline_guess_rate_single_core` | 1.051e2 guesses/s | measured PBKDF2-HMAC-SHA256 (100000 iterations, 9.5 ms/derivation) on one core |
| `offline_guess_rate_farm` | 1.051e5 guesses/s | 1000x the measured single-core rate |
| `exhaust_8_char_lowercase` | 6.295e-2 years | 26^8 = 2.09e11 candidates at the modelled farm rate |
| `exhaust_12_char_alnum` | 9.73e8 years | 62^12 = 3.23e21 candidates at the modelled farm rate |
| `brute_force_128_bit_key` | 1.03e26 years | 2^128 candidates at the modelled farm rate |
