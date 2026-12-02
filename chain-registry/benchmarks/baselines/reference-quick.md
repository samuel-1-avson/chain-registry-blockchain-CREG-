# CREG benchmark run

- **Run id**: `20261202T200129Z-quick`
- **Label**: with package suite
- **Profile**: quick · **Started**: 2026-12-02T20:01:29.964982200+00:00 · **Duration**: 29.5s
- **Host**: AMD Ryzen 7 8845HS w/ Radeon 780M Graphics · 16 cores · 15599 MiB RAM
- **Build**: release · rustc 1.98.1 (48a229cea 2026-09-01)
- **Git**: fix/console-cli-path-order @ 5b635ca8ab71 · 64 dirty file(s)

## chain

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `transaction_hash` | 811.5 ns | 815.7 ns | 856.5 ns | 4.5% | 1232245/s | `{"variant":"Revoke"}` |
| `transaction_encode` | 383.8 ns | 391.1 ns | 447.3 ns | 13.2% | 2605400/s | `{"encoding":"json","encoded_bytes":200}` |
| `transaction_decode` | 943.2 ns | 964.7 ns | 1.04 us | 8.9% | 1060271/s | `{"encoding":"json","encoded_bytes":200}` |
| `block_hash_1000_tx` | 1.84 us | 1.72 us | 2.90 us | 23.7% | 542535/s | `{"transactions":1000}` |
| `block_encode_1000_tx` | 403.86 us | 453.71 us | 550.29 us | 34.0% | 2476/s | `{"transactions":1000,"encoded_bytes":203311}` |
| `block_decode_1000_tx` | 3.45 ms | 3.50 ms | 3.69 ms | 5.9% | 290/s | `{"transactions":1000,"encoded_bytes":203311,"transaction_enum_size_bytes":2920}` |
| `block_to_value_1000_tx` | 2.51 ms | 2.21 ms | 4.04 ms | 39.1% | 398/s | `{"transactions":1000,"note":"the identity DOM insert_block builds before it knows whether it is needed"}` |
| `block_decode_from_str_1000_tx` | 2.81 ms | 2.78 ms | 3.19 ms | 8.2% | 356/s | `{"transactions":1000,"note":"same decode as block_decode_1000_tx but without per-call UTF-8 validation"}` |
| `transactions_decode_1000` | 3.18 ms | 3.19 ms | 3.48 ms | 7.5% | 315/s | `{"transactions":1000,"encoded_bytes":202891}` |
| `transactions_decode_boxed_1000` | 1.76 ms | 1.80 ms | 2.04 ms | 13.4% | 569/s | `{"transactions":1000,"note":"same JSON with boxed elements: isolates Vec growth over a large enum"}` |
| `header_decode` | 758.1 ns | 750.6 ns | 850.2 ns | 8.0% | 1319011/s | `{"encoded_bytes":372}` |
| `json_dom_parse_1000_tx` | 1.63 ms | 1.65 ms | 1.79 ms | 6.5% | 612/s | `{"transactions":1000,"note":"parses into Value: no enum dispatch, no struct mapping"}` |
| `publisher_signature_verify` | 51.18 us | 49.99 us | 56.93 us | 7.0% | 19539/s | `{"scheme":"ed25519","note":"paid once per publish transaction on import; compare with transaction_decode"}` |
| `transaction_hash_publish` | 3.38 us | 3.43 us | 3.98 us | 15.7% | 296276/s | `{"note":"insert_block hashes the whole transaction to key the finalized-work delete"}` |
| `record_encode` | 2.22 us | 2.03 us | 3.60 us | 35.8% | 450133/s | `{"note":"insert_block serialises the record again after setting block_hash"}` |
| `record_clone` | 573.4 ns | 567.2 ns | 631.7 ns | 5.8% | 1744004/s | `{"note":"clone before rewriting block_hash"}` |
| `merkle_root_1000_tx` | 1.58 ms | 1.58 ms | 1.71 ms | 4.9% | 631/s | `{"leaves":1000}` |
| `merkle_tree_build_10k` | 9.32 ms | 8.38 ms | 14.02 ms | 30.6% | 107/s | `{"leaves":10000}` |
| `merkle_proof_generate_10k` | 11.06 ms | 11.20 ms | 12.32 ms | 9.9% | 90/s | `{"leaves":10000,"note":"includes tree construction"}` |
| `merkle_proof_verify_10k` | 6.38 us | 6.37 us | 6.74 us | 4.3% | 156693/s | `{"leaves":10000,"audit_path_len":14}` |
| `header_chain_link_10k` | 28.26 ms | 28.84 ms | 30.59 ms | 7.5% | 35/s | `{"blocks":10000}` |

## consensus

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `pbft_round_n4` | 663.20 us | 666.75 us | 699.06 us | 4.3% | 1508/s | `{"validators":4,"quorum":3,"signatures_per_round":8,"scheme":"ed25519","note":"all validators run in-process"}` |
| `pbft_round_n7` | 1.04 ms | 1.06 ms | 1.11 ms | 6.2% | 959/s | `{"validators":7,"quorum":5,"signatures_per_round":14,"scheme":"ed25519","note":"all validators run in-process"}` |
| `pbft_round_n10` | 1.47 ms | 1.44 ms | 1.69 ms | 9.3% | 680/s | `{"validators":10,"quorum":7,"signatures_per_round":20,"scheme":"ed25519","note":"all validators run in-process"}` |
| `pbft_round_n4_hybrid` | 10.37 ms | 10.24 ms | 12.59 ms | 16.6% | 96/s | `{"validators":4,"quorum":3,"signatures_per_round":8,"scheme":"hybrid-ed25519-mldsa44-v1","activation_height":0,"note":"all validators run in-process"}` |
| `pbft_verify_phase_signature` | 54.64 us | 54.08 us | 58.29 us | 4.5% | 18303/s | `{"phase":"prepare","scheme":"ed25519","validators":4}` |
| `pbft_verify_phase_signature_hybrid` | 327.92 us | 323.47 us | 353.44 us | 4.8% | 3049/s | `{"phase":"prepare","scheme":"hybrid-ed25519-mldsa44-v1","validators":4}` |
| `validator_set_hash_100` | 12.71 us | 13.33 us | 14.21 us | 12.5% | 78662/s | `{"validators":100}` |

## crypto

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `sha256_1kib` | 622.6 ns | 623.3 ns | 641.8 ns | 2.5% | 1606163/s | `{"algorithm":"sha256","payload_bytes":1024}` |
| `sha256_1mib` | 584.83 us | 581.64 us | 609.69 us | 2.7% | 1710/s | `{"payload_bytes":1048576}` |
| `sha256_bulk` | 1593.2 MiB/s | 1680.3 MiB/s | 1734.1 MiB/s | 11.7% | - | `{"payload_bytes":1048576}` |
| `ed25519_keygen` | 22.87 us | 23.58 us | 25.15 us | 9.3% | 43729/s | `{"scheme":"ed25519","key_bits":256,"seed_bytes":32}` |
| `ed25519_sign` | 24.30 us | 24.35 us | 25.96 us | 4.4% | 41159/s | `{"scheme":"ed25519","message_bytes":64}` |
| `ed25519_verify` | 45.70 us | 45.64 us | 47.68 us | 2.9% | 21879/s | `{"scheme":"ed25519","mode":"strict"}` |
| `ed25519_verify_reject` | 47.04 us | 47.08 us | 49.00 us | 3.2% | 21259/s | `{"scheme":"ed25519","expected":"reject"}` |
| `hybrid_keygen` | 299.13 us | 301.52 us | 320.64 us | 5.8% | 3343/s | `{"scheme":"hybrid-ed25519-mldsa44-v1","key_bits":512,"public_key_bytes":1344,"signature_bytes":2484}` |
| `hybrid_sign` | 1.07 ms | 1.08 ms | 1.24 ms | 11.2% | 931/s | `{"scheme":"hybrid-ed25519-mldsa44-v1","message_bytes":64}` |
| `hybrid_verify` | 167.10 us | 163.40 us | 184.86 us | 6.5% | 5984/s | `{"scheme":"hybrid-ed25519-mldsa44-v1"}` |
| `aes256gcm_seal_1kib` | 913.3 ns | 901.2 ns | 979.4 ns | 6.0% | 1094912/s | `{"algorithm":"aes-256-gcm","payload_bytes":1024}` |
| `aes256gcm_open_1kib` | 1.01 us | 1.00 us | 1.12 us | 5.4% | 987886/s | `{"algorithm":"aes-256-gcm","payload_bytes":1024}` |
| `aes256gcm_seal_bulk` | 867.8 MiB/s | 874.5 MiB/s | 956.4 MiB/s | 7.3% | - | `{"algorithm":"aes-256-gcm","payload_bytes":1048576}` |
| `aes256gcm_open_bulk` | 883.4 MiB/s | 882.1 MiB/s | 915.6 MiB/s | 3.1% | - | `{"algorithm":"aes-256-gcm","payload_bytes":1048576}` |
| `x25519_dh` | 69.46 us | 69.42 us | 74.07 us | 4.9% | 14396/s | `{"curve":"x25519","security_bits":128}` |
| `secp256k1_ecdh` | 75.44 us | 75.68 us | 79.19 us | 4.5% | 13256/s | `{"curve":"secp256k1","security_bits":128,"compressed_public_key_bytes":33}` |
| `pbkdf2_sha256_100k` | 11.84 ms | 11.55 ms | 12.43 ms | 3.9% | 84/s | `{"algorithm":"pbkdf2-hmac-sha256","iterations":100000}` |

## import

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `block_validate_1000_tx` | 6.89 ms | 7.24 ms | 7.63 ms | 15.4% | 145/s | `{"transactions":1000,"note":"legacy Publish records under the default (pre-activation) config: body and transition checks only"}` |
| `block_store_1000_tx` | 48.77 ms | 48.63 ms | 50.27 ms | 2.7% | 21/s | `{"transactions":1000,"note":"allocation probe: one insert_block call, counters reset after the block was built"}` |
| `alloc_bytes_per_tx` | 26161.78 B/tx | 26161.78 B/tx | 26161.78 B/tx | 0.0% | - | `{"allocations":78430,"bytes":26161780,"transactions":1000}` |
| `alloc_count_per_tx` | 78.43 allocs/tx | 78.43 allocs/tx | 78.43 allocs/tx | 0.0% | - | `{"allocations":78430,"transactions":1000}` |
| `insert_probe_ms` | 54.16 ms/op | 54.16 ms/op | 54.16 ms/op | 0.0% | - | `{"note":"single wall-time sample of the allocation probe insert, not a distribution"}` |
| `rss_peak_mib` | 88.52 MiB | 88.52 MiB | 88.52 MiB | 0.0% | - | `{"note":"process peak working set after the import suite"}` |
| `block_store_100_tx` | 4.73 ms | 4.75 ms | 5.07 ms | 5.5% | 212/s | `{"transactions":100,"note":"insert_block re-validates the block, does per-transaction index work, then writes with sync=true (fsync)"}` |
| `block_validate_1000_tx_authorized` | 50.23 ms | 47.58 ms | 56.56 ms | 12.8% | 20/s | `{"transactions":1000,"note":"PublishAuthorizedV1: Ed25519 verify + EVM personal-sign recovery + record binding; pre-activation skips only the authority certificate"}` |
| `evm_recover_k256` | 287.21 us | 289.20 us | 297.48 us | 3.4% | 3482/s |  |
| `evm_recover_libsecp256k1` | 77.93 us | 78.21 us | 80.82 us | 3.7% | 12832/s |  |
| `authorized_sig_verify_1000_serial` | 337.28 ms | 336.04 ms | 340.14 ms | 0.9% | 3/s |  |
| `authorized_sig_verify_1000_parallel` | 42.44 ms | 42.93 ms | 43.42 ms | 3.2% | 24/s | `{"transactions":1000,"workers":16,"note":"Ed25519 keyset verification plus EVM recovery, with and without OS threads; excludes binding and state checks"}` |

## key_strength

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `rng_min_entropy` | 7.9152 bits/byte | 7.9152 bits/byte | 7.9152 bits/byte | 0.0% | - | `{"sample_bytes":1048576,"estimator":"NIST SP 800-90B most-common-value"}` |
| `rng_shannon_entropy` | 7.9998 bits/byte | 7.9998 bits/byte | 7.9998 bits/byte | 0.0% | - | `{"sample_bytes":1048576,"estimator":"byte-frequency Shannon"}` |
| `rng_chi_square` | 269.0 | 269.0 | 269.0 | 0.0% | - | `{"degrees_of_freedom":255,"uniform_expectation":255.0}` |
| `kdf_cost_per_derivation` | 11.90 ms | 12.15 ms | 12.23 ms | 4.3% | 84/s | `{"algorithm":"pbkdf2-hmac-sha256","iterations":100000,"metric_alias":"pbkdf2_sha256_100k"}` |

## network

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `tcp_echo_rtt` | 43.93 us | 43.55 us | 46.76 us | 4.0% | 22763/s | `{"transport":"tcp-loopback","payload_bytes":64,"nodelay":true}` |
| `tcp_connect` | 238.53 us | 236.57 us | 256.15 us | 5.3% | 4192/s | `{"transport":"tcp-loopback","note":"connect + close"}` |
| `tcp_bulk_roundtrip` | 568.9 MiB/s | 590.7 MiB/s | 761.4 MiB/s | 36.2% | - | `{"transport":"tcp-loopback","payload_bytes":65536,"note":"MiB/s counts one direction; the wire carries 2x"}` |
| `tcp_echo_rtt_concurrent_1c` | 46.92 us | 40.40 us | 71.59 us | 56.6% | 21313/s | `{"transport":"tcp-loopback","concurrency":1,"requests":64,"aggregate_requests_per_sec":17263.703064307294,"note":"per-request RTT distribution; aggregate is derived from wall clock, not gated"}` |
| `tcp_echo_rtt_concurrent_8c` | 52.65 us | 43.70 us | 88.31 us | 91.2% | 18993/s | `{"transport":"tcp-loopback","concurrency":8,"requests":512,"aggregate_requests_per_sec":114561.89027118946,"note":"per-request RTT distribution; aggregate is derived from wall clock, not gated"}` |

## package

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `record_json_bytes_1` | 1396.00 bytes | 1396.00 bytes | 1396.00 bytes | 0.0% | - | `{"manifest_entries":1,"note":"serialized ChainRecord as the chain stores it"}` |
| `record_encode_1` | 2.18 us | 2.16 us | 2.24 us | 2.0% | 458716/s |  |
| `record_decode_1` | 10.64 us | 6.63 us | 23.84 us | 90.2% | 93958/s |  |
| `record_json_bytes_10` | 1784.00 bytes | 1784.00 bytes | 1784.00 bytes | 0.0% | - | `{"manifest_entries":10,"note":"serialized ChainRecord as the chain stores it"}` |
| `record_encode_10` | 3.15 us | 3.12 us | 3.89 us | 17.5% | 316957/s |  |
| `record_decode_10` | 9.08 us | 8.88 us | 10.23 us | 10.2% | 110169/s |  |
| `record_json_bytes_100` | 5925.00 bytes | 5925.00 bytes | 5925.00 bytes | 0.0% | - | `{"manifest_entries":100,"note":"serialized ChainRecord as the chain stores it"}` |
| `record_encode_100` | 8.80 us | 8.55 us | 9.32 us | 5.2% | 113662/s |  |
| `record_decode_100` | 43.28 us | 39.47 us | 55.19 us | 20.3% | 23103/s |  |
| `content_sha256_1kib` | 808.0 ns | 800.0 ns | 836.0 ns | 2.8% | 1237624/s | `{"payload_bytes":1024,"note":"payload is hashed, never published on chain"}` |
| `content_sha256_1mib` | 591.73 us | 600.90 us | 642.23 us | 7.4% | 1690/s | `{"payload_bytes":1048576,"note":"payload is hashed, never published on chain"}` |
| `content_sha256_10mib` | 5.78 ms | 5.75 ms | 5.99 ms | 2.8% | 173/s | `{"payload_bytes":10485760,"note":"payload is hashed, never published on chain"}` |
| `manifest_json_bytes_100` | 4713.00 bytes | 4713.00 bytes | 4713.00 bytes | 0.0% | - | `{"manifest_entries":100}` |
| `manifest_encode_hash_100` | 7.47 us | 6.15 us | 10.44 us | 32.2% | 133779/s |  |
| `publish_message_bytes` | 669.00 bytes | 669.00 bytes | 669.00 bytes | 0.0% | - | `{"note":"v2 authorization message the publisher signs"}` |
| `publish_message_build` | 1.61 us | 1.60 us | 1.65 us | 1.9% | 622975/s |  |
| `publish_sign_ed25519` | 33.06 us | 30.71 us | 42.51 us | 22.3% | 30247/s |  |
| `publish_verify_ed25519` | 44.48 us | 42.79 us | 51.13 us | 11.0% | 22484/s |  |
| `hybrid_public_key_bytes` | 1344.00 bytes | 1344.00 bytes | 1344.00 bytes | 0.0% | - | `{"scheme":"hybrid-ed25519-mldsa44-v1"}` |
| `hybrid_signature_bytes` | 2484.00 bytes | 2484.00 bytes | 2484.00 bytes | 0.0% | - | `{"note":"added to every authorization and vote under HybridOnly"}` |
| `publish_sign_hybrid` | 1.11 ms | 746.70 us | 1.97 ms | 62.1% | 901/s |  |
| `publish_verify_hybrid` | 177.53 us | 190.87 us | 204.23 us | 16.7% | 5633/s |  |
| `publish_record_encode` | 8.86 us | 8.52 us | 10.30 us | 12.0% | 112880/s |  |
| `publish_prepare_per_sec` | 24490.00 publishes/s | 24490.00 publishes/s | 24490.00 publishes/s | 0.0% | - | `{"note":"message build + Ed25519 sign + record encode, excluding payload hashing","components_ns":{"message_build":1598.0,"sign":30715.0,"record_encode":8520.0}}` |

## pipeline

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `block_pipeline_1000_tx` | 3.86 ms | 3.87 ms | 4.12 ms | 4.8% | 259/s | `{"transactions":1000,"validators":4,"scope":"block assembly + merkle root + block hash + full pbft round, in-process","excluded":["networking","disk persistence","mempool admission"]}` |
| `block_pipeline_tps` | 259111.66 tx/s | 259111.66 tx/s | 259111.66 tx/s | 0.0% | - | `{"transactions_per_block":1000,"validators":4,"derived_from":"block_pipeline_1000_tx","note":"throughput, not latency: 1000 / mean block time"}` |

## system

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `disk_write_8mib` | 534.9 MiB/s | 540.1 MiB/s | 550.6 MiB/s | 3.8% | - | `{"payload_bytes":8388608,"note":"write + fsync, page-cache affected"}` |
| `disk_read_8mib` | 4605.9 MiB/s | 4730.1 MiB/s | 5675.2 MiB/s | 20.6% | - | `{"payload_bytes":8388608,"note":"page-cache affected"}` |
| `available_parallelism` | 16.00 cores | 16.00 cores | 16.00 cores | 0.0% | - | `{"source":"std::thread::available_parallelism"}` |

## threshold

| Metric | mean | median | p95 | CV | throughput | params |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `shamir_split_3of5` | 7.94 us | 7.77 us | 8.90 us | 7.1% | 125948/s | `{"threshold":3,"total":5,"seed_bytes":32}` |
| `shamir_reconstruct_3of5` | 3.63 us | 3.64 us | 4.01 us | 7.6% | 275383/s | `{"threshold":3,"total":5}` |
| `threshold_encrypt_1kib` | 853.99 us | 837.76 us | 905.23 us | 4.1% | 1171/s | `{"threshold":3,"total":5,"payload_bytes":1024,"wrap":"secp256k1-ecies"}` |
| `threshold_share_unwrap` | 95.19 us | 94.88 us | 99.67 us | 3.1% | 10506/s | `{"wrap":"secp256k1-ecies"}` |
| `threshold_decrypt_1kib` | 6.42 us | 6.31 us | 6.87 us | 4.1% | 155792/s | `{"threshold":3,"shares_used":3,"payload_bytes":1024}` |

## Correctness checks

| Check | Result | Detail |
| --- | --- | --- |
| `system.disk_roundtrip_bytes_match` | PASS | read back 8388608 bytes and compared contents |
| `crypto.ed25519_rejects_modified_message` | PASS | verification of a modified message must fail |
| `crypto.hybrid_rejects_modified_message` | PASS | hybrid verification of a modified message must fail |
| `crypto.aes256gcm_rejects_tampered_ciphertext` | PASS | a modified ciphertext must fail authentication |
| `crypto.pbkdf2_meets_100ms_floor` | PASS | 100000 iterations in the quick profile (12 ms); floor enforced by --profile full |
| `key_strength.rng_min_entropy_above_7_9` | PASS | 7.9152 bits/byte over 1048576 bytes |
| `key_strength.rng_byte_distribution_uniform` | PASS | chi-square 269.0 (df 255, accepted 196..310) |
| `key_strength.kdf_rounds_meet_owasp_floor` | PASS | 100000 iterations in the quick profile; the 600,000 floor is enforced by --profile full |
| `threshold.shamir_roundtrip_matches` | PASS | reconstructing from 3 of 5 shares must return the original 32-byte seed |
| `threshold.shamir_below_threshold_rejected` | PASS | 2 of 5 shares must not reconstruct the seed |
| `threshold.threshold_roundtrip_matches` | PASS | 3-of-5 decrypt must return the original 1 KiB payload |
| `chain.block_hash_is_deterministic` | PASS | hashing the same block twice must give the same digest |
| `chain.merkle_proof_verifies` | PASS | a generated inclusion proof must verify against the computed root |
| `chain.merkle_proof_rejects_wrong_leaf` | PASS | a proof must not verify for a different leaf |
| `package.record_decode_roundtrip` | PASS | decoded record keeps its id and content hash |
| `package.publish_signature_verifies` | PASS | the authorization signature verifies against the publisher key |
| `package.hybrid_signature_verifies` | PASS | Ed25519 + ML-DSA-44 signature verifies under strict mode |
| `package.record_size_tracks_manifest` | PASS | record bytes: 1 entry 1396, 10 entries 1784, 100 entries 5925 |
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
| `offline_guess_rate_single_core` | 8.402e1 guesses/s | measured PBKDF2-HMAC-SHA256 (100000 iterations, 11.9 ms/derivation) on one core |
| `offline_guess_rate_farm` | 8.402e4 guesses/s | 1000x the measured single-core rate |
| `exhaust_8_char_lowercase` | 7.876e-2 years | 26^8 = 2.09e11 candidates at the modelled farm rate |
| `exhaust_12_char_alnum` | 1.22e9 years | 62^12 = 3.23e21 candidates at the modelled farm rate |
| `brute_force_128_bit_key` | 1.28e26 years | 2^128 candidates at the modelled farm rate |
