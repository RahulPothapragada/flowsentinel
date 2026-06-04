# Testing Guide

There are four tiers of test for this daemon. Each answers a different question. Always be conscious of which tier you are writing in.

| Tier | Question it answers | Speed | Lives in | Runs in |
|---|---|---|---|---|
| 1. Unit | Does this one module behave correctly in isolation? | <1 ms each | `tests/test_<module>.cpp` | local + CI on every push |
| 2. Integration | Do these N modules work correctly together? | 10s of ms | `tests/test_<scenario>.cpp` (typically the capture or engine tests) | local + CI on every push |
| 3. System / acceptance | Does the actual `flowsentinel` binary do the right thing end-to-end? | seconds | `tests/system/*.sh` | local + CI on every push |
| 4. Performance / scale / soak | Does it sustain Mpps without leaks, drops, or false positives? | minutes to days | external lab harness, traffic generators | not in our CI — Jio's lab gear or a dedicated long-running runner |

## Tier 1 — Unit tests

Pure GoogleTest. One file per source module, named `tests/test_<module>.cpp`. Each test exercises one public function or one logical behaviour and runs in well under a millisecond.

What goes here:
- All cold-path logic (config parsing, logger init, alert formatting).
- All hot-path data structures whose semantics are independent of I/O (sliding window, decoder helpers, threshold checks).
- All sentinel / boundary behaviour (empty input, max input, malformed input).

What does **not** go here:
- Anything that requires a real network interface, the disk in a specific state, or another running process.

Add a new test:

1. Create `tests/test_<module>.cpp`.
2. Register in `tests/CMakeLists.txt`:
   ```cmake
   add_executable(test_<module> test_<module>.cpp)
   target_link_libraries(test_<module> PRIVATE flowsentinel_core GTest::gtest_main)
   gtest_discover_tests(test_<module>)
   ```
3. Build and run:
   ```bash
   cmake --build build
   ctest --test-dir build -R '<module>' --output-on-failure
   ```

Debug builds enable AddressSanitizer + UndefinedBehaviorSanitizer automatically. Memory bugs and UB fail the test loudly.

## Tier 2 — Integration tests

Still GoogleTest, but exercises more than one module. Typically used when one module's interface is consumed by another with non-trivial wiring.

Today's examples:
- `OfflineCapture.*` in `tests/test_packet_capture.cpp` — exercises `PacketCapture` + `PacketHandler` together via a real pcap savefile generated in-test.

Conventions:
- Use offline-mode and in-memory inputs. Never depend on the live network or persistent system state.
- File outputs go to `std::filesystem::temp_directory_path()`; clean up in TearDown.

## Tier 3 — System / acceptance tests

Shell script that runs the actual `flowsentinel` binary and asserts on its observable behaviour (log output, exit code, files produced). This is the "did the daemon do the right thing" check, and it is the same shape as the mentor-demo test.

The pattern is fixed:

```
1. Synthesise input (a pcap file, a config, signals to send).
2. Run flowsentinel against that input with deterministic flags.
3. Assert on the log / exit code / produced files.
4. Clean up.
```

The `--pcap-file <path>` flag in main.cpp is what makes tier-3 tests possible without root: the same daemon runs, but it reads packets from a savefile instead of a live interface, so the test needs no `CAP_NET_RAW`.

Today's example: `tests/system/smoke.sh`.

```bash
# Run by ctest:
ctest --test-dir build -R SystemSmoke --output-on-failure

# Run manually (shows full output):
bash tests/system/smoke.sh ./build/flowsentinel ./build/tests/make_test_pcap
```

`smoke.sh` does exactly this:
1. Calls `make_test_pcap` to write a 250-packet ICMP-echo pcap to a temp file.
2. Writes a minimal config (detection off; logging to a temp file).
3. Runs `flowsentinel --config <tmp_config> --pcap-file <tmp_pcap>`. The daemon exits when the pcap is exhausted.
4. `grep`s the log for `captured 250 packets` and `flowsentinel shutting down`.

This is the test shape you will reuse for every new detection scenario. To add a "SYN-flood is detected" tier-3 test once the detectors land:
- Update `make_test_pcap` (or add a sibling helper) to emit a SYN-only burst at a rate above the configured threshold.
- Write `tests/system/syn_flood.sh` that runs the daemon with `syn_flood.enabled=true` and a known threshold.
- Grep the log for `SYN_FLOOD` and a dry-run "would block <src>" line.
- Register in `tests/CMakeLists.txt` via `add_test()`.

## Tier 4 — Performance / scale / soak

Not in our CI. These are run in a real test lab and include:

- **Throughput**: drive `tcpreplay` or a hardware generator at line rate; measure CPU, memory, and packet-loss rate at increasing pps.
- **Latency**: measure detection-to-alert latency under sustained load.
- **Soak**: run the daemon for 24–72 hours under steady traffic; verify no memory growth, no file-descriptor leak, no log drops outside expected bands.
- **False-positive rate**: replay a captured production trace through the daemon and count alerts. Anything above the negotiated FP budget is a regression.

For our internship deliverable, tier 4 is **demonstrated, not automated** — running `scripts/simulate_attack.sh` against the daemon in a Linux VM and showing the alert + block in real time is the mentor-demo equivalent.

## What to demo to the mentor (Week 8)

The demo is just the tier-3 pattern, performed live:

1. Start the daemon on a Linux VM with `sudo ./flowsentinel --config <demo_config>`.
2. From a second shell, run `scripts/simulate_attack.sh syn 127.0.0.1` to drive a synthetic flood.
3. Show the daemon's log printing the detection.
4. Show `sudo nft list set inet flowsentinel blacklist_v4` to confirm the source IP is in the set.
5. Wait `block_duration_seconds`; show the set element auto-expiring.

This is the closed loop the mentor's success criteria asks for. Everything between today and Week 8 is building the modules and the test data that make this demo pass.

## Sanitizers and static analysis

Debug builds enable:
- `-fsanitize=address` — buffer overruns, use-after-free, leaks.
- `-fsanitize=undefined` — signed overflow, null deref, alignment violations.

Release-like builds (CI will add these once we have soak tests):
- `-fsanitize=thread` for the threaded path that's planned in DD-008.

`clang-tidy` runs in CI (format-check job extends to lint when we wire it in); see `.clang-tidy` for the enabled checks.

## Test data

- `tests/system/make_test_pcap.cpp` — minimal in-tree pcap synthesiser. No binary fixtures committed to git. If you need a different packet shape for a new tier-3 test, either extend this helper (preferred) or add a sibling helper next to it.

## Continuous Integration

GitHub Actions on ubuntu-24.04 runs `ctest` on every push and pull request to `main`. Every tier-1, tier-2, and tier-3 test is part of `ctest`, so CI is the live source of truth for "does the daemon work."

Workflow: `.github/workflows/ci.yml`.
