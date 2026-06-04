# Testing Guide

## Test Levels

| Level | Tool | Where |
|---|---|---|
| Unit | GoogleTest | `tests/test_*.cpp` |
| Integration | GoogleTest + real interface in container | `tests/test_*.cpp` (tagged) |
| Simulated attack | hping3 / scapy scripts | `scripts/simulate_attack.sh` |

## Running Tests Locally

```bash
docker compose up -d
docker compose exec dev bash

# Inside the container:
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
```

Debug builds enable AddressSanitizer + UndefinedBehaviorSanitizer automatically. A test that triggers a memory error or UB will fail loudly, not silently.

## Running a Single Test

```bash
./build/tests/test_<name> --gtest_filter='SuiteName.TestName'
```

## Adding a New Test File

1. Create `tests/test_<module>.cpp`.
2. Add to `tests/CMakeLists.txt`:

   ```cmake
   add_executable(test_<module> test_<module>.cpp)
   target_link_libraries(test_<module> PRIVATE GTest::gtest_main <module_lib>)
   gtest_discover_tests(test_<module>)
   ```
3. Build and run.

## Continuous Integration

GitHub Actions runs the same `cmake → build → ctest` sequence on every push and pull request against `main`. It also runs `clang-format --dry-run --Werror` over `src/`, `include/`, and `tests/` — formatting failures block merge.

CI configuration: `.github/workflows/ci.yml`.

## Simulated Attack Testing

The mentor's success criteria (#4) requires demonstrating detection under controlled flood traffic. `scripts/simulate_attack.sh` is the harness for this. **Run only inside an isolated container or VM** — never against a production interface.

Examples (template, not yet wired):

```bash
# ICMP flood
sudo hping3 --icmp --flood -c 10000 <target_ip>

# TCP SYN flood
sudo hping3 -S --flood -p 80 -c 10000 <target_ip>

# UDP flood
sudo hping3 --udp --flood -p 53 -c 10000 <target_ip>
```

## Coverage Goals

| Phase | Coverage target |
|---|---|
| Capture / Decode | Every protocol path has a parser test with at least one malformed-input case. |
| Detection | Each detector has: rate-below-threshold (no alert), rate-above-threshold (alert), rate-spike-then-quiet (alert then reset). |
| Mitigation | nftables controller test verifies add → list → expire → list. |
| Alerts | JSON output has a schema test (every required field present, types correct). |
