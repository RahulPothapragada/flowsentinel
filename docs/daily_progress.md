# Daily Progress Log

Newest entry first. One short entry per working day. Format:

```
## YYYY-MM-DD — Day N (Week W)
- What I did
- What I learned
- What's blocked / open question
- Next step tomorrow
```

---

## 2026-06-04 — Day 3 (Week 1, evening)
- Learned this is a Jio-bound project — will be integrated into their production codebase at national/telecom scale. Adjusted production-grade rules accordingly (no allocs in hot path, no exceptions in capture/detect, bounded state with eviction, backpressure-never-block, dry-run mitigation mode).
- Implemented `core/logger`: spdlog async mode, 8192-entry bounded queue, `overrun_oldest` overflow policy (drops oldest log lines under pressure rather than stalling the capture loop). Sinks: stdout + rotating file + syslog.
- Extended `LoggingConfig` with `max_file_size_mb` and `max_files` so ops can tune rotation without code changes.
- Rewired `main.cpp` to require `--config <path>`, load config, init logger, and call `shutdown_logger()` on clean exit so the async queue drains.
- 4 new GoogleTest cases (12 total now): file logging end-to-end, reinit-after-shutdown, log-level filtering, unwritable-file-throws. All passing.
- End-to-end smoke: ran `./flowsentinel --config config/flowsentinel.json.example` — config loads, logs appear in both stdout and rotating file with identical structured format, SIGTERM drains async queue cleanly.
- ADR DD-007 added (async + overrun-oldest reasoning).
- **Next**: `capture/packet_capture` (libpcap loop with bounded buffer between capture and decode), or `core/types` first to lock down `PacketInfo` shape — decide at start of next session.

## 2026-06-04 — Day 3 (Week 1, afternoon)
- Implemented `core/config_manager`: typed `Config` struct hierarchy mirroring `flowsentinel.json.example`; `load_config(path)` free function throwing `ConfigError` on parse/structure/range failures.
- Validation: rejects unknown top-level keys, unknown per-section keys, missing required `capture.interface`, invalid `logging.level`, negative thresholds (only when the relevant detector is enabled).
- Refactored `CMakeLists.txt` to introduce `flowsentinel_core` static library so main exe and tests link against the same artifact.
- 7 new GoogleTest cases (8 total now): valid load, missing required key, bad type, unknown top-level key, negative threshold, missing file, malformed JSON. All passing.
- ADR DD-006 added (free function over class).
- **Next**: `core/logger` — spdlog wrapper that consumes `LoggingConfig` and configures sinks (stdout + file + syslog) once at startup.

## 2026-06-04 — Day 3 (Week 1)
- Set up Docker-based Ubuntu 24.04 dev environment (libpcap, nftables, spdlog, nlohmann_json, gtest, clang tooling).
- Wrote production `CMakeLists.txt` (C++17, strict warnings as errors, ASan/UBSan in Debug).
- Minimal `flowsentinel` daemon with spdlog logging and clean SIGTERM shutdown.
- First GoogleTest smoke test passing under `ctest`.
- Scaffolded README, LICENSE (MIT), `docs/`, `config/flowsentinel.json.example`, `scripts/simulate_attack.sh`.
- Added GitHub Actions CI: build + ctest + clang-format check on every push.
- **Next**: start Week 2 work — `core/config_manager` (JSON config loader) and `core/logger` wrapper around spdlog.

## 2026-06-02 — Day 1 (Week 1)
- Reviewed mentor's project guide.
- Created empty repository skeleton (directories + empty header/source stubs for every planned module).
- **Next**: paste README, scaffold docs, start build environment.
