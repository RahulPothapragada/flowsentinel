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
