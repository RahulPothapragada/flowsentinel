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
