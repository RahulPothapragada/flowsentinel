# 8-Week Plan

Source of truth: mentor's `Internship_Project_Guide_Network_Threat_Detection.docx`.

Timeline: **2026-06-02 → ~2026-07-28**.

| Week | Dates | Milestone |
|---|---|---|
| 1 | 2026-06-02 → 2026-06-08 | Study networking, ICMP/TCP/UDP/SCTP, nftables, libpcap, architecture. Set up build environment. |
| 2 | 2026-06-09 → 2026-06-15 | JSON config loader + logging framework. |
| 3 | 2026-06-16 → 2026-06-22 | libpcap capture engine + protocol parsing validation. |
| 4 | 2026-06-23 → 2026-06-29 | ICMP, TCP SYN, UDP, SCTP INIT flood detection modules. |
| 5 | 2026-06-30 → 2026-07-06 | nftables integration + blacklist/whitelist + auto-expiry. |
| 6 | 2026-07-07 → 2026-07-13 | Packet anomaly detection (drops, errors, traffic spikes, conn failures). |
| 7 | 2026-07-14 → 2026-07-20 | Syslog + JSON event framework + begin testing. |
| 8 | 2026-07-21 → 2026-07-28 | Performance testing, bug fixes, documentation, final report, demo. |

## Hard Requirements (from mentor)

1. C++11 or later — using C++17.
2. RAII + smart pointers; no raw `new`/`delete`, no leaked pcap handles.
3. Modular separation of concerns.
4. No hardcoded thresholds — every tunable lives in JSON config.
5. Detailed logging from day one.
6. Unit tests wherever feasible — `tests/` populated by Week 7.
7. Safe packet parsing — bounds-check packet length before reading any header.
8. Document all public interfaces and major design decisions.

## Deliverables (6 artifacts)

1. Source code repository
2. Design document → `docs/architecture.md`, `docs/design_decisions.md`
3. Configuration guide → `docs/configuration_guide.md`
4. Test report → produced in Week 8
5. User guide → produced in Week 8
6. Final presentation / demo
