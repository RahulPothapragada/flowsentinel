# FlowSentinel Learning Curriculum

A self-study series designed to take you from "I built this and I'm not sure what every piece does" to "I can defend every choice in this codebase and explain how the underlying networking works from first principles."

Written assuming a full-stack web background (JS/Node/React) and no prior systems / network programming. Every C++ and networking concept is grounded in a web-dev analogy first, then explained on its own terms.

## How to use this

- Read sequentially. Each doc builds on the previous one.
- Each doc is ~20–30 minutes of focused reading.
- When a doc references `src/capture/packet_capture.cpp:42`, open the file and look at the actual code — that's the point.
- At the end of each doc there's a **"You should now be able to"** checklist. If you can't tick every box, re-read.
- Don't speed-run. The goal is to be able to *explain* every piece in your own words, not to finish.

## Curriculum

### Before we begin (read this first if you're new to C++ / Linux)
- [00 — A web dev's guide to reading this code](00_a_web_devs_guide_to_reading_this_code.md): just enough C++ and Linux to make 01–03 readable. JS analogies throughout.

### Foundations — networking from first principles
- [01 — Networks 101](01_networks_101.md): OSI vs TCP/IP, what a packet is, encapsulation, bandwidth vs latency
- [02 — Layer 2 & 3: Ethernet, IP, ICMP](02_layer_2_and_3.md): frames, MAC addresses, ARP, IPv4 header anatomy byte-by-byte, routing basics, ICMP
- [03 — TCP & UDP](03_tcp_and_udp.md): TCP state machine, 3-way handshake, flow & congestion control, retransmission; UDP statelessness; when to pick which
- [04 — SCTP](04_sctp.md): 4-way handshake, chunks, multi-homing/streaming, why telecom signalling uses SCTP
- [05 — Beyond the stack](05_beyond_the_stack.md): DNS internals, NAT, MTU & fragmentation, CRC & checksums, packet anomalies

### Attacks & defences
- [06 — DDoS attacks](06_ddos_attacks.md): taxonomy, mechanics, reflection & amplification
- [07 — Mitigation strategies](07_mitigation_strategies.md): rate limiting, blackholing, BGP RTBH, in-kernel drops, eBPF/XDP

### FlowSentinel deep dive
- [08 — Project overview](08_flowsentinel_overview.md): the problem, the architecture, what's built vs pending
- [09 — Capture & decode](09_capture_and_decode.md): libpcap kernel boundary, BPF, decoder bounds-checking pattern
- [10 — Detection](10_detection.md): sliding windows, per-source state, edge-triggered alerts
- [11 — Mitigation implementation](11_mitigation_implementation.md): nftables sets / timeouts / what we'll build

### Code architecture
- [12 — C++ for web devs](12_cpp_for_web_devs.md): every concept paired with the JS/TS equivalent
- [13 — Design decisions walkthrough](13_design_decisions.md): tour of DD-001 → DD-014 in plain language

### Forward looking
- [14 — Improvements roadmap](14_improvements_roadmap.md): Tier B/C/D backlog, deeply explained

## Why this exists

Your mentor at Jio was right to ask you to stop building and understand. A developer who can ship more lines per day but can't defend the design loses every interview to a developer who ships slower but can explain *why*. This curriculum is the bridge from the former to the latter.

When you finish, you should be able to walk into any networking / security / systems interview and answer:

- "Walk me through what happens when a packet arrives at this daemon."
- "Why did you use sliding windows instead of token buckets?"
- "What's the difference between TCP and SCTP, and why does telecom use SCTP?"
- "How would you handle 10 Gbps of traffic?"
- "What's the failure mode if logging falls behind capture?"
- "How would your system look different if it had to integrate with eBPF?"

That's the bar.
