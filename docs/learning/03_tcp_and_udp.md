# 03 — TCP & UDP

> Read time: ~35 minutes. Prerequisite: [02 — Layer 2 & 3](02_layer_2_and_3.md).
>
> **Files to keep open alongside this doc:**
> - `include/flowsentinel/decoder/tcp_header.hpp` — `parse_tcp()` (lines 22–31)
> - `include/flowsentinel/decoder/udp_header.hpp` — `parse_udp()` (lines 17–25)
> - `include/flowsentinel/core/types.hpp` — `TcpFlag` namespace (lines 33–42) and the SYN-only example comment (line 32)
> - `tests/test_types.cpp` — the `TcpFlagsCombineAndTestAsBitmask` test for the masks
> - `include/flowsentinel/detection/icmp_flood.hpp` — the per-source SlidingWindow pattern that SYN flood will reuse

The transport layer. The first place where applications speak to each other — not just hosts. Where the famous SYN flood lives, why TCP is "reliable," why UDP exists at all.

## What "transport" actually adds

The IP layer gets a packet from one host to another. It doesn't know about applications. Two hosts could be running 50 different programs each, all needing to exchange data. The transport layer adds **port numbers** so the receiving kernel knows which application to deliver the data to.

Port numbers are 16 bits — 0 to 65535. They're assigned at both ends:
- **Source port**: which app on the sending side made this connection (usually random, "ephemeral").
- **Destination port**: which app on the receiving side should get this (well-known: 80 = HTTP, 443 = HTTPS, 53 = DNS, etc.).

A connection is identified by the 4-tuple `(src_ip, src_port, dst_ip, dst_port)`. That's how the kernel demultiplexes a flood of incoming packets back to the right socket. Express's `req.socket` is the JS-level handle on that tuple.

## TCP — the bureaucrat

TCP gives you a **reliable, in-order, connection-oriented byte stream**. It's like writing to a file that magically appears on the other end with no duplication, no reordering, and no loss. The cost: per-connection state on both ends, three round-trips to set up, and graceful tear-down.

### TCP header

```
+--------------+--------------+
| Src port (2) | Dst port (2) |       Bytes 0-3
+--------------+--------------+
| Sequence number (4)         |       Bytes 4-7
+-----------------------------+
| Acknowledgment number (4)   |       Bytes 8-11
+--------+--------+-----------+
| Off+R  | Flags  | Window (2)|       Bytes 12-15
+--------+--------+-----------+
| Checksum (2) | Urgent (2)   |       Bytes 16-19
+--------------+--------------+
| Options (variable)          |
+-----------------------------+
```

Fields you need to know:

- **Src/dst port** — already explained.
- **Sequence number** (4 bytes) — TCP numbers every byte. This is the offset of the first byte in this segment within the stream. Initialised randomly at handshake time (to defend against connection-hijacking attacks).
- **Acknowledgment number** (4 bytes) — "next byte I expect from you." Valid only when the ACK flag is set.
- **Data Offset** (4 bits) — TCP header length in 32-bit words, just like IHL in IP. Min 5 = 20 bytes.
- **Flags** (1 byte) — the famous SYN / ACK / FIN / RST bits. We extract this whole byte into `pi.tcp_flags` and let detectors test bits with `TcpFlag::kSyn` etc.
- **Window** (2 bytes) — flow control. "I can receive this many more bytes before you must wait for me to ACK."
- **Checksum / Urgent / Options** — we don't use these.

> **📁 Open `include/flowsentinel/decoder/tcp_header.hpp:22-31`**
>
> ```cpp
> inline bool parse_tcp(const std::uint8_t* data, std::size_t available,
>                       TcpHeaderView& out) noexcept {
>     if (available < kTcpMinHeaderLen) return false;   // 20 bytes
>     out.source_port = read_u16_be(data + 0);          // bytes 0-1
>     out.dest_port   = read_u16_be(data + 2);          // bytes 2-3
>     out.flags       = data[13];                       // byte 13 is the flags byte
>     return true;
> }
> ```
>
> Three field extractions, that's it. We don't track sequence numbers because flood detection doesn't need them — we count *packets per source*, not bytes per stream. The window field is for kernels doing connection management; we're not in that business.
>
> The flag byte (byte 13) is stored whole and tested by detectors using bitwise AND against the constants in `TcpFlag` namespace. Compare to `parse_ipv4()` which extracts 5 fields out of the 20-byte header — we read fewer of TCP's fields because most are irrelevant to "is this a SYN flood?"

### The 8 TCP flags

```
+-----+-----+-----+-----+-----+-----+-----+-----+
| CWR | ECE | URG | ACK | PSH | RST | SYN | FIN |
+-----+-----+-----+-----+-----+-----+-----+-----+
 0x80  0x40  0x20  0x10  0x08  0x04  0x02  0x01
```

The three you actually care about for FlowSentinel:

- **SYN** — "I want to open a connection." First packet of the 3-way handshake.
- **ACK** — "I acknowledge data up to byte N." Set on every packet after the first.
- **FIN** — "I'm done sending; close the connection." Initiates graceful tear-down.
- **RST** — "Reset. Drop the connection immediately." Abnormal close.

Combinations carry meaning:
- **SYN-only** = new connection request. **This is what SYN flood detection watches for.**
- **SYN+ACK** = "I got your SYN, and I'm accepting." Second step of the handshake.
- **ACK** (no SYN, no FIN) = normal data segment.
- **FIN+ACK** = graceful close.

> **📁 Open `include/flowsentinel/core/types.hpp:33-42`**
>
> The `TcpFlag` namespace defines each flag as a `constexpr uint8_t` with the IANA-assigned bit value. Tests use these constants — never the raw hex.
>
> Our test pattern for SYN-flood detection (taken from the comment on line 32):
>
> ```cpp
> if ((pi.tcp_flags & (TcpFlag::kSyn | TcpFlag::kAck)) == TcpFlag::kSyn) {
>     // it's a SYN with no ACK — handshake initiator
> }
> ```
>
> Read this carefully:
> - `(TcpFlag::kSyn | TcpFlag::kAck)` builds a mask covering just those two bits.
> - `pi.tcp_flags & mask` zeroes out all the other flag bits.
> - Comparing to `TcpFlag::kSyn` confirms SYN is set AND ACK is not.
>
> A simpler check like `(pi.tcp_flags & TcpFlag::kSyn) != 0` would also catch SYN-ACK packets (the server's response to a real connection), which would create false positives in SYN-flood detection. The mask-and-compare pattern excludes them.
>
> **📁 Open `tests/test_types.cpp:58-68`** — the `TcpFlagsCombineAndTestAsBitmask` test runs this exact logic against synthetic flag bytes and asserts on the result. You'll write very similar code in the SYN flood detector when we build it.

### The 3-way handshake

```
Client                                Server
   |                                     |
   |--- SYN, seq=X --------------------->|       Step 1: "Let's talk. My start seq is X."
   |                                     |
   |<-- SYN, ACK, seq=Y, ack=X+1 --------|       Step 2: "OK. My start seq is Y. I expect X+1 next."
   |                                     |
   |--- ACK, seq=X+1, ack=Y+1 ---------->|       Step 3: "Got it. I expect Y+1 next."
   |                                     |
   |                                ESTABLISHED
```

After step 3, the connection is in **ESTABLISHED** state. Both ends now know each other's sequence numbers and can exchange data in either direction.

This handshake costs **one round trip** (RTT). If RTT is 100 ms, you can't do anything useful until 100 ms after the SYN. This is why "TCP fast open" was invented (lets you send data in the SYN itself) and why HTTP/3 moved to QUIC over UDP (avoids TCP's handshake entirely).

### Why SYN flood is so effective — the actual mechanism

This is the most important paragraph in this doc. Internalise it.

When the server receives a SYN, it has to:
1. **Allocate state** — a kernel struct in the "SYN backlog queue" containing the source IP, the seq numbers, timers, etc. Memory.
2. **Send a SYN-ACK** — uses CPU and bandwidth.
3. **Wait for the final ACK** — usually a few seconds before giving up.

A SYN flood sends thousands or millions of SYN packets per second, often with **spoofed source IPs**, never sending the final ACK. Each one consumes a slot in the backlog queue. When the queue is full, the server can't accept *legitimate* connections. Service down.

The classic mitigation is **SYN cookies** (the server encodes the connection state into the sequence number it returns, so it can recreate the state on receipt of the final ACK without keeping a slot in the meantime). Linux enables them automatically under load. But cookies still consume CPU.

A volumetric component remains: even if cookies prevent the backlog from filling, the sheer bandwidth of incoming SYN packets can saturate the link. That's what we detect: rate-per-source crosses threshold → alert → tell nftables to block that source. Note: source-based blocking only works if the source IP is real, not spoofed. Modern SYN floods often *don't* spoof because reflection/amplification attacks (which require real source addresses to receive replies — but the attacker isn't the source there) and BCP38 ingress filtering have made spoofing harder.

> **📁 Open `include/flowsentinel/detection/icmp_flood.hpp` and `src/detection/icmp_flood.cpp`**
>
> The SYN-flood detector (when we build it) will look almost identical. Read these files now and note the pattern that will repeat:
> - `hpp:35-37` — constructor stores `threshold_pps`, `window`, `max_tracked_sources` from config.
> - `hpp:60-66` — per-source state is a `SourceState` containing a SlidingWindow + an `is_alerting` bool (for edge-triggered alerts).
> - `hpp:72` — map from source IP to that state, with a hard cap.
> - `cpp:14-17` — match the protocol on entry (`if (pi.protocol != kIcmp) return nullopt`); SYN flood will match TCP + check the SYN-only flag mask.
> - `cpp:33-37` — record the event into the per-source window and read the rate.
> - `cpp:39-61` — edge-triggered alert: emit once on upward crossing, suppress while sustained, re-arm when the rate drops below threshold.
>
> When we build SYN flood (next session after the learning curriculum), the only differences will be the protocol match (`pi.protocol == kTcp && (pi.tcp_flags & (TcpFlag::kSyn|TcpFlag::kAck)) == TcpFlag::kSyn`) and a different config field. Everything else is the same. That's the value of getting one detector right — the rest mostly write themselves.

### TCP state machine (in 30 seconds)

The connection passes through states. The famous ones:

```
CLOSED -> LISTEN (server starts accepting)
LISTEN -> SYN_RCVD -> ESTABLISHED   (server side of handshake)
CLOSED -> SYN_SENT -> ESTABLISHED   (client side of handshake)
ESTABLISHED -> FIN_WAIT_1 -> FIN_WAIT_2 -> TIME_WAIT -> CLOSED  (graceful close, client side)
ESTABLISHED -> CLOSE_WAIT -> LAST_ACK -> CLOSED                  (graceful close, server side)
```

You don't need to memorise all the states for FlowSentinel. You do need to know **TIME_WAIT** exists and lasts ~60s after a connection closes (to absorb stragglers in the network) — which is why servers under load can run out of ephemeral ports. This is a tangent for FlowSentinel but a frequent senior-interview question.

### Flow control and congestion control (one paragraph each)

**Flow control** (window field): the receiver tells the sender "you may send up to N more bytes before I ACK." This is per-connection; the receiver advertises its window in every ACK. Prevents a fast sender from overwhelming a slow receiver.

**Congestion control** (algorithmic, no field for it directly): the *sender* throttles itself based on observed packet loss. The classic algorithm is "slow start + AIMD" — start with a tiny window, double it every RTT until loss is detected, then halve it. Real Linux uses CUBIC by default. This is what makes TCP "fair" — if you and I share a bottleneck link, our connections converge to roughly equal shares.

You don't implement either in FlowSentinel; the kernel handles them. But: a SYN flood doesn't trigger congestion control because the attacker doesn't care about ACKs. That's why it can keep sending.

## UDP — the minimalist

UDP is **datagram-oriented, unreliable, connectionless**. You send a packet; it might arrive, might not, might arrive in a different order than you sent it. There's no state on either end — just packets in, packets out.

### UDP header

```
+--------------+--------------+
| Src port (2) | Dst port (2) |    Bytes 0-3
+--------------+--------------+
| Length (2)   | Checksum (2) |    Bytes 4-7
+--------------+--------------+
```

That's the whole thing. 8 bytes. Compare to TCP's 20+ bytes.

> **📁 Open `include/flowsentinel/decoder/udp_header.hpp:17-25`**
>
> ```cpp
> inline bool parse_udp(const std::uint8_t* data, std::size_t available,
>                       UdpHeaderView& out) noexcept {
>     if (available < kUdpHeaderLen) return false;     // 8 bytes
>     out.source_port = read_u16_be(data + 0);
>     out.dest_port   = read_u16_be(data + 2);
>     return true;
> }
> ```
>
> Three lines. Compare to TCP's three. The simplicity of UDP shows in the parser size.
>
> Note we don't read the length field (bytes 4–5) or checksum (bytes 6–7). The IP `total_length` already tells us the wire size; the UDP length is redundant. The checksum we trust the network card to have validated.

### When UDP is the right choice

- **DNS**. A query is one packet, a reply is one packet. TCP's handshake would be wasteful.
- **Video / audio streaming**. Losing a frame is better than waiting for retransmit.
- **Game traffic**. Player position updates — old data is useless, lost packets just mean the next one wins.
- **Custom protocols on top**. QUIC (HTTP/3) is built on UDP and re-implements TCP-like reliability at the application layer.

### UDP flood mechanics

Two flavours:
1. **Random destination port** — attacker spams packets at random ports. Each one causes the server kernel to check "is anything listening on this port?", find nothing, and send back an ICMP "port unreachable." That ICMP itself is bandwidth out + CPU. And no "connection state" defence helps because there is no connection.
2. **Reflection / amplification** — attacker sends small UDP queries to many public services (DNS resolvers, NTP servers, memcached) with the victim's IP as the spoofed source. The services send much larger replies *to the victim*. Amplification ratios of 50–100× are common. **This is the dominant DDoS vector in 2025** because the attacker uses ~Gbps of upload to generate Tbps at the victim. Solving it requires those resolvers/servers to refuse to reply to spoofed queries — which is an ecosystem-level fix, not something one company can do alone.

Our UDP flood detector (when we build it) will mostly catch the volumetric component — rate per source per destination port. Reflection attacks look like *one* source (the open resolver) sending high traffic to *the victim*. The "source" rate from the reflector's perspective is bounded; the volume comes from the union of many reflectors. Solving reflection well requires inspecting query patterns (DNS responses to addresses that didn't query), which is the DNS amplification detector in our Tier B backlog.

### When to use UDP vs TCP — the senior-engineer answer

Use TCP when:
- The data is a *stream* and order matters.
- You need reliability and can afford retransmission delays.
- Setup cost (1-RTT handshake) is amortised over many bytes.

Use UDP when:
- The unit is a *message*, and losing one is OK.
- You can't afford the handshake (DNS query, NTP).
- You're building your own reliability on top (QUIC, game netcode).

For HTTP: HTTP/1.1 and HTTP/2 use TCP. HTTP/3 uses QUIC over UDP. The push to UDP is exactly the SYN handshake cost.

## Port numbers — the conventions

| Range | What it's used for |
|---|---|
| 0–1023 | "Well-known ports." Reserved for system services. Need root to bind on Linux. Examples: 22 SSH, 25 SMTP, 53 DNS, 80 HTTP, 443 HTTPS. |
| 1024–49151 | "Registered ports." IANA-assigned to specific services (e.g. PostgreSQL on 5432). |
| 49152–65535 | "Dynamic / ephemeral ports." Used by clients as source ports for outbound connections. Linux's default range is `32768–60999` (see `/proc/sys/net/ipv4/ip_local_port_range`). |

When your browser opens a connection to `example.com:443`, the client end picks a random ephemeral port like `54321`. The 4-tuple is then `(your_ip, 54321, example_ip, 443)`. The next connection from your browser uses a *different* ephemeral port so the kernel can distinguish responses.

A server under SYN flood pressure can run out of free ephemeral ports if it's also making outbound connections (e.g., to a database). This is one of those "cascading failure" things real production systems trip on.

## Common confusions

**"TCP is faster than UDP."** False. UDP has no handshake, no congestion control, no retransmit. Per-byte, UDP is faster. TCP is *better for streams* because it handles loss for you; UDP is *better for messages* because there's no overhead. Speed isn't the right dimension.

**"A connection is identified by source + dest IP."** False. The 4-tuple `(src_ip, src_port, dst_ip, dst_port)` identifies the connection. That's why you can have many simultaneous browser connections to the same server: each has a different src_port.

**"SYN floods don't work against modern Linux."** Partially true. SYN cookies prevent backlog exhaustion. But the volumetric component (link saturation) and the CPU cost of cookie generation still hurt. And TCP RST flood (sending RSTs against random connections to break them) is a related variant.

## Trace exercise — build a SYN-flood detector in your head

You won't write the code yet (that's a later task), but you should be able to *describe* it.

1. Open `include/flowsentinel/detection/icmp_flood.hpp:31-78` and `src/detection/icmp_flood.cpp` side-by-side. Read them top-to-bottom.

2. Now imagine a new file `include/flowsentinel/detection/syn_flood.hpp`. What changes?
   - Class name: `SynFloodDetector`.
   - `name()` returns `"syn_flood"` instead of `"icmp_flood"`.
   - Everything else stays identical.

3. Imagine `src/detection/syn_flood.cpp`. What changes from `icmp_flood.cpp`?
   - Line 15: instead of `pi.protocol != kIcmp`, you want both `pi.protocol != kTcp` AND `(pi.tcp_flags & (TcpFlag::kSyn|TcpFlag::kAck)) != TcpFlag::kSyn`. Either condition true → return nullopt.
   - The Alert's `detector_protocol` becomes `Protocol::kTcp` instead of `kIcmp`.
   - Everything else stays identical — same SlidingWindow, same edge-triggered logic, same bounded source map.

4. The fact that you can describe this without writing a single line is the point. **Every detector in the project will follow the same shape.** The interesting work was getting the first one right; the rest are a copy-and-substitute job. That's good engineering.

## You should now be able to

- Draw the TCP and UDP headers from memory.
- Explain the 3-way handshake to a non-engineer.
- Explain *exactly* why a SYN flood breaks a server, in mechanistic terms (allocation + queue + cookies).
- Tell someone the difference between flow control and congestion control.
- Defend our choice to use `pi.tcp_flags` as a byte and test with `TcpFlag::kSyn` masks, instead of, say, parsing individual booleans. (Bonus: cite `test_types.cpp:58-68` as the test that locks it in.)
- Walk through `tcp_header.hpp` and `udp_header.hpp` and narrate what every line does and why.
- Explain why HTTP/3 went to UDP, in terms of TCP's handshake cost.
- Describe the structure of the SYN flood detector you'd write, citing `icmp_flood.hpp` and `icmp_flood.cpp` as the template.

Next: [04 — SCTP](04_sctp.md), the protocol everyone outside telecom forgets exists — and the one your mentor specifically put on the requirement list.
