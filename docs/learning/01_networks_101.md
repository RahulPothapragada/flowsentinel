# 01 — Networks 101

> Read time: ~25 minutes. Prerequisite: none.
>
> **Files to keep open alongside this doc:**
> - `src/decoder/protocol_decoder.cpp` — the unwrapping pipeline in code form
> - `include/flowsentinel/core/types.hpp` — `PacketInfo` (line 54) and the flat-across-L3-and-L4 view
> - `include/flowsentinel/utils/sliding_window.hpp` — the "count per time window" primitive used for flood detection

## What is a network, actually

Two computers exchanging bytes. That's it. Everything else — TCP, HTTP, DNS, the whole stack — is just convention layered on top of "I have some bytes; please give them to that other computer."

The interesting question is: *how* do those bytes get from your machine to the other machine when there's a router, two ISPs, a fibre cable across the Atlantic, and three more routers between them? That's what the rest of this curriculum is about.

## The web-dev analogy

You already know that an HTTP request goes through middleware:

```
Browser sends:
  GET /api/users HTTP/1.1
  Host: example.com
  Accept: application/json

  -> Express middleware:
       -> cors
       -> auth
       -> body-parser
       -> route handler
       -> response built
       -> auth response logging
       -> cors response headers
       -> response sent back through the stack
```

Each middleware adds its own wrapper around the inner content, hands it down, then removes its wrapper on the way back up.

**Networking is exactly this, but the middleware is in the kernel and the wrappers are byte-level headers.**

When your browser sends `GET /api/users HTTP/1.1`, that text is wrapped inside a TCP segment (which adds port numbers and a sequence number), which is wrapped inside an IP packet (which adds source/dest IP addresses), which is wrapped inside an Ethernet frame (which adds MAC addresses), which is sent as electrical pulses (or radio waves) on the wire.

The other side unwraps each layer in reverse order until what comes out is the original `GET /api/users HTTP/1.1` text. Same as your Express stack unwraps middleware on the way out.

## The OSI model and the TCP/IP model

People talk about networking in terms of *layers*. Two competing models exist:

**OSI 7-layer model** (academic, mostly used for terminology):

```
7. Application    <- HTTP, DNS, SMTP, your app code
6. Presentation   <- TLS encryption, encoding
5. Session        <- not really a thing in practice
4. Transport      <- TCP, UDP, SCTP
3. Network        <- IP, ICMP
2. Data Link      <- Ethernet, Wi-Fi (802.11)
1. Physical       <- electrical pulses, fibre, radio
```

**TCP/IP 4-layer model** (closer to how Linux is actually structured):

```
Application  <- HTTP, DNS, your daemon (this maps to OSI 5-7)
Transport    <- TCP, UDP, SCTP (OSI 4)
Internet     <- IP, ICMP (OSI 3)
Link         <- Ethernet, Wi-Fi (OSI 1-2)
```

You will hear both. The TCP/IP one is what Linux actually implements. The OSI one is what people use to label things — when someone says "layer 4 load balancer," they mean TCP/UDP-aware (Transport layer in OSI).

For the rest of this curriculum we'll use the TCP/IP model. When in doubt, "layer 4" = transport, "layer 3" = IP, "layer 2" = Ethernet.

## Encapsulation, with an actual byte-level picture

When your code makes an HTTP request, here's what gets built up before it goes out on the wire. This is the most important picture in networking — internalise it.

```
Your application produces:
+----------------------------------------------------------+
| HTTP request:  "GET /api/users HTTP/1.1\r\nHost: ...\r\n" |
+----------------------------------------------------------+

TCP wraps it (adds source/dest port + sequence number + flags):
+--------------------------+-----------------------+
| TCP header (20 bytes)    | HTTP request bytes    |
+--------------------------+-----------------------+
            ^ this is a "TCP segment"

IP wraps the segment (adds source/dest IP + protocol number):
+-------------------+--------------------------+----------------+
| IP header (20 B)  | TCP header (20 B)        | HTTP bytes     |
+-------------------+--------------------------+----------------+
            ^ this is an "IP packet"

Ethernet wraps the packet (adds source/dest MAC + ethertype):
+----------------+--------------+----------------+--------+----------+
| Eth (14 B)     | IP (20 B)    | TCP (20 B)     | HTTP   | FCS (4B) |
+----------------+--------------+----------------+--------+----------+
            ^ this is an "Ethernet frame"
```

That's what goes out on the wire. The other end reads it back from the bottom up — Ethernet driver strips the Ethernet header, the kernel's IP stack strips the IP header, the kernel's TCP stack strips the TCP header and reassembles segments into a stream, and finally your application reads the HTTP bytes.

**FlowSentinel decodes this exact stack.**

> **📁 Open `src/decoder/protocol_decoder.cpp:25-103`**
>
> The `decode()` function unwraps the picture above, top to bottom:
> - **Lines 27–35** — Ethernet: bounds-check 14 bytes, read the ethertype at offset 12, reject anything that isn't IPv4 (`0x0800`).
> - **Lines 37–43** — IPv4: advance the pointer 14 bytes past Ethernet, call `parse_ipv4()` which extracts source/dest IP and the protocol number.
> - **Lines 51–53** — Advance the pointer past the IP header to the transport layer.
> - **Lines 55–102** — Dispatch on `ip.protocol`: 1 → ICMP, 6 → TCP, 17 → UDP, 132 → SCTP. Each branch calls the corresponding `parse_*()` and fills `pi` with whatever that protocol exposes.
>
> Re-read those 80 lines now. The encapsulation picture above maps line-by-line to this code.

## The vocabulary that trips everyone up

People use the word "packet" loosely. Here's the strict version. It matters when you read RFCs.

| Word | What it is | At which layer |
|---|---|---|
| **Frame** | Ethernet's unit. MAC src + MAC dst + ethertype + payload + FCS checksum at the end. | Link (L2) |
| **Packet** | IP's unit. Source IP + dest IP + protocol number + payload. | Internet (L3) |
| **Segment** | TCP's unit. Ports + sequence number + flags + payload. | Transport (L4) |
| **Datagram** | UDP's unit. Same idea as a segment but for UDP. | Transport (L4) |
| **Message** | What an application thinks it's sending. | Application (L5+) |

In casual conversation people say "packet" to mean "unit of data going across the network at any layer." That's fine — but when reading specs or someone's bug report, "packet" technically means the L3 thing.

> **📁 Open `include/flowsentinel/core/types.hpp:54-64`**
>
> `PacketInfo` is our flat view across L3 and L4 — it carries both the IP-layer fields (`source_ip`, `dest_ip`, `length`) and the transport-layer fields (`source_port`, `dest_port`, `tcp_flags`, `sctp_has_init`). That's deliberate: flood detection cares about source IP (L3) *and* TCP SYN flag (L4) at the same time, so collapsing them into one struct lets detectors do their job without traversing multiple structs per packet.
>
> Notice the field ordering (lines 55–63) is largest-to-smallest. That's not aesthetic — it minimises struct padding so `sizeof(PacketInfo) <= 64 bytes` (the static_assert in `tests/test_types.cpp` enforces this). Sixty-four bytes is a single CPU cache line. Reading one PacketInfo costs one cache miss at most.

## Bandwidth, latency, throughput — distinguish these or get burned in interviews

**Bandwidth** is capacity. "This link is 1 Gbps" means up to 1 gigabit of bits *can* flow through per second. It's the size of the pipe.

**Latency** is one-way delay. "Mumbai → Singapore latency is ~70 ms" means a single bit takes 70 ms to traverse. It's how long the trip takes.

**Throughput** is what you actually get. "We measured 600 Mbps" means 600 megabits *did* flow through per second, regardless of capacity. It's the water actually coming out of the pipe.

A 1 Gbps link with 70 ms latency has a maximum throughput for a single TCP connection that's far below 1 Gbps because TCP requires ACKs and is bounded by `bandwidth × delay product`. This is why CDN edges exist — to put the server geographically close to the client and reduce latency.

For DDoS detection: the attacker is trying to use up either bandwidth (volumetric attack — fill the pipe with junk) or per-packet processing capacity (protocol attack — exhaust state-tracking tables with handshake-shaped junk). These are different mitigations.

## What a flood looks like from the wire's perspective

A SYN flood is just *a lot of Ethernet frames carrying IP packets carrying TCP segments that have the SYN flag set, all addressed to the victim*. There's nothing magical about it — the bytes look exactly like a legitimate TCP connection start. The only thing distinguishing attack from honest traffic is the *rate per source* and the fact that the attacker never completes the handshake.

That's exactly why our detection strategy works: count packets-per-source over a time window, and if a single source exceeds the threshold, decide it's an attack.

> **📁 Open `include/flowsentinel/utils/sliding_window.hpp` and `src/utils/sliding_window.cpp`**
>
> `SlidingWindow` is literally the data structure that implements "count packets-per-source over a time window." Read it as:
> - **`hpp:43-44`** — `record(now)` adds one event at time `now`. Used per packet.
> - **`hpp:49-50`** — `rate_per_second(now)` returns the current rate over the window. Detectors compare this to the threshold.
> - **`hpp:66-73`** — the storage is a fixed-size `std::array` of `uint32_t` bucket counters. No heap, no growth — bounded memory per source.
> - **`cpp:28-50`** — the `advance()` function ages out expired buckets when time has moved forward. This is the core of "sliding."
>
> The whole class is ~80 lines of code that ages buckets and sums counters. That's enough to detect every flood class in the project.

## Common confusions you'll see, with the truth

**"TCP is reliable, UDP is unreliable."**
True but unhelpful. The real difference: TCP maintains state (sequence numbers, retransmit buffers) per connection at both endpoints; UDP doesn't. The reliability comes from the state. The cost of the state is per-connection memory and CPU.

**"MAC addresses don't matter on the internet."**
Half right. MAC addresses only matter for the next-hop within a layer-2 broadcast domain (your local Ethernet segment or Wi-Fi network). Each router rewrites the source/dest MAC at each hop. The source/dest IP stays the same end-to-end. We strip Ethernet immediately in our decoder for exactly this reason — the MAC doesn't tell us anything useful about the attack.

**"ICMP is just ping."**
ICMP is the diagnostic and error-reporting protocol of IP. Ping (echo request / echo reply) is one ICMP message type. Others include "destination unreachable," "time exceeded" (which traceroute uses), and "redirect." ICMP floods can use any type — the volume is the attack, not the specific type.

**"IPv6 is just IPv4 with bigger addresses."**
Mostly false. The header is completely different. NAT is largely absent. Address auto-configuration is different. Fragmentation works differently. We deferred IPv6 in FlowSentinel (DD-009) because adding it later is a contained change but supporting both from day 1 would double our struct size.

## Trace exercise — follow a packet through the code

1. Open `tests/system/make_test_pcap.cpp:22-34`. This is a hand-written 42-byte Ethernet+IPv4+ICMP-echo packet. Identify *by eye*:
   - The dst MAC (bytes 0–5)
   - The src MAC (bytes 6–11)
   - The ethertype (bytes 12–13) — what value should it be for IPv4? Confirm.
   - The IPv4 version+IHL byte (byte 14)
   - The IP protocol number (byte 23) — what value should it be for ICMP? Confirm.
   - The source IP (bytes 26–29)
   - The dest IP (bytes 30–33)

2. Open `src/decoder/protocol_decoder.cpp:25-103`. Mentally run the `decode()` function with `data` pointing at the byte array from step 1 and `cap_len = 42`.
   - Line 28: `42 < 14` — false, continue.
   - Line 31: read bytes 12–13. What value?
   - Line 32: matches `0x0800`, so don't return.
   - Line 41: call `parse_ipv4(data + 14, 28, ...)`.

3. Open `include/flowsentinel/decoder/ip_header.hpp:26-48`. Run `parse_ipv4()` in your head against the IP bytes (positions 14–33 of the original buffer).
   - Line 31: `data[0]` = `0x45`. `version = 4`, `ihl = 5`.
   - Line 37: `header_length = 20`.
   - Line 44: `data[9]` = `0x01` = ICMP.
   - Lines 45–46: read the source and dest IPs as big-endian 32-bit values.

4. Back in `protocol_decoder.cpp`, line 56: `ip.protocol == kIpProtoIcmp` (1) → enter the ICMP branch. Line 58: call `parse_icmp(data + 14 + 20, 8, ...)`.

If you can do this trace without looking at the doc, you have internalised the encapsulation picture.

## You should now be able to

- Explain what the OSI 7-layer model is *for* (a shared vocabulary, not a literal implementation).
- Draw the encapsulation picture (Eth → IP → TCP/UDP → app data) from memory.
- Tell someone confidently the difference between a frame, a packet, a segment, and a datagram.
- Explain why "1 Gbps link" doesn't mean "1 Gbps of useful data per TCP connection."
- Point at our `decoder/protocol_decoder.cpp` and narrate it line-by-line as "stripping headers in order, bounds-checking each layer."
- Walk through the trace exercise above without looking at the answers.

Next: [02 — Layer 2 & 3: Ethernet, IP, ICMP](02_layer_2_and_3.md), where we go byte-by-byte through the actual headers our decoder parses.
