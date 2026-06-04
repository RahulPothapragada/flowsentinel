# 02 — Layer 2 & 3: Ethernet, IP, ICMP

> Read time: ~30 minutes. Prerequisite: [01 — Networks 101](01_networks_101.md).

This is the byte-level layer. Open `src/decoder/protocol_decoder.cpp` and the header files in `include/flowsentinel/decoder/` next to this doc. We'll go through what every field means and why our code reads the bytes the way it does.

## Ethernet (Layer 2)

Ethernet is the protocol that gets a frame across **one network segment** — your local Wi-Fi, the cable from your laptop to the router, the link between two routers in a data centre. Every hop is a separate Ethernet frame.

An Ethernet frame looks like this (the version we care about — IEEE 802.3 with no VLAN tag):

```
+-----------------+-----------------+----------+--------------+--------+
| Dest MAC (6 B)  | Src MAC (6 B)   | Type (2) | Payload      | FCS (4)|
+-----------------+-----------------+----------+--------------+--------+
        0-5             6-11          12-13      14-...         last 4
```

- **MAC address** is 48 bits, written as six pairs of hex digits: `00:1a:2b:3c:4d:5e`. It's burned into every network interface card by the manufacturer. Web analogy: it's like your laptop's serial number, but for network purposes.
- **Ethertype** tells the receiver what protocol is in the payload. The values you'll see:
  - `0x0800` — IPv4 (what we care about)
  - `0x86DD` — IPv6 (deferred per DD-009)
  - `0x0806` — ARP (address resolution — explained below)
  - `0x8100` — VLAN-tagged frame (data centres use this heavily)
- **FCS** is a CRC-32 checksum the network card uses to detect corruption. By the time libpcap delivers the frame, the card has already validated this and stripped it.

That's why our decoder code does:

```cpp
if (cap_len < kEthernetHeaderLen) return std::nullopt;     // 14 bytes for Eth
const uint16_t ethertype = detail::read_u16_be(data + 12); // bytes 12-13
if (ethertype != kEtherTypeIPv4) return std::nullopt;       // only IPv4 in v1
```

`data + 12` is the ethertype field. `0x0800` (read big-endian) = 2048 decimal. If it's not IPv4, we don't care (for v1) and drop the packet.

### Why MAC doesn't matter for our daemon

Every router on the way from attacker to victim rewrites the source MAC to its own MAC, and the destination MAC to the next-hop router's MAC. By the time the frame reaches FlowSentinel running on a Jio router, the source MAC is the *upstream router's* MAC — not the attacker's. Useless for source identification.

The source IP, however, stays the same end-to-end (unless NAT is in play — see doc 05). That's what we extract and track.

### ARP — the missing piece

Question: when your machine wants to send an IP packet to `192.168.1.5`, how does it know what MAC to put in the Ethernet header?

Answer: **ARP** (Address Resolution Protocol). It's an Ethernet-level broadcast: "Whoever has IP 192.168.1.5, tell me your MAC." The owner replies; your machine caches the answer in an ARP table.

You don't need ARP for FlowSentinel because we're reading frames after the kernel has already done it. But you should know it exists — ARP spoofing is a separate class of attack (the attacker pretends to own an IP by sending fake ARP replies). Out of scope for our v1 detection but worth knowing.

## IPv4 (Layer 3)

IP is the protocol that gets a packet from any host on the internet to any other host. The headers tell routers where to forward it.

IPv4 header anatomy:

```
+--------+--------+----------------+---------------+
| Ver+IHL| DSCP   | Total Length                   |    Bytes 0-3
+--------+--------+----------------+---------------+
| Identification   | Flags + Fragment offset       |    Bytes 4-7
+------------------+-------------------------------+
| TTL    | Proto  | Header checksum                |    Bytes 8-11
+--------+--------+--------------------------------+
| Source IP address (4 bytes)                      |    Bytes 12-15
+--------------------------------------------------+
| Destination IP address (4 bytes)                 |    Bytes 16-19
+--------------------------------------------------+
| Optional: IP options (0-40 bytes)                |    Bytes 20+
+--------------------------------------------------+
```

Field by field:

- **Version** (4 bits) — `4` for IPv4. We check this.
- **IHL** (Internet Header Length, 4 bits) — number of 32-bit words in the header. Minimum 5 = 20 bytes. Bigger if IP options are present. We multiply IHL × 4 to get the actual header length.
- **DSCP / ECN** (1 byte) — quality-of-service marking. Doesn't affect detection.
- **Total length** (2 bytes) — the entire IP packet length including the IP header and payload. Capped at 65535.
- **Identification, Flags, Fragment offset** — used for fragmentation (doc 05). Mostly zero on modern networks.
- **TTL** (Time To Live) — decremented by each router. When it hits 0 the router drops the packet and sends ICMP "Time Exceeded" back. This is how `traceroute` works (send packets with TTL=1, 2, 3, ... and see which router replies at each step).
- **Protocol** (1 byte) — IANA-assigned number telling you what's in the payload:
  - 1 = ICMP
  - 6 = TCP
  - 17 = UDP
  - 47 = GRE
  - 132 = SCTP
- **Header checksum** (2 bytes) — covers the IP header only (not payload). Verified and discarded by each router. We don't care.
- **Source / Destination IP** — the addresses. Four bytes each.

Map this onto our code:

```cpp
// include/flowsentinel/decoder/ip_header.hpp
const std::uint8_t version_ihl = data[0];
const std::uint8_t version = version_ihl >> 4;        // upper 4 bits = version
const std::uint8_t ihl = version_ihl & 0x0F;          // lower 4 bits = IHL
if (version != 4 || ihl < 5) return false;             // basic sanity
const std::size_t header_length = ihl * 4;
out.total_length = read_u16_be(data + 2);              // bytes 2-3
out.protocol = data[9];                                // byte 9
out.source_ip = read_u32_be(data + 12);                // bytes 12-15
out.dest_ip = read_u32_be(data + 16);                  // bytes 16-19
```

Every field is read at exactly the byte offset shown above.

### IPv4 addressing

A 32-bit address, usually written as four dotted octets: `192.168.1.50` = `0xC0 0xA8 0x01 0x32` = `0xC0A80132` as a `uint32_t`.

That's exactly why our test config has `"src ip = 192.168.1.50"` and the bytes appear as `0xc0, 0xa8, 0x01, 0x32` in `test_decoder.cpp` and `make_test_pcap.cpp`. Same number, different notation.

**CIDR notation** (`192.168.1.0/24`) tells you which prefix is the network and which is the host:
- `/24` means the first 24 bits are network (`192.168.1.x`).
- `/16` means the first 16 bits are network (`192.168.x.x`).
- `/8` means the first 8 bits are network (`192.x.x.x`).

**Private address ranges** (never routed on the public internet):
- `10.0.0.0/8`
- `172.16.0.0/12`
- `192.168.0.0/16`

A whitelist in your config typically contains these — internal hosts that should never be blocked.

### Routing in one paragraph

A router has a **routing table** mapping prefixes to next-hop addresses. When a packet arrives, the router looks at the destination IP, finds the longest-prefix match in its table, and forwards the packet out the corresponding interface. There's usually a default route (`0.0.0.0/0`) for "anything I don't know." This is how packets travel from your laptop to a server in Singapore — each router along the way independently decides "next hop" based on its table.

You don't implement routing in FlowSentinel; the Linux kernel does. But knowing this matters: when you write a BPF filter like `src host 1.2.3.4`, the kernel is doing route-table-style decision-making on the captured packets.

## ICMP

ICMP is IP's **diagnostic protocol**. It's how the network tells you "this packet couldn't be delivered" or "ping reply."

Header format (the common header):

```
+--------+--------+---------------+
| Type   | Code   | Checksum (2)  |
+--------+--------+---------------+
| Rest of header (4 bytes)         |
+--------------------------------- +
```

The most common ICMP types:

| Type | Name | What it's for |
|---|---|---|
| 0 | Echo Reply | Response to a ping |
| 3 | Destination Unreachable | "I tried to deliver this but the host/port is unreachable" |
| 8 | Echo Request | A ping |
| 11 | Time Exceeded | "TTL hit zero" — used by traceroute |
| 5 | Redirect | "Use a different gateway for that destination" |

Code is a sub-type (e.g., for Destination Unreachable, code 0 = "Network Unreachable", code 1 = "Host Unreachable", code 3 = "Port Unreachable").

Our decoder only needs to know "yes, this is ICMP" — we don't act differently per type in v1. Hence:

```cpp
// include/flowsentinel/decoder/icmp_header.hpp
inline bool parse_icmp(const std::uint8_t* data, std::size_t available, ...) {
    if (available < kIcmpMinHeaderLen) return false;
    out.type = data[0];
    out.code = data[1];
    return true;
}
```

We capture type and code into the View struct for future use (one could detect specific ICMP-misuse attacks by looking at the type) but don't act on them yet.

### Why ICMP floods work as DDoS

ICMP has no port. There's no "give it to the web server" routing — every ICMP echo request goes through the kernel's ICMP handler, which builds a reply and sends it. That handler is on the same CPU that's doing real work. Drown the system in echo requests and the CPU spends all its time replying to pings instead of serving HTTPS.

Modern systems heavily rate-limit ICMP at the kernel level, but a sufficiently large flood still consumes bandwidth (volumetric component). And many networks unwisely allow ICMP through firewalls because "we need ping for diagnostics."

**Smurf attack** (largely extinct but historically important): attacker sends ICMP echo requests with a *spoofed source IP* (the victim) to a broadcast address. Every host in the broadcast domain replies to the victim. One attacker packet → many response packets aimed at the victim. Amplification.

## TTL and the case of the network loop

If a routing misconfiguration creates a loop (packet A goes to B, B sends it back to A), TTL is what saves you from infinite packet circulation. Each router decrements TTL by 1; when it hits 0, drop. A real loop wastes about TTL packets before the system self-heals.

Traceroute exploits this on purpose: send packets with TTL 1, 2, 3, ... 30. Each TTL value triggers an ICMP Time Exceeded from the router at that hop. Collect the source IPs of those ICMPs and you have your path map.

## Common gotchas worth remembering

**The IP header total_length includes the IP header.** If total_length = 100 and IHL = 5 (= 20 bytes header), then the transport+payload is 80 bytes. Not 100. We use `total_length` in PacketInfo as the wire-length of the whole packet, not just the payload.

**IP fragments are evil.** If a packet is bigger than a hop's MTU, the router can fragment it into smaller IP packets and the receiver reassembles them. This breaks detectors that look at "first chunk of TCP" because that's only in fragment 0. Production systems often refuse to inspect fragmented traffic or reassemble themselves. We defer this to doc 05.

**Network byte order is big-endian.** Big-endian = most significant byte first (`0x12345678` is stored as `12 34 56 78` in memory). Most CPUs (x86, ARM in most modes) are little-endian (`78 56 34 12`). That's why we explicitly do shift-and-OR in `read_u16_be` and `read_u32_be` — it's portable across host endianness.

## You should now be able to

- Draw an Ethernet frame and an IPv4 packet header from memory.
- Read a hex dump and identify the source IP, dest IP, and protocol number.
- Explain why `ihl * 4` is the IP header length and why the minimum is 20 bytes.
- Walk through what happens to MAC addresses across a multi-hop route.
- Explain what makes ICMP floods effective and what changed (kernel rate limiting) to make them less effective today.
- Open `src/decoder/protocol_decoder.cpp` and `ip_header.hpp` and narrate every field with confidence.

Next: [03 — TCP & UDP](03_tcp_and_udp.md), where we tackle the transport layer and the state machine that makes TCP famously complicated (and famously useful).
