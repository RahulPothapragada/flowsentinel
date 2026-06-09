// Tiny helper for system tests. Writes N copies of a fixed
// Ethernet+IPv4+(ICMP|TCP-SYN) packet to a pcap file.
//
// Usage: make_test_pcap <output_path> <count> [stride_us] [kind]
//   stride_us — microseconds between consecutive packets.
//   Default: 1_000_000 (one packet per second, low-rate baseline).
//   For flood tests, pass a small value: 1000 = 1ms = 1000 pps.
//   kind — "icmp" (default), "syn", "udp", or "sctp". Selects the synthesised L4 frame.

#include <pcap/pcap.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {

std::vector<std::uint8_t> make_icmp_echo() {
    return {
        // Ethernet
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,  // dst mac
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,  // src mac
        0x08, 0x00,                          // ethertype = IPv4
        // IPv4
        0x45, 0x00,              // version=4, ihl=5, dscp=0
        0x00, 0x1c,              // total length = 28
        0x00, 0x01, 0x00, 0x00,  // ident, flags+offset
        0x40, 0x01, 0x00, 0x00,  // ttl=64, proto=ICMP, checksum=0
        0xc0, 0xa8, 0x01, 0x32,  // src = 192.168.1.50
        0xc0, 0xa8, 0x01, 0x0a,  // dst = 192.168.1.10
        // ICMP
        0x08, 0x00, 0xf7, 0xff,  // type=8, code=0, checksum
        0x00, 0x01, 0x00, 0x01,  // ident, sequence
    };
}

// IPv4 + TCP segment with the SYN flag set (no ACK). 20-byte IPv4 header
// + 20-byte TCP header, no payload. Total IPv4 length = 40.
std::vector<std::uint8_t> make_tcp_syn() {
    return {
        // Ethernet
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,  // dst mac
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,  // src mac
        0x08, 0x00,                          // ethertype = IPv4
        // IPv4
        0x45, 0x00,              // version=4, ihl=5, dscp=0
        0x00, 0x28,              // total length = 40
        0x00, 0x01, 0x00, 0x00,  // ident, flags+offset
        0x40, 0x06, 0x00, 0x00,  // ttl=64, proto=TCP(6), checksum=0
        0xc0, 0xa8, 0x01, 0x32,  // src = 192.168.1.50
        0xc0, 0xa8, 0x01, 0x0a,  // dst = 192.168.1.10
        // TCP
        0x9c, 0x40,              // src port = 40000
        0x00, 0x50,              // dst port = 80
        0x00, 0x00, 0x00, 0x01,  // seq = 1
        0x00, 0x00, 0x00, 0x00,  // ack = 0
        0x50,                    // data offset = 5 (20 bytes), reserved
        0x02,                    // flags: SYN
        0x20, 0x00,              // window
        0x00, 0x00, 0x00, 0x00,  // checksum, urgent
    };
}

// IPv4 + SCTP common header (12 bytes) + INIT chunk header (4 bytes,
// chunk type=1=INIT). Total IPv4 length = 20 + 12 + 4 = 36. The detector
// only inspects the first chunk type, so the INIT body is omitted.
std::vector<std::uint8_t> make_sctp_init() {
    return {
        // Ethernet
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,  // dst mac
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,  // src mac
        0x08, 0x00,                          // ethertype = IPv4
        // IPv4
        0x45, 0x00,              // version=4, ihl=5, dscp=0
        0x00, 0x24,              // total length = 36
        0x00, 0x01, 0x00, 0x00,  // ident, flags+offset
        0x40, 0x84, 0x00, 0x00,  // ttl=64, proto=SCTP(132), checksum=0
        0xc0, 0xa8, 0x01, 0x32,  // src = 192.168.1.50
        0xc0, 0xa8, 0x01, 0x0a,  // dst = 192.168.1.10
        // SCTP common header (12)
        0x0b, 0x59,              // src port = 2905 (Diameter)
        0x0b, 0x59,              // dst port = 2905
        0x00, 0x00, 0x00, 0x01,  // verification tag
        0x00, 0x00, 0x00, 0x00,  // checksum
        // SCTP chunk header (4) — INIT
        0x01,        // type = 1 (INIT)
        0x00,        // flags
        0x00, 0x04,  // length = 4 (header only)
    };
}

// IPv4 + UDP datagram, 20-byte IPv4 header + 8-byte UDP header, no payload.
// Total IPv4 length = 28.
std::vector<std::uint8_t> make_udp() {
    return {
        // Ethernet
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,  // dst mac
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,  // src mac
        0x08, 0x00,                          // ethertype = IPv4
        // IPv4
        0x45, 0x00,              // version=4, ihl=5, dscp=0
        0x00, 0x1c,              // total length = 28
        0x00, 0x01, 0x00, 0x00,  // ident, flags+offset
        0x40, 0x11, 0x00, 0x00,  // ttl=64, proto=UDP(17), checksum=0
        0xc0, 0xa8, 0x01, 0x32,  // src = 192.168.1.50
        0xc0, 0xa8, 0x01, 0x0a,  // dst = 192.168.1.10
        // UDP
        0x9c, 0x40,  // src port = 40000
        0x00, 0x35,  // dst port = 53
        0x00, 0x08,  // length = 8 (header only)
        0x00, 0x00,  // checksum
    };
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 3 || argc > 5) {
        std::fprintf(stderr,
                     "Usage: %s <output_path> <count> [stride_us] [kind=icmp|syn|udp|sctp]\n",
                     argv[0]);
        return 2;
    }
    const char* path = argv[1];
    const int count = std::atoi(argv[2]);
    if (count < 0) {
        std::fprintf(stderr, "count must be >= 0\n");
        return 2;
    }
    long stride_us = 1000000;
    if (argc >= 4) {
        stride_us = std::atol(argv[3]);
        if (stride_us <= 0) {
            std::fprintf(stderr, "stride_us must be > 0\n");
            return 2;
        }
    }
    const char* kind = (argc == 5) ? argv[4] : "icmp";

    std::vector<std::uint8_t> packet;
    if (std::strcmp(kind, "icmp") == 0) {
        packet = make_icmp_echo();
    } else if (std::strcmp(kind, "syn") == 0) {
        packet = make_tcp_syn();
    } else if (std::strcmp(kind, "udp") == 0) {
        packet = make_udp();
    } else if (std::strcmp(kind, "sctp") == 0) {
        packet = make_sctp_init();
    } else {
        std::fprintf(stderr, "unknown kind '%s' (expected: icmp|syn|udp|sctp)\n", kind);
        return 2;
    }

    pcap_t* dead = pcap_open_dead(DLT_EN10MB, 65535);
    if (dead == nullptr) {
        std::fprintf(stderr, "pcap_open_dead failed\n");
        return 1;
    }
    pcap_dumper_t* dumper = pcap_dump_open(dead, path);
    if (dumper == nullptr) {
        std::fprintf(stderr, "pcap_dump_open(%s) failed: %s\n", path, pcap_geterr(dead));
        pcap_close(dead);
        return 1;
    }

    for (int i = 0; i < count; ++i) {
        struct pcap_pkthdr hdr {};
        const long us_offset = static_cast<long>(i) * stride_us;
        hdr.ts.tv_sec = static_cast<time_t>(us_offset / 1000000);
        hdr.ts.tv_usec = static_cast<suseconds_t>(us_offset % 1000000);
        hdr.caplen = static_cast<bpf_u_int32>(packet.size());
        hdr.len = static_cast<bpf_u_int32>(packet.size());
        pcap_dump(reinterpret_cast<u_char*>(dumper), &hdr, packet.data());
    }
    pcap_dump_close(dumper);
    pcap_close(dead);
    return 0;
}
