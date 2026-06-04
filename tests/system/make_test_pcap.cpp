// Tiny helper for system tests. Writes N copies of a fixed
// Ethernet+IPv4+ICMP-echo packet to a pcap file.
//
// Usage: make_test_pcap <output_path> <count> [stride_us]
//   stride_us — microseconds between consecutive packets.
//   Default: 1_000_000 (one packet per second, low-rate baseline).
//   For flood tests, pass a small value: 1000 = 1ms = 1000 pps.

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

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3 && argc != 4) {
        std::fprintf(stderr, "Usage: %s <output_path> <count> [stride_us]\n", argv[0]);
        return 2;
    }
    const char* path = argv[1];
    const int count = std::atoi(argv[2]);
    if (count < 0) {
        std::fprintf(stderr, "count must be >= 0\n");
        return 2;
    }
    long stride_us = 1000000;  // default: 1s apart
    if (argc == 4) {
        stride_us = std::atol(argv[3]);
        if (stride_us <= 0) {
            std::fprintf(stderr, "stride_us must be > 0\n");
            return 2;
        }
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

    const auto packet = make_icmp_echo();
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
