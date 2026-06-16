#include "flowsentinel/forensics/rolling_pcap_buffer.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>

namespace flowsentinel {
namespace forensics {

namespace {

// libpcap on-disk format constants. See:
// https://wiki.wireshark.org/Development/LibpcapFileFormat
constexpr std::uint32_t kPcapMagic = 0xa1b2c3d4u;
constexpr std::uint16_t kPcapVersionMajor = 2;
constexpr std::uint16_t kPcapVersionMinor = 4;
constexpr std::uint32_t kLinkTypeEthernet = 1;

struct PcapGlobalHeader {
    std::uint32_t magic;
    std::uint16_t version_major;
    std::uint16_t version_minor;
    std::int32_t thiszone;
    std::uint32_t sigfigs;
    std::uint32_t snaplen;
    std::uint32_t linktype;
};

struct PcapRecordHeader {
    std::uint32_t ts_sec;
    std::uint32_t ts_usec;
    std::uint32_t caplen;
    std::uint32_t origlen;
};

}  // namespace

RollingPcapBuffer::RollingPcapBuffer(std::size_t capacity_bytes, std::size_t snaplen)
    : snaplen_(snaplen == 0 ? 1u : snaplen),
      slot_stride_(sizeof(SlotHeader) + snaplen_),
      max_records_(capacity_bytes / slot_stride_) {
    if (max_records_ == 0) {
        // At least one slot — capacity_bytes too small for full snaplen
        // is a misconfig but shouldn't crash.
        max_records_ = 1;
    }
    storage_.assign(max_records_ * slot_stride_, 0);
}

void RollingPcapBuffer::push(std::int64_t ts_sec, std::int32_t ts_usec, const std::uint8_t* bytes,
                             std::size_t cap_len, std::size_t origlen) noexcept {
    std::uint8_t* slot = storage_.data() + write_idx_ * slot_stride_;
    SlotHeader hdr;
    hdr.ts_sec = ts_sec;
    hdr.ts_usec = ts_usec;
    const std::size_t copy_len = std::min(cap_len, snaplen_);
    hdr.caplen = static_cast<std::uint32_t>(copy_len);
    hdr.origlen = static_cast<std::uint32_t>(origlen);
    std::memcpy(slot, &hdr, sizeof(hdr));
    if (copy_len > 0 && bytes != nullptr) {
        std::memcpy(slot + sizeof(hdr), bytes, copy_len);
    }
    write_idx_ = (write_idx_ + 1) % max_records_;
    if (count_ < max_records_) {
        ++count_;
    }
}

RollingPcapBuffer::Snapshot RollingPcapBuffer::snapshot() const {
    Snapshot snap;
    snap.headers.reserve(count_);
    // Reserve a generous payload size — worst case all slots are full.
    snap.payloads.reserve(count_ * snaplen_);

    // Oldest record offset: if we've never wrapped, slot 0 is oldest.
    // Once we wrap, the just-overwritten slot (the one write_idx_ now
    // points at) becomes the new oldest.
    const std::size_t start = (count_ == max_records_) ? write_idx_ : 0;

    for (std::size_t i = 0; i < count_; ++i) {
        const std::size_t idx = (start + i) % max_records_;
        const std::uint8_t* slot = storage_.data() + idx * slot_stride_;
        SlotHeader hdr;
        std::memcpy(&hdr, slot, sizeof(hdr));
        snap.headers.push_back(hdr);
        if (hdr.caplen > 0) {
            const std::uint8_t* payload = slot + sizeof(hdr);
            snap.payloads.insert(snap.payloads.end(), payload, payload + hdr.caplen);
        }
    }
    return snap;
}

bool RollingPcapBuffer::write_pcap_file(const std::string& path, const Snapshot& snap,
                                        std::uint32_t snaplen) noexcept {
    std::FILE* fp = std::fopen(path.c_str(), "wb");
    if (fp == nullptr) {
        return false;
    }

    PcapGlobalHeader gh;
    gh.magic = kPcapMagic;
    gh.version_major = kPcapVersionMajor;
    gh.version_minor = kPcapVersionMinor;
    gh.thiszone = 0;
    gh.sigfigs = 0;
    gh.snaplen = snaplen;
    gh.linktype = kLinkTypeEthernet;
    if (std::fwrite(&gh, sizeof(gh), 1, fp) != 1) {
        std::fclose(fp);
        return false;
    }

    std::size_t payload_offset = 0;
    for (const SlotHeader& sh : snap.headers) {
        PcapRecordHeader rh;
        rh.ts_sec = static_cast<std::uint32_t>(sh.ts_sec);
        rh.ts_usec = static_cast<std::uint32_t>(sh.ts_usec);
        rh.caplen = sh.caplen;
        rh.origlen = sh.origlen;
        if (std::fwrite(&rh, sizeof(rh), 1, fp) != 1) {
            std::fclose(fp);
            return false;
        }
        if (sh.caplen > 0) {
            if (std::fwrite(snap.payloads.data() + payload_offset, sh.caplen, 1, fp) != 1) {
                std::fclose(fp);
                return false;
            }
            payload_offset += sh.caplen;
        }
    }
    return std::fclose(fp) == 0;
}

}  // namespace forensics
}  // namespace flowsentinel
