#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace flowsentinel {
namespace forensics {

// Per-worker fixed-capacity ring of recent packet bytes. Sized once at
// construction and never reallocated — every push() is O(1) with no
// allocation, no system calls, no exceptions.
//
// Layout: a single contiguous byte array of `max_records * slot_stride`
// bytes where each slot holds [SlotHeader][snaplen bytes of packet]. On
// overflow the oldest slot is silently overwritten (true ring). This
// wastes memory when packets are smaller than snaplen but trades a few
// MB of headroom for hot-path simplicity (no variable-length parsing on
// the write side).
//
// Threading: a single-writer, single-reader model. The capture worker
// is the only thread calling push(); snapshot() runs from whichever
// thread holds the buffer (typically the same worker on its alert path,
// before handing the snapshot to the forensic writer thread). No
// internal locking — the alert-path snapshot is sequenced after the
// last push that preceded the alert.
class RollingPcapBuffer {
  public:
    struct SlotHeader {
        std::int64_t ts_sec;
        std::int32_t ts_usec;
        std::uint32_t caplen;
        std::uint32_t origlen;
    };

    // Snapshot is an oldest-first ordered copy of valid records. Caller
    // owns the bytes; writer thread consumes via write_pcap_file().
    struct Snapshot {
        std::vector<SlotHeader> headers;
        // Concatenated packet payloads, in the same order as `headers`.
        // headers[i].caplen says how many bytes belong to record i.
        std::vector<std::uint8_t> payloads;
    };

    // capacity_bytes: total ring memory budget. Actual capacity is
    // floor(capacity_bytes / slot_stride) records, where slot_stride =
    // sizeof(SlotHeader) + snaplen rounded up.
    // snaplen: maximum captured bytes stored per packet (excess is
    // truncated; origlen still reflects the wire length).
    RollingPcapBuffer(std::size_t capacity_bytes, std::size_t snaplen);

    RollingPcapBuffer(const RollingPcapBuffer&) = delete;
    RollingPcapBuffer& operator=(const RollingPcapBuffer&) = delete;

    void push(std::int64_t ts_sec, std::int32_t ts_usec, const std::uint8_t* bytes,
              std::size_t cap_len, std::size_t origlen) noexcept;

    // Allocates and copies. Don't call from the hot path.
    Snapshot snapshot() const;

    std::size_t record_count() const noexcept {
        return count_;
    }
    std::size_t capacity_records() const noexcept {
        return max_records_;
    }
    std::size_t snaplen() const noexcept {
        return snaplen_;
    }

    // Write a libpcap-format file. Returns false on any I/O failure;
    // the file may be partially written in that case (caller's choice
    // whether to unlink).
    static bool write_pcap_file(const std::string& path, const Snapshot& snap,
                                std::uint32_t snaplen) noexcept;

  private:
    std::size_t snaplen_;
    std::size_t slot_stride_;
    std::size_t max_records_;
    std::size_t write_idx_ = 0;
    std::size_t count_ = 0;
    std::vector<std::uint8_t> storage_;
};

}  // namespace forensics
}  // namespace flowsentinel
