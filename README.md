# FlowSentinel

FlowSentinel is a Linux-based network threat detection and automated mitigation daemon.

The project is designed to monitor live network traffic, detect flood-based attacks and packet anomalies, generate structured alerts, and apply temporary mitigation rules using nftables.

## Project Objective

The objective of FlowSentinel is to develop a modular C++ daemon that can:

- Capture live packets on a Linux system
- Detect ICMP flood attacks
- Detect TCP SYN flood attacks
- Detect UDP flood attacks
- Detect SCTP INIT flood attacks
- Monitor packet drops, packet errors, traffic spikes, and connection failures
- Manage blacklist and whitelist entries dynamically
- Generate alerts through syslog and JSON events
- Apply automated mitigation using nftables

## Technology Stack

- C++17
- Linux
- libpcap
- nftables
- JSON configuration
- CMake

## Planned Architecture

```
JSON Config
    ↓
Packet Capture Engine
    ↓
Protocol Decoder
    ↓
Detection Engines
    ↓
Threshold Manager
    ↓
nftables Controller
    ↓
Alert Manager
```

## Module Overview

### Config Manager

Loads configurable values such as thresholds, whitelist entries, block duration, logging options, and nftables settings from a JSON configuration file.

### Packet Capture Engine

Captures live packets from a selected network interface using libpcap.

### Protocol Decoder

Extracts packet metadata such as:

- Source IP address
- Destination IP address
- Protocol type
- Source port
- Destination port
- TCP flags
- Packet length
- Timestamp

Packet parsing will be implemented with safe length checks before reading protocol headers.

### Detection Engines

Responsible for identifying suspicious traffic patterns, including:

- ICMP flood
- TCP SYN flood
- UDP flood
- SCTP INIT flood
- Packet anomaly patterns
- Traffic spikes
- Connection failures

### Threshold Manager

Maintains counters over configurable time windows and checks whether observed traffic exceeds defined thresholds.

### nftables Controller

Applies mitigation by adding or removing source IPs from nftables blacklist sets. Temporary blocks should expire after the configured duration.

### Alert Manager

Generates alerts through syslog and JSON event records.

## Repository Structure

```
flowsentinel/
├── config/
├── include/flowsentinel/
│   ├── core/
│   ├── capture/
│   ├── decoder/
│   ├── detection/
│   ├── engine/
│   ├── action/
│   └── utils/
├── src/
│   ├── core/
│   ├── capture/
│   ├── decoder/
│   ├── detection/
│   ├── engine/
│   └── action/
├── tests/
├── scripts/
├── docs/
└── CMakeLists.txt
```

## Current Status

Initial repository structure has been created. Docker-based development environment and CMake build system are in place; a smoke test runs under GoogleTest.

The next development phase will focus on:

- Implementing basic packet capture
- Printing packet metadata such as source IP, destination IP, protocol, and packet length

## Development Plan

### Phase 1: Project Setup

- Create repository structure
- Set up CMake
- Prepare documentation files
- Understand expected packet-processing flow

### Phase 2: Packet Capture and Decoding

- Implement libpcap-based packet capture
- Decode basic IP, TCP, UDP, ICMP, and SCTP packet metadata
- Validate packet length before parsing headers

### Phase 3: Flood Detection

- Implement ICMP flood detection
- Implement TCP SYN flood detection
- Implement UDP flood detection
- Implement SCTP INIT flood detection

### Phase 4: Mitigation

- Integrate nftables
- Add blacklist and whitelist management
- Add automatic block expiry

### Phase 5: Packet Anomaly Monitoring

- Detect packet drops
- Monitor packet errors
- Detect traffic spikes
- Track connection failures

### Phase 6: Alerting and Testing

- Generate syslog alerts
- Generate JSON event alerts
- Test detection using controlled simulated traffic
- Prepare final report and demo

## Example Alert Format

```json
{
  "timestamp": "2026-06-02T12:20:45Z",
  "type": "SYN_FLOOD",
  "severity": "HIGH",
  "source_ip": "192.168.1.50",
  "destination_ip": "192.168.1.10",
  "observed_rate_pps": 850,
  "threshold_pps": 500,
  "action": "TEMP_BLOCK",
  "block_duration_seconds": 300
}
```

## Building and Running

Development uses a Docker-based Ubuntu 24.04 container with all dependencies pre-installed (libpcap, nftables, spdlog, nlohmann_json, GoogleTest, clang-format, clang-tidy).

```bash
docker compose up -d
docker compose exec dev bash

# Inside the container:
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
./build/flowsentinel
```

Runtime privileges: the daemon requires `CAP_NET_RAW` (for libpcap capture) and `CAP_NET_ADMIN` (for nftables rule management). The dev container is started with both capabilities.

## License

MIT. See [LICENSE](LICENSE).

## Notes

This repository is maintained as an independent implementation of a network threat detection and mitigation daemon.

The project will avoid hardcoded thresholds, follow modular design, and use safe packet parsing practices wherever applicable.
