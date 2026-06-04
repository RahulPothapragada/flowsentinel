# Questions for Mentor — Integration Target

The following are integration-shape questions whose answers materially affect the architecture of the daemon. Sending these now bounds the rewrite cost at integration time.

Hi [mentor name],

The FlowSentinel internship project is on track against the 8-week plan, and I'm starting to make architectural choices whose cost depends on how this will integrate into the Jio codebase. Could you confirm a few things so I keep the integration surface clean?

---

## 1. Build system and language standard
- What build system does the target codebase use (CMake / Bazel / in-house Make / other)?
- What C++ standard is the codebase on — C++17, C++20, or older? (I'm currently on C++17.)
- Are there required compiler flags or warning levels I should mirror?

## 2. Style guide and naming
- Is there an internal C++ style guide I should follow? (Google C++ Style, LLVM, custom?)
- Naming conventions for classes, files, namespaces, macros?
- Should the project be in a particular top-level namespace (e.g. `jio::netsec::`)?

## 3. Logging
- What logging library does the team use? (spdlog, glog, in-house, syslog-only, etc.)
- Are there structured-log conventions — JSON, key=value, specific fields?
- Where do logs go in production — local files, syslog forwarder, central aggregator?

## 4. Configuration
- How is daemon configuration delivered in production — local file, etcd, Consul, a config service, environment vars?
- Is there a standard JSON / YAML schema convention?
- Hot reload (SIGHUP) or restart-only?

## 5. Observability
- Metrics stack — Prometheus / OpenTelemetry / StatsD / in-house?
- Tracing — required?
- Health/readiness endpoints — convention?

## 6. Packaging and deployment
- Is the deliverable a **standalone binary** or a **library** plugged into an existing node-agent?
- If binary — systemd unit, container, K8s pod, custom orchestrator?
- Target OS — Ubuntu / RHEL / SUSE / in-house? Kernel version?
- Capability model — root, file caps, AmbientCapabilities, sidecar with elevated caps?

## 7. Existing infrastructure
- Is there already a packet-capture / DPI layer the daemon will run alongside or replace? If yes, does that own libpcap / AF_PACKET / DPDK?
- Is there an existing nftables management layer I should call instead of running `nft` directly or using `libnftnl`?
- Is there an alert / event bus the JSON alerts should publish to (Kafka, internal stream, syslog-relay)?

## 8. Threading and scale targets
- Single-threaded daemon or thread-per-core? Any hard CPU pinning expected?
- Target line rate / Mpps per node?
- Expected number of distinct source IPs in the bounded blacklist set?

## 9. Testing and CI
- Is there a CI system the code needs to plug into (Jenkins, internal)?
- Coverage / sanitiser / static-analysis tools the codebase requires?
- Any acceptance-test or soak-test framework I should target?

## 10. Security review
- Will the code go through a security review before merge? Any known constraints (e.g., no exceptions, no RTTI, FIPS, etc.)?

---

Even partial answers to these would help me make sound choices in the next few weeks rather than reworking later. Happy to chat over a call if easier.

Thanks,
Rahul
