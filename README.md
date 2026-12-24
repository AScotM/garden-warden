# Garden Warden 2.0.0

Garden Warden is a Linux network observability and forensic intelligence utility.
It samples the Netfilter connection-tracking table, builds per-source profiles,
maintains sliding statistical baselines and reports unusual connection populations.

It is a terminal-first, single-file Python application with no third-party
Python dependencies. Designed for Fedora, Fedora Rawhide and other Linux
distributions that expose Netfilter conntrack data.

## Features

- IPv4 and IPv6 connection tracking, with original and reply tuple parsing.
- Per-source connection, protocol, state, destination and port statistics.
- Absolute thresholds and rolling z-score, ratio and delta comparisons.
- Independent alert cooldown, escalation and baseline aging.
- Source intelligence: fan-out, state concentration, entropy, distribution,
  risk scoring and recent temporal trends.
- Streaming collection with byte, line, line-length and acquisition time limits.
- Source cardinality limits; oversize acquisitions fail without ingesting a
  partial sample into the baseline.
- Kernel release, uptime and conntrack table capacity context.
- Cosmos, Lunar, Classic and monochrome terminal themes.
- Structured JSON, compact JSON, state persistence and forensic snapshots.
- Snapshot fingerprint auditing and retained-profile comparisons.
- Optional IPSet integration, disabled by default.

## Requirements

- Linux with Python 3.10 or later.
- Either a readable conntrack proc file, the `conntrack` command, or an offline
  capture supplied with `--conntrack-path`.
- Appropriate privileges for live connection tracking (commonly root or
  CAP_NET_ADMIN in the relevant network namespace).
- `ipset` is optional and is not required for observation.

Fedora / Rawhide:

```bash
sudo dnf install python3 conntrack-tools
```

No pip installation or virtual environment is needed.

## Quick start

Inspect the program and host:

```bash
python3 main.py --version
python3 main.py --help
python3 main.py --diagnostics
```

Observe one live sample:

```bash
sudo python3 main.py --once --source command
```

Continual monitoring:

```bash
sudo python3 main.py --source command --interval 5 --theme lunar
```

In auto mode the program prefers a readable conntrack proc file and falls back
to the conntrack command if no readable proc file exists. Use `--source command`
to select the command explicitly.

### Private Linux lab monitoring

Private source addresses are excluded by default. Include them explicitly on a
private virtual network:

```bash
sudo python3 main.py --include-private --theme lunar --interval 5
```

To restrict observation to original tuples directed into the local lab network
from outside that network:

```bash
sudo python3 main.py --include-private --local-network 192.168.200.0/24
```

To observe connections to a particular VM from other machines in the same subnet,
use its address as the boundary instead:

```bash
sudo python3 main.py --include-private --local-network 192.168.200.201/32
```

The whole-subnet filter excludes intra-subnet original source addresses, even
with `--include-private`. If you want all eligible private sources, omit
`--local-network`. Attribution is then explicitly marked as ambiguous.

Trusted network exclusions are repeatable:

```bash
sudo python3 main.py --include-private --trusted-network 192.168.200.1/32
```

### Offline sample (no root)

```bash
python3 main.py --conntrack-path examples/conntrack.txt --include-private --once
```

The fixture contains synthetic IPv4 TCP, IPv4 UDP and IPv6 records. Host/kernel
context in offline reports describes the machine running the analysis, not the
machine from which an imported capture originated.

## Detection model

Each cycle represents a **population of tracked flows**, not packets per second
or the number of new connections in the sampling interval.

For each eligible source:

1. Parse original and reply tuples; filter address family and network scope.
2. Aggregate flows, states, protocols, destinations and ports.
3. Compute absolute and relative anomalies against the previous baseline.
4. Calculate source profiles and independent analytic findings.
5. Present a bounded report and optionally persist the baseline or forensic snapshot.

Absolute thresholds apply from the initial sample. Relative detection requires
the configured number of baseline samples. Detected warning and critical
populations are not incorporated into the normal history. Missing sources
contribute zero during fully parsed cycles; stale source state expires.

| Option | Default | Meaning |
| --- | ---: | --- |
| `--interval` | 5 s | Delay after each completed cycle |
| `--history-size` | 24 | Maximum history per source |
| `--min-samples` | 6 | Warm-up requirement for relative anomalies |
| `--count-warn` | 50 | Absolute warning population |
| `--count-crit` | 200 | Absolute critical population |
| `--zscore-warn` | 2.5 | Relative warning z-score |
| `--zscore-crit` | 4.0 | Relative critical z-score |
| `--ratio-warn` | 3.0 | Warning ratio |
| `--ratio-crit` | 6.0 | Critical ratio |
| `--absolute-delta` | 10 | Minimum increase for a statistical spike |
| `--cooldown-seconds` | 60 | Alert and independent action cooldown interval |
| `--expire-seconds` | 3600 | Source retention period |

When historical variance is zero, a positive increase yields an infinite
z-score. JSON encodes that value as null, preserving strict JSON compatibility.
Relative alerts also require the ratio and delta conditions.

Use `--show-all-detections` to print every anomaly, irrespective of the alert
cooldown. A transition from warning to critical is eligible to alert immediately.

## State and forensic output

Persist baselines between runs:

```bash
sudo python3 main.py --include-private \
  --state-path /var/lib/garden-warden/baseline.json --save-state
```

State format version 1 remains readable. Version 2.0 adds the most recently
alerted severity to exported state. State files are sensitive: they contain
source IP addresses and activity history. Use one writer per state file.

JSON output:

```bash
sudo python3 main.py --once --include-private --json
sudo python3 main.py --interval 5 --compact-json
```

Compact JSON emits one object per completed cycle, suitable for JSONL ingestion.

Create two separate snapshots, then compare them:

```bash
python3 main.py --conntrack-path examples/conntrack.txt --include-private \
  --once --forensic-output first.json

python3 main.py --conntrack-path examples/conntrack.txt --include-private \
  --once --compare-snapshot first.json --forensic-output second.json

python3 main.py --audit-snapshot second.json
```

An audit exits with status 0 on success and nonzero on validation failure.
Schema version 1 remains supported. The SHA-256 digest covers canonical JSON of
the **retained profiles and findings only**. It is not a digital signature,
does not authenticate the producer, and does not protect all metadata.
Comparisons are limited by the retained profile cap; appearance/disappearance
from a retained profile list does not prove a connection was created or closed.

State and snapshots are written using a private temporary file and atomic
replacement. Existing files are preserved if serialization exceeds its limit.
State, capture, comparison and output files must be separate paths.

## Resource controls

| Option | Default |
| --- | ---: |
| `--max-bytes` | 256 MiB |
| `--max-command-output` | 128 MiB |
| `--max-lines` | 2,000,000 |
| `--max-line-size` | 32,768 bytes excluding newline |
| `--max-command-seconds` | 10 s |
| `--max-sources` | 100,000 |
| `--profile-limit` | 100 |
| `--snapshot-history` | 64 cycles |
| `--max-snapshot-bytes` | 32 MiB |

Command stdout is read incrementally; stderr is drained with a small diagnostic
buffer. The effective command byte cap is the smaller of the two byte limits.
Input limit failures abort the cycle rather than treating a truncated population
as complete. The cap on baseline entries uses least-recently-used eviction.

These are workload limits, **not an exact process RSS guarantee**. The aggregate
maps, profiles and findings still consume memory proportional to retained data.
Tune the caps on small virtual machines.

## Firewall action policy

Garden Warden is read-only with respect to the firewall by default. Reporting a
heuristic finding does not establish an attack. For an optional dry-run, select
`--backend ipset` without `--enforce`. The output can describe eligible
critical candidates without changing sets. Offline simulations are not proof
that a live action would be safe or permitted.

Active enforcement is a separate, explicitly enabled feature retained from the
original release. It requires a local-network boundary, a warmed baseline,
globally routable non-trusted and non-local sources, a complete source sample,
a critical baseline detection, and the IPSet backend. File-based replay cannot
enable active enforcement. Independent action cooldown and per-cycle caps
apply. Garden Warden does not install firewall rules or attach the sets to
packet filtering. Review existing firewall policy (including nftables/firewalld
integration) before considering this mode. Keep monitoring read-only until
thresholds and scope have been verified against normal workloads.

## Limitations

- A conntrack sample is not a packet capture, flow event stream or IDS signature.
- Original tuples and NAT can complicate inbound/outbound attribution.
- The kernel table can change while it is being read.
- Heuristic risk scores are not probabilities of compromise.
- The history, profile list and exported findings are bounded.
- Malformed rows are reported. Live actions are suppressed for cycles containing
  malformed rows; valid rows still contribute observations.
- Access to network namespaces, proc interfaces and IPSet varies by system.
- The supplied tests validate offline logic and simulated acquisition; live
  Netfilter and IPSet behavior must be verified on the deployment system.

## Development

```bash
python3 -m py_compile main.py
python3 -m unittest -v
```

| File | Purpose |
| --- | --- |
| `main.py` | Single-file collector, parser, analytics, CLI and rendering |
| `test_main.py` | Unit and offline integration regression tests |
| `examples/conntrack.txt` | Synthetic sample records |
| `LICENSE` | GNU General Public License, version 3 |

## License

GNU General Public License version 3. See LICENSE.
