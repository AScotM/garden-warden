# Changelog

## 2.0.0 — 2026-12-24

- Stream conntrack command/file input under byte, line and record limits.
- Abort oversized acquisitions rather than analyzing an incomplete sample.
- Apply absolute anomaly thresholds at startup; avoid learning flagged counts.
- Separate alert presentation and enforcement cooldown, including warning-to-critical escalation.
- Require baseline warm-up for live enforcement; reject offline active enforcement.
- Improve UDP reply-state parsing, family checks, port ranges and loopback filtering.
- Implement bounded LRU baseline state and remove an unused unbounded source counter.
- Add kernel/table utilization context, Lunar theme, diagnostics and snapshot audit.
- Bound atomic JSON serialization and use private temporary output files.
- Keep existing forensic schema and baseline persistence compatible.
- Document operating modes, limitations and a rootless synthetic test fixture.
- Add 30 automated tests.
