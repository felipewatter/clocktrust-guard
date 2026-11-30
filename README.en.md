# ClockTrust Guard

Offline NTP/NTS temporal trust and regression auditing for infrastructure. [Português](README.md) · [Architecture](docs/ARCHITECTURE.md) · [Schema](docs/SCHEMA.md) · [Rules](docs/RULES.md) · [Threat model](docs/THREAT_MODEL.md) · [Operations](docs/OPERATIONS.md).

[![CI](https://github.com/felipewatter/clocktrust-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/clocktrust-guard/actions/workflows/ci.yml)
[![MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

## Motivation and scope

Time errors can affect Kerberos, TLS, JWT, event correlation and distributed services. ClockTrust Guard checks separately governed policy and normalized observations, not live hosts. It does not collect observations, implement NTP/NTS, verify cryptographic authentication, establish UTC, or modify clocks. Treat snapshot provenance and evaluation time as external trust requirements.

## Features

22 rules for host inventory, authentication claims, freshness, error and holdover limits, source allowlists, independent failure-domain interval quorum, selected source disagreement, dependency cycles and transitive upstream risk. Stable regression keys; deterministic JSON and SARIF 2.1.0 (logical locations); strict bounded input, no runtime dependencies or network calls. The interval algorithm uses integer microseconds and closed intervals. One domain votes once using the intersection of its eligible sources; inconsistent domains are excluded.

## Quick start

Python 3.11+. Install in a virtual environment with `python -m pip install .`.

```bash
clocktrust audit --policy examples/policy.json --snapshot examples/healthy.json --as-of 2026-01-01T12:00:00Z
clocktrust compare --policy examples/policy.json --baseline examples/healthy.json --baseline-as-of 2026-01-01T12:00:00Z --snapshot examples/regression.json --as-of 2026-01-01T12:01:00Z --new-only
```

The first example exits 0; the second exits 1 at the default `high` threshold. Set `--format sarif` for audit or `--output` to create a new report file. Exit codes: 0 passes threshold, 1 gate fails, 2 invalid input or I/O. `--fail-on none` is reporting only. `--new-only` does not gate persistent findings except current freshness; run full audits periodically. Use independently trusted timestamps. Never treat separate IPs as proof of independent failure domains.

## Validation and releases

`python -m unittest discover -s tests -v` after installation; CI covers Linux, macOS, Windows and Python 3.11–3.13, tests the built wheel, and releases only after the matrix passes. Releases include a deterministic ZIP and SHA-256. A configured workflow is not evidence of a successful run.

See the [Portuguese README](README.md) for full walkthrough, [contribution guide](CONTRIBUTING.md), [security policy](SECURITY.md) and [changelog](CHANGELOG.md). References: [RFC 5905](https://www.rfc-editor.org/info/rfc5905/), [RFC 8915](https://www.rfc-editor.org/info/rfc8915/), [chronyc documentation](https://chrony-project.org/doc/latest/chronyc.html). MIT license. Author: [Felipe Silva](https://github.com/felipewatter).
