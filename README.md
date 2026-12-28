# Enterprise DLP: endpoint monitoring

[![CI](https://github.com/shorekeeper-like-bread/enterprise-dlp-endpoint-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/shorekeeper-like-bread/enterprise-dlp-endpoint-monitor/actions/workflows/ci.yml)

Records source code leaving company-issued computers and lets an administrator lock a machine remotely. It has three parts: a Go server with a React dashboard, a Windows 11 agent in Rust, and an extension for Chrome and Edge.

![Dashboard overview: machines online, machines that need attention, open incidents](docs/images/overview.webp)

<details><summary>One machine: source code is archived, renamed and copied to a USB drive</summary>

![Device page with the live event list](docs/images/device.webp)

</details>

*The interface is in Vietnamese. Every machine and person in the pictures is simulated.*

## Try it (no agent is installed on your machine)

You need Python 3, Go 1.27, PostgreSQL 17 and Node.js 24.

```
python scripts/dev.py ui      # builds the dashboard, needed once
python scripts/dev.py demo
```

If Go or PostgreSQL is not in `PATH`, set `GO_BIN` and `PG_BIN` to their `bin` folders.

Open the address printed on the screen (https://127.0.0.1:8444) and accept the certificate warning. The certificate is self-signed and only for the demo. 40 simulated machines are sending logs. Press Ctrl+C to stop.

## What it does

- **Logging:** `git push`, copies to USB, compressing and renaming files, web uploads, `scp`, visited web pages, and system changes (software, services, tasks, accounts, DNS, clock, Defender, event log).
- **Remote lock:** a soft lock (covers the screen and keeps open work) and network isolation. A machine that is offline can still be unlocked with a code read over the phone.
- **Automatic lock** when the risk score passes a threshold, even if the machine is unplugged from the network. Off by default.
- **Tamper-evident logs:** each event extends a hash chain, and the head of the chain can be kept in storage that cannot be deleted.

It does not log keystrokes, take screenshots, or read chat or email content. Users can see the agent in the system tray.

## Measured results (December 2026, one development PC)

| Test | Result |
|---|---|
| 1,000 simulated machines, 5,000 events/s for 10 minutes, server killed 5 times | 2,999,001 of 2,999,001 events stored, no duplicates; p95 acknowledgement 496 ms |
| Substring search over 10 million log rows | p95 115 ms |
| Fuzzing the archive reader, secret masking and pipe parser for one hour | no crash |
| Agent installed and exercised in a Windows 11 virtual machine | logging scenarios passed after adding a Defender exclusion for the unsigned build |

It has not been deployed in a real company.

## Before installing on real machines

1. Sign the exe and MSI files and submit them to Microsoft as a false positive. **Defender and Windows Update remove unsigned builds** (`RUNBOOK.md` section 9).
2. Set your real GitHub/GitLab organisation, domain and contact number in the policy.
3. Tell employees, and have your legal team review section 7.8 of `docs/SPEC.md`.

## Tests

| Command | What it runs |
|---|---|
| `python scripts/dev.py test` | Go vet and tests on a temporary PostgreSQL |
| `python scripts/dev.py agent` | Rust lints and tests, then the real agent against the real server (needs MinGW GCC) |
| `python scripts/dev.py ext` | Extension tests, then real Edge and Chrome |
| `python scripts/dev.py ui e2e` | Dashboard tests with Playwright |

## Documentation

These documents are in Vietnamese.

| File | Contents |
| --- | --- |
| `RUNBOOK.md` | Installing, unlocking machines, recovery, releasing a new version |
| `docs/SPEC.md` | Full specification and acceptance criteria |
| `docs/THREAT_MODEL.md` | What it protects against and what it does not |
| `docs/DECISIONS.md`, `docs/DEVIATIONS.md` | Design decisions and departures from the specification |

## License

[Apache License 2.0](LICENSE)
