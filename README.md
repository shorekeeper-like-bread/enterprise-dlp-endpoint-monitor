# Enterprise DLP: endpoint monitoring

Records and blocks source code leaving company-issued computers. It has three parts: a server with a dashboard, an agent for Windows 11, and an extension for Chrome and Edge.

## Try it (nothing is installed on your machine)

```
python scripts/dev.py demo
```

Open https://127.0.0.1:8444, accept the certificate warning (the certificate is self-signed and only for the demo), then pick a role. 40 simulated machines are sending logs. Press Ctrl+C to stop.

## What it does

- **Logging:** `git push`, copies to USB, compressing and renaming files, web uploads, `scp`, visited web pages, and system changes (software, services, tasks, accounts, DNS, clock, Defender, event log).
- **Remote lock:** a soft lock (covers the screen and keeps open work) and network isolation. A machine that is offline can still be unlocked with a code read over the phone.
- **Automatic lock** when the risk score passes a threshold, even if the machine is unplugged from the network. Off by default.
- **Tamper-evident logs:** each event extends a hash chain, and the head of the chain is kept in storage that cannot be deleted.

It does not log keystrokes, take screenshots, or read chat or email content. Users can see the agent in the system tray.

## Before installing on real machines

1. Sign the exe and MSI files and submit them to Microsoft as a false positive. **Defender and Windows Update remove unsigned builds** (`RUNBOOK.md` section 9).
2. Set your real GitHub/GitLab organisation, domain and contact number in the policy.
3. Have your legal team review section 7.8 of `docs/SPEC.md`.

## Documentation

These documents are in Vietnamese.

| File | Contents |
| --- | --- |
| `RUNBOOK.md` | Installing, unlocking machines, recovery, releasing a new version |
| `docs/SPEC.md` | Full specification and acceptance criteria |
| `docs/THREAT_MODEL.md` | What it protects against and what it does not |
| `docs/DECISIONS.md`, `docs/DEVIATIONS.md` | Design decisions and departures from the specification |
