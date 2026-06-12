# PF-ECA — Process Forensics & Execution Chain Analyzer

A Linux-based forensic monitoring tool written in C that tracks running processes, builds process lineage trees, and detects anomalous execution chains in real time.

## Features

- Monitors `/proc` to enumerate all running processes
- Builds parent–child process lineage trees
- Detects 5 categories of suspicious behavior:
  - **Download-Execute chains** — e.g. `wget`/`curl` spawning a shell
  - **Orphan processes** — processes whose parent has died unexpectedly
  - **Fork bombs** — rapid PID proliferation from a single parent
  - **Privilege escalation hints** — unexpected UID/EUID transitions
  - **Shell-to-interpreter patterns** — shell spawning scripting engines
- Outputs structured JSON logs (`events.json`) for downstream SIEM ingestion
- Supports both continuous monitor mode and single-PID lineage query mode

## Build

```bash
gcc -Wall -O2 -o pf-eca pf_eca.c
```

## Usage

```bash
sudo ./pf-eca              # continuous monitor mode
./pf-eca --pid <PID>       # query lineage of a specific PID
```

## Output

Anomaly events are written to `events.json` in structured JSON format, suitable for ingestion into Splunk, Wazuh, or any SIEM.

Example event:
```json
{
  "timestamp": "...",
  "rule": "DOWNLOAD_EXECUTE",
  "pid": 1234,
  "exe": "/usr/bin/bash",
  "parent_pid": 1200,
  "parent_exe": "/usr/bin/wget",
  "cmdline": "bash -c ..."
}
```

## Requirements

- Linux (reads `/proc` filesystem)
- GCC
- `sudo` / root for full process visibility

## Tech Stack

- **Language:** C (single-file implementation)
- **Platform:** Linux (Kali Linux tested)
- **Output format:** JSON

## Author

Zcypher — BS Cybersecurity, Superior University Lahore  
Final Year Project | Process Forensics & Execution Chain Analyzer
