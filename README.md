# takehome-check

> **A recruiter sent you a repo. Check it before you run it.**

[![CI](https://github.com/sharmao07/takehome-check/actions/workflows/ci.yml/badge.svg)](https://github.com/sharmao07/takehome-check/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Node >= 18](https://img.shields.io/badge/Node-%3E%3D18-339933.svg)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](./package.json)

Fake interview coding tests (such as the **Contagious Interview** campaign active since 2022) hide stealers inside `package.json` `postinstall` scripts, `.vscode/tasks.json` `folderOpen` auto-run hooks, and off-screen padded lines so running `npm install` or opening the folder in VS Code runs malicious code immediately.

**`takehome-check`** scans a repo completely locally (zero uploads, never executes code) and answers in plain words: **`STOP`**, **`CHECK`**, or **`OK`**.

## Quick Start

```bash
# CLI (zero dependencies, Node >= 18)
npx takehome-check ./repo
npx takehome-check ./repo --json

# Or run locally from clone
git clone https://github.com/sharmao07/takehome-check.git
cd takehome-check
npm test
node bin/takehome-check.js /path/to/repo
```

### Exit Codes
- `0` — `OK` (no obvious red flags found; still not a guarantee — prefer Codespaces or a throwaway VM)
- `1` — `CHECK` (review flagged items before running)
- `2` — `STOP` (do not run `npm install` or open in VS Code on your main machine)
- `3` — Unreadable folder

## Recruiter Red-Flag Checklist

Before running anything, watch out if the recruiter:
- Refuses a quick video call before asking you to run code.
- Sends a repo that was created recently or has only one commit.
- Rushes you to run `npm install` or open the folder in VS Code right now.
- Pushes you to fix an "error" by running a shell command pasted in chat.

Safe reply:
> Thanks for sending over the take-home repo. For security reasons, I do not run external repositories directly on my primary machine. Would you be okay with me completing and demoing it inside a throwaway GitHub Codespace (or a clean VM)?

## Rules (`TH001`–`TH008`)

| Rule | Level | What It Catches |
|---|---|---|
| `TH001` | STOP / CHECK | `package.json` lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`, `prepublish`, `prepack`) — `STOP` if downloading, `CHECK` if local |
| `TH002` | STOP | `.vscode/tasks.json` / `launch.json` with `folderOpen` auto-run |
| `TH003` | STOP / CHECK | Pipe-to-shell (`curl \| sh`, `wget \| bash`, PowerShell `iwr \| iex`, `DownloadString`/`IEX`) — `CHECK` in docs, `STOP` in code |
| `TH004` | STOP / CHECK | Lines > 600 chars hiding `eval`/`Function`/`child_process` or base64 blobs, or base64 decode-and-run |
| `TH005` | STOP | Sensitive paths (`~/.ssh`, `.aws/credentials`, `.env`, `wallet.dat`, `Login Data`, `id_rsa`, `solana/id.json`, `gcloud`) acted on (ignores negations like *"never read .env"*) |
| `TH006` | CHECK | Dependencies pulled outside npm (`git+`, `github:`, `http:`, `https:`, `file:`) |
| `TH007` | CHECK | `setup.py` / `pyproject.toml` calling `os.system`, `subprocess`, `urllib`, `requests`, `socket`, or `exec` |
| `TH008` | CHECK | `.husky/` hooks or `devcontainer.json` commands that download code |

> **Honest caveat:** Verdicts say `STOP` / `CHECK` / `OK` — never `"MALWARE FOUND"`. A clean result is not a guarantee of safety. Always use a throwaway environment or GitHub Codespaces for untrusted interview repos.

## License

MIT — Copyright (c) 2026 sharmao07
