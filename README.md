# Pi Security Scanner

A [Pi](https://github.com/earendil-works/pi) extension that combines runtime
guardrails with static scanning for JavaScript and TypeScript extensions.

The scanner uses pattern-based checks to highlight potentially risky code. It
does not execute scanned code and is not a substitute for a full security
review.

## Install

Install the published package from Pi:

```bash
pi install npm:@josecarlos61/security-scanner
```

## Commands

### `/security-scan`

Scan extensions and packages configured for the current Pi setup:

```text
/security-scan
```

To include another local file or directory in the scan:

```text
/security-scan path\to\extension
```

The scan also includes the configured Pi extension/package locations and
recursively scans JavaScript and TypeScript files in
`~/.pi/agent/npm/node_modules`, including nested dependencies. It skips `.git`
directories and excludes its own installed package. It does not execute
scanned files. Findings are listed by severity with file and line information.

Scan a public GitHub repository's default branch:

```text
/security-scan https://github.com/owner/repository
```

Or scan a single-segment branch or tag:

```text
/security-scan https://github.com/owner/repository/tree/ref
```

GitHub scans use the read-only GitHub API and download source files without
cloning or executing repository code. Private repositories are not supported.
To avoid reporting partial scans as clean, a scan fails if GitHub truncates the
file listing or a repository exceeds any of these limits:

- 5,000 source files
- 1 MiB per file
- 256 MiB total source

Download progress and results appear in the status line and scanner widget.

### `/security-shield`

Toggle runtime confirmations for suspicious operations. The shield is enabled
by default, and its setting is saved in `~/.pi/agent/security-scanner.json`.
Toggle it with `/security-shield` or `Ctrl+Alt+S`.
When enabled, it asks before:

- Using `curl` or `wget` with unencrypted `http://`
- Running `git push`
- Running `nc` or `ncat`
- Redirecting shell output into `/etc/` or `~/.ssh/`
- Writing or editing `.env` files, `.ssh/`, `.git/config`, or
  `package-lock.json`

If Pi cannot show a confirmation prompt, the suspicious operation is blocked.

## Development

Run the extension directly from this checkout:

```powershell
pi -e .\src\index.js
```

Run the test suite:

```bash
npm test
```

## UI

The extension displays shield state and scan progress in the status line.
Detailed scan findings appear in a widget. It does not show startup or
successful-scan toast notifications.
