# Housekeeping Gmail (CuSToM MUA) — Read-Only Local PHP & SQLite Gmail IMAP Archive

> **Project Status: Pre-Beta**  
> This software is an early **pre-beta** release under active development. Core read-only IMAP archiving, legacy HTML conversion, Housekeeping Radar, and SHA-256 verified backups are working, while UI refinements, edge-case MIME parsing, and additional cleanup helpers are still evolving. Always verify your offline SQLite backups before moving any messages to Gmail's Trash.

**Housekeeping Gmail (CuSToM MUA)** is a lightweight, zero-dependency **PHP + SQLite** localhost email client (Mail User Agent) designed to archive aging Gmail mailboxes oldest-first, convert legacy HTML messages into readable text and sandboxed HTML, verify offline backups with SHA-256 checksums, and build shielded Gmail search queries for safe inbox cleanup.

---

## Why Use Housekeeping Gmail?

Over 15+ years, a personal Gmail account collects tens of thousands of obsolete messages—notifications from shut-down websites, old telecom bills, decade-old monthly statements, and routine correspondence from past work. Deleting them directly inside Gmail risks losing records you might want to look up later.

**Housekeeping Gmail** enforces a simple **"Archive Locally First, Clean Remotely Second"** workflow:
1. Pull emails oldest-first into a fast, searchable local **SQLite** database on your computer.
2. Create atomic, **SHA-256 verified** offline backups on your laptop and an external hard drive.
3. Use the built-in **Housekeeping Radar** to spot top repeat senders and generate protected Gmail search queries so you can review and move clutter to Gmail's Trash safely.

---

## Key Features

* **Strict Read-Only IMAP Sync (`EXAMINE` + `BODY.PEEK`):** Connects to `imap.gmail.com:993` over TLS using OAuth2 (`XOAUTH2`). Never changes `\Seen` read flags, labels, or messages on Gmail.
* **Oldest-First Batch Archiving:** Saves your sync cursor (`last_uid` and `uid_validity`) in SQLite so each click of **Pull Next 50 Oldest** fetches the next chronological batch without duplicates.
* **Legacy HTML & Charset Decoder:** Converts Quoted-Printable, Base64, `Windows-1252`, and `ISO-8859-1` emails into clean UTF-8 plain text alongside sanitized HTML.
* **Sandboxed HTML Viewer:** Displays converted HTML inside a locked-down `<iframe sandbox="">` with remote tracking pixels, scripts, and forms removed.
* **Housekeeping Radar & Top Senders Report:** Groups archived emails by sender address, shows date ranges, and lets you create custom sender or keyword cleanup rules.
* **Shielded Gmail Search Query Builder:** Builds copy-ready Gmail search queries with automatic date cutoffs (`before:YYYY/MM/DD`) and mandatory exclusion shields (`-has:userlabels -is:starred -PAN -ITR -NOC -loan -tax -IEC -customs -deed -certificate`).
* **Dual Offline Backups with SHA-256 Checksums:** Supports both a 1-click in-app atomic snapshot (`VACUUM INTO`) and a standalone PowerShell script (`backup-mail.ps1`) for dual laptop + external HDD backups.

---

## Security & Privacy Design

This tool is built strictly for single-user execution on `localhost`:

* **Private Files Stored Outside Web Root:** OAuth2 credentials (`client_secret.json`), refresh tokens (`token.json`), the SQLite database (`mail.sqlite`), and local backups live in `C:\stuff\mail-data`—completely outside the web server folder.
* **Zero External JavaScript or CDNs:** Enforces `Content-Security-Policy: default-src 'none'; script-src 'none'` on the main interface so untrusted email HTML cannot run scripts.
* **DNS Rebinding & CSRF Protection:** Allows only loopback `Host` headers (`localhost` / `127.0.0.1`), uses `HttpOnly` + `SameSite=Lax` session cookies, and validates constant-time CSRF tokens on every `POST` request.
* **No Passwords Stored:** Authenticates exclusively via Google OAuth2 (`XOAUTH2`) with automatic token refresh.

---

## Folder Structure

Keep application source code and private mailbox data in separate directories:

```text
C:\stuff\www\mail\                 # Public web root (safe to commit to GitHub)
├── index.php                      # Mailbox reader, Housekeeping Radar, and 1-click backup UI
├── auth.php                       # Google OAuth2 login and token refresh handler
├── config.php                     # Security headers, SQLite schema, rules, and backup helpers
├── imap_sync.php                  # Read-only IMAP socket client, MIME parser, and HTML converter
├── README.md                      # Project documentation
└── .gitignore                     # Blocks private tokens, databases, and backups from Git

C:\stuff\mail-data\                # Private storage outside web root (NEVER commit)
├── client_secret.json             # Google Cloud OAuth2 client credentials
├── token.json                     # Auto-generated OAuth2 access & refresh tokens
├── mail.sqlite                    # Local SQLite email archive and cleanup rules
├── last_backup.json               # Backup verification receipt for the UI reminder banner
├── backup-mail.ps1                # Standalone PowerShell dual-backup script
└── backups\                       # Timestamped SQLite snapshots + .sha256 checksum files