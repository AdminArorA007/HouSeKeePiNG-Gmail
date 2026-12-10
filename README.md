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
├── SETUP.md                       # Step-by-step installation & Google OAuth2 setup guide
├── README.md                      # Project overview and architecture documentation
├── LICENSE                        # MIT License
└── .gitignore                     # Blocks private tokens, databases, and backups from Git

C:\stuff\mail-data\                # Private storage outside web root (NEVER commit)
├── client_secret.json             # Google Cloud OAuth2 client credentials
├── token.json                     # Auto-generated OAuth2 access & refresh tokens
├── mail.sqlite                    # Local SQLite email archive and cleanup rules
├── last_backup.json               # Backup verification receipt for the UI reminder banner
├── backup-mail.ps1                # Standalone PowerShell dual-backup script
└── backups\                       # Timestamped SQLite snapshots + .sha256 checksum files
```

---

## Quick Setup

See **[SETUP.md](SETUP.md)** for full step-by-step instructions.

1. **Requirements:** PHP 8.1+ (`pdo_sqlite`, `openssl`, `curl`, `mbstring`, `dom`, `iconv`) running on a local web server bound to `127.0.0.1` (`localhost`).
2. **Private Directory:** Create `C:\stuff\mail-data` outside your web root.
3. **Google OAuth2:** Enable the **Gmail API** in Google Cloud Console, create a Web Application OAuth2 Client ID with redirect URI `http://localhost/mail/auth.php`, and save the downloaded credentials as `C:\stuff\mail-data\client_secret.json`.
4. **Authorize & Sync:** Open `http://localhost/mail/auth.php` to connect your account, then pull your oldest emails in 50-message batches from `index.php`.

---

## Safe Housekeeping Workflow

1. **Archive & Verify Backups First:** Pull batches locally, connect your external hard drive (`E:\Housekeeping-Gmail-Backups`), and click **Backup Archive** (or run `backup-mail.ps1`) to create SHA-256 verified copies.
2. **Inspect Top Senders:** Open the **Housekeeping Radar** tab to review your highest-volume senders and add custom sender or keyword rules.
3. **Spot-Check in Gmail:** Copy a rule's shielded search query into Gmail and inspect the **newest 5 and oldest 5** matching emails.
4. **Move to Trash Only:** Move verified batches to Gmail's **Trash** without emptying Trash immediately—keeping Google's 30-day safety window alongside your dual offline SQLite backups.

---

## Pre-Beta Notes

* Expect incremental updates to database schema helpers, MIME attachment handling, and search filter controls as real-world archival testing progresses.
* Your local `mail.sqlite` archive and timestamped `backups/` snapshots remain portable standard SQLite 3 files regardless of future UI changes.

---

## License

[MIT License](LICENSE) — free to use, inspect, and adapt for personal email archiving.
