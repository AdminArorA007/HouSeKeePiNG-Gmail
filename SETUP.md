Setup Guide
1. Prerequisites
PHP 8.1 or newer with these extensions enabled: pdo_sqlite, openssl, curl, mbstring, dom, and iconv.

A local web server (Apache, Nginx, Caddy, Laragon, or PHP's built-in server bound to 127.0.0.1).

PowerShell 5.1+ (included in Windows) if using backup-mail.ps1.

2. Create Google OAuth2 Credentials
Open the Google Cloud Console and create a project.

Enable the Gmail API so OAuth2 mail scopes are available.

Configure the OAuth consent screen and add your Gmail address under Test users.

Create OAuth 2.0 Client ID credentials (Web application) and add your local callback URL under Authorized redirect URIs:

http://localhost/mail/auth.php (update the path if you use a different folder or port).

Download the JSON credentials file, rename it to client_secret.json, and save it to C:\stuff\mail-data\client_secret.json.

3. Connect & Archive Your First Batch
Visit http://localhost/mail/auth.php in your browser and click Connect Gmail with Google OAuth2.

Click Open Inbox, enter your Gmail address, and click Pull Next 50 Oldest.

If any older HTML messages are marked as skipped during initial sync, click Convert Skipped in the filter bar to decode and store them.

Safe Housekeeping Workflow
Archive & Verify Backups First: Pull batches locally, connect your external hard drive (E:\Housekeeping-Gmail-Backups), and click Backup Archive (or run backup-mail.ps1) to create SHA-256 verified copies.

Inspect Top Senders: Open the Housekeeping Radar tab to review your highest-volume senders and add custom sender or keyword rules.

Spot-Check in Gmail: Copy a rule's shielded search query into Gmail and inspect the newest 5 and oldest 5 matching emails.

Move to Trash Only: Move verified batches to Gmail's Trash without emptying Trash immediately—keeping Google's 30-day safety window alongside your dual offline SQLite backups.

Pre-Beta Notes
Expect incremental updates to database schema helpers, MIME attachment handling, and search filter controls as real-world archival testing progresses.

Your local mail.sqlite archive and timestamped backups/ snapshots remain portable standard SQLite 3 files regardless of future UI changes.

License
MIT License — free to use, inspect, and adapt for personal email archiving.