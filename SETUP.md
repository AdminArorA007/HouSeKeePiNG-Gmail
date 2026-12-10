# Setup & Safe Housekeeping Guide — Housekeeping Gmail (CuSToM MUA)

This guide walks through setting up **Housekeeping Gmail (CuSToM MUA)** on Windows `localhost` and running the **Strict Vigilance** archival and cleanup workflow.

---

## 1. Prerequisites

* **PHP 8.1 or newer** with these extensions enabled in `php.ini`:
  * `pdo_sqlite`
  * `openssl`
  * `curl`
  * `mbstring`
  * `dom`
  * `iconv`
* **Local Web Server:** Apache, Nginx, Caddy, Laragon, or PHP's built-in server bound strictly to `127.0.0.1` (`localhost`).
* **PowerShell 5.1+** (built into Windows) if you want to run `backup-mail.ps1` outside the browser.

---

## 2. Create Private Data Directory Outside Web Root

Create `C:\stuff\mail-data` **outside** your web server folder (`C:\stuff\www\mail`) so OAuth2 tokens, SQLite databases, and backups are never reachable over HTTP:

```powershell
New-Item -ItemType Directory -Path "C:\stuff\mail-data" -Force
```

---

## 3. Configure Google OAuth2 Credentials

1. Open the [Google Cloud Console](https://console.cloud.google.com/) and create a new project.
2. Go to **APIs & Services → Library**, search for **Gmail API**, and click **Enable**.
3. Open **APIs & Services → OAuth consent screen**, configure your app, and add your Gmail address under **Test users**.
4. Go to **APIs & Services → Credentials → Create Credentials → OAuth client ID**:
   * **Application type:** `Web application`
   * **Authorized redirect URIs:** `http://localhost/mail/auth.php` *(adjust the folder or port if yours differs)*
5. Download the JSON file, rename it to `client_secret.json`, and place it at:
   ```text
   C:\stuff\mail-data\client_secret.json
   ```

---

## 4. Connect & Archive Your First Batch

1. Open `http://localhost/mail/auth.php` in your browser and click **Connect Gmail with Google OAuth2**.
2. Once authorized, click **Open Inbox**, enter your Gmail address, and click **Pull Next 50 Oldest**.
3. If older HTML emails are flagged as skipped during initial fetch, click **Convert Skipped** in the top bar to decode and archive them cleanly.

---

## 5. Safe Housekeeping Workflow ("Strict Vigilance")

1. **Archive & Verify Backups First:** Pull batches locally, plug in your external drive (`E:\Housekeeping-Gmail-Backups`), and click **Backup Archive** (or run `backup-mail.ps1`) until the **SHA-256** verification succeeds.
2. **Inspect Top Senders:** Open the **Housekeeping Radar** tab to spot your highest-volume repeat senders and add custom sender or keyword rules.
3. **Spot-Check in Gmail:** Copy a rule's shielded search query, paste it into Gmail's search bar, and inspect the **newest 5 and oldest 5** matching messages.
4. **Move to Trash Only:** Move verified batches to Gmail's **Trash** without emptying Trash immediately—preserving Google's 30-day recovery window alongside your dual offline SQLite backups.
