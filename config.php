<?php
declare(strict_types=1);

// Block direct browser access to config.php
if (!defined('MUA_APP')) {
    http_response_code(403);
    exit('Forbidden');
}

// Strict loopback Host header check to block DNS rebinding attacks
$allowedHosts = ['localhost', '127.0.0.1', 'localhost:8080', '127.0.0.1:8080'];
$currentHost = $_SERVER['HTTP_HOST'] ?? '';
if (!in_array($currentHost, $allowedHosts, true)) {
    http_response_code(403);
    exit('Forbidden host');
}

// Harden session cookies before starting the session
if (session_status() === PHP_SESSION_NONE) {
    ini_set('session.use_strict_mode', '1');
    ini_set('session.cookie_httponly', '1');
    ini_set('session.cookie_samesite', 'Lax');
    session_start();
}

// Private storage outside the C:\stuff\www web root
define('MUA_DATA_DIR', 'C:\\stuff\\mail-data');
define('MUA_CLIENT_SECRET_FILE', MUA_DATA_DIR . '\\client_secret.json');
define('MUA_TOKEN_FILE', MUA_DATA_DIR . '\\token.json');
define('MUA_DB_FILE', MUA_DATA_DIR . '\\mail.sqlite');
define('MUA_BACKUP_DIR', MUA_DATA_DIR . '\\backups');
define('MUA_EXT_BACKUP_DIR', 'E:\\Housekeeping-Gmail-Backups');
define('MUA_BACKUP_STATUS_FILE', MUA_DATA_DIR . '\\last_backup.json');

// Oldest-first batch size per sync run
define('MUA_BATCH_SIZE', 50);

// Skip downloading bodies larger than 512 KB
define('MUA_MAX_TEXT_BYTES', 524288);

// Custom category rules (evaluated top to bottom; first match wins)
$MUA_CATEGORY_RULES = [
    'Receipts' => [
        'keywords' => ['receipt', 'invoice', 'order #', 'order confirmation', 'payment received', 'billing', 'tax invoice', 'overdue'],
        'senders'  => ['billing@', 'receipts@', 'invoice@', 'orders@'],
    ],
    'Alerts' => [
        'keywords' => ['security alert', 'verification code', 'one-time password', 'otp', 'new sign-in', 'password reset', 'statement is ready'],
        'senders'  => ['no-reply@accounts.google.com', 'security@', 'alerts@'],
    ],
    'Newsletters' => [
        'match_unsubscribe_header' => true,
        'keywords' => ['unsubscribe', 'newsletter', 'weekly digest', 'view in browser'],
        'senders'  => ['newsletter@', 'digest@', 'updates@'],
    ],
];

// Ensure private directory exists
if (!is_dir(MUA_DATA_DIR)) {
    mkdir(MUA_DATA_DIR, 0700, true);
}

/**
 * Send defensive HTTP security headers on every response.
 */
function mua_send_security_headers(): void
{
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header("Content-Security-Policy: default-src 'none'; script-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
}

/**
 * Safe HTML output escaping.
 */
function mua_e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * Generate or return the session CSRF token.
 */
function mua_csrf_token(): string
{
    if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

/**
 * Verify a submitted CSRF token in constant time.
 */
function mua_verify_csrf(?string $submitted): bool
{
    if (!is_string($submitted) || empty($_SESSION['csrf_token'])) {
        return false;
    }
    return hash_equals($_SESSION['csrf_token'], $submitted);
}

/**
 * Connect to SQLite and auto-create or migrate tables safely.
 */
function mua_get_db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $pdo = new PDO('sqlite:' . MUA_DB_FILE, null, null, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);

    $pdo->exec('PRAGMA journal_mode = WAL;');
    $pdo->exec('PRAGMA busy_timeout = 5000;');

    $pdo->exec('
        CREATE TABLE IF NOT EXISTS sync_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            email TEXT NOT NULL DEFAULT "",
            uid_validity INTEGER NOT NULL DEFAULT 0,
            last_uid INTEGER NOT NULL DEFAULT 0,
            total_remote INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL DEFAULT "",
            rules_seeded INTEGER NOT NULL DEFAULT 0
        );
    ');

    $stateCols = array_column($pdo->query('PRAGMA table_info(sync_state)')->fetchAll(), 'name');
    if (!in_array('rules_seeded', $stateCols, true)) {
        $pdo->exec('ALTER TABLE sync_state ADD COLUMN rules_seeded INTEGER NOT NULL DEFAULT 0;');
    }

    $pdo->exec('
        INSERT OR IGNORE INTO sync_state (id, email, uid_validity, last_uid, total_remote, updated_at, rules_seeded)
        VALUES (1, "", 0, 0, 0, "", 0);
    ');

    $pdo->exec('
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            uid INTEGER NOT NULL UNIQUE,
            message_id TEXT NOT NULL DEFAULT "",
            sender TEXT NOT NULL DEFAULT "",
            recipient TEXT NOT NULL DEFAULT "",
            subject TEXT NOT NULL DEFAULT "(No Subject)",
            sent_at TEXT NOT NULL DEFAULT "",
            body_text TEXT NOT NULL DEFAULT "",
            body_html TEXT NOT NULL DEFAULT "",
            category TEXT NOT NULL DEFAULT "Inbox",
            is_read INTEGER NOT NULL DEFAULT 0,
            is_complex_skipped INTEGER NOT NULL DEFAULT 0,
            skip_reason TEXT NOT NULL DEFAULT "",
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
    ');

    $cols = $pdo->query('PRAGMA table_info(messages)')->fetchAll();
    $colNames = array_column($cols, 'name');
    if (!in_array('body_html', $colNames, true)) {
        $pdo->exec('ALTER TABLE messages ADD COLUMN body_html TEXT NOT NULL DEFAULT "";');
    }

    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_messages_category ON messages(category);');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_messages_is_read ON messages(is_read);');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_messages_uid ON messages(uid);');

    $pdo->exec('
        CREATE TABLE IF NOT EXISTS cleanup_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tier_label TEXT NOT NULL DEFAULT "Custom Rule",
            rule_type TEXT NOT NULL DEFAULT "keyword",
            pattern TEXT NOT NULL,
            min_age_years INTEGER NOT NULL DEFAULT 10,
            use_shield INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
    ');

    $seeded = (int)$pdo->query('SELECT rules_seeded FROM sync_state WHERE id = 1')->fetchColumn();
    if ($seeded === 0) {
        $seedStmt = $pdo->prepare('
            INSERT INTO cleanup_rules (tier_label, rule_type, pattern, min_age_years, use_shield)
            VALUES (:tier, :type, :pattern, :age, :shield)
        ');
        $starterRules = [
            ['Tier 1: Social Noise', 'sender', 'facebookmail.com', 5, 1],
            ['Tier 2: Defunct Services', 'sender', 'tatatel.co.in', 8, 1],
            ['Tier 3: Old Bank/Broker', 'keyword', 'Email Statement of your HDFC Bank Account', 10, 1],
            ['Tier 4: Closed Business', 'keyword', '28 Pc Filter Kit', 10, 1],
        ];
        foreach ($starterRules as $r) {
            $seedStmt->execute([
                ':tier'    => $r[0],
                ':type'    => $r[1],
                ':pattern' => $r[2],
                ':age'     => $r[3],
                ':shield'  => $r[4],
            ]);
        }
        $pdo->exec('UPDATE sync_state SET rules_seeded = 1 WHERE id = 1;');
    }

    return $pdo;
}

/**
 * Assign a custom category based on $MUA_CATEGORY_RULES.
 */
function mua_classify_email(string $sender, string $subject, bool $hasUnsubscribeHeader): string
{
    global $MUA_CATEGORY_RULES;

    $senderLower = mb_strtolower($sender, 'UTF-8');
    $subjectLower = mb_strtolower($subject, 'UTF-8');

    foreach ($MUA_CATEGORY_RULES as $category => $rules) {
        if (!empty($rules['match_unsubscribe_header']) && $hasUnsubscribeHeader) {
            return $category;
        }

        if (!empty($rules['senders']) && is_array($rules['senders'])) {
            foreach ($rules['senders'] as $pattern) {
                if (str_contains($senderLower, mb_strtolower($pattern, 'UTF-8'))) {
                    return $category;
                }
            }
        }

        if (!empty($rules['keywords']) && is_array($rules['keywords'])) {
            foreach ($rules['keywords'] as $keyword) {
                if (str_contains($subjectLower, mb_strtolower($keyword, 'UTF-8'))) {
                    return $category;
                }
            }
        }
    }

    return 'Inbox';
}

/**
 * Extract a normalized lowercase email address from a From header string.
 */
function mua_extract_email_address(string $rawSender): string
{
    $rawSender = trim($rawSender);
    if ($rawSender === '') {
        return '(unknown)';
    }

    if (preg_match('/<([^<>\s]+@[^<>\s]+)>/', $rawSender, $m)) {
        return mb_strtolower(trim($m[1]), 'UTF-8');
    }

    if (preg_match('/([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})/', $rawSender, $m)) {
        return mb_strtolower(trim($m[1]), 'UTF-8');
    }

    return mb_strtolower($rawSender, 'UTF-8');
}

/**
 * Build a copy-ready, shielded Gmail search query for a cleanup rule.
 */
function mua_build_shielded_gmail_query(array $rule): string
{
    $type = (string)($rule['rule_type'] ?? 'keyword');
    $rawPattern = trim((string)($rule['pattern'] ?? ''));
    $cleanPattern = str_replace('"', '', $rawPattern);
    $minAge = max(0, (int)($rule['min_age_years'] ?? 10));
    $useShield = (int)($rule['use_shield'] ?? 1) === 1;

    $parts = [];
    if ($type === 'sender') {
        $parts[] = 'from:("' . $cleanPattern . '")';
    } else {
        $parts[] = '"' . $cleanPattern . '"';
    }

    if ($minAge > 0) {
        $cutoff = gmdate('Y/m/d', strtotime("-{$minAge} years"));
        $parts[] = 'before:' . $cutoff;
    }

    if ($useShield) {
        $parts[] = '-has:userlabels -is:starred -PAN -ITR -NOC -loan -tax -IEC -customs -deed -certificate';
    }

    return implode(' ', $parts);
}

/**
 * Locate the External HDD backup directory if mounted.
 */
function mua_find_external_backup_dir(): ?string
{
    $configuredDrive = substr(MUA_EXT_BACKUP_DIR, 0, 3);
    if (is_dir($configuredDrive)) {
        return MUA_EXT_BACKUP_DIR;
    }

    foreach (range('D', 'Z') as $letter) {
        $probe = "{$letter}:\\Housekeeping-Gmail-Backups";
        if (is_dir($probe)) {
            return $probe;
        }
    }

    return null;
}

/**
 * Check whether the local SQLite archive needs a fresh backup.
 */
function mua_get_backup_status(int $currentArchivedCount, int $currentLastUid): array
{
    $receipt = null;
    if (is_file(MUA_BACKUP_STATUS_FILE)) {
        $raw = (string)file_get_contents(MUA_BACKUP_STATUS_FILE);
        $raw = preg_replace('/^\xEF\xBB\xBF/', '', $raw) ?? $raw;
        $decoded = json_decode($raw, true);
        if (is_array($decoded)) {
            $receipt = $decoded;
        }
    }

    if ($currentArchivedCount === 0) {
        return [
            'needs_backup' => false,
            'reason'       => '',
            'receipt'      => $receipt,
        ];
    }

    if ($receipt === null) {
        return [
            'needs_backup' => true,
            'reason'       => "You have {$currentArchivedCount} archived emails and no verified backup yet.",
            'receipt'      => null,
        ];
    }

    $backedCount = (int)($receipt['archived_count'] ?? 0);
    $backedUid = (int)($receipt['last_uid'] ?? 0);

    if ($currentArchivedCount > $backedCount || $currentLastUid > $backedUid) {
        $delta = max(0, $currentArchivedCount - $backedCount);
        $detail = $delta > 0 ? "{$delta} new emails pulled" : "archive updated";
        return [
            'needs_backup' => true,
            'reason'       => "Archive changed since last backup ({$detail}). Back up before deleting anything on Gmail.",
            'receipt'      => $receipt,
        ];
    }

    return [
        'needs_backup' => false,
        'reason'       => '',
        'receipt'      => $receipt,
    ];
}

/**
 * Create an atomic SQLite snapshot using VACUUM INTO, verify its SHA-256 hash,
 * copy to the External HDD if plugged in, and record last_backup.json.
 */
function mua_run_local_backup(): array
{
    $pdo = mua_get_db();

    if (!is_dir(MUA_BACKUP_DIR)) {
        mkdir(MUA_BACKUP_DIR, 0700, true);
    }

    $timestamp = gmdate('Ymd-His');
    $backupName = "mail-archive-{$timestamp}.sqlite";
    $localDest = MUA_BACKUP_DIR . '\\' . $backupName;
    $localHashFile = $localDest . '.sha256';

    // Atomic SQLite snapshot (merges WAL safely without blocking readers)
    $quotedPath = $pdo->quote($localDest);
    $pdo->exec("VACUUM INTO {$quotedPath}");

    if (!is_file($localDest)) {
        throw new RuntimeException('Failed to create atomic SQLite backup snapshot.');
    }

    $sha256 = hash_file('sha256', $localDest);
    if ($sha256 === false) {
        throw new RuntimeException('Failed to compute SHA-256 checksum for backup.');
    }

    file_put_contents($localHashFile, "{$sha256} *{$backupName}\r\n", LOCK_EX);

    // Re-read and verify local snapshot checksum
    if (!hash_equals($sha256, (string)hash_file('sha256', $localDest))) {
        throw new RuntimeException('Local backup SHA-256 verification failed!');
    }

    $archivedCount = (int)$pdo->query('SELECT COUNT(*) FROM messages')->fetchColumn();
    $lastUid = (int)$pdo->query('SELECT last_uid FROM sync_state WHERE id = 1')->fetchColumn();
    $sizeBytes = (int)filesize($localDest);

    // Copy to External HDD if connected
    $extCopied = false;
    $extDestPath = '';
    $extDir = mua_find_external_backup_dir();

    if ($extDir !== null) {
        if (!is_dir($extDir)) {
            mkdir($extDir, 0700, true);
        }
        $extDest = $extDir . '\\' . $backupName;
        $extHashFile = $extDest . '.sha256';

        if (!@copy($localDest, $extDest)) {
            throw new RuntimeException("Laptop backup succeeded, but copying to External HDD ({$extDir}) failed.");
        }
        @copy($localHashFile, $extHashFile);

        $extHash = (string)hash_file('sha256', $extDest);
        if (!hash_equals($sha256, $extHash)) {
            @unlink($extDest);
            throw new RuntimeException('External HDD copy failed SHA-256 verification and was removed.');
        }

        $extCopied = true;
        $extDestPath = $extDest;
    }

    $receipt = [
        'backed_up_at_utc'    => gmdate('Y-m-d H:i:s'),
        'backup_file'         => $backupName,
        'laptop_path'         => $localDest,
        'external_hdd_copied' => $extCopied,
        'external_path'       => $extDestPath,
        'sha256'              => $sha256,
        'size_bytes'          => $sizeBytes,
        'archived_count'      => $archivedCount,
        'last_uid'            => $lastUid,
        'source'              => 'WebUI',
    ];

    $json = json_encode($receipt, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    if ($json !== false) {
        file_put_contents(MUA_BACKUP_STATUS_FILE, $json, LOCK_EX);
    }

    $shortHash = substr($sha256, 0, 16) . '...';
    $msg = "Backup verified (SHA-256: {$shortHash}) saved to laptop ({$backupName}). ";
    $msg .= $extCopied
        ? "Dual copy also verified on External HDD ({$extDestPath})."
        : "External HDD not detected — plug it in and click Backup again whenever ready for your second copy.";

    return [
        'message' => $msg,
        'receipt' => $receipt,
    ];
}