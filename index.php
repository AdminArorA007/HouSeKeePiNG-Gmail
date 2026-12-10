<?php
declare(strict_types=1);

define('MUA_APP', true);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/imap_sync.php';

$pdo = mua_get_db();

// Isolated endpoint to serve sanitized HTML inside a locked-down <iframe sandbox="">
if (isset($_GET['raw_html'])) {
    $rawId = max(0, (int)$_GET['raw_html']);
    header('Content-Type: text/html; charset=UTF-8');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: SAMEORIGIN');
    header('Referrer-Policy: no-referrer');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'");

    if ($rawId <= 0) {
        http_response_code(400);
        exit('Invalid message ID.');
    }

    $stmt = $pdo->prepare('SELECT body_html FROM messages WHERE id = :id');
    $stmt->execute([':id' => $rawId]);
    $htmlContent = (string)($stmt->fetchColumn() ?: '');

    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">'
        . '<style>body{font-family:system-ui,-apple-system,sans-serif;font-size:14px;line-height:1.55;color:#1f2328;margin:0;padding:1rem;word-wrap:break-word;}img{max-width:100%;height:auto;}table{max-width:100%;}</style>'
        . '</head><body>' . $htmlContent . '</body></html>';
    exit;
}

mua_send_security_headers();

$isConnected = is_file(MUA_TOKEN_FILE);

$allowedTiers = [
    'Tier 1: Social Noise',
    'Tier 2: Defunct Services',
    'Tier 3: Old Bank/Broker',
    'Tier 4: Closed Business',
    'Custom Rule',
];

// Handle POST actions
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!mua_verify_csrf($_POST['csrf_token'] ?? null)) {
        http_response_code(403);
        exit('Invalid CSRF token. Please reload and try again.');
    }

    $action = (string)($_POST['action'] ?? '');

    if ($action === 'sync_batch') {
        $gmailAddress = trim((string)($_POST['gmail_address'] ?? ''));
        try {
            $result = mua_sync_next_batch($gmailAddress);
            $_SESSION['flash_ok'] = $result['message'];
        } catch (Throwable $e) {
            $_SESSION['flash_err'] = $e->getMessage();
        }
        header('Location: index.php');
        exit;
    }

    if ($action === 'convert_skipped') {
        $gmailAddress = trim((string)($_POST['gmail_address'] ?? ''));
        try {
            $result = mua_convert_skipped_emails($gmailAddress);
            $_SESSION['flash_ok'] = $result['message'];
        } catch (Throwable $e) {
            $_SESSION['flash_err'] = $e->getMessage();
        }
        header('Location: index.php');
        exit;
    }

    if ($action === 'run_backup') {
        $returnTab = (string)($_POST['return_tab'] ?? 'All');
        if (!in_array($returnTab, ['All', 'Inbox', 'Receipts', 'Alerts', 'Newsletters', 'Skipped', 'Housekeeping'], true)) {
            $returnTab = 'All';
        }
        try {
            $result = mua_run_local_backup();
            $_SESSION['flash_ok'] = $result['message'];
        } catch (Throwable $e) {
            $_SESSION['flash_err'] = 'Backup error: ' . $e->getMessage();
        }
        header('Location: index.php' . ($returnTab !== 'All' ? '?tab=' . urlencode($returnTab) : ''));
        exit;
    }

    if ($action === 'toggle_read') {
        $msgId = (int)($_POST['message_id'] ?? 0);
        if ($msgId > 0) {
            $stmt = $pdo->prepare('UPDATE messages SET is_read = CASE WHEN is_read = 1 THEN 0 ELSE 1 END WHERE id = :id');
            $stmt->execute([':id' => $msgId]);
        }
        $returnQuery = (string)($_POST['return_query'] ?? '');
        header('Location: index.php' . ($returnQuery !== '' ? '?' . ltrim($returnQuery, '?') : ''));
        exit;
    }

    if ($action === 'add_rule') {
        $ruleType = (string)($_POST['rule_type'] ?? 'keyword');
        if (!in_array($ruleType, ['keyword', 'sender'], true)) {
            $ruleType = 'keyword';
        }

        $pattern = preg_replace('/[\r\n\0]+/', '', trim((string)($_POST['pattern'] ?? ''))) ?? '';
        $pattern = mb_substr($pattern, 0, 200, 'UTF-8');

        $tierLabel = (string)($_POST['tier_label'] ?? 'Custom Rule');
        if (!in_array($tierLabel, $allowedTiers, true)) {
            $tierLabel = 'Custom Rule';
        }

        $minAge = max(0, min(50, (int)($_POST['min_age_years'] ?? 10)));
        $useShield = isset($_POST['use_shield']) ? 1 : 0;

        if ($pattern === '') {
            $_SESSION['flash_err'] = 'Please enter a sender address, domain, or keyword phrase for the rule.';
        } else {
            $stmt = $pdo->prepare('
                INSERT INTO cleanup_rules (tier_label, rule_type, pattern, min_age_years, use_shield)
                VALUES (:tier, :type, :pattern, :age, :shield)
            ');
            $stmt->execute([
                ':tier'    => $tierLabel,
                ':type'    => $ruleType,
                ':pattern' => $pattern,
                ':age'     => $minAge,
                ':shield'  => $useShield,
            ]);
            $_SESSION['flash_ok'] = "Cleanup rule added for \"{$pattern}\" and shielded Gmail query generated.";
        }
        header('Location: index.php?tab=Housekeeping');
        exit;
    }

    if ($action === 'delete_rule') {
        $ruleId = max(0, (int)($_POST['rule_id'] ?? 0));
        if ($ruleId > 0) {
            $stmt = $pdo->prepare('DELETE FROM cleanup_rules WHERE id = :id');
            $stmt->execute([':id' => $ruleId]);
            $_SESSION['flash_ok'] = 'Cleanup rule removed.';
        }
        header('Location: index.php?tab=Housekeeping');
        exit;
    }
}

$flashOk = (string)($_SESSION['flash_ok'] ?? '');
$flashErr = (string)($_SESSION['flash_err'] ?? '');
unset($_SESSION['flash_ok'], $_SESSION['flash_err']);

// Load sync cursor state
$syncState = $pdo->query('SELECT * FROM sync_state WHERE id = 1')->fetch() ?: [];
$savedEmail = (string)($syncState['email'] ?? '');
$lastUid = (int)($syncState['last_uid'] ?? 0);
$totalRemote = (int)($syncState['total_remote'] ?? 0);
$updatedAt = (string)($syncState['updated_at'] ?? '');

// Query filters
$allowedTabs = ['All', 'Inbox', 'Receipts', 'Alerts', 'Newsletters', 'Skipped', 'Housekeeping'];
$activeTab = (string)($_GET['tab'] ?? 'All');
if (!in_array($activeTab, $allowedTabs, true)) {
    $activeTab = 'All';
}

$readFilter = (string)($_GET['status'] ?? 'all');
if (!in_array($readFilter, ['all', 'unread', 'read'], true)) {
    $readFilter = 'all';
}

$searchQuery = trim((string)($_GET['q'] ?? ''));
$page = max(1, (int)($_GET['page'] ?? 1));
$perPage = 50;
$offset = ($page - 1) * $perPage;
$selectedId = max(0, (int)($_GET['id'] ?? 0));
$viewMode = (string)($_GET['view'] ?? 'text');
if (!in_array($viewMode, ['text', 'html'], true)) {
    $viewMode = 'text';
}

// Count totals and unread per tab
$mailTabs = ['All', 'Inbox', 'Receipts', 'Alerts', 'Newsletters', 'Skipped'];
$tabCounts = array_fill_keys($mailTabs, 0);
$unreadCounts = array_fill_keys($mailTabs, 0);

$countRows = $pdo->query('
    SELECT category, is_complex_skipped, is_read, COUNT(*) AS cnt
    FROM messages
    GROUP BY category, is_complex_skipped, is_read
')->fetchAll();

foreach ($countRows as $row) {
    $cnt = (int)$row['cnt'];
    $cat = (string)$row['category'];
    $isSkipped = (int)$row['is_complex_skipped'] === 1;
    $isUnread = (int)$row['is_read'] === 0;

    $tabCounts['All'] += $cnt;
    if ($isUnread) {
        $unreadCounts['All'] += $cnt;
    }

    if ($isSkipped) {
        $tabCounts['Skipped'] += $cnt;
        if ($isUnread) {
            $unreadCounts['Skipped'] += $cnt;
        }
    } elseif (isset($tabCounts[$cat])) {
        $tabCounts[$cat] += $cnt;
        if ($isUnread) {
            $unreadCounts[$cat] += $cnt;
        }
    }
}

// Check backup reminder status
$backupStatus = mua_get_backup_status($tabCounts['All'], $lastUid);
$backupReceipt = $backupStatus['receipt'];

$rulesCount = (int)$pdo->query('SELECT COUNT(*) FROM cleanup_rules')->fetchColumn();

// Data for Housekeeping Radar tab
$cleanupRules = [];
$topSenders = [];
$prefillPattern = trim((string)($_GET['prefill_sender'] ?? ''));

if ($activeTab === 'Housekeeping') {
    $rawRules = $pdo->query('SELECT * FROM cleanup_rules ORDER BY tier_label ASC, id DESC')->fetchAll();
    $matchKeywordStmt = $pdo->prepare('SELECT COUNT(*) FROM messages WHERE subject LIKE :q OR body_text LIKE :q');
    $matchSenderStmt = $pdo->prepare('SELECT COUNT(*) FROM messages WHERE sender LIKE :q');

    foreach ($rawRules as $r) {
        $likeVal = '%' . (string)$r['pattern'] . '%';
        if ((string)$r['rule_type'] === 'sender') {
            $matchSenderStmt->execute([':q' => $likeVal]);
            $localMatches = (int)$matchSenderStmt->fetchColumn();
        } else {
            $matchKeywordStmt->execute([':q' => $likeVal]);
            $localMatches = (int)$matchKeywordStmt->fetchColumn();
        }
        $r['local_matches'] = $localMatches;
        $r['gmail_query'] = mua_build_shielded_gmail_query($r);
        $cleanupRules[] = $r;
    }

    // Aggregate top senders from locally archived emails
    $allSenderRows = $pdo->query('SELECT sender, sent_at, is_read FROM messages')->fetchAll();
    $senderStats = [];
    foreach ($allSenderRows as $sr) {
        $addr = mua_extract_email_address((string)$sr['sender']);
        $dt = (string)$sr['sent_at'];
        if (!isset($senderStats[$addr])) {
            $senderStats[$addr] = [
                'email'   => $addr,
                'total'   => 0,
                'unread'  => 0,
                'oldest'  => $dt,
                'newest'  => $dt,
            ];
        }
        $senderStats[$addr]['total']++;
        if ((int)$sr['is_read'] === 0) {
            $senderStats[$addr]['unread']++;
        }
        if ($dt !== '' && ($senderStats[$addr]['oldest'] === '' || $dt < $senderStats[$addr]['oldest'])) {
            $senderStats[$addr]['oldest'] = $dt;
        }
        if ($dt !== '' && $dt > $senderStats[$addr]['newest']) {
            $senderStats[$addr]['newest'] = $dt;
        }
    }

    usort($senderStats, static fn(array $a, array $b): int => $b['total'] <=> $a['total']);
    $topSenders = array_slice($senderStats, 0, 30);
}

// Build filtered SQL query for mail tabs
$messages = [];
$totalFiltered = 0;
$totalPages = 1;
$selectedMessage = null;

if ($activeTab !== 'Housekeeping') {
    $where = [];
    $params = [];

    if ($activeTab === 'Skipped') {
        $where[] = 'is_complex_skipped = 1';
    } elseif ($activeTab !== 'All') {
        $where[] = 'category = :category AND is_complex_skipped = 0';
        $params[':category'] = $activeTab;
    }

    if ($readFilter === 'unread') {
        $where[] = 'is_read = 0';
    } elseif ($readFilter === 'read') {
        $where[] = 'is_read = 1';
    }

    if ($searchQuery !== '') {
        $where[] = '(subject LIKE :q OR sender LIKE :q OR recipient LIKE :q OR body_text LIKE :q)';
        $params[':q'] = '%' . $searchQuery . '%';
    }

    $whereSql = count($where) > 0 ? 'WHERE ' . implode(' AND ', $where) : '';

    $totalFilteredStmt = $pdo->prepare("SELECT COUNT(*) FROM messages {$whereSql}");
    $totalFilteredStmt->execute($params);
    $totalFiltered = (int)$totalFilteredStmt->fetchColumn();
    $totalPages = max(1, (int)ceil($totalFiltered / $perPage));

    $listStmt = $pdo->prepare("
        SELECT id, uid, sender, subject, sent_at, category, is_read, is_complex_skipped, (body_html != '') AS has_html
        FROM messages
        {$whereSql}
        ORDER BY uid ASC
        LIMIT :limit OFFSET :offset
    ");
    foreach ($params as $k => $v) {
        $listStmt->bindValue($k, $v, PDO::PARAM_STR);
    }
    $listStmt->bindValue(':limit', $perPage, PDO::PARAM_INT);
    $listStmt->bindValue(':offset', $offset, PDO::PARAM_INT);
    $listStmt->execute();
    $messages = $listStmt->fetchAll();

    if ($selectedId > 0) {
        $msgStmt = $pdo->prepare('SELECT * FROM messages WHERE id = :id');
        $msgStmt->execute([':id' => $selectedId]);
        $selectedMessage = $msgStmt->fetch() ?: null;

        if ($selectedMessage !== null && (int)$selectedMessage['is_read'] === 0) {
            $markStmt = $pdo->prepare('UPDATE messages SET is_read = 1 WHERE id = :id');
            $markStmt->execute([':id' => $selectedId]);
            $selectedMessage['is_read'] = 1;
        }
    }
}

/**
 * Helper to preserve active tab/search/page query parameters in links.
 */
function mua_build_url(array $overrides = []): string
{
    $base = [
        'tab'    => $_GET['tab'] ?? 'All',
        'status' => $_GET['status'] ?? 'all',
        'q'      => $_GET['q'] ?? '',
        'page'   => $_GET['page'] ?? 1,
        'id'     => $_GET['id'] ?? null,
        'view'   => $_GET['view'] ?? null,
    ];
    $merged = array_merge($base, $overrides);
    $clean = array_filter($merged, static fn($v): bool => $v !== '' && $v !== null && !($v === 1 && !isset($overrides['page'])));
    return 'index.php' . (count($clean) > 0 ? '?' . http_build_query($clean) : '');
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="robots" content="noindex, nofollow">
    <title>Housekeeping Gmail (CuSToM MUA) — Read-Only IMAP Archive</title>
    <style>
        * { box-sizing: border-box; }
        body { font-family: system-ui, -apple-system, sans-serif; background: #f6f8fa; color: #1f2328; margin: 0; }
        header { background: #24292f; color: #fff; padding: 0.85rem 1.25rem; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.75rem; }
        header h1 { font-size: 1.1rem; margin: 0; }
        .sync-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }
        .sync-bar input[type="email"] { padding: 0.4rem 0.65rem; border-radius: 5px; border: 1px solid #57606a; font-size: 0.88rem; width: 225px; }
        .btn { background: #1f883d; color: #fff; border: none; padding: 0.45rem 0.9rem; border-radius: 5px; font-weight: 600; cursor: pointer; font-size: 0.88rem; text-decoration: none; display: inline-block; }
        .btn:hover { background: #1a7f37; }
        .btn-convert { background: #9a6700; }
        .btn-convert:hover { background: #7d5300; }
        .btn-backup { background: #0969da; }
        .btn-backup:hover { background: #0550ae; }
        .btn-danger { background: #cf222e; padding: 0.3rem 0.65rem; font-size: 0.8rem; }
        .btn-danger:hover { background: #a40e26; }
        .btn-dark { background: #32383f; border: 1px solid #57606a; }
        .btn-outline { background: #fff; color: #1f2328; border: 1px solid #d0d7de; }
        .btn-outline.active { background: #0969da; color: #fff; border-color: #0969da; }
        .btn-sm { padding: 0.28rem 0.6rem; font-size: 0.8rem; }
        .status-strip { background: #fff; border-bottom: 1px solid #d0d7de; padding: 0.5rem 1.25rem; font-size: 0.83rem; color: #57606a; display: flex; flex-wrap: wrap; gap: 1.25rem; }
        .alert { margin: 0.75rem 1.25rem 0; padding: 0.75rem 1rem; border-radius: 6px; font-size: 0.9rem; }
        .alert-ok { background: #dafbe1; border: 1px solid #4ac26b; color: #116329; }
        .alert-err { background: #ffebe9; border: 1px solid #ff8182; color: #82071e; }
        .toast-backup { margin: 0.75rem 1.25rem 0; padding: 0.75rem 1rem; border-radius: 6px; font-size: 0.88rem; background: #fff8c5; border: 1px solid #d4a72c; color: #633c01; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.75rem; }
        .toolbar { padding: 0.75rem 1.25rem; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.75rem; border-bottom: 1px solid #d0d7de; background: #fff; margin-top: 0.75rem; }
        .tabs { display: flex; flex-wrap: wrap; gap: 0.35rem; }
        .tab { padding: 0.35rem 0.75rem; border-radius: 999px; text-decoration: none; font-size: 0.85rem; color: #1f2328; background: #eaeef2; }
        .tab.active { background: #0969da; color: #fff; font-weight: 600; }
        .tab-hk { background: #fff8c5; color: #633c01; border: 1px solid #d4a72c; }
        .tab-hk.active { background: #9a6700; color: #fff; border-color: #9a6700; }
        .search-form { display: flex; flex-wrap: wrap; gap: 0.4rem; align-items: center; }
        .search-form input[type="text"], .search-form select { padding: 0.4rem 0.6rem; border: 1px solid #d0d7de; border-radius: 5px; font-size: 0.88rem; }
        .workspace { display: grid; grid-template-columns: 420px 1fr; min-height: calc(100vh - 155px); }
        @media (max-width: 900px) { .workspace { grid-template-columns: 1fr; } }
        .msg-list { background: #fff; border-right: 1px solid #d0d7de; overflow-y: auto; }
        .msg-item { display: block; padding: 0.75rem 1rem; border-bottom: 1px solid #eaeef2; text-decoration: none; color: inherit; }
        .msg-item:hover { background: #f6f8fa; }
        .msg-item.selected { background: #ddf4ff; border-left: 3px solid #0969da; }
        .msg-item.unread .msg-subject { font-weight: 700; }
        .msg-top { display: flex; justify-content: space-between; font-size: 0.8rem; color: #57606a; margin-bottom: 0.2rem; gap: 0.5rem; }
        .msg-sender { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 240px; }
        .msg-subject { font-size: 0.9rem; margin-bottom: 0.25rem; word-break: break-word; }
        .pill { display: inline-block; font-size: 0.72rem; padding: 0.1rem 0.45rem; border-radius: 4px; background: #eaeef2; color: #57606a; }
        .pill-skip { background: #fff8c5; color: #7d4e00; }
        .pill-conv { background: #dafbe1; color: #116329; }
        .pill-unread { background: #0969da; color: #fff; }
        .reader { padding: 1.25rem 1.5rem; background: #fff; }
        .reader-header { border-bottom: 1px solid #d0d7de; padding-bottom: 0.9rem; margin-bottom: 1rem; }
        .reader-header h2 { margin: 0 0 0.5rem; font-size: 1.2rem; }
        .reader-meta { font-size: 0.86rem; color: #57606a; line-height: 1.55; }
        .reader-actions { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; margin-top: 0.75rem; }
        .reader-body { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.9rem; line-height: 1.55; white-space: pre-wrap; word-wrap: break-word; background: #f6f8fa; border: 1px solid #d0d7de; border-radius: 6px; padding: 1rem; margin: 0; }
        .sandbox-frame { width: 100%; height: 68vh; border: 1px solid #d0d7de; border-radius: 6px; background: #fff; }
        .pager { padding: 0.75rem 1rem; display: flex; justify-content: space-between; align-items: center; font-size: 0.85rem; background: #f6f8fa; }
        .hk-wrap { max-width: 1240px; margin: 0 auto; padding: 1.25rem; display: flex; flex-direction: column; gap: 1.25rem; }
        .hk-card { background: #fff; border: 1px solid #d0d7de; border-radius: 8px; padding: 1.1rem 1.25rem; }
        .hk-card h2 { margin: 0 0 0.4rem; font-size: 1.08rem; }
        .hk-sub { margin: 0 0 0.9rem; font-size: 0.86rem; color: #57606a; line-height: 1.45; }
        .hk-form { display: grid; grid-template-columns: 180px 150px 1fr 110px auto auto; gap: 0.6rem; align-items: end; }
        @media (max-width: 960px) { .hk-form { grid-template-columns: 1fr; } }
        .hk-field label { display: block; font-size: 0.78rem; font-weight: 600; color: #57606a; margin-bottom: 0.25rem; }
        .hk-field input, .hk-field select { width: 100%; padding: 0.42rem 0.6rem; border: 1px solid #d0d7de; border-radius: 5px; font-size: 0.88rem; }
        table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
        th, td { text-align: left; padding: 0.6rem 0.65rem; border-bottom: 1px solid #eaeef2; vertical-align: top; }
        th { background: #f6f8fa; font-weight: 600; color: #57606a; }
        .query-box { width: 100%; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.8rem; padding: 0.4rem 0.5rem; border: 1px solid #d0d7de; border-radius: 4px; background: #f6f8fa; color: #1f2328; resize: vertical; }
        code { background: #f6f8fa; padding: 0.12rem 0.35rem; border-radius: 4px; font-size: 0.84rem; }
    </style>
</head>
<body>
    <header>
        <h1>Housekeeping Gmail (CuSToM MUA)</h1>
        <div class="sync-bar">
            <?php if ($isConnected): ?>
                <form method="post" action="index.php" style="display:flex; gap:0.4rem; flex-wrap:wrap; align-items:center; margin:0;">
                    <input type="hidden" name="csrf_token" value="<?= mua_e(mua_csrf_token()) ?>">
                    <input type="email" name="gmail_address" value="<?= mua_e($savedEmail) ?>" placeholder="yourname@gmail.com" required>
                    <button type="submit" name="action" value="sync_batch" class="btn">Pull Next <?= MUA_BATCH_SIZE ?> Oldest</button>
                    <?php if ($tabCounts['Skipped'] > 0): ?>
                        <button type="submit" name="action" value="convert_skipped" class="btn btn-convert">Convert Skipped (<?= $tabCounts['Skipped'] ?>)</button>
                    <?php endif; ?>
                </form>
            <?php else: ?>
                <a href="auth.php" class="btn">Connect Gmail First</a>
            <?php endif; ?>

            <?php if ($tabCounts['All'] > 0): ?>
                <form method="post" action="index.php" style="margin:0;">
                    <input type="hidden" name="csrf_token" value="<?= mua_e(mua_csrf_token()) ?>">
                    <input type="hidden" name="action" value="run_backup">
                    <input type="hidden" name="return_tab" value="<?= mua_e($activeTab) ?>">
                    <button type="submit" class="btn btn-backup">Backup Archive</button>
                </form>
            <?php endif; ?>

            <?php if ($isConnected): ?>
                <a href="auth.php" class="btn btn-dark">OAuth2 Status</a>
            <?php endif; ?>
        </div>
    </header>

    <div class="status-strip">
        <span><strong>Mode:</strong> Read-Only (<code>EXAMINE</code> + <code>BODY.PEEK</code>)</span>
        <span><strong>Last Pulled UID:</strong> <?= $lastUid ?></span>
        <span><strong>Local Archived:</strong> <?= $tabCounts['All'] ?></span>
        <span><strong>Remote Gmail Total:</strong> <?= $totalRemote > 0 ? $totalRemote : '—' ?></span>
        <?php if ($updatedAt !== ''): ?>
            <span><strong>Last Sync (UTC):</strong> <?= mua_e($updatedAt) ?></span>
        <?php endif; ?>
        <span>
            <strong>Last Backup:</strong>
            <?php if (is_array($backupReceipt)): ?>
                <?= mua_e((string)($backupReceipt['backed_up_at_utc'] ?? 'Saved')) ?> UTC
                (<?= !empty($backupReceipt['external_hdd_copied']) ? 'Laptop + Ext HDD' : 'Laptop Only' ?>)
            <?php else: ?>
                None yet
            <?php endif; ?>
        </span>
    </div>

    <?php if ($flashOk !== ''): ?>
        <div class="alert alert-ok"><?= mua_e($flashOk) ?></div>
    <?php endif; ?>

    <?php if ($flashErr !== ''): ?>
        <div class="alert alert-err"><?= mua_e($flashErr) ?></div>
    <?php endif; ?>

    <?php if ($backupStatus['needs_backup']): ?>
        <div class="toast-backup" role="status">
            <div>
                <strong>Backup Reminder:</strong> <?= mua_e($backupStatus['reason']) ?>
                <span style="font-size:0.82rem;">(Plug in your External HDD first for dual SHA-256 verified copies, or run <code>backup-mail.ps1</code>.)</span>
            </div>
            <form method="post" action="index.php" style="margin:0;">
                <input type="hidden" name="csrf_token" value="<?= mua_e(mua_csrf_token()) ?>">
                <input type="hidden" name="action" value="run_backup">
                <input type="hidden" name="return_tab" value="<?= mua_e($activeTab) ?>">
                <button type="submit" class="btn btn-backup btn-sm">Run Verified Backup Now</button>
            </form>
        </div>
    <?php endif; ?>

    <nav class="toolbar" aria-label="Mailbox filters">
        <div class="tabs">
            <?php foreach ($mailTabs as $tab): ?>
                <a class="tab <?= $activeTab === $tab ? 'active' : '' ?>" href="<?= mua_e(mua_build_url(['tab' => $tab, 'page' => 1, 'id' => null, 'view' => null])) ?>">
                    <?= mua_e($tab) ?> (<?= $tabCounts[$tab] ?><?= $unreadCounts[$tab] > 0 ? ' / ' . $unreadCounts[$tab] . ' unread' : '' ?>)
                </a>
            <?php endforeach; ?>
            <a class="tab tab-hk <?= $activeTab === 'Housekeeping' ? 'active' : '' ?>" href="index.php?tab=Housekeeping">
                Housekeeping Radar (<?= $rulesCount ?> rules)
            </a>
        </div>

        <?php if ($activeTab !== 'Housekeeping'): ?>
            <form class="search-form" method="get" action="index.php">
                <input type="hidden" name="tab" value="<?= mua_e($activeTab) ?>">
                <select name="status" aria-label="Read status">
                    <option value="all" <?= $readFilter === 'all' ? 'selected' : '' ?>>All Status</option>
                    <option value="unread" <?= $readFilter === 'unread' ? 'selected' : '' ?>>Unread Only</option>
                    <option value="read" <?= $readFilter === 'read' ? 'selected' : '' ?>>Read Only</option>
                </select>
                <input type="text" name="q" value="<?= mua_e($searchQuery) ?>" placeholder="Search subject, sender, text...">
                <button type="submit" class="btn btn-outline">Search</button>
                <?php if ($searchQuery !== '' || $readFilter !== 'all'): ?>
                    <a class="btn btn-outline" href="<?= mua_e(mua_build_url(['q' => '', 'status' => 'all', 'page' => 1, 'id' => null, 'view' => null])) ?>">Reset</a>
                <?php endif; ?>
            </form>
        <?php endif; ?>
    </nav>

    <?php if ($activeTab === 'Housekeeping'): ?>
        <main class="hk-wrap">
            <section class="hk-card">
                <h2>Strict Vigilance Protocol ("No Rush! No Shame!")</h2>
                <p class="hk-sub" style="margin-bottom:0;">
                    1. <strong>Archive Locally First:</strong> Pull batches into <code><?= mua_e(MUA_DB_FILE) ?></code> and run a verified backup to your laptop + external HDD.<br>
                    2. <strong>Copy Shielded Query:</strong> Paste any generated query below into Gmail's search bar and spot-check the top 5 and bottom 5 messages.<br>
                    3. <strong>Move to Gmail Trash Only:</strong> Never empty Gmail Trash immediately—keep Google's 30-day safety net on top of your dual local SQLite backups.
                </p>
            </section>

            <section class="hk-card">
                <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:flex-start; gap:0.75rem;">
                    <div>
                        <h2>Dual Backup &amp; SHA-256 Verification Status</h2>
                        <p class="hk-sub" style="margin-bottom:0.5rem;">
                            Click <strong>Run Verified Backup Now</strong> here or double-click <code><?= mua_e(MUA_DATA_DIR . '\\backup-mail.ps1') ?></code> anytime.
                        </p>
                    </div>
                    <?php if ($tabCounts['All'] > 0): ?>
                        <form method="post" action="index.php" style="margin:0;">
                            <input type="hidden" name="csrf_token" value="<?= mua_e(mua_csrf_token()) ?>">
                            <input type="hidden" name="action" value="run_backup">
                            <input type="hidden" name="return_tab" value="Housekeeping">
                            <button type="submit" class="btn btn-backup">Run Verified Backup Now</button>
                        </form>
                    <?php endif; ?>
                </div>

                <?php if (is_array($backupReceipt)): ?>
                    <div style="font-size:0.85rem; color:#1f2328; line-height:1.6; background:#f6f8fa; border:1px solid #d0d7de; border-radius:6px; padding:0.75rem 0.9rem; margin-top:0.5rem;">
                        <strong>Last Verified Backup (UTC):</strong> <?= mua_e((string)($backupReceipt['backed_up_at_utc'] ?? '')) ?>
                        via <code><?= mua_e((string)($backupReceipt['source'] ?? 'Unknown')) ?></code>
                        (<?= (int)($backupReceipt['archived_count'] ?? 0) ?> emails, cursor UID <?= (int)($backupReceipt['last_uid'] ?? 0) ?>)<br>
                        <strong>Laptop Snapshot:</strong> <code><?= mua_e((string)($backupReceipt['laptop_path'] ?? '')) ?></code><br>
                        <strong>External HDD Copy:</strong>
                        <?php if (!empty($backupReceipt['external_hdd_copied'])): ?>
                            <span class="pill pill-conv">Verified</span> <code><?= mua_e((string)($backupReceipt['external_path'] ?? '')) ?></code>
                        <?php else: ?>
                            <span class="pill pill-skip">Not copied yet</span> Plug in External HDD (<code>E:\Housekeeping-Gmail-Backups</code>) and click Backup again.
                        <?php endif; ?><br>
                        <strong>SHA-256 Checksum:</strong> <code><?= mua_e((string)($backupReceipt['sha256'] ?? '')) ?></code>
                    </div>
                <?php else: ?>
                    <p style="color:#57606a; font-size:0.86rem; margin:0.4rem 0 0;">No verified backup recorded yet. Pull a batch first, then run your first backup.</p>
                <?php endif; ?>
            </section>

            <section class="hk-card">
                <h2>Add Custom Cleanup Rule</h2>
                <p class="hk-sub">Create a sender or keyword rule (such as <code>28 Pc Filter Kit</code>) to generate a shielded Gmail deletion query.</p>
                <form class="hk-form" method="post" action="index.php">
                    <input type="hidden" name="csrf_token" value="<?= mua_e(mua_csrf_token()) ?>">
                    <input type="hidden" name="action" value="add_rule">

                    <div class="hk-field">
                        <label for="tier_label">Tier</label>
                        <select id="tier_label" name="tier_label">
                            <?php foreach ($allowedTiers as $tier): ?>
                                <option value="<?= mua_e($tier) ?>" <?= ($prefillPattern !== '' && $tier === 'Custom Rule') ? 'selected' : '' ?>>
                                    <?= mua_e($tier) ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    </div>

                    <div class="hk-field">
                        <label for="rule_type">Match Type</label>
                        <select id="rule_type" name="rule_type">
                            <option value="keyword" <?= $prefillPattern === '' ? 'selected' : '' ?>>Keyword Phrase</option>
                            <option value="sender" <?= $prefillPattern !== '' ? 'selected' : '' ?>>Sender / Domain</option>
                        </select>
                    </div>

                    <div class="hk-field">
                        <label for="pattern">Keyword Phrase or Sender Email/Domain</label>
                        <input id="pattern" type="text" name="pattern" value="<?= mua_e($prefillPattern) ?>" placeholder="e.g. 28 Pc Filter Kit or facebookmail.com" required>
                    </div>

                    <div class="hk-field">
                        <label for="min_age_years">Min Age (Yrs)</label>
                        <input id="min_age_years" type="number" name="min_age_years" value="10" min="0" max="50" required>
                    </div>

                    <div class="hk-field" style="padding-bottom:0.35rem;">
                        <label style="display:flex; align-items:center; gap:0.35rem; cursor:pointer; font-size:0.83rem; color:#1f2328;">
                            <input type="checkbox" name="use_shield" value="1" checked>
                            Protect PAN/ITR/NOC/Starred
                        </label>
                    </div>

                    <div>
                        <button type="submit" class="btn">Save Rule</button>
                    </div>
                </form>
            </section>

            <section class="hk-card">
                <h2>Saved Cleanup Rules &amp; Shielded Gmail Queries</h2>
                <p class="hk-sub">Click inside any query box, press <strong>Ctrl+A</strong> then <strong>Ctrl+C</strong>, and paste into Gmail to inspect before trashing.</p>
                <?php if (count($cleanupRules) === 0): ?>
                    <p style="color:#57606a; font-size:0.9rem;">No rules saved yet. Add one above.</p>
                <?php else: ?>
                    <table>
                        <thead>
                            <tr>
                                <th style="width:165px;">Tier &amp; Type</th>
                                <th style="width:210px;">Rule Pattern</th>
                                <th style="width:115px;">Local Matches</th>
                                <th>Copy-Ready Shielded Gmail Search Query</th>
                                <th style="width:80px;">Action</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($cleanupRules as $r): ?>
                                <tr>
                                    <td>
                                        <strong><?= mua_e((string)$r['tier_label']) ?></strong><br>
                                        <span class="pill"><?= $r['rule_type'] === 'sender' ? 'Sender' : 'Keyword' ?></span>
                                        <span class="pill"><?= (int)$r['min_age_years'] > 0 ? (int)$r['min_age_years'] . '+ yrs' : 'Any age' ?></span>
                                    </td>
                                    <td><code><?= mua_e((string)$r['pattern']) ?></code></td>
                                    <td>
                                        <strong><?= (int)$r['local_matches'] ?></strong> archived<br>
                                        <?php if ((int)$r['local_matches'] > 0): ?>
                                            <a href="index.php?tab=All&amp;q=<?= urlencode((string)$r['pattern']) ?>" style="font-size:0.8rem;">Inspect locally</a>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <textarea class="query-box" rows="2" readonly aria-label="Shielded Gmail query"><?= mua_e((string)$r['gmail_query']) ?></textarea>
                                    </td>
                                    <td>
                                        <form method="post" action="index.php" style="margin:0;">
                                            <input type="hidden" name="csrf_token" value="<?= mua_e(mua_csrf_token()) ?>">
                                            <input type="hidden" name="action" value="delete_rule">
                                            <input type="hidden" name="rule_id" value="<?= (int)$r['id'] ?>">
                                            <button type="submit" class="btn btn-danger">Delete</button>
                                        </form>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                <?php endif; ?>
            </section>

            <section class="hk-card">
                <h2>Top Senders Radar (From <?= $tabCounts['All'] ?> Locally Archived Emails)</h2>
                <p class="hk-sub">Spot your biggest repeat senders automatically as you pull more batches, then turn noisy ones into rules.</p>
                <?php if (count($topSenders) === 0): ?>
                    <p style="color:#57606a; font-size:0.9rem;">No emails archived locally yet. Click <strong>Pull Next <?= MUA_BATCH_SIZE ?> Oldest</strong> at the top first.</p>
                <?php else: ?>
                    <table>
                        <thead>
                            <tr>
                                <th>Sender Address</th>
                                <th style="width:110px;">Archived Count</th>
                                <th style="width:110px;">Unread</th>
                                <th style="width:270px;">Date Span (UTC)</th>
                                <th style="width:185px;">Quick Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($topSenders as $ts): ?>
                                <tr>
                                    <td><code><?= mua_e((string)$ts['email']) ?></code></td>
                                    <td><strong><?= (int)$ts['total'] ?></strong></td>
                                    <td><?= (int)$ts['unread'] ?></td>
                                    <td style="font-size:0.8rem; color:#57606a;">
                                        <?= mua_e(substr((string)$ts['oldest'], 0, 10)) ?> &rarr; <?= mua_e(substr((string)$ts['newest'], 0, 10)) ?>
                                    </td>
                                    <td>
                                        <a class="btn btn-outline btn-sm" href="index.php?tab=All&amp;q=<?= urlencode((string)$ts['email']) ?>">View</a>
                                        <a class="btn btn-sm" href="index.php?tab=Housekeeping&amp;prefill_sender=<?= urlencode((string)$ts['email']) ?>#pattern">+ Rule</a>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                <?php endif; ?>
            </section>
        </main>
    <?php else: ?>
        <main class="workspace">
            <section class="msg-list" aria-label="Message list">
                <?php if (count($messages) === 0): ?>
                    <p style="padding:1.25rem; color:#57606a;">No messages match this view yet. Click <strong>Pull Next <?= MUA_BATCH_SIZE ?> Oldest</strong> at the top to fetch a batch.</p>
                <?php else: ?>
                    <?php foreach ($messages as $m): ?>
                        <?php
                            $isUnread = (int)$m['is_read'] === 0;
                            $isSel = $selectedId === (int)$m['id'];
                            $itemUrl = mua_build_url(['id' => (int)$m['id'], 'page' => $page, 'view' => null]);
                        ?>
                        <a class="msg-item <?= $isUnread ? 'unread' : '' ?> <?= $isSel ? 'selected' : '' ?>" href="<?= mua_e($itemUrl) ?>">
                            <div class="msg-top">
                                <span class="msg-sender"><?= mua_e((string)$m['sender']) ?></span>
                                <span><?= mua_e((string)$m['sent_at']) ?></span>
                            </div>
                            <div class="msg-subject"><?= mua_e((string)$m['subject']) ?></div>
                            <div>
                                <?php if ($isUnread): ?>
                                    <span class="pill pill-unread">Unread</span>
                                <?php endif; ?>
                                <span class="pill"><?= mua_e((string)$m['category']) ?></span>
                                <?php if ((int)$m['is_complex_skipped'] === 1): ?>
                                    <span class="pill pill-skip">Skipped (Complex)</span>
                                <?php elseif ((int)$m['has_html'] === 1): ?>
                                    <span class="pill pill-conv">HTML Converted</span>
                                <?php endif; ?>
                                <span class="pill">UID <?= (int)$m['uid'] ?></span>
                            </div>
                        </a>
                    <?php endforeach; ?>

                    <div class="pager">
                        <span>Page <?= $page ?> of <?= $totalPages ?> (<?= $totalFiltered ?> shown)</span>
                        <div>
                            <?php if ($page > 1): ?>
                                <a class="btn btn-outline" href="<?= mua_e(mua_build_url(['page' => $page - 1, 'id' => null, 'view' => null])) ?>">Prev</a>
                            <?php endif; ?>
                            <?php if ($page < $totalPages): ?>
                                <a class="btn btn-outline" href="<?= mua_e(mua_build_url(['page' => $page + 1, 'id' => null, 'view' => null])) ?>">Next</a>
                            <?php endif; ?>
                        </div>
                    </div>
                <?php endif; ?>
            </section>

            <article class="reader" aria-label="Message viewer">
                <?php if ($selectedMessage === null): ?>
                    <p style="color:#57606a;">Select an email on the left to read its converted content safely.</p>
                <?php else: ?>
                    <?php $hasHtmlBody = trim((string)($selectedMessage['body_html'] ?? '')) !== ''; ?>
                    <div class="reader-header">
                        <h2><?= mua_e((string)$selectedMessage['subject']) ?></h2>
                        <div class="reader-meta">
                            <strong>From:</strong> <?= mua_e((string)$selectedMessage['sender']) ?><br>
                            <strong>To:</strong> <?= mua_e((string)$selectedMessage['recipient']) ?><br>
                            <strong>Date (UTC):</strong> <?= mua_e((string)$selectedMessage['sent_at']) ?> |
                            <strong>UID:</strong> <?= (int)$selectedMessage['uid'] ?> |
                            <strong>Tab:</strong> <?= mua_e((string)$selectedMessage['category']) ?>
                        </div>
                        <div class="reader-actions">
                            <form method="post" action="index.php" style="margin:0;">
                                <input type="hidden" name="csrf_token" value="<?= mua_e(mua_csrf_token()) ?>">
                                <input type="hidden" name="action" value="toggle_read">
                                <input type="hidden" name="message_id" value="<?= (int)$selectedMessage['id'] ?>">
                                <input type="hidden" name="return_query" value="<?= mua_e($_SERVER['QUERY_STRING'] ?? '') ?>">
                                <button type="submit" class="btn btn-outline">
                                    <?= (int)$selectedMessage['is_read'] === 1 ? 'Mark as Unread' : 'Mark as Read' ?>
                                </button>
                            </form>

                            <?php if ($hasHtmlBody): ?>
                                <a class="btn btn-outline <?= $viewMode === 'text' ? 'active' : '' ?>" href="<?= mua_e(mua_build_url(['view' => 'text'])) ?>">Clean Text</a>
                                <a class="btn btn-outline <?= $viewMode === 'html' ? 'active' : '' ?>" href="<?= mua_e(mua_build_url(['view' => 'html'])) ?>">Sandboxed HTML</a>
                            <?php endif; ?>
                        </div>
                    </div>

                    <?php if ((int)$selectedMessage['is_complex_skipped'] === 1): ?>
                        <div class="alert alert-err" style="margin:0 0 1rem;">
                            <strong>Left on Gmail:</strong> <?= mua_e((string)$selectedMessage['skip_reason']) ?>. Your original message remains safely untouched in Gmail.
                        </div>
                    <?php endif; ?>

                    <?php if ($hasHtmlBody && $viewMode === 'html'): ?>
                        <iframe class="sandbox-frame" sandbox="" src="index.php?raw_html=<?= (int)$selectedMessage['id'] ?>" title="Sandboxed email preview"></iframe>
                    <?php else: ?>
                        <pre class="reader-body"><?= mua_e((string)$selectedMessage['body_text']) ?></pre>
                    <?php endif; ?>
                <?php endif; ?>
            </article>
        </main>
    <?php endif; ?>
</body>
</html>