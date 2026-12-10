<?php
declare(strict_types=1);

if (!defined('MUA_APP')) {
    http_response_code(403);
    exit('Forbidden');
}

define('MUA_LIB_ONLY', true);
require_once __DIR__ . '/auth.php';

/**
 * Pull the next oldest batch of emails from Gmail via read-only IMAP,
 * automatically converting both plain-text and legacy HTML emails.
 */
function mua_sync_next_batch(string $gmailAddress): array
{
    $gmailAddress = trim($gmailAddress);
    if (!filter_var($gmailAddress, FILTER_VALIDATE_EMAIL)) {
        throw new RuntimeException('Please enter a valid Gmail address before pulling emails.');
    }

    @set_time_limit(120);

    $pdo = mua_get_db();
    $state = $pdo->query('SELECT * FROM sync_state WHERE id = 1')->fetch();
    $lastUid = (int)($state['last_uid'] ?? 0);
    $savedUidValidity = (int)($state['uid_validity'] ?? 0);

    $accessToken = mua_get_valid_access_token();
    $sock = mua_imap_connect();

    try {
        // 1. Authenticate with OAuth2 (no password used)
        $sasl = base64_encode("user={$gmailAddress}\x01auth=Bearer {$accessToken}\x01\x01");
        $authResp = mua_imap_command($sock, 'A001', "AUTHENTICATE XOAUTH2 {$sasl}");
        if ($authResp['status'] !== 'OK') {
            throw new RuntimeException('Gmail IMAP OAuth2 login failed: ' . $authResp['status_line']);
        }

        // 2. Open [Gmail]/All Mail in strict READ-ONLY mode (EXAMINE never alters \Seen flags)
        $examineResp = mua_imap_command($sock, 'A002', 'EXAMINE "[Gmail]/All Mail"');
        if ($examineResp['status'] !== 'OK') {
            throw new RuntimeException('Could not open [Gmail]/All Mail: ' . $examineResp['status_line']);
        }

        $uidValidity = 0;
        $totalRemote = 0;
        foreach ($examineResp['lines'] as $line) {
            if (preg_match('/\[UIDVALIDITY\s+(\d+)\]/i', $line['text'], $m)) {
                $uidValidity = (int)$m[1];
            }
            if (preg_match('/^\*\s+(\d+)\s+EXISTS\b/i', $line['text'], $m)) {
                $totalRemote = (int)$m[1];
            }
        }

        if ($savedUidValidity > 0 && $uidValidity > 0 && $savedUidValidity !== $uidValidity) {
            $lastUid = 0;
        }

        // 3. Find all UIDs greater than our last saved UID, sorted oldest-first
        $searchStart = $lastUid + 1;
        $searchResp = mua_imap_command($sock, 'A003', "UID SEARCH UID {$searchStart}:*");
        if ($searchResp['status'] !== 'OK') {
            throw new RuntimeException('IMAP UID SEARCH failed: ' . $searchResp['status_line']);
        }

        $candidateUids = [];
        foreach ($searchResp['lines'] as $line) {
            if (preg_match('/^\*\s+SEARCH\s+(.+)$/i', trim($line['text']), $m)) {
                foreach (preg_split('/\s+/', trim($m[1])) as $rawUid) {
                    $uidInt = (int)$rawUid;
                    if ($uidInt > $lastUid) {
                        $candidateUids[] = $uidInt;
                    }
                }
            }
        }

        $candidateUids = array_values(array_unique($candidateUids));
        sort($candidateUids, SORT_NUMERIC);
        $batchUids = array_slice($candidateUids, 0, MUA_BATCH_SIZE);

        if (count($batchUids) === 0) {
            $stmt = $pdo->prepare('
                UPDATE sync_state
                SET email = :email, uid_validity = :uv, total_remote = :tr, updated_at = :ua
                WHERE id = 1
            ');
            $stmt->execute([
                ':email' => $gmailAddress,
                ':uv'    => $uidValidity,
                ':tr'    => $totalRemote,
                ':ua'    => gmdate('Y-m-d H:i:s'),
            ]);

            mua_imap_command($sock, 'A999', 'LOGOUT');
            return [
                'fetched'  => 0,
                'skipped'  => 0,
                'last_uid' => $lastUid,
                'message'  => 'All caught up! No new or older emails remain to pull.',
            ];
        }

        // 4. Fetch lightweight BODYSTRUCTURE + key headers first
        $uidSet = implode(',', $batchUids);
        $metaCmd = "UID FETCH {$uidSet} (UID RFC822.SIZE BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS (MESSAGE-ID DATE FROM TO SUBJECT LIST-UNSUBSCRIBE)])";
        $metaResp = mua_imap_command($sock, 'A004', $metaCmd);
        if ($metaResp['status'] !== 'OK') {
            throw new RuntimeException('IMAP metadata FETCH failed: ' . $metaResp['status_line']);
        }

        $records = [];
        $partsToFetchByUid = [];

        foreach ($metaResp['lines'] as $line) {
            if (!preg_match('/^\*\s+\d+\s+FETCH\s+\(/i', $line['text'])) {
                continue;
            }

            $parsed = mua_parse_fetch_line($line['text'], $line['literals']);
            $uid = (int)($parsed['UID'] ?? 0);
            if ($uid <= 0) {
                continue;
            }

            $rawHeaders = (string)($parsed['HEADER'] ?? '');
            $headers = mua_parse_headers($rawHeaders);

            $sender = mua_decode_mime_header($headers['from'] ?? '');
            $recipient = mua_decode_mime_header($headers['to'] ?? '');
            $subject = mua_decode_mime_header($headers['subject'] ?? '');
            if ($subject === '') {
                $subject = '(No Subject)';
            }

            $messageId = trim($headers['message-id'] ?? '');
            if ($messageId === '') {
                $messageId = "uid-{$uid}@local.mua";
            }

            $sentAt = mua_normalize_date($headers['date'] ?? '');
            $hasUnsub = isset($headers['list-unsubscribe']) && trim($headers['list-unsubscribe']) !== '';
            $category = mua_classify_email($sender, $subject, $hasUnsub);

            // Pick best readable part: prefer TEXT/PLAIN, fallback to TEXT/HTML
            $bestPart = null;
            if (!empty($parsed['BODYSTRUCTURE']) && is_array($parsed['BODYSTRUCTURE'])) {
                $bestPart = mua_find_best_body_part($parsed['BODYSTRUCTURE']);
            }

            if ($bestPart === null) {
                $records[$uid] = [
                    'uid'                => $uid,
                    'message_id'         => $messageId,
                    'sender'             => $sender,
                    'recipient'          => $recipient,
                    'subject'            => $subject,
                    'sent_at'            => $sentAt,
                    'body_text'          => '[Attachment-only or unsupported MIME — view in Gmail]',
                    'body_html'          => '',
                    'category'           => $category,
                    'is_complex_skipped' => 1,
                    'skip_reason'        => 'No text/plain or text/html part found in MIME tree',
                    'part_info'          => null,
                ];
            } elseif ($bestPart['size'] > MUA_MAX_TEXT_BYTES) {
                $records[$uid] = [
                    'uid'                => $uid,
                    'message_id'         => $messageId,
                    'sender'             => $sender,
                    'recipient'          => $recipient,
                    'subject'            => $subject,
                    'sent_at'            => $sentAt,
                    'body_text'          => '[Large email (>512 KB) — view in Gmail]',
                    'body_html'          => '',
                    'category'           => $category,
                    'is_complex_skipped' => 1,
                    'skip_reason'        => 'Readable body exceeds 512 KB limit',
                    'part_info'          => null,
                ];
            } else {
                $records[$uid] = [
                    'uid'                => $uid,
                    'message_id'         => $messageId,
                    'sender'             => $sender,
                    'recipient'          => $recipient,
                    'subject'            => $subject,
                    'sent_at'            => $sentAt,
                    'body_text'          => '',
                    'body_html'          => '',
                    'category'           => $category,
                    'is_complex_skipped' => 0,
                    'skip_reason'        => '',
                    'part_info'          => $bestPart,
                ];
                $partsToFetchByUid[$uid] = $bestPart['part'];
            }
        }

        // 5. Download ONLY the selected text/plain or text/html slices
        $tagCounter = 5;
        foreach ($partsToFetchByUid as $uid => $partNum) {
            $tag = sprintf('A%03d', $tagCounter++);
            $bodyResp = mua_imap_command($sock, $tag, "UID FETCH {$uid} (UID BODY.PEEK[{$partNum}])");
            if ($bodyResp['status'] !== 'OK') {
                $records[$uid]['is_complex_skipped'] = 1;
                $records[$uid]['skip_reason'] = 'IMAP body fetch error';
                $records[$uid]['body_text'] = '[Could not fetch body — view in Gmail]';
                continue;
            }

            $rawBody = '';
            foreach ($bodyResp['lines'] as $bLine) {
                if (preg_match('/^\*\s+\d+\s+FETCH\s+\(/i', $bLine['text']) && !empty($bLine['literals'])) {
                    $rawBody = (string)$bLine['literals'][0];
                    break;
                }
            }

            $info = $records[$uid]['part_info'];
            $converted = mua_convert_raw_part_to_modern(
                $rawBody,
                (string)$info['subtype'],
                (string)$info['encoding'],
                (string)$info['charset']
            );

            $records[$uid]['body_text'] = $converted['body_text'];
            $records[$uid]['body_html'] = $converted['body_html'];
        }

        // 6. Save batch into SQLite inside an atomic transaction
        ksort($records, SORT_NUMERIC);
        $pdo->beginTransaction();

        $insertStmt = $pdo->prepare('
            INSERT OR IGNORE INTO messages
                (uid, message_id, sender, recipient, subject, sent_at, body_text, body_html, category, is_read, is_complex_skipped, skip_reason)
            VALUES
                (:uid, :message_id, :sender, :recipient, :subject, :sent_at, :body_text, :body_html, :category, 0, :is_complex_skipped, :skip_reason)
        ');

        $savedCount = 0;
        $skippedCount = 0;
        $maxUidProcessed = $lastUid;

        foreach ($records as $uid => $rec) {
            $insertStmt->execute([
                ':uid'                => $rec['uid'],
                ':message_id'         => $rec['message_id'],
                ':sender'             => $rec['sender'],
                ':recipient'          => $rec['recipient'],
                ':subject'            => $rec['subject'],
                ':sent_at'            => $rec['sent_at'],
                ':body_text'          => $rec['body_text'],
                ':body_html'          => $rec['body_html'],
                ':category'           => $rec['category'],
                ':is_complex_skipped' => $rec['is_complex_skipped'],
                ':skip_reason'        => $rec['skip_reason'],
            ]);

            if ($rec['is_complex_skipped'] === 1) {
                $skippedCount++;
            } else {
                $savedCount++;
            }

            if ($uid > $maxUidProcessed) {
                $maxUidProcessed = $uid;
            }
        }

        $batchMax = max($batchUids);
        if ($batchMax > $maxUidProcessed) {
            $maxUidProcessed = $batchMax;
        }

        $updateState = $pdo->prepare('
            UPDATE sync_state
            SET email = :email, uid_validity = :uv, last_uid = :lu, total_remote = :tr, updated_at = :ua
            WHERE id = 1
        ');
        $updateState->execute([
            ':email' => $gmailAddress,
            ':uv'    => $uidValidity,
            ':lu'    => $maxUidProcessed,
            ':tr'    => $totalRemote,
            ':ua'    => gmdate('Y-m-d H:i:s'),
        ]);

        $pdo->commit();
        mua_imap_command($sock, 'A999', 'LOGOUT');

        return [
            'fetched'  => $savedCount,
            'skipped'  => $skippedCount,
            'last_uid' => $maxUidProcessed,
            'message'  => "Pulled {$savedCount} emails (auto-converted to clean UTF-8) and skipped {$skippedCount} unsupported messages (cursor at UID {$maxUidProcessed}).",
        ];
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    } finally {
        if (is_resource($sock)) {
            fclose($sock);
        }
    }
}

/**
 * Phase 2 Converter: Retroactively fetch, decode, and convert previously skipped
 * complex emails (by their saved UIDs) into clean UTF-8 text + safe sandboxed HTML.
 */
function mua_convert_skipped_emails(string $gmailAddress): array
{
    $gmailAddress = trim($gmailAddress);
    if (!filter_var($gmailAddress, FILTER_VALIDATE_EMAIL)) {
        throw new RuntimeException('Please enter a valid Gmail address before running the converter.');
    }

    @set_time_limit(120);

    $pdo = mua_get_db();
    $rows = $pdo->query('
        SELECT id, uid
        FROM messages
        WHERE is_complex_skipped = 1
        ORDER BY uid ASC
        LIMIT ' . MUA_BATCH_SIZE
    )->fetchAll();

    if (count($rows) === 0) {
        return [
            'converted' => 0,
            'remaining' => 0,
            'message'   => 'No skipped complex emails remain in your local database!',
        ];
    }

    $uidToRowId = [];
    foreach ($rows as $r) {
        $uidToRowId[(int)$r['uid']] = (int)$r['id'];
    }
    $targetUids = array_keys($uidToRowId);

    $accessToken = mua_get_valid_access_token();
    $sock = mua_imap_connect();

    try {
        $sasl = base64_encode("user={$gmailAddress}\x01auth=Bearer {$accessToken}\x01\x01");
        $authResp = mua_imap_command($sock, 'C001', "AUTHENTICATE XOAUTH2 {$sasl}");
        if ($authResp['status'] !== 'OK') {
            throw new RuntimeException('Gmail IMAP OAuth2 login failed: ' . $authResp['status_line']);
        }

        $examineResp = mua_imap_command($sock, 'C002', 'EXAMINE "[Gmail]/All Mail"');
        if ($examineResp['status'] !== 'OK') {
            throw new RuntimeException('Could not open [Gmail]/All Mail: ' . $examineResp['status_line']);
        }

        $uidSet = implode(',', $targetUids);
        $metaResp = mua_imap_command($sock, 'C003', "UID FETCH {$uidSet} (UID BODYSTRUCTURE)");
        if ($metaResp['status'] !== 'OK') {
            throw new RuntimeException('IMAP BODYSTRUCTURE fetch failed: ' . $metaResp['status_line']);
        }

        $partsToFetch = [];
        $unconvertibleReasons = [];

        foreach ($metaResp['lines'] as $line) {
            if (!preg_match('/^\*\s+\d+\s+FETCH\s+\(/i', $line['text'])) {
                continue;
            }

            $parsed = mua_parse_fetch_line($line['text'], $line['literals']);
            $uid = (int)($parsed['UID'] ?? 0);
            if ($uid <= 0 || !isset($uidToRowId[$uid])) {
                continue;
            }

            $bestPart = null;
            if (!empty($parsed['BODYSTRUCTURE']) && is_array($parsed['BODYSTRUCTURE'])) {
                $bestPart = mua_find_best_body_part($parsed['BODYSTRUCTURE']);
            }

            if ($bestPart === null) {
                $unconvertibleReasons[$uid] = 'No text/plain or text/html part exists (attachment-only message)';
            } elseif ($bestPart['size'] > MUA_MAX_TEXT_BYTES) {
                $unconvertibleReasons[$uid] = 'HTML/text payload exceeds 512 KB safety limit';
            } else {
                $partsToFetch[$uid] = $bestPart;
            }
        }

        $pdo->beginTransaction();

        $okStmt = $pdo->prepare('
            UPDATE messages
            SET body_text = :body_text,
                body_html = :body_html,
                is_complex_skipped = 0,
                skip_reason = ""
            WHERE id = :id
        ');

        $failStmt = $pdo->prepare('
            UPDATE messages
            SET skip_reason = :reason
            WHERE id = :id
        ');

        $convertedCount = 0;
        $stillSkippedCount = 0;
        $tagCounter = 4;

        foreach ($partsToFetch as $uid => $info) {
            $tag = sprintf('C%03d', $tagCounter++);
            $partNum = (string)$info['part'];
            $bodyResp = mua_imap_command($sock, $tag, "UID FETCH {$uid} (UID BODY.PEEK[{$partNum}])");

            if ($bodyResp['status'] !== 'OK') {
                $failStmt->execute([
                    ':reason' => 'IMAP fetch failed during conversion',
                    ':id'     => $uidToRowId[$uid],
                ]);
                $stillSkippedCount++;
                continue;
            }

            $rawBody = '';
            foreach ($bodyResp['lines'] as $bLine) {
                if (preg_match('/^\*\s+\d+\s+FETCH\s+\(/i', $bLine['text']) && !empty($bLine['literals'])) {
                    $rawBody = (string)$bLine['literals'][0];
                    break;
                }
            }

            $converted = mua_convert_raw_part_to_modern(
                $rawBody,
                (string)$info['subtype'],
                (string)$info['encoding'],
                (string)$info['charset']
            );

            $okStmt->execute([
                ':body_text' => $converted['body_text'],
                ':body_html' => $converted['body_html'],
                ':id'        => $uidToRowId[$uid],
            ]);
            $convertedCount++;
        }

        foreach ($unconvertibleReasons as $uid => $reason) {
            $failStmt->execute([
                ':reason' => $reason,
                ':id'     => $uidToRowId[$uid],
            ]);
            $stillSkippedCount++;
        }

        $pdo->commit();
        mua_imap_command($sock, 'C999', 'LOGOUT');

        return [
            'converted' => $convertedCount,
            'remaining' => $stillSkippedCount,
            'message'   => "Converted {$convertedCount} legacy/HTML emails into clean modern format" .
                ($stillSkippedCount > 0 ? " ({$stillSkippedCount} attachment-only/oversized messages left on Gmail)." : '!'),
        ];
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    } finally {
        if (is_resource($sock)) {
            fclose($sock);
        }
    }
}

/**
 * Open a TLS-verified socket connection to Gmail IMAP on port 993.
 */
function mua_imap_connect()
{
    $context = stream_context_create([
        'ssl' => [
            'verify_peer'      => true,
            'verify_peer_name' => true,
            'peer_name'        => 'imap.gmail.com',
        ],
    ]);

    $errno = 0;
    $errstr = '';
    $sock = @stream_socket_client(
        'ssl://imap.gmail.com:993',
        $errno,
        $errstr,
        20,
        STREAM_CLIENT_CONNECT,
        $context
    );

    if (!is_resource($sock)) {
        throw new RuntimeException("Could not connect to imap.gmail.com:993 ({$errno}: {$errstr})");
    }

    stream_set_timeout($sock, 30);
    $greeting = fgets($sock);
    if ($greeting === false || !str_starts_with($greeting, '* OK')) {
        fclose($sock);
        throw new RuntimeException('Unexpected IMAP greeting from Gmail.');
    }

    return $sock;
}

/**
 * Send one tagged IMAP command and collect all untagged lines and {N} literal blocks.
 */
function mua_imap_command($sock, string $tag, string $command): array
{
    fwrite($sock, "{$tag} {$command}\r\n");

    $lines = [];
    while (!feof($sock)) {
        $chunk = fgets($sock);
        if ($chunk === false) {
            $meta = stream_get_meta_data($sock);
            if (!empty($meta['timed_out'])) {
                throw new RuntimeException("IMAP connection timed out while waiting for {$tag}.");
            }
            break;
        }

        if (str_starts_with($chunk, '+ ')) {
            fwrite($sock, "\r\n");
            continue;
        }

        $logicalText = '';
        $literals = [];

        while (true) {
            if (preg_match('/\{(\d+)\}\r?\n$/', $chunk, $m)) {
                $literalLen = (int)$m[1];
                $logicalText .= preg_replace('/\{(\d+)\}\r?\n$/', '{LITERAL_' . count($literals) . '}', $chunk);

                $literalBuf = '';
                $remaining = $literalLen;
                while ($remaining > 0 && !feof($sock)) {
                    $part = fread($sock, $remaining);
                    if ($part === false || $part === '') {
                        break;
                    }
                    $literalBuf .= $part;
                    $remaining -= strlen($part);
                }
                $literals[] = $literalBuf;

                $chunk = fgets($sock);
                if ($chunk === false) {
                    break;
                }
            } else {
                $logicalText .= $chunk;
                break;
            }
        }

        $trimmed = trim($logicalText);
        if (preg_match('/^' . preg_quote($tag, '/') . '\s+(OK|NO|BAD)\b(.*)$/i', $trimmed, $statusMatch)) {
            return [
                'status'      => strtoupper($statusMatch[1]),
                'status_line' => trim($statusMatch[2]),
                'lines'       => $lines,
            ];
        }

        $lines[] = [
            'text'     => $logicalText,
            'literals' => $literals,
        ];
    }

    throw new RuntimeException("IMAP connection closed unexpectedly before tag {$tag} completed.");
}

/**
 * Parse a single "* N FETCH (...)" response into UID, BODYSTRUCTURE tree, and HEADER text.
 */
function mua_parse_fetch_line(string $text, array $literals): array
{
    $out = [];

    if (preg_match('/\bUID\s+(\d+)\b/i', $text, $m)) {
        $out['UID'] = (int)$m[1];
    }

    if (preg_match('/BODY\[HEADER[^\]]*\]\s+\{LITERAL_(\d+)\}/i', $text, $m)) {
        $litIdx = (int)$m[1];
        $out['HEADER'] = $literals[$litIdx] ?? '';
    }

    $bsPos = stripos($text, 'BODYSTRUCTURE ');
    if ($bsPos !== false) {
        $start = $bsPos + strlen('BODYSTRUCTURE ');
        $tokens = mua_tokenize_sexpr(substr($text, $start), $literals);
        $idx = 0;
        $out['BODYSTRUCTURE'] = mua_parse_sexpr_node($tokens, $idx);
    }

    return $out;
}

/**
 * Tokenize an IMAP parenthesized S-expression (such as BODYSTRUCTURE).
 */
function mua_tokenize_sexpr(string $str, array $literals): array
{
    $tokens = [];
    $len = strlen($str);
    $i = 0;
    $depth = 0;

    while ($i < $len) {
        $ch = $str[$i];

        if ($ch === '(') {
            $tokens[] = '(';
            $depth++;
            $i++;
        } elseif ($ch === ')') {
            $tokens[] = ')';
            $depth--;
            $i++;
            if ($depth <= 0) {
                break;
            }
        } elseif ($ch === '"') {
            $i++;
            $buf = '';
            while ($i < $len) {
                if ($str[$i] === '\\' && ($i + 1) < $len) {
                    $buf .= $str[$i + 1];
                    $i += 2;
                    continue;
                }
                if ($str[$i] === '"') {
                    $i++;
                    break;
                }
                $buf .= $str[$i];
                $i++;
            }
            $tokens[] = $buf;
        } elseif (preg_match('/\G\{LITERAL_(\d+)\}/', $str, $m, 0, $i)) {
            $tokens[] = $literals[(int)$m[1]] ?? '';
            $i += strlen($m[0]);
        } elseif (ctype_space($ch)) {
            $i++;
        } else {
            $buf = '';
            while ($i < $len && !ctype_space($str[$i]) && $str[$i] !== '(' && $str[$i] !== ')') {
                $buf .= $str[$i];
                $i++;
            }
            $tokens[] = (strtoupper($buf) === 'NIL') ? null : $buf;
        }
    }

    return $tokens;
}

/**
 * Recursively convert S-expression tokens into nested PHP arrays.
 */
function mua_parse_sexpr_node(array $tokens, int &$idx)
{
    if (!isset($tokens[$idx])) {
        return null;
    }

    if ($tokens[$idx] === '(') {
        $idx++;
        $list = [];
        while (isset($tokens[$idx]) && $tokens[$idx] !== ')') {
            $list[] = mua_parse_sexpr_node($tokens, $idx);
        }
        if (isset($tokens[$idx]) && $tokens[$idx] === ')') {
            $idx++;
        }
        return $list;
    }

    return $tokens[$idx++];
}

/**
 * Collect all readable TEXT/PLAIN and TEXT/HTML parts in a BODYSTRUCTURE tree
 * and choose the best candidate (preferring TEXT/PLAIN, falling back to TEXT/HTML).
 */
function mua_find_best_body_part(array $tree): ?array
{
    $candidates = [];
    mua_collect_text_parts($tree, '', $candidates);

    if (empty($candidates)) {
        return null;
    }

    // First choice: non-attachment TEXT/PLAIN with non-zero bytes
    foreach ($candidates as $c) {
        if ($c['subtype'] === 'PLAIN' && !$c['is_attachment'] && $c['size'] > 0) {
            return $c;
        }
    }

    // Second choice: non-attachment TEXT/HTML
    foreach ($candidates as $c) {
        if ($c['subtype'] === 'HTML' && !$c['is_attachment'] && $c['size'] > 0) {
            return $c;
        }
    }

    // Final fallback: any TEXT/PLAIN or TEXT/HTML part found
    return $candidates[0];
}

/**
 * Recursively walk a BODYSTRUCTURE tree (including nested MESSAGE/RFC822 forwards).
 */
function mua_collect_text_parts(array $node, string $prefix, array &$out): void
{
    if (empty($node)) {
        return;
    }

    // Multipart container: starts with child part arrays
    if (is_array($node[0])) {
        $partIndex = 1;
        foreach ($node as $child) {
            if (!is_array($child)) {
                break; // Reached multipart subtype string (e.g., "MIXED", "ALTERNATIVE")
            }
            $childPartNum = ($prefix === '') ? (string)$partIndex : "{$prefix}.{$partIndex}";
            mua_collect_text_parts($child, $childPartNum, $out);
            $partIndex++;
        }
        return;
    }

    $type = strtoupper((string)($node[0] ?? ''));
    $subtype = strtoupper((string)($node[1] ?? ''));

    // Handle forwarded emails embedded as MESSAGE/RFC822
    if ($type === 'MESSAGE' && $subtype === 'RFC822' && isset($node[8]) && is_array($node[8])) {
        $innerPrefix = ($prefix === '') ? '1' : $prefix;
        if (!is_array($node[8][0] ?? null)) {
            $innerPrefix .= '.1';
        }
        mua_collect_text_parts($node[8], $innerPrefix, $out);
        return;
    }

    if ($type === 'TEXT' && ($subtype === 'PLAIN' || $subtype === 'HTML')) {
        $charset = 'UTF-8';
        if (isset($node[2]) && is_array($node[2])) {
            $params = $node[2];
            for ($i = 0; $i + 1 < count($params); $i += 2) {
                if (strtoupper((string)$params[$i]) === 'CHARSET' && !empty($params[$i + 1])) {
                    $charset = (string)$params[$i + 1];
                    break;
                }
            }
        }

        // Check Content-Disposition (index 8 on single-part TEXT nodes)
        $isAttachment = false;
        if (isset($node[8]) && is_array($node[8])) {
            $disp = strtoupper((string)($node[8][0] ?? ''));
            if ($disp === 'ATTACHMENT') {
                $isAttachment = true;
            }
        }

        $encoding = strtoupper((string)($node[5] ?? '7BIT'));
        $size = (int)($node[6] ?? 0);

        $out[] = [
            'part'          => ($prefix === '') ? '1' : $prefix,
            'subtype'       => $subtype,
            'charset'       => $charset,
            'encoding'      => $encoding,
            'size'          => $size,
            'is_attachment' => $isAttachment,
        ];
    }
}

/**
 * Convert a raw IMAP body part (plain or legacy HTML) into normalized UTF-8 text
 * and, for HTML emails, a sanitized HTML string for safe sandboxed rendering.
 */
function mua_convert_raw_part_to_modern(string $rawBody, string $subtype, string $encoding, string $charset): array
{
    $decoded = mua_decode_body_part($rawBody, $encoding, $charset);

    if (strtoupper($subtype) === 'HTML') {
        $plainText = mua_html_to_plain_text($decoded);
        $safeHtml = mua_sanitize_html_for_sandbox($decoded);
        return [
            'body_text' => $plainText !== '' ? $plainText : '[Empty HTML message]',
            'body_html' => $safeHtml,
        ];
    }

    return [
        'body_text' => $decoded,
        'body_html' => '',
    ];
}

/**
 * Strip legacy HTML markup, style blocks, and scripts into clean readable UTF-8 text.
 */
function mua_html_to_plain_text(string $html): string
{
    if (trim($html) === '') {
        return '';
    }

    $prevErrors = libxml_use_internal_errors(true);
    $dom = new DOMDocument();
    $wrapped = '<!DOCTYPE html><html><head><meta http-equiv="Content-Type" content="text/html; charset=utf-8"></head><body>' . $html . '</body></html>';
    $dom->loadHTML($wrapped, LIBXML_NOWARNING | LIBXML_NOERROR);
    libxml_clear_errors();
    libxml_use_internal_errors($prevErrors);

    // Remove non-visible tags completely
    foreach (['script', 'style', 'head', 'title', 'noscript'] as $tagName) {
        $nodes = $dom->getElementsByTagName($tagName);
        for ($i = $nodes->length - 1; $i >= 0; $i--) {
            $node = $nodes->item($i);
            if ($node && $node->parentNode) {
                $node->parentNode->removeChild($node);
            }
        }
    }

    // Insert line breaks for <br> and block-level containers
    $brNodes = $dom->getElementsByTagName('br');
    for ($i = $brNodes->length - 1; $i >= 0; $i--) {
        $br = $brNodes->item($i);
        if ($br && $br->parentNode) {
            $br->parentNode->replaceChild($dom->createTextNode("\n"), $br);
        }
    }

    foreach (['p', 'div', 'tr', 'li', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'blockquote'] as $blockTag) {
        $blocks = $dom->getElementsByTagName($blockTag);
        for ($i = $blocks->length - 1; $i >= 0; $i--) {
            $el = $blocks->item($i);
            if ($el) {
                $el->appendChild($dom->createTextNode("\n"));
            }
        }
    }

    $bodyNode = $dom->getElementsByTagName('body')->item(0);
    $text = $bodyNode ? $bodyNode->textContent : $dom->textContent;

    $text = html_entity_decode($text, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    $text = str_replace(["\r\n", "\r", "\xC2\xA0"], ["\n", "\n", ' '], $text);
    $text = preg_replace("/[ \t]+\n/", "\n", $text) ?? $text;
    $text = preg_replace("/\n{3,}/", "\n\n", $text) ?? $text;

    return trim(mb_scrub($text, 'UTF-8'));
}

/**
 * Sanitize legacy HTML so it can be displayed safely inside an <iframe sandbox="">
 * with zero scripts, forms, or external tracking pixels.
 */
function mua_sanitize_html_for_sandbox(string $html): string
{
    if (trim($html) === '') {
        return '';
    }

    $prevErrors = libxml_use_internal_errors(true);
    $dom = new DOMDocument();
    $wrapped = '<!DOCTYPE html><html><head><meta http-equiv="Content-Type" content="text/html; charset=utf-8"></head><body>' . $html . '</body></html>';
    $dom->loadHTML($wrapped, LIBXML_NOWARNING | LIBXML_NOERROR);
    libxml_clear_errors();
    libxml_use_internal_errors($prevErrors);

    // Strip active or embedding tags
    $blockedTags = ['script', 'iframe', 'frame', 'frameset', 'object', 'embed', 'applet', 'form', 'input', 'button', 'textarea', 'select', 'meta', 'base', 'link'];
    foreach ($blockedTags as $tagName) {
        $nodes = $dom->getElementsByTagName($tagName);
        for ($i = $nodes->length - 1; $i >= 0; $i--) {
            $node = $nodes->item($i);
            if ($node && $node->parentNode) {
                $node->parentNode->removeChild($node);
            }
        }
    }

    // Strip inline event handlers (on*) and block remote tracking pixel URLs
    $allElements = $dom->getElementsByTagName('*');
    foreach ($allElements as $el) {
        if (!$el->hasAttributes()) {
            continue;
        }
        $toRemove = [];
        foreach ($el->attributes as $attr) {
            $name = strtolower($attr->name);
            $val = trim($attr->value);

            if (str_starts_with($name, 'on')) {
                $toRemove[] = $attr->name;
                continue;
            }

            if ($name === 'href' || $name === 'src' || $name === 'action' || $name === 'background') {
                if (preg_match('/^\s*(javascript|vbscript|data):/i', $val)) {
                    $toRemove[] = $attr->name;
                    continue;
                }
                // Block remote image/resource loading to stop tracking pixels
                if (($name === 'src' || $name === 'background') && preg_match('#^https?://#i', $val)) {
                    $toRemove[] = $attr->name;
                }
            }
        }
        foreach ($toRemove as $attrName) {
            $el->removeAttribute($attrName);
        }
    }

    $bodyNode = $dom->getElementsByTagName('body')->item(0);
    if (!$bodyNode) {
        return '';
    }

    $innerHtml = '';
    foreach ($bodyNode->childNodes as $child) {
        $innerHtml .= $dom->saveHTML($child);
    }

    return trim(mb_scrub($innerHtml, 'UTF-8'));
}

/**
 * Parse unfolded RFC 5322 email headers into a lowercase associative array.
 */
function mua_parse_headers(string $rawHeaders): array
{
    $unfolded = preg_replace("/\r?\n[ \t]+/", ' ', $rawHeaders) ?? $rawHeaders;
    $lines = preg_split("/\r?\n/", $unfolded) ?: [];
    $headers = [];

    foreach ($lines as $line) {
        $pos = strpos($line, ':');
        if ($pos === false) {
            continue;
        }
        $name = strtolower(trim(substr($line, 0, $pos)));
        $val = trim(substr($line, $pos + 1));
        if ($name !== '') {
            $headers[$name] = $val;
        }
    }

    return $headers;
}

/**
 * Decode MIME-encoded header words (=?UTF-8?B?...?=) cleanly into UTF-8.
 */
function mua_decode_mime_header(string $value): string
{
    $value = trim($value);
    if ($value === '') {
        return '';
    }

    if (function_exists('iconv_mime_decode')) {
        $decoded = @iconv_mime_decode($value, ICONV_MIME_DECODE_CONTINUE_ON_ERROR, 'UTF-8');
        if ($decoded !== false) {
            return mb_scrub($decoded, 'UTF-8');
        }
    }

    $decoded = @mb_decode_mimeheader($value);
    return mb_scrub((string)$decoded, 'UTF-8');
}

/**
 * Decode transfer encoding (quoted-printable / base64) and normalize legacy charsets to UTF-8.
 */
function mua_decode_body_part(string $rawBody, string $encoding, string $charset): string
{
    $text = match ($encoding) {
        'QUOTED-PRINTABLE' => quoted_printable_decode($rawBody),
        'BASE64'           => (string)base64_decode($rawBody, false),
        default            => $rawBody,
    };

    $charsetUpper = strtoupper(trim($charset));

    // Upgrade ISO-8859-1 / CP1252 aliases to Windows-1252 so smart quotes & dashes decode cleanly
    if (in_array($charsetUpper, ['ISO-8859-1', 'LATIN1', 'CP1252', 'ANSI_X3.4-1968'], true)) {
        $charsetUpper = 'Windows-1252';
    }

    if ($charsetUpper !== '' && $charsetUpper !== 'UTF-8' && $charsetUpper !== 'US-ASCII') {
        $supported = array_map('strtoupper', mb_list_encodings());
        if (in_array(strtoupper($charsetUpper), $supported, true)) {
            $converted = @mb_convert_encoding($text, 'UTF-8', $charsetUpper);
            if ($converted !== false) {
                $text = $converted;
            }
        }
    }

    // Fallback auto-detection for mislabeled or unlabeled 1990s/2000s emails
    if (!mb_check_encoding($text, 'UTF-8')) {
        $detected = mb_detect_encoding($text, ['UTF-8', 'Windows-1252', 'ISO-8859-1'], true);
        if ($detected !== false && $detected !== 'UTF-8') {
            $converted = @mb_convert_encoding($text, 'UTF-8', $detected);
            if ($converted !== false) {
                $text = $converted;
            }
        }
    }

    $text = str_replace(["\r\n", "\r"], "\n", $text);
    return trim(mb_scrub($text, 'UTF-8'));
}

/**
 * Normalize an email Date header into a clean sortable UTC timestamp string.
 */
function mua_normalize_date(string $dateHeader): string
{
    $clean = preg_replace('/\s*\([^)]*\)\s*$/', '', trim($dateHeader)) ?? trim($dateHeader);
    $ts = strtotime($clean);
    if ($ts === false) {
        return $clean !== '' ? $clean : gmdate('Y-m-d H:i:s');
    }
    return gmdate('Y-m-d H:i:s', $ts);
}