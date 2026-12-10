<?php
declare(strict_types=1);

if (!defined('MUA_APP')) {
    define('MUA_APP', true);
}

require_once __DIR__ . '/config.php';

/**
 * Load OAuth2 Client ID and Client Secret from C:\stuff\mail-data\client_secret.json.
 */
function mua_load_oauth_client(): array
{
    if (!is_file(MUA_CLIENT_SECRET_FILE)) {
        throw new RuntimeException(
            'Missing client_secret.json in ' . MUA_DATA_DIR . '. Please move your downloaded Google JSON file there first.'
        );
    }

    $raw = file_get_contents(MUA_CLIENT_SECRET_FILE);
    $decoded = json_decode((string)$raw, true);

    if (!is_array($decoded)) {
        throw new RuntimeException('client_secret.json is not valid JSON.');
    }

    $creds = $decoded['installed'] ?? $decoded['web'] ?? null;
    if (!is_array($creds) || empty($creds['client_id']) || empty($creds['client_secret'])) {
        throw new RuntimeException('client_secret.json does not contain valid client_id and client_secret fields.');
    }

    return [
        'client_id'     => (string)$creds['client_id'],
        'client_secret' => (string)$creds['client_secret'],
        'auth_uri'      => (string)($creds['auth_uri'] ?? 'https://accounts.google.com/o/oauth2/v2/auth'),
        'token_uri'     => (string)($creds['token_uri'] ?? 'https://oauth2.googleapis.com/token'),
    ];
}

/**
 * Build the exact loopback redirect URI for auth.php based on the validated host.
 */
function mua_get_redirect_uri(): string
{
    $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
    $scriptDir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/mail/auth.php')), '/');
    return 'http://' . $host . $scriptDir . '/auth.php';
}

/**
 * Make a strict HTTPS POST request to Google's OAuth2 token endpoint.
 */
function mua_post_token_request(string $tokenUri, array $params): array
{
    $ch = curl_init($tokenUri);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => http_build_query($params),
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 20,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_HTTPHEADER     => ['Content-Type: application/x-www-form-urlencoded'],
    ]);

    $response = curl_exec($ch);
    $curlErr = curl_error($ch);
    $httpCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($response === false) {
        throw new RuntimeException('cURL error contacting Google OAuth2: ' . $curlErr);
    }

    $data = json_decode($response, true);
    if (!is_array($data)) {
        throw new RuntimeException('Unexpected non-JSON response from Google OAuth2 (HTTP ' . $httpCode . ').');
    }

    if ($httpCode >= 400 || !empty($data['error'])) {
        $msg = (string)($data['error_description'] ?? $data['error'] ?? 'OAuth2 token error');
        throw new RuntimeException('Google OAuth2 error: ' . $msg);
    }

    return $data;
}

/**
 * Save token data safely to C:\stuff\mail-data\token.json.
 */
function mua_save_token_data(array $tokenData): void
{
    $json = json_encode($tokenData, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    if ($json === false || file_put_contents(MUA_TOKEN_FILE, $json, LOCK_EX) === false) {
        throw new RuntimeException('Failed to write token.json to ' . MUA_DATA_DIR);
    }
}

/**
 * Return a valid OAuth2 access token, refreshing it automatically if expired.
 */
function mua_get_valid_access_token(): string
{
    if (!is_file(MUA_TOKEN_FILE)) {
        throw new RuntimeException('Not connected to Gmail yet. Open auth.php to authorize access.');
    }

    $tokenData = json_decode((string)file_get_contents(MUA_TOKEN_FILE), true);
    if (!is_array($tokenData) || empty($tokenData['access_token'])) {
        throw new RuntimeException('Saved token.json is corrupted. Re-authorize via auth.php.');
    }

    $expiresAt = (int)($tokenData['expires_at'] ?? 0);
    // Refresh if expiring within the next 60 seconds
    if (time() < ($expiresAt - 60)) {
        return (string)$tokenData['access_token'];
    }

    if (empty($tokenData['refresh_token'])) {
        throw new RuntimeException('Access token expired and no refresh_token was saved. Re-authorize via auth.php.');
    }

    $client = mua_load_oauth_client();
    $refreshed = mua_post_token_request($client['token_uri'], [
        'client_id'     => $client['client_id'],
        'client_secret' => $client['client_secret'],
        'refresh_token' => (string)$tokenData['refresh_token'],
        'grant_type'    => 'refresh_token',
    ]);

    $tokenData['access_token'] = (string)$refreshed['access_token'];
    $tokenData['expires_at'] = time() + (int)($refreshed['expires_in'] ?? 3500);
    if (!empty($refreshed['refresh_token'])) {
        $tokenData['refresh_token'] = (string)$refreshed['refresh_token'];
    }

    mua_save_token_data($tokenData);
    return $tokenData['access_token'];
}

// Stop here if included as a library by imap_sync.php
if (defined('MUA_LIB_ONLY')) {
    return;
}

mua_send_security_headers();

$error = '';
$success = '';

try {
    $client = mua_load_oauth_client();
    $redirectUri = mua_get_redirect_uri();

    // Handle disconnect POST request
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'disconnect') {
        if (!mua_verify_csrf($_POST['csrf_token'] ?? null)) {
            throw new RuntimeException('Invalid security token. Please reload and try again.');
        }
        if (is_file(MUA_TOKEN_FILE)) {
            unlink(MUA_TOKEN_FILE);
        }
        $success = 'Local OAuth2 token removed. Your Gmail account remains untouched.';
    }

    // Step 1: Redirect user to Google consent screen
    if (($_GET['action'] ?? '') === 'login') {
        $state = bin2hex(random_bytes(32));
        $_SESSION['oauth_state'] = $state;

        $authParams = [
            'client_id'     => $client['client_id'],
            'redirect_uri'  => $redirectUri,
            'response_type' => 'code',
            'scope'         => 'https://mail.google.com/',
            'access_type' => 'offline',
            'prompt'        => 'consent',
            'state'         => $state,
        ];

        header('Location: ' . $client['auth_uri'] . '?' . http_build_query($authParams));
        exit;
    }

    // Step 2: Handle Google OAuth2 callback
    if (isset($_GET['error'])) {
        throw new RuntimeException('Google returned an authorization error: ' . (string)$_GET['error']);
    }

    if (isset($_GET['code'])) {
        $returnedState = (string)($_GET['state'] ?? '');
        $expectedState = (string)($_SESSION['oauth_state'] ?? '');
        unset($_SESSION['oauth_state']);

        if ($expectedState === '' || !hash_equals($expectedState, $returnedState)) {
            throw new RuntimeException('OAuth2 state mismatch. Authorization blocked for your security.');
        }

        $tokenResponse = mua_post_token_request($client['token_uri'], [
            'code'          => (string)$_GET['code'],
            'client_id'     => $client['client_id'],
            'client_secret' => $client['client_secret'],
            'redirect_uri'  => $redirectUri,
            'grant_type'    => 'authorization_code',
        ]);

        $tokenRecord = [
            'access_token'  => (string)$tokenResponse['access_token'],
            'refresh_token' => (string)($tokenResponse['refresh_token'] ?? ''),
            'expires_at'    => time() + (int)($tokenResponse['expires_in'] ?? 3500),
            'created_at'    => gmdate('Y-m-d\TH:i:s\Z'),
        ];

        mua_save_token_data($tokenRecord);
        $success = 'Gmail OAuth2 connected! Your token is saved privately in ' . MUA_DATA_DIR . '.';
    }
} catch (Throwable $e) {
    $error = $e->getMessage();
}

$isConnected = is_file(MUA_TOKEN_FILE);
$tokenInfo = $isConnected ? json_decode((string)file_get_contents(MUA_TOKEN_FILE), true) : null;
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="robots" content="noindex, nofollow">
    <title>Local MUA — Gmail OAuth2 Setup</title>
    <style>
        body { font-family: system-ui, -apple-system, sans-serif; background: #f6f8fa; color: #1f2328; margin: 0; padding: 2rem 1rem; }
        .card { max-width: 620px; margin: 0 auto; background: #fff; border: 1px solid #d0d7de; border-radius: 8px; padding: 1.5rem 2rem; box-shadow: 0 1px 3px rgba(0,0,0,0.05); }
        h1 { font-size: 1.35rem; margin-top: 0; }
        .alert { padding: 0.85rem 1rem; border-radius: 6px; margin-bottom: 1rem; font-size: 0.95rem; }
        .alert-err { background: #ffebe9; border: 1px solid #ff8182; color: #82071e; }
        .alert-ok { background: #dafbe1; border: 1px solid #4ac26b; color: #116329; }
        .badge { display: inline-block; padding: 0.2rem 0.6rem; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }
        .badge-ok { background: #dafbe1; color: #116329; }
        .badge-off { background: #eaeef2; color: #57606a; }
        .btn { display: inline-block; background: #1f883d; color: #fff; text-decoration: none; padding: 0.6rem 1.1rem; border-radius: 6px; font-weight: 600; border: none; cursor: pointer; font-size: 0.95rem; }
        .btn-secondary { background: #24292f; margin-left: 0.5rem; }
        .btn-danger { background: #cf222e; margin-top: 1rem; }
        .meta { font-size: 0.88rem; color: #57606a; line-height: 1.5; margin-top: 1rem; }
        code { background: #f6f8fa; padding: 0.15rem 0.35rem; border-radius: 4px; font-size: 0.88rem; }
    </style>
</head>
<body>
    <main class="card">
        <h1>Local MUA — Gmail OAuth2 Connection</h1>

        <?php if ($error !== ''): ?>
            <div class="alert alert-err"><?= mua_e($error) ?></div>
        <?php endif; ?>

        <?php if ($success !== ''): ?>
            <div class="alert alert-ok"><?= mua_e($success) ?></div>
        <?php endif; ?>

        <p>
            Status:
            <?php if ($isConnected): ?>
                <span class="badge badge-ok">Connected</span>
            <?php else: ?>
                <span class="badge badge-off">Not Connected</span>
            <?php endif; ?>
        </p>

        <?php if ($isConnected && is_array($tokenInfo)): ?>
            <p class="meta">
                Token saved in: <code><?= mua_e(MUA_TOKEN_FILE) ?></code><br>
                Refresh token present: <strong><?= !empty($tokenInfo['refresh_token']) ? 'Yes' : 'No' ?></strong><br>
                Authorized (UTC): <code><?= mua_e((string)($tokenInfo['created_at'] ?? 'Unknown')) ?></code>
            </p>
            <p>
                <a class="btn" href="index.php">Open Inbox</a>
                <a class="btn btn-secondary" href="auth.php?action=login">Re-Authorize</a>
            </p>
            <form method="post" action="auth.php">
                <input type="hidden" name="csrf_token" value="<?= mua_e(mua_csrf_token()) ?>">
                <input type="hidden" name="action" value="disconnect">
                <button type="submit" class="btn btn-danger">Disconnect Local Token</button>
            </form>
        <?php else: ?>
            <p class="meta">
                This will open Google's sign-in screen in your browser and request read/access permission for Gmail IMAP (<code>https://mail.google.com/</code>). Your Gmail password is never stored.
            </p>
            <p>
                <a class="btn" href="auth.php?action=login">Connect Gmail with Google OAuth2</a>
            </p>
        <?php endif; ?>
    </main>
</body>
</html>