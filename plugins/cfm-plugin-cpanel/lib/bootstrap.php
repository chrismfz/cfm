<?php
require_once __DIR__ . '/cfm_api.php';

function cgi_send_headers(string $contentType = 'text/html; charset=utf-8', array $extra = []): void
{
    echo "Content-Type: {$contentType}\r\n";
    foreach ($extra as $h) echo $h . "\r\n";
    echo "\r\n";
}

function get_current_cpanel_user(): string
{
    foreach (['REMOTE_USER', 'CPANEL_USER', 'REMOTE_LOGNAME', 'USER'] as $key) {
        $v = $_SERVER[$key] ?? getenv($key);
        if (is_string($v) && trim($v) !== '') {
            return strtolower(trim(preg_replace('/\s+/', '', $v)));
        }
    }
    return '';
}

function cfm_bootstrap(string $mode): void
{
    if (!in_array($mode, ['whm', 'whm-reseller', 'cpanel'], true)) {
        cgi_send_headers();
        echo '<p>Invalid mode</p>';
        exit;
    }

    // WHM / root — redirect into the full admin UI. When we can mint an admin
    // SSO code against the local daemon (the WHM CGI runs as root, so it can read
    // AUTH_TOKEN), root lands already-authenticated via the admin-bootstrap
    // endpoint. Otherwise we fall back to the plain /cfm-admin/ redirect, which
    // relies on an existing admin session (the pre-SSO behaviour).
    if ($mode === 'whm') {
        // $adminBase follows the request/forwarded host (cfm_whm_base_url). The
        // one-time SSO code below is only valid against THIS node's daemon, so a
        // spoofed X-Forwarded-Host must come only from a trusted proxy — reaching
        // this CGI already requires WHM/root auth.
        $adminBase = cfm_whm_base_url();
        $next = '/cfm-admin/';
        $adminUrl = $adminBase . $next; // fallback target

        $adminToken = cfm_admin_token();
        if ($adminToken !== '') {
            try {
                $codeResp = cfm_api_request('/api/v1/embed/admin-code?next=' . rawurlencode($next), 'GET', null, [
                    'Authorization: Bearer ' . $adminToken,
                ]);
                $code = trim((string)($codeResp['code'] ?? ''));
                if ($code !== '') {
                    $adminUrl = $adminBase . '/cfm-admin/api/v1/embed/admin-bootstrap'
                        . '?code=' . rawurlencode($code)
                        . '&next=' . rawurlencode($next);
                    cfm_debug_log('whm_sso_code_minted', ['next' => $next]);
                } else {
                    cfm_debug_log('whm_sso_no_code_returned', []);
                }
            } catch (Throwable $e) {
                // Older daemon without the admin-code endpoint, or a transient
                // error — fall back to the plain redirect. No regression.
                cfm_debug_log('whm_sso_mint_failed', ['error' => trim($e->getMessage())]);
            }
        } else {
            cfm_debug_log('whm_sso_admin_token_unavailable', []);
        }

        cgi_send_headers();
        echo '<!doctype html><html><head><meta charset=utf-8>'
            . '<meta http-equiv="refresh" content="0;url=' . htmlspecialchars($adminUrl, ENT_QUOTES, 'UTF-8') . '">'
            . '<title>CFM Admin</title></head><body>'
            . '<p>Redirecting to <a href="' . htmlspecialchars($adminUrl, ENT_QUOTES, 'UTF-8') . '">CFM Admin</a>…</p>'
            . '</body></html>';
        exit;
    }

    // cPanel mode, and a reseller in WHM: the same page and the same handshake.
    // Only the panel named to the auth broker differs: "whm" asks for a token
    // over all the reseller's accounts, and needs a WHM session. The reseller
    // is who WHM says (REMOTE_USER); this CGI's own USER is "nobody".
    $isReseller  = $mode === 'whm-reseller';
    $panel       = $isReseller ? 'whm' : 'cpanel';
    $currentUser = $isReseller
        ? strtolower(trim((string)($_SERVER['REMOTE_USER'] ?? '')))
        : get_current_cpanel_user();
    $domains     = [];
    $accounts    = [];
    $dbUsers     = [];
    $databases   = [];
    $error       = '';
    $token       = '';
    $code        = '';
    $pageTitle   = 'CFM Security';
    $socketUIBase = '';

    if ($currentUser === '') {
        $error = 'Could not determine the panel username.';
    } else {
        // Ask CFM (running as root) for the user's domains and DB info.
        $userInfoResult = cfm_get_user_info($currentUser, $panel);

        if (!($userInfoResult['ok'] ?? false)) {
            $httpCode = (int)($userInfoResult['http_code'] ?? 0);
            $apiError = trim((string)($userInfoResult['error'] ?? ''));
            $apiReason = trim((string)($userInfoResult['reason'] ?? ''));
            $hints    = $userInfoResult['hints'] ?? [];
            if (!is_array($hints)) $hints = [];

            if ($httpCode === 401 || $httpCode === 403) {
                $error = 'CFM API auth failed.';
            } else {
                $error = 'CFM API unreachable.';
            }

            $diagHints = [];
            foreach ($hints as $hint) {
                if (is_string($hint) && trim($hint) !== '') {
                    $diagHints[] = trim($hint);
                }
            }

            if ($apiError !== '') {
                $lowerError = strtolower($apiError);
                if (strpos($lowerError, 'timed out') !== false || strpos($lowerError, 'timeout') !== false) {
                    $diagHints[] = 'Request timed out before CFM API responded';
                }
                if (strpos($lowerError, 'failed to connect') !== false || strpos($lowerError, 'couldn\'t connect') !== false) {
                    $diagHints[] = 'Service may not be listening on configured local API port';
                }
            }

            if (!empty($diagHints)) {
                $error .= ' Hints: ' . implode('; ', array_values(array_unique($diagHints))) . '.';
            }
            if ($apiReason !== '' && cfm_debug_enabled()) {
                $error .= ' Reason: ' . $apiReason . '.';
            }
        } else {
            $userInfo = $userInfoResult['data'] ?? [];
            if (!is_array($userInfo)) $userInfo = [];

            // Authoritative plugin metadata source:
            // /api/v1/cpanel/user-info (via cfm_get_user_info). Do not add
            // filesystem/UAPI fallbacks in plugin runtime.
            // Troubleshooting note: in jailed plugin runtime, debug logs may show
            // auth_token_missing_in_plugin_runtime when /etc/cfm/cfm.conf is not
            // readable. This is expected/non-fatal as long as socket scoped-token
            // mint logs success immediately afterward.
            $domains   = $userInfo['domains'] ?? [];
            $accounts  = $userInfo['accounts'] ?? [];
            $dbUsers   = $userInfo['db_users'] ?? [];
            $databases = $userInfo['databases'] ?? [];

            if (!is_array($domains)) $domains = [];
            if (!is_array($accounts)) $accounts = [];
            if (!is_array($dbUsers)) $dbUsers = [];
            if (!is_array($databases)) $databases = [];

            if (empty($domains)) {
                $error = 'No domains found for user "' . $currentUser . '".';
            }
        }

        if ($error === '' && !empty($domains)) {
            $token = trim((string)($userInfoResult['scoped_token'] ?? ''));
            $socketUIBase = trim((string)($userInfoResult['ui_base_url'] ?? ''));
            if ($token === '') {
                $error = 'CFM auth did not return a scoped token.';
            }
        }
    }

    $iframeBase   = cfm_iframe_base_url($socketUIBase);
    $iframeNext   = '/cfm-admin/webdetector/controls/';
    if ($error === '' && $token !== '') {
        try {
            $codeResp = cfm_api_request('/api/v1/embed/code?next=' . rawurlencode($iframeNext), 'GET', null, [
                'Authorization: Bearer ' . $token,
            ]);
            $code = trim((string)($codeResp['code'] ?? ''));
            if ($code === '') {
                $error = 'CFM embed handshake did not return an exchange code.';
            }
        } catch (Throwable $e) {
            $error = 'CFM embed handshake failed: ' . trim($e->getMessage());
        }
    }

    // A reseller's hosts are hundreds: the bar gives their count.
    $scopeSummary = $isReseller
        ? $currentUser . '  ·  ' . count($accounts) . ' accounts  ·  ' . count($domains) . ' host names'
        : implode('  ·  ', $domains);
    $iframeUrl    = $iframeBase . '/cfm-admin/api/v1/embed/bootstrap?code=' . rawurlencode($code)
        . '&next=' . rawurlencode($iframeNext);
    $parsed       = parse_url($iframeBase);
    $iframeOrigin = ($parsed['scheme'] ?? 'https') . '://' . ($parsed['host'] ?? '');
    if (!empty($parsed['port'])) {
        $iframeOrigin .= ':' . $parsed['port'];
    }
    cfm_debug_log('embed_iframe_bootstrap_context', [
        'mode' => $mode,
        'iframe_base' => $iframeBase,
        'iframe_origin' => $iframeOrigin,
        'iframe_url_host' => (string)($parsed['host'] ?? ''),
        'iframe_url_port' => (int)($parsed['port'] ?? 443),
        'token_present' => $token !== '',
        'token_len' => strlen($token),
        'token_hex64' => (bool)preg_match('/^[0-9a-f]{64}$/', $token),
        'code_present' => $code !== '',
        'code_len' => strlen($code),
    ]);

    cgi_send_headers();
    include __DIR__ . '/../templates/index.php';
    exit;
}
