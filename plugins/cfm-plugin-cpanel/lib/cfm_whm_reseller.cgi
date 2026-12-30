#!/usr/local/cpanel/3rdparty/bin/php
<?php

// CFM for a WHM reseller: the cPanel plugin's scoped view, over every account
// the reseller owns. Runs as nobody (appconfig/cfm_whm_reseller.conf) and holds
// no admin credential: the daemon checks the WHM session and picks the accounts.
parse_str((string)getenv('QUERY_STRING'), $_GET);
foreach ([
    'REQUEST_METHOD',
    'REQUEST_URI',
    'QUERY_STRING',
    'REMOTE_USER',
    'CP_SECURITY_TOKEN',
    'cp_security_token',
    'HTTP_COOKIE',
] as $k) {
    $_SERVER[$k] = (string)getenv($k);
}
foreach (explode(';', (string)getenv('HTTP_COOKIE')) as $pair) {
    $pair = trim($pair);
    if (($eq = strpos($pair, '=')) !== false) {
        $_COOKIE[urldecode(substr($pair, 0, $eq))] = urldecode(substr($pair, $eq + 1));
    }
}

// root sees this entry too (it has every ACL), and has the whole node instead.
if ($_SERVER['REMOTE_USER'] === 'root') {
    echo "Content-Type: text/html; charset=utf-8\r\n\r\n";
    echo '<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=cfm_whm.cgi">'
        . '<p><a href="cfm_whm.cgi">CFM Admin</a></p>';
    exit;
}

require_once '/usr/local/cpanel/base/cfm/lib/bootstrap.php';
cfm_bootstrap('whm-reseller');
