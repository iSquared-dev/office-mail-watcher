<?php
/**
 * Copy this file to config.php in the same folder as watch.php and adjust.
 *
 * Do not put the IMAP password or the webhook bearer secret in this file.
 * Each secret goes in its own file: one raw value, no quotes. A trailing
 * newline is fine; the script trims whitespace.
 *
 * Keep this directory, the secrets folder, and state.json outside the web
 * root (not inside httpdocs).
 */
$dir = __DIR__;

return [
    // A scheduled task on the same Plesk server as mail usually talks to
    // IMAP on localhost:993. The certificate is often issued for the public
    // hostname, so verify_peer is false here. If you use a public hostname
    // instead (for example mail.isquared.dev), set verify_peer to true.
    'imap_host' => 'localhost',
    'imap_port' => 993,
    'imap_user' => 'office@isquared.dev',
    'mailbox' => 'INBOX',
    'verify_peer' => false,

    'webhook_url' => 'https://api2.cursor.sh/automations/webhook/450db6fa-0bf5-5c1c-a934-c95c445101d0',

    'imap_password_file' => $dir . '/secrets/imap_password',
    'webhook_secret_file' => $dir . '/secrets/webhook_secret',
    'state_file' => $dir . '/state.json',
];
