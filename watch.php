#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Watch an IMAP mailbox and POST new messages to a webhook.
 * Uses a minimal IMAP client over ssl:// — no php-imap extension.
 * Secrets stay in separate files, not in this script or in git.
 */

function omw_fail(int $code, string $msg): void
{
    fwrite(STDERR, 'office-mail-watcher: ' . $msg . "\n");
    exit($code);
}

function omw_read_secret(string $path, string $label): string
{
    if (!is_readable($path)) {
        omw_fail(1, 'Cannot read ' . $label . ' file: ' . $path);
    }
    $value = trim((string) file_get_contents($path));
    if ($value === '') {
        omw_fail(1, $label . ' file is empty: ' . $path);
    }
    return $value;
}

function omw_load_config(): array
{
    $path = __DIR__ . '/config.php';
    if (!is_readable($path)) {
        omw_fail(1, 'Missing config.php next to watch.php. Copy config.example.php to config.php and set the secret file paths.');
    }
    $cfg = require $path;
    if (!is_array($cfg)) {
        omw_fail(1, 'config.php must return an array.');
    }
    foreach (['imap_host', 'imap_port', 'imap_user', 'mailbox', 'webhook_url', 'imap_password_file', 'webhook_secret_file', 'state_file'] as $key) {
        if (!isset($cfg[$key]) || $cfg[$key] === '') {
            omw_fail(1, 'config.php is missing "' . $key . '".');
        }
    }
    $cfg['imap_port'] = (int) $cfg['imap_port'];
    $cfg['verify_peer'] = array_key_exists('verify_peer', $cfg) ? (bool) $cfg['verify_peer'] : true;
    return $cfg;
}

function omw_quoted(string $s): string
{
    return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $s) . '"';
}

function omw_needs_literal(string $s): bool
{
    return (bool) preg_match('/[\x00-\x1f\x7f-\xff]/', $s);
}

class OmW_Imap
{
    private $fp;
    private $n = 0;

    public function __construct(string $host, int $port, bool $verifyPeer, int $timeout = 30)
    {
        $ctx = stream_context_create([
            'ssl' => [
                'verify_peer' => $verifyPeer,
                'verify_peer_name' => $verifyPeer,
                'allow_self_signed' => !$verifyPeer,
            ],
        ]);
        $errno = 0;
        $errstr = '';
        $fp = @stream_socket_client(
            'ssl://' . $host . ':' . $port,
            $errno,
            $errstr,
            $timeout,
            STREAM_CLIENT_CONNECT,
            $ctx
        );
        if ($fp === false) {
            throw new RuntimeException('Cannot connect to ssl://' . $host . ':' . $port . ': ' . $errstr . ' (' . $errno . ')');
        }
        $this->fp = $fp;
        stream_set_timeout($this->fp, $timeout);
        $greeting = $this->readLine();
        if (!preg_match('/^\* (OK|PREAUTH)\b/i', $greeting)) {
            throw new RuntimeException('Bad IMAP greeting: ' . trim($greeting));
        }
    }

    public function login(string $user, string $pass): void
    {
        $u = omw_quoted($user);
        if (omw_needs_literal($pass)) {
            $tag = $this->tag();
            $this->write($tag . ' LOGIN ' . $u . ' {' . strlen($pass) . "}\r\n");
            $cont = $this->readLine();
            if ($cont === '' || $cont[0] !== '+') {
                throw new RuntimeException('IMAP LOGIN not accepted: ' . trim($cont));
            }
            $this->write($pass . "\r\n");
            $this->finish($tag);
            return;
        }
        $this->cmd('LOGIN ' . $u . ' ' . omw_quoted($pass));
    }

    public function examine(string $mailbox): array
    {
        $box = (strcasecmp($mailbox, 'INBOX') === 0) ? 'INBOX' : omw_quoted($mailbox);
        [$lines] = $this->cmd('EXAMINE ' . $box);
        $blob = implode('', $lines);
        $uidvalidity = null;
        $uidnext = null;
        if (preg_match('/\[UIDVALIDITY (\d+)\]/i', $blob, $m)) {
            $uidvalidity = $m[1];
        }
        if (preg_match('/\[UIDNEXT (\d+)\]/i', $blob, $m)) {
            $uidnext = (int) $m[1];
        }
        if ($uidvalidity === null) {
            throw new RuntimeException('EXAMINE did not return UIDVALIDITY');
        }
        if ($uidnext !== null) {
            $maxUid = max(0, $uidnext - 1);
        } else {
            $uids = $this->searchFrom(1);
            $maxUid = $uids ? max($uids) : 0;
        }
        return ['uidvalidity' => $uidvalidity, 'max_uid' => $maxUid];
    }

    /** @return int[] */
    public function searchFrom(int $fromUid): array
    {
        [$lines] = $this->cmd('UID SEARCH UID ' . $fromUid . ':*');
        $uids = [];
        foreach ($lines as $line) {
            if (!preg_match('/^\* SEARCH\b(.*)/i', $line, $m)) {
                continue;
            }
            if (preg_match_all('/\d+/', $m[1], $nums)) {
                foreach ($nums[0] as $n) {
                    $uids[] = (int) $n;
                }
            }
        }
        $uids = array_values(array_unique($uids));
        sort($uids, SORT_NUMERIC);
        // RFC 3501: a range like 559:* still includes the last message,
        // even when 559 is higher than any assigned UID. Drop older UIDs.
        $uids = array_values(array_filter($uids, function ($u) use ($fromUid) {
            return $u >= $fromUid;
        }));
        return $uids;
    }

    /** @param int[] $uids */
    public function fetchMessages(array $uids): array
    {
        if (!$uids) {
            return [];
        }
        [$lines] = $this->cmd('UID FETCH ' . $uids[0] . ':' . $uids[count($uids) - 1] . ' (BODY.PEEK[])');
        $wanted = array_flip($uids);
        $out = [];
        foreach ($lines as $line) {
            if (!preg_match('/^\* \d+ FETCH\b/i', $line)) {
                continue;
            }
            $parsed = omw_parse_fetch($line);
            if ($parsed === null || !isset($wanted[$parsed['uid']])) {
                continue;
            }
            $out[$parsed['uid']] = $parsed['message'];
        }
        $messages = [];
        foreach ($uids as $uid) {
            if (!isset($out[$uid])) {
                throw new RuntimeException('FETCH did not return UID ' . $uid);
            }
            $messages[] = $out[$uid];
        }
        return $messages;
    }

    public function logout(): void
    {
        try {
            if (is_resource($this->fp)) {
                $this->cmd('LOGOUT');
            }
        } catch (Throwable $e) {
            // Closing anyway.
        }
        if (is_resource($this->fp)) {
            fclose($this->fp);
        }
    }

    private function tag(): string
    {
        $this->n++;
        return 'A' . $this->n;
    }

    private function write(string $s): void
    {
        $n = fwrite($this->fp, $s);
        if ($n === false || $n < strlen($s)) {
            throw new RuntimeException('IMAP write failed');
        }
    }

    private function readLine(): string
    {
        $buf = '';
        while (true) {
            $line = fgets($this->fp, 65536);
            if ($line === false) {
                $meta = stream_get_meta_data($this->fp);
                $why = !empty($meta['timed_out']) ? 'timed out' : 'connection closed';
                throw new RuntimeException('IMAP read ' . $why);
            }
            $buf .= $line;
            if (preg_match('/\{(\d+)\+?\}\r\n$/', $line, $m)) {
                $need = (int) $m[1];
                $got = 0;
                while ($got < $need) {
                    $chunk = fread($this->fp, $need - $got);
                    if ($chunk === false || $chunk === '') {
                        throw new RuntimeException('IMAP literal read failed');
                    }
                    $buf .= $chunk;
                    $got += strlen($chunk);
                }
                continue;
            }
            if (substr($line, -1) === "\n") {
                return $buf;
            }
        }
    }

    /** @return array{0: string[], 1: string} */
    private function cmd(string $command): array
    {
        $tag = $this->tag();
        $this->write($tag . ' ' . $command . "\r\n");
        return $this->finish($tag);
    }

    /** @return array{0: string[], 1: string} */
    private function finish(string $tag): array
    {
        $untagged = [];
        $prefix = $tag . ' ';
        while (true) {
            $line = $this->readLine();
            if (strpos($line, $prefix) === 0) {
                if (!preg_match('/^' . preg_quote($tag, '/') . ' (OK|NO|BAD)\b/i', $line, $m)) {
                    throw new RuntimeException('Unexpected tagged IMAP response: ' . trim($line));
                }
                if (strcasecmp($m[1], 'OK') !== 0) {
                    throw new RuntimeException(trim($line));
                }
                return [$untagged, $line];
            }
            if (preg_match('/^\* BYE\b/i', $line)) {
                throw new RuntimeException('IMAP BYE: ' . trim($line));
            }
            $untagged[] = $line;
        }
    }
}

function omw_extract_nstring(string $s, string $afterRegex)
{
    if (!preg_match($afterRegex, $s, $m, PREG_OFFSET_CAPTURE)) {
        return null;
    }
    $rest = substr($s, $m[0][1] + strlen($m[0][0]));
    if (strncmp($rest, 'NIL', 3) === 0) {
        return '';
    }
    if (isset($rest[0]) && $rest[0] === '"') {
        if (!preg_match('/^"((?:\\\\.|[^\\\\"])*)"/s', $rest, $qm)) {
            return null;
        }
        return str_replace(['\\\\', '\\"'], ['\\', '"'], $qm[1]);
    }
    if (preg_match('/^\{(\d+)\+?\}\r\n/s', $rest, $lm)) {
        return substr($rest, strlen($lm[0]), (int) $lm[1]);
    }
    return null;
}

function omw_parse_fetch(string $line)
{
    $uid = null;
    if (preg_match('/\bUID (\d+)/', $line, $m)) {
        $uid = (int) $m[1];
    }
    $rfc822 = omw_extract_nstring($line, '/BODY(?:\.PEEK)?\[\]\s+/');
    if ($uid === null || $rfc822 === null) {
        return null;
    }
    return ['uid' => $uid, 'message' => omw_parse_rfc822($rfc822)];
}

function omw_unfold(string $raw): string
{
    return preg_replace("/\r?\n[ \t]+/", ' ', $raw);
}

function omw_to_utf8(string $s, string $charset): string
{
    $charset = trim($charset);
    if ($charset === '' || strcasecmp($charset, 'UTF-8') === 0 || strcasecmp($charset, 'US-ASCII') === 0 || strcasecmp($charset, 'ASCII') === 0) {
        return $s;
    }
    $out = @iconv($charset, 'UTF-8//IGNORE', $s);
    if ($out !== false) {
        return $out;
    }
    if (function_exists('mb_convert_encoding')) {
        $out = @mb_convert_encoding($s, 'UTF-8', $charset);
        if (is_string($out)) {
            return $out;
        }
    }
    return $s;
}

function omw_decode_mime(string $s): string
{
    $s = omw_unfold($s);
    $s = preg_replace('/(=\?[^?]+\?[BQbq]\?[^?]*\?=)\s+(?==\?)/', '$1', $s);
    return preg_replace_callback('/=\?([^?]+)\?([BQbq])\?([^?]*)\?=/', function ($m) {
        $data = strtoupper($m[2]) === 'B' ? base64_decode($m[3], true) : quoted_printable_decode(str_replace('_', ' ', $m[3]));
        if ($data === false) {
            return $m[0];
        }
        return omw_to_utf8($data, $m[1]);
    }, $s);
}

function omw_parse_headers(string $raw): array
{
    $raw = omw_unfold($raw);
    $headers = [];
    foreach (preg_split("/\r?\n/", trim($raw)) as $line) {
        if (!preg_match('/^([\w-]+)\s*:\s*(.*)$/', $line, $m)) {
            continue;
        }
        $headers[strtolower($m[1])] = trim(omw_decode_mime($m[2]));
    }
    return $headers;
}

function omw_split_head_body(string $raw): array
{
    $raw = str_replace("\r\n", "\n", $raw);
    $pos = strpos($raw, "\n\n");
    if ($pos === false) {
        return [omw_parse_headers($raw), ''];
    }
    return [omw_parse_headers(substr($raw, 0, $pos)), substr($raw, $pos + 2)];
}

function omw_charset(string $ct): string
{
    return preg_match('/charset\s*=\s*"?([A-Za-z0-9._-]+)"?/i', $ct, $m) ? $m[1] : 'UTF-8';
}

function omw_boundary(string $ct)
{
    if (preg_match('/boundary\s*=\s*"([^"]+)"/i', $ct, $m)) {
        return $m[1];
    }
    if (preg_match('/boundary\s*=\s*(\S+)/i', $ct, $m)) {
        return rtrim($m[1], ';');
    }
    return null;
}

function omw_decode_transfer(string $body, string $enc): string
{
    $enc = strtolower(trim($enc));
    if ($enc === 'base64') {
        $decoded = base64_decode(preg_replace('/\s+/', '', $body), true);
        return $decoded === false ? $body : $decoded;
    }
    if ($enc === 'quoted-printable') {
        return quoted_printable_decode($body);
    }
    return $body;
}

function omw_strip_html(string $html): string
{
    $html = preg_replace('~<(script|style)\b[^>]*>.*?</\1>~is', ' ', $html);
    $html = preg_replace('~<br\s*/?>~i', "\n", $html);
    $html = preg_replace('~</p>~i', "\n\n", $html);
    $html = strip_tags($html);
    return html_entity_decode($html, ENT_QUOTES | ENT_HTML5, 'UTF-8');
}

function omw_clip(string $s, int $n = 800): string
{
    $s = str_replace("\r", '', $s);
    $s = preg_replace("/[ \t]+/", ' ', $s);
    $s = preg_replace("/ *\n */", "\n", $s);
    $s = preg_replace("/\n{3,}/", "\n\n", $s);
    $s = trim($s);
    if (strlen($s) <= $n) {
        return $s;
    }
    $cut = substr($s, 0, $n);
    if (preg_match('/^(?:[\x00-\x7F]|[\xC2-\xDF][\x80-\xBF]|[\xE0-\xEF][\x80-\xBF]{2}|[\xF0-\xF4][\x80-\xBF]{3})*/', $cut, $m)) {
        $cut = $m[0];
    }
    return rtrim($cut) . "\xE2\x80\xA6";
}

function omw_part_text(array $headers, string $body, int $depth = 0): array
{
    $ct = $headers['content-type'] ?? 'text/plain';
    $body = omw_decode_transfer($body, $headers['content-transfer-encoding'] ?? '');
    if (preg_match('/multipart\//i', $ct) && $depth < 5) {
        $boundary = omw_boundary($ct);
        $plain = null;
        $html = null;
        if ($boundary !== null) {
            $chunks = explode('--' . $boundary, $body);
            array_shift($chunks);
            foreach ($chunks as $chunk) {
                if (strpos(ltrim($chunk), '--') === 0) {
                    break;
                }
                $chunk = preg_replace('/^\r?\n/', '', $chunk);
                [$ph, $pb] = omw_split_head_body($chunk);
                $got = omw_part_text($ph, $pb, $depth + 1);
                if ($plain === null && $got['plain'] !== null) {
                    $plain = $got['plain'];
                }
                if ($html === null && $got['html'] !== null) {
                    $html = $got['html'];
                }
            }
        }
        return ['plain' => $plain, 'html' => $html];
    }
    $text = omw_to_utf8($body, omw_charset($ct));
    if (preg_match('/text\/html/i', $ct)) {
        return ['plain' => null, 'html' => $text];
    }
    if (preg_match('/text\//i', $ct) || $ct === '') {
        return ['plain' => $text, 'html' => null];
    }
    return ['plain' => null, 'html' => null];
}

function omw_snippet(array $headers, string $body): string
{
    $got = omw_part_text($headers, $body);
    if ($got['plain'] !== null && trim($got['plain']) !== '') {
        return omw_clip($got['plain']);
    }
    if ($got['html'] !== null) {
        return omw_clip(omw_strip_html($got['html']));
    }
    return omw_clip(omw_strip_html($body));
}

function omw_parse_rfc822(string $raw): array
{
    [$headers, $body] = omw_split_head_body($raw);
    return [
        'from' => $headers['from'] ?? '',
        'to' => $headers['to'] ?? '',
        'subject' => $headers['subject'] ?? '',
        'date' => $headers['date'] ?? '',
        'message_id' => $headers['message-id'] ?? '',
        'snippet' => omw_snippet($headers, $body),
    ];
}

function omw_load_state(string $path)
{
    if (!is_file($path)) {
        return null;
    }
    $json = json_decode((string) file_get_contents($path), true);
    if (!is_array($json) || !isset($json['uidvalidity'], $json['last_uid'])) {
        omw_fail(1, 'Corrupt state file: ' . $path);
    }
    return $json;
}

function omw_save_state(string $path, string $uidvalidity, int $lastUid): void
{
    $dir = dirname($path);
    if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
        omw_fail(1, 'Cannot create state directory: ' . $dir);
    }
    $tmp = $path . '.tmp.' . getmypid();
    $data = json_encode(['uidvalidity' => $uidvalidity, 'last_uid' => $lastUid], JSON_UNESCAPED_SLASHES) . "\n";
    if (file_put_contents($tmp, $data) === false) {
        omw_fail(1, 'Cannot write state file: ' . $tmp);
    }
    if (!@rename($tmp, $path)) {
        @unlink($tmp);
        omw_fail(1, 'Cannot replace state file: ' . $path);
    }
}

function omw_post_webhook(string $url, string $secret, array $payload): void
{
    $json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if ($json === false) {
        omw_fail(3, 'Cannot encode webhook JSON');
    }
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_HTTPHEADER => [
                'Authorization: Bearer ' . $secret,
                'Content-Type: application/json',
                'Content-Length: ' . (string) strlen($json),
            ],
            CURLOPT_POSTFIELDS => $json,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 30,
        ]);
        $ok = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($ok === false) {
            omw_fail(3, 'Webhook request failed: ' . $err);
        }
        if ($code < 200 || $code >= 300) {
            omw_fail(3, 'Webhook returned HTTP ' . $code);
        }
        return;
    }
    $headerFile = tempnam(sys_get_temp_dir(), 'omwh');
    $bodyFile = tempnam(sys_get_temp_dir(), 'omwb');
    file_put_contents($headerFile, "Authorization: Bearer $secret\nContent-Type: application/json\n");
    file_put_contents($bodyFile, $json);
    $cmd = 'curl -sS -o /dev/null -w "%{http_code}" -X POST --max-time 30 -H @'
        . escapeshellarg($headerFile) . ' --data-binary @' . escapeshellarg($bodyFile) . ' ' . escapeshellarg($url);
    $codeStr = [];
    $exit = 0;
    exec($cmd, $codeStr, $exit);
    @unlink($headerFile);
    @unlink($bodyFile);
    if ($exit !== 0) {
        omw_fail(3, 'curl exited with status ' . $exit);
    }
    $code = (int) implode('', $codeStr);
    if ($code < 200 || $code >= 300) {
        omw_fail(3, 'Webhook returned HTTP ' . $code);
    }
}

function omw_main(): void
{
    $cfg = omw_load_config();
    $pass = omw_read_secret($cfg['imap_password_file'], 'IMAP password');
    $secret = omw_read_secret($cfg['webhook_secret_file'], 'webhook secret');

    $imap = new OmW_Imap($cfg['imap_host'], $cfg['imap_port'], $cfg['verify_peer']);
    try {
        $imap->login($cfg['imap_user'], $pass);
        $meta = $imap->examine($cfg['mailbox']);
        $state = omw_load_state($cfg['state_file']);
        $reset = $state === null || (string) $state['uidvalidity'] !== (string) $meta['uidvalidity'];
        if ($reset) {
            omw_save_state($cfg['state_file'], $meta['uidvalidity'], (int) $meta['max_uid']);
            return;
        }
        $from = (int) $state['last_uid'] + 1;
        $uids = $imap->searchFrom($from);
        $uids = array_slice($uids, 0, 20);
        if (!$uids) {
            return;
        }
        $messages = $imap->fetchMessages($uids);
    } finally {
        $imap->logout();
    }

    omw_post_webhook($cfg['webhook_url'], $secret, [
        'source' => 'office@isquared.dev',
        'count' => count($messages),
        'messages' => $messages,
    ]);
    omw_save_state($cfg['state_file'], $meta['uidvalidity'], (int) max($uids));
}

if (PHP_SAPI === 'cli' && isset($_SERVER['argv'][0]) && realpath((string) $_SERVER['argv'][0]) === realpath(__FILE__)) {
    try {
        omw_main();
    } catch (Throwable $e) {
        omw_fail(2, $e->getMessage());
    }
}
