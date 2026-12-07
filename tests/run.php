<?php
declare(strict_types=1);

/**
 * Unit-style checks plus a local TLS IMAP + HTTP webhook run.
 * Does not connect to office@ or the real webhook.
 */

$root = dirname(__DIR__);
require $root . '/watch.php';

$failed = 0;
function assert_true($cond, string $label): void
{
    global $failed;
    if ($cond) {
        echo "ok  $label\n";
        return;
    }
    $failed++;
    echo "FAIL  $label\n";
}

function assert_eq($got, $expected, string $label): void
{
    if ($got === $expected) {
        assert_true(true, $label);
        return;
    }
    assert_true(false, $label . ' (got ' . var_export($got, true) . ', expected ' . var_export($expected, true) . ')');
}

// --- MIME / RFC822 parsing, no network ---

$subject = omw_decode_mime('=?UTF-8?B?SGVsbG8g?= =?UTF-8?B?d29ybGQ=?=');
assert_eq($subject, 'Hello world', 'decode adjacent encoded-words');

$wave = omw_decode_mime('=?UTF-8?Q?Hello_=F0=9F=99=8C?=');
assert_eq($wave, "Hello \xF0\x9F\x99\x8C", 'decode Q-encoded UTF-8 subject');

$simple = "From: Ann <ann@example.com>\r\nTo: office@isquared.dev\r\nSubject: Plain\r\nDate: Sun, 6 Dec 2026 19:00:00 -0500\r\nMessage-ID: <a@example.com>\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nHello from a simple body.\r\n";
$parsed = omw_parse_rfc822($simple);
assert_eq($parsed['from'], 'Ann <ann@example.com>', 'simple From');
assert_eq($parsed['to'], 'office@isquared.dev', 'simple To');
assert_eq($parsed['subject'], 'Plain', 'simple Subject');
assert_eq($parsed['date'], 'Sun, 6 Dec 2026 19:00:00 -0500', 'simple Date');
assert_eq($parsed['message_id'], '<a@example.com>', 'simple Message-ID');
assert_eq($parsed['snippet'], 'Hello from a simple body.', 'simple snippet');

$folded = "Subject: Hello\r\n world\r\nFrom: x@y\r\n\r\nHi\r\n";
assert_eq(omw_parse_rfc822($folded)['subject'], 'Hello world', 'folded header');

$multipart = "From: Ann <ann@example.com>\r\nTo: office@isquared.dev\r\nSubject: =?UTF-8?B?TXVsdGlwYXJ0?= \r\nDate: Sun, 6 Dec 2026 19:00:00 -0500\r\nMessage-ID: <mp@example.com>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"bnd\"\r\n\r\nPreamble\r\n--bnd\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nPlain=20part with a long enough line.\r\n--bnd\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n<p>HTML part</p>\r\n--bnd--\r\n";
$mp = omw_parse_rfc822($multipart);
assert_eq($mp['subject'], 'Multipart', 'multipart subject decoded');
assert_eq($mp['snippet'], 'Plain part with a long enough line.', 'prefer text/plain in multipart');

$htmlOnly = "From: a@b\r\nTo: c@d\r\nSubject: Html\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n<p>Hi &amp; welcome</p><script>x()</script><br>Next";
assert_eq(omw_parse_rfc822($htmlOnly)['snippet'], "Hi & welcome\n\nNext", 'strip HTML when no plain part');

$long = str_repeat('abcdefghij', 90); // 900 chars
assert_true(strlen(omw_clip($long, 800)) <= 800 + 3, 'clip length includes ellipsis only');
assert_true(substr(omw_clip($long, 800), -3) === "\xE2\x80\xA6", 'clip ends with ellipsis');

$fetch = "* 1 FETCH (UID 42 BODY[] {13}\r\nFrom: a\r\n\r\nHi)";
$parsedFetch = omw_parse_fetch($fetch);
assert_eq($parsedFetch['uid'], 42, 'FETCH uid');
assert_eq($parsedFetch['message']['from'], 'a', 'FETCH body parsed');
assert_eq($parsedFetch['message']['snippet'], 'Hi', 'FETCH snippet');

// Literal that itself ends with {4}\r\n must not confuse the extractor.
$inner = "From: a\r\n\r\n{4}\r\n";
$fetch2 = "* 2 FETCH (UID 7 BODY[] {" . strlen($inner) . "}\r\n" . $inner . ")";
$parsed2 = omw_parse_fetch($fetch2);
assert_eq($parsed2['message']['snippet'], "{4}", 'literal content looking like a size marker');

// --- Integration: fake TLS IMAP + webhook ---

function free_port(): int
{
    $s = stream_socket_server('tcp://127.0.0.1:0');
    if ($s === false) {
        throw new RuntimeException('cannot allocate port');
    }
    $name = stream_socket_get_name($s, false);
    fclose($s);
    $parts = explode(':', $name);
    return (int) end($parts);
}

function rfc822_msg(int $n, string $subject, string $body): string
{
    return "From: Sender $n <sender$n@example.com>\r\n"
        . "To: office@isquared.dev\r\n"
        . "Subject: $subject\r\n"
        . "Date: Sun, 6 Dec 2026 19:00:00 -0500\r\n"
        . "Message-ID: <msg$n@example.com>\r\n"
        . "Content-Type: text/plain; charset=UTF-8\r\n"
        . "\r\n"
        . $body . "\r\n";
}

function write_box(string $path, string $uv, array $messages): void
{
    file_put_contents($path, json_encode(['uidvalidity' => $uv, 'messages' => $messages], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
}

function run_watch(string $dir, string &$stdout, string &$stderr): int
{
    $watch = escapeshellarg(dirname(__DIR__) . '/watch.php');
    $cmd = 'php ' . $watch;
    $desc = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
    $proc = proc_open($cmd, $desc, $pipes, $dir);
    if (!is_resource($proc)) {
        throw new RuntimeException('proc_open failed');
    }
    fclose($pipes[0]);
    $stdout = stream_get_contents($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return proc_close($proc);
}

function webhook_log(string $dir): array
{
    $path = $dir . '/webhook.log';
    if (!is_file($path)) {
        return [];
    }
    $out = [];
    foreach (file($path, FILE_IGNORE_NEW_LINES) as $line) {
        if ($line !== '') {
            $out[] = json_decode($line, true);
        }
    }
    return $out;
}

function start_procs(string $tmp, int $imapPort, int $httpPort, string $cert, string $box): array
{
    $imapCmd = 'php ' . escapeshellarg(__DIR__ . '/imap-server.php') . ' ' . $imapPort . ' ' . escapeshellarg($cert) . ' ' . escapeshellarg($box);
    $httpCmd = 'OMW_TEST_DIR=' . escapeshellarg($tmp) . ' php -S 127.0.0.1:' . $httpPort . ' ' . escapeshellarg(__DIR__ . '/webhook-router.php');
    $desc = [0 => ['pipe', 'r'], 1 => ['file', $tmp . '/imap.out', 'w'], 2 => ['file', $tmp . '/imap.err', 'w']];
    $imap = proc_open($imapCmd, $desc, $pipesI);
    fclose($pipesI[0]);
    $descH = [0 => ['pipe', 'r'], 1 => ['file', $tmp . '/http.out', 'w'], 2 => ['file', $tmp . '/http.err', 'w']];
    $http = proc_open($httpCmd, $descH, $pipesH, $tmp, ['OMW_TEST_DIR' => $tmp]);
    fclose($pipesH[0]);
    $deadline = microtime(true) + 5;
    $imapUp = false;
    $httpUp = false;
    while (microtime(true) < $deadline) {
        if (!$imapUp) {
            $errno = 0;
            $errstr = '';
            $ctx = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true]]);
            $c = @stream_socket_client('ssl://127.0.0.1:' . $imapPort, $errno, $errstr, 0.2, STREAM_CLIENT_CONNECT, $ctx);
            if ($c) {
                fclose($c);
                $imapUp = true;
            }
        }
        if (!$httpUp) {
            $c = @stream_socket_client('tcp://127.0.0.1:' . $httpPort, $errno, $errstr, 0.2);
            if ($c) {
                fclose($c);
                $httpUp = true;
            }
        }
        if ($imapUp && $httpUp) {
            break;
        }
        usleep(50000);
    }
    if (!$imapUp || !$httpUp) {
        throw new RuntimeException('servers did not start (imap=' . (int) $imapUp . ' http=' . (int) $httpUp . ' imap.err=' . @file_get_contents($tmp . '/imap.err') . ')');
    }
    return [$imap, $http];
}

function stop_procs(array $procs): void
{
    foreach ($procs as $p) {
        if (!is_resource($p)) {
            continue;
        }
        $st = proc_get_status($p);
        if (!empty($st['pid'])) {
            @posix_kill($st['pid'], SIGTERM);
        }
        proc_close($p);
    }
}

$tmp = __DIR__ . '/tmp';
if (is_dir($tmp)) {
    foreach (glob($tmp . '/*') ?: [] as $f) {
        @unlink($f);
    }
} else {
    mkdir($tmp, 0700, true);
}

$cert = $tmp . '/server.pem';
$key = $tmp . '/server.key';
$csrOut = [];
$csrExit = 0;
exec('openssl req -x509 -newkey rsa:2048 -keyout ' . escapeshellarg($key) . ' -out ' . escapeshellarg($tmp . '/server.crt') . ' -days 1 -nodes -subj "/CN=localhost" 2>/dev/null', $csrOut, $csrExit);
if ($csrExit !== 0) {
    fwrite(STDERR, "openssl failed to create a test certificate\n");
    exit(1);
}
file_put_contents($cert, file_get_contents($key) . file_get_contents($tmp . '/server.crt'));

$box = $tmp . '/mailbox.json';
$existing = [];
for ($i = 1; $i <= 3; $i++) {
    $existing[] = ['uid' => $i, 'rfc822' => rfc822_msg($i, "Old $i", "Old body $i")];
}
write_box($box, '999', $existing);

$imapPort = free_port();
$httpPort = free_port();
$procs = start_procs($tmp, $imapPort, $httpPort, $cert, $box);

if (!is_dir($tmp . '/secrets') && !mkdir($tmp . '/secrets', 0700, true)) {
    throw new RuntimeException('cannot create secrets dir');
}
file_put_contents($tmp . '/secrets/imap_password', "test-pass\n");
file_put_contents($tmp . '/secrets/webhook_secret', "test-webhook-secret\n");
file_put_contents($tmp . '/config.php', '<?php return ' . var_export([
    'imap_host' => '127.0.0.1',
    'imap_port' => $imapPort,
    'imap_user' => 'office@isquared.dev',
    'mailbox' => 'INBOX',
    'verify_peer' => false,
    'webhook_url' => 'http://127.0.0.1:' . $httpPort . '/hook',
    'imap_password_file' => $tmp . '/secrets/imap_password',
    'webhook_secret_file' => $tmp . '/secrets/webhook_secret',
    'state_file' => $tmp . '/state.json',
], true) . ";\n");

// watch.php loads config.php from __DIR__ (the repo root). Point a
// temporary copy at the test config by running from a wrapper dir? No:
// omw_load_config uses __DIR__ of watch.php. We'll write a test runner
// that copies config into the repo root — BAD, might overwrite.
// Instead, create a temp copy of watch.php? Too heavy.
// Better: put a symlink? Or invoke via a stub.
//
// Simplest for tests: write config.php into a work copy of the script
// directory? We must not write config.php into the repo (gitignored, but
// messy). Use a wrapper that chdir doesn't help.
//
// I'll copy watch.php into $tmp and write config.php there. The copy
// still has __DIR__ of the copy. Good.

copy($root . '/watch.php', $tmp . '/watch.php');

try {
    // 1) First run seeds state, no webhook.
    $out = $err = '';
    $code = 0;
    $run = function () use ($tmp, &$out, &$err): int {
        $cmd = 'php ' . escapeshellarg($tmp . '/watch.php');
        $desc = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $proc = proc_open($cmd, $desc, $pipes, $tmp);
        fclose($pipes[0]);
        $out = stream_get_contents($pipes[1]);
        $err = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        return proc_close($proc);
    };

    $code = $run();
    assert_eq($code, 0, 'first run exit 0');
    assert_eq($out, '', 'first run silent stdout');
    assert_eq($err, '', 'first run silent stderr');
    $state = json_decode((string) file_get_contents($tmp . '/state.json'), true);
    assert_eq($state['uidvalidity'], '999', 'seeded uidvalidity');
    assert_eq($state['last_uid'], 3, 'seeded last_uid is current max, not 0');
    assert_eq(webhook_log($tmp), [], 'first run does not POST');

    // 2) Add one new message; second run should POST it.
    $existing[] = ['uid' => 4, 'rfc822' => rfc822_msg(4, '=?UTF-8?B?TmV3IG1haWw=?=', 'This is the new message body.')];
    write_box($box, '999', $existing);
    $code = $run();
    assert_eq($code, 0, 'second run exit 0');
    assert_eq($err, '', 'second run silent stderr: ' . $err);
    $log = webhook_log($tmp);
    assert_eq(count($log), 1, 'one webhook POST');
    if ($log) {
        $auth = $log[0]['headers']['HTTP_AUTHORIZATION'] ?? '';
        assert_eq($auth, 'Bearer test-webhook-secret', 'Authorization bearer header');
        $payload = json_decode($log[0]['body'], true);
        assert_eq($payload['source'], 'office@isquared.dev', 'payload source');
        assert_eq($payload['count'], 1, 'payload count');
        assert_eq($payload['messages'][0]['subject'], 'New mail', 'posted subject decoded');
        assert_eq($payload['messages'][0]['from'], 'Sender 4 <sender4@example.com>', 'posted from');
        assert_eq($payload['messages'][0]['message_id'], '<msg4@example.com>', 'posted message-id');
        assert_eq($payload['messages'][0]['snippet'], 'This is the new message body.', 'posted snippet');
    }
    $state = json_decode((string) file_get_contents($tmp . '/state.json'), true);
    assert_eq($state['last_uid'], 4, 'state advanced after 2xx');

    // 3) UIDVALIDITY change reseeds and does not POST existing mail.
    @unlink($tmp . '/webhook.log');
    write_box($box, '1000', $existing);
    $code = $run();
    assert_eq($code, 0, 'uidvalidity change exit 0');
    assert_eq(webhook_log($tmp), [], 'uidvalidity change does not POST');
    $state = json_decode((string) file_get_contents($tmp . '/state.json'), true);
    assert_eq($state['uidvalidity'], '1000', 'state uidvalidity reset');
    assert_eq($state['last_uid'], 4, 'state last_uid reseeded to new max');

    // 4) New mail after reseed is reported.
    $existing[] = ['uid' => 5, 'rfc822' => rfc822_msg(5, 'After reset', 'Only this should be posted.')];
    write_box($box, '1000', $existing);
    $code = $run();
    assert_eq($code, 0, 'post-reseed run exit 0');
    $log = webhook_log($tmp);
    assert_eq(count($log), 1, 'one POST after reseed');
    $payload = json_decode($log[0]['body'] ?? 'null', true);
    assert_eq($payload['messages'][0]['subject'] ?? null, 'After reset', 'only the new message after reseed');
    $state = json_decode((string) file_get_contents($tmp . '/state.json'), true);
    assert_eq($state['last_uid'], 5, 'state advanced to 5');

    // 5) Webhook 500 does not advance state; retry succeeds.
    @unlink($tmp . '/webhook.log');
    $existing[] = ['uid' => 6, 'rfc822' => rfc822_msg(6, 'Retry me', 'Should be retried.')];
    write_box($box, '1000', $existing);
    file_put_contents($tmp . '/webhook.status', "500\n");
    $code = $run();
    assert_eq($code, 3, 'webhook 500 exits 3');
    assert_true(strpos($err, 'Webhook returned HTTP 500') !== false, 'webhook 500 message on stderr');
    $state = json_decode((string) file_get_contents($tmp . '/state.json'), true);
    assert_eq($state['last_uid'], 5, 'state not advanced after webhook failure');
    file_put_contents($tmp . '/webhook.status', "200\n");
    $code = $run();
    assert_eq($code, 0, 'retry exit 0');
    $log = webhook_log($tmp);
    $subjects = [];
    foreach ($log as $entry) {
        if ((int) $entry['code'] === 200) {
            $p = json_decode($entry['body'], true);
            foreach ($p['messages'] as $msg) {
                $subjects[] = $msg['subject'];
            }
        }
    }
    assert_eq($subjects, ['Retry me'], 'failed message retried once webhook is 2xx');
    $state = json_decode((string) file_get_contents($tmp . '/state.json'), true);
    assert_eq($state['last_uid'], 6, 'state advanced after retry 2xx');

    // 6) Cap at 20 messages per run.
    @unlink($tmp . '/webhook.log');
    for ($i = 7; $i <= 31; $i++) {
        $existing[] = ['uid' => $i, 'rfc822' => rfc822_msg($i, "Bulk $i", "Body $i")];
    }
    write_box($box, '1000', $existing);
    $code = $run();
    assert_eq($code, 0, 'cap run exit 0');
    $log = webhook_log($tmp);
    $payload = json_decode($log[0]['body'] ?? 'null', true);
    assert_eq($payload['count'] ?? 0, 20, 'capped at 20 messages');
    assert_eq($payload['messages'][0]['subject'] ?? null, 'Bulk 7', 'cap starts at the oldest new UID');
    assert_eq($payload['messages'][19]['subject'] ?? null, 'Bulk 26', 'cap ends at the 20th new UID');
    $state = json_decode((string) file_get_contents($tmp . '/state.json'), true);
    assert_eq($state['last_uid'], 26, 'state advanced only through the capped batch');

    @unlink($tmp . '/webhook.log');
    $code = $run();
    assert_eq($code, 0, 'remainder run exit 0');
    $log = webhook_log($tmp);
    $payload = json_decode($log[0]['body'] ?? 'null', true);
    assert_eq($payload['count'] ?? 0, 5, 'remaining 5 messages on the next run');
    assert_eq($payload['messages'][0]['subject'] ?? null, 'Bulk 27', 'remainder starts at 27');
    $state = json_decode((string) file_get_contents($tmp . '/state.json'), true);
    assert_eq($state['last_uid'], 31, 'state advanced through remainder');

    // 7) Nothing new: silent success (and the * gotcha must not re-send UID 31).
    @unlink($tmp . '/webhook.log');
    $code = $run();
    assert_eq($code, 0, 'idle run exit 0');
    assert_eq($out, '', 'idle run silent stdout');
    assert_eq($err, '', 'idle run silent stderr');
    assert_eq(webhook_log($tmp), [], 'idle run does not POST');
} catch (Throwable $e) {
    assert_true(false, 'integration exception: ' . $e->getMessage());
} finally {
    stop_procs($procs);
}

if ($failed > 0) {
    echo "\n$failed test(s) failed\n";
    exit(1);
}
echo "\nall tests passed\n";
exit(0);
