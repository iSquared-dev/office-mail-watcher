<?php
declare(strict_types=1);
/**
 * Tiny TLS IMAP mock for local tests. Mailbox state is a JSON file:
 * { "uidvalidity": "999", "messages": [ {"uid": 1, "rfc822": "..."} ] }
 *
 * Usage: php imap-server.php <port> <cert.pem> <mailbox.json>
 */

$port = (int) ($argv[1] ?? 0);
$cert = $argv[2] ?? '';
$boxFile = $argv[3] ?? '';
if ($port < 1 || $cert === '' || $boxFile === '') {
    fwrite(STDERR, "usage: php imap-server.php PORT CERT.PEM MAILBOX.json\n");
    exit(1);
}

$ctx = stream_context_create([
    'ssl' => [
        'local_cert' => $cert,
        'allow_self_signed' => true,
        'verify_peer' => false,
    ],
]);
$errno = 0;
$errstr = '';
$server = stream_socket_server('ssl://127.0.0.1:' . $port, $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
if ($server === false) {
    fwrite(STDERR, "imap-server: $errstr ($errno)\n");
    exit(1);
}
file_put_contents(dirname($boxFile) . '/imap.port', (string) $port);
fwrite(STDOUT, "listening 127.0.0.1:$port\n");
fflush(STDOUT);

function box_load(string $path): array
{
    $j = json_decode((string) file_get_contents($path), true);
    if (!is_array($j)) {
        return ['uidvalidity' => '1', 'messages' => []];
    }
    return $j;
}

function read_imap($fp): string
{
    $buf = '';
    while (true) {
        $line = fgets($fp, 65536);
        if ($line === false) {
            return '';
        }
        $buf .= $line;
        if (preg_match('/\{(\d+)\+?\}\r\n$/', $line, $m)) {
            $need = (int) $m[1];
            $got = 0;
            fwrite($fp, "+ Ready\r\n");
            while ($got < $need) {
                $chunk = fread($fp, $need - $got);
                if ($chunk === false || $chunk === '') {
                    return '';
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

function write_imap($fp, string $s): void
{
    fwrite($fp, $s);
    fflush($fp);
}

function mailbox_max_uid(array $box): int
{
    $max = 0;
    foreach ($box['messages'] as $m) {
        $max = max($max, (int) $m['uid']);
    }
    return $max;
}

for (;;) {
    $fp = @stream_socket_accept($server, 2);
    if ($fp === false) {
        continue;
    }
    stream_set_timeout($fp, 10);
    write_imap($fp, "* OK fake IMAP ready\r\n");
    $authed = false;
    while (is_resource($fp)) {
        $raw = read_imap($fp);
        if ($raw === '') {
            break;
        }
        $line = trim($raw, "\r\n");
        if (!preg_match('/^(\S+)\s+(.*)$/s', $line, $m)) {
            write_imap($fp, "* BAD empty\r\n");
            continue;
        }
        $tag = $m[1];
        $rest = $m[2];
        $verb = strtoupper(strtok($rest, ' '));
        $args = trim((string) substr($rest, strlen($verb)));

        if ($verb === 'LOGIN') {
            $box = box_load($boxFile);
            // Accept any non-empty login for tests; the client still supplies user/pass.
            $authed = true;
            write_imap($fp, "$tag OK logged in\r\n");
            continue;
        }
        if ($verb === 'LOGOUT') {
            write_imap($fp, "* BYE\r\n$tag OK logout\r\n");
            break;
        }
        if ($verb === 'EXAMINE' || $verb === 'SELECT') {
            if (!$authed) {
                write_imap($fp, "$tag NO not logged in\r\n");
                continue;
            }
            $box = box_load($boxFile);
            $exists = count($box['messages']);
            $max = mailbox_max_uid($box);
            $uidnext = $max + 1;
            $uv = $box['uidvalidity'];
            write_imap($fp, "* FLAGS (\\Seen)\r\n* $exists EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY $uv] UIDs valid\r\n* OK [UIDNEXT $uidnext] predicted next UID\r\n$tag OK [READ-ONLY] EXAMINE done\r\n");
            continue;
        }
        if ($verb === 'UID' && preg_match('/^SEARCH UID (\d+):\*/i', $args, $sm)) {
            $box = box_load($boxFile);
            $from = (int) $sm[1];
            $found = [];
            foreach ($box['messages'] as $msg) {
                if ((int) $msg['uid'] >= $from) {
                    $found[] = (int) $msg['uid'];
                }
            }
            // Reproduce the RFC 3501 559:* gotcha when the range start is
            // above every UID: still mention the last message.
            if (!$found && $box['messages']) {
                $found[] = mailbox_max_uid($box);
            }
            write_imap($fp, '* SEARCH' . ($found ? ' ' . implode(' ', $found) : '') . "\r\n$tag OK SEARCH done\r\n");
            continue;
        }
        if ($verb === 'UID' && preg_match('/^FETCH (\d+):(\d+) /i', $args, $fm)) {
            $box = box_load($boxFile);
            $lo = (int) $fm[1];
            $hi = (int) $fm[2];
            $seq = 0;
            foreach ($box['messages'] as $msg) {
                $seq++;
                $uid = (int) $msg['uid'];
                if ($uid < $lo || $uid > $hi) {
                    continue;
                }
                $rfc = $msg['rfc822'];
                $len = strlen($rfc);
                write_imap($fp, "* $seq FETCH (UID $uid BODY[] {" . $len . "}\r\n" . $rfc . ")\r\n");
            }
            write_imap($fp, "$tag OK FETCH done\r\n");
            continue;
        }
        write_imap($fp, "$tag BAD unknown command\r\n");
    }
    if (is_resource($fp)) {
        fclose($fp);
    }
}
