<?php
declare(strict_types=1);
/**
 * php -S router. Records POSTs under tests/tmp/ and returns the status
 * in tests/tmp/webhook.status (default 200).
 */
$dir = getenv('OMW_TEST_DIR') ?: (__DIR__ . '/tmp');
$statusFile = $dir . '/webhook.status';
$logFile = $dir . '/webhook.log';
$code = is_file($statusFile) ? (int) trim((string) file_get_contents($statusFile)) : 200;
if ($code < 100) {
    $code = 200;
}
$body = file_get_contents('php://input');
$headers = [];
foreach ($_SERVER as $k => $v) {
    if (strpos($k, 'HTTP_') === 0 || $k === 'CONTENT_TYPE') {
        $headers[$k] = $v;
    }
}
$entry = json_encode([
    'method' => $_SERVER['REQUEST_METHOD'] ?? '',
    'uri' => $_SERVER['REQUEST_URI'] ?? '',
    'code' => $code,
    'headers' => $headers,
    'body' => $body,
], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
file_put_contents($logFile, $entry, FILE_APPEND);
http_response_code($code);
header('Content-Type: text/plain');
echo ($code >= 200 && $code < 300) ? "ok\n" : "error\n";
