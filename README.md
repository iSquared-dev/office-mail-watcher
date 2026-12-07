# office-mail-watcher

A small PHP script for The iSquared Project. It checks `office@isquared.dev` over IMAP and, when new mail arrives, posts a short JSON summary to a webhook so a Grok Bot routine can wake only then.

It does not use the `php-imap` extension. It opens `ssl://HOST:PORT` itself, reads new messages without marking them read, and keeps passwords out of the repository.

Requires **PHP 7.4 or newer**. The `curl` PHP extension is preferred for the webhook POST; if that extension is missing, the script falls back to the `curl` command. `openssl` (for IMAP) and `iconv` (for character sets) are used when PHP provides them, which is typical on Plesk.

## What it does

Each run:

1. Logs in to IMAP and opens the mailbox read-only (`EXAMINE`).
2. If there is no state file yet, or the mailbox `UIDVALIDITY` has changed, it records the current high-water UID and **sends nothing**. That avoids a flood of old mail on the first run or after a mailbox rebuild.
3. Otherwise it looks for UIDs newer than the last one it successfully reported, up to 20 per run.
4. For each new message it reads `From`, `To`, `Subject`, `Date`, and `Message-ID` (decoding MIME encoded-words) and a plain-text snippet of about 800 characters. It uses `BODY.PEEK`, so the server does not mark messages read.
5. If there is new mail, it POSTs one JSON body to the webhook:

   ```json
   {
     "source": "office@isquared.dev",
     "count": 1,
     "messages": [
       {
         "from": "Name <someone@example.com>",
         "to": "office@isquared.dev",
         "subject": "Subject",
         "date": "Sun, 6 Dec 2026 19:00:00 -0500",
         "message_id": "<id@example.com>",
         "snippet": "First part of the body…"
       }
     ]
   }
   ```

   The request includes `Authorization: Bearer <webhook secret>` and `Content-Type: application/json`.
6. The state file is updated only after the webhook returns HTTP 2xx. A failed POST is retried on the next run.
7. It then logs out.

If nothing is new, the script prints nothing and exits 0, so cron stays quiet. On failure it writes a short message to stderr and exits with a non-zero code (1 = config or state, 2 = IMAP, 3 = webhook).

## Files

| Path | Role |
| --- | --- |
| `watch.php` | The script Plesk should run. |
| `config.example.php` | Template. Copy to `config.php` (gitignored). |
| `config.php` | Local settings. Next to `watch.php`. |
| `secrets/imap_password` | IMAP password only, trimmed. Gitignored. |
| `secrets/webhook_secret` | Webhook bearer secret only, trimmed. Gitignored. |
| `state.json` | `UIDVALIDITY` and `last_uid`. Created on the first run. Gitignored. |
| `tests/` | Local tests against a fake IMAP server. Not used on Plesk. |

Default secret directory: a `secrets/` folder next to the script. The paths are set in `config.php`, so you can point them somewhere else if you want.

Do not commit `config.php`, anything under `secrets/`, or `state.json`. Never put the IMAP password or the webhook secret in the repository.

## Set up on Plesk

Do this under the iSquared subscription, not the full-admin server account. Place the files **outside the web root** so nobody can fetch `config.php`, the secret files, or `state.json` over HTTPS. On a typical Plesk layout that means a folder beside `httpdocs`, for example:

```text
/var/www/vhosts/isquared.dev/office-mail-watcher/
```

not `.../httpdocs/office-mail-watcher/`.

1. Create that folder in File Manager (or by SSH).
2. Upload `watch.php` and `config.example.php`.
3. Copy `config.example.php` to `config.php`. The example already uses `localhost`, port `993`, user `office@isquared.dev`, mailbox `INBOX`, and `verify_peer` set to `false`. Change the host and turn `verify_peer` on only if you are not connecting to IMAP on the same machine.
4. Create a `secrets` folder in the same directory. Create two files inside it:
   - `imap_password` — the office@ IMAP/mail password, nothing else
   - `webhook_secret` — the webhook bearer token, nothing else
5. In Plesk, open **Scheduled Tasks** for the isquared.dev subscription and add a task:
   - Task type: **Run a PHP script**
   - Script path: `/var/www/vhosts/isquared.dev/office-mail-watcher/watch.php` (or the path you actually used)
   - PHP version: 7.4 or newer (8.x is fine)
   - Schedule: every 5 minutes (`*/5 * * * *`)
   - Run the task as the subscription’s system user so it can read the secret files
   - Do not notify on every success; the script is silent when there is no new mail. Notify on errors if you want.
6. The first run only writes `state.json` and does not call the webhook. After that, a new message to office@ should wake the routine on the following run (within about five minutes).

The scheduled task does the IMAP check on the server. The webhook is hit only when there is new mail, so the routine does not need to run on a daily timer.

## How to disable

Turn off or delete the scheduled task in Plesk. You can also rename or remove `config.php`; the script will then exit with an error and do nothing else. Leave `state.json` in place if you might turn the task back on, so it does not re-seed and skip mail that arrived while it was off — or delete `state.json` if you want the next start to seed again and ignore existing mail.

## Tests

From this directory, with PHP 7.4+ and OpenSSL:

```text
php -l watch.php
php tests/run.php
```

The tests start a local TLS IMAP mock and a local HTTP webhook. They do not connect to office@ or to the real webhook.

## License

Apache License 2.0. See [LICENSE](LICENSE).
