# MailHook (phpIPAM Mail Webhook Bridge)

This implementation converts phpIPAM-generated emails into HTTP webhooks without modifying phpIPAM source code. It is designed for production deployment on the same host that runs Postfix.

Python runtime and tooling are expected to live inside a project-local virtual environment, not the base OS Python environment.

## Flow

1. phpIPAM sends a notification email as usual.
2. Postfix routes the outbound message to a local `pipe` transport.
3. [`mailhook.py`](../mailhook.py) reads the original message bytes from stdin.
4. If the message matches a phpIPAM changelog or IP request mail pattern, the filter posts a JSON webhook.
5. For matched phpIPAM mail:
   - if `RELAY_ORIGINAL_PHPIPAM_MAIL=true`, the original message is relayed upstream
   - if `RELAY_ORIGINAL_PHPIPAM_MAIL=false`, webhook-only mode is used and the original mail is not forwarded
6. Every attempt is logged to SQLite for UI review.

```mermaid
flowchart TD
    A[phpIPAM generates notification email] --> B[Postfix content_filter -> phpipamhook pipe]
    B --> C[postfix-filter-wrapper.sh]
    C --> D[mailhook.py parses MIME + classifies event]
    D --> E{Matches phpIPAM mail pattern?}
    E -- No --> F[Reinject to Postfix on 127.0.0.1:10026]
    E -- Yes --> G[Send JSON webhook to /v1/webhook]
    G --> H[Write event result to SQLite state DB]
    H --> I{RELAY_ORIGINAL_PHPIPAM_MAIL}
    I -- false --> J[Stop: webhook-only, do not forward original email]
    I -- true --> K[Relay original email to configured SMTP target]
    K --> L[Postfix queue completes]
```

When relay is enabled, the relay step preserves original message body/headers and rebuilds only SMTP envelope addressing from Postfix-provided sender/recipient.

## Files

- [`mailhook.py`](../mailhook.py): main filter implementation.
- [`bin/bootstrap-python.sh`](../bin/bootstrap-python.sh): creates `.venv` and installs Python tooling without relying on OS `pip`.
- [`bin/postfix-filter-wrapper.sh`](../bin/postfix-filter-wrapper.sh): Postfix `pipe(8)` wrapper.
- [`config/mailhook.env.example`](../config/mailhook.env.example): runtime environment template.
- [`config/postfix-main.cf.append`](../config/postfix-main.cf.append): `main.cf` snippet.
- [`config/postfix-master.cf.append`](../config/postfix-master.cf.append): `master.cf` snippet.
- [`systemd/mailhook-ui.service`](../systemd/mailhook-ui.service): review UI service.

## Runtime requirements

- Python 3.10+ with the standard library only.
- A project-local virtual environment at `/opt/mailhook/.venv`.
- Postfix with permission to execute the wrapper as the dedicated `mailhook` user.
- Write access for `mailhook` to the state DB path, default `/var/lib/mailhook/state.db`.
- Optional write access for `mailhook` to `MAILHOOK_CAPTURE_DIR` if raw message capture is enabled.
- Network access from the host to:
  - the webhook receiver
  - the real SMTP relay target

## Install

Example target layout:

```text
/opt/mailhook/
  .venv/
  mailhook.py
  bin/postfix-filter-wrapper.sh
/etc/mailhook/mailhook.env
/var/lib/mailhook/state.db
```

Recommended deployment steps:

1. Copy this project to `/opt/mailhook`.
2. Create the virtual environment and install Python tooling into it:

```sh
cd /opt/mailhook
./bin/bootstrap-python.sh
```

3. Create `/etc/mailhook/mailhook.env` from [`config/mailhook.env.example`](../config/mailhook.env.example).
4. Create service user/group and writable state/capture directories:

```sh
id -u mailhook >/dev/null 2>&1 || useradd --system --home /nonexistent --shell /usr/sbin/nologin mailhook
install -d -o mailhook -g mailhook /var/lib/mailhook
install -d -o mailhook -g mailhook /var/lib/mailhook/capture
install -d -o root -g root /etc/mailhook
install -o root -g root -m 0640 /opt/mailhook/config/mailhook.env.example /etc/mailhook/mailhook.env
```

5. Ensure the `postfix` service can read `/etc/mailhook/mailhook.env` and execute the scripts under `/opt/mailhook`. The wrapper sources that environment file directly and runs [`mailhook.py`](../mailhook.py) using `MAILHOOK_PYTHON_BIN`, which defaults to `/opt/mailhook/.venv/bin/python`.
6. Merge the Postfix snippets from [`config/postfix-main.cf.append`](../config/postfix-main.cf.append) and [`config/postfix-master.cf.append`](../config/postfix-master.cf.append) into the production configuration.
7. Install and enable the review UI service if you want browser access to outbound webhook history:

```sh
install -o root -g root -m 0644 /opt/mailhook/systemd/mailhook-ui.service /etc/systemd/system/mailhook-ui.service
systemctl daemon-reload
systemctl enable --now mailhook-ui.service
```

8. Reload Postfix.

## Postfix wiring

Append to `main.cf`:

```cf
content_filter = phpipamhook:
receive_override_options = no_address_mappings
```

Append to `master.cf`:

```cf
phpipamhook unix  -       n       n       -       -       pipe
  flags=Rq user=mailhook argv=/opt/mailhook/bin/postfix-filter-wrapper.sh ${sender} ${recipient} ${queue_id}
```

Notes:

- This intercepts all outbound mail handled by that Postfix instance. Sender/header matching in the environment file controls which messages are treated as phpIPAM.
- Current setup is phpIPAM-only matching:
  - `LISTEN_ALL_MAIL=false`
  - `PHPIPAM_SENDER_PATTERN=^ipam@example\.net$`
- Current setup is webhook-only for matched phpIPAM messages:
  - `RELAY_ORIGINAL_PHPIPAM_MAIL=false`
- The real captured changelog subject format on this host is `Address change notification` with summary fields in the `text/plain` part. The filter now parses that native phpIPAM format directly.
- If you need to intercept only phpIPAM traffic, a dedicated phpIPAM relayhost or sender-dependent transport map is cleaner than global `content_filter`.
- The current implementation fails closed. If webhook delivery or SMTP relay fails, Postfix receives a temporary failure (`EX_TEMPFAIL`) and retries the message.
- Because the `pipe` transport may be invoked once per recipient, the filter stores a dedupe key in SQLite and emits only one webhook per queue ID plus message identity.
- During rollout/debugging, set `MAILHOOK_CAPTURE_DIR=/var/lib/mailhook/capture` to retain raw `.eml` files for validation.

## Matching logic

The filter recognizes these event families from native phpIPAM subjects and bodies:

- `phpipam.changelog.ip_addr.added|edited|deleted`
- `phpipam.changelog.subnet.added|edited|deleted`
- `phpipam.changelog.folder.added|edited|deleted`
- `phpipam.changelog.section.added|edited|deleted`
- `phpipam.ip_request.submitted|accepted|rejected`

For changelog mail, the parser also extracts:

- summary fields such as `Object type`, `Object details`, `User`, `Action`, `Date`
- raw diff lines like `[state]: dd_fixed_manual => dd_fixed_dhcp`
- structured `changes` data keyed by field name

## Review UI

The built-in UI reads the SQLite event log and exposes:

- `/` recent outbound webhook attempts (primary view)
- `/password` rotate Nginx basic-auth password
- `/events/<id>.json` raw payload JSON (API)
- `/events/<id>/email` captured raw email (API)
- `/events/<id>` legacy detail page (still available but not linked from list view)

Default bind:

```text
http://127.0.0.1:8010/
```

Recommended access pattern is SSH port forwarding or a reverse proxy with your own auth in front of it.
If you use the bundled Nginx basic auth, the UI can also rotate that password itself via `/password` when `MAILHOOK_UI_AUTH_FILE` and `MAILHOOK_UI_AUTH_USER` point at the active htpasswd entry.
Current list-page review flow is modal-only:

- clicking `#<id> Review` opens a modal
- top pane shows captured email source
- bottom pane shows webhook JSON payload
- `Copy Email` and `Copy JSON` copy pane contents without leaving the page

### Nginx front-end (current deployment pattern)

Current host setup uses Nginx basic auth in front of the UI:

- public URL: `http://<host>:8081/`
- upstream UI: `http://127.0.0.1:8010/`
- auth file path: `/etc/nginx/.htpasswd-mailhook`
- auth user: `mailhook`

The `/password` UI route updates the configured htpasswd user in place. This requires:

- `MAILHOOK_UI_AUTH_FILE` to point at the active htpasswd file
- `MAILHOOK_UI_AUTH_USER` to match the user entry
- file permissions that allow both the UI service user and Nginx worker group to read the file

This front-end is HTTP-only unless you terminate TLS separately.

## Webhook payload schema

The payload is CloudEvents-shaped JSON:

```json
{
  "specversion": "1.0",
  "type": "phpipam.changelog.subnet.edited",
  "source": "phpipam-mail",
  "id": "<message-id@example.net>",
  "time": "2026-03-03T01:23:45+00:00",
  "datacontenttype": "application/json",
  "data": {
    "classification": {
      "event_family": "phpipam_mail",
      "object_type": "subnet",
      "action": "edited",
      "confidence": "high"
    },
    "mail": {
      "message_id": "<message-id@example.net>",
      "subject": "Address change notification",
      "from": "ipam@example.net",
      "to": ["admin@example.net"],
      "date": "Tue, 03 Mar 2026 15:15:32 +0000",
      "headers": {
        "x_mailer": "PHPMailer 6.9.1 (https://github.com/PHPMailer/PHPMailer)",
        "auto_submitted": ""
      },
      "body_sha256": "...",
      "body_preview": "Object type: address\nObject details: 198.51.100.90 ...\n[state]: dd_fixed_manual => dd_fixed_dhcp"
    },
    "phpipam": {
      "fields": {
        "object_type": "address",
        "object_details": "198.51.100.90 ( hostname host-01, subnet: 198.51.100.0/24)- id 302",
        "user": "phpIPAM Admin (Admin)",
        "action": "edit",
        "date": "2026-03-03 15:15:32"
      },
      "object_type_raw": "address",
      "object_details": "198.51.100.90 ( hostname host-01, subnet: 198.51.100.0/24)- id 302",
      "user": "phpIPAM Admin (Admin)",
      "action_raw": "edit",
      "date_raw": "2026-03-03 15:15:32",
      "change_lines": [
        "[state]: dd_fixed_manual => dd_fixed_dhcp",
        "[section]: 1 => 0"
      ],
      "changes": {
        "state": {"old": "dd_fixed_manual", "new": "dd_fixed_dhcp"},
        "section": {"old": "1", "new": "0"}
      },
      "queue_hint": "..."
    },
    "delivery": {
      "host": "prod-mail-01",
      "intercept_mode": "postfix_pipe_filter",
      "queue_id": "3F2A112345",
      "envelope_sender": "phpipam@example.net",
      "envelope_recipients": ["admin@example.net"]
    }
  }
}
```

### Signature

If `WEBHOOK_TOKEN` is set, the filter adds:

```text
X-Webhook-Token: <token>
```

If `WEBHOOK_SECRET` is set, the filter also adds:

```text
X-Webhook-Signature-256: sha256=<hex hmac>
```

The HMAC input is the exact JSON request body bytes.

## Current production values

Current deployed values:

- `WEBHOOK_URL=http://webhook-receiver.example.net:8080/v1/webhook`
- `WEBHOOK_TOKEN` is set on the host and required by the receiver
- `LISTEN_ALL_MAIL=false`
- `PHPIPAM_SENDER_PATTERN=^ipam@example\.net$`
- `RELAY_ORIGINAL_PHPIPAM_MAIL=false`
- `MAILHOOK_CAPTURE_DIR=/var/lib/mailhook/capture` (enabled for debugging/traceability)

Still environment-specific and must be validated per host:

- Upstream SMTP relay details if you switch back to relay mode for matched phpIPAM notifications
- Optional `WEBHOOK_SECRET` if you want HMAC request signing

## Testing

You can simulate a changelog email locally:

```sh
cat sample.eml | env $(grep -v '^#' /etc/mailhook/mailhook.env | xargs) \
  /opt/mailhook/.venv/bin/python /opt/mailhook/mailhook.py --sender phpipam@example.net --recipient admin@example.net --queue-id TEST123
```

A successful run returns exit code `0`. Temporary failure conditions return exit code `75`, which tells Postfix to retry.

## Developer checks

Use the venv-managed tools:

```sh
./.venv/bin/ruff check mailhook.py tests/test_mailhook.py
./.venv/bin/pytest tests/ -q --tb=short
```

## License

This project is licensed under GNU General Public License v3.0 only (`GPL-3.0-only`).
See [`LICENSE`](../LICENSE).

Copyright (C) 2026 Anthony Burow <https://github.com/aburow>
