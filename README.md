# GitLab auth harvester + rules for Wazuh

A small **harvester** and **rules** so Wazuh can reliably detect **GitLab web
logins** (success / failure / brute force) on **GitLab CE (free)** - where the
structured audit log does not capture them - by reading GitLab's **NGINX access
log** instead.

## What's included

| File | Purpose |
|------|---------|
| `gitlab-auth.py` | Tails GitLab's NGINX access log, keeps only auth endpoints, drops CI-runner noise, writes clean JSON |
| `wazuh/rules/gitlab_auth_rules.xml` | Login OK / failed, brute force, password-reset & sign-up |
| `wazuh/ossec-gitlab-auth.conf.snippet` | Example `localfile` config to ingest the harvester output |
| `tests/sample_logs.txt` | Sample JSON events for `wazuh-logtest` |

## Why (GitLab CE audit is limited)

On **GitLab CE** the structured audit log `audit_json.log` only records
["a small number of audit events"](https://docs.gitlab.com/administration/logs/)
- most authentication auditing, and audit **event streaming**, are
Premium/Ultimate features. In practice, on CE, successful and failed **web
logins are not reliably present** in `audit_json.log`.

They *are* visible in GitLab's **NGINX access log**: every web sign-in is a
`POST /users/sign_in`, and its HTTP status tells you the outcome
(**302** = success/redirect, **4xx** = failed) regardless of edition. That log
is the robust, edition-independent source of truth for GitLab auth.

The catch: the NGINX access log is dominated by CI-runner polling
(`POST /api/v4/jobs/request`, potentially thousands of lines per minute), so
shipping it raw to Wazuh is impractical. This harvester solves that.

## How it works

`gitlab-auth.py`:

1. **Tails only new bytes** of the NGINX access log. It tracks a byte offset in a
   small state file, **seeds to EOF on first run** (no multi-GB backfill), and
   **resets to 0 on rotation** (when the file is smaller than the saved offset).
2. **Keeps only auth endpoints**: `POST` to `/users/sign_in`, `/users/password`,
   `/users/sign_up`, `/users/two_factor`, `/oauth/{token,authorize}`.
3. **Drops the CI-runner noise** (`POST /api/v4/jobs/request` and everything else
   that is not an auth endpoint).
4. **Writes clean one-line JSON** to `GITLAB_AUTH_LOG`, which Wazuh reads as
   `log_format json`:

   ```json
   {"app":"gitlab_auth","gitlab_action":"login_success","srcip":"203.0.113.10","method":"POST","path":"/users/sign_in","status":"302","gitlab_ua":"Mozilla/5.0 ..."}
   ```

   `gitlab_action` is one of: `login_success`, `login_failed`, `twofactor_ok`,
   `twofactor_failed`, `password_reset`, `signup`, `oauth_ok`, `oauth_failed`.

No GitLab API access, tokens or secrets are needed - it only reads a log file.

## Configuration

All paths are environment variables (with sensible defaults):

| Variable | Default | Meaning |
|----------|---------|---------|
| `GITLAB_ACCESS_LOG` | `/var/log/gitlab/nginx/gitlab_access.log` | GitLab NGINX access log to tail |
| `GITLAB_AUTH_LOG` | `/var/log/wazuh-gitlab-auth.log` | Clean JSON output Wazuh reads |
| `GITLAB_AUTH_STATE` | `/var/lib/wazuh-gitlab/gitlab-auth.state` | Byte-offset state (falls back to `<GITLAB_AUTH_LOG>.state`) |

**Access-log path examples**

- **Omnibus / `.deb` / `.rpm`**: `/var/log/gitlab/nginx/gitlab_access.log` (the default).
- **Docker** (official `gitlab/gitlab-ce` image) with a named volume for logs,
  read from the host:
  `/var/lib/docker/volumes/<your_volume>/_data/nginx/gitlab_access.log`.

## Deployment

Copy the rules and install the harvester on the host that can read GitLab's
NGINX access log (the GitLab host, or the Wazuh agent there):

```bash
# 1) Rules -> Wazuh manager
sudo cp wazuh/rules/gitlab_auth_rules.xml /var/ossec/etc/rules/
sudo systemctl restart wazuh-manager

# 2) Harvester -> the host that can read the GitLab NGINX access log
sudo install -m 0755 gitlab-auth.py /usr/local/bin/gitlab-auth.py

# 3) Run it every 5 minutes
echo '*/5 * * * * root GITLAB_ACCESS_LOG=/var/log/gitlab/nginx/gitlab_access.log /usr/local/bin/gitlab-auth.py >/dev/null 2>&1' \
  | sudo tee /etc/cron.d/gitlab-auth
```

Then tell Wazuh to read the harvester output - add the `<localfile>` from
`wazuh/ossec-gitlab-auth.conf.snippet` to `ossec.conf` on the host running the
harvester.

On first run the harvester seeds to EOF and emits nothing; from the next run it
reports only the new auth events since the last offset.

The cursor is replaced atomically after the output log is flushed to disk. If
the state file is corrupt, the harvester exits non-zero instead of treating it
as a first run: silently reseeding at EOF could otherwise discard unseen login
events. Monitor the cron exit status and inspect the state file before removing
it.

## Rules

| Rule ID | Level | Detects | MITRE |
|---------|-------|---------|-------|
| 110900 | 0 | Grouping (any `app=gitlab_auth` JSON event) | — |
| 110901 | 3 | Successful web login | — |
| 110902 | 6 | Failed login / failed two-factor | T1078 |
| 110903 | 10 | Brute force (5 fails / 120 s, same IP) | T1110 |
| 110904 | 4 | Password reset or self sign-up (account action, verify) | — |

Rule IDs use a dedicated **110900-110904** block to avoid clashes with other
rulesets. No custom decoder is needed - events are plain JSON, matched by
Wazuh's built-in json decoder.

## Reverse-proxy caveat

`srcip` is whatever **GitLab's NGINX** sees. If GitLab sits **behind a reverse
proxy or load balancer**, that may be the **proxy's IP** for every request unless
real-client-IP handling is configured in GitLab's NGINX (e.g.
`nginx['real_ip_trusted_addresses']`, `nginx['real_ip_header'] = 'X-Forwarded-For'`
in `gitlab.rb`). If your logins all appear to come from one internal IP, that is
why - fix real_ip / `X-Forwarded-For` so brute-force detection keys on the real
source.

## Note on audit_json.log

CE's `audit_json.log` is not useless - it still records the **few** audit events
CE supports (project/group membership changes, some settings changes). It just
doesn't reliably hold web logins, which is the gap this project fills. You can
collect it **in parallel** as JSON; see the commented block in
`wazuh/ossec-gitlab-auth.conf.snippet`.

## Testing

```bash
/var/ossec/bin/wazuh-logtest
```

Paste, for example:

```json
{"app":"gitlab_auth","gitlab_action":"login_failed","srcip":"198.51.100.23","method":"POST","path":"/users/sign_in","status":"422","gitlab_ua":"Mozilla/5.0"}
```

Expected: json decoder, rule **110902** (authentication_failed, T1078). Paste it
5+ times within 120 s (same `srcip`) to trigger **110903** (brute force, T1110).

See `tests/sample_logs.txt` for the full set.

## Compatibility

- Wazuh 4.x (uses `pcre2` and the built-in json decoder).
- GitLab CE/EE, Omnibus or Docker, any edition (the NGINX access log format is
  the same). Python 3.6+ standard library only - no dependencies.

## License

MIT - see [LICENSE](LICENSE).
