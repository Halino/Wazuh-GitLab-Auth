#!/usr/bin/env python3
"""
GitLab authentication harvester for Wazuh.

WHY THIS EXISTS
---------------
On GitLab CE (the free edition) the structured audit log `audit_json.log` only
records "a small number of audit events" (see docs.gitlab.com -> Administration ->
Log system). Most authentication auditing - and audit event streaming - is a
Premium/Ultimate feature, so on CE successful and failed WEB logins are NOT
reliably captured in `audit_json.log`.

They ARE, however, visible in GitLab's NGINX access log: every web sign-in is a
`POST /users/sign_in` whose HTTP status tells you the outcome: 302 = success
(redirect after login); 200 = the login form re-rendered with an error = FAILED
(a wrong password returns 200, NOT 4xx). Edition-independent source of truth.

The catch: the NGINX access log is dominated by CI runner polling
(`POST /api/v4/jobs/request`, potentially thousands of lines per minute), so
shipping it raw to Wazuh is impractical.

WHAT THIS DOES
--------------
This harvester tails ONLY the new bytes of the GitLab NGINX access log
(byte-offset tracked in a small state file; seeded to EOF on first run so there
is no multi-GB backfill; reset to 0 on rotation), keeps ONLY the auth-related
endpoints, DROPS the CI-runner polling noise, and writes clean one-line JSON
events that Wazuh reads via a <localfile> in JSON format:

    {"app":"gitlab_auth","gitlab_action":"login_success","srcip":"...",
     "method":"POST","path":"/users/sign_in","status":"302","gitlab_ua":"..."}

`gitlab_action` is one of:
    login_success / login_failed
    twofactor_ok / twofactor_failed
    password_reset
    signup
    oauth_ok / oauth_failed

Run it from cron every few minutes (see README).

CONFIGURATION (environment variables)
-------------------------------------
GITLAB_ACCESS_LOG  Path to the GitLab NGINX access log to tail.
                   Default: /var/log/gitlab/nginx/gitlab_access.log
                     - Omnibus / .deb / .rpm install: that default path.
                     - Docker (official gitlab/gitlab-ce image) with a named
                       volume for logs, read from the host, e.g.:
                       /var/lib/docker/volumes/<volume>/_data/nginx/gitlab_access.log
GITLAB_AUTH_LOG    Path of the clean JSON output Wazuh will read.
                   Default: /var/log/wazuh-gitlab-auth.log
GITLAB_AUTH_STATE  Path of the byte-offset state file.
                   Default: /var/lib/wazuh-gitlab/gitlab-auth.state
                   (falls back to <GITLAB_AUTH_LOG>.state if that dir is not
                   writable)

No secrets, tokens or GitLab API access are required: this only reads a log file.
"""
import os
import re
import json
import sys
import tempfile

# --- Configuration (override via environment variables) ---------------------
LOG = os.environ.get("GITLAB_ACCESS_LOG", "/var/log/gitlab/nginx/gitlab_access.log")
OUT = os.environ.get("GITLAB_AUTH_LOG", "/var/log/wazuh-gitlab-auth.log")
STATE = os.environ.get("GITLAB_AUTH_STATE", "/var/lib/wazuh-gitlab/gitlab-auth.state")

# Make sure the state directory exists; if we cannot create it (e.g. no write
# access to /var/lib), keep the state next to the output log instead.
try:
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
except OSError:
    STATE = OUT + ".state"


def atomic_write(path, data):
    """Durably replace a state file without exposing a truncated JSON file."""
    directory = os.path.dirname(path) or "."
    fd, temporary = tempfile.mkstemp(dir=directory)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def load_state():
    """Return ({state}, missing); corrupt state is a fail-closed condition."""
    if not os.path.exists(STATE):
        return {}, True
    try:
        with open(STATE) as fh:
            state = json.load(fh)
        if not isinstance(state, dict):
            raise ValueError("state is not a JSON object")
        if "offset" in state and int(state["offset"]) < 0:
            raise ValueError("offset is negative")
        return state, False
    except Exception as exc:
        sys.exit(
            f"gitlab-auth: state file {STATE!r} is unreadable ({exc}); "
            "refusing to reseed at EOF because that would skip auth events"
        )

# GitLab NGINX "combined"-style access log line:
#   IP - user [time] "METHOD PATH HTTP/x" STATUS bytes "referer" "user-agent"
LINE = re.compile(
    r'^(\S+) \S+ \S+ \[[^\]]+\] '
    r'"(GET|POST|PUT|DELETE|PATCH) (\S+) HTTP/[0-9.]+" '
    r'(\d{3}) \S+ "[^"]*" "([^"]*)"'
)

# Auth endpoints we care about. A POST here is a real auth action; we drop GET
# (form / page loads) and everything else - including the huge CI-runner poll
# POST /api/v4/jobs/request, which never matches this pattern.
AUTH = re.compile(
    r'^(/users/sign_in'
    r'|/users/password'
    r'|/users/sign_up'
    r'|/users(/two_factor)?'
    r'|/oauth/(token|authorize))\b'
)


def classify(method, path, status):
    """Map an auth endpoint hit to a gitlab_action, or None to drop it."""
    if method != "POST":
        return None
    if re.match(r'^/users/sign_in', path):
        return "login_success" if status == "302" else "login_failed"
    if re.match(r'^/users/password', path):
        return "password_reset"
    if re.match(r'^/users/sign_up', path):
        return "signup"
    if re.match(r'^/users/two_factor', path):
        return "twofactor_ok" if status == "302" else "twofactor_failed"
    if re.match(r'^/oauth/', path):
        return "oauth_ok" if status in ("200", "302") else "oauth_failed"
    return None


def main():
    state, state_missing = load_state()

    try:
        size = os.path.getsize(LOG)
    except OSError as exc:
        sys.exit(f"gitlab-auth: access log unavailable at {LOG}: {exc}")

    # First run: start at EOF (no backfill of the historical, multi-GB log).
    off = size if state_missing else int(state.get("offset", size))
    # File smaller than our offset => it was rotated/truncated: restart at 0.
    if off > size:
        off = 0

    with open(LOG, "rb") as f:
        f.seek(off)
        chunk = f.read()
        newoff = f.tell()

    total = 0
    with open(OUT, "a") as out:
        for raw in chunk.decode("utf-8", "replace").splitlines():
            m = LINE.match(raw)
            if not m:
                continue
            srcip, method, path, status, ua = m.groups()
            if not AUTH.match(path):
                continue
            action = classify(method, path, status)
            if not action:
                continue
            event = {
                "app": "gitlab_auth",
                "gitlab_action": action,
                "srcip": srcip,
                "method": method,
                "path": path.split("?")[0],   # strip query string
                "status": status,
                "gitlab_ua": ua[:120],
            }
            out.write(json.dumps(event, ensure_ascii=False) + "\n")
            total += 1
        out.flush()
        os.fsync(out.fileno())

    state["offset"] = newoff
    atomic_write(STATE, json.dumps(state))

    print(f"gitlab-auth: {total} auth event(s) | offset {off}->{newoff} "
          f"(chunk {newoff - off}B)")


if __name__ == "__main__":
    main()
