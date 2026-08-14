# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

- Write the byte-offset cursor atomically and only after the output log is
  durable.
- Treat a corrupt state file as fail-closed instead of silently reseeding at
  EOF and potentially skipping authentication events.

### Added
- Initial release: GitLab authentication harvester and rules for Wazuh.
- **`gitlab-auth.py`**: tails only the new bytes of GitLab's NGINX access log
  (byte-offset state, seed-to-EOF on first run, reset on rotation), keeps only
  auth endpoints (`POST /users/sign_in|password|sign_up|two_factor|oauth`),
  drops the CI-runner polling noise (`POST /api/v4/jobs/request`), and writes
  clean JSON events (`app=gitlab_auth`, `gitlab_action`, `srcip`, `method`,
  `path`, `status`, `gitlab_ua`).
  - Robust source rationale: on GitLab CE `audit_json.log` does not reliably
    record web logins (most auth auditing is Premium), while the NGINX access
    log captures every `POST /users/sign_in` with its HTTP status regardless of
    edition.
  - All paths configurable via environment variables `GITLAB_ACCESS_LOG`,
    `GITLAB_AUTH_LOG`, `GITLAB_AUTH_STATE`; Python 3 standard library only.
- **Rules 110900-110904** (`wazuh/rules/gitlab_auth_rules.xml`):
  - Grouping (`110900`), login OK (`110901`), login/2FA failed (`110902`,
    T1078), brute force (`110903`, T1110), password-reset / sign-up account
    action (`110904`).
- Dedicated rule ID block **110900-110904**.
- `wazuh/ossec-gitlab-auth.conf.snippet` (JSON `localfile`, plus optional
  parallel `audit_json.log` collection), `tests/sample_logs.txt`, MIT LICENSE,
  `.gitignore`.

### Fixed
- `gitlab-auth.py`: classify `POST /users/sign_in` and `/users/two_factor` as success on
  HTTP **302 only**. GitLab returns **200** when the login form is re-rendered with an error
  (e.g. a wrong password), so the previous `302|200 = success` logic recorded failed logins —
  including brute-force attempts — as successful. OAuth is unchanged (its token endpoint
  legitimately returns 200 on success).
