---
inclusion: always
---

# Working conventions

These are the rules Kiro followed while building Silver Scan.

## Secrets

* Never write a key, token or password into a tracked file, a commit message, a log line or a chat reply.
* Real values live in `.env`, which is ignored. `env.example` holds placeholders only.
* Request headers and query strings pass through `living_intel/log_redact.py` before they are logged.
* If a secret reaches git history, rotate it. Do not rewrite history, because that drops the signed commit badges.

## Git

* One signed commit per file, signed with the project GPG key.
* Commit messages are 5 to 7 words and contain no underscore, hyphen or colon.
* Push all commits of a change in one push so CI runs once.
* Dependabot updates are applied by hand after tests pass.

## Docs

* Write plain, professional prose. Outside code, avoid the hyphen, colon and underscore characters.
* Keep docs in sync with code. Check `docs/` after every behaviour change.

## Hosting

* Free tier only. The full stack runs under Docker Compose, the public demo runs on Render with fake data.

## Cleanup

* Remove only items that are clearly unused. Ask before deleting anything with data in it.
