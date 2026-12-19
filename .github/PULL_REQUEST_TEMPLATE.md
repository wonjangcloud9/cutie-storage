<!--
Security issues do not belong in a pull request. Use the private reporting form described in SECURITY.md.
Remove credentials, signed URLs and customer-identifying information from any log you paste.
한국어로 작성하셔도 됩니다.
-->

## Cause

<!-- What was wrong or missing, and why. Link the issue if there is one. -->

## Scope of the change

<!-- What this pull request changes and what it deliberately leaves alone. -->

## Tests run

<!-- Commands and results, for example `./tools/check.sh` plus any SDK or optional checks from CONTRIBUTING.md. -->

## Environments not verified

<!-- Operating systems, CPUs, SDKs or deployment methods you could not test. Write "none" only if that is true. -->

## Checklist

- [ ] A test fails before the change and passes after it.
- [ ] Data format changes: how existing databases are read and how to recover is documented.
- [ ] Container-related changes: the result of the air-gapped rehearsal (`docs/offline.md`) is attached.
- [ ] Library changes: the lock file and the output of `python3 tools/notices.py` were reviewed.
- [ ] User-visible changes are listed under `Unreleased` in `CHANGELOG.md`.
