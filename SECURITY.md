[English](SECURITY.md) · [한국어](SECURITY.ko.md)

# Reporting security issues

Use the [GitHub private reporting form](https://github.com/wonjangcloud9/cutie-storage/security/advisories/new). Report privately any issue that could bypass authentication or give access to another user's data, any exposure of secrets, and any possibility of data tampering. Do not post details in public issues, pull requests or CI logs.

## Information to include in a report

- The affected commit or the hash of the distributed file, the operating system, CPU and installation method
- The expected and actual results, the affected operations and the permissions required
- Minimal reproduction steps confirmed with synthetic data in an isolated test environment, and the error codes
- Any temporary mitigation you know of and, if information is already public, its extent

Do not attach real customer files, databases, environment files, access keys, Authorization headers, cookies or signed URLs. Paths and query strings can also contain identifying information. If credentials were exposed, rotate the keys and restart the service first.

In an air-gapped environment, pass on only the information that your internal security contact has cleared to leave the site. If you cannot reach the reporting form, open a public issue that asks only for a private contact channel and withhold the details.

## Scope of support

The project is currently a developer preview, and reports are checked for reproduction against the latest commit on main. Problems in earlier builds can also be reported together with the commit or hash. No separate LTS branch or response deadline is promised. Fix announcements are published in the [security advisories list](https://github.com/wonjangcloud9/cutie-storage/security/advisories).
