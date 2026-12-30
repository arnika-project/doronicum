# Security Policy

doronicum is a QKD KMS **simulator and emulator**. Its only intended purpose is **testing**; it claims no other use. It is not a production KMS: never protect real traffic with its keys.

## Supported versions

Only the [latest release](https://github.com/arnika-project/doronicum/releases/latest) receives security fixes.

## Reporting a vulnerability

Please do **not** open a public issue. Report privately, with the affected version, the impact and the steps to reproduce:

- [GitHub private security advisory](https://github.com/arnika-project/doronicum/security/advisories/new) (preferred)
- email: <arnika@unbox.at>

Leave key material and private keys out of the report (`DEBUG=true` logs contain keys).

## What happens next

1. The maintainers acknowledge the report within 5 business days and assess it within 10.
2. A fix is released, aiming for 90 days at most, sooner for critical issues.
3. A public security advisory follows the fix and credits the reporter, unless they prefer to stay anonymous.

Vulnerabilities in dependencies are fixed by updating them; please report them to the upstream project too.

## Scope

In scope: doronicum, `qkdpki`, and the release archives and container image.

By design, not vulnerabilities: pseudo-random keys from a known default seed, plain HTTP without TLS settings, key material in `DEBUG=true` logs, and fault injection (`FREEZE`).
