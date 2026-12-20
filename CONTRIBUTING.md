# Contributing

> [!IMPORTANT]
> **Do not open pull requests.** Pull requests are not accepted and will be closed without review.

If you have an idea, bug report, protocol finding, or comment, open a [GitHub Issue](https://github.com/ehmo/imsg/issues) instead.

## Reporting Issues

- Use the [Bug report](.github/ISSUE_TEMPLATE/bug_report.md) or [Feature request](.github/ISSUE_TEMPLATE/feature_request.md) template.
- Include your OS, Rust version, and exact reproduction steps.
- Never post Apple ID emails, passwords, phone numbers, push tokens, certificates, private keys, or live message dumps.

## Local Testing

To build and test your own local copy:

```bash
cargo test
cargo check --all-targets
cargo check --lib --no-default-features --features adi-wasm
```
