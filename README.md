# PicklePass

A password manager for Windows.

PicklePass helps you keep saved account credentials and TOTP authentication codes organized in one desktop application. It is developed by [Pickle Systems](https://github.com/Pickle-Systems).

- **Website:** https://pickle-systems.github.io/PicklePass/
- **Download:** [Latest Windows release](../../releases/latest)
- **License:** GNU General Public License v3.0

## Download and get started

PicklePass is distributed as a Windows 64-bit standalone ZIP package.

1. Open the [Releases page](../../releases/latest).
2. Download the latest `PicklePass-Win64-Standalone.zip` package.
3. Extract the ZIP file.
4. Open the PicklePass application.
5. Follow the setup instructions shown by the app.

PicklePass does not use a traditional Windows installer. The application uses standard Windows locations for its application data.

## Features

### Passwords and accounts

- Save account credentials
- View and organize saved entries
- Edit existing entries
- Remove entries you no longer need

### TOTP codes

PicklePass supports Time-Based One-Time Password (TOTP) codes for services that use authenticator-app codes.

- Store TOTP secrets with account information
- Generate time-based codes
- Refresh codes as they expire
- Copy a generated code when needed

**Keep TOTP secrets private.** Anyone who obtains a TOTP secret may be able to generate codes for that account.

## Privacy and security

PicklePass is designed for local use and does not require a cloud account to use the application. Password data is handled locally by the app.

The source code is available for inspection. However, open-source availability alone is not a security audit or a guarantee that software is free of vulnerabilities.

Only download PicklePass from the [official GitHub Releases page](../../releases/latest). Do not share passwords, TOTP secrets, or recovery codes in bug reports.

## System requirements

- 64-bit Windows

The latest release notes may include additional information about compatibility and known issues.

## Need help?

If something is not working, [open an issue](../../issues/new). Include:

- PicklePass version
- Windows version
- What you were doing
- What happened and what you expected
- Steps to reproduce the problem
- Relevant error messages or screenshots

Please remove passwords, TOTP secrets, and other sensitive information before posting.

## Suggestions and contributions

Ideas and contributions are welcome. You can [open an issue](../../issues/new) to report a problem or suggest a feature.

Before making a large change, consider opening an issue first so the idea can be discussed.

## About Pickle Systems

PicklePass is developed by **Pickle Systems**.

- [Pickle Systems website](https://pickle-systems.github.io/)
- [Pickle Systems on GitHub](https://github.com/Pickle-Systems)
- [PickleAI](https://pickle-systems.github.io/PickleAI/)

## License

PicklePass is licensed under the [GNU General Public License v3.0 (GPLv3)](LICENSE).
