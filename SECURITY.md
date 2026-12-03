# Security

This SDK verifies access tokens and keeps signed-in sessions for the apps that
install it. A flaw that lets a token through that should be refused, exposes a
session or a refresh token, or redirects a user off the app's origin is a
security issue.

## Reporting a vulnerability

Report privately through GitHub: **Security → Report a vulnerability** on this
repository. Please do not open a public issue.

Include the version, the configuration, and what an attacker would send. We aim
to acknowledge reports within three working days.

## What protects this repository

- `main` is protected: every change goes through a reviewed pull request, CI must
  pass, and history cannot be rewritten.
- The workflows run GitHub-owned actions only, pinned to full commit SHAs.
- Releases are uploaded to PyPI with trusted publishing: no PyPI token exists.

For Pontive's services themselves (the auth server, the APIs, the MCP server),
use the same reporting channel.
