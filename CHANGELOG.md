# Changelog

## Unreleased

- Publish the distribution as `boxrouter-oss`. The import package and CLI stay `boxrouter`.
- Daytona adapter supports SDK 2.x (`https://api.daytona.com`) and surfaces terminate errors.
- Adapters added for Vercel Sandbox, Fly.io Sprites, Blaxel, Beam, Koyeb, Morph Cloud, Riza, Together Code Interpreter, Northflank, CodeSandbox, AWS AgentCore Code Interpreter, and Azure dynamic sessions. All are mock-tested only.
- Deny-all egress is enforced and read back for E2B, Daytona, Modal, Vercel, Beam, Koyeb, and Riza. Allowlists remain fail-closed.
