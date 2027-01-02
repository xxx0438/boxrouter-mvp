# Changelog

## Unreleased

## 1.1.0

- Add mock-tested adapters for Freestyle (YC S24), HopX, Superserve (YC F26), Agent37 (YC F26), InstaBox (YC P26), Maritime (YC F26), Tensorlake, Novita Agent Sandbox, microsandbox (YC P27), BoxLite, Orgo (YC F26), Judge0, Codapi, and self-hosted Piston.
- Deny-all egress is set and read back for Freestyle, HopX, Superserve, Agent37, InstaBox, Maritime, Tensorlake, Novita, microsandbox, and BoxLite. Other new adapters stay fail-closed for untrusted deny-all work.
- Declaw is disabled because its public platform closed on 2026-10-25.
- Unpriced new cloud providers stay out of automatic cost routing unless the caller names them.
- Repository links now use `xxx0438/boxrouter-oss`. The MCP Registry server name stays `io.github.xxx0438/boxrouter`.

## 1.0.0

- Publish the distribution as `boxrouter-oss`. The import package and CLI stay `boxrouter`.
- Daytona adapter supports SDK 2.x (`https://api.daytona.com`) and surfaces terminate errors.
- Adapters added for Vercel Sandbox, Fly.io Sprites, Blaxel, Beam, Koyeb, Morph Cloud, Riza, Together Code Interpreter, Northflank, CodeSandbox, AWS AgentCore Code Interpreter, and Azure dynamic sessions. All are mock-tested only.
- Deny-all egress is enforced and read back for E2B, Daytona, Modal, Vercel, Beam, Koyeb, and Riza. Allowlists remain fail-closed.
