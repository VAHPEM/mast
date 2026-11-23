# Security policy

Mast is a security boundary: a report that breaks one of its guarantees is the most useful contribution you can
make. Please report it **privately** first.

## How to report

Use GitHub's private vulnerability reporting: on <https://github.com/VAHPEM/mast>, open the **Security** tab and
choose **Report a vulnerability**. Do not open a public issue, pull request or discussion for a vulnerability.

Please include:

- the Mast version (`mast --version`) and the MCP SDK version (`pip show mcp`);
- the policy file (remove paths and secrets you do not want to share);
- the smallest input that shows the problem: the upstream tool result, or the tool call, as text or a tiny stdio
  MCP server; **never send live malware** — an inert string or a file that reproduces the bytes is enough;
- what you expected and what happened (for example the envelope output, or the audit log lines).

You should get an acknowledgement within 7 days. We aim to fix guarantee breaks within 90 days and will agree a
disclosure date with you; you are credited in the advisory and the [CHANGELOG](CHANGELOG.md) unless you prefer not
to be.

## What counts as a vulnerability

A break of a guarantee listed in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) "What Mast stops", for example:

- untrusted text that forges an envelope boundary, a `[mast]` header line or a status, or that does not
  round-trip exactly through escaping and un-escaping;
- an unknown, new or changed tool that is treated as trusted or not consequential without the policy saying so;
- a consequential call forwarded in a tainted session without the human's confirmation, or a gate that allows a
  call when its plugin fails or elicitation is missing;
- a honeytool call or a canary in the arguments that does not trip, or a compromised session that still forwards
  a consequential call;
- a pinned tool whose changed definition is served without `mast pins accept`;
- a budget that can be exceeded;
- raw sample text written to the audit log with `audit_content = false`;
- an indicator rule with super-linear run time (ReDoS) on some input;
- a carrier in the bench corpus that is not inert (performs a real network, persistence or destructive action).

## What does not

The limits listed in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) "What Mast does not stop": a model that is
persuaded by well-formed sample text, an indicator that a reworded payload evades (please still open a normal issue
with the example, without live malware), tools that do not go through Mast, or a policy that trusts a tool it
should not.

## Supported versions

Only the latest release receives security fixes while Mast is at 0.x.
