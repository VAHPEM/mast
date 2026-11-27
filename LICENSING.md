# Licensing

Mast uses an **open-core** model with two tiers.

## Core: Apache License 2.0

Everything in this repository **except** the `premium/` directory is licensed under the
Apache License 2.0 (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)). This includes the whole
gateway (`mast/`: envelope and escaping, channels, quarantine, budgets, gate interface, audit
log, CLI), the indicators and the bench. You may use it in closed-source and commercial
products, with attribution and subject to Apache 2.0's patent terms. The deterministic
guarantees that make Mast safe to put in front of an agent are, and will stay, in the core.

### Third-party material in the core

A few parts come from elsewhere and keep their own licence; [`NOTICE`](NOTICE) lists each with its
notice: indicator rule word lists adapted from Vigil and Rebuff (Apache-2.0) and NOVA (MIT),
`mast/taint/_confusables.py` and `mast/semantic/_unitables.py` (Unicode License v3), and, in the
test fixture `tests/indicators/fixtures/benign_hard_negatives.txt` only, 1,205 lines of the
CPython 3.12 standard library (PSF License Agreement; the fixture's other lines were written for
Mast). The indicator sweep records do not quote the macOS and Windows system strings they
found: each is cut to a prefix of at most 32 characters plus the SHA-256 of the full string, and the
regression strings in the tests are look-alikes written for Mast (see
`tests/indicators/fixtures/results/README.md`). `tests/` is not part of the sdist or wheel.

## Premium modules: AGPL-3.0-or-later OR commercial

The `premium/` directory is reserved for future modules. It is **empty in v1**. Modules placed
there will be dual-licensed:

> GNU Affero General Public License v3.0 **or later** (AGPL-3.0-or-later), **OR** a separate
> commercial license from the author.

- **AGPL-3.0-or-later**: free for open-source, research and personal use. If you run a modified
  premium module as a network service, the AGPL requires you to offer its users the source.
- **Commercial licence**: for closed-source or hosted use without the AGPL obligations.
  Contact the author (GitHub: VAHPEM).

Each premium file will carry an `SPDX-License-Identifier` header; that header is authoritative.
The repository-level licence badge describes the Apache-2.0 core only.

## Contributing

Contributions to the core are accepted under Apache-2.0 (inbound = outbound). Contributions to
`premium/` will require a contributor licence agreement so the dual licence can be maintained.
