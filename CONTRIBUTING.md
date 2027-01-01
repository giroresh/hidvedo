# Contributing

## Build and try it

You need Go, Node.js, and the programs `wg` and `ip`. This builds the page and the programs:

```
(cd web && npm ci && npm run build)
go build ./cmd/hidvedo ./cmd/hidvedo-agent ./cmd/hidvedo-portal ./cmd/hidvedo-tui
```

| Test | What it does |
|---|---|
| `test/check.sh` | Format, unit tests, page |
| `test/agent-real.sh` | Agent with real WireGuard, in an isolated area without root |
| `test/e2e.sh` | HídVédő as a whole in a real browser (Chrome) with real WireGuard, also isolated. With a folder as argument, it saves pictures of the page |
| `test/pictures.sh` | Makes the pictures in `docs/pictures` again, with made-up data |

## Checks before every commit

The checks run by themselves with [pre-commit](https://pre-commit.com). Install `pre-commit`, `gitleaks`, `shellcheck` and `ansible-lint`, then run once in your copy of the repository:

```
pre-commit install
```

Every commit is then checked for secrets, licence lines, mistakes in scripts and in the Ansible role, and with `test/check.sh`. `pre-commit run --all-files` checks everything without a commit.

To test with PostgreSQL, set `HIDVEDO_TEST_POSTGRES` to a server only for tests. Without it, the tests use SQLite.

The agent also works alone. It shows your interfaces, compares the file with what is really running, and changes nothing:

```
sudo ./hidvedo-agent show -interfaces wg0
```

| Part | Language |
|---|---|
| Server, agent, guest portal, program for the terminal | Go |
| Web page | TypeScript with React, built into the server program |

The picture of the architecture exists twice, in `docs/architecture.svg` and as text in `docs/architecture.puml`. Change both together.

## Tests
- **All code has unit tests.** New code and its tests belong into the same commit.
- Every package must be tested to at least 80 %. `test/check.sh` measures it and must pass before every commit. The number is a lower limit, not the goal: what matters is that mistakes are found.
- The page needs `npm ci` in the folder `web` once. After changes to the page, the server or the agent, also run `test/e2e.sh`: it clicks through all functions with real WireGuard. `SCRIPT=e2e-servers.mjs test/e2e.sh` does it with two WireGuard servers, and `SCRIPT=e2e-tui.mjs TLS=generated test/e2e.sh` uses the program for the terminal (needs tmux, no browser). All three can run at the same time.
- A rule that protects something needs a test that fails when the rule is taken out.
- A bug is first shown by a test that fails, then fixed.
- Test the bad cases too: wrong input, missing rights, broken files.
- Wherever secrets are handled, a test proves that they don't get out.
- Unit tests need no root, no network and no installed WireGuard.
- What unit tests can't show is tested with the real thing: `test/agent-real.sh` uses real WireGuard in an isolated area.

## Code
- No code copied from other projects.
- A new library needs a reason and a suitable licence, see the [README](README.md#licence-and-warranty): MIT, BSD, ISC, Apache-2.0 or MPL-2.0. Encryption and login protocols always come from established libraries.
- No fixed texts for people in the server, the web page or the screens of the terminal, only codes and translation files.
- Every source file starts with `SPDX-License-Identifier: MPL-2.0`.
