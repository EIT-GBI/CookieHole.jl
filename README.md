# CookieHole

[![Build Status](https://github.com/EIT-GBI/cookie-hole/actions/workflows/CI.yml/badge.svg?branch=main)](https://github.com/EIT-GBI/cookie-hole/actions/workflows/CI.yml?query=branch%3Amain)

CookieHole transfers a website's **live browser cookies from one machine to
another** over an SSH tunnel you set up — so a login you performed on your
laptop (machine **A**, the *source*) becomes a login on a remote box (machine
**B**, the *consumer*), in the same browser, without re-authenticating there.

It is built on [CookieMonster](https://github.com/JBlaschke/CookieMonster.jl):
the source reads and decrypts the cookies with CookieMonster, the consumer
writes and re-encrypts them with CookieMonster, and CookieHole is the thin,
authenticated pipe between them. Because each side encrypts for its *own*
browser's keyring, a **macOS source and a Linux consumer interoperate** — the
exact case a raw copy of the cookie database cannot handle.

> [!WARNING]
> Cookies are credentials. Only move your own cookies, between your own
> machines, over a connection you control. See [Security](#security).

## How it works

```
   machine A (source)                 machine B (consumer)
   ┌──────────────────┐               ┌──────────────────┐
   │  Brave  (logged  │               │  Brave  (quit     │
   │         in)      │               │    before pull)   │
   │     ▲            │               │        │          │
   │     │ read       │   SSH tunnel  │        ▼ write    │
   │ cookiehole serve ├───────────────┤ cookiehole pull   │
   └──────────────────┘   (encrypted) └──────────────────┘
```

1. You open an SSH tunnel between A and B (CookieHole does **not** do this; you
   control the connection).
2. `cookiehole serve` on A reads the cookies for the domains you name, decrypts
   them, and — by default — rewrites any **session cookies** (`expires: null`)
   to a future expiry so they survive the consumer browser's restart.
3. `cookiehole pull` on B connects through the tunnel, authenticates with a
   shared token, receives the cookies, and writes them into its browser.

Three things are deliberately left to you: setting up the tunnel, being logged
in on A, and quitting/restarting the browser on B.

## Install

Download the prebuilt `cookiehole` binary for your OS/arch from the
[Releases](https://github.com/EIT-GBI/cookie-hole/releases) page — no Julia
needed on either machine. Four builds are published: `macos-aarch64`,
`macos-x86_64`, `linux-aarch64`, `linux-x86_64`.

```bash
tar -xzf cookiehole-<os>-<arch>.tar.gz
# macOS only: clear the download quarantine so it will run
xattr -dr com.apple.quarantine cookiehole
./cookiehole/bin/cookiehole --help
```

Put `cookiehole/bin` on your `PATH`, or call the binary by path.

## Usage

### 1. Pick a shared token

Both sides must agree on a secret. Set it once per shell (or pass `--token`):

```bash
export COOKIEHOLE_TOKEN='some-long-random-string'   # on A and on B
```

### 2. Open the SSH tunnel

Pick a port (default `9777`). From the **consumer (B)**, forward a local port to
the source's loopback:

```bash
# on B: local 9777  ->  A's 127.0.0.1:9777
ssh -N -L 9777:127.0.0.1:9777 you@machine-A
```

(Equivalently, from A: `ssh -N -R 9777:127.0.0.1:9777 you@machine-B`.) Leave
this running in its own terminal.

### 3. Serve on the source (A)

Be logged in to the site in A's browser first, then:

```bash
# on A — serve just the SSO domains, nothing else
cookiehole serve brave --domain tokyo.eit-gbi.science,eit.okta.com
```

It reads those cookies, waits for one consumer, sends them, and exits (use
`--keep-serving` to stay up for several pulls).

### 4. Pull on the consumer (B)

**Quit B's browser first** (Chromium overwrites a direct write from its
in-memory store), then:

```bash
# on B — receive and write them into Brave
cookiehole pull brave --domain tokyo.eit-gbi.science,eit.okta.com
```

Restart B's browser and you should be logged in. Use `--dry-run` first to see
exactly what would be written without touching the store.

### Why the session-cookie rewrite matters

Browsers discard *session* cookies (those with no expiry) when they restart. The
cookie that actually keeps an `mod_auth_openidc` / OIDC app logged in is often a
session cookie, so copying it verbatim means it vanishes the moment the consumer
browser restarts. `cookiehole serve` gives such cookies a real future expiry by
default (configurable with `--persist-until`, disable with `pull --keep-session`)
so the transferred login sticks. The transferred session lasts only as long as
the app's own server-side session does; when that ages out, log in again on A
and re-run the transfer.

## Command reference

```
cookiehole serve [browser] [options]      # run on the SOURCE (machine A)
cookiehole pull  [browser] [options]      # run on the CONSUMER (machine B)
```

`browser` is `chrome`, `chromium`, or `brave` (default `brave`). Run
`cookiehole serve --help` / `cookiehole pull --help` for every option; the
common ones:

| Option / flag        | serve | pull | Meaning                                                       |
|----------------------|:-----:|:----:|---------------------------------------------------------------|
| `-d, --domain <list>`|   ✓   |  ✓   | Comma-separated host substrings to transfer.                  |
| `-t, --token <s>`    |   ✓   |  ✓   | Shared secret (or `COOKIEHOLE_TOKEN`).                        |
| `--port <n>`         |   ✓   |  ✓   | Tunnel port (default 9777).                                   |
| `-a, --address <ip>` |   ✓   |      | Address to listen on (default 127.0.0.1).                     |
| `--host <h>`         |       |  ✓   | Tunnel endpoint host (default 127.0.0.1).                     |
| `-p, --profile <n>`  |   ✓   |  ✓   | Browser profile (default `Default`).                          |
| `--persist-until <t>`|   ✓   |      | Expiry given to session cookies (default: 1 year out).        |
| `--keep-serving`     |   ✓   |      | Serve more than one consumer.                                 |
| `--keep-session`     |       |  ✓   | Do **not** persist session cookies.                           |
| `--allow-running`    |       |  ✓   | Write even if the browser looks open (unsafe).                |
| `--no-backup`        |       |  ✓   | Skip the `<Cookies>.cmbak` backup.                            |
| `--dry-run`          |       |  ✓   | Receive and list cookies without writing.                     |
| `--insecure`         |   ✓   |  ✓   | Run with no token (loopback/testing only).                    |

## Security

- **Authentication.** The consumer must prove knowledge of the shared token via
  an HMAC-SHA256 challenge/response before the source reads any cookie, and the
  source MACs the cookie payload so the consumer can detect tampering or an
  impostor on the forwarded port. A token is required unless you pass
  `--insecure`.
- **Transport.** CookieHole binds `127.0.0.1` and expects to run inside your SSH
  tunnel, which already encrypts the stream and authenticates the hosts. It does
  not add its own transport encryption — keep it inside the tunnel.
- **No blanket dumps.** CookieHole refuses to serve cookies unless a `--domain`
  filter is set on the source or the consumer, so a stray connection cannot
  siphon your whole cookie jar.
- **Scope.** Move only your own cookies, between machines you control.

## Developing

CookieHole is a Julia package (`src/CookieHole.jl`, the SDK) plus a Comonicon +
PackageCompiler app (`app/`) that produces the `cookiehole` binary.

```bash
# library tests: JSON codec, domain selection, persist rewrite, HMAC, and a
# full serve/pull round-trip over a loopback socket (no browser/keyring needed)
julia --project=. -e 'using Pkg; Pkg.test()'

# CLI-layer tests
julia --project=app -e 'using Pkg; Pkg.instantiate()'
julia --project=app app/test/runtests.jl

# build the standalone binary locally -> app/build/cookiehole
julia --project=app -e 'using Pkg; Pkg.instantiate()'
julia --project=app app/deps/build.jl app
```

The SDK exports `serve` and `pull`; both accept injectable `reader`/`writer`
callbacks (defaulting to CookieMonster's `read_cookies`/`write_cookies`), which
is how the test suite drives the whole protocol without a real browser.
CookieMonster is pulled in via the `[sources]` entries in the `Project.toml`s
(Julia ≥ 1.11).
