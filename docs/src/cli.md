# Command-line reference

```
cookiehole serve [browser] [options] [flags]   # on the source (machine A)
cookiehole pull  [browser] [options] [flags]   # on the consumer (machine B)
cookiehole token                               # make a shared token
```

`browser` is `chrome`, `chromium`, or `brave` (default `brave`). Each command
prints its own summary with `--help`. Progress messages go to standard error.
Every command exits with status 0 on success and 1 on an error, after printing
it.

## Choosing the route

The default route is [nsm](@ref "Using nsm"): the two sides meet at a
broker, and B connects directly to A. The rule, for both commands:

| Given                                       | Route                                   |
|:--------------------------------------------|:----------------------------------------|
| `--direct`                                  | SSH tunnel; no nsm.                     |
| `--broker`, or `COOKIEHOLE_BROKER` set      | nsm, with that (running) broker.        |
| none of these, for `serve`                  | nsm; `serve` starts its own broker.     |
| none of these, for `pull`                   | error: `pull` needs a broker.           |

`--broker` wins over `COOKIEHOLE_BROKER`. `--direct` together with `--broker`
is an error (`--direct` with only the environment variable ignores it). The
nsm route always needs a token and the `nsm` binary on `PATH`.

## `cookiehole serve`

Run on the **source**. Publishes itself (or listens, with `--direct`), checks
the consumer's token, reads the requested cookies with CookieMonster, and
sends them encrypted. Waits for a successful transfer and exits after the
first one, unless given `--keep-serving`.

A consumer that is refused (wrong token, no domain filter, unreadable cookie
store), a stray connection, and a `--dry-run` pull are logged but neither end
`serve` nor count as the transfer. If no consumer completes one within
`--timeout`, `serve` exits with an error.

| Option / flag             | Default                 | Meaning                                         |
|:--------------------------|:------------------------|:------------------------------------------------|
| `--broker <host:port>`    | `$COOKIEHOLE_BROKER`    | Publish to this running nsm broker.             |
| `--broker-port <n>`       | `9778`                  | Port of the broker `serve` starts itself.       |
| `-a, --address <ip>`      | see below               | Address to listen on and advertise.             |
| `--port <n>`              | `9777`                  | Port to listen on.                              |
| `-d, --domain <list>`     | none                    | Comma-separated host substrings to serve.       |
| `-t, --token <s>`         | `$COOKIEHOLE_TOKEN`     | Shared secret, at least 16 characters.          |
| `-p, --profile <name>`    | `Default`               | Browser profile to read.                        |
| `--base <dir>`            | browser's default       | Browser data directory.                         |
| `--persist-until <ts>`    | one year from now       | Expiry (ISO 8601, UTC) for session cookies.     |
| `--timeout <s>`           | `600`                   | Seconds to wait for a transfer; 0: forever.     |
| `--direct`                | off                     | SSH route: listen on loopback, no nsm.          |
| `--insecure`              | off                     | Run without a token (`--direct` only).          |
| `--keep-serving`          | off                     | Keep serving consumers after the first.         |

The default for `--address` depends on the route: with a broker, the local
address that reaches it; when `serve` starts its own broker, the host's only
non-loopback IPv4 address (an error asks for `--address` when there are none
or several); with `--direct`, `127.0.0.1`.

The domain list is an **allowlist** (see [Choosing domains](@ref)): a consumer
only receives cookies that match it, whatever the consumer asks for. If `serve`
has no list, the consumer's list decides; if neither has one, the transfer is
refused.

`--persist-until` applies only when the consumer asks for persistence, which
`pull` does unless given `--keep-session`.

## `cookiehole pull`

Run on the **consumer**. Finds the source, proves it knows the token, receives
the cookies, checks and decrypts them, and writes them with CookieMonster. It
refuses to start, before any network activity, when the browser looks like it
is running: quit it first, and restart it afterwards. (`--dry-run` and
`--allow-running` skip the check.)

| Option / flag             | Default                 | Meaning                                         |
|:--------------------------|:------------------------|:------------------------------------------------|
| `--broker <host:port>`    | `$COOKIEHOLE_BROKER`    | The nsm broker to find the source through.      |
| `--host <h>`              | `127.0.0.1`             | Tunnel endpoint host (`--direct` only).         |
| `--port <n>`              | `9777`                  | Tunnel endpoint port (`--direct` only).         |
| `-d, --domain <list>`     | none                    | Comma-separated host substrings to request.     |
| `-t, --token <s>`         | `$COOKIEHOLE_TOKEN`     | Shared secret, at least 16 characters.          |
| `-p, --profile <name>`    | `Default`               | Browser profile to write.                       |
| `--base <dir>`            | browser's default       | Browser data directory.                         |
| `--timeout <s>`           | `120`                   | How long to wait for a source (not `--direct`). |
| `--direct`                | off                     | SSH route: connect to `--host`/`--port`.        |
| `--dry-run`               | off                     | List the cookies that would be written.         |
| `--keep-session`          | off                     | Leave session cookies without an expiry.        |
| `--allow-running`         | off                     | Write even though the browser looks open.       |
| `--no-backup`             | off                     | Skip the `Cookies.cmbak` backup.                |
| `--insecure`              | off                     | Run without a token (`--direct` only).          |

Without `--direct`, `pull` keeps asking the broker for a source until
`--timeout` passes, so it may be started before `serve`. Unless given
`--no-backup`, it first copies the cookie database to `Cookies.cmbak`.

## `cookiehole token`

Prints a fresh shared token: 64 random hex characters. Give the same value to
both machines.

```bash
cookiehole token
```

## Environment

- `COOKIEHOLE_TOKEN` holds the shared secret, used when `--token` is not
  given. Prefer it to `--token`, which other users can see in the process list.
  A token must be at least 16 characters.
- `COOKIEHOLE_BROKER` holds the `host:port` of a running nsm broker, used when
  `--broker` is not given.

Without a token from either place, both commands refuse to run. `--insecure`
disables authentication altogether, and only makes sense with `--direct`, on a
machine where you are the only user; the nsm route cannot run without a token.

## Examples

With a broker set up in your shell (`COOKIEHOLE_BROKER`, `COOKIEHOLE_TOKEN`),
serve the application and its identity provider, for several pulls:

```bash
cookiehole serve brave -d tokyo.eit-gbi.science,eit.okta.com --keep-serving
```

Without a broker, let `serve` start one, then run the line it prints on B:

```bash
cookiehole serve brave -d tokyo.eit-gbi.science                  # on A
cookiehole pull brave -d tokyo.eit-gbi.science --broker A:9778   # on B
```

Pull into Chrome's second profile, previewing first:

```bash
cookiehole pull chrome -d tokyo.eit-gbi.science -p "Profile 1" --dry-run
cookiehole pull chrome -d tokyo.eit-gbi.science -p "Profile 1"
```

Use a different port over an SSH tunnel, on both sides and in the tunnel:

```bash
ssh -N -o ExitOnForwardFailure=yes -L 9900:127.0.0.1:9900 you@machine-a
cookiehole serve brave --direct --port 9900 -d tokyo.eit-gbi.science   # on A
cookiehole pull brave --direct --port 9900                             # on B
```
