# Command-line reference

```
cookiehole serve [browser] [options] [flags]   # on the source (machine A)
cookiehole pull  [browser] [options] [flags]   # on the consumer (machine B)
```

`browser` is `chrome`, `chromium`, or `brave` (default `brave`). Each command
prints its own summary with `--help`. Progress messages go to standard error.
Both commands exit with status 0 on success and 1 on an error, after printing
it.

## `cookiehole serve`

Run on the **source**. Listens for a consumer, checks its token, reads the
requested cookies with CookieMonster, and sends them. Serves one consumer and
exits, unless given `--keep-serving`.

A consumer that is refused (wrong token, no domain filter, unreadable cookie
store) is logged and disconnected; it does not make `serve` fail. Without
`--keep-serving`, `serve` then exits, so start it again for the next attempt.

| Option / flag          | Default              | Meaning                                          |
|:-----------------------|:---------------------|:-------------------------------------------------|
| `-d, --domain <list>`  | none                 | Comma-separated host substrings to serve.        |
| `-t, --token <s>`      | `$COOKIEHOLE_TOKEN`  | Shared secret.                                   |
| `-a, --address <ip>`   | `127.0.0.1`          | Address to listen on.                            |
| `--port <n>`           | `9777`               | Port to listen on.                               |
| `-p, --profile <name>` | `Default`            | Browser profile to read.                         |
| `--base <dir>`         | browser's default    | Browser data directory.                          |
| `--persist-until <ts>` | one year from now    | Expiry (ISO 8601, UTC) given to session cookies. |
| `--keep-serving`       | off                  | Keep serving consumers until interrupted.        |
| `--insecure`           | off                  | Run without a token.                             |

The domain list is an **allowlist** (see [Choosing domains](@ref)): a consumer
only receives cookies that match it, whatever the consumer asks for. If `serve` has no list, the
consumer's list decides; if neither has one, the transfer is refused.

`--persist-until` applies only when the consumer asks for persistence, which
`pull` does unless given `--keep-session`.

## `cookiehole pull`

Run on the **consumer**, with its browser quit. Connects to the tunnel, proves
it knows the token, receives the cookies, checks their MAC, and writes them
with CookieMonster.

| Option / flag          | Default              | Meaning                                                |
|:-----------------------|:---------------------|:-------------------------------------------------------|
| `-d, --domain <list>`  | none                 | Comma-separated host substrings to request.            |
| `-t, --token <s>`      | `$COOKIEHOLE_TOKEN`  | Shared secret.                                         |
| `--host <h>`           | `127.0.0.1`          | Tunnel endpoint host.                                  |
| `--port <n>`           | `9777`               | Tunnel endpoint port.                                  |
| `-p, --profile <name>` | `Default`            | Browser profile to write.                              |
| `--base <dir>`         | browser's default    | Browser data directory.                                |
| `--dry-run`            | off                  | List the cookies that would be written; write nothing. |
| `--keep-session`       | off                  | Leave session cookies without an expiry.               |
| `--allow-running`      | off                  | Write even though the browser looks open (unreliable). |
| `--no-backup`          | off                  | Skip the `Cookies.cmbak` backup.                       |
| `--insecure`           | off                  | Run without a token.                                   |

## Environment

`COOKIEHOLE_TOKEN` holds the shared secret, used when `--token` is not given.
Prefer it to `--token`, which other users can see in the process list.

Without a token from either place, both commands refuse to run. `--insecure`
overrides this and disables authentication altogether; use it only for testing
on a machine where you are the only user.

## Examples

Serve the application and its identity provider, for several pulls:

```bash
cookiehole serve brave -d tokyo.eit-gbi.science,eit.okta.com --keep-serving
```

Pull into Chrome's second profile, previewing first:

```bash
cookiehole pull chrome -d tokyo.eit-gbi.science -p "Profile 1" --dry-run
cookiehole pull chrome -d tokyo.eit-gbi.science -p "Profile 1"
```

Use a different port, on both sides and in the tunnel:

```bash
ssh -N -o ExitOnForwardFailure=yes -L 9900:127.0.0.1:9900 you@machine-a
cookiehole serve brave --port 9900 -d tokyo.eit-gbi.science   # on A
cookiehole pull brave --port 9900                             # on B
```
