# Transferring a login

This walk-through moves a login for `tokyo.eit-gbi.science`, a site behind
Okta single sign-on, from a laptop (**A**, the source) to a remote workstation
(**B**, the consumer). Both run Brave; substitute `chrome` or `chromium` as
needed. The commands are typed into a shell on the machine named in each step.

## Before you start

- Install the same release of `cookiehole` on both machines (see
  [Installation](@ref)).
- Make sure you can `ssh` from one machine to the other.
- Launch the browser on B at least once, so its profile and cookie database
  exist. CookieHole writes into an existing database; it does not create one.
- Decide which domains to transfer (see [Choosing domains](@ref) below).

## 1. Agree on a token

Both sides prove their identity with a shared secret. Generate one on either
machine:

```bash
openssl rand -hex 32
```

Then enter it on **both** machines, in the shell you will run `cookiehole`
from:

```bash
read -rs COOKIEHOLE_TOKEN   # paste the token; it is not echoed
export COOKIEHOLE_TOKEN
```

`--token` works too, but a token on the command line is visible to other users
in `ps` and lands in your shell history. The variable avoids both.

## 2. Open the tunnel

Pick a port (the default is `9777`). From **B**, forward B's local port to the
loopback interface of A, and leave this running in its own terminal:

```bash
ssh -N -o ExitOnForwardFailure=yes -L 9777:127.0.0.1:9777 you@machine-a
```

If only A can reach B, open the tunnel from **A** instead:

```bash
ssh -N -o ExitOnForwardFailure=yes -R 9777:127.0.0.1:9777 you@machine-b
```

`ExitOnForwardFailure=yes` makes `ssh` exit when the port is already taken,
rather than carrying on without the forward and leaving `pull` talking to
whatever process holds the port.

## 3. Serve on the source (A)

Sign in to the site in A's browser, then serve its cookies:

```bash
cookiehole serve brave --domain tokyo.eit-gbi.science
```

```
cookiehole: serving brave cookies on 127.0.0.1:9777
```

`serve` waits for one consumer, sends the cookies, and exits. The browser on A
can stay open: CookieMonster reads a snapshot of the database.

On macOS, the first read asks for access to the "Brave Safe Storage" keychain
item. Choose **Allow** (or **Always Allow** to skip the prompt next time):
CookieMonster needs that password to decrypt the cookies.

## 4. Pull on the consumer (B)

**Quit the browser on B completely** (on macOS, `Cmd-Q`, not just closing the
window). Chromium keeps cookies in memory and would overwrite the new ones when
it next saves, so `pull` refuses to write while the browser is running.

Preview what will arrive with `--dry-run`, which writes nothing:

```bash
cookiehole pull brave --domain tokyo.eit-gbi.science --dry-run
```

The dry run uses up the `serve` on A, so start `serve` again (or run it with
`--keep-serving`), then pull for real:

```bash
cookiehole pull brave --domain tokyo.eit-gbi.science
```

```
cookiehole: wrote 3 cookie(s) to brave
```

Before writing, `pull` backs up the cookie database to `Cookies.cmbak` next to
it (skip with `--no-backup`). A cookie that already exists with the same host,
name, and path is replaced.

## 5. Restart the browser on B

Start the browser on B and open the site: you should be signed in. Close the
tunnel with `Ctrl-C` when you are done.

## Choosing domains

`--domain` takes a comma-separated list of host *substrings*. A cookie is sent
when its host contains one of them:

- Either side may give a list. When both do, a cookie must match both, so the
  source can restrict what any consumer gets.
- When neither side gives one, the source refuses: CookieHole never sends the
  whole cookie jar.
- Matching is by substring, so `example.org` also matches
  `notexample.org`. Be specific.

Start with the application's own host. An application behind Apache
`mod_auth_openidc` keeps you signed in with its own session cookie
(`mod_auth_openidc_session`), and that is usually all B needs. Add the identity
provider's domain (e.g. `tokyo.eit-gbi.science,eit.okta.com`) only if B should
be able to renew the login on its own once the application session ends.
Identity providers may tie their sessions to the original device, in which
case those cookies do not help on B.

When unsure, run `pull --dry-run` to list exactly which cookies would be
written.

## Session cookies and their expiry

A browser discards *session* cookies (cookies without an expiry) when it
restarts, and the cookie that keeps a single sign-on application logged in is
often one of them. Copied as is, it would vanish on the very restart that makes
B pick up the new cookies.

So, by default, `serve` gives every session cookie a fixed expiry, one year
from now, before sending it. Cookies that already have an expiry keep it. To
change this:

- `serve --persist-until 2027-01-31T00:00:00` sets a different expiry, in UTC.
- `pull --keep-session` asks the source to leave session cookies as they are.

The expiry only keeps the cookie in B's browser. The login itself lasts as long
as the site's server-side session; when that ends, sign in on A again and
repeat the transfer.

## Repeating the transfer

`serve` reads the cookies afresh for every consumer, so after signing in on A
again you only need to rerun steps 3 to 5. With `serve --keep-serving`, A stays
up and serves any number of pulls (for example, several consumers, or a dry run
followed by the real pull) until you stop it with `Ctrl-C`.

## Troubleshooting

- **`IOError: connect: connection refused`**: nothing is listening on the
  port on B. Check that the tunnel is running, that `serve` is running on A,
  and that both use the same `--port`.
- **`source refused: authentication failed`**: the tokens differ. Check
  `COOKIEHOLE_TOKEN` on both machines.
- **`no shared token: pass --token, set COOKIEHOLE_TOKEN, ...`**: the token is
  not set in this shell; `export` it as in step 1.
- **`source refused: refusing to serve cookies with no domain filter`**: give
  `--domain` on at least one side.
- **`brave appears to be running`**: quit the browser on B. On Linux,
  `pgrep -a brave` lists leftover processes. `--allow-running` writes anyway,
  but the browser may overwrite the result.
- **`No Cookies DB under ...`**: the profile does not exist on B. Launch the
  browser once, or point at the right profile with `--profile` (e.g.
  `"Profile 1"`) or data directory with `--base`.
- **`response authentication failed (payload MAC mismatch)`**: the reply did
  not come from a source that knows your token; another process may be holding
  the port on B. Stop it, and use `ExitOnForwardFailure=yes`.
- **Signed in after the restart, signed out later**: the site's server-side
  session ended. Sign in on A and transfer again.
- **Signed out straight after the restart**: check the dry-run list. The
  session cookie may be missing (widen `--domain`), written to a different
  profile, or left as a session cookie by `--keep-session`.
