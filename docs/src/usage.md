# Transferring a login

This walk-through moves a login for `tokyo.eit-gbi.science`, a site behind
Okta single sign-on, from a laptop (**A**, the source) to a remote workstation
(**B**, the consumer). Both run Brave; substitute `chrome` or `chromium` as
needed. The commands are typed into a shell on the machine named in each step.

The machines find each other through an nsm broker (see [Using nsm](@ref)).
If you cannot connect A and B that way, use [Over an SSH tunnel](@ref) below.

## Before you start

- Install the same release of `cookiehole` on both machines (see
  [Installation](@ref)), and `nsm` (see [Installing nsm](@ref)).
- Launch the browser on B at least once, so its profile and cookie database
  exist. CookieHole writes into an existing database; it does not create one.
- Decide which domains to transfer (see [Choosing domains](@ref) below).
- Know the broker, if your network has one (`host:port`). Without one, `serve`
  starts its own.

## 1. Make a token

Both sides prove their identity with a shared secret, and nsm derives its
rendezvous key from it. Make one on either machine:

```bash
cookiehole token
```

It prints 64 random hex characters. Tokens must be at least 16 characters.

## 2. Set the environment on both machines

Enter the token in the shell you will run `cookiehole` from, on **both**
machines:

```bash
read -rs COOKIEHOLE_TOKEN   # paste the token; it is not echoed
export COOKIEHOLE_TOKEN
```

If you have a long-running broker, set it too:

```bash
export COOKIEHOLE_BROKER=broker.example.org:12000
```

`--token` works as well, but a token on the command line is visible to other
users in `ps` and lands in your shell history. The variable avoids both.

## 3. Serve on the source (A)

Sign in to the site in A's browser, then serve its cookies:

```bash
cookiehole serve brave --domain tokyo.eit-gbi.science
```

With a broker set, `serve` publishes to it:

```
cookiehole: serving brave cookies on 192.0.2.7:9777
cookiehole: published 192.0.2.7:9777 on nsm broker broker.example.org:12000; waiting for the consumer
```

Without one, it starts a broker on port 9778 and prints the exact line to run
on B:

```
cookiehole: started an nsm broker on 192.0.2.7:9778; on the consumer run:
    cookiehole pull brave --broker 192.0.2.7:9778
```

`serve` waits for a transfer (up to 10 minutes by default), sends the cookies
to the first consumer that completes one, and exits. The browser on A can stay
open: CookieMonster reads a snapshot of the database.

On macOS, the first read asks for access to the "Brave Safe Storage" keychain
item. Choose **Allow** (or **Always Allow** to skip the prompt next time):
CookieMonster needs that password to decrypt the cookies.

## 4. Pull on the consumer (B)

**Quit the browser on B completely** (on macOS, `Cmd-Q`, not just closing the
window). Chromium keeps cookies in memory and would overwrite the new ones when
it next saves, so `pull` refuses to start while the browser is running.

Then pull, with the `--broker` option as printed by `serve` unless
`COOKIEHOLE_BROKER` is set:

```bash
cookiehole pull brave --domain tokyo.eit-gbi.science
```

```
cookiehole: wrote 3 cookie(s) to brave
```

Either side may start first: `pull` keeps asking the broker for up to two
minutes. Before writing, `pull` backs up the cookie database to
`Cookies.cmbak` next to it (skip with `--no-backup`). A cookie that already
exists with the same host, name, and path is replaced.

To preview what will arrive, add `--dry-run`: it writes nothing and does not
need the browser to be quit. A dry run does not count as the transfer, so
`serve` keeps waiting for the real pull.

## 5. Restart the browser on B

Start the browser on B and open the site: you should be signed in.

## Over an SSH tunnel

If A and B cannot reach each other through a broker, bridge them with SSH and
give `--direct` to **both** commands. `--direct` and `--broker` are mutually
exclusive, and no `nsm` is needed. The token is still required (`--insecure`
exists for this route only, for testing on one machine).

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

Then, with `COOKIEHOLE_TOKEN` set on both machines, sign in on A and run:

```bash
cookiehole serve brave --direct --domain tokyo.eit-gbi.science   # on A
cookiehole pull  brave --direct --domain tokyo.eit-gbi.science   # on B
```

`serve --direct` listens on `127.0.0.1:9777`, and `pull --direct` connects to
`--host`/`--port` (the same defaults), the end of the tunnel. Quit the browser
on B first, and restart it afterwards. Close the tunnel with `Ctrl-C` when you
are done. The tunnel route has no start-order tolerance: start `serve` before
`pull`.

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
up and serves any number of pulls (for example, several consumers) until you
stop it with `Ctrl-C` or its `--timeout` passes.

## Troubleshooting

Errors specific to nsm (a missing binary, no broker, no source) are listed in
[Using nsm](@ref); the rest:

- **`IOError: connect: connection refused`** (with `--direct`): nothing is
  listening on the port on B. Check that the tunnel is running, that `serve
  --direct` is running on A, and that both use the same `--port`.
- **`source refused: authentication failed`**: the tokens differ. Check
  `COOKIEHOLE_TOKEN` on both machines.
- **`no shared token: pass --token, set COOKIEHOLE_TOKEN, ...`**: the token is
  not set in this shell; `export` it as in step 2.
- **`token is shorter than 16 characters; ...`**: use at least 16
  characters; `cookiehole token` makes a good one.
- **`no broker: pass --broker, set COOKIEHOLE_BROKER, or use --direct ...`**:
  `pull` has no way to find the source. Use `--broker` as printed by `serve`.
- **`source refused: refusing to serve cookies with no domain filter`**: give
  `--domain` on at least one side.
- **`quit brave on this machine first`**: quit the browser on B. On Linux,
  `pgrep -a brave` lists leftover processes. `--allow-running` writes anyway,
  but the browser may overwrite the result.
- **`No Cookies DB under ...`**: the profile does not exist on B. Launch the
  browser once, or point at the right profile with `--profile` (e.g.
  `"Profile 1"`) or data directory with `--base`.
- **`response authentication failed ...`**: the reply did not come from a
  source that knows your token; with `--direct`, another process may be holding
  the port on B. Stop it, and use `ExitOnForwardFailure=yes`.
- **Signed in after the restart, signed out later**: the site's server-side
  session ended. Sign in on A and transfer again.
- **Signed out straight after the restart**: check the dry-run list. The
  session cookie may be missing (widen `--domain`), written to a different
  profile, or left as a session cookie by `--keep-session`.
