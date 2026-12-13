# Using nsm

By default, CookieHole's two ends find each other through
[nsm](https://github.com/JBlaschke/nsm_rs), a small broker that pairs a
service published by one party with a client that asks for it by a shared key.
`cookiehole serve` publishes its address and port to the broker, and
`cookiehole pull` asks the broker where to connect. The broker only passes on
that `host:port`: the cookies never go through it. They travel over a direct,
encrypted connection from B to A, which needs no SSH tunnel. (For the tunnel
route, see [Over an SSH tunnel](@ref).) The key is derived from the token with
a one-way function, so the broker never learns the token itself. See
[Security and protocol](@ref) for the threat model.

## Installing nsm

CookieHole runs the `nsm` binary, so it must be on `PATH` on both machines.
The repository's installer script fetches a release build:

```bash
scripts/install-nsm.sh
```

It installs the `dev` build into `~/.local/bin`, and never changes `PATH` or
any shell startup file: if the directory is not on your `PATH`, add it
yourself. Options:

| Option          | Default        | Meaning                                       |
|:----------------|:---------------|:----------------------------------------------|
| `--version <v>` | `dev`          | Release to install, e.g. `0.1.1`.             |
| `--dir <d>`     | `~/.local/bin` | Install directory.                            |
| `--libc <l>`    | `musl`         | Linux only: `musl`, `gnu`, or `glibc2.17`.    |

Check with `nsm --help`. Builds are published on the
[nsm_rs releases page](https://github.com/JBlaschke/nsm_rs/releases).

## With a long-running broker

If your network already runs an nsm broker, point both machines at it. This
is best done once, in a shell setup script (for example `~/.profile`) on A and
B:

```bash
export COOKIEHOLE_BROKER=broker.example.org:12000
export COOKIEHOLE_TOKEN=...   # the output of `cookiehole token`
```

Then a transfer is just:

```bash
cookiehole serve brave --domain tokyo.eit-gbi.science   # on A
cookiehole pull  brave --domain tokyo.eit-gbi.science   # on B
```

`--broker host:port` on either command overrides the variable. Both commands
check the broker first and fail at once if nothing answers there.

## Letting `serve` start a broker

Without `--broker` and without `COOKIEHOLE_BROKER`, `serve` starts a broker
of its own on port 9778 (change it with `--broker-port`) and stops it when it
exits. It prints the command to run on B:

```
cookiehole: started an nsm broker on 192.0.2.7:9778; on the consumer run:
    cookiehole pull brave --broker 192.0.2.7:9778
cookiehole: serving brave cookies on 192.0.2.7:9777
cookiehole: published 192.0.2.7:9777 on nsm broker 192.0.2.7:9778; waiting for the consumer
```

Run that `pull` line on B. The token is not printed: it must be set on both
sides as usual.

## Which address is used

nsm refuses to guess when a host has several addresses, so CookieHole always
tells it explicitly:

- With a broker (`--broker` or `COOKIEHOLE_BROKER`), `serve` listens on, and
  advertises, the local address that reaches the broker.
- With a broker `serve` starts itself, it uses the host's only non-loopback
  IPv4 address. If there are none or several, it stops and asks for
  `--address`.
- `-a, --address <ip>` overrides both. Use it for a particular interface, such
  as a VPN.

`pull` uses the local address that reaches the broker.

## Network and firewall needs

- **B must reach A** on the service port (9777, or `--port`), and on 9778 as
  well when `serve` started the broker.
- **The broker must reach A and B.** It sends heartbeats to both parties, on
  ephemeral ports it picks, and drops a party it cannot reach.
- A and B must both reach the broker.

Connections can be opened in either direction on the network this was written
for. If yours filters inbound connections, open these ports, or use the
[SSH route](@ref "Over an SSH tunnel").

## Timeouts and start order

Either side may start first.

- `pull` keeps asking the broker until `--timeout` (default 120 s) for a
  source to appear.
- `serve` waits for a successful transfer for up to `--timeout` (default 600 s;
  `0` waits forever), and then exits with an error. After the first transfer
  it exits, unless given `--keep-serving`.
- A failed or stray connection does not end `serve`. A `--dry-run` pull does
  not count as the transfer either, so `serve` keeps waiting for the real one.

A party that vanishes stays registered at the broker for about 25 seconds, so
a quick restart of `serve` may briefly hand `pull` the old address. `pull`
retries until its `--timeout`.

## Troubleshooting

- **`cannot run nsm ("nsm"): ...`**: the `nsm` binary is not on `PATH`. Install
  it as above, and check `PATH`.
- **`no nsm broker answering at <host:port> (...)`**: nothing speaks nsm there.
  Check the address in `--broker` or `COOKIEHOLE_BROKER`, that the broker is
  running, and the firewall.
- **`no source published under this token at <broker> within <n> s`**: usually
  the tokens differ on A and B (the key derives from the token), or `serve` is
  not running, or it uses a different broker. Compare `COOKIEHOLE_TOKEN` and
  the broker on both sides.
- **`could not reach the source published at <broker> within <n> s`**: the
  broker gave an address, but B could not connect to it. Check that A's
  address is reachable from B, that the port is open, and pick the right
  interface with `serve --address`.
- **`cannot choose a local address automatically (candidates: ...); pass
  --address`**: A has none or several non-loopback IPv4 addresses. Give one
  with `--address`.
- **`quit <browser> on this machine first (or pass --allow-running)`**: the
  browser on B is running. Quit it, `pull`, then restart it.
- **`the nsm route needs a token`**: set `COOKIEHOLE_TOKEN`. The nsm route
  always needs one.
- **`no consumer completed a transfer within <n> s`** (from `serve`): no `pull`
  succeeded in time. Start it, or raise `--timeout`.

For errors from the transfer itself, see the troubleshooting list in
[Transferring a login](@ref).
