```@meta
CurrentModule = CookieHole
```

# CookieHole.jl

CookieHole moves a website's **live browser cookies from one machine to
another**, over an encrypted connection. A login you complete in the browser
on your laptop (machine **A**, the *source*) becomes a login in the browser on a
remote machine (machine **B**, the *consumer*), without signing in there.

It is built on [CookieMonster](https://github.com/JBlaschke/CookieMonster.jl).
The source reads and decrypts the cookies with CookieMonster, the consumer
writes and re-encrypts them with CookieMonster, and CookieHole is the thin,
authenticated pipe in between. Because each side encrypts for its *own*
browser's keyring, a **macOS source and a Linux consumer interoperate**, which a
plain copy of the cookie database cannot do.

!!! warning "Cookies are credentials"
    A transferred session cookie lets whoever holds it act as you on that site.
    Only move your own cookies, between machines you control, over a
    connection you control. Read [Security and protocol](@ref) before using
    CookieHole on a shared machine.

## When it helps

The typical case is a web application behind single sign-on (OIDC or SAML,
e.g. through Okta) that you need to use from a remote machine where signing in
is awkward: a headless box reached over VNC, a machine without your MFA device,
or a browser driven by automation. Sign in on your laptop, transfer the
cookies, and the remote browser is signed in too.

## How it works

```
   machine A (source)                     machine B (consumer)
  +--------------------+                 +--------------------+
  | browser, signed in |                 | browser, quit      |
  |        |           |                 |        ^           |
  |        | read      |   encrypted     |        | write     |
  | cookiehole serve   |================>| cookiehole pull    |
  +---------+----------+                 +----------+---------+
            | publish                               | ask
            +--------------> nsm broker <-----------+
```

1. Both sides share a token, made with `cookiehole token`.
2. `cookiehole serve` on A publishes its address to an
   [nsm](https://github.com/JBlaschke/nsm_rs) broker under a key derived from
   the token. It starts a broker itself unless you give it one, with
   `--broker` or `COOKIEHOLE_BROKER`.
3. `cookiehole pull` on B asks the broker where the source is, and connects
   to it directly. The broker only passes on an address; the cookies never go
   through it.
4. A reads nothing until B proves it knows the token. A then reads the
   cookies for the domains you named, decrypts them with CookieMonster, and by
   default gives every *session* cookie a future expiry so it survives the
   restart on B. The payload is encrypted (AES-256) and authenticated with
   keys derived from the token and fresh nonces, and B confirms the result.
5. B writes the cookies into its browser, encrypted for B's keyring.

This is the *nsm route*, the default; see [Using nsm](@ref). Where A and B
cannot reach each other, `--direct` on both commands uses an SSH tunnel you set
up instead (see [Over an SSH tunnel](@ref)). Both routes use the same
protocol; see [Security and protocol](@ref).

You remain responsible for being signed in on A, and for quitting the browser
on B before the pull (and restarting it after).

## Supported browsers and platforms

CookieHole supports what CookieMonster supports: **Google Chrome, Chromium, and
Brave** on **macOS and Linux**, on both aarch64 and x86_64. Source and consumer
may be any combination, and need not even be the same browser: you can serve
from Brave and pull into Chrome.

## Installation

CookieHole's default route also needs the `nsm` binary on `PATH` on both
machines (see [Installing nsm](@ref)); the SSH route does not.

### Prebuilt binary

Download the `cookiehole` tarball for your platform from the
[Releases](https://github.com/EIT-GBI/CookieHole.jl/releases) page. Four builds
are published: `macos-aarch64`, `macos-x86_64`, `linux-aarch64`, and
`linux-x86_64`. They are self-contained; Julia is not needed.

```bash
tar -xzf cookiehole-macos-aarch64.tar.gz
xattr -dr com.apple.quarantine cookiehole   # macOS only: clear the quarantine
./cookiehole/bin/cookiehole --help
```

Put `cookiehole/bin` on your `PATH`, or call the binary by its path. Install
the same release on both machines.

### Julia package

CookieHole and CookieMonster are not registered. Add CookieMonster first, then
CookieHole (Julia 1.11 or later):

```julia
using Pkg
Pkg.add(url = "https://github.com/JBlaschke/CookieMonster.jl", rev = "v0.2.0")
Pkg.add(url = "https://github.com/EIT-GBI/CookieHole.jl")
```

See [Using the library](@ref) for calling [`serve`](@ref) and [`pull`](@ref)
from Julia.

### Building the binary from source

```bash
julia --project=app -e 'using Pkg; Pkg.instantiate()'
julia --project=app app/deps/build.jl app   # -> app/build/cookiehole
```

## Where next

- [Transferring a login](@ref): a step-by-step walk-through, with advice on
  choosing domains and a troubleshooting list.
- [Using nsm](@ref): installing nsm, brokers, addresses, firewall needs.
- [Command-line reference](@ref): every option of `cookiehole serve`,
  `cookiehole pull` and `cookiehole token`.
- [Using the library](@ref): the same transfer from Julia code.
- [Security and protocol](@ref): the threat model and the wire format.
- [API reference](@ref): docstrings for every function.
