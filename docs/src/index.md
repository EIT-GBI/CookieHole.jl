```@meta
CurrentModule = CookieHole
```

# CookieHole.jl

CookieHole moves a website's **live browser cookies from one machine to
another** over an SSH tunnel you set up. A login you complete in the browser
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
  |        | read      |   SSH tunnel    |        | write     |
  | cookiehole serve   |================>| cookiehole pull    |
  +--------------------+                 +--------------------+
```

1. You open an SSH tunnel between A and B. CookieHole does not do this for
   you: you stay in control of the connection.
2. `cookiehole serve` on A waits for a consumer. When one connects and proves
   it knows the shared token, A reads the cookies for the domains you named,
   decrypts them, and by default gives every *session* cookie a future expiry
   so it survives the restart on B.
3. `cookiehole pull` on B receives the cookies, checks they came from A, and
   writes them into B's browser, encrypted for B's keyring.

You remain responsible for three steps: opening the tunnel, being signed in on
A, and quitting the browser on B before the pull (and restarting it after).

## Supported browsers and platforms

CookieHole supports what CookieMonster supports: **Google Chrome, Chromium, and
Brave** on **macOS and Linux**, on both aarch64 and x86_64. Source and consumer
may be any combination, and need not even be the same browser: you can serve
from Brave and pull into Chrome.

## Installation

### Prebuilt binary

Download the `cookiehole` tarball for your platform from the
[Releases](https://github.com/EIT-GBI/cookie-hole/releases) page. Four builds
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
Pkg.add(url = "https://github.com/EIT-GBI/cookie-hole")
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
- [Command-line reference](@ref): every option of `cookiehole serve` and
  `cookiehole pull`.
- [Using the library](@ref): the same transfer from Julia code.
- [Security and protocol](@ref): the threat model and the wire format.
- [API reference](@ref): docstrings for every function.
