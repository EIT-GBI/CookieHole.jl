# CookieHole

[![CI](https://github.com/EIT-GBI/cookie-hole/actions/workflows/CI.yml/badge.svg?branch=main)](https://github.com/EIT-GBI/cookie-hole/actions/workflows/CI.yml?query=branch%3Amain)
[![Docs](https://img.shields.io/badge/docs-dev-blue.svg)](https://eit-gbi.github.io/cookie-hole/dev/)

CookieHole copies a website's **live browser cookies from one machine to
another** over an SSH tunnel you set up. Sign in once in the browser on your
laptop (the *source*, A), and the browser on a remote machine (the *consumer*,
B) is signed in too.

It is built on [CookieMonster](https://github.com/JBlaschke/CookieMonster.jl):
A decrypts the cookies and B re-encrypts them for its own keyring, so a macOS
source and a Linux consumer work together. Chrome, Chromium, and Brave are
supported.

> [!WARNING]
> Cookies are credentials. Only move your own cookies, between your own
> machines, over a connection you control.

**[Read the documentation](https://eit-gbi.github.io/cookie-hole/dev/)** for a
step-by-step guide, the command reference, the Julia API, and the security
model.

## Install

Download the tarball for your platform (`macos-aarch64`, `macos-x86_64`,
`linux-aarch64`, `linux-x86_64`) from the
[Releases](https://github.com/EIT-GBI/cookie-hole/releases) page. It needs no
Julia.

```bash
tar -xzf cookiehole-<os>-<arch>.tar.gz
xattr -dr com.apple.quarantine cookiehole   # macOS only
./cookiehole/bin/cookiehole --help
```

## Quick start

You do three things yourself: open the tunnel, sign in on A, and quit (then
restart) the browser on B.

1. On **both** machines, enter the same secret (e.g. from
   `openssl rand -hex 32`):

   ```bash
   read -rs COOKIEHOLE_TOKEN   # paste the token; it is not echoed
   export COOKIEHOLE_TOKEN
   ```

2. On **B**, open the tunnel and leave it running:

   ```bash
   ssh -N -o ExitOnForwardFailure=yes -L 9777:127.0.0.1:9777 you@machine-a
   ```

3. On **A**, signed in to the site, serve its cookies:

   ```bash
   cookiehole serve brave --domain tokyo.eit-gbi.science
   ```

4. On **B**, quit the browser, pull, then restart the browser:

   ```bash
   cookiehole pull brave --domain tokyo.eit-gbi.science
   ```

Session cookies get a one-year expiry by default, so the login survives the
restart on B. `pull --dry-run` lists the cookies without writing them.

## Security in brief

The consumer must prove it knows the token (HMAC-SHA256 challenge/response)
before any cookie is read, and the payload is MAC'd against tampering. SSH
provides the encryption: CookieHole listens on `127.0.0.1` and refuses to serve
without a domain filter. See the
[security page](https://eit-gbi.github.io/cookie-hole/dev/security/).

## Developing

`src/` holds the library and `app/` the Comonicon/PackageCompiler CLI.

```bash
julia --project=. -e 'using Pkg; Pkg.test()'        # library tests
julia --project=app -e 'using Pkg; Pkg.instantiate()'
julia --project=app app/test/runtests.jl            # CLI tests
julia --project=app app/deps/build.jl app           # app/build/cookiehole
julia --project=docs -e 'using Pkg; Pkg.instantiate()'
julia --project=docs docs/make.jl                   # docs/build
```

## License

MIT; see [LICENSE](LICENSE).
