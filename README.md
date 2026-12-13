# CookieHole

[![CI](https://github.com/EIT-GBI/CookieHole.jl/actions/workflows/CI.yml/badge.svg?branch=main)](https://github.com/EIT-GBI/CookieHole.jl/actions/workflows/CI.yml?query=branch%3Amain)
[![Docs](https://img.shields.io/badge/docs-dev-blue.svg)](https://eit-gbi.github.io/CookieHole.jl/dev/)

CookieHole copies a website's **live browser cookies from one machine to
another** over an encrypted connection. Sign in once in the browser on your
laptop (the *source*, A), and the browser on a remote machine (the *consumer*,
B) is signed in too.

It is built on [CookieMonster](https://github.com/JBlaschke/CookieMonster.jl):
A decrypts the cookies and B re-encrypts them for its own keyring, so a macOS
source and a Linux consumer work together. Chrome, Chromium, and Brave are
supported.

> [!WARNING]
> Cookies are credentials. Only move your own cookies, between your own
> machines, over a connection you control.

**[Read the documentation](https://eit-gbi.github.io/CookieHole.jl/dev/)** for a
step-by-step guide, the command reference, the Julia API, and the security
model.

## Install

Download the tarball for your platform (`macos-aarch64`, `macos-x86_64`,
`linux-aarch64`, `linux-x86_64`) from the
[Releases](https://github.com/EIT-GBI/CookieHole.jl/releases) page. It needs no
Julia.

```bash
tar -xzf cookiehole-<os>-<arch>.tar.gz
xattr -dr com.apple.quarantine cookiehole   # macOS only
./cookiehole/bin/cookiehole --help
```

The two machines find each other through
[nsm](https://github.com/JBlaschke/nsm_rs), so put the `nsm` binary on `PATH`
on both. The installer script fetches it into `~/.local/bin` (options:
`--version`, `--dir`, `--libc`) and never changes `PATH`:

```bash
scripts/install-nsm.sh
```

## Quick start

1. Make a token, and on **both** machines set it (and the broker, if your
   network runs one):

   ```bash
   cookiehole token                      # prints 64 hex characters
   read -rs COOKIEHOLE_TOKEN             # paste it; it is not echoed
   export COOKIEHOLE_TOKEN
   export COOKIEHOLE_BROKER=host:12000   # optional
   ```

2. On **A**, signed in to the site, serve its cookies:

   ```bash
   cookiehole serve brave --domain tokyo.eit-gbi.science
   ```

   Without a broker, `serve` starts one on port 9778 and prints the
   `cookiehole pull ... --broker A:9778` line to run on B.

3. On **B**, quit the browser, pull, then restart the browser:

   ```bash
   cookiehole pull brave --domain tokyo.eit-gbi.science
   ```

Either side may start first. Session cookies get a one-year expiry by default,
so the login survives the restart on B. `pull --dry-run` lists the cookies
without writing them.

No broker? Open an SSH tunnel (`ssh -N -L 9777:127.0.0.1:9777 you@machine-a`
on B) and give `--direct` to both `serve` and `pull`.

## Security in brief

B must prove it knows the token before any cookie is read, and the payload is
encrypted and authenticated with keys derived from it. The broker never sees
the cookies. CookieHole refuses to serve without a domain filter and without a
token of at least 16 characters. See the
[security page](https://eit-gbi.github.io/CookieHole.jl/dev/security/).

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
