"""
    CookieHoleApp

The `cookiehole` command-line interface: a thin Comonicon wrapper that maps the
`serve` and `pull` subcommands onto [`CookieHole.serve`](@ref) and
[`CookieHole.pull`](@ref). PackageCompiler builds it into a standalone binary
(see `deps/build.jl`).
"""
module CookieHoleApp

using CookieHole
using Comonicon
using Dates

#______________________________________________________________________________
# Shared option handling.
#

"""
    resolve_token(token, insecure) -> Union{String, Nothing}

Resolve the shared secret: the `--token` option, else the `COOKIEHOLE_TOKEN`
environment variable. An empty result is refused unless `insecure` is set, in
which case `nothing` (no authentication) is returned; so a transfer is
authenticated by default.
"""
function resolve_token(token::String, insecure::Bool)
    t = isempty(token) ? get(ENV, "COOKIEHOLE_TOKEN", "") : token
    isempty(t) || return t
    insecure || error(
        "no shared token: pass --token, set COOKIEHOLE_TOKEN, or pass " *
        "--insecure to disable authentication (only safe on a trusted, " *
        "same-user loopback)."
    )
    return nothing
end

"""
    parse_until(s) -> Union{DateTime, Nothing}

Parse the `--persist-until` value, an ISO 8601 timestamp with or without a
trailing `Z`; an empty string means "use the default" and gives `nothing`.
"""
function parse_until(s::String)
    isempty(s) && return nothing
    dt = tryparse(DateTime, endswith(s, "Z") ? s[1:end-1] : s)
    dt === nothing && error(
        "could not parse --persist-until \"$s\"; use e.g. 2030-01-01T00:00:00"
    )
    return dt
end

"""
    nothing_if_empty(s) -> Union{String, Nothing}

Map an unset string option (`""`) to `nothing`, the library's "use the default".
"""
nothing_if_empty(s::String) = isempty(s) ? nothing : s

#______________________________________________________________________________
# `cookiehole serve`: run on the source machine (A).
#

"""
Serve a browser's cookies to a consumer over an SSH tunnel (run on the SOURCE
machine). Reads and decrypts the requested domains' cookies with CookieMonster,
authenticates the connecting consumer with a shared token, and sends them. By
default session cookies are given a future expiry so they survive the consumer
browser's restart.

Set up the tunnel yourself, e.g. from the consumer (B):

    ssh -N -o ExitOnForwardFailure=yes -L 9777:127.0.0.1:9777 you@source-host

then run `cookiehole serve` here and `cookiehole pull` there. Be logged in to
the site in this machine's browser first.

# Arguments

- `browser`: which browser to read: chrome, chromium, or brave (default brave).

# Options

- `-a, --address <ip>`: address to listen on (default 127.0.0.1).
- `--port <n>`: port to listen on (default 9777).
- `-d, --domain <list>`: comma-separated allowlist of host substrings to serve
  (e.g. `tokyo.eit-gbi.science,eit.okta.com`). Required unless the consumer
  names its own; the whole cookie jar is never served.
- `-t, --token <s>`: shared secret (or set COOKIEHOLE_TOKEN).
- `-p, --profile <name>`: browser profile to read (default Default).
- `--base <dir>`: override the browser's data directory.
- `--persist-until <ts>`: ISO 8601 UTC expiry given to session cookies when the
  consumer requests persistence (default: one year from now).

# Flags

- `--insecure`: allow running without a token (unsafe; loopback/testing only).
- `--keep-serving`: keep serving consumers instead of exiting after the first.
"""
@cast function serve(
            browser::String = "brave";
            address::String = "127.0.0.1", port::Int = CookieHole.DEFAULT_PORT,
            domain::String = "", token::String = "",
            profile::String = "Default", base::String = "",
            persist_until::String = "",
            insecure::Bool = false, keep_serving::Bool = false
        )
    tok = resolve_token(token, insecure)
    CookieHole.serve(
        browser;
        address, port, token = tok, domain, profile,
        base = nothing_if_empty(base),
        persist_until = parse_until(persist_until), once = !keep_serving
    )
    return 0
end

#______________________________________________________________________________
# `cookiehole pull`: run on the consumer machine (B).
#

"""
Pull cookies from the source over an SSH tunnel and write them into a browser
(run on the CONSUMER machine). Connects to the tunnel endpoint, authenticates
with the shared token, receives the cookies, and writes them with CookieMonster.

Quit this machine's browser before pulling, then restart it afterwards:
Chromium would otherwise overwrite the direct database write from its in-memory
store (`cookiehole pull` refuses when the browser looks like it is running;
override with --allow-running).

# Arguments

- `browser`: which browser to write: chrome, chromium, or brave (default brave).

# Options

- `--host <h>`: tunnel endpoint host (default 127.0.0.1).
- `--port <n>`: tunnel endpoint port (default 9777).
- `-d, --domain <list>`: comma-separated host substrings to request (e.g.
  `tokyo.eit-gbi.science,eit.okta.com`).
- `-t, --token <s>`: shared secret (or set COOKIEHOLE_TOKEN).
- `-p, --profile <name>`: browser profile to write (default Default).
- `--base <dir>`: override the browser's data directory.

# Flags

- `--keep-session`: do not ask the source to persist session cookies (they stay
  session cookies and the browser drops them on restart).
- `--allow-running`: write even if the browser appears to be running (unsafe).
- `--no-backup`: do not back up the database before writing.
- `--dry-run`: receive and list the cookies, but do not write them.
- `--insecure`: allow running without a token (unsafe; loopback/testing only).
"""
@cast function pull(
            browser::String = "brave";
            host::String = "127.0.0.1", port::Int = CookieHole.DEFAULT_PORT,
            domain::String = "", token::String = "",
            profile::String = "Default", base::String = "",
            keep_session::Bool = false, allow_running::Bool = false,
            no_backup::Bool = false, dry_run::Bool = false,
            insecure::Bool = false
        )
    tok = resolve_token(token, insecure)
    CookieHole.pull(
        browser;
        host, port, token = tok, domain, profile,
        base = nothing_if_empty(base), persist = !keep_session,
        allow_running, backup = !no_backup, dry_run
    )
    return 0
end

"""
Transfer a site's live browser cookies between machines over an SSH tunnel you
set up (`serve` on the source, `pull` on the consumer), re-encrypting them for
the destination browser's keyring. Built on CookieMonster, so a macOS source
and a Linux consumer interoperate.
"""
Comonicon.@main

end # module CookieHoleApp
