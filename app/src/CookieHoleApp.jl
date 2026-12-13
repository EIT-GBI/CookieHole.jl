"""
    CookieHoleApp

The `cookiehole` command-line interface: a thin Comonicon wrapper that maps the
`serve` and `pull` subcommands onto [`CookieHole.serve`](@ref) and
[`CookieHole.pull`](@ref), and `token` onto [`CookieHole.generate_token`](@ref).
PackageCompiler builds it into a standalone binary (see `deps/build.jl`).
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
    resolve_broker(broker, direct) -> Union{String, Nothing}

Choose the route: `--direct` means the SSH route and gives `nothing` (and is an
error together with `--broker`). Otherwise the nsm broker is the `--broker`
option, else the `COOKIEHOLE_BROKER` environment variable, else `nothing`: the
caller then starts its own broker (`serve`) or refuses (`pull`).
"""
function resolve_broker(broker::String, direct::Bool)
    if direct
        isempty(broker) || error("--direct and --broker are mutually exclusive")
        return nothing
    end
    b = isempty(broker) ? get(ENV, "COOKIEHOLE_BROKER", "") : broker
    return isempty(b) ? nothing : b
end

"""
    readable(f) -> Any

Call `f()`, turning an `ArgumentError` (such as a too-short token) into a plain
error carrying just its message, so the user sees the advice and not the type.
"""
function readable(f)
    try
        return f()
    catch err
        err isa ArgumentError && error(err.msg)
        rethrow()
    end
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
Serve a browser's cookies to a consumer (run on the SOURCE machine). Reads and
decrypts the requested domains' cookies with CookieMonster, authenticates the
connecting consumer with a shared token, and sends them encrypted. By default
session cookies are given a future expiry so they survive the consumer
browser's restart. Be logged in to the site in this machine's browser first.

Make a token with `cookiehole token` and give the same one to both sides.

The consumer finds this machine through an nsm broker (the `nsm` binary must be
installed). With no `--broker` and no `COOKIEHOLE_BROKER`, `serve` starts a
broker itself and prints the `cookiehole pull` line to run on the consumer.
With `--broker host:port` (or `COOKIEHOLE_BROKER`) it publishes to a broker that
is already running. With `--direct` it skips nsm and listens on loopback only,
for an SSH tunnel you set up yourself, e.g. from the consumer (B):

    ssh -N -o ExitOnForwardFailure=yes -L 9777:127.0.0.1:9777 you@source-host

# Arguments

- `browser`: which browser to read: chrome, chromium, or brave (default brave).

# Options

- `--broker <host:port>`: publish to this running nsm broker (or set
  `COOKIEHOLE_BROKER`); fails at once if none answers there.
- `--broker-port <n>`: port of the broker `serve` starts itself (default 9778).
- `-a, --address <ip>`: address to listen on (default: the address that reaches
  the broker, or the host's only non-loopback IPv4 address when `serve` starts
  its own broker; 127.0.0.1 with `--direct`).
- `--port <n>`: port to listen on (default 9777).
- `-d, --domain <list>`: comma-separated allowlist of host substrings to serve
  (e.g. `tokyo.eit-gbi.science,eit.okta.com`). Required unless the consumer
  names its own; the whole cookie jar is never served.
- `-t, --token <s>`: shared secret, at least 16 characters (or set
  `COOKIEHOLE_TOKEN`).
- `-p, --profile <name>`: browser profile to read (default Default).
- `--base <dir>`: override the browser's data directory.
- `--persist-until <ts>`: ISO 8601 UTC expiry given to session cookies when the
  consumer requests persistence (default: one year from now).
- `--timeout <s>`: give up if no consumer completes a transfer in this many
  seconds (default 600; 0 waits forever).

# Flags

- `--direct`: use the SSH route (no nsm): listen on loopback and wait for a
  tunnel.
- `--insecure`: allow running without a token (unsafe; `--direct` on a trusted
  loopback only).
- `--keep-serving`: keep serving consumers instead of exiting after the first.
"""
@cast function serve(
            browser::String = "brave";
            broker::String = "",
            broker_port::Int = CookieHole.DEFAULT_BROKER_PORT,
            address::String = "", port::Int = CookieHole.DEFAULT_PORT,
            domain::String = "", token::String = "",
            profile::String = "Default", base::String = "",
            persist_until::String = "", timeout::Int = 600,
            direct::Bool = false, insecure::Bool = false,
            keep_serving::Bool = false
        )
    tok = resolve_token(token, insecure)
    via = resolve_broker(broker, direct)
    readable() do
        CookieHole.serve(
            browser;
            address = nothing_if_empty(address), port, token = tok, domain,
            profile, base = nothing_if_empty(base),
            persist_until = parse_until(persist_until), once = !keep_serving,
            timeout, broker = via, start_broker = !direct && via === nothing,
            broker_port
        )
    end
    return 0
end

#______________________________________________________________________________
# `cookiehole pull`: run on the consumer machine (B).
#

"""
Pull cookies from the source and write them into a browser (run on the CONSUMER
machine). Authenticates with the shared token, receives the cookies, and writes
them with CookieMonster.

Give the same token as `cookiehole serve` (`cookiehole token` makes one). The
source is found through the nsm broker named by `--broker host:port` or
`COOKIEHOLE_BROKER`; `serve` prints the exact `--broker` to use when it starts
the broker itself. If the source is not up yet, `pull` keeps asking until
`--timeout`. With `--direct` it skips nsm and connects to `--host`/`--port`, the
end of an SSH tunnel to the source.

Quit this machine's browser before pulling, then restart it afterwards:
Chromium would otherwise overwrite the direct database write from its in-memory
store (`cookiehole pull` refuses when the browser looks like it is running;
override with `--allow-running`).

# Arguments

- `browser`: which browser to write: chrome, chromium, or brave (default brave).

# Options

- `--broker <host:port>`: the nsm broker to find the source through (or set
  `COOKIEHOLE_BROKER`); fails at once if none answers there.
- `--host <h>`: tunnel endpoint host with `--direct` (default 127.0.0.1).
- `--port <n>`: tunnel endpoint port with `--direct` (default 9777).
- `-d, --domain <list>`: comma-separated host substrings to request (e.g.
  `tokyo.eit-gbi.science,eit.okta.com`).
- `-t, --token <s>`: shared secret, at least 16 characters (or set
  `COOKIEHOLE_TOKEN`).
- `-p, --profile <name>`: browser profile to write (default Default).
- `--base <dir>`: override the browser's data directory.
- `--timeout <s>`: how long to wait for the source to be published and
  reachable (default 120; not used with `--direct`).

# Flags

- `--direct`: use the SSH route (no nsm): connect to `--host`/`--port`.
- `--keep-session`: do not ask the source to persist session cookies (they stay
  session cookies and the browser drops them on restart).
- `--allow-running`: write even if the browser appears to be running (unsafe).
- `--no-backup`: do not back up the database before writing.
- `--dry-run`: receive and list the cookies, but do not write them.
- `--insecure`: allow running without a token (unsafe; `--direct` on a trusted
  loopback only).
"""
@cast function pull(
            browser::String = "brave";
            broker::String = "", host::String = "127.0.0.1",
            port::Int = CookieHole.DEFAULT_PORT,
            domain::String = "", token::String = "",
            profile::String = "Default", base::String = "",
            timeout::Int = 120,
            direct::Bool = false, keep_session::Bool = false,
            allow_running::Bool = false, no_backup::Bool = false,
            dry_run::Bool = false, insecure::Bool = false
        )
    tok = resolve_token(token, insecure)
    via = resolve_broker(broker, direct)
    if !direct && via === nothing
        error(
            "no broker: pass --broker, set COOKIEHOLE_BROKER, or use ",
            "--direct for an SSH tunnel"
        )
    end
    readable() do
        CookieHole.pull(
            browser;
            host, port, token = tok, domain, profile,
            base = nothing_if_empty(base), persist = !keep_session,
            allow_running, backup = !no_backup, dry_run, broker = via,
            timeout
        )
    end
    return 0
end

#______________________________________________________________________________
# `cookiehole token`: make a shared secret.
#

"""
Print a fresh shared token: 64 random hex characters. Give the same value to
`cookiehole serve` and `cookiehole pull` (with `--token` or `COOKIEHOLE_TOKEN`),
passing it over a channel you trust.
"""
@cast function token()
    println(CookieHole.generate_token())
    return 0
end

"""
Transfer a site's live browser cookies between machines (`serve` on the source,
`pull` on the consumer), re-encrypting them for the destination browser's
keyring. The two sides find each other through an nsm broker, or over an SSH
tunnel you set up with `--direct`. Built on CookieMonster, so a macOS source
and a Linux consumer interoperate.
"""
Comonicon.@main

end # module CookieHoleApp
