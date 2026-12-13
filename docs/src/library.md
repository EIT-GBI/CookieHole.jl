```@meta
CurrentModule = CookieHole
```

# Using the library

The `cookiehole` binary is a thin wrapper around two functions, [`serve`](@ref)
and [`pull`](@ref). Calling them from Julia gives you the same transfer inside
your own scripts, for example to refresh a remote browser's login on a
schedule.

## Serve and pull

Install the package as described in [Installation](@ref), then on the source:

```julia
using CookieHole

n = serve(
    "brave";
    token = ENV["COOKIEHOLE_TOKEN"], domain = "tokyo.eit-gbi.science",
    start_broker = true
)
```

and on the consumer, with its browser quit (use the address `serve` logs):

```julia
using CookieHole

n = pull(
    "brave";
    token = ENV["COOKIEHOLE_TOKEN"], domain = "tokyo.eit-gbi.science",
    broker = "192.0.2.7:9778"
)
```

Both use the nsm route (see [Using nsm](@ref)); `nsm` must be on `PATH`,
or its path given as `nsm = "/path/to/nsm"`. To publish to a broker that is
already running, give `serve` the same `broker = "host:port"`. Without
`broker` or `start_broker`, both functions take the direct route: `serve`
listens on `127.0.0.1` for an SSH tunnel, and `pull` connects to `host` and
`port`.

The keyword arguments mirror the command-line options (see
[Command-line reference](@ref)), with these differences:

- `token` must be at least [`MIN_TOKEN_LENGTH`](@ref) characters; make one
  with `CookieHole.generate_token()` ([`generate_token`](@ref)).
  `token = nothing` (the default) disables authentication, which only the
  direct route allows. The library leaves that choice to the caller; only the
  command line insists on a token.
- The library does not read `COOKIEHOLE_BROKER`: pass `broker` yourself.
- `broker` and `start_broker` are exclusive, and `start_broker` listens on
  `broker_port` (default 9778). `timeout` is in seconds (`serve`: 600, `0` or
  `nothing` for no limit; `pull`: 120).
- `domain` accepts a vector of strings as well as a comma-separated string.
- `persist_until` takes a `DateTime`, and `persist`, `backup`, and `once` are
  the positive forms of `--keep-session`, `--no-backup`, and `--keep-serving`.

`pull` returns the number of cookies written (or listed, for `dry_run`) and
throws when the transfer fails or when the browser is running. `serve` returns
the number of cookies the consumer reported writing, an `Int`, after the first
successful transfer (with `once = false`, it keeps serving until `timeout`). It
throws if none completes in time, and logs rather than throws on a refused
consumer.

## Cookies

Cookies travel as the `NamedTuple`s CookieMonster's `read_cookies` returns:

| Field      | Type                    | Meaning                                       |
|:-----------|:------------------------|:----------------------------------------------|
| `host`     | `String`                | Host or domain the cookie belongs to.         |
| `name`     | `String`                | Cookie name.                                  |
| `path`     | `String`                | Path scope.                                   |
| `value`    | `String`                | Decrypted value.                              |
| `expires`  | `DateTime` or `nothing` | Expiry in UTC, or `nothing` for a session.    |
| `secure`   | `Bool`                  | `Secure` attribute.                           |
| `httponly` | `Bool`                  | `HttpOnly` attribute.                         |
| `samesite` | `String`                | `"none"`, `"lax"`, `"strict"`, `"unspecified"` |

## Custom readers and writers

`serve` reads cookies through its `reader` keyword and `pull` writes them
through `writer`; both default to CookieMonster ([`default_reader`](@ref),
[`default_writer`](@ref)). `pull` asks `running(browser; base)` whether the
browser is running ([`default_running`](@ref)), which can be replaced as well.
Supplying your own lets you transform cookies on the way, write them somewhere
other than a browser, or exercise the whole protocol without a browser at all.
This complete example runs both ends in one Julia session over a loopback
socket:

```julia
using CookieHole
using Sockets

# A stand-in cookie jar, in the shape `read_cookies` returns.
jar = [(
    host = "app.example.org", name = "sid", path = "/", value = "abc",
    expires = nothing, secure = true, httponly = true, samesite = "lax"
)]
reader(browser; profile, domain, base) = jar

function writer(browser, cookies; profile, base, allow_running, backup)
    foreach(println, cookies)
    return length(cookies)
end

running(browser; base) = false   # pretend the browser is quit

token  = CookieHole.generate_token()
server = listen(getaddrinfo("127.0.0.1"), 0)   # port 0: any free port
port   = Int(getsockname(server)[2])
task   = @async serve(
    "brave";
    server, token, domain = "example.org", reader, log = devnull
)
pull("brave"; port, token, writer, running, log = devnull)
served = fetch(task)   # 1, the count pull reported
close(server)
```

The writer prints the cookie with an expiry one year out, added by `serve`
because the cookie arrived as a session cookie. `fetch(task)` waits for
`serve`, which returns `1`, the count `pull` reported. Passing an
already-listening `server` to `serve`, as here, is also how to choose the
address and port yourself; `serve` leaves such a server open (unless its
`timeout` fires).

The same works over nsm. This variant starts a broker on the loopback
interface, publishes to it, and pulls through it (it reuses `reader`,
`writer` and `running` from above, and needs `nsm` on `PATH`):

```julia
token = CookieHole.generate_token()
task  = @async serve(
    "brave";
    token, domain = "example.org", reader, log = devnull,
    address = "127.0.0.1", start_broker = true, broker_port = 9778
)
pull(
    "brave";
    token, writer, running, log = devnull, broker = "127.0.0.1:9778"
)
served = fetch(task)   # 1
```

## Building blocks

The steps of a transfer are available individually, should you need to
assemble a different one. All are internal (not exported) and documented in
the [API reference](@ref):

- [`select_cookies`](@ref) applies the source's allowlist and the consumer's
  request, refusing when neither is given.
- [`persist_sessions`](@ref) gives session cookies a fixed expiry.
- [`cookie_to_dict`](@ref) and [`cookies_from_json`](@ref) convert cookies to
  and from the JSON sent on the wire.
- [`send_frame`](@ref) and [`recv_frame`](@ref) implement the framing; see
  [Security and protocol](@ref) for the message sequence.
