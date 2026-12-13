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

serve(
    "brave";
    token = ENV["COOKIEHOLE_TOKEN"], domain = "tokyo.eit-gbi.science"
)
```

and on the consumer, with its browser quit:

```julia
using CookieHole

n = pull(
    "brave";
    token = ENV["COOKIEHOLE_TOKEN"], domain = "tokyo.eit-gbi.science"
)
```

The keyword arguments mirror the command-line options (see
[Command-line reference](@ref)), with three differences:

- `token = nothing` (the default) disables authentication. The library leaves
  that choice to the caller; only the command line insists on a token.
- `domain` accepts a vector of strings as well as a comma-separated string.
- `persist_until` takes a `DateTime`, and `persist`, `backup`, and `once` are
  the positive forms of `--keep-session`, `--no-backup`, and `--keep-serving`.

`pull` returns the number of cookies written and throws when the transfer
fails. `serve` returns when its consumer has been handled (or, with
`once = false`, never), logging rather than throwing on a refused consumer.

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
[`default_writer`](@ref)). Supplying your own lets you transform cookies on
the way, write them somewhere other than a browser, or exercise the whole
protocol without a browser at all. This complete example runs both ends in one
Julia session over a loopback socket:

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

server = listen(getaddrinfo("127.0.0.1"), 0)   # port 0: any free port
port   = Int(getsockname(server)[2])
task   = @async serve(
    "brave";
    server, token = "t", domain = "example.org", reader, log = devnull
)
pull("brave"; port, token = "t", writer)
wait(task)
close(server)
```

The writer prints the cookie with an expiry one year out, added by `serve`
because the cookie arrived as a session cookie.

Passing an already-listening `server` to `serve`, as here, is also how to
choose the address and port yourself; `serve` leaves such a server open.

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
