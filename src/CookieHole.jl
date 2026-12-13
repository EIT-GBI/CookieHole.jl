"""
    CookieHole

Transfer a site's live browser cookies from one machine to another over a
user-provided SSH tunnel, re-encrypting them for the destination browser.

CookieHole is a thin, authenticated transport built on
[CookieMonster](https://github.com/JBlaschke/CookieMonster.jl): the **source**
machine (A) reads and decrypts the cookies with CookieMonster, the **consumer**
machine (B) writes and re-encrypts them with CookieMonster, and this package
moves them across — surviving a macOS↔Linux move, because each side encrypts
for its own browser's keyring.

Two roles, one TCP connection the user tunnels with `ssh`:

- [`serve`](@ref) runs on the source (A). It reads the requested domains'
  cookies, optionally rewrites session cookies (`expires === nothing`) to a
  future expiry so they persist across a browser restart, authenticates the
  consumer, and sends the cookies.
- [`pull`](@ref) runs on the consumer (B). It connects (through the tunnel),
  authenticates, receives the cookies, and writes them into the browser.

The user is responsible for three things CookieHole deliberately does not do:
set up the SSH tunnel, be logged in on A, and quit/restart the browser on B.

## Security

The payload is live session material. The connection is expected to ride inside
an SSH tunnel (so it is already encrypted and endpoint-authenticated), but
CookieHole still requires a shared `token`: the consumer proves knowledge of it
via an HMAC-SHA256 challenge/response before any cookie is read, and the source
MACs the cookie payload so the consumer can detect tampering or an impostor on
the local forwarded port. Pick a domain filter — CookieHole refuses to serve
every cookie.
"""
module CookieHole

using CookieMonster
using Nettle
using Sockets
using Random
using Dates

export serve, pull

const PROTO = 1
const MAX_FRAME = 64 * 1024 * 1024   # 64 MiB: generous for cookies, caps abuse
const DEFAULT_PORT = 9777

#______________________________________________________________________________
# Minimal JSON codec.
#
# Like CookieMonster's CLI, CookieHole hand-rolls a small JSON encoder/decoder
# rather than take a dependency: it keeps the compiled app lean, and the decoder
# must correctly reverse every string escape because cookie values — now
# arriving over a socket — are arbitrary bytes. The parser is a complete
# recursive-descent implementation for the JSON subset exchanged here (arrays
# and flat objects of string/number/bool/null).

"""
    json_escape(io, s)

Write `s` to `io` with the characters illegal inside a JSON string literal
escaped: `"`, `\\`, and every control character `U+0000`–`U+001F`.
"""
function json_escape(io::IO, s::AbstractString)
    for c in s
        if     c == '"';  print(io, "\\\"")
        elseif c == '\\'; print(io, "\\\\")
        elseif c == '\b'; print(io, "\\b")
        elseif c == '\t'; print(io, "\\t")
        elseif c == '\n'; print(io, "\\n")
        elseif c == '\f'; print(io, "\\f")
        elseif c == '\r'; print(io, "\\r")
        elseif c < '\x20'; print(io, "\\u", lpad(string(codepoint(c), base = 16), 4, '0'))
        else   print(io, c)
        end
    end
end

# Encode a Julia value as JSON. Bool is matched before Integer, and Integer
# before the general Real, so each dispatches to its most specific method.
_json(io::IO, s::AbstractString) = (print(io, '"'); json_escape(io, s); print(io, '"'))
_json(io::IO, b::Bool)          = print(io, b ? "true" : "false")
_json(io::IO, ::Nothing)        = print(io, "null")
_json(io::IO, ::Missing)        = print(io, "null")
_json(io::IO, n::Integer)       = print(io, n)
_json(io::IO, x::Real)          = print(io, x)
_json(io::IO, t::DateTime)      = (print(io, '"'); print(io, t); print(io, "Z\""))

function _json(io::IO, d::AbstractDict)
    print(io, '{')
    first = true
    for (k, v) in d
        first || print(io, ',')
        first = false
        _json(io, string(k)); print(io, ':'); _json(io, v)
    end
    print(io, '}')
end

function _json(io::IO, v::AbstractVector)
    print(io, '[')
    for (i, x) in enumerate(v)
        i == 1 || print(io, ',')
        _json(io, x)
    end
    print(io, ']')
end

"""
    to_json(x) -> String

Serialize `x` (dicts, vectors, strings, numbers, bools, `DateTime`, `nothing`)
to a compact JSON string.
"""
to_json(x) = (io = IOBuffer(); _json(io, x); String(take!(io)))

struct JSONError <: Exception
    msg::String
end
Base.showerror(io::IO, e::JSONError) = print(io, "JSON parse error: ", e.msg)

mutable struct JParser
    c::Vector{Char}
    i::Int
end
JParser(s::AbstractString) = JParser(collect(s), 1)

_done(p::JParser) = p.i > length(p.c)
_peek(p::JParser) = _done(p) ? '\0' : p.c[p.i]
_advance!(p::JParser) = (ch = p.c[p.i]; p.i += 1; ch)

function _skipws!(p::JParser)
    while !_done(p) && _peek(p) in (' ', '\t', '\n', '\r')
        p.i += 1
    end
end

function _expect!(p::JParser, ch::Char)
    (_done(p) || _advance!(p) != ch) && throw(JSONError("expected '$ch'"))
end

"""
    parse_json(s) -> Any

Parse a JSON document into Julia values: `Dict{String,Any}`, `Vector{Any}`,
`String`, `Int`/`Float64`, `Bool`, and `nothing`. Throws `JSONError` on
malformed input.
"""
function parse_json(s::AbstractString)
    p = JParser(s)
    _skipws!(p)
    v = _parse_value!(p)
    _skipws!(p)
    _done(p) || throw(JSONError("trailing characters after JSON value"))
    return v
end

function _parse_value!(p::JParser)
    _skipws!(p)
    _done(p) && throw(JSONError("unexpected end of input"))
    ch = _peek(p)
    ch == '{' && return _parse_object!(p)
    ch == '[' && return _parse_array!(p)
    ch == '"' && return _parse_string!(p)
    (ch == 't' || ch == 'f') && return _parse_bool!(p)
    ch == 'n' && return _parse_null!(p)
    return _parse_number!(p)
end

function _parse_object!(p::JParser)
    _expect!(p, '{')
    obj = Dict{String,Any}()
    _skipws!(p)
    if _peek(p) == '}'
        _advance!(p); return obj
    end
    while true
        _skipws!(p)
        _peek(p) == '"' || throw(JSONError("expected string key"))
        key = _parse_string!(p)
        _skipws!(p)
        _expect!(p, ':')
        obj[key] = _parse_value!(p)
        _skipws!(p)
        _done(p) && throw(JSONError("unterminated object"))
        ch = _advance!(p)
        ch == ',' && continue
        ch == '}' && break
        throw(JSONError("expected ',' or '}' in object"))
    end
    return obj
end

function _parse_array!(p::JParser)
    _expect!(p, '[')
    arr = Any[]
    _skipws!(p)
    if _peek(p) == ']'
        _advance!(p); return arr
    end
    while true
        push!(arr, _parse_value!(p))
        _skipws!(p)
        _done(p) && throw(JSONError("unterminated array"))
        ch = _advance!(p)
        ch == ',' && continue
        ch == ']' && break
        throw(JSONError("expected ',' or ']' in array"))
    end
    return arr
end

_hexval(c::Char) =
    '0' <= c <= '9' ? Int(c - '0') :
    'a' <= c <= 'f' ? Int(c - 'a') + 10 :
    'A' <= c <= 'F' ? Int(c - 'A') + 10 :
    throw(JSONError("invalid hex digit '$c'"))

function _parse_hex4!(p::JParser)
    v = 0
    for _ in 1:4
        _done(p) && throw(JSONError("truncated \\u escape"))
        v = v * 16 + _hexval(_advance!(p))
    end
    return v
end

function _parse_string!(p::JParser)
    _expect!(p, '"')
    io = IOBuffer()
    while true
        _done(p) && throw(JSONError("unterminated string"))
        ch = _advance!(p)
        if ch == '"'
            break
        elseif ch == '\\'
            _done(p) && throw(JSONError("unterminated escape"))
            esc = _advance!(p)
            if     esc == '"';  print(io, '"')
            elseif esc == '\\'; print(io, '\\')
            elseif esc == '/';  print(io, '/')
            elseif esc == 'b';  print(io, '\b')
            elseif esc == 'f';  print(io, '\f')
            elseif esc == 'n';  print(io, '\n')
            elseif esc == 'r';  print(io, '\r')
            elseif esc == 't';  print(io, '\t')
            elseif esc == 'u'
                cp = _parse_hex4!(p)
                if 0xD800 <= cp <= 0xDBFF          # high surrogate -> need the low one
                    (_advance!(p) == '\\' && _advance!(p) == 'u') ||
                        throw(JSONError("expected low surrogate"))
                    lo = _parse_hex4!(p)
                    (0xDC00 <= lo <= 0xDFFF) || throw(JSONError("invalid low surrogate"))
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
                end
                print(io, Char(cp))
            else
                throw(JSONError("invalid escape \\$esc"))
            end
        else
            print(io, ch)
        end
    end
    return String(take!(io))
end

function _parse_bool!(p::JParser)
    if _peek(p) == 't'
        _matchlit!(p, "true"); return true
    else
        _matchlit!(p, "false"); return false
    end
end

_parse_null!(p::JParser) = (_matchlit!(p, "null"); nothing)

function _matchlit!(p::JParser, lit::AbstractString)
    for ch in lit
        (_done(p) || _advance!(p) != ch) &&
            throw(JSONError("invalid literal, expected '$lit'"))
    end
end

function _parse_number!(p::JParser)
    start = p.i
    while !_done(p) && (_peek(p) in ('-', '+', '.', 'e', 'E') || isdigit(_peek(p)))
        p.i += 1
    end
    str = String(p.c[start:p.i-1])
    isempty(str) && throw(JSONError("expected a JSON value"))
    v = tryparse(Int, str)
    v !== nothing && return v
    f = tryparse(Float64, str)
    f !== nothing && return f
    throw(JSONError("invalid number '$str'"))
end

#______________________________________________________________________________
# Cookie <-> JSON.
#

"""
    parse_expires_field(x) -> Union{DateTime, Nothing}

Interpret a JSON `expires` value: `null`/`""` -> `nothing` (session cookie); an
ISO 8601 string (with or without a trailing `Z`) -> the corresponding
`DateTime`; a positive number -> Unix seconds since 1970.
"""
function parse_expires_field(x)
    x === nothing && return nothing
    if x isa AbstractString
        isempty(x) && return nothing
        s = endswith(x, "Z") ? x[1:end-1] : x
        dt = tryparse(DateTime, s)
        dt === nothing && throw(JSONError("could not parse expires \"$x\""))
        return dt
    elseif x isa Real
        return x <= 0 ? nothing : unix2datetime(x)
    end
    throw(JSONError("invalid expires value $(repr(x))"))
end

"""
    parse_samesite_field(x) -> Union{String, Int}

Interpret a JSON `samesite` value into something `write_cookies` accepts: a name
string, an integer code, or `nothing` -> `"unspecified"`.
"""
parse_samesite_field(::Nothing)         = "unspecified"
parse_samesite_field(x::Integer)        = Int(x)
parse_samesite_field(x::AbstractString) = String(x)
parse_samesite_field(x)                 = throw(JSONError("invalid samesite value $(repr(x))"))

"""
    cookie_to_dict(c) -> Dict{String,Any}

Project a cookie NamedTuple (as `read_cookies` returns) to the flat JSON object
CookieHole sends on the wire.
"""
function cookie_to_dict(c)
    ss = hasproperty(c, :samesite) ? c.samesite : "unspecified"
    return Dict{String,Any}(
        "host" => c.host, "name" => c.name, "path" => c.path,
        "value" => c.value, "expires" => c.expires,
        "secure" => c.secure, "httponly" => c.httponly, "samesite" => ss,
    )
end

"""
    cookies_from_json(text) -> Vector{NamedTuple}

Parse a JSON array of cookie objects (as [`cookie_to_dict`](@ref) produces) into
cookie NamedTuples suitable for `write_cookies`. Requires `host`, `name`, and
`value`; the rest default when absent.
"""
function cookies_from_json(text::AbstractString)
    v = parse_json(text)
    v isa AbstractVector || throw(JSONError("expected a JSON array of cookie objects"))
    out = NamedTuple[]
    for (k, item) in enumerate(v)
        item isa AbstractDict || throw(JSONError("array element $k is not an object"))
        req(key) = haskey(item, key) ? item[key] :
                   throw(JSONError("cookie $k is missing \"$key\""))
        push!(out, (
            host     = String(req("host")),
            name     = String(req("name")),
            path     = String(get(item, "path", "/")),
            value    = String(req("value")),
            expires  = parse_expires_field(get(item, "expires", nothing)),
            secure   = get(item, "secure", false) === true,
            httponly = get(item, "httponly", false) === true,
            samesite = parse_samesite_field(get(item, "samesite", "lax")),
        ))
    end
    return out
end

#______________________________________________________________________________
# Domain selection.
#

"""
    as_domain_vec(x) -> Vector{String}

Normalize a domain filter — a comma-separated string or a vector of strings —
to a clean vector, dropping blanks and surrounding whitespace.
"""
as_domain_vec(v::AbstractVector) =
    String[String(strip(String(x))) for x in v if !isempty(strip(String(x)))]
as_domain_vec(s::AbstractString) =
    String[String(strip(x)) for x in split(s, ',') if !isempty(strip(x))]
as_domain_vec(::Nothing) = String[]

"""
    matches_any(host, domains) -> Bool

Whether `host` contains any of `domains` as a substring. An empty `domains`
imposes no constraint and returns `true`.
"""
function matches_any(host::AbstractString, domains::AbstractVector)
    isempty(domains) && return true
    for d in domains
        occursin(d, host) && return true
    end
    return false
end

"""
    select_cookies(cookies, allow, want) -> Vector

Keep the cookies whose host matches both the source's allowlist `allow` and the
consumer's requested `want` (an empty list on either side is "no constraint").
Refuses — by throwing — when neither side names a domain, so a bare connection
can never siphon the whole cookie jar.
"""
function select_cookies(cookies, allow::AbstractVector, want::AbstractVector)
    (isempty(allow) && isempty(want)) && error(
        "refusing to serve cookies with no domain filter; set --domain on the " *
        "source (serve) or the consumer (pull)"
    )
    return [c for c in cookies if matches_any(c.host, allow) && matches_any(c.host, want)]
end

"""
    persist_sessions(cookies, until) -> Vector{NamedTuple}

Rewrite the `expires` of every session cookie (`expires === nothing`) to the
`DateTime` `until`, leaving cookies that already have an expiry untouched. This
is the step that lets a transferred login survive the consumer browser's next
restart: Chromium drops persisted *session* cookies on restart, so the SSO app
cookie (e.g. `mod_auth_openidc_session`) must be given a real expiry to stick.
"""
function persist_sessions(cookies, until::DateTime)
    out = NamedTuple[]
    for c in cookies
        exp = hasproperty(c, :expires) ? c.expires : nothing
        push!(out, (
            host = c.host, name = c.name, path = c.path, value = c.value,
            expires = exp === nothing ? until : exp,
            secure = c.secure, httponly = c.httponly,
            samesite = hasproperty(c, :samesite) ? c.samesite : "unspecified",
        ))
    end
    return out
end

#______________________________________________________________________________
# Authentication helpers (HMAC-SHA256 challenge/response).
#

hmac_sha256(key::Vector{UInt8}, msg::Vector{UInt8}) = begin
    h = HMACState("sha256", key)
    Nettle.update!(h, msg)
    Nettle.digest!(h)
end

"""
    constant_time_eq(a, b) -> Bool

Compare two byte vectors without an early exit, so a mismatch does not leak its
position through timing. Used for MAC verification.
"""
function constant_time_eq(a::Vector{UInt8}, b::Vector{UInt8})
    length(a) == length(b) || return false
    acc = 0x00
    @inbounds for i in eachindex(a)
        acc |= a[i] ⊻ b[i]
    end
    return acc == 0x00
end

# Verify a hex-encoded MAC against the expected bytes, in constant time; a
# malformed (non-hex) MAC simply fails rather than throwing.
function verify_mac(mac_hex, expected::Vector{UInt8})
    got = try
        hex2bytes(String(mac_hex))
    catch
        return false
    end
    return constant_time_eq(got, expected)
end

random_nonce(n::Integer = 32) = rand(RandomDevice(), UInt8, n)

# A token string -> key bytes, or `nothing` for "no authentication". The CLI is
# responsible for deciding whether `nothing` is acceptable.
token_key(token::AbstractString) = isempty(token) ? nothing : Vector{UInt8}(token)
token_key(::Nothing) = nothing

#______________________________________________________________________________
# Framing: a 4-byte big-endian length prefix, then that many bytes.
#

"""
    send_frame(io, bytes)

Write `bytes` to `io` as one length-prefixed frame (a 4-byte big-endian length
header followed by the payload), then flush.
"""
function send_frame(io::IO, bytes::AbstractVector{UInt8})
    len = length(bytes)
    len <= MAX_FRAME || error("frame too large ($len bytes)")
    hdr = UInt8[(len >> 24) & 0xff, (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff]
    write(io, hdr)
    write(io, bytes)
    flush(io)
    return nothing
end
send_frame(io::IO, s::AbstractString) = send_frame(io, Vector{UInt8}(s))

"""
    recv_frame(io) -> Vector{UInt8}

Read one length-prefixed frame written by [`send_frame`](@ref). Throws if the
connection closes mid-frame or the advertised length exceeds `MAX_FRAME`.
"""
function recv_frame(io::IO)
    hdr = read(io, 4)
    length(hdr) == 4 || error("connection closed during frame header")
    len = (Int(hdr[1]) << 24) | (Int(hdr[2]) << 16) | (Int(hdr[3]) << 8) | Int(hdr[4])
    len <= MAX_FRAME || error("frame too large ($len bytes)")
    buf = read(io, len)
    length(buf) == len || error("connection closed during frame payload")
    return buf
end

recv_json(io::IO) = parse_json(String(recv_frame(io)))

#______________________________________________________________________________
# Default cookie I/O (CookieMonster), injectable for testing.
#

default_reader(browser; profile, domain, base) =
    read_cookies(browser; profile = profile, domain = domain, base = base)

default_writer(browser, cookies; profile, base, allow_running, backup) =
    write_cookies(browser, cookies;
        profile = profile, base = base,
        allow_running = allow_running, backup = backup)

#______________________________________________________________________________
# serve: the source side (machine A).
#

"""
    serve(browser = "brave"; kwargs...) -> Nothing

Run the **source** side on machine A: read the requested domains' cookies with
CookieMonster, authenticate a connecting consumer, and send the cookies.

Binds `127.0.0.1` by default; the user bridges A and B with an SSH tunnel, so
the socket only ever needs to be reachable on loopback. Handles one consumer and
returns, unless `once = false`.

# Keyword arguments
- `address` (`"127.0.0.1"`), `port` (`$DEFAULT_PORT`): where to listen.
- `token` (`nothing`): shared secret; the consumer must prove knowledge of it.
  `nothing` disables authentication (loopback/testing only).
- `domain` (`String[]`): the source's allowlist (comma-separated string or
  vector). Combined with the consumer's request; see [`select_cookies`](@ref).
- `persist_until` (`nothing`): the `DateTime` session cookies are rewritten to
  when the consumer asks to persist them; defaults to one year out.
- `profile` (`"Default"`), `base` (`nothing`): passed to `read_cookies`.
- `once` (`true`): serve a single consumer, then stop.
- `reader` (CookieMonster's `read_cookies`): injection point for testing.
- `server` (`nothing`): an already-listening `TCPServer` to use instead of
  binding one (lets a caller choose an ephemeral port deterministically).
- `log` (`stderr`): where progress lines go.
"""
function serve(browser::AbstractString = "brave";
            address::AbstractString = "127.0.0.1", port::Integer = DEFAULT_PORT,
            token = nothing, domain = String[],
            persist_until::Union{Nothing,DateTime} = nothing,
            profile = "Default", base = nothing, once::Bool = true,
            reader = default_reader, server = nothing, log::IO = stderr)

    key   = token_key(token)
    allow = as_domain_vec(domain)
    until = persist_until === nothing ? Dates.now(Dates.UTC) + Dates.Year(1) : persist_until

    srv = server === nothing ? listen(getaddrinfo(address), port) : server
    bound = getsockname(srv)
    println(log, "cookiehole: serving $browser cookies on ",
            bound[1], ":", Int(bound[2]), key === nothing ? " (NO AUTH)" : "",
            once ? "" : " (persistent)")
    try
        while true
            conn = accept(srv)
            try
                handle_connection(conn, browser, key, allow, until,
                                  profile, base, reader, log)
            catch err
                println(log, "cookiehole: connection error: ", err)
            finally
                close(conn)
            end
            once && break
        end
    finally
        server === nothing && close(srv)
    end
    return nothing
end

function handle_connection(conn, browser, key, allow, until, profile, base, reader, log)
    nonce = random_nonce()
    send_frame(conn, to_json(Dict("proto" => PROTO, "nonce" => bytes2hex(nonce))))

    req = recv_json(conn)
    req isa AbstractDict || error("malformed request from consumer")

    if key !== nothing && !verify_mac(get(req, "mac", ""), hmac_sha256(key, nonce))
        send_frame(conn, to_json(Dict("ok" => false, "error" => "authentication failed")))
        println(log, "cookiehole: authentication failed; refused")
        return
    end

    want    = as_domain_vec(get(req, "domain", String[]))
    persist = get(req, "persist", true) === true

    local cookies
    try
        all_cookies = reader(browser; profile = profile, domain = nothing, base = base)
        cookies = select_cookies(all_cookies, allow, want)
        persist && (cookies = persist_sessions(cookies, until))
    catch err
        send_frame(conn, to_json(Dict("ok" => false, "error" => sprint(showerror, err))))
        println(log, "cookiehole: read error: ", err)
        return
    end

    payload = Vector{UInt8}(to_json([cookie_to_dict(c) for c in cookies]))
    mac = key === nothing ? "" : bytes2hex(hmac_sha256(key, vcat(nonce, payload)))
    send_frame(conn, to_json(Dict("ok" => true, "count" => length(cookies), "mac" => mac)))
    send_frame(conn, payload)
    println(log, "cookiehole: sent ", length(cookies), " cookie(s)")
    return
end

#______________________________________________________________________________
# pull: the consumer side (machine B).
#

"""
    pull(browser = "brave"; kwargs...) -> Int

Run the **consumer** side on machine B: connect to the source (through the SSH
tunnel), authenticate, receive the cookies, and write them into `browser` with
CookieMonster. Returns the number of cookies written (or that *would* be written
under `dry_run`).

Quit the browser on B before pulling: Chromium overwrites a direct database
write from its in-memory store, so `write_cookies` refuses when the browser
looks like it is running (override with `allow_running`).

# Keyword arguments
- `host` (`"127.0.0.1"`), `port` (`$DEFAULT_PORT`): the tunnel endpoint.
- `token` (`nothing`): shared secret; must match the source's.
- `domain` (`String[]`): the domains to request (comma-separated string or
  vector).
- `persist` (`true`): ask the source to give session cookies a future expiry so
  they survive this browser's restart.
- `profile` (`"Default"`), `base` (`nothing`): passed to `write_cookies`.
- `allow_running` (`false`): write even if the browser appears to be running.
- `backup` (`true`): back the database up to `<Cookies>.cmbak` first.
- `dry_run` (`false`): receive and report, but do not write.
- `writer` (CookieMonster's `write_cookies`): injection point for testing.
- `log` (`stderr`): where progress lines go.
"""
function pull(browser::AbstractString = "brave";
            host::AbstractString = "127.0.0.1", port::Integer = DEFAULT_PORT,
            token = nothing, domain = String[], persist::Bool = true,
            profile = "Default", base = nothing, allow_running::Bool = false,
            backup::Bool = true, dry_run::Bool = false,
            writer = default_writer, log::IO = stderr)

    key  = token_key(token)
    want = as_domain_vec(domain)

    conn = connect(host, port)
    try
        challenge = recv_json(conn)
        challenge isa AbstractDict || error("malformed challenge from source")
        haskey(challenge, "nonce") || error("source sent no nonce")
        nonce = hex2bytes(String(challenge["nonce"]))

        mac = key === nothing ? "" : bytes2hex(hmac_sha256(key, nonce))
        send_frame(conn, to_json(Dict(
            "mac" => mac, "domain" => join(want, ","), "persist" => persist,
        )))

        hdr = recv_json(conn)
        hdr isa AbstractDict || error("malformed response header from source")
        (get(hdr, "ok", false) === true) ||
            error("source refused: " * String(get(hdr, "error", "unknown error")))

        payload = recv_frame(conn)
        if key !== nothing && !verify_mac(get(hdr, "mac", ""), hmac_sha256(key, vcat(nonce, payload)))
            error("response authentication failed (payload MAC mismatch)")
        end

        cookies = cookies_from_json(String(payload))
        if dry_run
            println(log, "cookiehole: would write ", length(cookies), " cookie(s):")
            for c in cookies
                println(log, "  ", c.host, "\t", c.name, "\t",
                        c.expires === nothing ? "session" : string(c.expires))
            end
            return length(cookies)
        end

        n = writer(browser, cookies;
            profile = profile, base = base,
            allow_running = allow_running, backup = backup)
        println(log, "cookiehole: wrote ", n, " cookie(s) to ", browser)
        return n
    finally
        close(conn)
    end
end

end # module CookieHole
