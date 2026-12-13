"""
    CookieHole

Transfer a site's live browser cookies from one machine to another over a
user-provided SSH tunnel, re-encrypting them for the destination browser.

CookieHole is a thin, authenticated transport built on
[CookieMonster](https://github.com/JBlaschke/CookieMonster.jl): the **source**
machine (A) reads and decrypts the cookies with CookieMonster, the **consumer**
machine (B) writes and re-encrypts them with CookieMonster, and this package
moves them across. A macOS-to-Linux move works, because each side encrypts for
its own browser's keyring.

Two roles share one TCP connection, which the user tunnels with `ssh`:

- [`serve`](@ref) runs on the source (A). It reads the requested domains'
  cookies, optionally rewrites session cookies (`expires === nothing`) to a
  future expiry so they persist across a browser restart, authenticates the
  consumer, and sends the cookies.
- [`pull`](@ref) runs on the consumer (B). It connects (through the tunnel),
  authenticates, receives the cookies, and writes them into the browser.

The user is responsible for three things CookieHole deliberately does not do:
set up the SSH tunnel, be logged in on A, and quit/restart the browser on B.

# Security

The payload is live session material. The connection is expected to ride inside
an SSH tunnel (so it is already encrypted and endpoint-authenticated), but
CookieHole still requires a shared `token`: the consumer proves knowledge of it
via an HMAC-SHA256 challenge/response before any cookie is read, and the source
MACs the cookie payload so the consumer can detect tampering or an impostor on
the local forwarded port. A domain filter is mandatory: CookieHole refuses to
serve the whole cookie jar.
"""
module CookieHole

using CookieMonster
using Nettle
using Sockets
using Random
using Dates

export serve, pull

"""
Version of the wire protocol, announced in the source's opening challenge.
"""
const PROTO = 1

"""
Largest frame, in bytes, either side will send or accept (64 MiB): generous for
cookies, while capping what a misbehaving peer can make us allocate.
"""
const MAX_FRAME = 64 * 1024 * 1024

"""
TCP port [`serve`](@ref) listens on and [`pull`](@ref) connects to by default.
"""
const DEFAULT_PORT = 9777

#______________________________________________________________________________
# Minimal JSON codec.
#
# Like CookieMonster's CLI, CookieHole hand-rolls a small JSON encoder/decoder
# rather than take a dependency: it keeps the compiled app lean, and the decoder
# must correctly reverse every string escape because cookie values, arriving
# over a socket, are arbitrary text. The parser is a complete recursive-descent
# implementation for the JSON exchanged here (arrays and flat objects of
# string/number/bool/null).

"""
Short escape sequences for the characters that may not appear raw inside a
JSON string literal. Other control characters are written as `\\uXXXX`.
"""
const JSON_ESCAPES = Dict{Char,String}(
    '"' => "\\\"", '\\' => "\\\\", '\b' => "\\b", '\t' => "\\t",
    '\n' => "\\n", '\f' => "\\f", '\r' => "\\r"
)

"""
The character each single-character JSON escape (the letter after `\\`) stands
for. The `\\uXXXX` form is handled by [`_parse_unicode_escape!`](@ref).
"""
const JSON_UNESCAPES = Dict{Char,Char}(
    '"' => '"', '\\' => '\\', '/' => '/', 'b' => '\b',
    'f' => '\f', 'n' => '\n', 'r' => '\r', 't' => '\t'
)

"""
    json_escape(io, s)

Write `s` to `io` with the characters illegal inside a JSON string literal
escaped: `"`, `\\`, and every control character `U+0000`–`U+001F`.
"""
function json_escape(io::IO, s::AbstractString)
    for c in s
        esc = get(JSON_ESCAPES, c, nothing)
        if esc !== nothing
            print(io, esc)
        elseif c < '\x20'
            print(io, "\\u", lpad(string(codepoint(c), base = 16), 4, '0'))
        else
            print(io, c)
        end
    end
end

"""
    _json(io, x)

Write the JSON encoding of `x` to `io`. Methods cover strings, `Bool`,
`nothing` and `missing` (as `null`), numbers, `DateTime` (as an ISO 8601 string
with a trailing `Z`), dicts, and vectors. `Bool` is matched before `Integer`,
and `Integer` before `Real`, so each value dispatches to its most specific
method.
"""
function _json(io::IO, s::AbstractString)
    print(io, '"')
    json_escape(io, s)
    print(io, '"')
end
_json(io::IO, b::Bool)     = print(io, b ? "true" : "false")
_json(io::IO, ::Nothing)   = print(io, "null")
_json(io::IO, ::Missing)   = print(io, "null")
_json(io::IO, n::Integer)  = print(io, n)
_json(io::IO, x::Real)     = print(io, x)
_json(io::IO, t::DateTime) = print(io, '"', t, "Z\"")

function _json(io::IO, d::AbstractDict)
    print(io, '{')
    for (i, (k, v)) in enumerate(d)
        i == 1 || print(io, ',')
        _json(io, string(k))
        print(io, ':')
        _json(io, v)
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

```jldoctest
julia> print(CookieHole.to_json([1, nothing, true, "a"]))
[1,null,true,"a"]
```
"""
to_json(x) = sprint(_json, x)

"""
    JSONError(msg)

Thrown when a JSON document, or the cookie list it encodes, is malformed.
"""
struct JSONError <: Exception
    msg::String
end
Base.showerror(io::IO, e::JSONError) = print(io, "JSON parse error: ", e.msg)

"""
    JParser(s)

Cursor over the characters of the JSON document `s`, consumed by the
recursive-descent `_parse_*!` functions: `c` holds the characters and `i` the
index of the next one to read.
"""
mutable struct JParser
    c::Vector{Char}
    i::Int
end
JParser(s::AbstractString) = JParser(collect(s), 1)

"""
    _done(p) -> Bool

Whether the parser `p` has consumed every character.
"""
_done(p::JParser) = p.i > length(p.c)

"""
    _peek(p) -> Char

The next character of `p` without consuming it, or `'\\0'` at the end.
"""
_peek(p::JParser) = _done(p) ? '\0' : p.c[p.i]

"""
    _advance!(p) -> Char

Consume and return the next character of `p`.
"""
function _advance!(p::JParser)
    ch   = p.c[p.i]
    p.i += 1
    return ch
end

"""
    _skipws!(p)

Consume any JSON whitespace (space, tab, newline, carriage return) at `p`.
"""
function _skipws!(p::JParser)
    while !_done(p) && _peek(p) in (' ', '\t', '\n', '\r')
        p.i += 1
    end
end

"""
    _expect!(p, ch)

Consume the next character of `p`, throwing a [`JSONError`](@ref) unless it is
`ch`.
"""
function _expect!(p::JParser, ch::Char)
    (_done(p) || _advance!(p) != ch) && throw(JSONError("expected '$ch'"))
end

"""
    parse_json(s) -> Any

Parse a JSON document into Julia values: `Dict{String,Any}`, `Vector{Any}`,
`String`, `Int`/`Float64`, `Bool`, and `nothing`. Throws a
[`JSONError`](@ref) on malformed input.
"""
function parse_json(s::AbstractString)
    p = JParser(s)
    _skipws!(p)
    v = _parse_value!(p)
    _skipws!(p)
    _done(p) || throw(JSONError("trailing characters after JSON value"))
    return v
end

"""
    _parse_value!(p) -> Any

Parse whichever JSON value starts at `p`, dispatching on its first character.
"""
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

"""
    _parse_object!(p) -> Dict{String,Any}

Parse the JSON object at `p`.
"""
function _parse_object!(p::JParser)
    _expect!(p, '{')
    obj = Dict{String,Any}()
    _skipws!(p)
    if _peek(p) == '}'
        _advance!(p)
        return obj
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

"""
    _parse_array!(p) -> Vector{Any}

Parse the JSON array at `p`.
"""
function _parse_array!(p::JParser)
    _expect!(p, '[')
    arr = Any[]
    _skipws!(p)
    if _peek(p) == ']'
        _advance!(p)
        return arr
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

"""
    _hexval(c) -> Int

The value of the hexadecimal digit `c` (either case).
"""
function _hexval(c::Char)
    '0' <= c <= '9' && return Int(c - '0')
    'a' <= c <= 'f' && return Int(c - 'a') + 10
    'A' <= c <= 'F' && return Int(c - 'A') + 10
    throw(JSONError("invalid hex digit '$c'"))
end

"""
    _parse_hex4!(p) -> Int

Parse the four hex digits of a `\\uXXXX` escape at `p`.
"""
function _parse_hex4!(p::JParser)
    v = 0
    for _ in 1:4
        _done(p) && throw(JSONError("truncated \\u escape"))
        v = 16v + _hexval(_advance!(p))
    end
    return v
end

"""
    _parse_unicode_escape!(p) -> Char

Parse the code point of a `\\uXXXX` escape whose `\\u` has been consumed,
joining a UTF-16 surrogate pair (`\\uD83C\\uDF6A`) into one character.
"""
function _parse_unicode_escape!(p::JParser)
    hi = _parse_hex4!(p)
    0xD800 <= hi <= 0xDBFF || return Char(hi)
    # A high surrogate is only valid as the first half of a pair.
    _matchlit!(p, "\\u")
    lo = _parse_hex4!(p)
    0xDC00 <= lo <= 0xDFFF || throw(JSONError("invalid low surrogate"))
    return Char(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
end

"""
    _parse_escape!(p) -> Char

Parse the escape sequence whose leading `\\` has been consumed.
"""
function _parse_escape!(p::JParser)
    _done(p) && throw(JSONError("unterminated escape"))
    esc = _advance!(p)
    esc == 'u' && return _parse_unicode_escape!(p)
    haskey(JSON_UNESCAPES, esc) || throw(JSONError("invalid escape \\$esc"))
    return JSON_UNESCAPES[esc]
end

"""
    _parse_string!(p) -> String

Parse the JSON string literal at `p`, reversing every escape.
"""
function _parse_string!(p::JParser)
    _expect!(p, '"')
    io = IOBuffer()
    while true
        _done(p) && throw(JSONError("unterminated string"))
        ch = _advance!(p)
        if ch == '"'
            break
        elseif ch == '\\'
            print(io, _parse_escape!(p))
        else
            print(io, ch)
        end
    end
    return String(take!(io))
end

"""
    _parse_bool!(p) -> Bool

Parse the literal `true` or `false` at `p`.
"""
function _parse_bool!(p::JParser)
    value = _peek(p) == 't'
    _matchlit!(p, value ? "true" : "false")
    return value
end

"""
    _parse_null!(p) -> Nothing

Parse the literal `null` at `p`.
"""
function _parse_null!(p::JParser)
    _matchlit!(p, "null")
    return nothing
end

"""
    _matchlit!(p, lit)

Consume the exact characters of `lit` at `p`, or throw a [`JSONError`](@ref).
"""
function _matchlit!(p::JParser, lit::AbstractString)
    for ch in lit
        (_done(p) || _advance!(p) != ch) &&
            throw(JSONError("invalid literal, expected '$lit'"))
    end
end

"""
    _isnumchar(c) -> Bool

Whether `c` can occur in a JSON number (digits, sign, point, exponent).
"""
_isnumchar(c::Char) = isdigit(c) || c in ('-', '+', '.', 'e', 'E')

"""
    _parse_number!(p) -> Union{Int, Float64}

Parse the JSON number at `p`: an `Int` when it is integral and fits, otherwise
a `Float64`.
"""
function _parse_number!(p::JParser)
    start = p.i
    while !_done(p) && _isnumchar(_peek(p))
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

Interpret a JSON `expires` value: `null` or `""` is `nothing` (a session
cookie); an ISO 8601 string (with or without a trailing `Z`) is the
corresponding `DateTime`; a positive number is Unix seconds since 1970.
"""
function parse_expires_field(x)
    x === nothing && return nothing
    if x isa AbstractString
        isempty(x) && return nothing
        s  = endswith(x, "Z") ? x[1:end-1] : x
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

Interpret a JSON `samesite` value as something `write_cookies` accepts: a name
string, an integer code, or `nothing` for `"unspecified"`.
"""
parse_samesite_field(::Nothing)         = "unspecified"
parse_samesite_field(x::Integer)        = Int(x)
parse_samesite_field(x::AbstractString) = String(x)
parse_samesite_field(x) = throw(JSONError("invalid samesite $(repr(x))"))

"""
    cookie_to_dict(c) -> Dict{String,Any}

Project a cookie `NamedTuple` (as `read_cookies` returns) onto the flat JSON
object CookieHole sends on the wire. A missing `samesite` is sent as
`"unspecified"`.
"""
function cookie_to_dict(c)
    samesite = hasproperty(c, :samesite) ? c.samesite : "unspecified"
    return Dict{String,Any}(
        "host" => c.host, "name" => c.name, "path" => c.path,
        "value" => c.value, "expires" => c.expires,
        "secure" => c.secure, "httponly" => c.httponly, "samesite" => samesite
    )
end

"""
    cookie_from_dict(item, k = 1) -> NamedTuple

Convert one decoded JSON cookie object back into a cookie `NamedTuple` suitable
for `write_cookies`. `host`, `name`, and `value` are required; `path` defaults
to `"/"`, `expires` to `nothing`, `secure` and `httponly` to `false`, and
`samesite` to `"lax"`. `k` is the element's position, used in error messages.
"""
function cookie_from_dict(item, k::Integer = 1)
    item isa AbstractDict || throw(JSONError("cookie $k is not an object"))
    function required(key)
        haskey(item, key) && return item[key]
        throw(JSONError("cookie $k is missing \"$key\""))
    end
    return (
        host     = String(required("host")),
        name     = String(required("name")),
        path     = String(get(item, "path", "/")),
        value    = String(required("value")),
        expires  = parse_expires_field(get(item, "expires", nothing)),
        secure   = get(item, "secure", false) === true,
        httponly = get(item, "httponly", false) === true,
        samesite = parse_samesite_field(get(item, "samesite", "lax"))
    )
end

"""
    cookies_from_json(text) -> Vector{NamedTuple}

Parse a JSON array of cookie objects (as [`cookie_to_dict`](@ref) produces)
into cookie `NamedTuple`s suitable for `write_cookies`; see
[`cookie_from_dict`](@ref) for the fields and their defaults.
"""
function cookies_from_json(text::AbstractString)
    v = parse_json(text)
    if !(v isa AbstractVector)
        throw(JSONError("expected a JSON array of cookie objects"))
    end
    out = NamedTuple[]
    for (k, item) in enumerate(v)
        push!(out, cookie_from_dict(item, k))
    end
    return out
end

#______________________________________________________________________________
# Domain selection.
#

"""
    as_domain_vec(x) -> Vector{String}

Normalize a domain filter (a comma-separated string, a vector of strings, or
`nothing`) to a clean vector, dropping blanks and surrounding whitespace.

```jldoctest
julia> CookieHole.as_domain_vec("tokyo.eit-gbi.science, eit.okta.com ,")
2-element Vector{String}:
 "tokyo.eit-gbi.science"
 "eit.okta.com"
```
"""
function as_domain_vec(v::AbstractVector)
    return String[strip(x) for x in v if !isempty(strip(x))]
end
as_domain_vec(s::AbstractString) = as_domain_vec(split(s, ','))
as_domain_vec(::Nothing)         = String[]

"""
    matches_any(host, domains) -> Bool

Whether `host` contains any of `domains` as a substring. An empty `domains`
imposes no constraint and returns `true`.

```jldoctest
julia> CookieHole.matches_any("eit.okta.com", ["okta.com"])
true

julia> CookieHole.matches_any("example.org", ["okta.com"])
false
```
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
Refuses, by throwing, when neither side names a domain, so a bare connection
can never siphon the whole cookie jar.
"""
function select_cookies(cookies, allow::AbstractVector, want::AbstractVector)
    (isempty(allow) && isempty(want)) && error(
        "refusing to serve cookies with no domain filter; set --domain on the " *
        "source (serve) or the consumer (pull)"
    )
    return [
        c for c in cookies
        if matches_any(c.host, allow) && matches_any(c.host, want)
    ]
end

"""
    persist_sessions(cookies, until) -> Vector{NamedTuple}

Rewrite the `expires` of every session cookie (`expires === nothing`) to the
`DateTime` `until`, leaving cookies that already have an expiry untouched. This
is the step that lets a transferred login survive the consumer browser's next
restart: Chromium drops persisted *session* cookies on restart, so an SSO app
cookie (e.g. `mod_auth_openidc_session`) must be given a real expiry to stick.
"""
function persist_sessions(cookies, until::DateTime)
    out = NamedTuple[]
    for c in cookies
        expires  = hasproperty(c, :expires) ? c.expires : nothing
        samesite = hasproperty(c, :samesite) ? c.samesite : "unspecified"
        cookie   = (
            host = c.host, name = c.name, path = c.path, value = c.value,
            expires = something(expires, until),
            secure = c.secure, httponly = c.httponly, samesite = samesite
        )
        push!(out, cookie)
    end
    return out
end

#______________________________________________________________________________
# Authentication helpers (HMAC-SHA256 challenge/response).
#

"""
    hmac_sha256(key, msg) -> Vector{UInt8}

The HMAC-SHA256 of `msg` under `key`, as raw bytes.
"""
function hmac_sha256(key::Vector{UInt8}, msg::Vector{UInt8})
    h = HMACState("sha256", key)
    Nettle.update!(h, msg)
    return Nettle.digest!(h)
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

"""
    verify_mac(mac_hex, expected) -> Bool

Check a hex-encoded MAC against the `expected` bytes in constant time. A
malformed (non-hex) MAC simply fails rather than throwing.
"""
function verify_mac(mac_hex, expected::Vector{UInt8})
    got = try
        hex2bytes(String(mac_hex))
    catch
        return false
    end
    return constant_time_eq(got, expected)
end

"""
    mac_hex(key, msg) -> String

The hex-encoded HMAC-SHA256 of `msg` under `key`, or `""` when `key` is
`nothing` (authentication disabled).
"""
mac_hex(key, msg::Vector{UInt8}) =
    key === nothing ? "" : bytes2hex(hmac_sha256(key, msg))

"""
    authenticated(key, mac, msg) -> Bool

Whether the hex-encoded `mac` is the HMAC of `msg` under `key`. Always `true`
when `key` is `nothing` (authentication disabled).
"""
authenticated(key, mac, msg::Vector{UInt8}) =
    key === nothing || verify_mac(mac, hmac_sha256(key, msg))

"""
    random_nonce(n = 32) -> Vector{UInt8}

`n` bytes from the operating system's cryptographic random source.
"""
random_nonce(n::Integer = 32) = rand(RandomDevice(), UInt8, n)

"""
    token_key(token) -> Union{Vector{UInt8}, Nothing}

The HMAC key for a shared `token`, or `nothing` (no authentication) when the
token is `nothing` or empty. Deciding whether `nothing` is acceptable is left to
the caller; the CLI refuses it unless given `--insecure`.
"""
function token_key(token::AbstractString)
    return isempty(token) ? nothing : Vector{UInt8}(token)
end
token_key(::Nothing) = nothing

#______________________________________________________________________________
# Framing: a 4-byte big-endian length prefix, then that many bytes.
#

"""
    send_frame(io, bytes)

Write `bytes` (or a string) to `io` as one length-prefixed frame (a 4-byte
big-endian length header followed by the payload), then flush. Throws when the
payload exceeds [`MAX_FRAME`](@ref).
"""
function send_frame(io::IO, bytes::AbstractVector{UInt8})
    len = length(bytes)
    len <= MAX_FRAME || error("frame too large ($len bytes)")
    write(io, hton(UInt32(len)))
    write(io, bytes)
    flush(io)
    return nothing
end
send_frame(io::IO, s::AbstractString) = send_frame(io, Vector{UInt8}(s))

"""
    recv_frame(io) -> Vector{UInt8}

Read one length-prefixed frame written by [`send_frame`](@ref). Throws if the
connection closes mid-frame or the advertised length exceeds
[`MAX_FRAME`](@ref).
"""
function recv_frame(io::IO)
    hdr = read(io, 4)
    length(hdr) == 4 || error("connection closed during frame header")
    len = Int(ntoh(only(reinterpret(UInt32, hdr))))
    len <= MAX_FRAME || error("frame too large ($len bytes)")
    buf = read(io, len)
    length(buf) == len || error("connection closed during frame payload")
    return buf
end

"""
    send_json(io, x)

Send `x`, encoded with [`to_json`](@ref), as one frame.
"""
send_json(io::IO, x) = send_frame(io, to_json(x))

"""
    recv_json(io) -> Any

Receive one frame and decode it with [`parse_json`](@ref).
"""
recv_json(io::IO) = parse_json(String(recv_frame(io)))

#______________________________________________________________________________
# Default cookie I/O (CookieMonster), injectable for testing.
#

"""
    default_reader(browser; profile, domain, base) -> Vector{NamedTuple}

The cookie reader [`serve`](@ref) uses unless given another: CookieMonster's
`read_cookies`.
"""
function default_reader(browser; profile, domain, base)
    return read_cookies(browser; profile, domain, base)
end

"""
    default_writer(browser, cookies; profile, base, allow_running, backup) -> Int

The cookie writer [`pull`](@ref) uses unless given another: CookieMonster's
`write_cookies`. Returns the number of cookies written.
"""
function default_writer(
            browser, cookies; profile, base, allow_running, backup
        )
    return write_cookies(browser, cookies; profile, base, allow_running, backup)
end

#______________________________________________________________________________
# serve: the source side (machine A).
#

"""
    serve(browser = "brave"; kwargs...) -> Nothing

Run the **source** side on machine A: read the requested domains' cookies with
CookieMonster, authenticate a connecting consumer, and send the cookies.

Binds `127.0.0.1` by default; the user bridges A and B with an SSH tunnel, so
the socket only ever needs to be reachable on loopback. Handles one consumer and
returns, unless `once = false`. A failed connection (bad token, no domain
filter, unreadable cookie store) is logged and refused; it does not throw.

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
- `reader` ([`default_reader`](@ref)): the cookie reader, called as
  `reader(browser; profile, domain, base)`; an injection point for testing.
- `server` (`nothing`): an already-listening `TCPServer` to use instead of
  binding one (lets a caller choose an ephemeral port deterministically). It is
  left open on return.
- `log` (`stderr`): where progress lines go.

# Example
```julia
using CookieHole
serve("brave"; token = ENV["COOKIEHOLE_TOKEN"], domain = "example.com")
```
"""
function serve(
            browser::AbstractString = "brave";
            address::AbstractString = "127.0.0.1", port::Integer = DEFAULT_PORT,
            token = nothing, domain = String[], once::Bool = true,
            persist_until::Union{Nothing,DateTime} = nothing,
            profile = "Default", base = nothing,
            reader = default_reader, server = nothing, log::IO = stderr
        )
    key   = token_key(token)
    allow = as_domain_vec(domain)
    until = something(persist_until, now(UTC) + Year(1))
    srv   = server === nothing ? listen(getaddrinfo(address), port) : server

    addr, bound = getsockname(srv)
    auth = key === nothing ? " (NO AUTH)" : ""
    mode = once ? "" : " (persistent)"
    println(
        log, "cookiehole: serving $browser cookies on $addr:$bound", auth, mode
    )
    try
        while true
            conn = accept(srv)
            try
                handle_connection(
                    conn, browser, key, allow, until, profile, base, reader, log
                )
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

"""
    handle_connection(
        conn, browser, key, allow, until, profile, base, reader, log
    )

Run the source's half of the protocol on one accepted connection: send a fresh
nonce, check the consumer's MAC of it, select (and, if asked, persist) the
cookies, and send them with a MAC binding the payload to the nonce. Refusals
are sent to the consumer as `{"ok": false, "error": ...}` and logged.
"""
function handle_connection(
            conn, browser, key, allow, until, profile, base, reader, log
        )
    nonce = random_nonce()
    send_json(conn, Dict("proto" => PROTO, "nonce" => bytes2hex(nonce)))

    req = recv_json(conn)
    req isa AbstractDict || error("malformed request from consumer")

    if !authenticated(key, get(req, "mac", ""), nonce)
        send_json(conn, Dict("ok" => false, "error" => "authentication failed"))
        println(log, "cookiehole: authentication failed; refused")
        return
    end

    want    = as_domain_vec(get(req, "domain", String[]))
    persist = get(req, "persist", true) === true

    local cookies
    try
        found   = reader(browser; profile, domain = nothing, base)
        cookies = select_cookies(found, allow, want)
        persist && (cookies = persist_sessions(cookies, until))
    catch err
        send_json(conn, Dict("ok" => false, "error" => sprint(showerror, err)))
        println(log, "cookiehole: read error: ", err)
        return
    end

    payload = Vector{UInt8}(to_json([cookie_to_dict(c) for c in cookies]))
    header  = Dict(
        "ok" => true, "count" => length(cookies),
        "mac" => mac_hex(key, vcat(nonce, payload))
    )
    send_json(conn, header)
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
under `dry_run`). Throws when the source refuses or the payload fails its MAC.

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
- `dry_run` (`false`): receive and list the cookies, but do not write them.
- `writer` ([`default_writer`](@ref)): the cookie writer, called as
  `writer(browser, cookies; profile, base, allow_running, backup)`; an
  injection point for testing.
- `log` (`stderr`): where progress lines go.

# Example
```julia
using CookieHole
pull("brave"; token = ENV["COOKIEHOLE_TOKEN"], domain = "example.com")
```
"""
function pull(
            browser::AbstractString = "brave";
            host::AbstractString = "127.0.0.1", port::Integer = DEFAULT_PORT,
            token = nothing, domain = String[], persist::Bool = true,
            profile = "Default", base = nothing, allow_running::Bool = false,
            backup::Bool = true, dry_run::Bool = false,
            writer = default_writer, log::IO = stderr
        )
    key  = token_key(token)
    want = as_domain_vec(domain)
    conn = connect(host, port)
    try
        challenge = recv_json(conn)
        challenge isa AbstractDict || error("malformed challenge from source")
        haskey(challenge, "nonce") || error("source sent no nonce")
        nonce = hex2bytes(String(challenge["nonce"]))

        request = Dict(
            "mac" => mac_hex(key, nonce), "domain" => join(want, ","),
            "persist" => persist
        )
        send_json(conn, request)

        header = recv_json(conn)
        header isa AbstractDict || error("malformed response from source")
        if get(header, "ok", false) !== true
            error("source refused: ", get(header, "error", "unknown error"))
        end

        payload = recv_frame(conn)
        if !authenticated(key, get(header, "mac", ""), vcat(nonce, payload))
            error("response authentication failed (payload MAC mismatch)")
        end

        cookies = cookies_from_json(String(payload))
        n       = length(cookies)
        if dry_run
            println(log, "cookiehole: would write $n cookie(s):")
            for c in cookies
                expiry = c.expires === nothing ? "session" : string(c.expires)
                println(log, "  ", c.host, "\t", c.name, "\t", expiry)
            end
            return n
        end

        written = writer(browser, cookies; profile, base, allow_running, backup)
        println(log, "cookiehole: wrote $written cookie(s) to $browser")
        return written
    finally
        close(conn)
    end
end

end # module CookieHole
