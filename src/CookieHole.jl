"""
    CookieHole

Transfer a site's live browser cookies from one machine to another,
re-encrypting them for the destination browser.

CookieHole is a thin, authenticated transport built on
[CookieMonster](https://github.com/JBlaschke/CookieMonster.jl): the **source**
machine (A) reads and decrypts the cookies with CookieMonster, the **consumer**
machine (B) writes and re-encrypts them with CookieMonster, and this package
moves them across. A macOS-to-Linux move works, because each side encrypts for
its own browser's keyring.

Two roles share one TCP connection:

- [`serve`](@ref) runs on the source (A). It reads the requested domains'
  cookies, optionally rewrites session cookies (`expires === nothing`) to a
  future expiry so they persist across a browser restart, authenticates the
  consumer, and sends the cookies.
- [`pull`](@ref) runs on the consumer (B). It connects, authenticates, receives
  the cookies, and writes them into the browser.

They find each other by one of two routes:

- **nsm** (preferred): both sides talk to an
  [nsm](https://github.com/JBlaschke/nsm_rs) broker, which pairs them by a key
  derived from the shared token and tells B where A listens. Use `broker` on
  both sides for a broker that is already running, or `start_broker` on A to
  have `serve` start one. The `nsm` binary must be installed; the broker only
  introduces the two sides and never carries the cookies.
- **Direct**: `serve` binds loopback and the user bridges A and B with an SSH
  tunnel, which `pull` connects through.

The user is responsible for what CookieHole deliberately does not do: be logged
in on A, quit/restart the browser on B and, on the direct route, set up the SSH
tunnel.

# Security

The payload is live session material. Protocol v2 does not rely on the
transport: both sides contribute a random nonce, and session keys are derived
from the shared `token` and both nonces. The consumer proves knowledge of the
token (an HMAC over its request) before any cookie is read, the payload travels
encrypted (AES-256-CBC) and MAC'd (encrypt-then-MAC, verified before
decrypting), and the consumer's final acknowledgement tells the source whether
the transfer really happened. Tokens must be at least
[`MIN_TOKEN_LENGTH`](@ref) characters; make one with [`generate_token`](@ref).
A domain filter is mandatory: CookieHole refuses to serve the whole cookie jar.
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
const PROTO = 2

"""
Shortest shared token, in characters, that [`token_key`](@ref) accepts. Shorter
non-empty tokens are refused; an empty token (no secret) is only reachable via
the CLI's `--insecure`.
"""
const MIN_TOKEN_LENGTH = 16

"""
Seconds a single connection may take in [`serve`](@ref) before it is dropped, so
that a stalled peer cannot block the source.
"""
const CONNECTION_TIMEOUT = 60

"""
Largest frame, in bytes, either side will send or accept (64 MiB): generous for
cookies, while capping what a misbehaving peer can make us allocate.
"""
const MAX_FRAME = 64 * 1024 * 1024

"""
TCP port [`serve`](@ref) listens on and [`pull`](@ref) connects to by default.
"""
const DEFAULT_PORT = 9777

"""
Seconds [`pull`](@ref) waits for a TCP connection to the address an nsm broker
handed out, before treating it as dead.
"""
const CONNECT_TIMEOUT = 10

"""
Seconds [`pull`](@ref) waits before claiming again after a failed connection on
the nsm route.
"""
const RETRY_DELAY = 2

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
# Keys, tokens and the payload cipher (protocol v2).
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
    random_nonce(n = 32) -> Vector{UInt8}

`n` bytes from the operating system's cryptographic random source.
"""
random_nonce(n::Integer = 32) = rand(RandomDevice(), UInt8, n)

"""
    generate_token() -> String

A fresh shared token: 32 bytes from the operating system's cryptographic random
source, as 64 hex characters.
"""
generate_token() = bytes2hex(random_nonce(32))

"""
    token_key(token) -> Vector{UInt8}

The secret bytes for a shared `token`. `nothing` or `""` means no token and
gives an empty secret (the protocol still runs, but nothing is secret; the CLI
allows this only with `--insecure`). A non-empty token shorter than
[`MIN_TOKEN_LENGTH`](@ref) characters throws an `ArgumentError`.
"""
function token_key(token::AbstractString)
    isempty(token) && return UInt8[]
    if length(token) < MIN_TOKEN_LENGTH
        throw(ArgumentError(
            "token is shorter than $MIN_TOKEN_LENGTH characters; " *
            "generate a strong one with `cookiehole token`"
        ))
    end
    return Vector{UInt8}(token)
end
token_key(::Nothing) = UInt8[]

"""
    derive_keys(secret, ns, nc) -> NamedTuple

The session keys for one connection, from the shared `secret` (see
[`token_key`](@ref)), the source nonce `ns` and the consumer nonce `nc`:
`master = HMAC(secret, "cookiehole v2" || ns || nc)`, then `auth`, `enc` and
`mac` are `HMAC(master, label)` for the labels `"auth"`, `"enc"` and `"mac"`.
Every key is 32 bytes.
"""
function derive_keys(
            secret::Vector{UInt8}, ns::Vector{UInt8}, nc::Vector{UInt8}
        )
    master = hmac_sha256(secret, vcat(Vector{UInt8}("cookiehole v2"), ns, nc))
    return (
        auth = hmac_sha256(master, Vector{UInt8}("auth")),
        enc  = hmac_sha256(master, Vector{UInt8}("enc")),
        mac  = hmac_sha256(master, Vector{UInt8}("mac"))
    )
end

"""
    request_mac(keys, domain, persist) -> Vector{UInt8}

The consumer's proof of the token, covering its request: the HMAC under
`keys.auth` of `"request" || 0x00 || domain || 0x00 || P`, where `domain` is the
comma-joined domain string exactly as sent and `P` is `"1"` if `persist` else
`"0"`.
"""
function request_mac(keys, domain::AbstractString, persist::Bool)
    msg = vcat(
        Vector{UInt8}("request"), 0x00, Vector{UInt8}(domain), 0x00,
        Vector{UInt8}(persist ? "1" : "0")
    )
    return hmac_sha256(keys.auth, msg)
end

"""
    ack_mac(keys, written, dry_run) -> Vector{UInt8}

The MAC on the consumer's final acknowledgement: the HMAC under `keys.auth` of
`"ack" || 0x00 || written || 0x00 || D`, where `written` is in decimal and `D`
is `"1"` for a dry run, else `"0"`.
"""
function ack_mac(keys, written::Integer, dry_run::Bool)
    msg = vcat(
        Vector{UInt8}("ack"), 0x00, Vector{UInt8}(string(written)), 0x00,
        Vector{UInt8}(dry_run ? "1" : "0")
    )
    return hmac_sha256(keys.auth, msg)
end

"""
    pkcs7pad(data, block = 16) -> Vector{UInt8}

`data` followed by PKCS#7 padding to a multiple of `block` bytes: always at
least one byte, each holding the padding length.
"""
function pkcs7pad(data::AbstractVector{UInt8}, block::Integer = 16)
    n = block - length(data) % block
    return vcat(data, fill(UInt8(n), n))
end

"""
    pkcs7unpad(data, block = 16) -> Vector{UInt8}

Strip the PKCS#7 padding that [`pkcs7pad`](@ref) added. Strict: throws unless
`data` is a non-empty multiple of `block` bytes ending in `n` bytes that all
equal `n`, with `1 <= n <= block`.
"""
function pkcs7unpad(data::AbstractVector{UInt8}, block::Integer = 16)
    len = length(data)
    (len > 0 && len % block == 0) || error("invalid padding: bad length")
    n = Int(data[end])
    (1 <= n <= block) || error("invalid padding: bad pad byte")
    for i in (len - n + 1):len
        data[i] == n || error("invalid padding: inconsistent pad bytes")
    end
    return Vector{UInt8}(data[1:len - n])
end

"""
    encrypt_payload(keys, payload) -> NamedTuple

Encrypt-then-MAC: a fresh random 16-byte `iv`, the ciphertext `ct` of the
PKCS#7-padded `payload` under AES-256-CBC with `keys.enc`, and `mac`, the HMAC
under `keys.mac` of `iv || ct`. Returns `(iv, ct, mac)` as raw bytes.
"""
function encrypt_payload(keys, payload::Vector{UInt8})
    iv  = random_nonce(16)
    ct  = encrypt(Encryptor("AES256", keys.enc), :CBC, iv, pkcs7pad(payload))
    mac = hmac_sha256(keys.mac, vcat(iv, ct))
    return (; iv, ct, mac)
end

"""
    decrypt_payload(keys, iv, ct, mac) -> Vector{UInt8}

Reverse [`encrypt_payload`](@ref). The hex-encoded `mac` is verified over
`iv || ct` in constant time *before* anything is decrypted; a mismatch (or a
malformed `iv`) throws. The padding is then stripped strictly.
"""
function decrypt_payload(
            keys, iv::Vector{UInt8}, ct::Vector{UInt8}, mac
        )
    expected = hmac_sha256(keys.mac, vcat(iv, ct))
    if !verify_mac(mac, expected)
        error("response authentication failed (payload MAC mismatch)")
    end
    length(iv) == 16 || error("malformed iv from source")
    pt = decrypt(Decryptor("AES256", keys.enc), :CBC, iv, ct)
    return pkcs7unpad(pt)
end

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

"""
    default_running(browser; base) -> Bool

The running-browser check [`pull`](@ref) uses unless given another:
CookieMonster's `browser_running`.
"""
function default_running(browser; base)
    return CookieMonster.browser_running(browser; base)
end

#______________________________________________________________________________
# Deadlines (timers that close a socket, since accept and read block).
#

"""
    deadline(action, seconds) -> Union{Timer, Nothing}

A `Timer` that calls `action()` after `seconds`, or `nothing` (no deadline) when
`seconds` is `nothing` or not positive. Release it with
[`cancel_deadline`](@ref).
"""
function deadline(action::Function, seconds)
    (seconds === nothing || seconds <= 0) && return nothing
    return Timer(_ -> action(), seconds)
end

"""
    cancel_deadline(timer)

Close a timer made by [`deadline`](@ref); `nothing` is ignored.
"""
cancel_deadline(::Nothing) = nothing
cancel_deadline(timer::Timer) = close(timer)

include("nsm.jl")

#______________________________________________________________________________
# serve: the source side (machine A).
#

"""
    serve(browser = "brave"; kwargs...) -> Int

Run the **source** side on machine A: read the requested domains' cookies with
CookieMonster, authenticate a connecting consumer, and send the cookies
encrypted. Returns the number of cookies the consumer reported writing in the
first successful transfer (a dry-run pull does not count).

There are two routes to the consumer:

- **Direct** (neither `broker` nor `start_broker`): bind `address:port`
  (`127.0.0.1` by default) and let the user bridge A and B with an SSH tunnel,
  so the socket only ever needs to be reachable on loopback.
- **nsm** (`broker` or `start_broker`): bind `address:port`, publish the bound
  port to an [nsm](https://github.com/JBlaschke/nsm_rs) broker under a key
  derived from the token, and wait for [`pull`](@ref) to claim it. The broker
  only tells the consumer where to connect; the cookies never pass through it.
  This route needs a token, since the key derives from it. The publisher (and a
  broker started with `start_broker`) is stopped when `serve` ends, however it
  ends.

Connections are handled one at a time, and a bad one (failed authentication,
garbage, early close, protocol mismatch, no domain filter, unreadable cookie
store) is logged and dropped: it never ends `serve`. Throws if no consumer
completes a transfer within `timeout` seconds.

# Keyword arguments
- `address` (`nothing`), `port` (`$DEFAULT_PORT`): where to listen. The default
  address is `127.0.0.1` for the direct route; with `broker` it is the local
  address that reaches the broker, and with `start_broker` the host's only
  non-loopback IPv4 address (an error lists the candidates when there is not
  exactly one).
- `broker` (`nothing`): `"host:port"` of a running nsm broker to publish to. It
  is probed first, and `serve` fails at once if none answers.
- `start_broker` (`false`): start an nsm broker on `address:broker_port` and
  publish to it. The line to run on the consumer is logged; the token is not.
  Exclusive with `broker`.
- `broker_port` (`$DEFAULT_BROKER_PORT`): the port a started broker listens on.
- `nsm` (`"nsm"`): the nsm binary to run.
- `token` (`nothing`): shared secret, at least [`MIN_TOKEN_LENGTH`](@ref)
  characters (see [`generate_token`](@ref)). `nothing` or `""` runs the direct
  route with an empty secret: no authentication, no confidentiality.
- `domain` (`String[]`): the source's allowlist (comma-separated string or
  vector). Combined with the consumer's request; see [`select_cookies`](@ref).
- `persist_until` (`nothing`): the `DateTime` session cookies are rewritten to
  when the consumer asks to persist them; defaults to one year out.
- `profile` (`"Default"`), `base` (`nothing`): passed to `read_cookies`.
- `once` (`true`): stop after the first successful transfer. With `false`, keep
  serving until `timeout` (then return the last count, or 0).
- `timeout` (`600`): seconds to wait for a successful transfer; `0` or `nothing`
  waits forever.
- `connection_timeout` ([`CONNECTION_TIMEOUT`](@ref)): seconds one connection
  may take before it is dropped.
- `reader` ([`default_reader`](@ref)): the cookie reader, called as
  `reader(browser; profile, domain, base)`; an injection point for testing.
- `server` (`nothing`): an already-listening `TCPServer` to use instead of
  binding one (lets a caller choose an ephemeral port deterministically). It is
  left open on return, except that the `timeout` closes it, as does the caller
  closing it to stop `serve`.
- `log` (`stderr`): where progress lines go.

# Example
```julia
using CookieHole
serve("brave"; token = ENV["COOKIEHOLE_TOKEN"], domain = "example.com")
serve(
    "brave"; token = ENV["COOKIEHOLE_TOKEN"], domain = "example.com",
    start_broker = true
)
```
"""
function serve(
            browser::AbstractString = "brave";
            address::Union{Nothing,AbstractString} = nothing,
            port::Integer = DEFAULT_PORT,
            token = nothing, domain = String[], once::Bool = true,
            persist_until::Union{Nothing,DateTime} = nothing,
            profile = "Default", base = nothing,
            timeout::Union{Nothing,Real} = 600,
            connection_timeout::Union{Nothing,Real} = CONNECTION_TIMEOUT,
            broker::Union{Nothing,AbstractString} = nothing,
            start_broker::Bool = false,
            broker_port::Integer = DEFAULT_BROKER_PORT,
            nsm::AbstractString = "nsm",
            reader = default_reader, server = nothing, log::IO = stderr
        )
    secret  = token_key(token)
    allow   = as_domain_vec(domain)
    until   = something(persist_until, now(UTC) + Year(1))
    via_nsm = broker !== nothing || start_broker
    if broker !== nothing && start_broker
        throw(ArgumentError("pass either broker or start_broker, not both"))
    end
    if via_nsm && isempty(secret)
        throw(ArgumentError(
            "the nsm route needs a token: its rendezvous key derives from it"
        ))
    end

    srv       = nothing
    broker_at = broker
    broker_p  = nothing
    publisher = nothing
    try
        if broker !== nothing
            local_ip = probe_broker(broker)
            addr     = address === nothing ? string(local_ip) : address
        elseif start_broker
            picked    = address === nothing ? pick_local_address() : address
            addr      = string(picked)
            broker_p  = CookieHole.start_broker(addr, broker_port; nsm)
            broker_at = join_hostport(addr, broker_port)
            println(
                log, "cookiehole: started an nsm broker on $broker_at; ",
                "on the consumer run:"
            )
            println(log, "    cookiehole pull $browser --broker $broker_at")
        else
            addr = address === nothing ? "127.0.0.1" : address
        end

        srv = server === nothing ? listen(getaddrinfo(addr), port) : server
        bound_addr, bound = getsockname(srv)
        auth = isempty(secret) ? " (NO AUTH)" : ""
        mode = once ? "" : " (persistent)"
        println(
            log, "cookiehole: serving $browser cookies on $bound_addr:$bound",
            auth, mode
        )
        if via_nsm
            publisher = publish(
                broker_at, bound, rendezvous_key(token), addr; nsm
            )
            println(
                log, "cookiehole: published ", join_hostport(addr, bound),
                " on nsm broker $broker_at; waiting for the consumer"
            )
        end
        # A redirected stderr is buffered; the consumer's line must show now.
        flush(log)
        return serve_loop(
            srv, timeout, connection_timeout, once, log,
            browser, secret, allow, until, profile, base, reader
        )
    finally
        publisher === nothing || stop!(publisher)
        broker_p === nothing || stop!(broker_p)
        server === nothing && srv !== nothing && close(srv)
    end
end

"""
    serve_loop(
        srv, timeout, connection_timeout, once, log,
        browser, secret, allow, until, profile, base, reader
    ) -> Int

The accept loop shared by both routes of [`serve`](@ref): accept connections on
`srv` one at a time and run each through [`serve_guarded`](@ref). Returns the
number of cookies reported by the first successful transfer (the last one when
`once` is false), after which `once` ends the loop. A `timeout` (seconds; `0` or
`nothing` for none) closes `srv`; the loop then throws when no transfer
succeeded, or with `once` false returns the last count (or 0). Leaves `srv` to
the caller to close.
"""
function serve_loop(
            srv, timeout, connection_timeout, once, log,
            browser, secret, allow, until, profile, base, reader
        )
    timed_out = Ref(false)
    limit     = deadline(timeout) do
        timed_out[] = true
        close(srv)
    end
    count = nothing
    try
        while true
            conn = try
                accept(srv)
            catch err
                err isa InterruptException && rethrow()
                isopen(srv) || break
                why = sprint(showerror, err)
                println(log, "cookiehole: accept error: ", why)
                flush(log)
                sleep(0.1)
                continue
            end
            n = serve_guarded(
                conn, connection_timeout, log,
                browser, secret, allow, until, profile, base, reader
            )
            flush(log)
            if n !== nothing
                count = n
                once && break
            end
            timed_out[] && break
        end
    finally
        cancel_deadline(limit)
    end

    if count === nothing
        once || return 0
        reason = timed_out[] ? "within $timeout s" : "before the server closed"
        error("no consumer completed a transfer ", reason)
    end
    return count
end

"""
    serve_guarded(
        conn, limit, log, browser, secret, allow, until, profile, base, reader
    ) -> Union{Int, Nothing}

Run [`serve_connection`](@ref) on `conn` under a `limit`-second deadline (see
[`deadline`](@ref)), then close `conn`. Any error, including a timeout, is
logged and gives `nothing`; only an `InterruptException` propagates.
"""
function serve_guarded(
            conn, limit, log, browser, secret, allow, until, profile, base,
            reader
        )
    expired = Ref(false)
    guard   = deadline(limit) do
        expired[] = true
        close(conn)
    end
    try
        return serve_connection(
            conn, browser, secret, allow, until, profile, base, reader, log
        )
    catch err
        err isa InterruptException && rethrow()
        why = expired[] ? "timed out after $limit s" : sprint(showerror, err)
        println(log, "cookiehole: connection error: ", why)
        return nothing
    finally
        cancel_deadline(guard)
        close(conn)
    end
end

"""
    refuse(conn, log, reason)

Tell the consumer, with an unauthenticated `{"ok": false, "error": reason}`,
that its request is refused, and log it.
"""
function refuse(conn, log::IO, reason::AbstractString)
    send_json(conn, Dict("ok" => false, "error" => reason))
    println(log, "cookiehole: refused: ", reason)
    return nothing
end

"""
    read_ack(conn, keys) -> NamedTuple

Receive the consumer's final acknowledgement and check it: it must be a success
(`ok`) with an integer `written`, a Boolean `dry_run` and a valid MAC (see
[`ack_mac`](@ref)). Returns `(written, dry_run)`; throws otherwise.
"""
function read_ack(conn, keys)
    ack = recv_json(conn)
    ack isa AbstractDict || error("malformed acknowledgement")
    if get(ack, "ok", false) !== true
        error("consumer reported failure: ", get(ack, "error", "unknown error"))
    end
    written = get(ack, "written", nothing)
    dry_run = get(ack, "dry_run", nothing)
    (written isa Integer && dry_run isa Bool) ||
        error("malformed acknowledgement")
    if !verify_mac(get(ack, "mac", ""), ack_mac(keys, written, dry_run))
        error("acknowledgement authentication failed")
    end
    return (; written = Int(written), dry_run)
end

"""
    serve_connection(
        conn, browser, secret, allow, until, profile, base, reader, log
    ) -> Union{Int, Nothing}

Run the source's half of protocol v2 on one connection: send the challenge
(protocol version and a fresh nonce), validate the consumer's request and its
MAC, select (and, if asked, persist) the cookies, send them encrypted, and read
the acknowledgement. Returns the number of cookies the consumer reported
writing when it acknowledged a real (non-dry-run) transfer with a valid MAC,
and `nothing` otherwise: a refused request, a dry run, a failure or invalid
acknowledgement. Refusals go to the consumer as `{"ok": false, "error": ...}`
and are logged. Does not close `conn`; I/O errors (the peer vanishing, bad
JSON) propagate to the caller.
"""
function serve_connection(
            conn, browser, secret, allow, until, profile, base, reader, log
        )
    ns = random_nonce()
    send_json(conn, Dict("proto" => PROTO, "nonce" => bytes2hex(ns)))

    req = recv_json(conn)
    req isa AbstractDict || return refuse(conn, log, "malformed request")
    if get(req, "proto", nothing) != PROTO
        return refuse(conn, log, "protocol version mismatch")
    end
    nc_hex  = get(req, "nonce", nothing)
    domain  = get(req, "domain", nothing)
    persist = get(req, "persist", nothing)
    if !(nc_hex isa AbstractString && length(nc_hex) == 64 &&
            all(isxdigit, nc_hex))
        return refuse(conn, log, "malformed nonce")
    end
    if !(domain isa AbstractString && persist isa Bool)
        return refuse(conn, log, "malformed request")
    end

    keys = derive_keys(secret, ns, hex2bytes(nc_hex))
    if !verify_mac(get(req, "mac", ""), request_mac(keys, domain, persist))
        return refuse(conn, log, "authentication failed")
    end

    local cookies
    try
        found   = reader(browser; profile, domain = nothing, base)
        cookies = select_cookies(found, allow, as_domain_vec(domain))
        persist && (cookies = persist_sessions(cookies, until))
    catch err
        return refuse(conn, log, sprint(showerror, err))
    end

    payload = Vector{UInt8}(to_json([cookie_to_dict(c) for c in cookies]))
    sealed  = encrypt_payload(keys, payload)
    send_json(conn, Dict(
        "ok" => true, "iv" => bytes2hex(sealed.iv),
        "mac" => bytes2hex(sealed.mac)
    ))
    send_frame(conn, sealed.ct)
    println(log, "cookiehole: sent ", length(cookies), " cookie(s)")

    ack = try
        read_ack(conn, keys)
    catch err
        err isa InterruptException && rethrow()
        why = sprint(showerror, err)
        println(log, "cookiehole: transfer not confirmed: ", why)
        return nothing
    end
    if ack.dry_run
        n = ack.written
        println(log, "cookiehole: consumer dry run ($n cookie(s)); not counted")
        return nothing
    end
    println(log, "cookiehole: consumer wrote ", ack.written, " cookie(s)")
    return ack.written
end

#______________________________________________________________________________
# pull: the consumer side (machine B).
#

"""
    pull(browser = "brave"; kwargs...) -> Int

Run the **consumer** side on machine B: connect to the source, authenticate,
receive the cookies, and write them into `browser` with CookieMonster. Returns
the number of cookies written (or that *would* be written under `dry_run`).
Throws when the source refuses, speaks another protocol version, or the payload
fails its MAC. The source is told the outcome in a final acknowledgement, MAC'd
on success.

There are two routes to the source:

- **Direct** (no `broker`): connect to `host:port`, typically the end of an SSH
  tunnel to the source's [`serve`](@ref).
- **nsm** (`broker`): ask an [nsm](https://github.com/JBlaschke/nsm_rs) broker
  for the address the source published under a key derived from the token, then
  connect there. This route needs a token. If no source is published yet, keep
  asking; if the address does not accept a connection (a source that left can
  stay registered for up to ~25 s), ask again, until `timeout` seconds have
  passed.

Quit the browser on B before pulling: Chromium overwrites a direct database
write from its in-memory store, so `pull` refuses, before any network activity,
when the browser looks like it is running (override with `allow_running`; a
`dry_run` skips the check).

# Keyword arguments
- `host` (`"127.0.0.1"`), `port` (`$DEFAULT_PORT`): the tunnel endpoint (direct
  route only).
- `broker` (`nothing`): `"host:port"` of the nsm broker to claim through. It is
  probed first, and `pull` fails at once if none answers.
- `nsm` (`"nsm"`): the nsm binary to run.
- `timeout` (`120`): seconds to wait for the source to be found and reachable
  (nsm route only).
- `token` (`nothing`): shared secret; must match the source's. See
  [`token_key`](@ref) for the rules.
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
- `running` ([`default_running`](@ref)): the browser-running check, called as
  `running(browser; base)`; an injection point for testing.
- `log` (`stderr`): where progress lines go.

# Example
```julia
using CookieHole
pull("brave"; token = ENV["COOKIEHOLE_TOKEN"], domain = "example.com")
pull(
    "brave"; token = ENV["COOKIEHOLE_TOKEN"], domain = "example.com",
    broker = "192.0.2.7:9778"
)
```
"""
function pull(
            browser::AbstractString = "brave";
            host::AbstractString = "127.0.0.1", port::Integer = DEFAULT_PORT,
            broker::Union{Nothing,AbstractString} = nothing,
            nsm::AbstractString = "nsm", timeout::Real = 120,
            token = nothing, domain = String[], persist::Bool = true,
            profile = "Default", base = nothing, allow_running::Bool = false,
            backup::Bool = true, dry_run::Bool = false,
            writer = default_writer, running = default_running, log::IO = stderr
        )
    secret = token_key(token)
    want   = as_domain_vec(domain)
    if broker !== nothing && isempty(secret)
        throw(ArgumentError(
            "the nsm route needs a token: its rendezvous key derives from it"
        ))
    end
    if !(allow_running || dry_run) && running(browser; base)
        error("quit $browser on this machine first (or pass --allow-running)")
    end
    session(conn) = pull_over(
        conn, browser, secret, want, persist, profile, base,
        allow_running, backup, dry_run, writer, log
    )
    if broker === nothing
        conn = connect(host, port)
        try
            return session(conn)
        finally
            close(conn)
        end
    end
    return pull_via_broker(
        session, broker, rendezvous_key(token), nsm, timeout, log
    )
end

"""
    connect_within(host, port, seconds) -> TCPSocket

Connect to `host:port`, giving up after `seconds`: an unreachable host can leave
`connect` hanging for minutes, so it runs in a task that is abandoned (and its
socket closed, should it connect late) at the deadline. Throws the connection
error, or a timeout error.
"""
function connect_within(host::AbstractString, port::Integer, seconds::Real)
    sock      = Ref{Any}(nothing)
    abandoned = Ref(false)
    task      = @async try
        conn   = connect(host, port)
        sock[] = conn
        if abandoned[]
            close(conn)
            error("abandoned")
        end
        return conn
    catch err
        return err
    end
    done = timedwait(() -> istaskdone(task), Float64(seconds); pollint = 0.02)
    if done != :ok
        abandoned[] = true
        sock[] === nothing || close(sock[])
        error("no connection to $host:$port within $seconds s")
    end
    result = fetch(task)
    result isa Exception && throw(result)
    return result
end

"""
    pull_via_broker(session, broker, key, nsm, timeout, log) -> Int

The nsm route of [`pull`](@ref): probe `broker`, [`claim`](@ref) the source
published under `key`, connect to it (each attempt within
[`CONNECT_TIMEOUT`](@ref) seconds) and return `session(conn)`. When the
connection fails, the registration was probably a dead one that nsm has not
dropped yet: stop the claim, wait [`RETRY_DELAY`](@ref) seconds and claim again,
until `timeout` seconds in all have passed. Errors from `session` are not
retried. The claim is stopped on every way out.
"""
function pull_via_broker(session, broker, key, nsm, timeout, log)
    local_ip = probe_broker(broker)
    expires  = time() + timeout
    failure  = ""
    while true
        cl = nothing
        try
            host, port, cl = try
                claim(
                    broker, key, local_ip;
                    nsm, timeout = max(0, expires - time())
                )
            catch err
                err isa InterruptException && rethrow()
                isempty(failure) && rethrow()
                error(
                    sprint(showerror, err),
                    " (the earlier address failed: $failure)"
                )
            end
            println(
                log, "cookiehole: nsm broker $broker gave ",
                join_hostport(host, port)
            )
            conn = try
                connect_within(host, port, CONNECT_TIMEOUT)
            catch err
                err isa InterruptException && rethrow()
                failure = sprint(showerror, err)
                nothing
            end
            if conn !== nothing
                try
                    return session(conn)
                finally
                    close(conn)
                end
            end
        finally
            cl === nothing || stop!(cl)
        end
        if time() + RETRY_DELAY >= expires
            error(
                "could not reach the source published at $broker within ",
                "$timeout s (last error: $failure)"
            )
        end
        println(log, "cookiehole: connection failed ($failure); asking again")
        flush(log)
        sleep(RETRY_DELAY)
    end
end

"""
    pull_over(
        conn, browser, secret, want, persist, profile, base,
        allow_running, backup, dry_run, writer, log
    ) -> Int

Run the consumer's half of protocol v2 on a connected `conn` (see
[`serve_connection`](@ref) for the source's half): check the source's protocol
version, send the request with its MAC, verify the payload's MAC before
decrypting it, then list (`dry_run`) or write the cookies and send the final
acknowledgement. Returns the number of cookies written (or listed). When
receiving, decrypting or writing fails, a failure acknowledgement is sent and
the error is rethrown. Does not close `conn` and does not check whether the
browser is running; [`pull`](@ref) does both.
"""
function pull_over(
            conn, browser, secret, want, persist, profile, base,
            allow_running, backup, dry_run, writer, log
        )
    challenge = recv_json(conn)
    challenge isa AbstractDict || error("malformed challenge from source")
    if get(challenge, "ok", true) === false
        error("source refused: ", get(challenge, "error", "unknown error"))
    end
    theirs = get(challenge, "proto", "unknown")
    if theirs != PROTO
        error(
            "source speaks protocol $theirs, this cookiehole speaks $PROTO; ",
            "update both sides"
        )
    end
    ns_hex = get(challenge, "nonce", nothing)
    if !(ns_hex isa AbstractString && length(ns_hex) == 64 &&
            all(isxdigit, ns_hex))
        error("source sent a malformed nonce")
    end
    ns = hex2bytes(ns_hex)
    nc = random_nonce()

    keys   = derive_keys(secret, ns, nc)
    domain = join(want, ",")
    send_json(conn, Dict(
        "proto" => PROTO, "nonce" => bytes2hex(nc), "domain" => domain,
        "persist" => persist,
        "mac" => bytes2hex(request_mac(keys, domain, persist))
    ))

    header = recv_json(conn)
    header isa AbstractDict || error("malformed response from source")
    if get(header, "ok", false) !== true
        error("source refused: ", get(header, "error", "unknown error"))
    end
    iv_hex = get(header, "iv", nothing)
    iv_hex isa AbstractString || error("source sent no iv")
    iv = try
        hex2bytes(iv_hex)
    catch
        error("source sent a malformed iv")
    end
    ct = recv_frame(conn)

    local written
    try
        payload = decrypt_payload(keys, iv, ct, get(header, "mac", ""))
        cookies = cookies_from_json(String(payload))
        if dry_run
            written = length(cookies)
            println(log, "cookiehole: would write $written cookie(s):")
            for c in cookies
                expiry = c.expires === nothing ? "session" : string(c.expires)
                println(log, "  ", c.host, "\t", c.name, "\t", expiry)
            end
        else
            written = Int(writer(
                browser, cookies; profile, base, allow_running, backup
            ))
            println(log, "cookiehole: wrote $written cookie(s) to $browser")
        end
    catch err
        failure = Dict("ok" => false, "error" => sprint(showerror, err))
        try
            send_json(conn, failure)
        catch
        end
        rethrow()
    end

    send_json(conn, Dict(
        "ok" => true, "written" => written, "dry_run" => dry_run,
        "mac" => bytes2hex(ack_mac(keys, written, dry_run))
    ))
    return written
end

end # module CookieHole
