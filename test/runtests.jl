# Browser-free tests for CookieHole: the JSON codec, domain selection and the
# session-persist rewrite, the HMAC helpers, framing, and a full serve/pull
# round-trip over a real loopback socket with injected cookie reader/writer (so
# neither a browser nor the OS keyring is touched).
#
# Run with:  julia --project=. test/runtests.jl   (or Pkg.test())

using Test
using Dates
using Sockets

using CookieHole
const CH = CookieHole

# A cookie NamedTuple in the shape `read_cookies` returns, with short defaults.
function cookie(
            host, name, value = "v";
            path = "/", expires = nothing, secure = false, httponly = false,
            samesite = "lax"
        )
    return (; host, name, path, value, expires, secure, httponly, samesite)
end

# The source's cookie jar for the transfer tests: a session cookie, a cookie
# with an expiry, and a cookie for a domain that must never cross.
const JAR = [
    cookie(
        "x.com", "sid", "abc";
        secure = true, httponly = true, samesite = "none"
    ),
    cookie("x.com", "pref", "dark"; expires = DateTime(2030, 1, 1)),
    cookie("other.com", "zzz", "q")
]

# Full protocol over a real loopback socket, with an injected reader/writer so
# no browser or keyring is involved. Port 0 => an ephemeral port, captured from
# the listening server so there is no race or fixed-port collision.
function run_transfer(;
            serve_token, pull_token, serve_domain, pull_domain, persist = true
        )
    reader(browser; profile, domain, base) = JAR
    captured = Ref{Any}(nothing)
    function writer(browser, cookies; profile, base, allow_running, backup)
        captured[] = cookies
        return length(cookies)
    end

    server = listen(getaddrinfo("127.0.0.1"), 0)
    port   = Int(getsockname(server)[2])
    task   = @async CH.serve(
        "brave";
        server, token = serve_token, domain = serve_domain, reader,
        persist_until = DateTime(2029, 6, 1), log = devnull
    )
    try
        n = CH.pull(
            "brave";
            host = "127.0.0.1", port, token = pull_token, domain = pull_domain,
            persist, writer, log = devnull
        )
        wait(task)
        return n, captured[]
    finally
        close(server)
    end
end

@testset "CookieHole" begin

    @testset "JSON round-trip (arbitrary values)" begin
        rt(x) = CH.parse_json(CH.to_json(x))
        strings = (
            "a\"b\\c/d", "tab\tnl\ncr\r", "\b\f", "Aé", "🍪", "café ☕", "",
            "ctrl\x01x"
        )
        for s in strings
            @test rt(s) == s
        end
        @test CH.to_json(true) == "true"
        @test CH.to_json(nothing) == "null"
        @test CH.to_json(42) == "42"
        @test rt(Dict("a" => 1, "b" => [true, nothing])) ==
            Dict("a" => 1, "b" => Any[true, nothing])
        @test CH.parse_json("\"\\ud83c\\udf6a\"") == "🍪"  # surrogate pair
        @test_throws CH.JSONError CH.parse_json("[1, 2")
        @test_throws CH.JSONError CH.parse_json("\"\\ud83c\"")
        @test_throws CH.JSONError CH.parse_json("{} extra")
    end

    @testset "cookie <-> JSON" begin
        cookies = [
            cookie(
                ".a.com", "one", "plain";
                expires = DateTime(2031, 2, 3, 4, 5, 6), secure = true,
                samesite = "strict"
            ),
            cookie(
                "b.org", "two", "quote\" back\\slash\ttab\nnl ☕ café";
                path = "/app", httponly = true, samesite = "none"
            )
        ]
        json = CH.to_json([CH.cookie_to_dict(c) for c in cookies])
        back = CH.cookies_from_json(json)
        @test length(back) == 2
        for (a, b) in zip(cookies, back)
            @test a.host == b.host && a.name == b.name && a.path == b.path
            @test a.value == b.value         # every escape survives the socket
            @test a.expires == b.expires
            @test a.secure == b.secure && a.httponly == b.httponly
            @test a.samesite == b.samesite
        end
        no_host = """[{"name":"n","value":"v"}]"""
        @test_throws CH.JSONError CH.cookies_from_json("{}")
        @test_throws CH.JSONError CH.cookies_from_json(no_host)
    end

    @testset "domain selection" begin
        cs = [
            cookie("x.com", "a", "1"),
            cookie("eit.okta.com", "idx", "2"),
            cookie("other.net", "z", "3")
        ]
        domains = CH.as_domain_vec("x.com, eit.okta.com ,")
        @test domains == ["x.com", "eit.okta.com"]
        @test CH.as_domain_vec(["a", " b "]) == ["a", "b"]
        @test CH.as_domain_vec(nothing) == String[]

        # allowlist only, request only, and the intersection of both
        sel(allow, want) = [c.host for c in CH.select_cookies(cs, allow, want)]
        @test sel(["okta.com"], String[]) == ["eit.okta.com"]
        @test sel(String[], ["x.com"]) == ["x.com"]
        @test sel(["com"], ["okta"]) == ["eit.okta.com"]
        # no filter on either side is refused outright
        @test_throws ErrorException CH.select_cookies(cs, String[], String[])
    end

    @testset "persist session cookies" begin
        until = DateTime(2030, 1, 1)
        cs    = [
            cookie("x", "sess"; secure = true, samesite = "none"),
            cookie("x", "pers"; expires = DateTime(2028, 5, 5))
        ]
        out = CH.persist_sessions(cs, until)
        @test out[1].expires == until                 # session cookie persisted
        @test out[2].expires == DateTime(2028, 5, 5)  # expiry untouched
        @test out[1].samesite == "none"               # other fields preserved
    end

    @testset "HMAC helpers" begin
        key   = Vector{UInt8}("secret")
        msg   = Vector{UInt8}("msg")
        m     = CH.hmac_sha256(key, msg)
        other = CH.hmac_sha256(key, Vector{UInt8}("other"))
        @test CH.verify_mac(bytes2hex(m), m)
        @test !CH.verify_mac(bytes2hex(m), other)
        @test !CH.verify_mac("not-hex!!", m)          # malformed MAC just fails
        @test CH.constant_time_eq(UInt8[1, 2, 3], UInt8[1, 2, 3])
        @test !CH.constant_time_eq(UInt8[1, 2], UInt8[1, 2, 3])

        @test CH.mac_hex(nothing, msg) == ""           # no key: no MAC
        @test CH.authenticated(nothing, "", msg)       # ... and no check
        @test CH.authenticated(key, CH.mac_hex(key, msg), msg)
        @test !CH.authenticated(key, "", msg)
        @test CH.token_key("") === nothing
        @test CH.token_key("t") == UInt8['t']
    end

    @testset "framing" begin
        wire = IOBuffer()
        CH.send_frame(wire, "hi")
        @test take!(wire) == UInt8[0, 0, 0, 2, 'h', 'i']  # big-endian length

        io = IOBuffer()
        CH.send_frame(io, "hello")
        CH.send_json(io, Dict("k" => "v"))
        seekstart(io)
        @test String(CH.recv_frame(io)) == "hello"
        @test CH.recv_json(io) == Dict("k" => "v")
        truncated = IOBuffer(UInt8[0, 0, 0, 9, 1])
        @test_throws ErrorException CH.recv_frame(truncated)
    end

    @testset "serve/pull round-trip (authenticated)" begin
        n, cookies = run_transfer(
            serve_token = "s3cret", pull_token = "s3cret",
            serve_domain = "x.com", pull_domain = ""
        )
        @test n == 2                                  # only x.com cookies cross
        @test sort([c.host for c in cookies]) == ["x.com", "x.com"]
        sid  = only(c for c in cookies if c.name == "sid")
        pref = only(c for c in cookies if c.name == "pref")
        @test sid.expires == DateTime(2029, 6, 1)     # session cookie persisted
        @test sid.secure && sid.samesite == "none"    # attributes survived
        @test pref.expires == DateTime(2030, 1, 1)    # expiry untouched
    end

    @testset "serve/pull respects persist = false" begin
        _, cookies = run_transfer(
            serve_token = "t", pull_token = "t",
            serve_domain = "", pull_domain = "x.com", persist = false
        )
        sid = only(c for c in cookies if c.name == "sid")
        @test sid.expires === nothing                 # left a session cookie
    end

    @testset "authentication failure is refused" begin
        @test_throws ErrorException run_transfer(
            serve_token = "right", pull_token = "wrong",
            serve_domain = "x.com", pull_domain = ""
        )
    end

    @testset "no domain filter is refused end to end" begin
        @test_throws ErrorException run_transfer(
            serve_token = "t", pull_token = "t",
            serve_domain = "", pull_domain = ""
        )
    end

end
