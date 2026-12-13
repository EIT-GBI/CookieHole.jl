# Browser-free tests for CookieHole: the JSON codec, domain selection and the
# session-persist rewrite, the HMAC helpers, and a full serve/pull round-trip
# over a real loopback socket with injected cookie reader/writer (so neither a
# browser nor the OS keyring is touched).
#
# Run with:  julia --project=. test/runtests.jl   (or Pkg.test())

using Test
using Dates
using Sockets

using CookieHole
const CH = CookieHole

@testset "CookieHole" begin

    @testset "JSON round-trip (arbitrary values)" begin
        rt(s) = CH.parse_json(CH.to_json(s))
        for s in ("a\"b\\c/d", "tab\tnl\ncr\r", "\b\f", "Aé", "🍪",
                  "café ☕", "", "ctrl\x01x")
            @test rt(s) == s
        end
        @test CH.to_json(true) == "true"
        @test CH.to_json(nothing) == "null"
        @test CH.to_json(42) == "42"
        @test CH.parse_json(CH.to_json(Dict("a" => 1, "b" => [true, nothing]))) ==
              Dict("a" => 1, "b" => Any[true, nothing])
    end

    @testset "cookie <-> JSON" begin
        cookies = [
            (host = ".a.com", name = "one", path = "/", value = "plain",
             expires = DateTime(2031, 2, 3, 4, 5, 6), secure = true,
             httponly = false, samesite = "strict"),
            (host = "b.org", name = "two", path = "/app",
             value = "quote\" back\\slash\ttab\nnl ☕ café", expires = nothing,
             secure = false, httponly = true, samesite = "none"),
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
        @test_throws CH.JSONError CH.cookies_from_json("{}")
        @test_throws CH.JSONError CH.cookies_from_json("""[{"name":"n","value":"v"}]""")
    end

    @testset "domain selection" begin
        cs = [(host = "x.com", name = "a", path = "/", value = "1",
               expires = nothing, secure = false, httponly = false, samesite = "lax"),
              (host = "eit.okta.com", name = "idx", path = "/", value = "2",
               expires = nothing, secure = true, httponly = true, samesite = "none"),
              (host = "other.net", name = "z", path = "/", value = "3",
               expires = nothing, secure = false, httponly = false, samesite = "lax")]

        @test CH.as_domain_vec("x.com, eit.okta.com ,") == ["x.com", "eit.okta.com"]
        @test CH.as_domain_vec(["a", " b "]) == ["a", "b"]

        # allowlist only, request only, and the intersection of both
        @test [c.host for c in CH.select_cookies(cs, ["okta.com"], String[])] == ["eit.okta.com"]
        @test [c.host for c in CH.select_cookies(cs, String[], ["x.com"])] == ["x.com"]
        @test [c.host for c in CH.select_cookies(cs, ["com"], ["okta"])] == ["eit.okta.com"]
        # no filter on either side is refused outright
        @test_throws ErrorException CH.select_cookies(cs, String[], String[])
    end

    @testset "persist session cookies" begin
        until = DateTime(2030, 1, 1)
        cs = [(host = "x", name = "sess", path = "/", value = "v", expires = nothing,
               secure = true, httponly = true, samesite = "none"),
              (host = "x", name = "pers", path = "/", value = "v",
               expires = DateTime(2028, 5, 5), secure = false, httponly = false,
               samesite = "lax")]
        out = CH.persist_sessions(cs, until)
        @test out[1].expires == until              # session cookie given an expiry
        @test out[2].expires == DateTime(2028, 5, 5) # existing expiry untouched
        @test out[1].samesite == "none"            # other fields preserved
    end

    @testset "HMAC helpers" begin
        key = Vector{UInt8}("secret")
        m = CH.hmac_sha256(key, Vector{UInt8}("msg"))
        @test CH.verify_mac(bytes2hex(m), m)
        @test !CH.verify_mac(bytes2hex(m), CH.hmac_sha256(key, Vector{UInt8}("other")))
        @test !CH.verify_mac("not-hex!!", m)       # malformed MAC just fails
        @test CH.constant_time_eq(UInt8[1, 2, 3], UInt8[1, 2, 3])
        @test !CH.constant_time_eq(UInt8[1, 2], UInt8[1, 2, 3])
    end

    # Full protocol over a real loopback socket, with injected reader/writer so
    # no browser or keyring is involved. Port 0 => an ephemeral port, captured
    # from the listening server so there is no race or fixed-port collision.
    function run_transfer(; serve_token, pull_token, serve_domain, pull_domain,
                            persist = true)
        reader(browser; profile, domain, base) = [
            (host = "x.com", name = "sid", path = "/", value = "abc",
             expires = nothing, secure = true, httponly = true, samesite = "none"),
            (host = "x.com", name = "pref", path = "/", value = "dark",
             expires = DateTime(2030, 1, 1), secure = false, httponly = false,
             samesite = "lax"),
            (host = "other.com", name = "zzz", path = "/", value = "q",
             expires = nothing, secure = false, httponly = false, samesite = "lax"),
        ]
        captured = Ref{Any}(nothing)
        function writer(browser, cookies; profile, base, allow_running, backup)
            captured[] = cookies
            return length(cookies)
        end

        server = listen(getaddrinfo("127.0.0.1"), 0)
        port = Int(getsockname(server)[2])
        task = @async CH.serve("brave"; server = server, token = serve_token,
                               domain = serve_domain, reader = reader,
                               persist_until = DateTime(2029, 6, 1), log = devnull)
        n = CH.pull("brave"; host = "127.0.0.1", port = port, token = pull_token,
                    domain = pull_domain, persist = persist, writer = writer,
                    log = devnull)
        wait(task)
        return n, captured[]
    end

    @testset "serve/pull round-trip (authenticated)" begin
        n, cookies = run_transfer(; serve_token = "s3cret", pull_token = "s3cret",
                                    serve_domain = "x.com", pull_domain = "")
        @test n == 2                               # only x.com cookies crossed
        hosts = sort([c.host for c in cookies])
        @test hosts == ["x.com", "x.com"]
        sid = only(c for c in cookies if c.name == "sid")
        pref = only(c for c in cookies if c.name == "pref")
        @test sid.expires == DateTime(2029, 6, 1)  # session cookie persisted
        @test sid.secure && sid.samesite == "none" # attributes survived
        @test pref.expires == DateTime(2030, 1, 1) # existing expiry untouched
    end

    @testset "serve/pull respects --no-persist" begin
        _, cookies = run_transfer(; serve_token = "t", pull_token = "t",
                                    serve_domain = "", pull_domain = "x.com",
                                    persist = false)
        sid = only(c for c in cookies if c.name == "sid")
        @test sid.expires === nothing              # left as a session cookie
    end

    @testset "authentication failure is refused" begin
        @test_throws ErrorException run_transfer(;
            serve_token = "right", pull_token = "wrong",
            serve_domain = "x.com", pull_domain = "")
    end

end
