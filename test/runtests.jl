# Browser-free tests for CookieHole: the JSON codec, domain selection and the
# session-persist rewrite, the protocol v2 key schedule, padding and payload
# cipher, tokens, framing, and full serve/pull transfers over real loopback
# sockets with injected cookie reader/writer and browser check (so neither a
# browser nor the OS keyring is touched).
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

# A valid token for the tests (at least CH.MIN_TOKEN_LENGTH characters).
const TOKEN = "correct horse battery"

# The source's cookie reader and the consumer's "browser is not running" check.
reader(browser; profile, domain, base) = JAR
not_running(browser; base) = false

# The message of the exception `f` throws, or `nothing` if it returns.
function thrown_message(f)
    try
        f()
    catch err
        return sprint(showerror, err)
    end
    return nothing
end

# Start `serve` on an ephemeral loopback port (port 0, captured from the
# listening server, so there is no race or fixed-port collision). Returns the
# server, its port and the serve task.
function start_serve(; token = TOKEN, domain = "x.com", kwargs...)
    server = listen(getaddrinfo("127.0.0.1"), 0)
    port   = Int(getsockname(server)[2])
    task   = @async CH.serve(
        "brave";
        server, token, domain, reader, persist_until = DateTime(2029, 6, 1),
        log = devnull, kwargs...
    )
    return server, port, task
end

# Close the server to end `serve`, then return its result or the error it threw.
function stop_serve(server, task)
    close(server)
    try
        return fetch(task)
    catch err
        return err isa TaskFailedException ? err.task.exception : err
    end
end

# `pull` from `port` with an injected writer; returns the count and the cookies
# the writer received (`nothing` if it was not called).
function pull_from(port; token = TOKEN, domain = "", kwargs...)
    captured = Ref{Any}(nothing)
    function writer(browser, cookies; profile, base, allow_running, backup)
        captured[] = cookies
        return length(cookies)
    end
    n = CH.pull(
        "brave";
        host = "127.0.0.1", port, token, domain, writer,
        running = not_running, log = devnull, kwargs...
    )
    return n, captured[]
end

# Full protocol over a real loopback socket, with an injected reader/writer so
# no browser or keyring is involved. Returns what pull wrote, the cookies the
# writer saw, and what serve returned.
function run_transfer(;
            serve_token, pull_token, serve_domain, pull_domain, persist = true
        )
    server, port, task = start_serve(
        token = serve_token, domain = serve_domain
    )
    try
        n, cookies = pull_from(
            port; token = pull_token, domain = pull_domain, persist
        )
        return (; n, cookies, served = fetch(task))
    finally
        stop_serve(server, task)
    end
end

# A consumer that speaks protocol v2 by hand: handshake and receive the payload
# like `pull`, then send `ack(keys, count)` as the final acknowledgement.
function raw_consumer(port, ack; token = TOKEN, domain = "x.com")
    conn = connect("127.0.0.1", port)
    try
        challenge = CH.recv_json(conn)
        ns        = hex2bytes(challenge["nonce"])
        nc        = CH.random_nonce()
        keys      = CH.derive_keys(CH.token_key(token), ns, nc)
        CH.send_json(conn, Dict(
            "proto" => 2, "nonce" => bytes2hex(nc), "domain" => domain,
            "persist" => true,
            "mac" => bytes2hex(CH.request_mac(keys, domain, true))
        ))
        header  = CH.recv_json(conn)
        ct      = CH.recv_frame(conn)
        payload = CH.decrypt_payload(
            keys, hex2bytes(header["iv"]), ct, header["mac"]
        )
        count   = length(CH.cookies_from_json(String(payload)))
        CH.send_json(conn, ack(keys, count))
        return count
    finally
        close(conn)
    end
end

# A one-shot fake source: accepts one connection and runs `handler(conn)`.
function fake_source(handler)
    server = listen(getaddrinfo("127.0.0.1"), 0)
    port   = Int(getsockname(server)[2])
    task   = @async begin
        conn = accept(server)
        try
            handler(conn)
        finally
            close(conn)
        end
    end
    return server, port, task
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
        @test length(m) == 32
        @test CH.verify_mac(bytes2hex(m), m)
        @test !CH.verify_mac(bytes2hex(m), other)
        @test !CH.verify_mac("not-hex!!", m)          # malformed MAC just fails
        @test !CH.verify_mac(42, m)
        @test CH.constant_time_eq(UInt8[1, 2, 3], UInt8[1, 2, 3])
        @test !CH.constant_time_eq(UInt8[1, 2], UInt8[1, 2, 3])
    end

    @testset "tokens" begin
        @test CH.PROTO == 2
        @test CH.token_key(TOKEN) == Vector{UInt8}(TOKEN)
        @test CH.token_key("") == UInt8[]             # no token: empty secret
        @test CH.token_key(nothing) == UInt8[]
        @test CH.token_key("x" ^ CH.MIN_TOKEN_LENGTH) isa Vector{UInt8}
        short = "x" ^ (CH.MIN_TOKEN_LENGTH - 1)
        @test_throws ArgumentError CH.token_key(short)
        msg = thrown_message(() -> CH.token_key("t"))
        @test occursin("cookiehole token", msg)

        # serve and pull refuse a short token before touching the network
        @test_throws ArgumentError CH.serve(
            "brave"; token = "short", domain = "x.com", log = devnull
        )
        @test_throws ArgumentError CH.pull(
            "brave"; token = "short", domain = "x.com", log = devnull
        )

        t1 = CH.generate_token()
        t2 = CH.generate_token()
        @test length(t1) == 64
        @test occursin(r"^[0-9a-f]{64}$", t1)
        @test t1 != t2
        @test CH.token_key(t1) isa Vector{UInt8}      # long enough
    end

    @testset "PKCS#7 padding" begin
        for n in 0:40
            data   = rand(UInt8, n)
            padded = CH.pkcs7pad(data)
            @test length(padded) % 16 == 0
            @test length(padded) > n                  # always at least one byte
            @test CH.pkcs7unpad(padded) == data
        end
        @test CH.pkcs7pad(UInt8[]) == fill(0x10, 16)
        @test CH.pkcs7pad(rand(UInt8, 16)) |> length == 32
        @test CH.pkcs7pad(UInt8[1, 2, 3], 8) == UInt8[1, 2, 3, 5, 5, 5, 5, 5]

        good = vcat(rand(UInt8, 8), fill(0x08, 8))
        @test CH.pkcs7unpad(good) == good[1:8]
        @test_throws ErrorException CH.pkcs7unpad(UInt8[])           # empty
        @test_throws ErrorException CH.pkcs7unpad(rand(UInt8, 15))   # length
        @test_throws ErrorException CH.pkcs7unpad(fill(0x00, 16))    # pad 0
        @test_throws ErrorException CH.pkcs7unpad(fill(0x11, 16))    # pad > 16
        bad = copy(good)
        bad[end - 1] = 0x07
        @test_throws ErrorException CH.pkcs7unpad(bad)               # mixed
        bad = vcat(rand(UInt8, 12), fill(0x04, 3), 0x03)
        @test_throws ErrorException CH.pkcs7unpad(bad)               # short run
    end

    @testset "key derivation" begin
        secret = Vector{UInt8}(TOKEN)
        ns     = CH.random_nonce()
        nc     = CH.random_nonce()
        keys   = CH.derive_keys(secret, ns, nc)
        @test keys == CH.derive_keys(secret, ns, nc)       # deterministic
        @test all(length(k) == 32 for k in values(keys))
        @test length(unique(values(keys))) == 3            # distinct keys
        @test keys != CH.derive_keys(secret, CH.random_nonce(), nc)
        @test keys != CH.derive_keys(secret, ns, CH.random_nonce())
        @test keys != CH.derive_keys(Vector{UInt8}("another token"), ns, nc)
        @test keys != CH.derive_keys(secret, nc, ns)       # order matters
        empty = CH.derive_keys(UInt8[], ns, nc)                   # no token
        @test length(empty.enc) == 32
        @test empty != keys

        # the request MAC covers the domain string and the persist flag
        mac = CH.request_mac(keys, "x.com", true)
        @test mac == CH.request_mac(keys, "x.com", true)
        @test mac != CH.request_mac(keys, "x.com,y.com", true)
        @test mac != CH.request_mac(keys, "x.com", false)
        swapped = CH.derive_keys(secret, nc, ns)
        @test mac != CH.request_mac(swapped, "x.com", true)
        # ... and the ack MAC covers the count and the dry-run flag
        ack = CH.ack_mac(keys, 3, false)
        @test ack != CH.ack_mac(keys, 4, false)
        @test ack != CH.ack_mac(keys, 3, true)
        @test ack != mac
    end

    @testset "payload encryption (encrypt-then-MAC)" begin
        keys    = CH.derive_keys(
            Vector{UInt8}(TOKEN), CH.random_nonce(), CH.random_nonce()
        )
        payload = Vector{UInt8}(CH.to_json([
            Dict("name" => "sid", "v" => "☕")
        ]))
        sealed  = CH.encrypt_payload(keys, payload)
        @test length(sealed.iv) == 16
        @test length(sealed.ct) % 16 == 0
        @test length(sealed.ct) > length(payload)
        @test !occursin("sid", String(copy(sealed.ct)))           # not in clear
        mac = bytes2hex(sealed.mac)
        @test CH.decrypt_payload(keys, sealed.iv, sealed.ct, mac) == payload
        @test sealed.iv != CH.encrypt_payload(keys, payload).iv   # fresh IV

        # any change to the ciphertext, IV or MAC, or another key, is rejected
        flipped = copy(sealed.ct)
        flipped[1] ⊻= 0x01
        @test_throws ErrorException CH.decrypt_payload(
            keys, sealed.iv, flipped, mac
        )
        iv = copy(sealed.iv)
        iv[end] ⊻= 0x80
        @test_throws ErrorException CH.decrypt_payload(keys, iv, sealed.ct, mac)
        @test_throws ErrorException CH.decrypt_payload(
            keys, sealed.iv, sealed.ct, "00" ^ 32
        )
        @test_throws ErrorException CH.decrypt_payload(
            keys, sealed.iv, sealed.ct[1:end-16], mac
        )
        other = CH.derive_keys(
            Vector{UInt8}(TOKEN), CH.random_nonce(), CH.random_nonce()
        )
        msg = thrown_message(
            () -> CH.decrypt_payload(other, sealed.iv, sealed.ct, mac)
        )
        @test occursin("MAC mismatch", msg)

        # a valid MAC over badly padded data is still caught by the unpadding
        iv = CH.random_nonce(16)
        ct = CH.Nettle.encrypt(
            CH.Nettle.Encryptor("AES256", keys.enc), :CBC, iv, fill(0x41, 32)
        )
        tag = bytes2hex(CH.hmac_sha256(keys.mac, vcat(iv, ct)))
        msg = thrown_message(() -> CH.decrypt_payload(keys, iv, ct, tag))
        @test occursin("padding", msg)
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
        r = run_transfer(
            serve_token = TOKEN, pull_token = TOKEN,
            serve_domain = "x.com", pull_domain = ""
        )
        @test r.n == 2                                # only x.com cookies cross
        @test r.served == 2                           # serve got the ack
        cookies = r.cookies
        @test sort([c.host for c in cookies]) == ["x.com", "x.com"]
        sid  = only(c for c in cookies if c.name == "sid")
        pref = only(c for c in cookies if c.name == "pref")
        @test sid.expires == DateTime(2029, 6, 1)     # session cookie persisted
        @test sid.secure && sid.samesite == "none"    # attributes survived
        @test pref.expires == DateTime(2030, 1, 1)    # expiry untouched
    end

    @testset "serve/pull respects persist = false" begin
        r = run_transfer(
            serve_token = TOKEN, pull_token = TOKEN,
            serve_domain = "", pull_domain = "x.com", persist = false
        )
        sid = only(c for c in r.cookies if c.name == "sid")
        @test sid.expires === nothing                 # left a session cookie
    end

    @testset "serve/pull without a token (empty secret)" begin
        r = run_transfer(
            serve_token = nothing, pull_token = nothing,
            serve_domain = "x.com", pull_domain = ""
        )
        @test r.n == 2 && r.served == 2
    end

    @testset "authentication failure is refused" begin
        @test_throws ErrorException run_transfer(
            serve_token = "the right token, really",
            pull_token = "a wrong token, sorry",
            serve_domain = "x.com", pull_domain = ""
        )
        server, port, task = start_serve(token = TOKEN)
        wrong = "a wrong token, sorry"
        msg = thrown_message(() -> pull_from(port; token = wrong))
        @test occursin("authentication failed", msg)
        @test pull_from(port)[1] == 2                 # serve is still there
        @test stop_serve(server, task) == 2
    end

    @testset "no domain filter is refused end to end" begin
        @test_throws ErrorException run_transfer(
            serve_token = TOKEN, pull_token = TOKEN,
            serve_domain = "", pull_domain = ""
        )
    end

    @testset "tampered ciphertext is rejected by the consumer" begin
        seen = Ref{Any}(nothing)
        function tamper(conn)
            ns = CH.random_nonce()
            CH.send_json(conn, Dict("proto" => 2, "nonce" => bytes2hex(ns)))
            req    = CH.recv_json(conn)
            keys   = CH.derive_keys(
                CH.token_key(TOKEN), ns, hex2bytes(req["nonce"])
            )
            sealed = CH.encrypt_payload(keys, Vector{UInt8}("[]"))
            bad    = copy(sealed.ct)
            bad[1] ⊻= 0x01
            CH.send_json(conn, Dict(
                "ok" => true, "iv" => bytes2hex(sealed.iv),
                "mac" => bytes2hex(sealed.mac)
            ))
            CH.send_frame(conn, bad)
            seen[] = CH.recv_json(conn)
        end
        server, port, task = fake_source(tamper)
        wrote = Ref(false)
        writer(args...; kwargs...) = (wrote[] = true; 0)
        msg = thrown_message() do
            CH.pull(
                "brave"; port, token = TOKEN, domain = "x.com", writer,
                running = not_running, log = devnull
            )
        end
        wait(task)
        close(server)
        @test occursin("MAC mismatch", msg)
        @test !wrote[]                                # nothing was written
        @test seen[]["ok"] === false                  # source got a failure ack
        @test !haskey(seen[], "mac")
    end

    @testset "protocol version mismatch is a clear error" begin
        # a v1 source: its challenge announces proto 1
        v1 = conn -> CH.send_json(
            conn, Dict("proto" => 1, "nonce" => bytes2hex(CH.random_nonce()))
        )
        server, port, task = fake_source(v1)
        msg = thrown_message(() -> pull_from(port))
        wait(task)
        close(server)
        @test occursin("source speaks protocol 1", msg)
        @test occursin("this cookiehole speaks 2", msg)
        @test occursin("update both sides", msg)

        # and a v1 consumer talking to a v2 source is refused, not served
        server, port, task = start_serve()
        conn = connect("127.0.0.1", port)
        CH.recv_json(conn)
        CH.send_json(conn, Dict("proto" => 1, "mac" => "", "domain" => "x.com"))
        reply = CH.recv_json(conn)
        close(conn)
        @test reply["ok"] === false
        @test occursin("protocol version mismatch", reply["error"])
        @test pull_from(port)[1] == 2
        @test stop_serve(server, task) == 2
    end

    @testset "serve survives bad connections" begin
        server, port, task = start_serve(connection_timeout = 1)

        # a peer that stalls without sending anything is dropped after the
        # per-connection deadline; the others fail fast
        stalled = connect("127.0.0.1", port)

        conn = connect("127.0.0.1", port)               # closes at once
        close(conn)

        conn = connect("127.0.0.1", port)               # garbage, not a frame
        write(conn, "GET / HTTP/1.1\r\n\r\n")
        close(conn)

        conn = connect("127.0.0.1", port)               # a frame, not JSON
        CH.recv_json(conn)
        CH.send_frame(conn, "this is not json")
        close(conn)

        conn = connect("127.0.0.1", port)               # valid JSON, no fields
        CH.recv_json(conn)
        CH.send_json(conn, Dict("hello" => "world"))
        @test CH.recv_json(conn)["ok"] === false
        close(conn)

        conn = connect("127.0.0.1", port)               # a malformed nonce
        CH.recv_json(conn)
        CH.send_json(conn, Dict(
            "proto" => 2, "nonce" => "zz", "domain" => "x.com",
            "persist" => true, "mac" => ""
        ))
        reply = CH.recv_json(conn)
        @test occursin("nonce", reply["error"])
        close(conn)

        conn = connect("127.0.0.1", port)               # wrong MAC
        CH.recv_json(conn)
        CH.send_json(conn, Dict(
            "proto" => 2, "nonce" => "00" ^ 32, "domain" => "x.com",
            "persist" => true, "mac" => "00" ^ 32
        ))
        reply = CH.recv_json(conn)
        @test occursin("authentication failed", reply["error"])
        close(conn)

        n, cookies = pull_from(port)                    # then a good pull
        @test n == 2
        @test stop_serve(server, task) == 2  # serve returns the count
        close(stalled)
    end

    @testset "only a MAC'd, successful ack counts as a transfer" begin
        server, port, task = start_serve()
        ok(keys, n)  = Dict(
            "ok" => true, "written" => n, "dry_run" => false,
            "mac" => bytes2hex(CH.ack_mac(keys, n, false))
        )
        # a failure ack, a forged MAC, a count the MAC does not cover, a MAC'd
        # dry run, and no ack at all: none ends serve
        failure(keys, n) = Dict("ok" => false, "error" => "disk full")
        forged(keys, n)  = merge(ok(keys, n), Dict("mac" => "00" ^ 32))
        inflated(keys, n) = merge(ok(keys, n), Dict("written" => n + 5))
        dry(keys, n) = Dict(
            "ok" => true, "written" => n, "dry_run" => true,
            "mac" => bytes2hex(CH.ack_mac(keys, n, true))
        )
        none(keys, n) = Dict()
        for ack in (failure, forged, inflated, dry, none)
            raw_consumer(port, ack)
            @test !istaskdone(task)
        end
        @test pull_from(port)[1] == 2
        @test stop_serve(server, task) == 2
    end

    @testset "a failing writer sends a failure ack and does not count" begin
        server, port, task = start_serve()
        writer(args...; kwargs...) = error("cookie database is locked")
        msg = thrown_message() do
            CH.pull(
                "brave"; port, token = TOKEN, domain = "x.com", writer,
                running = not_running, log = devnull
            )
        end
        @test occursin("locked", msg)
        @test !istaskdone(task)                       # not a success
        @test pull_from(port)[1] == 2
        @test stop_serve(server, task) == 2
    end

    @testset "serve times out when no consumer completes a transfer" begin
        server = listen(getaddrinfo("127.0.0.1"), 0)
        t0  = time()
        msg = thrown_message() do
            CH.serve(
                "brave"; server, token = TOKEN, domain = "x.com", reader,
                timeout = 1, log = devnull
            )
        end
        @test msg == "no consumer completed a transfer within 1 s"
        @test 0.9 < time() - t0 < 10
        @test !isopen(server)                         # the timeout closed it

        server = listen(getaddrinfo("127.0.0.1"), 0)  # persistent: returns 0
        n = CH.serve(
            "brave"; server, token = TOKEN, domain = "x.com", reader,
            once = false, timeout = 1, log = devnull
        )
        @test n == 0
    end

    @testset "serve with a timeout still serves in time" begin
        server, port, task = start_serve(timeout = 30)
        @test pull_from(port)[1] == 2
        @test fetch(task) == 2
        close(server)

        server, port, task = start_serve(timeout = 0)  # 0: no limit
        @test pull_from(port)[1] == 2
        @test fetch(task) == 2
        close(server)

        server, port, task = start_serve(timeout = nothing)
        @test pull_from(port)[1] == 2
        @test fetch(task) == 2
        close(server)
    end

    @testset "a dry-run pull does not end serve" begin
        server, port, task = start_serve()
        wrote = Ref(false)
        writer(args...; kwargs...) = (wrote[] = true; 0)
        n = CH.pull(
            "brave"; port, token = TOKEN, domain = "x.com", dry_run = true,
            writer, running = (b; base) -> true, log = devnull
        )
        @test n == 2                                  # listed, not written
        @test !wrote[]
        sleep(0.2)
        @test !istaskdone(task)                       # still serving
        n, cookies = pull_from(port)                  # a real pull completes it
        @test n == 2 && length(cookies) == 2
        @test stop_serve(server, task) == 2
    end

    @testset "once = false keeps serving" begin
        server, port, task = start_serve(once = false)
        @test pull_from(port)[1] == 2
        @test pull_from(port)[1] == 2
        sleep(0.2)
        @test !istaskdone(task)
        @test stop_serve(server, task) == 2           # last count, no error
    end

    # A file log is buffered; the lines must reach it while serve waits.
    @testset "serve's log reaches a file while it runs" begin
        path = tempname()
        open(path, "w") do log
            server, port, task = start_serve(; log)
            seen(text) = () -> occursin(text, read(path, String))
            @test timedwait(seen("cookiehole: serving brave"), 5.0) === :ok
            @test pull_from(port)[1] == 2
            @test fetch(task) == 2
            @test seen("consumer wrote 2 cookie(s)")()
            close(server)
        end
        rm(path)
    end

    @testset "pull refuses while the browser is running" begin
        # no server needed: the check happens before connecting
        refused = thrown_message() do
            pull_from(1; running = (b; base) -> true)
        end
        @test occursin("quit brave on this machine first", refused)
        @test occursin("--allow-running", refused)

        seen = Ref{Any}(nothing)
        function running(browser; base)
            seen[] = (browser, base)
            return true
        end
        msg = thrown_message(() -> pull_from(1; running, base = "/some/base"))
        @test msg !== nothing
        @test seen[] == ("brave", "/some/base")

        # allow_running and dry_run skip the check
        server, port, task = start_serve(once = false)
        always = (b; base) -> true
        @test pull_from(port; running = always, allow_running = true)[1] == 2
        @test pull_from(port; running = always, dry_run = true)[1] == 2
        @test stop_serve(server, task) == 2
    end

end

include("nsm.jl")
include("routes.jl")
