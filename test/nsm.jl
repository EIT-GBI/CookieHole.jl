#______________________________________________________________________________
# Tests for the nsm wrapper (src/nsm.jl).
#
# The pure tests always run. The tests that drive a real broker need the `nsm`
# binary: set COOKIEHOLE_TEST_NSM to its path (or put it on PATH). Setting
# COOKIEHOLE_TEST_BROKER (host:port) adds a round-trip through that broker.

# A port nothing listens on: bind port 0, read the port, close it.
function free_port(ip = ip"127.0.0.1")
    server = listen(ip, 0)
    port   = getsockname(server)[2]
    close(server)
    return port
end

# Call `f` and return the message of the error it throws ("" if none).
function error_message(f)
    try
        f()
    catch e
        return sprint(showerror, e)
    end
    return ""
end

# Publish a service under `key` through `broker` and claim it back as `address`.
function nsm_roundtrip(nsm, broker, key, address)
    service = listen(ip"127.0.0.1", 0)
    port    = getsockname(service)[2]
    pub     = nothing
    cl      = nothing
    try
        pub = CH.publish(broker, port, key, address; nsm, timeout = 15)
        host, got, cl = CH.claim(broker, key, address; nsm, timeout = 15)
        return host, got, port
    finally
        cl === nothing || CH.stop!(cl)
        pub === nothing || CH.stop!(pub)
        close(service)
    end
end

@testset "nsm" begin
    @testset "rendezvous_key" begin
        k = CH.rendezvous_key("a-secret-token-1234")
        @test k == CH.rendezvous_key("a-secret-token-1234")
        @test startswith(k, "cookiehole-")
        @test length(k) == length("cookiehole-") + 40
        @test occursin(r"^[A-Za-z0-9._:/-]{1,64}$", k)
        @test k != CH.rendezvous_key("another-secret-token")
        @test !occursin("a-secret-token-1234", k)
        @test_throws ArgumentError CH.rendezvous_key("")
        @test_throws ArgumentError CH.rendezvous_key(nothing)
    end

    @testset "split_hostport" begin
        @test CH.split_hostport("1.2.3.4:9778") == ("1.2.3.4", 9778)
        @test CH.split_hostport("broker.example.org:12000") ==
            ("broker.example.org", 12000)
        @test CH.split_hostport("[::1]:9778") == ("::1", 9778)
        @test CH.split_hostport("[fe80::1]:5") == ("fe80::1", 5)
        @test_throws ArgumentError CH.split_hostport("nohost")
        @test_throws ArgumentError CH.split_hostport(":80")
        @test_throws ArgumentError CH.split_hostport("host:")
        @test_throws ArgumentError CH.split_hostport("host:abc")
        @test_throws ArgumentError CH.split_hostport("host:0")
        @test_throws ArgumentError CH.split_hostport("host:70000")
        @test_throws ArgumentError CH.split_hostport("::1:80")
        @test_throws ArgumentError CH.split_hostport("[::1]80")
        @test CH.join_hostport("::1", 5) == "[::1]:5"
        @test CH.join_hostport("1.2.3.4", 5) == "1.2.3.4:5"
    end

    # The result depends on the host's interfaces: either its only non-loopback
    # IPv4 address, or the error that asks for --address.
    @testset "pick_local_address" begin
        candidates = getipaddrs(IPv4; loopback = false)
        if length(candidates) == 1
            a = CH.pick_local_address()
            @test a isa IPv4
            @test a == only(candidates)
            @test !startswith(string(a), "127.")
        else
            msg = error_message(CH.pick_local_address)
            @test occursin("cannot choose a local address automatically", msg)
            @test occursin("pass --address", msg)
        end
    end

    @testset "probe_broker failures" begin
        port = free_port()
        t    = @elapsed msg = error_message(
            () -> CH.probe_broker("127.0.0.1:$port"; timeout = 5)
        )
        @test occursin("no nsm broker answering at 127.0.0.1:$port", msg)
        @test t < 4

        server = listen(ip"127.0.0.1", 0)
        gport  = getsockname(server)[2]
        task   = @async begin
            conn = accept(server)
            write(conn, "GARBAGE GARBAGE GARBAGE")
            close(conn)
        end
        try
            msg = error_message(
                () -> CH.probe_broker("127.0.0.1:$gport"; timeout = 5)
            )
            @test occursin("no nsm broker answering", msg)
        finally
            close(server)
            wait(task)
        end

        # A valid frame that is not an nsm reply is refused too.
        server = listen(ip"127.0.0.1", 0)
        jport  = getsockname(server)[2]
        task   = @async begin
            conn = accept(server)
            CH.recv_json(conn)
            CH.send_json(conn, Dict("hello" => "world"))
            close(conn)
        end
        try
            msg = error_message(
                () -> CH.probe_broker("127.0.0.1:$jport"; timeout = 5)
            )
            @test occursin("no nsm broker answering", msg)
        finally
            close(server)
            wait(task)
        end
    end

    @testset "missing binary" begin
        port = free_port()
        msg  = error_message(
            () -> CH.start_broker(
                "127.0.0.1", port; nsm = "/nonexistent/nsm", timeout = 2
            )
        )
        @test occursin("cannot run nsm", msg)
    end

    nsm = get(ENV, "COOKIEHOLE_TEST_NSM", something(Sys.which("nsm"), ""))
    if isempty(nsm)
        @info "nsm binary not found (set COOKIEHOLE_TEST_NSM); skipping"
        @test_skip false
    else
        @testset "loopback broker" begin
            port   = free_port()
            broker = nothing
            try
                broker = CH.start_broker("127.0.0.1", port; nsm, timeout = 15)
                where_ = "127.0.0.1:$port"
                @test CH.probe_broker(where_) == ip"127.0.0.1"

                key = CH.rendezvous_key("a-test-token-0123456789")
                host, got, svc = nsm_roundtrip(nsm, where_, key, "127.0.0.1")
                @test host == "127.0.0.1"
                @test got == svc

                other = CH.rendezvous_key("nobody-published-this-token")
                t     = @elapsed msg = error_message(
                    () -> CH.claim(where_, other, "127.0.0.1"; nsm, timeout = 3)
                )
                @test occursin("no source published", msg)
                @test 2 < t < 12
            finally
                broker === nothing || CH.stop!(broker)
            end
            @test !process_running(broker.proc)
            CH.stop!(broker)
        end

        broker = get(ENV, "COOKIEHOLE_TEST_BROKER", "")
        if !isempty(broker)
            @testset "external broker $broker" begin
                local_ip = CH.probe_broker(broker)
                key      = CH.rendezvous_key("an-external-test-token")
                host, got, svc = nsm_roundtrip(nsm, broker, key, local_ip)
                @test got == svc
                @test host == string(local_ip)
            end
        end
    end
end
