#______________________________________________________________________________
# Tests for the nsm route of serve/pull (and its refusals).
#
# The refusal tests always run. The transfers need the `nsm` binary: set
# COOKIEHOLE_TEST_NSM to its path (or put it on PATH). Setting
# COOKIEHOLE_TEST_BROKER (host:port) adds a transfer through that broker.
# They reuse the helpers of runtests.jl (reader, JAR, TOKEN, not_running) and
# free_port of nsm.jl.

# The `nsm` processes running now, from `pgrep -f`.
function nsm_children()
    out = try
        read(ignorestatus(`pgrep -f "nsm (listen|publish|claim)"`), String)
    catch
        ""
    end
    return split(strip(out))
end

# The text written to an IOBuffer so far.
logtext(io::IOBuffer) = String(io.data[1:io.size])

# Whether a broker answers at `broker` ("host:port").
function broker_up(broker)
    try
        CH.probe_broker(broker; timeout = 2)
        return true
    catch
        return false
    end
end

# `serve` on the nsm route in a task: loopback, an ephemeral port, injected
# reader. `kwargs` choose the broker.
function nsm_serve(; token = TOKEN, log = devnull, kwargs...)
    return @async CH.serve(
        "brave";
        token, domain = "x.com", reader, port = 0, address = "127.0.0.1",
        persist_until = DateTime(2029, 6, 1), timeout = 60, log, kwargs...
    )
end

# `pull` on the nsm route with an injected writer; returns the count and the
# cookies the writer received.
function nsm_pull(broker, nsm; token = TOKEN, kwargs...)
    captured = Ref{Any}(nothing)
    function writer(browser, cookies; profile, base, allow_running, backup)
        captured[] = cookies
        return length(cookies)
    end
    n = CH.pull(
        "brave";
        broker, nsm, token, domain = "x.com", writer, running = not_running,
        timeout = 30, log = devnull, kwargs...
    )
    return n, captured[]
end

# Check what a transfer should have moved: two x.com cookies, session ones
# persisted.
function check_cookies(n, cookies)
    @test n == 2
    @test sort([c.host for c in cookies]) == ["x.com", "x.com"]
    sid = only(c for c in cookies if c.name == "sid")
    @test sid.expires == DateTime(2029, 6, 1)
end

@testset "routes" verbose = true begin
    @testset "the nsm route needs a token" begin
        for token in (nothing, "")
            @test_throws ArgumentError CH.serve(
                "brave"; broker = "127.0.0.1:1", token, domain = "x.com",
                log = devnull
            )
            @test_throws ArgumentError CH.serve(
                "brave"; start_broker = true, token, domain = "x.com",
                log = devnull
            )
            @test_throws ArgumentError CH.pull(
                "brave"; broker = "127.0.0.1:1", token, domain = "x.com",
                running = not_running, log = devnull
            )
        end
        @test_throws ArgumentError CH.serve(
            "brave"; broker = "127.0.0.1:1", start_broker = true,
            token = TOKEN, domain = "x.com", log = devnull
        )
        msg = thrown_message() do
            CH.pull(
                "brave"; broker = "127.0.0.1:1", token = nothing,
                running = not_running, log = devnull
            )
        end
        @test occursin("needs a token", msg)
    end

    @testset "pull checks the browser before any network activity" begin
        port = free_port()
        msg  = thrown_message() do
            CH.pull(
                "brave"; broker = "127.0.0.1:$port", token = TOKEN,
                running = (b; base) -> true, log = devnull
            )
        end
        @test occursin("quit brave on this machine first", msg)
    end

    @testset "a dead broker address fails fast" begin
        port   = free_port()
        broker = "127.0.0.1:$port"
        t      = @elapsed begin
            msg = thrown_message() do
                CH.serve(
                    "brave"; broker, token = TOKEN, domain = "x.com", reader,
                    port = 0, log = devnull
                )
            end
            @test occursin("no nsm broker answering at $broker", msg)
            msg = thrown_message() do
                CH.pull(
                    "brave"; broker, token = TOKEN, domain = "x.com",
                    running = not_running, log = devnull
                )
            end
            @test occursin("no nsm broker answering at $broker", msg)
        end
        @test t < 8
    end

    nsm = get(ENV, "COOKIEHOLE_TEST_NSM", something(Sys.which("nsm"), ""))
    if isempty(nsm)
        @info "nsm binary not found (set COOKIEHOLE_TEST_NSM); skipping routes"
        @test_skip false
    else
        before = Set(nsm_children())

        @testset "transfer through a broker" begin
            port   = free_port()
            broker = "127.0.0.1:$port"
            proc   = CH.start_broker("127.0.0.1", port; nsm, timeout = 15)
            try
                task = nsm_serve(; broker, nsm)
                n, cookies = nsm_pull(broker, nsm)
                check_cookies(n, cookies)
                @test fetch(task) == 2
            finally
                CH.stop!(proc)
            end
        end

        @testset "serve starts a broker; its log hides the token" begin
            port = free_port()
            log  = IOBuffer()
            task = nsm_serve(;
                start_broker = true, broker_port = port, nsm, log
            )
            ready = timedwait(20.0; pollint = 0.05) do
                occursin("waiting for the consumer", logtext(log))
            end
            @test ready == :ok
            n, cookies = nsm_pull("127.0.0.1:$port", nsm)
            check_cookies(n, cookies)
            @test fetch(task) == 2
            text = logtext(log)
            line = "cookiehole pull brave --broker 127.0.0.1:$port"
            @test occursin(line, text)
            @test occursin("started an nsm broker on 127.0.0.1:$port", text)
            @test occursin("published 127.0.0.1:", text)
            @test occursin("waiting for the consumer", text)
            @test !occursin(TOKEN, text)
            @test !occursin(CH.rendezvous_key(TOKEN), text)
            @test !broker_up("127.0.0.1:$port")      # the broker was stopped
        end

        @testset "pull may start before serve" begin
            port   = free_port()
            broker = "127.0.0.1:$port"
            proc   = CH.start_broker("127.0.0.1", port; nsm, timeout = 15)
            try
                puller = @async nsm_pull(broker, nsm)
                sleep(2)
                @test !istaskdone(puller)
                task = nsm_serve(; broker, nsm)
                n, cookies = fetch(puller)
                check_cookies(n, cookies)
                @test fetch(task) == 2
            finally
                CH.stop!(proc)
            end
        end

        @testset "a stray connection does not end an nsm serve" begin
            port   = free_port()
            broker = "127.0.0.1:$port"
            proc   = CH.start_broker("127.0.0.1", port; nsm, timeout = 15)
            server = listen(ip"127.0.0.1", 0)
            try
                task = nsm_serve(; broker, nsm, server)
                conn = connect("127.0.0.1", getsockname(server)[2])
                write(conn, "GET / HTTP/1.1\r\n\r\n")
                close(conn)
                sleep(0.5)
                @test !istaskdone(task)
                n, cookies = nsm_pull(broker, nsm)
                check_cookies(n, cookies)
                @test fetch(task) == 2
            finally
                close(server)
                CH.stop!(proc)
            end
        end

        @testset "pull times out without a source under its key" begin
            port   = free_port()
            broker = "127.0.0.1:$port"
            proc   = CH.start_broker("127.0.0.1", port; nsm, timeout = 15)
            try
                msg = thrown_message() do
                    nsm_pull(
                        broker, nsm;
                        token = "nobody serves this token", timeout = 3
                    )
                end
                @test occursin("no source published under this token", msg)

                # another token is another key: a served source stays hidden
                task = nsm_serve(; broker, nsm)
                msg  = thrown_message() do
                    nsm_pull(
                        broker, nsm;
                        token = "a different token, sorry", timeout = 3
                    )
                end
                @test occursin("no source published under this token", msg)
                @test !istaskdone(task)
                n, cookies = nsm_pull(broker, nsm)
                check_cookies(n, cookies)
                @test fetch(task) == 2
            finally
                CH.stop!(proc)
            end
        end

        @testset "pull asks again after a dead registration" begin
            port   = free_port()
            broker = "127.0.0.1:$port"
            proc   = CH.start_broker("127.0.0.1", port; nsm, timeout = 15)
            dead   = CH.publish(
                broker, free_port(), CH.rendezvous_key(TOKEN), "127.0.0.1";
                nsm, timeout = 15
            )
            log    = IOBuffer()
            try
                msg = thrown_message() do
                    nsm_pull(broker, nsm; timeout = 7, log)
                end
                @test occursin("no source published under this token", msg)
                @test occursin("the earlier address failed", msg)
                @test occursin("connection refused", msg)
                @test occursin("asking again", logtext(log))
            finally
                CH.stop!(dead)
                CH.stop!(proc)
            end
        end

        @testset "serve cleans up when its timeout fires" begin
            port = free_port()
            msg  = thrown_message() do
                CH.serve(
                    "brave";
                    token = TOKEN, domain = "x.com", reader, port = 0,
                    address = "127.0.0.1", start_broker = true,
                    broker_port = port, nsm, timeout = 2, log = devnull
                )
            end
            @test occursin("no consumer completed a transfer within 2 s", msg)
            @test !broker_up("127.0.0.1:$port")
        end

        external = get(ENV, "COOKIEHOLE_TEST_BROKER", "")
        if !isempty(external)
            @testset "transfer through external broker $external" begin
                # no `address`: the default is the address that reaches it
                task = @async CH.serve(
                    "brave";
                    broker = external, token = TOKEN, domain = "x.com", reader,
                    port = 0, persist_until = DateTime(2029, 6, 1),
                    nsm, timeout = 60, log = devnull
                )
                n, cookies = nsm_pull(external, nsm)
                check_cookies(n, cookies)
                @test fetch(task) == 2
            end
        end

        @testset "no nsm child is left running" begin
            sleep(0.5)
            @test isempty(setdiff(Set(nsm_children()), before))
        end
    end
end
