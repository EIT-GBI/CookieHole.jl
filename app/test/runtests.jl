# Tests for the CLI layer that do not need a browser, the OS keyring, or a
# network peer: the option-plumbing helpers (`resolve_token`, `resolve_broker`,
# `parse_until`, `nothing_if_empty`, `readable`) that run before any socket is
# opened or key derived, and the `token` and route-refusing commands. The
# protocol itself is covered by the library's loopback round-trip tests.
#
# Run with:  julia --project=app app/test/runtests.jl

using Test
using Dates

include(joinpath(@__DIR__, "..", "src", "CookieHoleApp.jl"))
using .CookieHoleApp
const A = CookieHoleApp

# The message of the exception `f` throws, or `nothing` if it returns.
function thrown_message(f)
    try
        f()
    catch err
        return sprint(showerror, err)
    end
    return nothing
end

# What the `token` command prints on stdout; also checks it returns 0.
function captured_token()
    return mktemp() do path, io
        redirect_stdout(io) do
            @test A.token() == 0
        end
        flush(io)
        read(path, String)
    end
end

@testset "CookieHoleApp CLI" begin

    @testset "resolve_token" begin
        withenv("COOKIEHOLE_TOKEN" => nothing) do
            @test A.resolve_token("explicit", false) == "explicit"
            @test A.resolve_token("", true) === nothing     # --insecure
            @test_throws ErrorException A.resolve_token("", false)
        end
        withenv("COOKIEHOLE_TOKEN" => "from-env") do
            @test A.resolve_token("", false) == "from-env"  # env fallback
            @test A.resolve_token("set", false) == "set"    # option wins
        end
    end

    @testset "resolve_broker" begin
        withenv("COOKIEHOLE_BROKER" => nothing) do
            @test A.resolve_broker("h:1", false) == "h:1"   # --broker
            @test A.resolve_broker("", false) === nothing   # neither
            @test A.resolve_broker("", true) === nothing    # --direct
            @test_throws ErrorException A.resolve_broker("h:1", true)
        end
        withenv("COOKIEHOLE_BROKER" => "env-host:2") do
            @test A.resolve_broker("", false) == "env-host:2"   # env var
            @test A.resolve_broker("h:1", false) == "h:1"       # option wins
            @test A.resolve_broker("", true) === nothing        # --direct wins
        end
        withenv("COOKIEHOLE_BROKER" => "") do
            @test A.resolve_broker("", false) === nothing       # empty = unset
        end
    end

    @testset "parse_until" begin
        @test A.parse_until("") === nothing
        @test A.parse_until("2030-01-01T00:00:00") == DateTime(2030, 1, 1)
        @test A.parse_until("2030-01-01T00:00:00Z") == DateTime(2030, 1, 1)
        @test_throws ErrorException A.parse_until("not-a-date")
    end

    @testset "nothing_if_empty" begin
        @test A.nothing_if_empty("") === nothing
        @test A.nothing_if_empty("/some/dir") == "/some/dir"
    end

    @testset "readable" begin
        @test A.readable(() -> 7) == 7
        msg = thrown_message(() -> A.readable(() -> throw(ArgumentError("x"))))
        @test msg == "x"                                # no type prefix
        @test_throws KeyError A.readable(() -> throw(KeyError(1)))
    end

    @testset "token command" begin
        first  = captured_token()
        second = captured_token()
        @test occursin(r"^[0-9a-f]{64}\n$", first)
        @test first != second                           # fresh each time
    end

    @testset "route errors" begin
        # pull with no broker, no environment and no --direct is refused
        withenv(
                    "COOKIEHOLE_BROKER" => nothing,
                    "COOKIEHOLE_TOKEN" => "a-test-token-0123456789"
                ) do
            msg = thrown_message(() -> A.pull("brave"; domain = "x.com"))
            @test occursin("no broker: pass --broker", msg)
            @test occursin("--direct for an SSH tunnel", msg)
        end

        # a short token reaches the user as a plain message
        withenv("COOKIEHOLE_BROKER" => nothing) do
            for cmd in (A.serve, A.pull)
                msg = thrown_message() do
                    cmd(
                        "brave"; token = "short", direct = true,
                        domain = "x.com"
                    )
                end
                @test occursin("shorter than 16 characters", msg)
                @test occursin("cookiehole token", msg)
                @test !occursin("ArgumentError", msg)
            end
        end

        # --direct and --broker exclude each other
        msg = thrown_message() do
            A.pull(
                "brave"; token = "a-test-token-0123456789", direct = true,
                broker = "h:1"
            )
        end
        @test occursin("mutually exclusive", msg)
    end

end
