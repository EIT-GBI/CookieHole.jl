# Tests for the CLI layer that do not need a browser, the OS keyring, or a
# network peer: the option-plumbing helpers (`resolve_token`, `parse_until`)
# that run before any socket is opened or key derived. The protocol itself is
# covered by the library's loopback round-trip test.
#
# Run with:  julia --project=app app/test/runtests.jl

using Test
using Dates

include(joinpath(@__DIR__, "..", "src", "CookieHoleApp.jl"))
using .CookieHoleApp
const A = CookieHoleApp

@testset "CookieHoleApp CLI" begin

    @testset "resolve_token" begin
        withenv("COOKIEHOLE_TOKEN" => nothing) do
            @test A.resolve_token("explicit", false) == "explicit"
            @test A.resolve_token("", true) === nothing          # --insecure opts out
            @test_throws ErrorException A.resolve_token("", false)
        end
        withenv("COOKIEHOLE_TOKEN" => "from-env") do
            @test A.resolve_token("", false) == "from-env"       # env fallback
            @test A.resolve_token("override", false) == "override" # option wins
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

end
