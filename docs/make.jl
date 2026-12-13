using CookieHole
using Documenter

DocMeta.setdocmeta!(
    CookieHole, :DocTestSetup, :(using CookieHole); recursive = true
)

makedocs(
    modules  = [CookieHole],
    authors  = "Johannes Blaschke",
    sitename = "CookieHole.jl",
    format   = Documenter.HTML(
        canonical = "https://eit-gbi.github.io/cookie-hole", edit_link = "main",
        assets = String[]
    ),
    pages    = [
        "Home"                   => "index.md",
        "Transferring a login"   => "usage.md",
        "Command-line reference" => "cli.md",
        "Using the library"      => "library.md",
        "Security and protocol"  => "security.md",
        "API reference"          => "api.md"
    ]
)

deploydocs(repo = "github.com/EIT-GBI/cookie-hole", devbranch = "main")
