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
        canonical           = "https://eit-gbi.github.io/CookieHole.jl",
        edit_link           = "main",
        assets              = String[],
        size_threshold_warn = 200 * 1024,
        size_threshold      = 400 * 1024
    ),
    pages    = [
        "Home"                   => "index.md",
        "Transferring a login"   => "usage.md",
        "Using nsm"              => "nsm.md",
        "Command-line reference" => "cli.md",
        "Using the library"      => "library.md",
        "Security and protocol"  => "security.md",
        "API reference"          => "api.md"
    ]
)

deploydocs(repo = "github.com/EIT-GBI/CookieHole.jl", devbranch = "main")
