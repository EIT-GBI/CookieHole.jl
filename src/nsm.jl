#______________________________________________________________________________
# nsm rendezvous: drive the `nsm` binary to pair a source with a consumer.
#
# `nsm` (https://github.com/JBlaschke/nsm_rs) is a broker that pairs a
# published service with a claiming client by a shared rendezvous key. It never
# carries data: it only tells the consumer the `host:port` of the source's
# service. CookieHole runs the `nsm` binary as child processes, drains their
# output for their whole life (so they can never block on a full pipe), and
# keeps the captured stderr for error messages.

"""
TCP port a CookieHole-started nsm broker listens on by default.
"""
const DEFAULT_BROKER_PORT = 9778

"""
The request [`probe_broker`](@ref) sends: a harmless read of a key nobody owns.
A live broker answers with a JSON object that has a `"type"` field.
"""
const PROBE_REQUEST = Dict{String,Any}(
    "type" => "store_by_key", "rendezvous" => "cookiehole-probe",
    "party_id" => nothing, "op" => "get", "key" => "nsm_mesh_data"
)

"""
Text nsm prints to stderr when a broker has no service under a claimed key.
"""
const NSM_NO_SERVICE = "no service available"

"""
Text nsm prints to stderr once a published service is registered.
"""
const NSM_REGISTERED = "service registered"

"""
    rendezvous_key(token) -> String

The nsm rendezvous key for a shared `token`: `"cookiehole-"` followed by the
first 40 hex characters of `HMAC-SHA256(token, "cookiehole rendezvous")`. The
derivation is one-way, so the broker never learns the token, and the result is
within nsm's key rules (1-64 characters of `A-Z a-z 0-9 . _ - : /`). Throws an
`ArgumentError` for `nothing` or an empty token.
"""
function rendezvous_key(token)
    if token === nothing || isempty(token)
        throw(ArgumentError("the nsm route needs a token to derive its key"))
    end
    mac = hmac_sha256(
        Vector{UInt8}(token), Vector{UInt8}("cookiehole rendezvous")
    )
    return "cookiehole-" * bytes2hex(mac)[1:40]
end

"""
    split_hostport(s) -> (host::String, port::Int)

Split `"host:port"`, `"1.2.3.4:port"` or `"[::1]:port"` into the host (without
brackets) and the port. Throws an `ArgumentError` for anything else, including
an unbracketed IPv6 address, an empty host or a port outside 1-65535.
"""
function split_hostport(s::AbstractString)
    text = strip(s)
    if startswith(text, "[")
        bracket = findfirst("]:", text)
        bracket === nothing && throw(ArgumentError(
            "expected [host]:port, got \"$s\""
        ))
        host = text[2:first(bracket)-1]
        rest = text[last(bracket)+1:end]
    else
        colon = findlast(':', text)
        colon === nothing && throw(ArgumentError(
            "expected host:port, got \"$s\""
        ))
        host = text[1:colon-1]
        rest = text[colon+1:end]
        if occursin(':', host)
            throw(ArgumentError(
                "ambiguous address \"$s\"; write IPv6 hosts as [host]:port"
            ))
        end
    end
    isempty(host) && throw(ArgumentError("no host in \"$s\""))
    port = tryparse(Int, rest)
    if port === nothing || !(1 <= port <= 65535)
        throw(ArgumentError("invalid port \"$rest\" in \"$s\""))
    end
    return String(host), port
end

"""
    join_hostport(host, port) -> String

The inverse of [`split_hostport`](@ref): `host:port`, with an IPv6 `host`
wrapped in brackets.
"""
function join_hostport(host, port::Integer)
    h = string(host)
    return occursin(':', h) ? "[$h]:$port" : "$h:$port"
end

"""
    ip_version(address) -> Int

`4` or `6`, the IP version of the textual (or `IPAddr`) `address`, for nsm's
`--ip-version`. Throws when `address` is not an IP address.
"""
function ip_version(address)
    ip = try
        address isa IPAddr ? address : parse(IPAddr, string(address))
    catch
        throw(ArgumentError("not an IP address: \"$address\""))
    end
    return ip isa IPv6 ? 6 : 4
end

"""
    probe_broker(broker; timeout = 5) -> IPAddr

Check that an nsm broker answers at `broker` (`"host:port"`): connect, send a
harmless request and require a JSON object with a `"type"` field in reply.
Returns the *local* address of the probe socket (`getsockname`), i.e. the
address this host uses to reach the broker, which is what [`serve`](@ref)
advertises and what nsm's `-i` takes.

The connect and the exchange run in a task with a deadline of `timeout`
seconds, since `connect` can hang on an unroutable address. Throws an error
naming the broker on refusal, timeout, or a reply that is not from nsm.
"""
function probe_broker(broker::AbstractString; timeout::Real = 5)
    host, port = split_hostport(broker)
    sock       = Ref{Any}(nothing)
    abandoned  = Ref(false)
    task       = @async try
        conn = connect(host, port)
        sock[] = conn
        if abandoned[]
            close(conn)
            error("abandoned")
        end
        try
            send_json(conn, PROBE_REQUEST)
            reply = recv_json(conn)
            return (reply, getsockname(conn)[1])
        finally
            close(conn)
        end
    catch err
        return err
    end
    done = timedwait(() -> istaskdone(task), Float64(timeout); pollint = 0.02)
    if done != :ok
        abandoned[] = true
        sock[] === nothing || close(sock[])
        error("no nsm broker answering at $broker (no reply in $timeout s)")
    end
    result = fetch(task)
    if result isa Exception
        error(
            "no nsm broker answering at $broker (",
            sprint(showerror, result), ")"
        )
    end
    reply, local_ip = result
    if !(reply isa AbstractDict && haskey(reply, "type"))
        error("no nsm broker answering at $broker (unexpected reply)")
    end
    return local_ip
end

"""
    pick_local_address() -> IPAddr

The unique non-loopback IPv4 address of this host, for a broker CookieHole
starts itself. Throws, listing the candidates and suggesting `--address`, when
there are none or several.
"""
function pick_local_address()
    found = getipaddrs(IPv4; loopback = false)
    length(found) == 1 && return only(found)
    listed = isempty(found) ? "none" : join(found, ", ")
    error(
        "cannot choose a local address automatically (candidates: ", listed,
        "); pass --address"
    )
end

#______________________________________________________________________________
# Child processes.
#

"""
    NsmProcess

A running `nsm` child process. `proc` is the `Process`; `errlines` holds the
stderr lines captured so far (guarded by `lock`, filled by a background task);
`lines` receives each stdout line; `drains` are the two background tasks that
read the pipes until the child exits. Stop it with [`stop!`](@ref).
"""
struct NsmProcess
    proc::Base.Process
    errlines::Vector{String}
    lock::ReentrantLock
    lines::Channel{String}
    drains::Vector{Task}
end

"""
    stderr_text(p) -> String

The stderr output captured from `p` so far.
"""
function stderr_text(p::NsmProcess)
    lock(p.lock) do
        return join(p.errlines, "\n")
    end
end

"""
    exited(p) -> Bool

Whether the child process of `p` has exited.
"""
exited(p::NsmProcess) = !process_running(p.proc)

"""
    stop!(p) -> Nothing

Terminate the child of `p` (SIGTERM, then SIGKILL if it lingers) and wait for
it. Idempotent, and never throws.
"""
function stop!(p::NsmProcess)
    try
        if process_running(p.proc)
            kill(p.proc)
            timedwait(() -> exited(p), 5.0; pollint = 0.02)
        end
        if process_running(p.proc)
            kill(p.proc, Base.SIGKILL)
            timedwait(() -> exited(p), 5.0; pollint = 0.02)
        end
        timedwait(() -> all(istaskdone, p.drains), 2.0; pollint = 0.02)
    catch
    end
    return nothing
end

"""
    spawn_nsm(nsm, args) -> NsmProcess

Start `nsm args...` with its stdout and stderr drained by background tasks.
Throws if the binary cannot be run.
"""
function spawn_nsm(nsm::AbstractString, args::Vector{String})
    out = Pipe()
    err = Pipe()
    proc = try
        run(pipeline(Cmd([nsm; args]); stdout = out, stderr = err); wait = false)
    catch e
        close(out)
        close(err)
        error("cannot run nsm (\"$nsm\"): ", sprint(showerror, e))
    end
    close(out.in)
    close(err.in)

    errlines = String[]
    guard    = ReentrantLock()
    lines    = Channel{String}(Inf)
    out_task = @async begin
        try
            for line in eachline(out)
                put!(lines, line)
            end
        catch
        end
    end
    err_task = @async begin
        try
            for line in eachline(err)
                lock(guard) do
                    push!(errlines, line)
                end
            end
        catch
        end
    end
    return NsmProcess(proc, errlines, guard, lines, [out_task, err_task])
end

"""
    wait_nsm(p, ready, timeout) -> Symbol

Wait up to `timeout` seconds until `ready()` is true or the child of `p`
exits. Returns `:ready`, `:exited` or `:timeout`; `:ready` wins when both hold.
"""
function wait_nsm(p::NsmProcess, ready, timeout::Real)
    timedwait(() -> ready() || exited(p), Float64(timeout); pollint = 0.02)
    ready() && return :ready
    exited(p) && return :exited
    return :timeout
end

"""
    nsm_failure(what, p) -> String

An error message for `what` going wrong with `p`: it includes the exit code
(when it exited) and the stderr captured from nsm.
"""
function nsm_failure(what::AbstractString, p::NsmProcess)
    timedwait(() -> all(istaskdone, p.drains), 2.0; pollint = 0.02)
    text = strip(stderr_text(p))
    why  = exited(p) ? "nsm exited with code $(p.proc.exitcode)" : "timed out"
    return string(what, " (", why, ")", isempty(text) ? "" : ":\n$text")
end

#______________________________________________________________________________
# Broker, publish, claim.
#

"""
    start_broker(address, port; nsm = "nsm", timeout = 10) -> NsmProcess

Start an nsm broker (`nsm listen`) bound to `address:port` and wait until it
answers [`probe_broker`](@ref). Throws, with nsm's stderr, if the process exits
first or does not come up within `timeout` seconds; the child is stopped
before the error is thrown. Stop the broker with [`stop!`](@ref).
"""
function start_broker(
            address, port::Integer; nsm::AbstractString = "nsm",
            timeout::Real = 10
        )
    addr = string(address)
    p    = spawn_nsm(nsm, [
        "listen", "--bind-port", string(port), "-i", addr,
        "--ip-version", string(ip_version(address))
    ])
    where_ = join_hostport(addr, port)
    try
        deadline = time() + timeout
        while true
            exited(p) && error(nsm_failure("nsm broker did not start", p))
            ok = try
                probe_broker(where_; timeout = 1)
                true
            catch
                false
            end
            ok && return p
            time() < deadline || error(nsm_failure(
                "nsm broker did not answer at $where_ in $timeout s", p
            ))
            sleep(0.1)
        end
    catch
        stop!(p)
        rethrow()
    end
end

"""
    publish(broker, service_port, key, address; nsm = "nsm", timeout = 10)
        -> NsmProcess

Offer the local service on `service_port` to `broker` (`"host:port"`) under the
rendezvous `key`, advertising `address`, and wait for nsm to confirm the
registration. The returned process must stay alive while the service is
offered; stop it with [`stop!`](@ref). Throws, with nsm's stderr, if the child
exits first or `timeout` seconds pass (the child is stopped first).
"""
function publish(
            broker::AbstractString, service_port::Integer,
            key::AbstractString, address;
            nsm::AbstractString = "nsm", timeout::Real = 10
        )
    p = spawn_nsm(nsm, [
        "publish", String(broker), "--service-port", string(service_port),
        "--key", String(key), "-i", string(address),
        "--ip-version", string(ip_version(address))
    ])
    try
        registered() = occursin(NSM_REGISTERED, stderr_text(p))
        state = wait_nsm(p, registered, timeout)
        state == :ready && return p
        error(nsm_failure("nsm could not publish to $broker", p))
    catch
        stop!(p)
        rethrow()
    end
end

"""
    claim(broker, key, address; nsm = "nsm", timeout = 120)
        -> (host::String, port::Int, proc::NsmProcess)

Ask `broker` (`"host:port"`) for the service published under `key`, as the
local `address`, and return its `host`, `port` and the running claim `proc`
(keep it alive while connecting; stop it with [`stop!`](@ref)).

While no service is published under `key`, retry about once a second until
`timeout` seconds have passed, so the consumer may start before the source;
then throw "no source published under this token". Any other failure throws at
once with nsm's stderr.
"""
function claim(
            broker::AbstractString, key::AbstractString, address;
            nsm::AbstractString = "nsm", timeout::Real = 120
        )
    args     = [
        "claim", String(broker), "--key", String(key), "-i", string(address),
        "--ip-version", string(ip_version(address))
    ]
    deadline = time() + timeout
    while true
        p = spawn_nsm(nsm, args)
        try
            state = wait_nsm(p, () -> isready(p.lines), deadline - time())
            if state == :exited
                timedwait(() -> all(istaskdone, p.drains), 2.0; pollint = 0.02)
                if isready(p.lines)
                    state = :ready
                elseif !occursin(NSM_NO_SERVICE, stderr_text(p))
                    error(nsm_failure("nsm claim failed", p))
                end
            end
            if state == :ready
                host, port = split_hostport(take!(p.lines))
                return host, port, p
            end
        catch
            stop!(p)
            rethrow()
        end
        stop!(p)
        if time() >= deadline
            error(
                "no source published under this token at $broker within ",
                "$timeout s"
            )
        end
        sleep(min(1.0, max(0.0, deadline - time())))
    end
end
