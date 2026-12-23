-- expect-status: 1
-- expect-stderr: @es-client
-- Scripts run in a sandbox without access to files, processes or the FFI.
assert(io == nil, "io is reachable")
assert(require == nil, "require is reachable")
assert(dofile == nil, "dofile is reachable")
assert(loadfile == nil, "loadfile is reachable")
assert(loadstring == nil, "loadstring is reachable")
assert(load == nil, "load is reachable")
assert(ffi == nil, "ffi is reachable")
assert(jit == nil, "jit is reachable")
assert(debug == nil, "debug is reachable")
assert(package == nil, "package is reachable")
assert(os.execute == nil, "os.execute is reachable")
assert(os.exit == nil, "os.exit is reachable")
assert(os.remove == nil, "os.remove is reachable")
assert(type(os.time()) == "number")
assert(string.format("%d", 7) == "7")

function moones.events ()
    return {
        ES_EVENT_TYPE_NOTIFY_EXEC,
    }
end

function moones.handler (message)
    return 0
end
