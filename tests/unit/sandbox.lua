-- The script runs without files, processes, the FFI or the debug library, and
-- can't change the globals or libraries it shares with MoonES.
assert(io == nil and require == nil and dofile == nil and loadfile == nil and loadstring == nil and load == nil)
assert(ffi == nil and jit == nil and debug == nil and package == nil and setfenv == nil and getfenv == nil)
assert(setmetatable == nil and getmetatable == nil and rawget == nil and rawset == nil and newproxy == nil and collectgarbage == nil)
assert(os.execute == nil and os.exit == nil and os.remove == nil and os.rename == nil and os.getenv == nil and os.tmpname == nil)
assert(type(os.time()) == "number")
assert(string.format("%d", 7) == "7")
assert(("abc"):upper() == "ABC")
assert(math.floor(1.5) == 1)

-- globals and libraries are read-only
assert(not pcall(function () x = 1 end))
assert(not pcall(function () print = nil end))
assert(not pcall(function () math.floor = nil end))
assert(not pcall(function () string.format = nil end))
assert(not pcall(function () moones.foo = 1 end))
assert(not pcall(function () moones.fallback = "maybe" end))
assert(not pcall(function () moones.handler = 1 end))
_ = "discard is allowed"

-- iteration over libraries still works
local count = 0
for _ in pairs(math) do count = count + 1 end
assert(count > 10, "pairs(math) is empty")
assert(next(string) ~= nil)

-- constants
assert(ES_EVENT_TYPE_AUTH_EXEC == 0 and ES_EVENT_TYPE_AUTH_OPEN == 1 and ES_EVENT_TYPE_NOTIFY_EXEC == 9)
assert(ES_AUTH_RESULT_ALLOW == 0 and ES_AUTH_RESULT_DENY == 1)
assert(ES_EVENT_TYPE_NOTIFY_TCC_MODIFY ~= nil, "macOS 15.4 event missing")
assert(FREAD == 1 and FWRITE == 2)
assert(NOT_A_CONSTANT == nil)
assert(moones.event_name(ES_EVENT_TYPE_NOTIFY_EXEC) == "ES_EVENT_TYPE_NOTIFY_EXEC")

function moones.events() return { ES_EVENT_TYPE_NOTIFY_EXEC } end
function moones.handler() end
assert(not pcall(function () function moones.handler() end end), "handler set twice")
moones.mute_self = false
moones.single_client = true
