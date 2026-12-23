--
-- MoonES prelude. Runs before the user's script, in a LuaJIT state of its own.
--
-- Arguments: the generated C declarations and a pointer to the slot where C
-- stores the message being handled. `__schema` is defined by tmp/schema.lua,
-- which the build places in front of this file.
--
-- Scripts never see FFI cdata. They see read-only proxies that:
--   * return nil for fields the message's version doesn't have,
--   * return nil for union members that don't apply (message.event.exec on an
--     open event, rename destinations of the other kind, and so on),
--   * return nil for NULL pointers,
--   * check array bounds and refuse pointer arithmetic,
--   * raise an error when used after the handler that received them returned.
--
-- Returns a table of internal functions for src/lua.c.
--

local cdef, slot = ...

local ffi = require("ffi")
ffi.cdef(cdef)

local C = ffi.C
local schema = __schema
local types = schema.types

local messages = ffi.cast("const es_message_t **", slot)

local traceback = debug.traceback
local bit = bit
local error, getmetatable, pcall, setmetatable, tonumber, tostring, type, xpcall = error, getmetatable, pcall, setmetatable, tonumber, tostring, type, xpcall
local newproxy = newproxy
local string_format = string.format

-- Constants ------------------------------------------------------------------

local function constant(name)
    local ok, value = pcall(function () return C[name] end)
    if ok and type(value) == "number" then
        return value
    end
    return nil
end

local ES_EVENT_TYPE_LAST = assert(constant("ES_EVENT_TYPE_LAST"), "ES_EVENT_TYPE_LAST is not declared")
local ES_EVENT_TYPE_AUTH_OPEN = assert(constant("ES_EVENT_TYPE_AUTH_OPEN"))
local ES_ACTION_TYPE_AUTH = assert(constant("ES_ACTION_TYPE_AUTH"))
local ES_AUTH_RESULT_ALLOW = assert(constant("ES_AUTH_RESULT_ALLOW"))
local ES_AUTH_RESULT_DENY = assert(constant("ES_AUTH_RESULT_DENY"))

-- Event type number -> es_events_t member name
local event_members = {}
local event_names = {}
for name, member in pairs(schema.events) do
    local value = constant(name)
    if value then
        event_members[value] = member
        event_names[value] = name
    end
end

-- Kernel open(2) flags used by es_event_open_t.fflag and AUTH_OPEN answers.
-- They are macros in <sys/fcntl.h>, so they don't survive preprocessing.
local extra_constants = {
    FREAD = 0x00000001,
    FWRITE = 0x00000002,
    FNONBLOCK = 0x00000004,
    FAPPEND = 0x00000008,
    FASYNC = 0x00000040,
    FFSYNC = 0x00000080,
    FHASLOCK = 0x00004000,
    FNOCACHE = 0x00040000,
    FNOFOLLOW = 0x00000100,
    FCREAT = 0x00000200,
    FTRUNC = 0x00000400,
    FEXCL = 0x00000800,
    FNDELAY = 0x00000004,
    FSINGLE_WRITER = 0x00004000,
    PROX_FDTYPE_ATALK = 0,
    PROX_FDTYPE_VNODE = 1,
    PROX_FDTYPE_SOCKET = 2,
    PROX_FDTYPE_PSHM = 3,
    PROX_FDTYPE_PSEM = 4,
    PROX_FDTYPE_KQUEUE = 5,
    PROX_FDTYPE_PIPE = 6,
    PROX_FDTYPE_FSEVENTS = 7,
    PROX_FDTYPE_NETPOLICY = 9,
    PROX_FDTYPE_CHANNEL = 10,
    PROX_FDTYPE_NEXUS = 11,
}

-- Message state --------------------------------------------------------------

local current = {
    generation = 0,
    version = 0,
    active = false,
}

local function check_live(info)
    if info.generation ~= current.generation or not current.active then
        error("message used after its handler returned", 3)
    end
end

-- Proxies --------------------------------------------------------------------

local INFO = setmetatable({}, { __mode = "k" })

local convert                       -- forward declaration

local Struct = {}
local Array = {}
local Token = {}
local Opaque = {}

local prototypes = setmetatable({}, { __mode = "k" })

-- Creates a userdata proxy whose behaviour is `meta` (shared per meta table).
local function make(meta, info)
    local prototype = prototypes[meta]
    if not prototype then
        prototype = newproxy(true)
        local mt = getmetatable(prototype)
        for k, v in pairs(meta) do mt[k] = v end
        mt.__metatable = false
        prototypes[meta] = prototype
    end
    local proxy = newproxy(prototype)
    INFO[proxy] = info
    return proxy
end

local function address(cd)
    return tostring(cd):match("0x%x+") or "?"
end

local function is_null(cd)
    return cd == nil
end

-- Selects the member of a union that the surrounding struct says is valid.
-- Keys are schema type names of unions; values take the union's parent info
-- and return the valid member name, or nil when none is.
local discriminators = {
    ["es_events_t"] = function (parent)
        return event_members[tonumber(parent.raw.event_type)]
    end,
    ["es_message_t.action"] = function (parent)
        return parent.raw.action_type == ES_ACTION_TYPE_AUTH and "auth" or "notify"
    end,
    ["es_result_t.result"] = function (parent)
        local t = parent.raw.result_type
        if t == constant("ES_RESULT_TYPE_AUTH") then return "auth" end
        if t == constant("ES_RESULT_TYPE_FLAGS") then return "flags" end
        return nil
    end,
    ["es_event_authentication_t.data"] = function (parent)
        local t = parent.raw.type
        if t == constant("ES_AUTHENTICATION_TYPE_OD") then return "od" end
        if t == constant("ES_AUTHENTICATION_TYPE_TOUCHID") then return "touchid" end
        if t == constant("ES_AUTHENTICATION_TYPE_TOKEN") then return "token" end
        if t == constant("ES_AUTHENTICATION_TYPE_AUTO_UNLOCK") then return "auto_unlock" end
        return nil
    end,
    ["es_od_member_id_t.member_value"] = function (parent)
        local t = parent.raw.member_type
        if t == constant("ES_OD_MEMBER_TYPE_USER_NAME") then return "name" end
        if t == constant("ES_OD_MEMBER_TYPE_USER_UUID") or t == constant("ES_OD_MEMBER_TYPE_GROUP_UUID") then return "uuid" end
        return nil
    end,
    ["es_od_member_id_array_t.member_array"] = function (parent)
        local t = parent.raw.member_type
        if t == constant("ES_OD_MEMBER_TYPE_USER_NAME") then return "names" end
        if t == constant("ES_OD_MEMBER_TYPE_USER_UUID") or t == constant("ES_OD_MEMBER_TYPE_GROUP_UUID") then return "uuids" end
        return nil
    end,
    ["es_event_gatekeeper_user_override_t.file"] = function (parent)
        local t = parent.raw.file_type
        if t == constant("ES_GATEKEEPER_USER_OVERRIDE_FILE_TYPE_PATH") then return "file_path" end
        if t == constant("ES_GATEKEEPER_USER_OVERRIDE_FILE_TYPE_FILE") then return "file" end
        return nil
    end,
    ["es_event_setacl_t.acl"] = function (parent)
        return parent.raw.set_or_clear == constant("ES_SET") and "set" or nil
    end,
}

local function destination(parent)
    local t = parent.raw.destination_type
    if t == constant("ES_DESTINATION_TYPE_EXISTING_FILE") then return "existing_file" end
    if t == constant("ES_DESTINATION_TYPE_NEW_PATH") then return "new_path" end
    return nil
end
discriminators["es_event_rename_t.destination"] = destination
discriminators["es_event_create_t.destination"] = destination

-- `union { uid_t uid; } uid;` members guarded by a has_* flag
local function guarded_by(flag)
    return function (parent)
        return parent.raw[flag] and "uid" or nil
    end
end
discriminators["es_event_authentication_touchid_t.uid"] = guarded_by("has_uid")
discriminators["es_event_openssh_login_t.uid"] = guarded_by("has_uid")
discriminators["es_event_login_login_t.uid"] = guarded_by("has_uid")
discriminators["es_event_su_t.to_uid"] = guarded_by("has_to_uid")
discriminators["es_event_sudo_t.from_uid"] = guarded_by("has_from_uid")
discriminators["es_event_sudo_t.to_uid"] = guarded_by("has_to_uid")

-- Fields only valid under a condition on their struct
local field_guards = {
    ["es_fd_t.pipe"] = function (info)
        return info.raw.fdtype == extra_constants.PROX_FDTYPE_PIPE
    end,
}

-- Pointer fields that point to arrays, and the field that counts them.
-- `up` means the count lives in the parent struct (the pointer is in a union).
local counted = {
    ["es_event_su_t.argv"] = { count = "argc" },
    ["es_event_su_t.env"] = { count = "env_count" },
    ["es_event_authorization_petition_t.rights"] = { count = "right_count" },
    ["es_event_authorization_judgement_t.results"] = { count = "result_count" },
    ["es_event_od_attribute_value_add_t.attribute_values"] = { count = "attribute_value_count" },
    ["es_event_od_attribute_value_remove_t.attribute_values"] = { count = "attribute_value_count" },
    ["es_od_member_id_array_t.member_array.uuids"] = { count = "member_count", up = true },
    ["es_od_member_id_array_t.member_array.names"] = { count = "member_count", up = true },
}

-- Struct proxies (schema-driven) -------------------------------------------

local function hidden(name)
    return name == "opaque" or name:match("^reserved")
end

Struct.__index = function (self, key)
    local info = INFO[self]
    check_live(info)
    local t = types[info.type]
    if type(key) ~= "string" then return nil end
    local field = t.fields[key]
    if not field or hidden(key) then return nil end
    if field.version and current.version < field.version then return nil end

    if t.kind == "union" then
        local pick = discriminators[info.type]
        if pick and pick(info.parent) ~= key then return nil end
    end

    -- a union with no valid member reads as nil
    local sub = types[field.type]
    if sub and sub.kind == "union" and (field.ptr or 0) == 0 then
        local pick = discriminators[field.type]
        if pick and pick(info) == nil then return nil end
    end

    local guard = field_guards[info.type .. "." .. key]
    if guard and not guard(info) then return nil end

    if field.kind == "function" then return nil end

    local raw = info.raw[key]
    local full = info.type .. "." .. key
    local spec = counted[full]
    if spec then
        if is_null(raw) then return nil end
        local owner = spec.up and info.parent or info
        local n = tonumber(owner.raw[spec.count])
        return convert.array_of(raw, n, field.type, info, full)
    end

    return convert.field(raw, field, info, key)
end

Struct.__newindex = function (_, key)
    error("attempt to set field '" .. tostring(key) .. "' (messages are read-only)", 2)
end

Struct.__tostring = function (self)
    local info = INFO[self]
    return info.type .. ": " .. address(info.raw)
end

-- Generic proxies for non-ES structs (audit_token_t, struct stat, ...) -------

local Reflect = {}

Reflect.__index = function (self, key)
    local info = INFO[self]
    check_live(info)
    if type(key) ~= "string" then return nil end
    local ok, raw = pcall(function () return info.raw[key] end)
    if not ok then return nil end
    return convert.reflect(raw, info)
end
Reflect.__newindex = Struct.__newindex
Reflect.__tostring = function (self)
    local info = INFO[self]
    return info.type .. ": " .. address(info.raw)
end

-- Arrays ---------------------------------------------------------------------

Array.__index = function (self, key)
    local info = INFO[self]
    check_live(info)
    if type(key) ~= "number" or key % 1 ~= 0 or key < 0 or key >= info.length then
        return nil
    end
    local raw = info.raw[key]
    if info.element then
        return convert.field(raw, info.element, info, nil)
    end
    return convert.reflect(raw, info)
end
Array.__newindex = Struct.__newindex
Array.__len = function (self)
    local info = INFO[self]
    check_live(info)
    return info.length
end
Array.__tostring = function (self)
    local info = INFO[self]
    check_live(info)
    if info.chars then
        -- NUL-terminated within bounds
        local n = 0
        while n < info.length and info.raw[n] ~= 0 do n = n + 1 end
        return ffi.string(info.raw, n)
    end
    if info.bytes then
        local out = {}
        for i = 0, info.length - 1 do out[#out + 1] = string_format("%02x", info.raw[i]) end
        return table.concat(out)
    end
    return string_format("array[%d]", info.length)
end

-- String tokens (es_string_token_t) and byte tokens (es_token_t) --------------

local function token_string(info)
    local raw = info.raw
    if info.bytes then
        local n = tonumber(raw.size)
        if n == 0 or raw.data == nil then return "" end
        return ffi.string(raw.data, n)
    end
    local n = tonumber(raw.length)
    if n == 0 or raw.data == nil then return "" end
    return ffi.string(raw.data, n)
end

Token.__index = function (self, key)
    local info = INFO[self]
    check_live(info)
    if info.bytes then
        if key == "size" then return tonumber(info.raw.size) end
    else
        if key == "length" then return tonumber(info.raw.length) end
    end
    if key == "data" then return token_string(info) end
    return nil
end
Token.__newindex = Struct.__newindex
Token.__tostring = function (self)
    local info = INFO[self]
    check_live(info)
    return token_string(info)
end
Token.__len = function (self)
    local info = INFO[self]
    check_live(info)
    return tonumber(info.bytes and info.raw.size or info.raw.length)
end
Token.__concat = function (a, b)
    local sa = INFO[a] and tostring(a) or a
    local sb = INFO[b] and tostring(b) or b
    return sa .. sb
end
Token.__eq = function (a, b)
    return tostring(a) == tostring(b)
end

Opaque.__index = function () return nil end
Opaque.__newindex = Struct.__newindex
Opaque.__tostring = function (self)
    local info = INFO[self]
    return info.type .. ": " .. address(info.raw)
end

-- Conversion -----------------------------------------------------------------

convert = {}

local function ctype_string(cd)
    return tostring(ffi.typeof(cd))
end

local function wrap_struct(raw, tname, parent)
    if tname == "es_string_token_t" then
        return make(Token, { raw = raw, type = tname, generation = current.generation, parent = parent })
    end
    if tname == "es_token_t" then
        return make(Token, { raw = raw, type = tname, bytes = true, generation = current.generation, parent = parent })
    end
    return make(Struct, { raw = raw, type = tname, generation = current.generation, parent = parent })
end

-- Converts a raw field value using its schema description.
convert.field = function (raw, field, parent, key)
    local tname = field.type
    local ptr = field.ptr or 0

    if field.dims and ptr == 0 then
        -- fixed-size array member
        return convert.reflect(raw, parent, tname)
    end

    if types[tname] then
        if ptr == 1 then
            if is_null(raw) then return nil end
            return wrap_struct(raw, tname, parent)
        elseif ptr == 0 then
            return wrap_struct(raw, tname, parent)
        end
        return nil
    end

    return convert.reflect(raw, parent, tname)
end

-- Pointer + count -> bounds-checked array of `tname` elements.
convert.array_of = function (raw, n, tname, parent, full)
    local element = { type = tname }
    if not types[tname] then element = nil end
    local info = { raw = raw, length = n or 0, element = element, type = full, generation = current.generation, parent = parent }
    return make(Array, info)
end

-- Converts a value whose type is only known from FFI reflection.
convert.reflect = function (raw, parent, hint)
    if type(raw) ~= "cdata" then
        return raw
    end
    local s = ctype_string(raw)

    -- enums become numbers; 64-bit integers stay 64-bit cdata (exact)
    if not (s:find("[%*&%[]") or s:find("^ctype<struct") or s:find("^ctype<union")) then
        if s:find("^ctype<enum") or s:find("^ctype<const enum") then
            return tonumber(raw)
        end
        return raw
    end

    -- array reference: T (&)[N]
    local elem, n = s:match("^ctype<(.-) %(&%)%[(%d+)%]>$")
    if elem then
        local info = { raw = raw, length = tonumber(n), type = elem .. "[" .. n .. "]", generation = current.generation, parent = parent }
        if elem == "char" or elem == "const char" then info.chars = true end
        if elem == "unsigned char" or elem == "const unsigned char" then info.bytes = true end
        return make(Array, info)
    end

    -- pointer to array: T (*)[N]
    elem, n = s:match("^ctype<(.-) %(%*%)%[(%d+)%]>$")
    if elem then
        if is_null(raw) then return nil end
        return convert.reflect(raw[0], parent)
    end

    -- struct reference
    if s:find("&>$") then
        local name = hint or s:match("^ctype<(.-) &>$") or s
        -- es_* typedefs are anonymous structs; find them by identity
        local tname = convert.identify(raw)
        if tname then return wrap_struct(raw, tname, parent) end
        return make(Reflect, { raw = raw, type = name, generation = current.generation, parent = parent })
    end

    -- pointer
    if s:find("%*>$") then
        if is_null(raw) then return nil end
        local tname = convert.identify(raw)
        if tname then return wrap_struct(raw, tname, parent) end
        local ok, size = pcall(function () return ffi.sizeof(raw[0]) end)
        if ok and size then
            return make(Reflect, { raw = raw, type = hint or s:match("^ctype<(.-) %*>$") or s, generation = current.generation, parent = parent })
        end
        -- incomplete type (acl_t and friends): opaque handle
        return make(Opaque, { raw = raw, type = hint or s:match("^ctype<(.-)>$") or s, generation = current.generation, parent = parent })
    end

    return make(Reflect, { raw = raw, type = hint or s, generation = current.generation, parent = parent })
end

-- Finds the schema name of an es_* struct value (or pointer to one).
local identity_cache = {}
local schema_names = {}
for name in pairs(types) do
    if not name:find("%.") then schema_names[#schema_names + 1] = name end
end
convert.identify = function (raw)
    local id = tonumber(ffi.typeof(raw))
    local hit = identity_cache[id]
    if hit ~= nil then return hit or nil end
    local found = false
    for _, name in ipairs(schema_names) do
        local ok, yes = pcall(ffi.istype, name, raw)
        if ok and yes then found = name break end
        ok, yes = pcall(ffi.istype, name .. " *", raw)
        if ok and yes then found = name break end
    end
    identity_cache[id] = found
    return found or nil
end

local function unwrap(value, expected)
    local info = INFO[value]
    if not info then
        error("expected " .. expected .. ", got " .. type(value), 3)
    end
    check_live(info)
    if expected and info.type ~= expected then
        error("expected " .. expected .. ", got " .. tostring(info.type), 3)
    end
    return info
end

-- Helpers exposed to scripts --------------------------------------------------

local helpers = {}

-- audit_token_t accessors, as in <bsm/libbsm.h>
local audit_fields = { auid = 0, euid = 1, egid = 2, ruid = 3, rgid = 4, pid = 5, asid = 6, pidversion = 7 }
for name, index in pairs(audit_fields) do
    helpers["audit_token_to_" .. name] = function (token)
        local info = unwrap(token, "audit_token_t")
        return tonumber(info.raw.val[index])
    end
end

local function exec_info(event)
    return unwrap(event, "es_event_exec_t")
end

local function index_check(i, n, what)
    if type(i) ~= "number" or i % 1 ~= 0 or i < 0 or i >= n then
        error(string_format("%s index %s out of range [0, %d)", what, tostring(i), n), 3)
    end
end

local function call(name, ...)
    local ok, fn = pcall(function () return C[name] end)
    if not ok then
        error(name .. " is not available on this macOS", 3)
    end
    return fn(...)
end

helpers.es_exec_arg_count = function (event)
    return tonumber(call("es_exec_arg_count", exec_info(event).raw))
end
helpers.es_exec_arg = function (event, i)
    local info = exec_info(event)
    local n = tonumber(call("es_exec_arg_count", info.raw))
    index_check(i, n, "argument")
    return wrap_struct(call("es_exec_arg", info.raw, i), "es_string_token_t", info)
end
helpers.es_exec_env_count = function (event)
    return tonumber(call("es_exec_env_count", exec_info(event).raw))
end
helpers.es_exec_env = function (event, i)
    local info = exec_info(event)
    local n = tonumber(call("es_exec_env_count", info.raw))
    index_check(i, n, "environment")
    return wrap_struct(call("es_exec_env", info.raw, i), "es_string_token_t", info)
end
helpers.es_exec_fd_count = function (event)
    return tonumber(call("es_exec_fd_count", exec_info(event).raw))
end
helpers.es_exec_fd = function (event, i)
    local info = exec_info(event)
    local n = tonumber(call("es_exec_fd_count", info.raw))
    index_check(i, n, "fd")
    local fd = call("es_exec_fd", info.raw, i)
    if fd == nil then return nil end
    return wrap_struct(fd, "es_fd_t", info)
end

-- Sandbox --------------------------------------------------------------------

local function copy(t)
    local out = {}
    for k, v in pairs(t) do out[k] = v end
    return out
end

-- Read-only views of library tables. The sandbox's pairs and next see
-- through them, so iteration still works.
local FROZEN = setmetatable({}, { __mode = "k" })

local function freeze(t, name)
    local view = setmetatable({}, {
        __index = t,
        __newindex = function (_, key)
            error("attempt to set key '" .. tostring(key) .. "' (`_G." .. name .. "` is read-only)", 2)
        end,
        __metatable = false,
    })
    FROZEN[view] = t
    return view
end

local safe_next = function (t, k)
    return next(FROZEN[t] or t, k)
end

local safe_pairs = function (t)
    if FROZEN[t] then
        return next, FROZEN[t], nil
    end
    return pairs(t)
end

-- moones: the script sets events and handler (functions) and options.
local moones_values = {}
local moones_options = {
    fallback = { allow = true, deny = true },
    mute_self = { [true] = true, [false] = true },
    single_client = { [true] = true, [false] = true },
}

local moones = make({
    __index = function (_, key)
        if key == "event_name" then
            return function (value) return event_names[value] end
        end
        return moones_values[key]
    end,
    __newindex = function (_, key, value)
        if key == "events" or key == "handler" then
            if type(value) ~= "function" then
                error("moones." .. key .. " must be a function", 2)
            end
            if moones_values[key] ~= nil then
                error("moones." .. key .. " is already set", 2)
            end
            moones_values[key] = value
            return
        end
        local allowed = moones_options[key]
        if allowed then
            if not allowed[value] then
                error("invalid value for moones." .. key .. ": " .. tostring(value), 2)
            end
            moones_values[key] = value
            return
        end
        error("attempt to set key '" .. tostring(key) .. "' (`_G.moones` is read-only; it takes events, handler, fallback, mute_self and single_client)", 2)
    end,
    __tostring = function () return "moones" end,
}, {})

local internals = {}

-- The C hook aborts a call that runs out of time or memory by raising an
-- error. These wrappers rethrow it, so a script can't catch it and go on.
local ABORTED = "moones: aborted (deadline or memory limit exceeded)"

local function aborted()
    local f = internals.aborted
    return f ~= nil and f()
end

local function rethrow(ok, ...)
    if aborted() then
        error(ABORTED, 0)
    end
    return ok, ...
end

local safe_pcall = function (f, ...)
    return rethrow(pcall(f, ...))
end

local safe_xpcall = function (f, handler, ...)
    return rethrow(xpcall(f, function (e)
        if aborted() then return e end
        return handler(e)
    end, ...))
end

local safe_coroutine = copy(coroutine)
safe_coroutine.resume = function (co, ...)
    return rethrow(coroutine.resume(co, ...))
end

local safe_string = copy(string)
local STRING_LIMIT = 64 * 1024 * 1024
safe_string.rep = function (s, n, ...)
    if type(n) == "number" and type(s) == "string" and #s * n > STRING_LIMIT then
        error("string.rep result would be larger than " .. STRING_LIMIT .. " bytes", 2)
    end
    return string.rep(s, n, ...)
end

local library = {
    assert = assert,
    error = error,
    ipairs = ipairs,
    next = safe_next,
    pairs = safe_pairs,
    pcall = safe_pcall,
    print = print,
    select = select,
    tonumber = tonumber,
    tostring = tostring,
    type = type,
    unpack = unpack,
    xpcall = safe_xpcall,

    bit = freeze(copy(bit), "bit"),
    coroutine = freeze(safe_coroutine, "coroutine"),
    math = freeze(copy(math), "math"),
    os = freeze({
        clock = os.clock,
        date = os.date,
        difftime = os.difftime,
        time = os.time,
    }, "os"),
    string = freeze(safe_string, "string"),
    table = freeze(copy(table), "table"),

    moones = moones,
}
for k, v in pairs(helpers) do library[k] = v end
for k, v in pairs(extra_constants) do library[k] = v end

local sandbox = setmetatable({}, {
    __index = function (_, key)
        local value = library[key]
        if value ~= nil then return value end
        if type(key) == "string" then return constant(key) end
        return nil
    end,

    __newindex = function (_, key)
        if key == "_" then return end
        error("attempt to set global '" .. tostring(key) .. "' (`_G` is read-only)", 2)
    end,

    __metatable = false,
})

setfenv(0, sandbox)

-- Internals for src/lua.c -----------------------------------------------------

internals.traceback = traceback

-- Called after the script has run. Returns an error string or nil.
internals.check = function ()
    if type(moones_values.events) ~= "function" then
        return "moones.events is not a function"
    end
    if type(moones_values.handler) ~= "function" then
        return "moones.handler is not a function"
    end
    return nil
end

-- Returns whether the fallback is deny, mute_self and single_client.
internals.options = function ()
    local fallback = moones_values.fallback or "allow"
    local mute_self = moones_values.mute_self
    if mute_self == nil then mute_self = true end
    return fallback == "deny", mute_self, moones_values.single_client == true
end

-- Calls moones.events and returns two validated, de-duplicated arrays of
-- event type numbers: AUTH types and NOTIFY types. Raises an error naming the
-- offending entry otherwise.
internals.events = function ()
    local ok, list = xpcall(moones_values.events, traceback)
    if not ok then
        error(list, 0)
    end
    if type(list) ~= "table" then
        error("moones.events must return an array of event types, got " .. type(list), 0)
    end
    local auth, notify, seen = {}, {}, {}
    local n = #list
    if n == 0 then
        error("moones.events returned no event types", 0)
    end
    for i = 1, n do
        local v = list[i]
        if type(v) ~= "number" or v % 1 ~= 0 then
            error(string_format("moones.events()[%d] is not an integer: %s", i, tostring(v)), 0)
        end
        if v < 0 or v >= ES_EVENT_TYPE_LAST then
            error(string_format("moones.events()[%d] = %d is not a valid event type (0 to %d)", i, v, ES_EVENT_TYPE_LAST - 1), 0)
        end
        if not event_members[v] then
            error(string_format("moones.events()[%d] = %d is a reserved event type without a definition in this build", i, v), 0)
        end
        if not seen[v] then
            seen[v] = true
            local name = event_names[v]
            if name:find("^ES_EVENT_TYPE_AUTH_") then
                auth[#auth + 1] = v
            else
                notify[#notify + 1] = v
            end
        end
    end
    for k in pairs(list) do
        if type(k) ~= "number" or k < 1 or k > n or k % 1 ~= 0 then
            error("moones.events must return an array, found key " .. tostring(k), 0)
        end
    end
    return auth, notify
end

-- Handles the message in the slot. Returns kind, result, cache:
--   kind 0: NOTIFY (result ignored)
--   kind 1: AUTH answered with es_respond_auth_result (result is 0 or 1)
--   kind 2: AUTH answered with es_respond_flags_result (result is a uint32)
-- Raises an error for an invalid answer, so C applies the fallback.
internals.handle = function ()
    local raw = messages[0]
    if raw == nil then
        error("no message", 0)
    end

    current.generation = current.generation + 1
    current.version = tonumber(raw.version)
    current.active = true

    local root = make(Struct, { raw = raw, type = "es_message_t", generation = current.generation })

    local is_auth = raw.action_type == ES_ACTION_TYPE_AUTH
    local is_flags = is_auth and raw.event_type == ES_EVENT_TYPE_AUTH_OPEN

    local ok, result, cache = xpcall(moones_values.handler, traceback, root)
    current.active = false
    if not ok then
        error(result, 0)
    end

    if not is_auth then
        return 0, 0, false
    end

    if cache ~= nil and type(cache) ~= "boolean" then
        error("moones.handler's second return value (cache) must be a boolean, got " .. type(cache), 0)
    end
    cache = cache == true

    if is_flags then
        if result == true then return 2, 0xFFFFFFFF, cache end
        if result == false then return 2, 0, cache end
        if type(result) ~= "number" or result % 1 ~= 0 or result < 0 or result > 0xFFFFFFFF then
            error("moones.handler must return authorized flags (an integer from 0 to 0xFFFFFFFF) for ES_EVENT_TYPE_AUTH_OPEN, got " .. tostring(result), 0)
        end
        return 2, result, cache
    end

    if result == true then return 1, ES_AUTH_RESULT_ALLOW, cache end
    if result == false then return 1, ES_AUTH_RESULT_DENY, cache end
    if result ~= ES_AUTH_RESULT_ALLOW and result ~= ES_AUTH_RESULT_DENY then
        error(string_format("moones.handler must return ES_AUTH_RESULT_ALLOW or ES_AUTH_RESULT_DENY for %s, got %s", event_names[tonumber(raw.event_type)] or tostring(raw.event_type), tostring(result)), 0)
    end
    return 1, result, cache
end

internals.end_message = function ()
    current.active = false
end

return internals
