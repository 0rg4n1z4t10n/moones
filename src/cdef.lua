--
-- Build-time generator for the FFI declarations and the message schema.
--
-- Usage: luajit cdef.lua IN.i OUT_CDEF OUT_SCHEMA
--
-- IN.i is src/EndpointSecurity.h preprocessed with comments kept (clang -E -C).
-- OUT_CDEF receives C declarations that LuaJIT's ffi.cdef accepts.
-- OUT_SCHEMA receives a Lua chunk defining `__schema`, which describes every
-- es_* struct and union: its fields, their types, and the message version
-- that introduced each field (taken from the SDK's "available only if message
-- version >= N" notes).
--
-- The script fails when the declarations it writes cannot be parsed by
-- ffi.cdef, so an SDK change that LuaJIT can't digest breaks the build instead
-- of breaking MoonES at run time.
--

local ffi = require("ffi")

local input, output_cdef, output_schema = ...
if not (input and output_cdef and output_schema) then
    io.stderr:write("usage: luajit cdef.lua IN.i OUT_CDEF OUT_SCHEMA\n")
    os.exit(2)
end

local function slurp(path)
    local file = assert(io.open(path, "rb"))
    local data = file:read("*a")
    file:close()
    return data
end

local function spit(path, data)
    local file = assert(io.open(path, "wb"))
    file:write(data)
    file:close()
end

-- Tokenizer ------------------------------------------------------------------

local function tokenize(src)
    local tokens = {}
    local pos, len, line = 1, #src, 1
    local at_line_start = true

    local function push(kind, text)
        tokens[#tokens + 1] = { kind = kind, text = text, line = line }
    end

    while pos <= len do
        local c = src:sub(pos, pos)
        if c == "\n" then
            line = line + 1
            at_line_start = true
            pos = pos + 1
        elseif c:match("%s") then
            pos = pos + 1
        elseif c == "#" and at_line_start then
            -- preprocessor line marker or leftover directive
            local e = src:find("\n", pos, true) or (len + 1)
            pos = e
        elseif src:sub(pos, pos + 1) == "/*" then
            local e = src:find("*/", pos + 2, true)
            if not e then error("unterminated comment at line " .. line) end
            local text = src:sub(pos, e + 1)
            push("comment", text)
            for _ in text:gmatch("\n") do line = line + 1 end
            pos = e + 2
        elseif src:sub(pos, pos + 1) == "//" then
            local e = src:find("\n", pos, true) or (len + 1)
            push("comment", src:sub(pos, e - 1))
            pos = e
        elseif c:match("[%a_$]") then
            local s, e = src:find("^[%w_$]+", pos)
            push("ident", src:sub(s, e))
            pos = e + 1
            at_line_start = false
        elseif c:match("%d") or (c == "." and src:sub(pos + 1, pos + 1):match("%d")) then
            local s, e = src:find("^[%w_.]+", pos)
            push("number", src:sub(s, e))
            pos = e + 1
            at_line_start = false
        elseif c == '"' or c == "'" then
            local e = pos + 1
            while true do
                local d = src:sub(e, e)
                if d == "\\" then
                    e = e + 2
                elseif d == c then
                    break
                elseif d == "" or d == "\n" then
                    error("unterminated literal at line " .. line)
                else
                    e = e + 1
                end
            end
            push("string", src:sub(pos, e))
            pos = e + 1
            at_line_start = false
        else
            local three = src:sub(pos, pos + 2)
            local two = src:sub(pos, pos + 1)
            if three == "..." or three == "<<=" or three == ">>=" then
                push("punct", three)
                pos = pos + 3
            elseif two:match("^[-+*/%%&|^<>=!]=$") or two == "->" or two == "++" or two == "--" or two == "<<" or two == ">>" or two == "&&" or two == "||" or two == "::" then
                push("punct", two)
                pos = pos + 2
            else
                push("punct", c)
                pos = pos + 1
            end
            at_line_start = false
        end
    end

    return tokens
end

-- Helpers --------------------------------------------------------------------

local OPEN = { ["("] = ")", ["["] = "]", ["{"] = "}" }

-- Returns the index of the token closing the bracket opened at tokens[i].
local function matching(tokens, i)
    local open = tokens[i].text
    local close = OPEN[open]
    local depth = 0
    for j = i, #tokens do
        local t = tokens[j]
        if t.kind == "punct" then
            if t.text == open then
                depth = depth + 1
            elseif t.text == close then
                depth = depth - 1
                if depth == 0 then return j end
            end
        end
    end
    error("unbalanced " .. open .. " at line " .. tokens[i].line)
end

local DROP_IDENTS = {
    _Nonnull = true, _Nullable = true, _Null_unspecified = true, _Nullable_result = true,
    __nonnull = true, __nullable = true, __null_unspecified = true,
    __kindof = true, __unsafe_unretained = true, __strong = true, __weak = true,
    __autoreleasing = true, _Noreturn = true, __unused = true,
}

local CALL_LIKE = {
    __attribute__ = true, __attribute = true, __asm = true, __asm__ = true,
    __declspec = true, _Alignas = true, __ptrauth = true,
}

-- Removes attributes, nullability and asm labels; keeps comments.
local function strip_noise(tokens)
    local out = {}
    local i = 1
    while i <= #tokens do
        local t = tokens[i]
        if t.kind == "ident" and CALL_LIKE[t.text] and tokens[i + 1] and tokens[i + 1].text == "(" then
            i = matching(tokens, i + 1) + 1
        elseif t.kind == "ident" and DROP_IDENTS[t.text] then
            i = i + 1
        elseif t.kind == "ident" and (t.text == "__extension__" or t.text == "__inline" or t.text == "__inline__") then
            i = i + 1
        else
            out[#out + 1] = t
            i = i + 1
        end
    end
    return out
end

-- Schema ---------------------------------------------------------------------

local QUALIFIERS = { const = true, volatile = true, restrict = true, __restrict = true, __restrict__ = true, signed = false }

local function version_of(comment)
    local n = comment:match("[Vv]ersions? *>= *(%d+)")
    return n and tonumber(n) or nil
end

-- Parses the body of a struct or union starting after its "{" (index i) and
-- ending at index j (its "}"). Records fields in `agg`, and nested named
-- aggregates as separate entries of `schema` named "<parent>.<field>".
local parse_body

local function parse_declaration(tokens, s, e, agg, schema, parent_name, comment_version)
    -- tokens[s..e-1] is one member declaration, tokens[e] is ";"
    local i = s
    local nested_kind, nested_open, nested_close
    local base = {}

    while i < e do
        local t = tokens[i]
        if t.kind == "comment" then
            i = i + 1
        elseif t.kind == "ident" and (t.text == "struct" or t.text == "union") and tokens[i + 1] and (tokens[i + 1].text == "{" or (tokens[i + 2] and tokens[i + 2].text == "{")) then
            nested_kind = t.text
            nested_open = tokens[i + 1].text == "{" and i + 1 or i + 2
            nested_close = matching(tokens, nested_open)
            i = nested_close + 1
        else
            break
        end
    end

    -- the declarator part: everything from i to e-1
    local decl = {}
    for k = i, e - 1 do
        if tokens[k].kind ~= "comment" then decl[#decl + 1] = tokens[k] end
    end

    if nested_kind and #decl == 0 then
        -- anonymous struct/union: its members belong to the parent
        parse_body(tokens, nested_open, nested_close, agg, schema, parent_name)
        return
    end

    -- split declarators on top-level commas
    local declarators, current, depth = {}, {}, 0
    local pre = {}
    local seen_declarator = nested_kind ~= nil
    for _, t in ipairs(decl) do
        if t.text == "(" or t.text == "[" then depth = depth + 1 end
        if t.text == ")" or t.text == "]" then depth = depth - 1 end
        if t.text == "," and depth == 0 then
            declarators[#declarators + 1] = current
            current = {}
        else
            current[#current + 1] = t
        end
    end
    declarators[#declarators + 1] = current

    -- the base type is shared: for the first declarator, everything before
    -- the last identifier that is followed by "[", ":", or end, minus "*"
    local function analyse(d, base_tokens)
        local name_index
        for k = #d, 1, -1 do
            if d[k].kind == "ident" and not QUALIFIERS[d[k].text] then
                local nxt = d[k + 1]
                if not nxt or nxt.text == "[" or nxt.text == ":" or nxt.text == ")" then
                    name_index = k
                    break
                end
            end
        end
        if not name_index then return nil end
        local name = d[name_index].text
        local ptr = 0
        local dims = {}
        local tname = {}
        local bits
        local function_pointer = false
        for k = 1, #d do
            local t = d[k]
            if k < name_index then
                if t.text == "*" then
                    ptr = ptr + 1
                elseif t.text == "(" then
                    function_pointer = true
                elseif t.kind == "ident" and not QUALIFIERS[t.text] then
                    tname[#tname + 1] = t.text
                end
            elseif k > name_index then
                if t.text == "[" then
                    local n = d[k + 1]
                    dims[#dims + 1] = (n and n.kind == "number") and tonumber((n.text:gsub("[uUlL]+$", ""))) or 0
                elseif t.text == ":" then
                    bits = true
                elseif t.text == "(" then
                    function_pointer = true
                end
            end
        end
        if #tname == 0 then tname = base_tokens end
        return { name = name, base = table.concat(tname, " "), ptr = ptr, dims = dims, bits = bits, fp = function_pointer }
    end

    local first = analyse(declarators[1], {})
    if not first then return end
    local base_tokens = {}
    for w in first.base:gmatch("%S+") do base_tokens[#base_tokens + 1] = w end

    for idx, d in ipairs(declarators) do
        local info = idx == 1 and first or analyse(d, base_tokens)
        if info then
            local field = {
                ptr = info.ptr > 0 and info.ptr or nil,
                version = comment_version,
            }
            if info.fp then field.kind = "function" end
            if #info.dims > 0 then field.dims = info.dims end
            if info.bits then field.bitfield = true end
            if nested_kind then
                local nested = parent_name .. "." .. info.name
                local sub = { kind = nested_kind, fields = {}, order = {} }
                schema[nested] = sub
                parse_body(tokens, nested_open, nested_close, sub, schema, nested)
                field.type = nested
            else
                field.type = info.base
            end
            if not agg.fields[info.name] then
                agg.order[#agg.order + 1] = info.name
            end
            agg.fields[info.name] = field
        end
    end
end

parse_body = function (tokens, open, close, agg, schema, parent_name)
    local i = open + 1
    while i < close do
        local t = tokens[i]
        if t.kind == "comment" then
            i = i + 1
        else
            -- find the ";" ending this member, skipping nested braces
            local j = i
            while j < close do
                local u = tokens[j]
                if u.text == "{" then
                    j = matching(tokens, j) + 1
                elseif u.text == ";" then
                    break
                else
                    j = j + 1
                end
            end
            -- a trailing comment on the same line as ";" carries the version
            local version
            local k = j + 1
            while tokens[k] and tokens[k].kind == "comment" and tokens[k].line == tokens[j].line do
                version = version or version_of(tokens[k].text)
                k = k + 1
            end
            -- or a comment inside the declaration itself
            for m = i, j - 1 do
                if tokens[m].kind == "comment" and tokens[m].line == tokens[j].line then
                    version = version or version_of(tokens[m].text)
                end
            end
            parse_declaration(tokens, i, j, agg, schema, parent_name, version)
            i = k
        end
    end
end

local function build_schema(tokens)
    local schema = {}
    local enums = {}
    local i = 1
    while i <= #tokens do
        local t = tokens[i]
        if t.kind == "ident" and t.text == "typedef" then
            local j = i + 1
            while tokens[j] and tokens[j].kind == "comment" do j = j + 1 end
            local kw = tokens[j]
            if kw and (kw.text == "struct" or kw.text == "union" or kw.text == "enum") then
                local open = j + 1
                if tokens[open].kind == "ident" then open = open + 1 end
                if tokens[open] and tokens[open].text == ":" then
                    -- enum : type {
                    while tokens[open].text ~= "{" do open = open + 1 end
                end
                if tokens[open] and tokens[open].text == "{" then
                    local close = matching(tokens, open)
                    local n = close + 1
                    while tokens[n] and tokens[n].kind == "comment" do n = n + 1 end
                    local name = tokens[n] and tokens[n].kind == "ident" and tokens[n].text
                    if name and name:match("^es_") then
                        if kw.text == "enum" then
                            local values = {}
                            for m = open + 1, close - 1 do
                                local u = tokens[m]
                                local prev = tokens[m - 1]
                                if u.kind == "ident" and (prev.text == "{" or prev.text == "," or prev.kind == "comment") then
                                    -- skip comments between
                                    local p = m - 1
                                    while tokens[p].kind == "comment" do p = p - 1 end
                                    if tokens[p].text == "{" or tokens[p].text == "," then
                                        values[#values + 1] = u.text
                                    end
                                end
                            end
                            enums[name] = values
                        else
                            local agg = { kind = kw.text, fields = {}, order = {} }
                            schema[name] = agg
                            parse_body(tokens, open, close, agg, schema, name)
                        end
                    end
                    i = close
                end
            end
        end
        i = i + 1
    end
    return schema, enums
end

-- Declarations ---------------------------------------------------------------

-- Drops comments, top-level static declarations and definitions (inline
-- functions, constants), _Static_assert, and rewrites constructs LuaJIT
-- doesn't accept. Extern declarations stay, so es_exec_arg and friends can be
-- called through ffi.C.
local function build_cdef(tokens)
    local out = {}
    local i = 1
    local n = #tokens
    local depth = 0

    local function skip_declaration(k)
        -- skip to the ";" ending a top-level declaration, or past a "{...}" body
        while k <= n do
            local t = tokens[k]
            if t.text == "{" then
                local c = matching(tokens, k)
                if tokens[c + 1] and tokens[c + 1].text == ";" then return c + 2 end
                -- function body: done after "}" unless it's an initializer
                local prev = tokens[k - 1]
                if prev and prev.text == "=" then
                    k = c + 1
                else
                    return c + 1
                end
            elseif t.text == "(" or t.text == "[" then
                k = matching(tokens, k) + 1
            elseif t.text == ";" then
                return k + 1
            else
                k = k + 1
            end
        end
        return k
    end

    local statement_start = true
    while i <= n do
        local t = tokens[i]
        if t.kind == "comment" then
            i = i + 1
        elseif depth == 0 and statement_start and t.kind == "ident" and t.text == "extern" and tokens[i + 1] and tokens[i + 1].kind == "string" then
            -- extern "C" { ... } never appears in C, but skip it if it does
            i = skip_declaration(i)
            statement_start = true
        elseif depth == 0 and statement_start and t.kind == "ident" and (t.text == "static" or t.text == "_Static_assert" or t.text == "static_assert" or t.text == "__inline" or t.text == "inline") then
            i = skip_declaration(i)
            statement_start = true
        elseif depth == 0 and statement_start and t.text == ";" then
            i = i + 1
        else
            if t.text == "enum" and tokens[i + 1] then
                -- enum : type {  /  enum name : type {
                local k = i + 1
                if tokens[k].kind == "ident" and tokens[k + 1] and tokens[k + 1].text == ":" then k = k + 1 end
                if tokens[k].text == ":" then
                    out[#out + 1] = "enum"
                    if k == i + 2 then out[#out + 1] = tokens[i + 1].text end
                    local m = k + 1
                    while tokens[m].text ~= "{" and tokens[m].text ~= ";" do m = m + 1 end
                    i = m
                    statement_start = false
                    goto continue
                end
            end

            if t.text == "^" then
                out[#out + 1] = "*"
            elseif t.text == "{" then
                depth = depth + 1
                out[#out + 1] = "{"
            elseif t.text == "}" then
                depth = depth - 1
                out[#out + 1] = "}"
            elseif t.text == ";" then
                out[#out + 1] = depth == 0 and ";\n" or ";"
            else
                out[#out + 1] = t.text
            end
            i = i + 1
            statement_start = depth == 0 and t.text == ";"
        end
        ::continue::
    end

    local prologue = table.concat({
        -- builtin integer types LuaJIT doesn't know; layout-compatible stand-ins
        "typedef struct { unsigned long long __lo, __hi; } __uint128_t;",
        "typedef struct { unsigned long long __lo; long long __hi; } __int128_t;",
        "",
    }, "\n")

    local body = table.concat(out, " ")
    body = body:gsub(" ;", ";"):gsub("\n ", "\n")
    return prologue .. body
end

-- Main -----------------------------------------------------------------------

local tokens = strip_noise(tokenize(slurp(input)))
local schema, enums = build_schema(tokens)
local cdef = build_cdef(tokens)

local ok, err = pcall(ffi.cdef, cdef)
if not ok then
    local line = tonumber(tostring(err):match("at line (%d+)"))
    io.stderr:write("cdef.lua: generated declarations are not valid for LuaJIT: ", tostring(err), "\n")
    if line then
        local k = 0
        for l in (cdef .. "\n"):gmatch("([^\n]*)\n") do
            k = k + 1
            if k >= line - 2 and k <= line + 2 then io.stderr:write(("%6d  %s\n"):format(k, l)) end
        end
    end
    os.exit(1)
end

for _, name in ipairs({ "es_message_t", "es_events_t", "es_process_t", "es_file_t", "es_string_token_t" }) do
    local ok_size, size = pcall(ffi.sizeof, name)
    if not ok_size or not size then
        io.stderr:write("cdef.lua: ", name, " is missing or incomplete\n")
        os.exit(1)
    end
end

-- Map each event type to the member of es_events_t that holds its data.
local events = {}
local members = schema["es_events_t"] and schema["es_events_t"].fields or {}
local unmapped = {}
for _, name in ipairs(enums["es_event_type_t"] or {}) do
    if name ~= "ES_EVENT_TYPE_LAST" and not name:match("^ES_EVENT_TYPE_RESERVED_") then
        local member = name:gsub("^ES_EVENT_TYPE_AUTH_", ""):gsub("^ES_EVENT_TYPE_NOTIFY_", ""):lower()
        if members[member] then
            events[name] = member
        else
            unmapped[#unmapped + 1] = name
        end
    end
end
if #unmapped > 0 then
    io.stderr:write("cdef.lua: no es_events_t member for: ", table.concat(unmapped, ", "), "\n")
    os.exit(1)
end

-- Serialize
local function serialize(value, indent)
    indent = indent or ""
    local t = type(value)
    if t == "table" then
        local keys = {}
        for k in pairs(value) do keys[#keys + 1] = k end
        table.sort(keys, function (a, b)
            if type(a) == type(b) then return a < b end
            return type(a) == "number"
        end)
        local parts = {}
        local inner = indent .. "  "
        local is_array = #value == #keys
        for _, k in ipairs(keys) do
            local v = serialize(value[k], inner)
            if is_array then
                parts[#parts + 1] = inner .. v
            elseif type(k) == "string" and k:match("^[%a_][%w_]*$") then
                parts[#parts + 1] = inner .. k .. " = " .. v
            else
                parts[#parts + 1] = inner .. "[" .. serialize(k) .. "] = " .. v
            end
        end
        if #parts == 0 then return "{}" end
        local flat = true
        for _, k in ipairs(keys) do
            if type(value[k]) == "table" then flat = false end
        end
        if flat then
            for k = 1, #parts do parts[k] = parts[k]:gsub("^%s+", "") end
            return "{ " .. table.concat(parts, ", ") .. " }"
        end
        return "{\n" .. table.concat(parts, ",\n") .. ",\n" .. indent .. "}"
    elseif t == "string" then
        return string.format("%q", value)
    else
        return tostring(value)
    end
end

spit(output_cdef, cdef)
spit(output_schema, "local __schema = " .. serialize({
    types = schema,
    enums = enums,
    events = events,
}) .. "\n")
