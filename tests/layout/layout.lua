-- Compares struct layouts and enum values between C and LuaJIT's FFI.
--
-- Usage:
--   luajit tests/layout/layout.lua c SCHEMA.lua > layout.c
--       writes a C program that prints the layout as clang sees it
--   luajit tests/layout/layout.lua ffi SCHEMA.lua CDEF.i
--       prints the same lines as LuaJIT sees them after ffi.cdef(CDEF.i)
--
-- SCHEMA.lua is tmp/schema.lua from src/cdef.lua. Every top-level es_* struct
-- and union gets its size, alignment and the offset of each field that is not
-- a bit-field; every es_* enum constant gets its value. The two outputs must
-- be identical for each architecture MoonES is built for.

local mode, schema_path, cdef_path = ...
assert(mode == "c" or mode == "ffi", "usage: layout.lua c|ffi SCHEMA.lua [CDEF.i]")

local function slurp(path)
    local file = assert(io.open(path, "rb"))
    local data = file:read("*a")
    file:close()
    return data
end

local schema = assert(loadstring(slurp(schema_path) .. "\nreturn __schema", "=schema"))()

local types, enums = {}, {}
for name, agg in pairs(schema.types) do
    if not name:find(".", 1, true) and agg.fields then
        types[#types + 1] = name
    end
end
table.sort(types)
for name in pairs(schema.enums) do
    enums[#enums + 1] = name
end
table.sort(enums)

local function fields_of(name)
    local agg = schema.types[name]
    local out = {}
    for _, field in ipairs(agg.order or {}) do
        local info = agg.fields[field]
        if info and not info.bitfield then
            out[#out + 1] = field
        end
    end
    return out
end

if mode == "c" then
    local lines = {
        "#include <stdalign.h>",
        "#include <stddef.h>",
        "#include <stdio.h>",
        "#include <EndpointSecurity/EndpointSecurity.h>",
        "",
        "int main(void) {",
    }
    for _, name in ipairs(types) do
        lines[#lines + 1] = ('    printf("size %s %%zu\\n", sizeof(%s));'):format(name, name)
        lines[#lines + 1] = ('    printf("align %s %%zu\\n", alignof(%s));'):format(name, name)
        for _, field in ipairs(fields_of(name)) do
            lines[#lines + 1] = ('    printf("offset %s.%s %%zu\\n", offsetof(%s, %s));'):format(name, field, name, field)
        end
    end
    for _, enum in ipairs(enums) do
        for _, constant in ipairs(schema.enums[enum]) do
            lines[#lines + 1] = ('    printf("enum %s %%lld\\n", (long long) %s);'):format(constant, constant)
        end
    end
    lines[#lines + 1] = "    return 0;"
    lines[#lines + 1] = "}"
    io.write(table.concat(lines, "\n"), "\n")
    return
end

local ffi = require("ffi")
ffi.cdef(slurp(assert(cdef_path, "missing CDEF.i")))

local function try(f, ...)
    local ok, value = pcall(f, ...)
    if ok and value ~= nil then return tostring(value) end
    return "missing"
end

for _, name in ipairs(types) do
    print(("size %s %s"):format(name, try(ffi.sizeof, name)))
    print(("align %s %s"):format(name, try(ffi.alignof, name)))
    for _, field in ipairs(fields_of(name)) do
        print(("offset %s.%s %s"):format(name, field, try(ffi.offsetof, name, field)))
    end
end
for _, enum in ipairs(enums) do
    for _, constant in ipairs(schema.enums[enum]) do
        print(("enum %s %s"):format(constant, try(function () return tonumber(ffi.C[constant]) end)))
    end
end
