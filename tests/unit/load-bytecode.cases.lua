-- the same script compiled to bytecode must be refused (text only)
local path = os.tmpname()
local f = assert(io.open(path, "wb"))
f:write(string.dump(assert(loadfile(harness.script))))
f:close()
return { load = false, script = path }
