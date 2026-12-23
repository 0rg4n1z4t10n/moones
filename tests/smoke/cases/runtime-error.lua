-- expect-status: 1
-- expect-stderr: lua_pcall\(.*\) failed: .*runtime-error\.lua:3: boom
error("boom")
