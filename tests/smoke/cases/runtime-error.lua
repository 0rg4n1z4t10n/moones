-- expect-status: 1
-- expect-stderr: running the script failed: .*runtime-error\.lua:3: boom
error("boom")
