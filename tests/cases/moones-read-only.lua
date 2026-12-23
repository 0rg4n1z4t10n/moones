-- expect-status: 1
-- expect-stderr: attempt to set key 'foo' \(`_G\.moones` is read-only\)
moones.foo = 1
