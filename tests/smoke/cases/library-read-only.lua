-- expect-status: 1
-- expect-stderr: attempt to set key 'floor' \(`_G\.math` is read-only\)
math.floor = nil
