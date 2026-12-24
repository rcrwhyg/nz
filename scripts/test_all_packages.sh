#!/bin/sh
# pre-commit `zig-test` 钩子入口：三包测试全绿才算过。
set -e
zig build test
zig build test -Denable-deferred-tools=true
zig build test -Denable-compat-profile=false
(cd lib/nz_net && zig build test)
(cd lib/nz_arg && zig build test)
