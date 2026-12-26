//! `nz_net` 根模块：对齐 netwib `err/dat/net/pkt` 能力，不复制 C API。
//!
//! 依赖方向：本包 → `nz` CLI → `nz-gui`。工具特例不得绕过本包编解码。

const std = @import("std");

pub const err = @import("err.zig");
pub const dat = @import("dat.zig");
pub const net = @import("net.zig");
pub const pkt = @import("pkt.zig");
pub const sys = @import("sys.zig");
pub const crypto = @import("crypto.zig");
pub const sdk = @import("sdk.zig");
pub const lab = @import("lab.zig");

test {
    std.testing.refAllDecls(@This());
    _ = @import("err.zig");
    _ = @import("dat.zig");
    _ = @import("net.zig");
    _ = @import("pkt.zig");
    _ = @import("sys.zig");
    _ = @import("crypto.zig");
    _ = @import("sdk.zig");
    _ = @import("lab.zig");
}
