//! CLI DLT 名称兼容表。
//!
//! 名称对齐工具 12 的 `dlt` 取值；`ether`、`raw`、`null`、`loop`、`ppp`
//! 与 `linux-sll` 有实际转换路径，其余合法名称标为 opaque_link，避免
//! 静默冒充支持。

const std = @import("std");

/// CLI 层可识别的 DLT 类别。
pub const DltKind = enum {
    ether,
    raw,
    null,
    loop,
    ppp,
    linux_sll,
    opaque_link,
};

const opaque_dlt_names = [_][]const u8{
    "em3mb",       "ax25",       "pronet",       "chaos",
    "ieee802",     "arcnet",     "slip",         "fddi",
    "atm-rfc1483", "slip-bsdos", "ppp-bsdos",    "atm-clip",
    "ppp-serial",  "ppp-ether",  "c-hdlc",       "ieee802-11",
    "ltalk",       "econet",     "prism-header", "aironet-header",
};

/// 解析 DLT 参数名；未知名称返回 null。
pub fn parse(text: []const u8) ?DltKind {
    if (std.mem.eql(u8, text, "ether")) return .ether;
    if (std.mem.eql(u8, text, "raw")) return .raw;
    if (std.mem.eql(u8, text, "null")) return .null;
    if (std.mem.eql(u8, text, "loop")) return .loop;
    if (std.mem.eql(u8, text, "ppp")) return .ppp;
    if (std.mem.eql(u8, text, "linux-sll")) return .linux_sll;
    for (opaque_dlt_names) |name| {
        if (std.mem.eql(u8, text, name)) return .opaque_link;
    }
    return null;
}

test "dlt_compat_parses_known_and_rejects_unknown" {
    try std.testing.expectEqual(DltKind.ether, parse("ether").?);
    try std.testing.expectEqual(DltKind.raw, parse("raw").?);
    try std.testing.expectEqual(DltKind.null, parse("null").?);
    try std.testing.expectEqual(DltKind.loop, parse("loop").?);
    try std.testing.expectEqual(DltKind.ppp, parse("ppp").?);
    try std.testing.expectEqual(DltKind.linux_sll, parse("linux-sll").?);
    try std.testing.expectEqual(@as(?DltKind, null), parse("bogus"));
}
