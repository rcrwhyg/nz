//! CLI DLT 名称兼容表。
//!
//! 名称对齐工具 12 的 `dlt` 取值；目前只有 `ether` 与 `raw` 有实际
//! 解码/转换路径，其余合法名称标为 opaque_link，避免静默冒充支持。

const std = @import("std");

/// CLI 层可识别的 DLT 类别。
pub const DltKind = enum { ether, raw, opaque_link };

const opaque_dlt_names = [_][]const u8{
    "null",      "em3mb",      "ax25",         "pronet",
    "chaos",     "ieee802",    "arcnet",       "slip",
    "ppp",       "fddi",       "atm-rfc1483",  "slip-bsdos",
    "ppp-bsdos", "atm-clip",   "ppp-serial",   "ppp-ether",
    "c-hdlc",    "ieee802-11", "loop",         "linux-sll",
    "ltalk",     "econet",     "prism-header", "aironet-header",
};

/// 解析 DLT 参数名；未知名称返回 null。
pub fn parse(text: []const u8) ?DltKind {
    if (std.mem.eql(u8, text, "ether")) return .ether;
    if (std.mem.eql(u8, text, "raw")) return .raw;
    for (opaque_dlt_names) |name| {
        if (std.mem.eql(u8, text, name)) return .opaque_link;
    }
    return null;
}

test "dlt_compat_parses_known_and_rejects_unknown" {
    try std.testing.expectEqual(DltKind.ether, parse("ether").?);
    try std.testing.expectEqual(DltKind.raw, parse("raw").?);
    try std.testing.expectEqual(DltKind.opaque_link, parse("null").?);
    try std.testing.expectEqual(@as(?DltKind, null), parse("bogus"));
}
