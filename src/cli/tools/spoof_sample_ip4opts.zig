//! spoof sample 工具族的固定 IPv4 options（对照 `modules/ip4opts.c`）。

/// 3 个 NoOperation + END，共 4 字节（工具 43）。
pub const noop: []const u8 = &.{ 1, 1, 1, 0 };

const record_route_bytes: [40]u8 = blk: {
    var bytes: [40]u8 = @splat(0);
    // RR option: type 7, length 39, pointer 4, then 9 empty IPv4 slots.
    bytes[0] = 7;
    bytes[1] = 39;
    bytes[2] = 4;
    // Final byte remains END (0).
    break :blk bytes;
};

/// 满 40 字节的 Record Route 选项加 END（工具 44）。
pub const record_route: []const u8 = &record_route_bytes;
