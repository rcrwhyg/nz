//! `sys` 子集：capture record 读写（对照 netwib `sys/record.h`）。

const std = @import("std");

pub const record = @import("sys/record.zig");

pub const RecordEncode = record.RecordEncode;
pub const RecordFormat = record.RecordFormat;
pub const RecordReader = record.RecordReader;
pub const RecordWriter = record.RecordWriter;
pub const bin_magic = record.bin_magic;

test {
    std.testing.refAllDecls(@This());
    _ = @import("sys/record.zig");
}
