//! 工具 12：列出 netwox 参数类型的合法取值（param-values）。
//!
//! 对照 `spec/netwox/info/012.md`、`tools/000012.c` 与
//! `modules/tool/toolarg.c` 的 `netwox_buf_toolargtype_help`。
//! 输出为静态表（无参数、无网络）；用于查询难猜参数类型（encode、
//! recordencode、dlt、spoofip 等）的取值。

const std = @import("std");
const nz_arg = @import("nz_arg");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 12 失败。
pub const ParamValuesError = error{
    /// 参数解析失败。
    Parse,
} || error{OutOfMemory};

/// 参数类型取值表（逐行对照原版输出）。
const values_text =
    \\Netwox supports different kinds of options.
    \\They are all described here :
    \\bool : boolean
    \\  0 : false
    \\  1 : true
    \\ip : IP address (IPv4 or IPv6)
    \\  1.2.3.4
    \\  ::1
    \\eth : Ethernet address
    \\  0:2:3:4:5:6
    \\port : port number
    \\  123
    \\ips : IP addresses
    \\  1.2.3.4
    \\  1.2.3.4-1.2.3.6
    \\  1.2.3.4-1.2.3.6,3.4.5.6
    \\eths : Ethernet addresses
    \\  0:2:3:4:5:6-0:2:3:4:5:9
    \\ports : port numbers
    \\  123-456
    \\  123-456,678
    \\uint32/uint64 : unsigned integer
    \\  123
    \\int32/int64 : signed integer
    \\  -123
    \\data : arbitrary data
    \\  hello
    \\device : a valid device on the system
    \\  eth0
    \\file : filename
    \\  file.txt
    \\dir : directory
    \\  /tmp or c:/windows
    \\filter : a pcap filter
    \\  "host 1.2.3.4"
    \\encode : an encoding type
    \\  data, hexa, mixed, text, base64, nothing, synth, data_wrap, hexa_wrap
    \\  mixed_wrap, text_wrap, base64_wrap, array, dump, lowercase, uppercase, mixedh_wrap
    \\recordencode : a record encoding type
    \\  hexa, mixed, hexa_wrap, mixed_wrap, dump, mixedh_wrap, bin, pcap
    \\decode : a decoding type
    \\  data, hexa, mixed, base64
    \\dlt : device dlt type
    \\  null, ether, em3mb, ax25, pronet, chaos, ieee802, arcnet, slip, ppp
    \\  fddi, atm-rfc1483, raw, slip-bsdos, ppp-bsdos, atm-clip, ppp-serial,
    \\  ppp-ether, c-hdlc, ieee802-11, loop, linux-sll, ltalk, econet,
    \\  prism-header, aironet-header
    \\spoofip : spoof_ip_inittype
    \\  raw linkf linkb linkfb rawlinkf rawlinkb rawlinkfb linkfraw linkbraw linkfbraw link rawlink linkraw best
    \\sample : a packet sample number
    \\  1 : NETWOX_SAMPLE_IP4UDPSYSLOG
    \\  2 : NETWOX_SAMPLE_IP4TCPSYN
    \\  3 : NETWOX_SAMPLE_IP4TCPSYNACK
    \\  4 : NETWOX_SAMPLE_IP4TCPACK
    \\  5 : NETWOX_SAMPLE_IP4ICMP4PING
    \\iptype : ip type
    \\  ip4, ip6
;

/// 默认入口。
pub fn runParamValues(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) ParamValuesError![]u8 {
    const schema = tool_schemas.tool12Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return ParamValuesError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        // 静态表只有一份，由命令级 arena 持有。
        .parsed => return ctx.allocator.dupe(u8, values_text),
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(12).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n(no options)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t012_help_parses`
test "t012_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runParamValues(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "no options") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "nz 12") != null);
}

// spec `t012_lists_recordencode_including_mixedh_wrap`
test "t012_lists_recordencode_including_mixedh_wrap" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runParamValues(&t.ctx, &.{}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "recordencode : a record encoding type") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "hexa, mixed, hexa_wrap, mixed_wrap, dump, mixedh_wrap, bin, pcap") != null);
}

// spec `t012_lists_encode_and_decode`
test "t012_lists_encode_and_decode" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runParamValues(&t.ctx, &.{}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "encode : an encoding type") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "data, hexa, mixed, text, base64, nothing, synth") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "decode : a decoding type") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "data, hexa, mixed, base64") != null);
}

// spec `t012_lists_spoofip_best_and_dlt_ether`
test "t012_lists_spoofip_best_and_dlt_ether" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runParamValues(&t.ctx, &.{}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "dlt : device dlt type") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "null, ether, em3mb, ax25") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spoofip : spoof_ip_inittype") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "link rawlink linkraw best") != null);
}
