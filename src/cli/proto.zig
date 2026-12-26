//! M5 现代协议包命令入口：`nz proto <protocol> ...`。

const std = @import("std");
const runtime = @import("runtime.zig");
const dhcp6_command = @import("proto_dhcp6.zig");
const rtp_command = @import("proto_rtp.zig");
const igmp_command = @import("proto_igmp.zig");
const mld_command = @import("proto_mld.zig");

const RunCtx = runtime.RunCtx;

const usage =
    "Usage: nz proto <protocol> <command> [options]\n" ++
    "Protocols: dhcp6, igmp, mld, rtp\n" ++
    "Commands: parse, build, validate (dhcp6), help\n";

/// 执行 `nz proto` 子命令。
pub fn run(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    if (arguments.len == 0) {
        try ctx.stderr.writeAll(usage);
        return 2;
    }
    const protocol = arguments[0];
    const rest = arguments[1..];
    if (std.mem.eql(u8, protocol, "help") or
        std.mem.eql(u8, protocol, "--help") or
        std.mem.eql(u8, protocol, "-h"))
    {
        try ctx.stdout.writeAll(usage);
        return 0;
    }
    if (std.mem.eql(u8, protocol, "dhcp6")) return dhcp6_command.run(ctx, rest);
    if (std.mem.eql(u8, protocol, "igmp")) return igmp_command.run(ctx, rest);
    if (std.mem.eql(u8, protocol, "mld")) return mld_command.run(ctx, rest);
    if (std.mem.eql(u8, protocol, "rtp")) return rtp_command.run(ctx, rest);
    try ctx.stderr.print("nz proto: unknown protocol: {s}\n", .{protocol});
    return 2;
}
