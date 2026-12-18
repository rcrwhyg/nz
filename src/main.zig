//! `nz` CLI：数字工具号与具名子命令双模式分发。

const std = @import("std");
const cli = @import("cli.zig");

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const argv: []const []const u8 = try init.minimal.args.toSlice(allocator);

    var stdout_buffer: [8192]u8 = undefined;
    var stdout_writer = std.Io.File.Writer.init(.stdout(), init.io, &stdout_buffer);
    var stderr_buffer: [4096]u8 = undefined;
    var stderr_writer = std.Io.File.Writer.init(.stderr(), init.io, &stderr_buffer);

    var failure: cli.Fail = .none;
    var ctx = cli.RunCtx{
        .allocator = allocator,
        .io = init.io,
        .stdout = &stdout_writer.interface,
        .stderr = &stderr_writer.interface,
    };
    defer {
        ctx.stdout.flush() catch {};
        ctx.stderr.flush() catch {};
    }

    const request = cli.registry.dispatch(argv, &failure) catch {
        try ctx.stderr.writeAll("nz: ");
        try failure.write(ctx.stderr);
        try ctx.stderr.writeByte('\n');
        ctx.stderr.flush() catch {};
        std.process.exit(1);
    };
    switch (request) {
        .catalog => {
            const text = try cli.registry.formatCatalog(allocator);
            try ctx.stdout.print("{s}\n", .{text});
        },
        .run => |run| {
            const code = try cli.registry.invokeTool(&ctx, run.entry, run.tool_arguments, &failure);
            if (code != 0) {
                ctx.stdout.flush() catch {};
                ctx.stderr.flush() catch {};
                std.process.exit(@truncate(@as(u32, @intCast(code))));
            }
        },
    }
}
