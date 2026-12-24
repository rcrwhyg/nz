//! 工具 133：规范化 URL/URI（url-convert）。
//!
//! 对照 `spec/netwox/http/133.md` 与 `tools/000133.c`：离线解码并规范化
//! 路径、查询串、fragment、authority 与默认端口；成功返回单行 canonical URL。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 工具 133 失败。
pub const UrlConvertError = error{
    /// 参数解析或 URI 规范化失败。
    Parse,
} || error{OutOfMemory};

/// 默认入口。
pub fn runUrlConvert(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) UrlConvertError![]u8 {
    const schema = tool_schemas.tool133Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return UrlConvertError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const uri = values.getString('u').?;
            return nz_net.dat.url.canonicalize(ctx.allocator, uri) catch |canonical_error|
                switch (canonical_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotImplemented => {
                        if (failure) |f| f.* = .{ .not_implemented = "uri scheme" };
                        return UrlConvertError.Parse;
                    },
                    else => {
                        if (failure) |f| {
                            f.* = .{
                                .invalid_value = .{
                                    .field = "uri",
                                    .value = uri,
                                },
                            };
                        }
                        return UrlConvertError.Parse;
                    },
                };
        },
    }
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(133).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -u|--uri  uri to convert (required)");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

// spec `t133_help_parses`
test "t133_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runUrlConvert(&t.ctx, &.{"--help"}, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "url-convert") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--uri") != null);
}

// spec `t133_canon_collapses_dotdot`
test "t133_canon_collapses_dotdot" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runUrlConvert(
        &t.ctx,
        &.{ "--uri", "http://server/path/../foo" },
        null,
    );
    try std.testing.expectEqualStrings("http://server/foo", output);
}

test "t133_canonicalizes_query_and_fragment" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const output = try runUrlConvert(
        &t.ctx,
        &.{ "-u", "http://server/a/./b?x=a+b#f%20g" },
        null,
    );
    try std.testing.expectEqualStrings(
        "http://server/a/b?x=a%20b#f%20g",
        output,
    );
}

test "t133_unknown_scheme_fails_not_implemented" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runUrlConvert(
        &t.ctx,
        &.{ "--uri", "mailto:user@example.com" },
        &failure,
    );
    try std.testing.expectError(UrlConvertError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "not implemented") != null);
}

test "t133_invalid_uri_fails_with_value" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runUrlConvert(&t.ctx, &.{ "-u", "http://server/%zz" }, &failure);
    try std.testing.expectError(UrlConvertError.Parse, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "http://server/%zz") != null);
}
