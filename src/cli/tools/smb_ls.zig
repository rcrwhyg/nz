//! 工具 202：列出 SMB/CIFS 共享目录内容（smb-ls）。
//!
//! 对照 `spec/netwox/smb/202.md`、`tools/000202.c` 与
//! `modules/smb/smbcli.c`：使用 share 模式连接 `--share`，通过
//! Transaction2 `FIND_FIRST2` / `FIND_NEXT2` 收集 `--dirname` 下的
//! 目录项，过滤 `.` 与 `..` 后逐行输出目录或文件大小。

const std = @import("std");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const smb_common = @import("smb_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const smb = nz_net.net.smb;
// 对齐 C pathstat：文件大小高 32 位非零时输出 0x80000000 哨兵。
const pathstat_size_gt_2g: u32 = 0x80000000;

/// 工具 202 失败。
pub const SmbLsError = smb_common.Error;

/// 默认入口：真实 TCP 客户端与 SMBv1 会话。
pub fn runSmbLs(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SmbLsError![]u8 {
    const parsed = try smb_common.parsePathOptions(
        ctx,
        &tool_schemas.tool202Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatPathHelp(
                ctx.allocator,
                202,
                include_advanced,
            );
        },
        .options => |options| {
            try smb_common.ensureTransportSupported(options.common, failure);
            var transport = try smb_common.openClient(
                ctx.io,
                smb_common.buildSockInfo(options.common),
                failure,
            );
            defer transport.close();
            var session = smb_common.TcpSession{
                .ctx = ctx,
                .transport = &transport,
            };
            return execute(ctx, options, &session, failure);
        },
    }
}

/// 注入 SMB 会话运行（测试/回放）。
pub fn runSmbLsWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    session: anytype,
    failure: ?*Fail,
) SmbLsError![]u8 {
    const parsed = try smb_common.parsePathOptions(
        ctx,
        &tool_schemas.tool202Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return smb_common.formatPathHelp(
                ctx.allocator,
                202,
                include_advanced,
            );
        },
        .options => |options| {
            try smb_common.ensureTransportSupported(options.common, failure);
            return execute(ctx, options, session, failure);
        },
    }
}

fn execute(
    ctx: *RunCtx,
    options: smb_common.PathOptions,
    session: anytype,
    failure: ?*Fail,
) SmbLsError![]u8 {
    const config = smb_common.buildConfig(ctx, options.common, false);
    session.begin(config) catch |session_error| {
        return smb_common.failSmb(session_error, failure, "SMB session");
    };
    const entries = session.listDirectory(
        ctx.allocator,
        options.dirname,
    ) catch |session_error| {
        return smb_common.failSmb(
            session_error,
            failure,
            "SMB directory listing",
        );
    };
    defer smb.freeDirectoryEntries(ctx.allocator, entries);

    try renderEntries(ctx, entries, failure);
    try smb_common.flushOutput(ctx, failure);
    session.end() catch |session_error| {
        return smb_common.failSmb(session_error, failure, "SMB disconnect");
    };
    try smb_common.flushOutput(ctx, failure);
    return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
}

fn renderEntries(
    ctx: *RunCtx,
    entries: []const smb.DirectoryEntry,
    failure: ?*Fail,
) SmbLsError!void {
    for (entries) |entry| {
        if (entry.isDirectory()) {
            ctx.stdout.print(
                "{s} (dir)\n",
                .{entry.name},
            ) catch {
                smb_common.setOperationFailure(failure, "SMB output");
                return SmbLsError.Output;
            };
        } else {
            const displayed_size: u32 = if (entry.file_size > std.math.maxInt(u32))
                pathstat_size_gt_2g
            else
                @intCast(entry.file_size);
            ctx.stdout.print(
                "{s} (file of size {d})\n",
                .{ entry.name, displayed_size },
            ) catch {
                smb_common.setOperationFailure(failure, "SMB output");
                return SmbLsError.Output;
            };
        }
    }
}

const harness = @import("../test_harness.zig");
const directory_attributes: u32 = 0x10;

const SeedEntry = struct {
    name: []const u8,
    attributes: u32 = 0,
    file_size: u64 = 0,
};

const FakeSmbSession = struct {
    seeds: []const SeedEntry = &.{},
    config: ?smb.Config = null,
    listed_dirname: ?[]const u8 = null,
    ended: bool = false,

    pub fn begin(self: *FakeSmbSession, config: smb.Config) smb.Error!void {
        self.config = config;
    }

    pub fn listDirectory(
        self: *FakeSmbSession,
        allocator: std.mem.Allocator,
        dirname: []const u8,
    ) smb.Error![]smb.DirectoryEntry {
        self.listed_dirname = dirname;
        const entries = try allocator.alloc(smb.DirectoryEntry, self.seeds.len);
        var completed: usize = 0;
        errdefer {
            for (entries[0..completed]) |entry| {
                allocator.free(entry.name);
            }
            allocator.free(entries);
        }
        for (self.seeds, 0..) |seed, index| {
            entries[index] = .{
                .name = allocator.dupe(u8, seed.name) catch
                    return smb.Error.OutOfMemory,
                .attributes = seed.attributes,
                .file_size = seed.file_size,
            };
            completed += 1;
        }
        return entries;
    }

    pub fn end(self: *FakeSmbSession) smb.Error!void {
        self.ended = true;
    }
};

// spec `t202_help_parses`
test "t202_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};

    const output = try runSmbLsWith(
        &t.ctx,
        &.{"--help"},
        &session,
        null,
    );
    try std.testing.expect(std.mem.indexOf(u8, output, "smb-ls") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--share") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--dirname") != null);
    try std.testing.expect(session.config == null);
    try std.testing.expectEqual(@as(usize, 0), t.stdoutText().len);
}

// spec `t202_lists_file_and_dir_lines`
test "t202_lists_file_and_dir_lines" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const seeds = [_]SeedEntry{
        .{
            .name = "docs",
            .attributes = directory_attributes,
        },
        .{
            .name = "readme.txt",
            .file_size = 123,
        },
    };
    var session = FakeSmbSession{ .seeds = &seeds };

    const output = try runSmbLsWith(
        &t.ctx,
        &.{
            "-i", "192.0.2.10",
            "-p", "445",
            "-s", "PUBLIC",
            "-f", "docs",
            "-u", "alice",
            "-w", "secret",
        },
        &session,
        null,
    );
    try std.testing.expectEqualStrings("", output);
    try std.testing.expectEqualStrings(
        "docs (dir)\n" ++
            "readme.txt (file of size 123)\n",
        t.stdoutText(),
    );
    try std.testing.expectEqualStrings("docs", session.listed_dirname.?);
    const config = session.config.?;
    try std.testing.expect(config.is_naked);
    try std.testing.expect(!config.is_ipc);
    try std.testing.expectEqualStrings("PUBLIC", config.share);
    try std.testing.expectEqualStrings("alice", config.user);
    try std.testing.expectEqualStrings("secret", config.password);
    try std.testing.expect(session.ended);
}

test "t202_large_file_size_sentinel" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const seeds = [_]SeedEntry{
        .{
            .name = "large.bin",
            .file_size = 0x1_0000_0000,
        },
    };
    var session = FakeSmbSession{ .seeds = &seeds };

    _ = try runSmbLsWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC", "-f", "/" },
        &session,
        null,
    );
    try std.testing.expectEqualStrings(
        "large.bin (file of size 2147483648)\n",
        t.stdoutText(),
    );
}

test "t202_requires_share_and_dirname" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var session = FakeSmbSession{};
    var failure: Fail = .none;

    const missing_share = runSmbLsWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-f", "docs" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbLsError.Parse, missing_share);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);

    failure = .none;
    const missing_dirname = runSmbLsWith(
        &t.ctx,
        &.{ "-i", "192.0.2.10", "-s", "PUBLIC" },
        &session,
        &failure,
    );
    try std.testing.expectError(SmbLsError.Parse, missing_dirname);
    try std.testing.expect(failure == .parse);
    try std.testing.expect(session.config == null);
}
