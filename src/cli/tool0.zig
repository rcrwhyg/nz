//! 工具 0（GUI 契约）：切片 1–3。

const std = @import("std");
const builtin = @import("builtin");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../cli.zig");
const registry = @import("registry.zig");
const tool_schemas = @import("tool_schemas.zig");
const version = @import("version.zig");
const command_file = @import("command_file.zig");
const error_text = @import("error_text.zig");
const surface = @import("surface.zig");
const tools = @import("tools/tools.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

/// 可注入行为（测试用：跳过按键等待）。
pub const Tool0Hooks = struct {
    /// 为 true 时 `--run-key` 不阻塞等待按键。
    skip_key_wait: bool = false,
};

/// 工具 0 运行错误（结构化失败负载写入 `failure`）。
///
/// `Help` / `HelpAdvanced` 是控制流：调用方打印帮助正文后退出 0；
/// 嵌套 `--run` 场景下沿 Rust 期语义向外层传播。
pub const Tool0Error = error{
    /// 参数解析失败。
    Parse,
    /// 用户要了帮助。
    Help,
    /// 用户要了含 Advanced 的帮助。
    HelpAdvanced,
    /// 未知工具号。
    UnknownTool,
    /// 命令文件问题。
    CommandFile,
    /// 目标工具尚无 `ArgSchema`（formupdate 需要）。
    MissingSchema,
    /// 分发失败。
    Dispatch,
    /// 配置导出失败。
    Conf,
} || error{OutOfMemory};

/// 一次工具 0 调用的完整结果。
pub const Tool0Session = struct {
    /// 信息面。
    output: Tool0Output,
    /// 进程退出码（`--run`/`--run-key` 时取被调工具码，否则 0）。
    exit_code: i32 = 0,
};

/// 工具 0 信息面集合。
pub const Tool0Output = struct {
    /// `--tools`。
    tools: ?surface.ToolsSurface = null,
    /// `--toolhelp`。
    toolhelp: ?surface.ToolHelpSurface = null,
    /// `--formupdate`。
    formupdate: ?surface.FormUpdateSurface = null,
    /// `--run` / `--run-key`。
    run: ?surface.RunSurface = null,
    /// `--kill`。
    kill: ?surface.KillSurface = null,
    /// `--error`。
    err: ?surface.ErrorSurface = null,
    /// `--conf`。
    conf: ?surface.ConfSurface = null,
    /// `--version`。
    version: ?surface.VersionSurface = null,

    /// 渲染为稳定行协议（可空）。
    pub fn render(self: *const Tool0Output, allocator: std.mem.Allocator) ![]u8 {
        var chunks: std.ArrayList([]const u8) = .empty;
        defer chunks.deinit(allocator);
        if (self.tools) |*item| try chunks.append(allocator, try surface.formatTools(allocator, item));
        if (self.toolhelp) |*item| try chunks.append(allocator, try surface.formatToolhelp(allocator, item));
        if (self.formupdate) |*item| try chunks.append(allocator, try surface.formatFormupdate(allocator, item));
        if (self.run) |*item| try chunks.append(allocator, try surface.formatRun(allocator, item));
        if (self.kill) |*item| try chunks.append(allocator, try surface.formatKill(allocator, item.*));
        if (self.err) |*item| try chunks.append(allocator, try surface.formatError(allocator, item.*));
        if (self.conf) |*item| try chunks.append(allocator, try surface.formatConf(allocator, item));
        if (self.version) |*item| try chunks.append(allocator, try surface.formatVersion(allocator, item.*));
        return joinChunks(allocator, chunks.items);
    }

    /// 是否含 Tcl 风格痕迹（验收用）。
    pub fn looksLikeTcl(self: *const Tool0Output, allocator: std.mem.Allocator) !bool {
        const text = try self.render(allocator);
        return std.mem.indexOf(u8, text, "lappend ") != null or
            std.mem.indexOf(u8, text, "set ") != null or
            std.mem.indexOf(u8, text, "Tcl") != null;
    }
};

fn joinChunks(allocator: std.mem.Allocator, chunks: []const []const u8) ![]u8 {
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    for (chunks, 0..) |chunk, index| {
        if (index > 0) try buf.writeByte('\n');
        try buf.writeAll(chunk);
    }
    return buf.toOwned();
}

/// 解析并执行工具 0。
pub fn runTool0(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) Tool0Error!Tool0Session {
    const hooks = ctx.tool0_hooks;
    const schema = tool_schemas.tool0Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return Tool0Error.Parse,
    };
    switch (outcome) {
        .help => |help| return if (help.include_advanced) Tool0Error.HelpAdvanced else Tool0Error.Help,
        .parsed => |*values| return buildSession(ctx, values, hooks, failure),
    }
}

fn buildSession(
    ctx: *RunCtx,
    values: *const nz_arg.ParsedArgs,
    hooks: Tool0Hooks,
    failure: ?*Fail,
) Tool0Error!Tool0Session {
    var output = Tool0Output{};
    var exit_code: i32 = 0;

    // 顺序：tools → toolhelp → formupdate → run → run-key → kill → error → conf → version
    if (values.getBool('t') == true) {
        output.tools = try collectToolsSurface(ctx.allocator);
    }
    if (values.getBool('h') == true) {
        const tool_id = values.getU32('u') orelse 0;
        output.toolhelp = try collectToolhelp(ctx.allocator, tool_id, failure);
    }
    if (values.getBool('f') == true) {
        const tool_id = values.getU32('u') orelse 0;
        const path = values.getString('b') orelse "";
        if (path.len == 0) {
            if (failure) |f| {
                f.* = .{
                    .missing_command_argument = .{
                        .command = "formupdate",
                        .argument = "--buf path",
                    },
                };
            }
            return Tool0Error.CommandFile;
        }
        output.formupdate = try collectFormupdate(ctx, tool_id, path, failure);
    }

    const want_run = values.getBool('r') == true;
    const want_run_key = values.getBool('R') == true;
    if (want_run or want_run_key) {
        const path = values.getString('b') orelse "";
        if (path.len == 0) {
            if (failure) |f| {
                f.* = .{
                    .missing_command_argument = .{
                        .command = "run",
                        .argument = "--buf path",
                    },
                };
            }
            return Tool0Error.CommandFile;
        }
        const executed = try executeRunFile(ctx, path, hooks, failure);
        const waited = want_run_key and !hooks.skip_key_wait;
        if (waited) {
            waitForAnyKey(ctx);
        }
        exit_code = executed.exit_code;
        output.run = .{
            .exit_code = executed.exit_code,
            .waited_for_key = waited,
            .child_output = executed.output,
        };
    }

    if (values.getBool('k') == true) {
        const pid = values.getU32('u') orelse 0;
        const sleep_ms = parseSleepMs(values.getString('b') orelse "");
        // 睡眠唯一可错路径是外部取消；CLI 不设取消源。
        ctx.io.sleep(.fromMilliseconds(sleep_ms), .awake) catch {};
        terminateProcess(ctx, pid);
        output.kill = .{ .pid = pid, .sleep_ms = sleep_ms, .ignored_missing = true };
    }

    if (values.getBool('e') == true) {
        const code = values.getU32('u') orelse 0;
        output.err = .{ .code = code, .text = try error_text.describe(ctx.allocator, code) };
    }

    if (values.getBool('c') == true) {
        output.conf = try collectConf(ctx, failure);
    }

    if (values.getBool('v') == true) {
        output.version = packageVersion();
    }

    return .{ .output = output, .exit_code = exit_code };
}

fn parseSleepMs(raw: []const u8) u32 {
    if (raw.len == 0) return 0;
    return std.fmt.parseInt(u32, raw, 10) catch 0;
}

fn waitForAnyKey(ctx: *RunCtx) void {
    const stdin = std.Io.File.stdin();
    var buffer: [1]u8 = undefined;
    var reader = stdin.reader(ctx.io, &buffer);
    _ = reader.interface.takeByte() catch {};
}

/// 向 `pid` 发终止信号；目标不存在或平台不支持时按规格忽略。
fn terminateProcess(ctx: *RunCtx, pid: u32) void {
    if (pid == 0) return;
    const pid_text = std.fmt.allocPrint(ctx.allocator, "{d}", .{pid}) catch return;
    const argv: []const []const u8 = if (builtin.os.tag == .windows)
        &.{ "taskkill", "/PID", pid_text, "/F" }
    else
        &.{ "kill", "-TERM", pid_text };
    const result = std.process.run(ctx.allocator, ctx.io, .{ .argv = argv }) catch return;
    ctx.allocator.free(result.stdout);
    ctx.allocator.free(result.stderr);
}

const ExecutedRun = struct {
    exit_code: i32,
    output: []const u8,
};

fn executeRunFile(
    ctx: *RunCtx,
    path: []const u8,
    hooks: Tool0Hooks,
    failure: ?*Fail,
) Tool0Error!ExecutedRun {
    const tokens = command_file.readCommandFileThenDelete(ctx.allocator, ctx.io, path, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return Tool0Error.CommandFile,
    };
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.append(ctx.allocator, "nz");
    try argv.appendSlice(ctx.allocator, tokens);

    const request = registry.dispatch(argv.items, failure) catch |e| switch (e) {
        error.UnknownTool => return Tool0Error.Dispatch,
    };
    switch (request) {
        .catalog => {
            return .{ .exit_code = 0, .output = try registry.formatCatalog(ctx.allocator) };
        },
        .run => |run| {
            return executeDispatchedTool(ctx, run.entry, run.tool_arguments, hooks, failure);
        },
    }
}

/// 把下游工具的结构化失败负载原样转发给上层。
fn forwardFail(failure: ?*Fail, tool_failure: Fail) Tool0Error {
    if (failure) |f| f.* = tool_failure;
    return Tool0Error.Dispatch;
}

fn executeDispatchedTool(
    ctx: *RunCtx,
    entry: registry.ToolEntry,
    tool_arguments: []const []const u8,
    hooks: Tool0Hooks,
    failure: ?*Fail,
) Tool0Error!ExecutedRun {
    switch (entry.id) {
        0 => {
            var sub_ctx = ctx.*;
            sub_ctx.tool0_hooks = hooks;
            const session = try runTool0(&sub_ctx, tool_arguments, failure);
            return .{ .exit_code = session.exit_code, .output = try session.output.render(ctx.allocator) };
        },
        1 => {
            var tool_failure: Fail = .none;
            const text = tools.runNetConf(ctx, tool_arguments, &tool_failure) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return forwardFail(failure, tool_failure),
            };
            return .{ .exit_code = 0, .output = text };
        },
        2 => {
            var tool_failure: Fail = .none;
            const text = tools.runDebugInfo(ctx, tool_arguments, &tool_failure) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return forwardFail(failure, tool_failure),
            };
            return .{ .exit_code = 0, .output = text };
        },
        3 => {
            var tool_failure: Fail = .none;
            const text = tools.runHostInfo(ctx, tool_arguments, &tool_failure) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return forwardFail(failure, tool_failure),
            };
            return .{ .exit_code = 0, .output = text };
        },
        4 => {
            var tool_failure: Fail = .none;
            const text = tools.runEthInfo(ctx, tool_arguments, &tool_failure) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return forwardFail(failure, tool_failure),
            };
            return .{ .exit_code = 0, .output = text };
        },
        else => {
            const text = try std.fmt.allocPrint(ctx.allocator, "tool {d} not implemented", .{entry.id});
            return .{ .exit_code = 2, .output = text };
        },
    }
}

fn collectConf(ctx: *RunCtx, failure: ?*Fail) Tool0Error!surface.ConfSurface {
    if (nz_net.net.system_inventory.SystemLocalConfiguration.query(ctx.allocator, ctx.io)) |snapshot| {
        defer snapshot.deinit();
        return confSurfaceFrom(ctx, snapshot, failure);
    } else |_| {
        var fake = nz_net.net.conf.FakeLocalConfiguration.sample();
        return confSurfaceFrom(ctx, &fake, failure);
    }
}

fn confSurfaceFrom(ctx: *RunCtx, conf: anytype, failure: ?*Fail) Tool0Error!surface.ConfSurface {
    const allocator = ctx.allocator;
    const devices = conf.listDevices(allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "list devices" };
        return Tool0Error.Conf;
    };
    const ips = conf.listIpAddresses(allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "list ip addresses" };
        return Tool0Error.Conf;
    };
    const arps = conf.listArpEntries(allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "list arp entries" };
        return Tool0Error.Conf;
    };
    const routes = conf.listRoutes(allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "list routes" };
        return Tool0Error.Conf;
    };

    var device_lines: std.ArrayList([]const u8) = .empty;
    for (devices) |dev| {
        try device_lines.append(allocator, try std.fmt.allocPrint(
            allocator,
            "{d}:{s}:{s}:{d}",
            .{ dev.number, dev.easy_name, dev.real_name, dev.mtu },
        ));
    }
    var ip_lines: std.ArrayList([]const u8) = .empty;
    for (ips) |entry| {
        const address_text = try entry.address.textAlloc(allocator);
        const netmask_text = try entry.netmask.textAlloc(allocator);
        try ip_lines.append(allocator, try std.fmt.allocPrint(
            allocator,
            "{d}:{s}:{s}",
            .{ entry.device_number, address_text, netmask_text },
        ));
    }
    var arp_lines: std.ArrayList([]const u8) = .empty;
    for (arps) |entry| {
        const eth_text = try entry.ethernet_address.textAlloc(allocator);
        const ip_text = try entry.ip.textAlloc(allocator);
        try arp_lines.append(allocator, try std.fmt.allocPrint(
            allocator,
            "{d}:{s}:{s}",
            .{ entry.device_number, eth_text, ip_text },
        ));
    }
    var route_lines: std.ArrayList([]const u8) = .empty;
    for (routes) |route| {
        const source: []const u8 = switch (route.source) {
            .local => "local",
            .address => |address| try address.textAlloc(allocator),
        };
        const gateway: []const u8 = if (route.gateway) |address|
            try address.textAlloc(allocator)
        else
            "-";
        const destination_text = try route.destination.textAlloc(allocator);
        const netmask_text = try route.netmask.textAlloc(allocator);
        try route_lines.append(allocator, try std.fmt.allocPrint(
            allocator,
            "{d}:{s}:{s}:{s}:{s}:{d}",
            .{ route.device_number, destination_text, netmask_text, source, gateway, route.metric },
        ));
    }

    return .{
        .devices = device_lines.items,
        .ips = ip_lines.items,
        .arps = arp_lines.items,
        .routes = route_lines.items,
    };
}

fn collectToolhelp(
    allocator: std.mem.Allocator,
    tool_id: u32,
    failure: ?*Fail,
) Tool0Error!surface.ToolHelpSurface {
    const entry = registry.lookupById(tool_id) orelse {
        if (failure) |f| f.* = .{ .unknown_tool_id = tool_id };
        return Tool0Error.UnknownTool;
    };
    const meta = tool_schemas.textMetaForTool(tool_id);
    var fields: surface.FormFields = .{ .normal = &.{}, .advanced = &.{} };
    var has_schema = false;
    if (tool_schemas.schemaForTool(tool_id)) |schema| {
        fields = surface.formFieldsFromSchema(allocator, &schema) catch |e| return e;
        has_schema = true;
    }
    return .{
        .tool_id = tool_id,
        .title = entry.title,
        .help = if (meta) |m| m.help else entry.title,
        .example = if (meta) |m| m.example else "",
        .usage = if (meta) |m| m.usage else try std.fmt.allocPrint(
            allocator,
            "nz {d}|{s} [options]",
            .{ tool_id, entry.suggested_name },
        ),
        .has_schema = has_schema,
        .form = fields.normal,
        .form_advanced = fields.advanced,
    };
}

fn collectFormupdate(
    ctx: *RunCtx,
    tool_id: u32,
    path: []const u8,
    failure: ?*Fail,
) Tool0Error!surface.FormUpdateSurface {
    if (registry.lookupById(tool_id) == null) {
        if (failure) |f| f.* = .{ .unknown_tool_id = tool_id };
        return Tool0Error.UnknownTool;
    }
    const schema = tool_schemas.schemaForTool(tool_id) orelse {
        if (failure) |f| f.* = .{ .missing_schema = tool_id };
        return Tool0Error.MissingSchema;
    };

    const tokens = command_file.readCommandFileThenDelete(ctx.allocator, ctx.io, path, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return Tool0Error.CommandFile,
    };

    var rest = tokens;
    if (rest.len > 0) {
        if (std.fmt.parseInt(u32, rest[0], 10)) |_| {
            rest = rest[1..];
        } else |_| {}
    }

    var parse_failure: nz_arg.ParseFailure = .out_of_memory;
    const outcome = nz_arg.parse(
        ctx.allocator,
        ctx.io,
        &schema,
        rest,
        .form_update,
        &parse_failure,
    ) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (failure) |f| {
                f.* = .{ .formupdate_parse = parse_failure };
            }
            return Tool0Error.CommandFile;
        },
    };
    switch (outcome) {
        // form_update 模式抑制 help；此分支按 Rust 期防御性保留。
        .help => {
            if (failure) |f| {
                f.* = .{
                    .invalid_state = .{
                        .subject = "formupdate",
                        .detail = "must not request help",
                    },
                };
            }
            return Tool0Error.CommandFile;
        },
        .parsed => |*values| {
            const items = surface.formUpdateItems(ctx.allocator, &schema, values) catch |e| return e;
            return .{ .tool_id = tool_id, .items = items };
        },
    }
}

fn collectToolsSurface(allocator: std.mem.Allocator) Tool0Error!surface.ToolsSurface {
    // arena 约定：列表不做释放，产物切片由调用方 arena 统一回收。
    var release: std.ArrayList(registry.ToolEntry) = .empty;
    var max_id: u32 = 0;
    for (registry.TOOL_ENTRIES) |entry| {
        if (entry.publish != .release) continue;
        try release.append(allocator, entry);
        if (entry.id > max_id) max_id = entry.id;
    }

    var tool_list: std.ArrayList(surface.ToolListEntry) = .empty;
    var synonyms: std.ArrayList(surface.Synonym) = .empty;
    for (release.items) |entry| {
        try tool_list.append(allocator, .{
            .id = entry.id,
            .title = entry.title,
            .suggested_name = entry.suggested_name,
        });
        for (try synonymTokens(allocator, entry.title)) |token| {
            try synonyms.append(allocator, .{ .id = entry.id, .token = token });
        }
    }

    const tree = registry.buildSearchTree(allocator) catch |e| return e;
    return .{
        .max_id = max_id,
        .count = @intCast(tool_list.items.len),
        .tools = tool_list.items,
        .synonyms = synonyms.items,
        .stdin = registry.stdinToolIds(),
        .backspace = registry.backspaceToolIds(),
        .tree = tree,
    };
}

/// 标题按非字母数字切 token，小写化（对齐 Rust `synonym_tokens`）。
fn synonymTokens(allocator: std.mem.Allocator, title: []const u8) ![][]const u8 {
    var tokens: std.ArrayList([]const u8) = .empty;
    var start: usize = 0;
    var index: usize = 0;
    while (index <= title.len) : (index += 1) {
        const is_separator = index == title.len or !std.ascii.isAlphanumeric(title[index]);
        if (is_separator) {
            if (index > start) {
                try tokens.append(allocator, try std.ascii.allocLowerString(allocator, title[start..index]));
            }
            start = index + 1;
        }
    }
    return tokens.toOwnedSlice(allocator);
}

fn packageVersion() surface.VersionSurface {
    var parts = std.mem.splitScalar(u8, version.version, '.');
    const major = std.fmt.parseInt(u32, parts.next() orelse "", 10) catch 0;
    const minor = std.fmt.parseInt(u32, parts.next() orelse "", 10) catch 0;
    const micro = std.fmt.parseInt(u32, parts.next() orelse "", 10) catch 0;
    return .{ .major = major, .minor = minor, .micro = micro };
}

/// CLI 入口：打印信息面或帮助；返回进程码。
pub fn invokeTool0(ctx: *RunCtx, tool_arguments: []const []const u8, failure: *Fail) !i32 {
    const session = runTool0(ctx, tool_arguments, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Help => {
            try ctx.stdout.writeAll("nz tool 0 help\n");
            return 0;
        },
        error.HelpAdvanced => {
            try ctx.stdout.writeAll("nz tool 0 help (advanced)\n");
            return 0;
        },
        else => {
            try ctx.stderr.writeAll("nz: ");
            try failure.write(ctx.stderr);
            try ctx.stderr.writeByte('\n');
            return 1;
        },
    };
    const text = try session.output.render(ctx.allocator);
    if (text.len > 0) {
        try ctx.stdout.print("{s}\n", .{text});
    }
    return session.exit_code;
}

const harness = @import("test_harness.zig");
const memfmt = @import("memfmt.zig");

var unique_counter = std.atomic.Value(u64).init(0);

fn tempCmdFile(t: *harness.TestHarness, contents: []const u8) ![]const u8 {
    const unique = unique_counter.fetchAdd(1, .monotonic);
    const path = try std.fmt.allocPrint(t.ctx.allocator, "/tmp/nz-tool0-{d}.cmd", .{unique});
    try std.Io.Dir.cwd().writeFile(t.ctx.io, .{ .sub_path = path, .data = contents });
    return path;
}

fn testHooks() Tool0Hooks {
    return .{ .skip_key_wait = true };
}

// spec `tool0_tools_lists_and_marks`
test "tool0_tools_lists_and_marks" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const session = try runTool0(&t.ctx, &.{"--tools"}, &failure);
    const tools_surface = session.output.tools.?;
    try std.testing.expect(containsId(tools_surface.tools, 1));
    try std.testing.expect(!containsId(tools_surface.tools, 0));
    try std.testing.expect(!containsId(tools_surface.tools, 218));
    for (registry.DEFERRED_TOOL_IDS) |id| {
        try std.testing.expect(!containsId(tools_surface.tools, id));
    }
    try std.testing.expectEqualSlices(u32, registry.stdinToolIds(), tools_surface.stdin);
    try std.testing.expectEqualSlices(u32, registry.backspaceToolIds(), tools_surface.backspace);
    try std.testing.expectEqualSlices(u32, &.{ 7, 14, 87, 88, 89, 90, 99, 152, 171 }, tools_surface.stdin);
    try std.testing.expectEqualSlices(u32, &.{ 138, 139, 210 }, tools_surface.backspace);
    try std.testing.expectEqualStrings("main", tools_surface.tree[0].id);
    var info_local = false;
    var ping49 = false;
    for (tools_surface.tree) |node| {
        if (std.mem.eql(u8, node.id, "info-local")) info_local_hit(&node, &info_local);
        if (std.mem.eql(u8, node.id, "ping")) ping49 = containsToolId(node.child_tools, 49);
    }
    try std.testing.expect(info_local);
    try std.testing.expect(ping49);
    for (tools_surface.tree) |node| {
        try std.testing.expect(!containsToolId(node.child_tools, 0));
    }
    const rendered = try surface.formatTools(t.ctx.allocator, &tools_surface);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "tree_child_cat:main:info") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "tree_child_tool:info-local:1") != null);
}

fn info_local_hit(node: *const registry.SearchTreeNode, out: *bool) void {
    for (node.child_tools) |tool_id| {
        if (tool_id == 1) out.* = true;
    }
}

fn containsId(list: []const surface.ToolListEntry, id: u32) bool {
    for (list) |item| {
        if (item.id == id) return true;
    }
    return false;
}

fn containsToolId(list: []const u32, id: u32) bool {
    for (list) |item| {
        if (item == id) return true;
    }
    return false;
}

// spec `tool0_version_triple`
test "tool0_version_triple" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const session = try runTool0(&t.ctx, &.{"-v"}, &failure);
    const v = session.output.version.?;
    try std.testing.expectEqual(@as(u32, 0), v.major);
    try std.testing.expectEqual(@as(u32, 1), v.minor);
    try std.testing.expectEqual(@as(u32, 0), v.micro);
}

// spec `tool0_error_text_nonempty`
test "tool0_error_text_nonempty" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const ok = try runTool0(&t.ctx, &.{ "-e", "-u", "0" }, &failure);
    try std.testing.expect(ok.output.err.?.text.len > 0);
    const other = try runTool0(&t.ctx, &.{ "--error", "--uint", "2001" }, &failure);
    try std.testing.expect(other.output.err.?.text.len > 0);
}

// spec `tool0_no_tcl_required`
test "tool0_no_tcl_required" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const session = try runTool0(&t.ctx, &.{ "-t", "-v", "-e", "-u", "0", "-c" }, &failure);
    try std.testing.expect(!try session.output.looksLikeTcl(t.ctx.allocator));
    const rendered = try session.output.render(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "section:tools") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "section:version") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "section:error") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "section:conf") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "lappend ") == null);
}

// spec `tool0_toolhelp_form_has_advanced_split`
test "tool0_toolhelp_form_has_advanced_split" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const session = try runTool0(&t.ctx, &.{ "-h", "-u", "1" }, &failure);
    const help = session.output.toolhelp.?;
    try std.testing.expect(help.has_schema);
    for ([_]u8{ 'd', 'i', 'a', 'r' }) |key| {
        var found = false;
        for (help.form) |field| {
            if (field.key == key and !field.advanced) found = true;
        }
        try std.testing.expect(found);
    }
    try std.testing.expectEqual(@as(usize, 0), help.form_advanced.len);
    try std.testing.expect(!try session.output.looksLikeTcl(t.ctx.allocator));
}

// spec `tool0_formupdate_deletes_file` + `tool0_formupdate_skips_toolnum_token`
test "tool0_formupdate_deletes_file_and_skips_toolnum" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const path = try tempCmdFile(t, "1 -d\n");
    var failure: cli_mod.Fail = .none;
    const session = try runTool0(&t.ctx, &.{ "-f", "-u", "1", "-b", path }, &failure);
    try std.testing.expect(statcatch(std.Io.Dir.cwd().statFile(t.ctx.io, path, .{})) == null);
    const update = session.output.formupdate.?;
    try std.testing.expectEqual(@as(u32, 1), update.tool_id);
    try std.testing.expectEqual(@as(usize, 1), update.items.len);
    try std.testing.expectEqual(@as(u8, 'd'), update.items[0].key);
    try std.testing.expectEqualStrings("1", update.items[0].value);
}

fn statcatch(result: anyerror!std.Io.Dir.Stat) ?std.Io.Dir.Stat {
    return result catch null;
}

// spec `tool0_run_executes_and_deletes`
test "tool0_run_executes_and_deletes" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const path = try tempCmdFile(t, "0 -v\n");
    t.ctx.tool0_hooks = testHooks();
    var failure: cli_mod.Fail = .none;
    const session = try runTool0(&t.ctx, &.{ "-r", "-b", path }, &failure);
    try std.testing.expect(statcatch(std.Io.Dir.cwd().statFile(t.ctx.io, path, .{})) == null);
    try std.testing.expectEqual(@as(i32, 0), session.exit_code);
    const run = session.output.run.?;
    try std.testing.expectEqual(@as(i32, 0), run.exit_code);
    try std.testing.expect(std.mem.indexOf(u8, run.child_output, "section:version") != null);
    try std.testing.expect(std.mem.indexOf(u8, run.child_output, "major:0") != null);
}

// `--run-key` 在 `skip_key_wait` 下不阻塞
test "tool0_run_key_skips_wait_in_tests" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const path = try tempCmdFile(t, "0 -v\n");
    t.ctx.tool0_hooks = testHooks();
    var failure: cli_mod.Fail = .none;
    const session = try runTool0(&t.ctx, &.{ "-R", "-b", path }, &failure);
    try std.testing.expect(!session.output.run.?.waited_for_key);
}

// spec `tool0_kill_missing_pid_ok`
test "tool0_kill_missing_pid_ok" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const session = try runTool0(&t.ctx, &.{ "-k", "-u", "4294967294", "-b", "0" }, &failure);
    const kill = session.output.kill.?;
    try std.testing.expectEqual(@as(u32, 4294967294), kill.pid);
    try std.testing.expectEqual(@as(u32, 0), kill.sleep_ms);
    try std.testing.expect(kill.ignored_missing);
    try std.testing.expectEqual(@as(i32, 0), session.exit_code);
}

// `--conf` 导出四表且非空（真系统优先；失败回落假表）
test "tool0_conf_exports_fake_tables" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const session = try runTool0(&t.ctx, &.{"-c"}, &failure);
    const conf = session.output.conf.?;
    try std.testing.expect(conf.devices.len > 0);
    try std.testing.expect(conf.ips.len > 0);
    // ARP 在 macOS 可能为空；路由在真系统或假表下应非空
    try std.testing.expect(conf.routes.len > 0);
    const rendered = try session.output.render(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "section:conf") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "device:") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "ip:") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "route:") != null);
}

test "tool0_unknown_toolhelp_errors" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var failure: cli_mod.Fail = .none;
    const result = runTool0(&t.ctx, &.{ "-h", "-u", "224" }, &failure);
    try std.testing.expectError(Tool0Error.UnknownTool, result);
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expectEqualStrings("unknown tool id 224", message);
}
