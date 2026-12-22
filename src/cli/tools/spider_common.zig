//! Spider 命令行工具（139/210）共用的参数、真实 HTTP fetcher 与执行路径。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../cli.zig");
const tool_schemas = @import("../tool_schemas.zig");
const memfmt = @import("../memfmt.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const client_socket = nz_net.net.sock;
const http = nz_net.net.http;
const spider = nz_net.net.spider;

/// Spider 工具失败。
pub const Error = nz_net.err.Error || error{ Parse, Output };

/// Spider 公共参数。
pub const Options = struct {
    url: []const u8,
    rootdir: []const u8,
    verbose: bool,
};

/// 参数解析结果。
pub const ParseOutcome = union(enum) {
    help: bool,
    options: Options,
};

/// 解析 139/210 共同的 `-u/-r/-v` 参数。
pub fn parseOptions(
    ctx: *RunCtx,
    schema: *const nz_arg.ArgSchema,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) Error!ParseOutcome {
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Parse,
    };

    switch (outcome) {
        .help => |help| return .{ .help = help.include_advanced },
        .parsed => |*values| {
            return .{ .options = .{
                .url = values.getString('u').?,
                .rootdir = values.getString('r') orelse "./spider",
                .verbose = values.getBool('v') orelse false,
            } };
        },
    }
}

/// 使用真实 HTTP 抓取并运行流水线。
pub fn runReal(
    ctx: *RunCtx,
    options: Options,
    stay_in_start_dir: bool,
    failure: ?*Fail,
) Error![]u8 {
    var fetcher = RealFetcher{
        .allocator = ctx.allocator,
        .io = ctx.io,
        .client = http.Client.init(ctx.allocator, ctx.io, .{}),
    };
    return execute(
        ctx,
        options,
        stay_in_start_dir,
        &fetcher,
        failure,
    );
}

/// 使用注入 fetcher 运行流水线。
pub fn execute(
    ctx: *RunCtx,
    options: Options,
    stay_in_start_dir: bool,
    fetcher: anytype,
    failure: ?*Fail,
) Error![]u8 {
    const config = spider.PipelineConfig{
        .localrootdir = options.rootdir,
        .stay_in_start_dir = stay_in_start_dir,
        .trace = if (options.verbose) ctx.stdout else null,
    };
    const starts = [_][]const u8{options.url};
    spider.runPipeline(
        ctx.allocator,
        ctx.io,
        config,
        starts[0..],
        fetcher,
    ) catch |pipeline_error| return failPipeline(
        pipeline_error,
        options.url,
        failure,
    );
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "spider output");
        return Error.Output;
    };
    return ctx.allocator.dupe(u8, "") catch return error.OutOfMemory;
}

/// 生成 139/210 共用帮助正文。
pub fn formatHelp(
    allocator: std.mem.Allocator,
    tool_id: u32,
    include_advanced: bool,
) ![]u8 {
    const meta = tool_schemas.textMetaForTool(tool_id).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -u|--url           starting URL (required)");
    try buf.writeAll("\n  -r|--rootdir       local spider root (default: ./spider)");
    try buf.writeAll("\n  -v|--verbose       log every GET/STORE/RELINK");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const RealFetcher = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    client: http.Client,

    pub fn fetch(
        self: *RealFetcher,
        request_allocator: std.mem.Allocator,
        url_text: []const u8,
    ) nz_net.err.Error!spider.Fetched {
        var request = self.client.prepareRequest(
            .get,
            url_text,
        ) catch |request_error| return mapHttpError(request_error);
        defer request.deinit(self.allocator);

        var resolver = nz_net.net.SystemHostResolver{ .io = self.io };
        const destination_ip = resolver.resolveFirstIp(
            request.connect_host,
        ) catch |resolve_error| return mapResolveError(resolve_error);
        var transport = client_socket.openTcpClient(
            self.io,
            .{
                .socket_type = .tcp_client,
                .init_mode = .real_easy,
                .remote_ip = destination_ip,
                .remote_port = request.connect_port,
                .address_family = addressFamily(destination_ip),
            },
        ) catch |open_error| return mapOpenError(open_error);
        defer transport.close();

        var body = std.Io.Writer.Allocating.init(request_allocator);
        defer body.deinit();
        var response = self.client.execute(
            &transport,
            &request,
            null,
            &body.writer,
        ) catch |execute_error| return mapHttpError(execute_error);
        defer response.deinit(self.allocator);

        const content_type = if (response.content_type) |value|
            request_allocator.dupe(u8, value) catch return error.OutOfMemory
        else
            request_allocator.dupe(u8, "") catch return error.OutOfMemory;
        errdefer request_allocator.free(content_type);
        const body_bytes = body.toOwnedSlice() catch return error.OutOfMemory;
        return .{
            .status_code = response.status_code,
            .content_type = content_type,
            .body = body_bytes,
        };
    }
};

fn failPipeline(
    value: nz_net.err.Error,
    url: []const u8,
    failure: ?*Fail,
) Error {
    switch (value) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidParameter => {
            setInvalid(failure, "url", url);
            return error.Parse;
        },
        error.NotImplemented => {
            setUnsupported(failure, "spider URL");
            return error.NotImplemented;
        },
        else => {
            setOperationFailure(failure, "web spider");
            return error.System;
        },
    }
}

fn mapHttpError(value: http.Error) nz_net.err.Error {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => error.InvalidParameter,
        error.UnsupportedScheme => error.NotImplemented,
        else => error.System,
    };
}

fn mapResolveError(value: nz_net.err.Error) nz_net.err.Error {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => error.InvalidParameter,
        error.NotImplemented => error.NotImplemented,
        else => error.System,
    };
}

fn mapOpenError(value: nz_net.err.Error) nz_net.err.Error {
    return switch (value) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidParameter => error.InvalidParameter,
        error.NotImplemented => error.NotImplemented,
        else => error.System,
    };
}

fn setInvalid(failure: ?*Fail, field: []const u8, value: []const u8) void {
    if (failure) |f| {
        f.* = .{
            .invalid_value = .{
                .field = field,
                .value = value,
            },
        };
    }
}

fn setUnsupported(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .unsupported = .{ .subject = subject } };
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}

fn addressFamily(address: nz_net.net.ip.IpAddress) client_socket.AddressFamily {
    return switch (address) {
        .v4 => .ip4,
        .v6 => .ip6,
    };
}
