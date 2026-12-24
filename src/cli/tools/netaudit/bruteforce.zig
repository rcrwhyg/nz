//! 后置工具 98、101、130–132：syslog 洪泛与授权登录爆破。
//!
//! 默认发布二进制不编译入口，必须显式构建 `-Denable-deferred-tools=true`。
//! 仅用于本机、隔离实验室或书面授权目标；测试使用假通道与固定回调，不访问外网。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const memfmt = @import("../../memfmt.zig");
const spoof_common = @import("../common/spoof_common.zig");
const http_common = @import("../common/http_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const IpAddress = nz_net.net.ip.IpAddress;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const ParsedArgs = nz_arg.ParsedArgs;
const client_socket = nz_net.net.sock;
const SockInfo = client_socket.SockInfo;
const telnet = nz_net.net.telnet;
const ftp = nz_net.net.ftp;
const Deadline = std.Io.Clock.Timestamp;

/// 暴力破解工具共用失败集合。
pub const BruteforceError = error{
    /// 参数解析失败。
    Parse,
    /// 输入文件读取失败。
    FileIo,
    /// 网络通道或协议失败。
    Channel,
    /// 终端输出失败。
    Output,
} || error{OutOfMemory};

pub const SyslogFloodError = BruteforceError;
pub const TelnetBruteError = BruteforceError;
pub const FtpBruteError = BruteforceError;
pub const HttpBruteError = BruteforceError;
pub const HttpProxyBruteError = BruteforceError;

/// 一次凭据尝试的分类。
pub const BruteResult = enum {
    good,
    bad,
    retry,
};

const ParseOutcome = union(enum) {
    help: bool,
    values: ParsedArgs,
};

fn parseSchema(
    ctx: *RunCtx,
    schema: nz_arg.ArgSchema,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) BruteforceError!ParseOutcome {
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Parse,
    };
    return switch (outcome) {
        .help => |help| .{ .help = help.include_advanced },
        .parsed => |values| .{ .values = values },
    };
}

fn formatHelp(
    allocator: std.mem.Allocator,
    tool_id: u32,
    include_advanced: bool,
) ![]u8 {
    const meta = tool_schemas.textMetaForTool(tool_id).?;
    const schema = tool_schemas.schemaForTool(tool_id).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    for (schema.specs) |spec| {
        if (spec.class == .more or (spec.advanced and !include_advanced)) continue;
        try buf.print("\n  -{c}|--{s}  {s}", .{
            spec.key,
            spec.long_name,
            spec.help,
        });
        if (spec.default) |value| {
            if (value.len != 0) try buf.print(" (default: {s})", .{value});
        } else if (spec.default_u32) |value| {
            try buf.print(" (default: {d})", .{value});
        }
    }
    if (include_advanced) {
        try buf.writeAll("\n(advanced options included)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    try buf.writeAll(
        "\nOnly use against localhost, an isolated lab, or explicitly authorized targets.",
    );
    return buf.toOwned();
}

fn setInvalid(failure: ?*Fail, field: []const u8, value: []const u8) void {
    if (failure) |f| {
        f.* = .{ .invalid_value = .{ .field = field, .value = value } };
    }
}

fn setOperationFailure(failure: ?*Fail, subject: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = subject };
}

fn setFileFailure(failure: ?*Fail, path: []const u8) void {
    if (failure) |f| {
        f.* = .{ .io_failure = .{
            .operation = .open,
            .subject = "wordlist file",
            .path = path,
        } };
    }
}

fn emptyResult(ctx: *RunCtx) BruteforceError![]u8 {
    return ctx.allocator.dupe(u8, "") catch error.OutOfMemory;
}

fn parseIp(
    text: []const u8,
    field: []const u8,
    failure: ?*Fail,
) BruteforceError!IpAddress {
    return IpAddress.parse(text) catch {
        setInvalid(failure, field, text);
        return error.Parse;
    };
}

fn parsePort(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) BruteforceError!u16 {
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return error.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalIp(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) BruteforceError!?IpAddress {
    if (!values.isset(key)) return null;
    return try parseIp(values.getString(key).?, field, failure);
}

fn parseOptionalEthernet(
    values: *const ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
    needed: bool,
) BruteforceError!?EthernetAddress {
    const text = values.getString(key) orelse return null;
    if (!needed and !values.isset(key)) return null;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return error.Parse;
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    if (value.len == 0) return null;
    return value;
}

/// 内存词表；每行保留为独立字符串。
pub const WordList = struct {
    allocator: std.mem.Allocator,
    items: [][]u8 = &.{},

    /// 释放所有词条。
    pub fn deinit(self: *WordList) void {
        for (self.items) |item| self.allocator.free(item);
        self.allocator.free(self.items);
        self.items = &.{};
    }

    /// 由单个词条构造。
    pub fn fromSingle(
        allocator: std.mem.Allocator,
        value: []const u8,
    ) error{OutOfMemory}!WordList {
        const items = allocator.alloc([]u8, 1) catch return error.OutOfMemory;
        errdefer allocator.free(items);
        items[0] = allocator.dupe(u8, value) catch return error.OutOfMemory;
        return .{ .allocator = allocator, .items = items };
    }

    /// 从已读取文本按行构造（保留空行，去掉 CR）。
    pub fn fromText(
        allocator: std.mem.Allocator,
        text: []const u8,
    ) error{OutOfMemory}!WordList {
        var items: std.ArrayList([]u8) = .empty;
        errdefer {
            for (items.items) |item| allocator.free(item);
            items.deinit(allocator);
        }
        var cursor: usize = 0;
        while (cursor < text.len) {
            const newline = std.mem.indexOfScalarPos(
                u8,
                text,
                cursor,
                '\n',
            );
            const end = newline orelse text.len;
            var line = text[cursor..end];
            if (line.len > 0 and line[line.len - 1] == '\r') {
                line = line[0 .. line.len - 1];
            }
            const copy = allocator.dupe(u8, line) catch
                return error.OutOfMemory;
            items.append(allocator, copy) catch {
                allocator.free(copy);
                return error.OutOfMemory;
            };
            cursor = if (newline) |index| index + 1 else text.len;
        }
        return .{
            .allocator = allocator,
            .items = items.toOwnedSlice(allocator) catch
                return error.OutOfMemory,
        };
    }

    /// 读取文件并按行构造词表。
    pub fn fromFile(
        ctx: *RunCtx,
        path: []const u8,
        failure: ?*Fail,
    ) BruteforceError!WordList {
        const contents = std.Io.Dir.cwd().readFileAlloc(
            ctx.io,
            path,
            ctx.allocator,
            .limited(16 * 1024 * 1024),
        ) catch |read_error| {
            if (read_error == error.OutOfMemory) return error.OutOfMemory;
            setFileFailure(failure, path);
            return error.FileIo;
        };
        defer ctx.allocator.free(contents);
        return WordList.fromText(ctx.allocator, contents) catch
            return error.OutOfMemory;
    }
};

const BruteConfig = struct {
    timeout_ms: u32,
    stop_at_first: bool,
    num_threads: u32,
    verbose: bool,
    retry_delay_ms: u32,
};

/// 生成登录词表：`-L` 优先，否则 `-l`。
fn parseLoginList(
    ctx: *RunCtx,
    values: *const ParsedArgs,
    failure: ?*Fail,
) BruteforceError!WordList {
    if (values.isset('L')) {
        return WordList.fromSingle(
            ctx.allocator,
            values.getString('L').?,
        ) catch return error.OutOfMemory;
    }
    if (values.isset('l')) {
        return WordList.fromFile(
            ctx,
            values.getString('l').?,
            failure,
        );
    }
    if (failure) |f| {
        f.* = .{ .invalid_argument = "one of login or login-file must be set" };
    }
    return error.Parse;
}

fn parsePasswordList(
    ctx: *RunCtx,
    values: *const ParsedArgs,
    failure: ?*Fail,
) BruteforceError!WordList {
    return WordList.fromFile(
        ctx,
        values.getString('w').?,
        failure,
    );
}

fn parseBruteConfig(values: *const ParsedArgs) BruteConfig {
    const num_threads = values.getU32('n') orelse 5;
    return .{
        .timeout_ms = values.getU32('T') orelse 60_000,
        .stop_at_first = values.getBool('s') orelse false,
        .num_threads = num_threads,
        .verbose = values.getBool('v') orelse true,
        .retry_delay_ms = if (num_threads > 1) 1000 else 0,
    };
}

fn writeOutput(
    ctx: *RunCtx,
    text: []const u8,
    failure: ?*Fail,
) BruteforceError!void {
    ctx.stdout.writeAll(text) catch {
        setOperationFailure(failure, "bruteforce output");
        return error.Output;
    };
    ctx.stdout.flush() catch {
        setOperationFailure(failure, "bruteforce output");
        return error.Output;
    };
}

fn sleepRetry(
    ctx: *RunCtx,
    milliseconds: u32,
) void {
    if (milliseconds == 0) return;
    ctx.io.sleep(
        .fromMilliseconds(milliseconds),
        .awake,
    ) catch {};
}

const BruteOutput = struct {
    ctx: *RunCtx,
    mutex: std.Io.Mutex = .init,

    fn write(
        self: *BruteOutput,
        text: []const u8,
    ) BruteforceError!void {
        self.mutex.lock(self.ctx.io) catch return error.Output;
        defer self.mutex.unlock(self.ctx.io);
        self.ctx.stdout.writeAll(text) catch return error.Output;
        self.ctx.stdout.flush() catch return error.Output;
    }
};

fn runMatrix(
    ctx: *RunCtx,
    logins: *const WordList,
    passwords: *const WordList,
    config: BruteConfig,
    attempt: anytype,
    failure: ?*Fail,
) BruteforceError!void {
    if (logins.items.len == 0 or passwords.items.len == 0) return;
    if (config.num_threads <= 1) {
        return runMatrixSingle(
            ctx,
            logins,
            passwords,
            config,
            attempt,
            failure,
        );
    }
    return runMatrixConcurrent(
        ctx,
        logins,
        passwords,
        config,
        attempt,
        failure,
    );
}

fn runMatrixSingle(
    ctx: *RunCtx,
    logins: *const WordList,
    passwords: *const WordList,
    config: BruteConfig,
    attempt: anytype,
    failure: ?*Fail,
) BruteforceError!void {
    var attempt_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer attempt_arena.deinit();
    var output_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer output_arena.deinit();
    for (logins.items) |login| {
        for (passwords.items) |password| {
            const trying = output_arena.allocator().print(
                "Trying \"{s}\" - \"{s}\"\n",
                .{ login, password },
            ) catch return error.OutOfMemory;
            if (config.verbose) try writeOutput(ctx, trying, failure);
            _ = output_arena.reset(.retain_capacity);

            var result: BruteResult = .retry;
            while (result == .retry) {
                var attempt_ctx = ctx.*;
                attempt_ctx.allocator = attempt_arena.allocator();
                result = try attempt.attempt(
                    &attempt_ctx,
                    login,
                    password,
                );
                _ = attempt_arena.reset(.retain_capacity);
            }

            if (config.verbose) {
                const result_text: []const u8 = switch (result) {
                    .good => "good",
                    .bad => "bad",
                    .retry => "retry",
                };
                const line = output_arena.allocator().print(
                    "Couple \"{s}\" - \"{s}\" -> {s}\n",
                    .{ login, password, result_text },
                ) catch return error.OutOfMemory;
                try writeOutput(ctx, line, failure);
                _ = output_arena.reset(.retain_capacity);
            } else if (result == .good) {
                const line = output_arena.allocator().print(
                    "\"{s}\" \"{s}\"\n",
                    .{ login, password },
                ) catch return error.OutOfMemory;
                try writeOutput(ctx, line, failure);
                _ = output_arena.reset(.retain_capacity);
            }
            if (result == .good and config.stop_at_first) return;
        }
    }
}

fn runMatrixConcurrent(
    ctx: *RunCtx,
    logins: *const WordList,
    passwords: *const WordList,
    config: BruteConfig,
    attempt: anytype,
    failure: ?*Fail,
) BruteforceError!void {
    const Attempt = @TypeOf(attempt);
    const total = std.math.mul(
        usize,
        logins.items.len,
        passwords.items.len,
    ) catch return error.Parse;

    const State = struct {
        ctx: *RunCtx,
        logins: *const WordList,
        passwords: *const WordList,
        config: BruteConfig,
        attempt: Attempt,
        total: usize,
        next_index: std.atomic.Value(usize) = .init(0),
        stop: std.atomic.Value(bool) = .init(false),
        error_code: std.atomic.Value(u8) = .init(0),
        output: BruteOutput,

        fn fail(self: *@This(), value: BruteforceError) void {
            const code: u8 = switch (value) {
                error.OutOfMemory => 1,
                error.Parse => 2,
                error.FileIo => 3,
                error.Channel => 4,
                error.Output => 5,
            };
            _ = self.error_code.cmpxchgStrong(
                0,
                code,
                .acq_rel,
                .acquire,
            );
        }

        fn worker(self: *@This(), _: u32) void {
            var attempt_arena = std.heap.ArenaAllocator.init(
                std.heap.page_allocator,
            );
            defer attempt_arena.deinit();
            var output_arena = std.heap.ArenaAllocator.init(
                std.heap.page_allocator,
            );
            defer output_arena.deinit();

            while (self.error_code.load(.acquire) == 0) {
                if (self.stop.load(.acquire)) return;
                const pair_index = self.next_index.fetchAdd(1, .monotonic);
                if (pair_index >= self.total) return;
                const thread_id: u32 = @truncate(pair_index + 1);
                const password_count = self.passwords.items.len;
                const login = self.logins.items[pair_index / password_count];
                const password = self.passwords.items[pair_index % password_count];

                if (self.config.verbose) {
                    const trying = output_arena.allocator().print(
                        "Trying(thread{d}) \"{s}\" - \"{s}\"\n",
                        .{ thread_id, login, password },
                    ) catch {
                        self.fail(error.OutOfMemory);
                        return;
                    };
                    self.output.write(trying) catch |write_error| {
                        self.fail(write_error);
                        return;
                    };
                    _ = output_arena.reset(.retain_capacity);
                }

                var result: BruteResult = .retry;
                while (result == .retry) {
                    var attempt_ctx = self.ctx.*;
                    attempt_ctx.allocator = attempt_arena.allocator();
                    result = self.attempt.attempt(
                        &attempt_ctx,
                        login,
                        password,
                    ) catch |attempt_error| {
                        self.fail(attempt_error);
                        return;
                    };
                    _ = attempt_arena.reset(.retain_capacity);
                    if (result == .retry) {
                        if (self.config.verbose) {
                            const retry_line = output_arena.allocator().print(
                                "Couple(thread{d}) \"{s}\" - \"{s}\" -> retry\n",
                                .{ thread_id, login, password },
                            ) catch {
                                self.fail(error.OutOfMemory);
                                return;
                            };
                            self.output.write(retry_line) catch |write_error| {
                                self.fail(write_error);
                                return;
                            };
                            _ = output_arena.reset(.retain_capacity);
                        }
                        sleepRetry(self.ctx, self.config.retry_delay_ms);
                    }
                }

                if (result == .good and self.config.stop_at_first) {
                    self.stop.store(true, .release);
                }
                if (self.config.verbose) {
                    const result_text: []const u8 = switch (result) {
                        .good => "good",
                        .bad => "bad",
                        .retry => "retry",
                    };
                    const line = output_arena.allocator().print(
                        "Couple(thread{d}) \"{s}\" - \"{s}\" -> {s}\n",
                        .{ thread_id, login, password, result_text },
                    ) catch {
                        self.fail(error.OutOfMemory);
                        return;
                    };
                    self.output.write(line) catch |write_error| {
                        self.fail(write_error);
                        return;
                    };
                    _ = output_arena.reset(.retain_capacity);
                } else if (result == .good) {
                    const line = output_arena.allocator().print(
                        "\"{s}\" \"{s}\"\n",
                        .{ login, password },
                    ) catch {
                        self.fail(error.OutOfMemory);
                        return;
                    };
                    self.output.write(line) catch |write_error| {
                        self.fail(write_error);
                        return;
                    };
                    _ = output_arena.reset(.retain_capacity);
                }
            }
        }
    };

    var state = State{
        .ctx = ctx,
        .logins = logins,
        .passwords = passwords,
        .config = config,
        .attempt = attempt,
        .total = total,
        .output = .{ .ctx = ctx },
    };
    const worker_count = @min(@as(usize, config.num_threads), total);
    var group: std.Io.Group = .init;
    var worker_id: u32 = 1;
    while (worker_id <= worker_count) : (worker_id += 1) {
        group.concurrent(
            ctx.io,
            State.worker,
            .{ &state, worker_id },
        ) catch {
            State.worker(&state, worker_id);
        };
    }
    group.await(ctx.io) catch {
        setOperationFailure(failure, "bruteforce worker");
        return error.Channel;
    };

    return switch (state.error_code.load(.acquire)) {
        0 => {},
        1 => error.OutOfMemory,
        2 => error.Parse,
        3 => error.FileIo,
        4 => {
            setOperationFailure(failure, "bruteforce channel");
            return error.Channel;
        },
        5 => {
            setOperationFailure(failure, "bruteforce output");
            return error.Output;
        },
        else => error.Channel,
    };
}

const TcpCommonOptions = struct {
    destination_ip: IpAddress,
    destination_port: u16,
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    destination_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,

    fn sockInfo(self: TcpCommonOptions) SockInfo {
        return .{
            .socket_type = .tcp_client,
            .init_mode = client_socket.clientInitMode(
                self.device != null,
                self.source_ethernet != null,
                self.destination_ethernet != null,
            ),
            .local_ip = self.source_ip,
            // 对齐工具 101/130：禁止设置源端口。
            .local_port = 0,
            .remote_ip = self.destination_ip,
            .remote_port = self.destination_port,
            .address_family = if (self.destination_ip == .v6) .ip6 else .ip4,
            .device = self.device,
            .source_ethernet = self.source_ethernet,
            .destination_ethernet = self.destination_ethernet,
            .ip4_options = self.ip4_options,
            .ip6_extensions = self.ip6_extensions,
        };
    }
};

fn parseTcpCommon(
    values: *const ParsedArgs,
    failure: ?*Fail,
) BruteforceError!TcpCommonOptions {
    const destination_ip = try parseIp(
        values.getString('i').?,
        "dst-ip",
        failure,
    );
    const device = optionalNonEmpty(values.getString('d'));
    const has_virtual = device != null;
    return .{
        .destination_ip = destination_ip,
        .destination_port = try parsePort(
            values,
            'p',
            "dst-port",
            failure,
        ),
        .source_ip = try parseOptionalIp(values, 'I', "src-ip", failure),
        .source_port = try parsePort(values, 'P', "src-port", failure),
        .device = device,
        .source_ethernet = try parseOptionalEthernet(
            values,
            'E',
            "src-eth",
            failure,
            has_virtual,
        ),
        .destination_ethernet = try parseOptionalEthernet(
            values,
            'e',
            "dst-eth",
            failure,
            has_virtual,
        ),
        .ip4_options = values.getString('o') orelse "",
        .ip6_extensions = values.getString('O') orelse "",
    };
}

fn openTcpAttempt(
    ctx: *RunCtx,
    options: TcpCommonOptions,
) BruteforceError!?client_socket.TcpClient {
    return client_socket.openTcpClient(ctx.io, options.sockInfo()) catch |error_value|
        switch (error_value) {
            error.OutOfMemory => error.OutOfMemory,
            else => null,
        };
}

const PromptKind = enum { login, password, result };
const PromptMatch = enum { login, password, prompt, bad };

fn matchPrompt(
    kind: PromptKind,
    bytes: []const u8,
) ?PromptMatch {
    return switch (kind) {
        .login => if (endsWithPromptWord(bytes, "login"))
            .login
        else if (endsWithPromptWord(bytes, "username"))
            .login
        else
            null,
        .password => if (endsWithPromptWord(bytes, "password"))
            .password
        else
            null,
        .result => if (endsWithShellPrompt(bytes))
            .prompt
        else if (std.ascii.findIgnoreCase(bytes, "login incorrect") != null)
            .bad
        else if (endsWithPromptWord(bytes, "login") or
            endsWithPromptWord(bytes, "username"))
            .bad
        else
            null,
    };
}

fn endsWithPromptWord(bytes: []const u8, word: []const u8) bool {
    var end = bytes.len;
    while (end > 0 and (bytes[end - 1] == ' ' or bytes[end - 1] == ':')) {
        end -= 1;
    }
    if (end < word.len) return false;
    return std.ascii.eqlIgnoreCase(bytes[end - word.len .. end], word);
}

fn endsWithShellPrompt(bytes: []const u8) bool {
    if (bytes.len < 2 or bytes[bytes.len - 1] != ' ') return false;
    return switch (bytes[bytes.len - 2]) {
        '$', '%', '#', '>' => true,
        else => false,
    };
}

fn makeDeadline(io: std.Io, timeout_ms: u32) Deadline {
    return Deadline.fromNow(io, .{
        .clock = .awake,
        .raw = std.Io.Duration.fromMilliseconds(@intCast(timeout_ms)),
    });
}

fn remainingTimeout(io: std.Io, deadline: Deadline) ?u32 {
    const remaining = deadline.durationFromNow(io);
    if (remaining.raw.nanoseconds <= 0) return null;
    const milliseconds = @divCeil(
        remaining.raw.nanoseconds,
        std.time.ns_per_ms,
    );
    return @intCast(@min(
        milliseconds,
        @as(i96, std.math.maxInt(u32)),
    ));
}

fn sendTelnetLine(
    ctx: *RunCtx,
    client: anytype,
    text: []const u8,
) BruteforceError!void {
    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(ctx.allocator);
    raw.appendSlice(ctx.allocator, text) catch return error.OutOfMemory;
    raw.append(ctx.allocator, '\n') catch return error.OutOfMemory;
    const encoded = telnet.encodeUserData(
        ctx.allocator,
        raw.items,
    ) catch |encode_error| return switch (encode_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Parse,
    };
    defer ctx.allocator.free(encoded);
    client.write(encoded) catch |write_error| return switch (write_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Channel,
    };
}

fn telnetLoginAttempt(
    ctx: *RunCtx,
    client: anytype,
    login: []const u8,
    password: []const u8,
    timeout_ms: u32,
) BruteforceError!BruteResult {
    var decoder = telnet.Decoder.initClient(ctx.allocator);
    defer decoder.deinit();
    var initial: std.ArrayList(u8) = .empty;
    defer initial.deinit(ctx.allocator);
    decoder.beginNegotiation(.character, &initial) catch
        return error.Parse;
    client.write(initial.items) catch |write_error| return switch (write_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Channel,
    };

    var stage: PromptKind = .login;
    const deadline = makeDeadline(ctx.io, timeout_ms);
    var capture: std.ArrayList(u8) = .empty;
    defer capture.deinit(ctx.allocator);
    var replies: std.ArrayList(u8) = .empty;
    defer replies.deinit(ctx.allocator);
    var network_buffer: [4096]u8 = undefined;

    while (true) {
        if (matchPrompt(stage, capture.items)) |matched| {
            switch (stage) {
                .login => {
                    if (matched == .login) {
                        try sendTelnetLine(ctx, client, login);
                        capture.clearRetainingCapacity();
                        stage = .password;
                        continue;
                    }
                },
                .password => {
                    if (matched == .password) {
                        try sendTelnetLine(ctx, client, password);
                        capture.clearRetainingCapacity();
                        stage = .result;
                        continue;
                    }
                },
                .result => {
                    if (matched == .prompt) return .good;
                    if (matched == .bad) return .bad;
                },
            }
        }

        const timeout = remainingTimeout(ctx.io, deadline) orelse
            return .retry;
        const read_result = client.read(
            &network_buffer,
            timeout,
        ) catch |read_error| return switch (read_error) {
            error.OutOfMemory => error.OutOfMemory,
            else => .retry,
        };
        switch (read_result) {
            .timeout => return .retry,
            .ended => return .retry,
            .data => |data| {
                replies.clearRetainingCapacity();
                decoder.process(
                    data,
                    &replies,
                ) catch |protocol_error| return switch (protocol_error) {
                    error.OutOfMemory => error.OutOfMemory,
                    else => .retry,
                };
                if (replies.items.len != 0) {
                    client.write(replies.items) catch |write_error|
                        return switch (write_error) {
                            error.OutOfMemory => error.OutOfMemory,
                            else => .retry,
                        };
                }
                if (decoder.ready.items.len != 0) {
                    capture.appendSlice(
                        ctx.allocator,
                        decoder.ready.items,
                    ) catch return error.OutOfMemory;
                    decoder.clearReady();
                }
            },
        }
    }
}

const TelnetAttempt = struct {
    options: TcpCommonOptions,
    timeout_ms: u32,

    fn attempt(
        self: *TelnetAttempt,
        ctx: *RunCtx,
        login: []const u8,
        password: []const u8,
    ) BruteforceError!BruteResult {
        var client = (try openTcpAttempt(ctx, self.options)) orelse
            return .retry;
        defer client.close();
        return telnetLoginAttempt(
            ctx,
            &client,
            login,
            password,
            self.timeout_ms,
        ) catch |attempt_error| switch (attempt_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .retry,
        };
    }
};

const FtpAttempt = struct {
    options: TcpCommonOptions,
    timeout_ms: u32,

    fn attempt(
        self: *FtpAttempt,
        ctx: *RunCtx,
        login: []const u8,
        password: []const u8,
    ) BruteforceError!BruteResult {
        var client = (try openTcpAttempt(ctx, self.options)) orelse
            return .retry;
        defer client.close();
        return ftpLoginAttempt(
            ctx,
            self.options.destination_ip,
            self.options.destination_port,
            self.timeout_ms,
            &client,
            login,
            password,
        );
    }
};

fn ftpLoginAttempt(
    ctx: *RunCtx,
    destination_ip: IpAddress,
    destination_port: u16,
    timeout_ms: u32,
    client: anytype,
    login: []const u8,
    password: []const u8,
) BruteforceError!BruteResult {
    var session = ftp.Session(@TypeOf(client)).init(
        ctx.allocator,
        ctx.io,
        client,
        .{
            .destination_ip = destination_ip,
            .destination_port = destination_port,
            .user = login,
            .password = password,
            .timeout_ms = timeout_ms,
        },
    );
    defer session.deinit();
    session.begin() catch |session_error| return switch (session_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => .retry,
    };
    session.login() catch |session_error| return switch (session_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.Authentication => .bad,
        else => .retry,
    };
    session.quit();
    return .good;
}

/// 工具 101：TELNET 登录爆破。
pub fn runTelnetBrute(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) TelnetBruteError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool101Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 101, include_advanced);
        },
        .values => |values| {
            const config = parseBruteConfig(&values);
            var logins = try parseLoginList(ctx, &values, failure);
            defer logins.deinit();
            var passwords = try parsePasswordList(ctx, &values, failure);
            defer passwords.deinit();
            var attempt = TelnetAttempt{
                .options = try parseTcpCommon(&values, failure),
                .timeout_ms = config.timeout_ms,
            };
            try runMatrix(
                ctx,
                &logins,
                &passwords,
                config,
                &attempt,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

/// 注入尝试回调运行工具 101（测试/回放）。
pub fn runTelnetBruteWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    attempt: anytype,
    failure: ?*Fail,
) TelnetBruteError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool101Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 101, include_advanced);
        },
        .values => |values| {
            const config = parseBruteConfig(&values);
            var logins = try parseLoginList(ctx, &values, failure);
            defer logins.deinit();
            var passwords = try parsePasswordList(ctx, &values, failure);
            defer passwords.deinit();
            _ = try parseTcpCommon(&values, failure);
            try runMatrix(
                ctx,
                &logins,
                &passwords,
                config,
                attempt,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

/// 工具 130：FTP 登录爆破。
pub fn runFtpBrute(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) FtpBruteError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool130Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 130, include_advanced);
        },
        .values => |values| {
            const config = parseBruteConfig(&values);
            var logins = try parseLoginList(ctx, &values, failure);
            defer logins.deinit();
            var passwords = try parsePasswordList(ctx, &values, failure);
            defer passwords.deinit();
            var attempt = FtpAttempt{
                .options = try parseTcpCommon(&values, failure),
                .timeout_ms = config.timeout_ms,
            };
            try runMatrix(
                ctx,
                &logins,
                &passwords,
                config,
                &attempt,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

/// 注入尝试回调运行工具 130（测试/回放）。
pub fn runFtpBruteWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    attempt: anytype,
    failure: ?*Fail,
) FtpBruteError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool130Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 130, include_advanced);
        },
        .values => |values| {
            const config = parseBruteConfig(&values);
            var logins = try parseLoginList(ctx, &values, failure);
            defer logins.deinit();
            var passwords = try parsePasswordList(ctx, &values, failure);
            defer passwords.deinit();
            _ = try parseTcpCommon(&values, failure);
            try runMatrix(
                ctx,
                &logins,
                &passwords,
                config,
                attempt,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

fn percentEncodeUserinfo(
    allocator: std.mem.Allocator,
    input: []const u8,
) error{OutOfMemory}![]u8 {
    const digits = "0123456789ABCDEF";
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    for (input) |byte| {
        const unreserved = std.ascii.isAlphanumeric(byte) or
            byte == '-' or byte == '.' or byte == '_' or byte == '~';
        if (unreserved) {
            output.append(allocator, byte) catch return error.OutOfMemory;
        } else {
            output.appendSlice(allocator, &.{
                '%',
                digits[byte >> 4],
                digits[byte & 0x0f],
            }) catch return error.OutOfMemory;
        }
    }
    return output.toOwnedSlice(allocator) catch error.OutOfMemory;
}

fn withUserinfo(
    allocator: std.mem.Allocator,
    uri: []const u8,
    login: []const u8,
    password: []const u8,
) BruteforceError![]u8 {
    var parsed = nz_net.dat.url.parseUri(
        allocator,
        uri,
    ) catch |parse_error| return switch (parse_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => {
            setOperationFailure(null, "HTTP URI");
            return error.Parse;
        },
    };
    defer parsed.deinit(allocator);
    const authority_start = std.mem.indexOf(
        u8,
        parsed.absolute_without_userinfo,
        "://",
    ) orelse return error.Parse;
    const split = authority_start + 3;
    const encoded_login = percentEncodeUserinfo(
        allocator,
        login,
    ) catch return error.OutOfMemory;
    defer allocator.free(encoded_login);
    const encoded_password = percentEncodeUserinfo(
        allocator,
        password,
    ) catch return error.OutOfMemory;
    defer allocator.free(encoded_password);
    const base = parsed.absolute_without_userinfo;
    return allocator.print(
        "{s}{s}:{s}@{s}",
        .{ base[0..split], encoded_login, encoded_password, base[split..] },
    ) catch return error.OutOfMemory;
}

fn httpStatusResult(tool_id: u32, status: u16) BruteResult {
    return switch (status) {
        200, 301, 302, 404 => .good,
        401, 403 => .bad,
        407 => if (tool_id == 132) .bad else .retry,
        else => .retry,
    };
}

fn parseHttpCommon(
    values: *const ParsedArgs,
    tool_id: u32,
    failure: ?*Fail,
) BruteforceError!http_common.Options {
    const uri = values.getString('u').?;
    const proxy_ip: ?IpAddress = if (tool_id == 132 or values.isset('p'))
        try parseIp(values.getString('p').?, "proxy-ip", failure)
    else
        null;
    return .{
        .uri = uri,
        .proxy_ip = proxy_ip,
        .proxy_port = try parsePort(values, 'P', "proxy-port", failure),
        .proxy_login = if (tool_id == 131)
            values.getString('g') orelse ""
        else
            "",
        .proxy_password = if (tool_id == 131)
            values.getString('o') orelse ""
        else
            "",
        .user_agent = if (values.isset('U'))
            values.getString('U').?
        else
            "",
        .display_status = false,
        .display_headers = false,
        .file_headers = null,
        .timeout_ms = values.getU32('T') orelse 60_000,
    };
}

fn attemptHttp(
    ctx: *RunCtx,
    base_options: http_common.Options,
    tool_id: u32,
    login: []const u8,
    password: []const u8,
) BruteforceError!BruteResult {
    var options = base_options;
    var authenticated_uri: ?[]u8 = null;
    defer if (authenticated_uri) |owned| ctx.allocator.free(owned);
    if (tool_id == 131) {
        authenticated_uri = try withUserinfo(
            ctx.allocator,
            base_options.uri,
            login,
            password,
        );
        options.uri = authenticated_uri.?;
    } else {
        options.proxy_login = login;
        options.proxy_password = password;
    }
    const status = http_common.getStatusReal(
        ctx,
        options,
        null,
    ) catch |request_error| return switch (request_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => .retry,
    };
    return httpStatusResult(tool_id, status);
}

const HttpAttempt = struct {
    options: http_common.Options,
    tool_id: u32,

    fn attempt(
        self: *HttpAttempt,
        ctx: *RunCtx,
        login: []const u8,
        password: []const u8,
    ) BruteforceError!BruteResult {
        return attemptHttp(
            ctx,
            self.options,
            self.tool_id,
            login,
            password,
        );
    }
};

/// 工具 131：HTTP 站点 Basic Auth 爆破。
pub fn runHttpBrute(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) HttpBruteError![]u8 {
    return runHttpTool(ctx, tool_arguments, 131, failure);
}

/// 工具 132：HTTP 代理 Basic Auth 爆破。
pub fn runHttpProxyBrute(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) HttpProxyBruteError![]u8 {
    return runHttpTool(ctx, tool_arguments, 132, failure);
}

fn runHttpTool(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    tool_id: u32,
    failure: ?*Fail,
) HttpBruteError![]u8 {
    const schema = tool_schemas.schemaForTool(tool_id).?;
    const parsed = try parseSchema(ctx, schema, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, tool_id, include_advanced);
        },
        .values => |values| {
            const config = parseBruteConfig(&values);
            var logins = try parseLoginList(ctx, &values, failure);
            defer logins.deinit();
            var passwords = try parsePasswordList(ctx, &values, failure);
            defer passwords.deinit();
            var attempt = HttpAttempt{
                .options = try parseHttpCommon(
                    &values,
                    tool_id,
                    failure,
                ),
                .tool_id = tool_id,
            };
            try runMatrix(
                ctx,
                &logins,
                &passwords,
                config,
                &attempt,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

/// 注入尝试回调运行工具 131/132（测试/回放）。
pub fn runHttpBruteWith(
    ctx: *RunCtx,
    tool_id: u32,
    tool_arguments: []const []const u8,
    attempt: anytype,
    failure: ?*Fail,
) HttpBruteError![]u8 {
    const schema = tool_schemas.schemaForTool(tool_id).?;
    const parsed = try parseSchema(ctx, schema, tool_arguments, failure);
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, tool_id, include_advanced);
        },
        .values => |values| {
            const config = parseBruteConfig(&values);
            var logins = try parseLoginList(ctx, &values, failure);
            defer logins.deinit();
            var passwords = try parsePasswordList(ctx, &values, failure);
            defer passwords.deinit();
            _ = try parseHttpCommon(&values, tool_id, failure);
            try runMatrix(
                ctx,
                &logins,
                &passwords,
                config,
                attempt,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

const SystemClock = struct {
    io: std.Io,

    fn nowDateTime(self: *const SystemClock) nz_net.dat.DateTime {
        const now = std.Io.Timestamp.now(self.io, .real);
        if (now.nanoseconds < 0) return nz_net.dat.fromUnixSeconds(0, 0);
        const seconds = @divFloor(now.nanoseconds, std.time.ns_per_s);
        const clamped: u32 = if (seconds > std.math.maxInt(u32))
            std.math.maxInt(u32)
        else
            @intCast(seconds);
        return nz_net.dat.fromUnixSeconds(
            clamped,
            @intCast(@mod(now.nanoseconds, std.time.ns_per_s)),
        );
    }
};

const SyslogFloodOptions = struct {
    destination_ip: IpAddress,
    destination_port: u16,
    source_ip: ?IpAddress,
    source_port: u16,
    device: ?[]const u8,
    source_ethernet: ?EthernetAddress,
    destination_ethernet: ?EthernetAddress,
    ip4_options: []const u8,
    ip6_extensions: []const u8,
    priority: u32,
    message: []const u8,

    fn sockInfo(self: SyslogFloodOptions) SockInfo {
        return .{
            .socket_type = .udp_client,
            .init_mode = client_socket.clientInitMode(
                self.device != null,
                self.source_ethernet != null,
                self.destination_ethernet != null,
            ),
            .local_ip = self.source_ip,
            .local_port = self.source_port,
            .remote_ip = self.destination_ip,
            .remote_port = self.destination_port,
            .address_family = if (self.destination_ip == .v6) .ip6 else .ip4,
            .device = self.device,
            .source_ethernet = self.source_ethernet,
            .destination_ethernet = self.destination_ethernet,
            .ip4_options = self.ip4_options,
            .ip6_extensions = self.ip6_extensions,
        };
    }
};

fn parseSyslogFloodOptions(
    values: *const ParsedArgs,
    failure: ?*Fail,
) BruteforceError!SyslogFloodOptions {
    const device = optionalNonEmpty(values.getString('d'));
    const has_virtual = device != null;
    const destination_ip = try parseIp(
        values.getString('i').?,
        "dst-ip",
        failure,
    );
    return .{
        .destination_ip = destination_ip,
        .destination_port = try parsePort(values, 'p', "dst-port", failure),
        .source_ip = try parseOptionalIp(values, 'I', "src-ip", failure),
        .source_port = try parsePort(values, 'P', "src-port", failure),
        .device = device,
        .source_ethernet = try parseOptionalEthernet(
            values,
            'E',
            "src-eth",
            failure,
            has_virtual,
        ),
        .destination_ethernet = try parseOptionalEthernet(
            values,
            'e',
            "dst-eth",
            failure,
            has_virtual,
        ),
        .ip4_options = values.getString('o') orelse "",
        .ip6_extensions = values.getString('O') orelse "",
        .priority = values.getU32('y').?,
        .message = values.getString('m').?,
    };
}

fn resolveLocalIp(
    ctx: *RunCtx,
    destination: IpAddress,
    failure: ?*Fail,
) BruteforceError!IpAddress {
    const snapshot = nz_net.net.system_inventory.SystemLocalConfiguration.query(
        ctx.allocator,
        ctx.io,
    ) catch |query_error| return switch (query_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => {
            setOperationFailure(failure, "local route");
            return error.Channel;
        },
    };
    defer {
        snapshot.deinit();
        ctx.allocator.destroy(snapshot);
    }
    const reach = snapshot.reach(destination) catch {
        setOperationFailure(failure, "local route");
        return error.Channel;
    };
    if (reach.unresolved) {
        setOperationFailure(failure, "local route");
        return error.Channel;
    }
    return reach.source_ip orelse {
        setOperationFailure(failure, "local address");
        return error.Channel;
    };
}

/// 工具 98：SYSLOG UDP 洪泛。
pub fn runSyslogFlood(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) SyslogFloodError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool98Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 98, include_advanced);
        },
        .values => |values| {
            const options = try parseSyslogFloodOptions(&values, failure);
            const local_ip = options.source_ip orelse
                try resolveLocalIp(ctx, options.destination_ip, failure);
            var client = client_socket.openUdpClient(
                ctx.io,
                options.sockInfo(),
            ) catch |open_error| return switch (open_error) {
                error.OutOfMemory => error.OutOfMemory,
                error.InvalidParameter => {
                    setInvalid(failure, "UDP endpoint", "invalid");
                    return error.Parse;
                },
                else => {
                    setOperationFailure(failure, "UDP client");
                    return error.Channel;
                },
            };
            defer client.close();
            var clock = SystemClock{ .io = ctx.io };
            var random = spoof_common.SystemRandom{ .io = ctx.io };
            try runSyslogFloodLoop(
                ctx,
                options,
                &client,
                local_ip,
                &clock,
                &random,
                null,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

/// 注入 UDP 通道、时钟和随机源运行工具 98（测试/回放）。
pub fn runSyslogFloodWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    client: anytype,
    source_ip: IpAddress,
    clock: anytype,
    random: anytype,
    max_messages: ?u32,
    failure: ?*Fail,
) SyslogFloodError![]u8 {
    const parsed = try parseSchema(
        ctx,
        tool_schemas.tool98Schema(),
        tool_arguments,
        failure,
    );
    switch (parsed) {
        .help => |include_advanced| {
            return formatHelp(ctx.allocator, 98, include_advanced);
        },
        .values => |values| {
            const options = try parseSyslogFloodOptions(&values, failure);
            const local_ip = options.source_ip orelse source_ip;
            try runSyslogFloodLoop(
                ctx,
                options,
                client,
                local_ip,
                clock,
                random,
                max_messages,
                failure,
            );
            return emptyResult(ctx);
        },
    }
}

fn runSyslogFloodLoop(
    ctx: *RunCtx,
    options: SyslogFloodOptions,
    client: anytype,
    local_ip: IpAddress,
    clock: anytype,
    random: anytype,
    max_messages: ?u32,
    failure: ?*Fail,
) BruteforceError!void {
    _ = ctx;
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer scratch.deinit();
    var sent: u32 = 0;
    while (max_messages == null or sent < max_messages.?) : (sent += 1) {
        const work = scratch.allocator();
        var message: std.ArrayList(u8) = .empty;
        message.appendSlice(
            work,
            options.message,
        ) catch return error.OutOfMemory;
        for (0..16) |_| {
            const value = 32 + @as(u8, @intCast(random.nextU32() % 95));
            message.append(work, value) catch
                return error.OutOfMemory;
        }
        const datagram = nz_net.dat.syslog.formatMessage(
            work,
            options.priority,
            clock.nowDateTime(),
            local_ip,
            message.items,
        ) catch |format_error| return switch (format_error) {
            error.OutOfMemory => error.OutOfMemory,
            else => {
                setOperationFailure(failure, "SYSLOG message encode");
                return error.Channel;
            },
        };
        client.send(datagram) catch |send_error| return switch (send_error) {
            error.OutOfMemory => error.OutOfMemory,
            else => {
                setOperationFailure(failure, "UDP send");
                return error.Channel;
            },
        };
        _ = scratch.reset(.retain_capacity);
    }
}

const harness = @import("../../test_harness.zig");

test "bruteforce_wordlist_preserves_lines_and_cr_trim" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var words = try WordList.fromText(t.ctx.allocator, "alice\n\nbob\r\n");
    defer words.deinit();
    try std.testing.expectEqual(@as(usize, 3), words.items.len);
    try std.testing.expectEqualStrings("alice", words.items[0]);
    try std.testing.expectEqualStrings("", words.items[1]);
    try std.testing.expectEqualStrings("bob", words.items[2]);
}

const AttemptCall = struct {
    login: []const u8,
    password: []const u8,
};

const ScriptedAttempt = struct {
    results: []const BruteResult,
    index: usize = 0,
    calls: [8]AttemptCall = undefined,
    call_count: usize = 0,
    owned_allocator: ?std.mem.Allocator = null,

    fn deinit(self: *ScriptedAttempt) void {
        const allocator = self.owned_allocator orelse return;
        for (self.calls[0..self.call_count]) |call| {
            allocator.free(call.login);
            allocator.free(call.password);
        }
    }

    fn attempt(
        self: *ScriptedAttempt,
        ctx: *RunCtx,
        login: []const u8,
        password: []const u8,
    ) BruteforceError!BruteResult {
        _ = ctx;
        if (self.index >= self.results.len or self.call_count >= self.calls.len) {
            return error.Parse;
        }
        const saved_login = if (self.owned_allocator) |allocator|
            allocator.dupe(u8, login) catch return error.OutOfMemory
        else
            login;
        errdefer if (self.owned_allocator) |allocator|
            allocator.free(saved_login);
        const saved_password = if (self.owned_allocator) |allocator|
            allocator.dupe(u8, password) catch return error.OutOfMemory
        else
            password;
        self.calls[self.call_count] = .{
            .login = saved_login,
            .password = saved_password,
        };
        self.call_count += 1;
        const result = self.results[self.index];
        self.index += 1;
        return result;
    }
};

test "bruteforce_matrix_retries_and_stops_at_first_good" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var logins = try WordList.fromText(t.ctx.allocator, "alice\nbob\n");
    defer logins.deinit();
    var passwords = try WordList.fromText(t.ctx.allocator, "one\ntwo\n");
    defer passwords.deinit();
    const results = [_]BruteResult{ .retry, .bad, .good, .bad };
    var attempt = ScriptedAttempt{ .results = &results };
    try runMatrix(
        &t.ctx,
        &logins,
        &passwords,
        .{
            .timeout_ms = 100,
            .stop_at_first = true,
            .num_threads = 1,
            .verbose = true,
            .retry_delay_ms = 0,
        },
        &attempt,
        null,
    );
    try std.testing.expectEqual(@as(usize, 3), attempt.call_count);
    try std.testing.expectEqualStrings("alice", attempt.calls[0].login);
    try std.testing.expectEqualStrings("one", attempt.calls[0].password);
    try std.testing.expectEqualStrings("alice", attempt.calls[1].login);
    try std.testing.expectEqualStrings("one", attempt.calls[1].password);
    try std.testing.expectEqualStrings("alice", attempt.calls[2].login);
    try std.testing.expectEqualStrings("two", attempt.calls[2].password);
    try std.testing.expectEqualStrings(
        "Trying \"alice\" - \"one\"\n" ++
            "Couple \"alice\" - \"one\" -> bad\n" ++
            "Trying \"alice\" - \"two\"\n" ++
            "Couple \"alice\" - \"two\" -> good\n",
        t.stdoutText(),
    );
}

const ConcurrentAttempt = struct {
    active: std.atomic.Value(usize) = .init(0),
    calls: std.atomic.Value(usize) = .init(0),
    overlap: std.atomic.Value(bool) = .init(false),

    fn attempt(
        self: *ConcurrentAttempt,
        ctx: *RunCtx,
        login: []const u8,
        password: []const u8,
    ) BruteforceError!BruteResult {
        const active = self.active.fetchAdd(1, .acq_rel) + 1;
        if (active >= 2) self.overlap.store(true, .release);
        var attempts: usize = 0;
        while (attempts < 50 and self.active.load(.acquire) < 2) : (attempts += 1) {
            ctx.io.sleep(.fromMilliseconds(1), .awake) catch break;
        }
        _ = self.active.fetchSub(1, .acq_rel);
        _ = self.calls.fetchAdd(1, .acq_rel);
        if (std.mem.eql(u8, login, "alice") and
            std.mem.eql(u8, password, "two"))
        {
            return .good;
        }
        return .bad;
    }
};

test "bruteforce_matrix_honors_numthread_concurrency" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var logins = try WordList.fromText(t.ctx.allocator, "alice\n");
    defer logins.deinit();
    var passwords = try WordList.fromText(t.ctx.allocator, "one\ntwo\n");
    defer passwords.deinit();
    var attempt = ConcurrentAttempt{};
    try runMatrix(
        &t.ctx,
        &logins,
        &passwords,
        .{
            .timeout_ms = 100,
            .stop_at_first = false,
            .num_threads = 2,
            .verbose = true,
            .retry_delay_ms = 0,
        },
        &attempt,
        null,
    );
    try std.testing.expect(attempt.overlap.load(.acquire));
    try std.testing.expectEqual(@as(usize, 2), attempt.calls.load(.acquire));
    try std.testing.expect(
        std.mem.indexOf(u8, t.stdoutText(), "Trying(thread") != null,
    );
}

const StreamEvent = struct {
    data: ?[]const u8 = null,
    timeout: bool = false,
    ended: bool = false,
};

const FakeStream = struct {
    allocator: std.mem.Allocator,
    events: []const StreamEvent,
    index: usize = 0,
    written: std.ArrayList(u8) = .empty,

    fn init(
        allocator: std.mem.Allocator,
        events: []const StreamEvent,
    ) FakeStream {
        return .{ .allocator = allocator, .events = events };
    }

    fn deinit(self: *FakeStream) void {
        self.written.deinit(self.allocator);
    }

    pub fn write(self: *FakeStream, data: []const u8) nz_net.err.Error!void {
        self.written.appendSlice(
            self.allocator,
            data,
        ) catch return error.OutOfMemory;
    }

    pub fn read(
        self: *FakeStream,
        buffer: []u8,
        timeout_ms: ?u32,
    ) nz_net.err.Error!client_socket.TcpReadResult {
        _ = timeout_ms;
        if (self.index >= self.events.len) return .timeout;
        const event = self.events[self.index];
        self.index += 1;
        if (event.timeout) return .timeout;
        if (event.ended) return .ended;
        const data = event.data orelse return .timeout;
        if (data.len > buffer.len) return error.InvalidParameter;
        @memcpy(buffer[0..data.len], data);
        return .{ .data = buffer[0..data.len] };
    }
};

test "t101_telnet_session_classifies_good_bad_and_retry" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const good_events = [_]StreamEvent{
        .{ .data = "login: " },
        .{ .data = "Password: " },
        .{ .data = "# " },
    };
    var good = FakeStream.init(t.ctx.allocator, &good_events);
    defer good.deinit();
    try std.testing.expectEqual(
        BruteResult.good,
        try telnetLoginAttempt(&t.ctx, &good, "root", "secret", 1000),
    );
    try std.testing.expect(std.mem.indexOf(u8, good.written.items, "root\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, good.written.items, "secret\r\n") != null);

    const bad_events = [_]StreamEvent{
        .{ .data = "username: " },
        .{ .data = "password: " },
        .{ .data = "Login incorrect\nlogin: " },
    };
    var bad = FakeStream.init(t.ctx.allocator, &bad_events);
    defer bad.deinit();
    try std.testing.expectEqual(
        BruteResult.bad,
        try telnetLoginAttempt(&t.ctx, &bad, "root", "wrong", 1000),
    );

    const retry_events = [_]StreamEvent{.{ .timeout = true }};
    var retry = FakeStream.init(t.ctx.allocator, &retry_events);
    defer retry.deinit();
    try std.testing.expectEqual(
        BruteResult.retry,
        try telnetLoginAttempt(&t.ctx, &retry, "root", "slow", 1000),
    );
}

test "t130_ftp_session_maps_authentication_and_success" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const good_events = [_]StreamEvent{
        .{ .data = "220 ready\r\n" },
        .{ .data = "331 password required\r\n" },
        .{ .data = "230 logged in\r\n" },
        .{ .data = "221 bye\r\n" },
    };
    var good = FakeStream.init(t.ctx.allocator, &good_events);
    defer good.deinit();
    try std.testing.expectEqual(
        BruteResult.good,
        try ftpLoginAttempt(
            &t.ctx,
            .{ .v4 = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }) },
            21,
            1000,
            &good,
            "root",
            "secret",
        ),
    );
    try std.testing.expect(std.mem.indexOf(u8, good.written.items, "USER root\r\n") != null);

    const bad_events = [_]StreamEvent{
        .{ .data = "220 ready\r\n" },
        .{ .data = "331 password required\r\n" },
        .{ .data = "530 denied\r\n" },
    };
    var bad = FakeStream.init(t.ctx.allocator, &bad_events);
    defer bad.deinit();
    try std.testing.expectEqual(
        BruteResult.bad,
        try ftpLoginAttempt(
            &t.ctx,
            .{ .v4 = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 }) },
            21,
            1000,
            &bad,
            "root",
            "wrong",
        ),
    );
}

test "t131_t132_http_status_classification_and_userinfo" {
    try std.testing.expectEqual(BruteResult.good, httpStatusResult(131, 200));
    try std.testing.expectEqual(BruteResult.good, httpStatusResult(131, 301));
    try std.testing.expectEqual(BruteResult.good, httpStatusResult(131, 302));
    try std.testing.expectEqual(BruteResult.good, httpStatusResult(131, 404));
    try std.testing.expectEqual(BruteResult.bad, httpStatusResult(131, 401));
    try std.testing.expectEqual(BruteResult.bad, httpStatusResult(131, 403));
    try std.testing.expectEqual(BruteResult.retry, httpStatusResult(131, 407));
    try std.testing.expectEqual(BruteResult.bad, httpStatusResult(132, 407));

    const encoded = try withUserinfo(
        std.testing.allocator,
        "http://example.test:8080/a?b=1",
        "a b",
        "p@ss",
    );
    defer std.testing.allocator.free(encoded);
    try std.testing.expectEqualStrings(
        "http://a%20b:p%40ss@example.test:8080/a?b=1",
        encoded,
    );
}

fn writeTestWords(
    t: *harness.TestHarness,
    temp: *std.testing.TmpDir,
    name: []const u8,
    text: []const u8,
) ![]u8 {
    const file = try temp.dir.createFile(t.ctx.io, name, .{});
    defer file.close(t.ctx.io);
    try file.writeStreamingAll(t.ctx.io, text);
    return std.fs.path.join(
        t.ctx.allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, name },
    );
}

test "t101_t130_t131_t132_parse_file_wordlist_and_stop_first" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const words_path = try writeTestWords(t, &temp, "words.txt", "bad\ngood\n");
    const single_result = [_]BruteResult{.good};
    var attempt = ScriptedAttempt{
        .results = &single_result,
        .owned_allocator = std.testing.allocator,
    };
    defer attempt.deinit();
    _ = try runTelnetBruteWith(
        &t.ctx,
        &.{
            "--dst-ip",        "192.0.2.1",
            "--login",         "root",
            "--password-file", words_path,
            "--numthread",     "1",
            "--stopatfirst",
        },
        &attempt,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), attempt.call_count);
    try std.testing.expectEqualStrings("root", attempt.calls[0].login);
    try std.testing.expectEqualStrings("bad", attempt.calls[0].password);

    var ftp_attempt = ScriptedAttempt{ .results = &single_result };
    _ = try runFtpBruteWith(
        &t.ctx,
        &.{
            "--dst-ip",        "192.0.2.1",
            "--login",         "anonymous",
            "--password-file", words_path,
            "--numthread",     "1",
            "--stopatfirst",
        },
        &ftp_attempt,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), ftp_attempt.call_count);

    var http_attempt = ScriptedAttempt{ .results = &single_result };
    _ = try runHttpBruteWith(
        &t.ctx,
        131,
        &.{
            "--uri",           "http://192.0.2.1/private/",
            "--login",         "root",
            "--password-file", words_path,
            "--numthread",     "1",
            "--stopatfirst",
        },
        &http_attempt,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), http_attempt.call_count);

    var proxy_attempt = ScriptedAttempt{ .results = &single_result };
    _ = try runHttpBruteWith(
        &t.ctx,
        132,
        &.{
            "--uri",           "http://192.0.2.20/",
            "--proxy-ip",      "192.0.2.10",
            "--login",         "root",
            "--password-file", words_path,
            "--numthread",     "1",
            "--stopatfirst",
        },
        &proxy_attempt,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), proxy_attempt.call_count);
}

const FakeUdpClient = struct {
    allocator: std.mem.Allocator,
    sent: std.ArrayList([]u8) = .empty,

    fn deinit(self: *FakeUdpClient) void {
        for (self.sent.items) |item| self.allocator.free(item);
        self.sent.deinit(self.allocator);
    }

    fn send(
        self: *FakeUdpClient,
        payload: []const u8,
    ) nz_net.err.Error!void {
        const copy = self.allocator.dupe(
            u8,
            payload,
        ) catch return error.OutOfMemory;
        self.sent.append(
            self.allocator,
            copy,
        ) catch {
            self.allocator.free(copy);
            return error.OutOfMemory;
        };
    }
};

const FixedClock = struct {
    value: nz_net.dat.DateTime,

    fn nowDateTime(self: *const FixedClock) nz_net.dat.DateTime {
        return self.value;
    }
};

test "t098_syslog_flood_appends_random_printable_suffix" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var udp = FakeUdpClient{ .allocator = std.testing.allocator };
    defer udp.deinit();
    const clock = FixedClock{
        .value = nz_net.dat.fromUnixSeconds(1_703_462_400, 0),
    };
    var random = spoof_common.FixedRandom{ .value = 0 };
    _ = try runSyslogFloodWith(
        &t.ctx,
        &.{
            "--dst-ip",   "192.0.2.20",
            "--priority", "5",
            "--message",  "root",
        },
        &udp,
        try IpAddress.parse("192.0.2.10"),
        &clock,
        &random,
        2,
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), udp.sent.items.len);
    const expected = "<5>Dec 25 00:00:00 192.0.2.10 root" ++ "                ";
    for (udp.sent.items) |datagram| {
        try std.testing.expectEqualStrings(expected, datagram);
    }
}

test "deferred_flood_and_bruteforce_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const help_args = [_][]const u8{"--help"};
    try std.testing.expect(std.mem.startsWith(
        u8,
        try runSyslogFlood(&t.ctx, &help_args, null),
        "nz 98",
    ));
    try std.testing.expect(std.mem.startsWith(
        u8,
        try runTelnetBrute(&t.ctx, &help_args, null),
        "nz 101",
    ));
    try std.testing.expect(std.mem.startsWith(
        u8,
        try runFtpBrute(&t.ctx, &help_args, null),
        "nz 130",
    ));
    try std.testing.expect(std.mem.startsWith(
        u8,
        try runHttpBrute(&t.ctx, &help_args, null),
        "nz 131",
    ));
    try std.testing.expect(std.mem.startsWith(
        u8,
        try runHttpProxyBrute(&t.ctx, &help_args, null),
        "nz 132",
    ));
}
