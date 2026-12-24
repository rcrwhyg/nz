//! 通用 TCP/UDP 客户端键盘循环。
//!
//! 对照 netwox `modules/io.c::netwox_io_kbd_loop`：标准输入按 `--decode`
//! 解码后发送，套接字数据按 `--encode` 显示；缺省均使用 `data`，且
//! `data` 行输入在发送前补 `\n`。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const ParsedArgs = nz_arg.ParsedArgs;
const DecodeFormat = nz_net.dat.DecodeFormat;
const EncodeFormat = nz_net.dat.EncodeFormat;
const client_socket = nz_net.net.sock;

/// 客户端输入/输出编解码配置。
pub const Codec = struct {
    /// 键盘输入格式。
    decode: DecodeFormat,
    /// 网络数据显示格式。
    encode: EncodeFormat,
};

/// 错误操作标签，供不同传输层复用循环。
pub const Labels = struct {
    send: []const u8,
    receive: []const u8,
    input: []const u8,
    output: []const u8,
};

/// 共享键盘循环失败。
pub const Error = error{
    /// 编解码参数名非法。
    Parse,
    /// 底层通道或平台不支持。
    Unsupported,
    /// 传输通道或标准输入失败。
    Channel,
    /// 标准输出失败。
    Output,
} || error{OutOfMemory};

/// 真实 stdin 行读取器。
pub const LineInput = struct {
    reader: std.Io.File.Reader,

    /// 在调用方持有的缓冲区上构造 stdin reader。
    pub fn init(io: std.Io, buffer: *[4096]u8) LineInput {
        return .{
            .reader = std.Io.File.stdin().reader(io, buffer),
        };
    }

    /// 读取一行（不包含换行符）；EOF 返回 null。
    pub fn read(self: *LineInput) !?[]const u8 {
        return try self.reader.interface.takeDelimiter('\n');
    }
};

/// 解析 `-k/--decode` 与 `-n/--encode`，缺省均为 `data`。
pub fn parseCodec(
    values: *const ParsedArgs,
    failure: ?*Fail,
) Error!Codec {
    const decode_text = values.getString('k') orelse "data";
    const decode = DecodeFormat.parse(decode_text) catch {
        setInvalid(failure, "decode", decode_text);
        return error.Parse;
    };
    const encode_text = values.getString('n') orelse "data";
    const encode = EncodeFormat.parse(encode_text) catch {
        setInvalid(failure, "encode", encode_text);
        return error.Parse;
    };
    return .{
        .decode = decode,
        .encode = encode,
    };
}

/// 运行键盘/套接字双向循环，直至任一侧结束。
pub fn execute(
    ctx: *RunCtx,
    codec: Codec,
    client: anytype,
    input: anytype,
    labels: Labels,
    failure: ?*Fail,
) Error!void {
    var network_buffer: [4096]u8 = undefined;
    while (true) {
        if (try drainNetwork(
            ctx,
            codec,
            client,
            &network_buffer,
            labels,
            failure,
        )) break;

        const chunk_optional = input.read() catch |input_error|
            return mapInputError(input_error, labels, failure);
        const chunk = chunk_optional orelse break;
        try sendKeyboardData(
            ctx,
            codec,
            client,
            chunk,
            labels,
            failure,
        );
    }
    try flushOutput(ctx, labels, failure);
}

fn drainNetwork(
    ctx: *RunCtx,
    codec: Codec,
    client: anytype,
    buffer: *[4096]u8,
    labels: Labels,
    failure: ?*Fail,
) Error!bool {
    while (true) {
        const read_result = client.read(buffer, 0) catch |read_error|
            switch (read_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NotImplemented => {
                    setUnsupported(failure, labels.receive);
                    return error.Unsupported;
                },
                else => {
                    setOperationFailure(failure, labels.receive);
                    return error.Channel;
                },
            };
        switch (read_result) {
            .timeout => return false,
            .ended => return true,
            .data => |data| try displayNetworkData(
                ctx,
                codec.encode,
                data,
                labels,
                failure,
            ),
        }
    }
}

fn displayNetworkData(
    ctx: *RunCtx,
    format: EncodeFormat,
    data: []const u8,
    labels: Labels,
    failure: ?*Fail,
) Error!void {
    const rendered = nz_net.dat.encodeBytes(
        ctx.allocator,
        data,
        format,
    ) catch |encode_error| switch (encode_error) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    defer ctx.allocator.free(rendered);
    try writeScreen(ctx, rendered, labels, failure);
}

fn sendKeyboardData(
    ctx: *RunCtx,
    codec: Codec,
    client: anytype,
    chunk: []const u8,
    labels: Labels,
    failure: ?*Fail,
) Error!void {
    if (codec.decode == .data) {
        var outgoing: std.ArrayList(u8) = .empty;
        defer outgoing.deinit(ctx.allocator);
        outgoing.appendSlice(ctx.allocator, chunk) catch
            return error.OutOfMemory;
        outgoing.append(ctx.allocator, '\n') catch return error.OutOfMemory;
        try writeTransport(client, outgoing.items, labels, failure);
        return;
    }

    const decoded = nz_net.dat.decodeInput(
        ctx.allocator,
        chunk,
        codec.decode,
    ) catch |decode_error| switch (decode_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            try writeScreen(
                ctx,
                "invalid keyboard data\n",
                labels,
                failure,
            );
            return;
        },
    };
    defer ctx.allocator.free(decoded);
    try writeTransport(client, decoded, labels, failure);
}

fn writeTransport(
    client: anytype,
    bytes: []const u8,
    labels: Labels,
    failure: ?*Fail,
) Error!void {
    client.write(bytes) catch |write_error| switch (write_error) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NotImplemented => {
            setUnsupported(failure, labels.send);
            return error.Unsupported;
        },
        else => {
            setOperationFailure(failure, labels.send);
            return error.Channel;
        },
    };
}

fn writeScreen(
    ctx: *RunCtx,
    text: []const u8,
    labels: Labels,
    failure: ?*Fail,
) Error!void {
    ctx.stdout.writeAll(text) catch {
        setOperationFailure(failure, labels.output);
        return error.Output;
    };
    try flushOutput(ctx, labels, failure);
}

fn flushOutput(
    ctx: *RunCtx,
    labels: Labels,
    failure: ?*Fail,
) Error!void {
    ctx.stdout.flush() catch {
        setOperationFailure(failure, labels.output);
        return error.Output;
    };
}

fn mapInputError(
    input_error: anyerror,
    labels: Labels,
    failure: ?*Fail,
) Error {
    if (input_error == error.OutOfMemory) return error.OutOfMemory;
    setOperationFailure(failure, labels.input);
    return error.Channel;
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
    if (failure) |f| f.* = .{ .unsupported = .{ .subject = subject, .platform = true } };
}

fn setOperationFailure(failure: ?*Fail, operation: []const u8) void {
    if (failure) |f| f.* = .{ .operation_failed = operation };
}
