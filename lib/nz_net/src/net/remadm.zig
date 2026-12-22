//! remadm TCP 协议（工具 93–96）。
//!
//! 对照 `modules/remadmtcp.c`：大端 TLV、随机数 MD5 认证、两轮独立密钥的
//! 弱 XOR 流加密，以及 EXEC/GET/PUT 的分块数据和结束状态码。

const std = @import("std");
const err = @import("../err.zig");
const dat = @import("../dat.zig");

const tlv_buf: u32 = 1;
const tlv_uint: u32 = 2;
const max_tlv_size: u32 = 16 * 1024 * 1024;

/// 协议命令号。
pub const command_auth: u32 = 1;
pub const command_quit: u32 = 2;
pub const command_cypher: u32 = 3;
pub const command_exec: u32 = 4;
pub const command_get: u32 = 5;
pub const command_put: u32 = 6;

/// 协议中使用的 netwib/netwox 错误码。
pub const err_ok: u32 = 0;
pub const err_notfound: u32 = 1005;
pub const err_notallowed: u32 = 10003;
pub const err_authneeded: u32 = 10006;
pub const err_autherror: u32 = 10007;
pub const err_createfile: u32 = 4011;
pub const err_execle: u32 = 4017;
pub const err_fopen: u32 = 4023;
pub const err_fread: u32 = 4025;
pub const err_pathrootdotdot: u32 = 2019;

/// remadm 会话错误。
pub const Error = error{
    /// 内存不足。
    OutOfMemory,
    /// 报文格式或命令非法。
    Protocol,
    /// 等待客户端超时。
    Timeout,
    /// 传输通道结束或失败。
    Channel,
    /// 传输能力尚未实现。
    NotImplemented,
    /// 认证失败或尚未认证。
    Auth,
    /// 操作被服务端策略禁止。
    NotAllowed,
    /// 命令启动失败。
    ExecFailed,
    /// 文件访问失败。
    FileFailed,
};

/// 服务端配置。
pub const Config = struct {
    /// 会话口令。
    password: []const u8 = "netwox",
    /// 文件操作根目录。
    rootdir: []const u8 = ".",
    /// 单次等待客户端超时（秒）。
    timeout_sec: u32 = 60,
    /// 是否允许 EXEC。
    allow_exec: bool = true,
    /// 是否允许 GET。
    allow_get: bool = true,
    /// 是否允许 PUT。
    allow_put: bool = true,
};

/// 注入命令执行结果；输出由分配器持有，调用方负责释放。
pub const ExecOutcome = struct {
    output: []u8,
    exit_code: u32,
    exited_normally: bool = true,
};

/// 可复现测试随机源。
pub const DeterministicRandom = struct {
    next_value: u8 = 1,

    /// 顺序填充字节。
    pub fn fill(self: *DeterministicRandom, out: []u8) void {
        for (out) |*byte| {
            byte.* = self.next_value;
            self.next_value +%= 1;
        }
    }
};

/// 随机会话源。
pub const RandomSource = union(enum) {
    /// 系统随机。
    io: std.Io,
    /// 测试确定性随机。
    deterministic: *DeterministicRandom,

    fn fill(self: *RandomSource, out: []u8) void {
        switch (self.*) {
            .io => |io| io.random(out),
            .deterministic => |random| random.fill(out),
        }
    }
};

/// 计算服务端期望认证值：MD5(client_rand || server_rand || password)。
pub fn computeAuthHash(
    client_random: []const u8,
    server_random: []const u8,
    password: []const u8,
) [16]u8 {
    var hasher = dat.hash.Hasher.init(.md5);
    hasher.update(client_random);
    hasher.update(server_random);
    hasher.update(password);
    const digest = hasher.final();
    var result: [16]u8 = undefined;
    @memcpy(&result, digest.slice()[0..16]);
    return result;
}

/// 追加 BUF TLV。
pub fn appendBuf(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    bytes: []const u8,
) error{OutOfMemory}!void {
    try appendHeader(allocator, out, tlv_buf, bytes.len);
    try out.appendSlice(allocator, bytes);
}

/// 追加 UINT TLV（按值最小 1/2/4 字节大端编码）。
pub fn appendUint32(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: u32,
) error{OutOfMemory}!void {
    if (value <= 0xFF) {
        try appendHeader(allocator, out, tlv_uint, 1);
        try out.append(allocator, @truncate(value));
    } else if (value <= 0xFFFF) {
        try appendHeader(allocator, out, tlv_uint, 2);
        try out.append(allocator, @truncate(value >> 8));
        try out.append(allocator, @truncate(value));
    } else {
        try appendHeader(allocator, out, tlv_uint, 4);
        try appendBigU32(allocator, out, value);
    }
}

fn appendHeader(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    kind: u32,
    length: usize,
) error{OutOfMemory}!void {
    if (length > std.math.maxInt(u32)) return error.OutOfMemory;
    try appendBigU32(allocator, out, kind);
    try appendBigU32(allocator, out, @intCast(length));
}

fn appendBigU32(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: u32,
) error{OutOfMemory}!void {
    try out.appendSlice(allocator, &.{
        @truncate(value >> 24),
        @truncate(value >> 16),
        @truncate(value >> 8),
        @truncate(value),
    });
}

const Entry = struct {
    tag: u32,
    value: []u8,
};

fn ProtocolIo(comptime Transport: type) type {
    return struct {
        allocator: std.mem.Allocator,
        transport: Transport,
        random_source: *RandomSource,
        timeout_ms: u32,
        rx_buffer: std.ArrayList(u8) = .empty,
        read_cipher: ?dat.xor.Cipher = null,
        write_cipher: ?dat.xor.Cipher = null,
        cipher_active: bool = false,

        fn init(
            allocator: std.mem.Allocator,
            transport: Transport,
            timeout_sec: u32,
            random_source: *RandomSource,
        ) @This() {
            const max_sec = std.math.maxInt(u32) / 1000;
            const clamped_sec: u32 = @min(timeout_sec, max_sec);
            return .{
                .allocator = allocator,
                .transport = transport,
                .random_source = random_source,
                .timeout_ms = clamped_sec * 1000,
            };
        }

        fn deinit(self: *@This()) void {
            if (self.read_cipher) |*cipher| cipher.deinit(self.allocator);
            if (self.write_cipher) |*cipher| cipher.deinit(self.allocator);
            self.rx_buffer.deinit(self.allocator);
            self.* = undefined;
        }

        fn readEntry(self: *@This()) Error!Entry {
            while (true) {
                if (self.rx_buffer.items.len >= 8) {
                    const payload_len = readBigU32(self.rx_buffer.items[4..8]);
                    if (payload_len > max_tlv_size) return error.Protocol;
                    const total: usize = 8 + @as(usize, payload_len);
                    if (self.rx_buffer.items.len >= total) {
                        const tag = readBigU32(self.rx_buffer.items[0..4]);
                        const value = self.allocator.dupe(
                            u8,
                            self.rx_buffer.items[8..total],
                        ) catch return error.OutOfMemory;
                        errdefer self.allocator.free(value);
                        self.consume(total);
                        return .{ .tag = tag, .value = value };
                    }
                }
                var buffer: [4096]u8 = undefined;
                const result = self.transport.read(
                    &buffer,
                    self.timeout_ms,
                ) catch |read_error| return mapTransportError(read_error);
                switch (result) {
                    .timeout => return error.Timeout,
                    .ended => return error.Channel,
                    .data => |data| {
                        if (self.cipher_active) {
                            if (self.read_cipher) |*cipher| {
                                cipher.apply(data);
                            }
                        }
                        self.rx_buffer.appendSlice(
                            self.allocator,
                            data,
                        ) catch return error.OutOfMemory;
                    },
                }
            }
        }

        fn consume(self: *@This(), count: usize) void {
            const remaining = self.rx_buffer.items.len - count;
            if (remaining != 0) {
                std.mem.copyForwards(
                    u8,
                    self.rx_buffer.items[0..remaining],
                    self.rx_buffer.items[count..],
                );
            }
            self.rx_buffer.shrinkRetainingCapacity(remaining);
        }

        fn readUint(self: *@This()) Error!u32 {
            const entry = try self.readEntry();
            defer self.allocator.free(entry.value);
            if (entry.tag != tlv_uint) return error.Protocol;
            return decodeUint(entry.value) orelse error.Protocol;
        }

        fn readBuf(self: *@This()) Error![]u8 {
            const entry = try self.readEntry();
            if (entry.tag != tlv_buf) {
                self.allocator.free(entry.value);
                return error.Protocol;
            }
            return entry.value;
        }

        fn writeUint(self: *@This(), value: u32) Error!void {
            var encoded: std.ArrayList(u8) = .empty;
            defer encoded.deinit(self.allocator);
            appendUint32(
                self.allocator,
                &encoded,
                value,
            ) catch return error.OutOfMemory;
            try self.writeRaw(encoded.items);
        }

        fn writeBuf(self: *@This(), bytes: []const u8) Error!void {
            var encoded: std.ArrayList(u8) = .empty;
            defer encoded.deinit(self.allocator);
            appendBuf(
                self.allocator,
                &encoded,
                bytes,
            ) catch return error.OutOfMemory;
            try self.writeRaw(encoded.items);
        }

        fn writeRaw(self: *@This(), bytes: []const u8) Error!void {
            if (self.cipher_active) {
                if (self.write_cipher) |*cipher| {
                    const encrypted = self.allocator.dupe(
                        u8,
                        bytes,
                    ) catch return error.OutOfMemory;
                    defer self.allocator.free(encrypted);
                    cipher.apply(encrypted);
                    self.transport.write(
                        encrypted,
                    ) catch |write_error| return mapTransportError(write_error);
                    return;
                }
            }
            self.transport.write(
                bytes,
            ) catch |write_error| return mapTransportError(write_error);
        }

        fn exchangeHashServer(
            self: *@This(),
            password: []const u8,
        ) Error![16]u8 {
            var local_random: [32]u8 = undefined;
            self.random_source.fill(&local_random);
            try self.writeBuf(&local_random);
            const remote_random = try self.readBuf();
            defer self.allocator.free(remote_random);
            return computeAuthHash(remote_random, &local_random, password);
        }

        fn exchangeHashClient(
            self: *@This(),
            password: []const u8,
        ) Error![16]u8 {
            var local_random: [32]u8 = undefined;
            self.random_source.fill(&local_random);
            try self.writeBuf(&local_random);
            const remote_random = try self.readBuf();
            defer self.allocator.free(remote_random);
            return computeAuthHash(&local_random, remote_random, password);
        }

        fn installReadKey(
            self: *@This(),
            auth_hash: [16]u8,
        ) Error!void {
            const key = dat.xor.deriveKey(
                self.allocator,
                &auth_hash,
                dat.xor.default_key_size,
            ) catch return error.OutOfMemory;
            defer self.allocator.free(key);
            if (self.read_cipher) |*old| old.deinit(self.allocator);
            self.read_cipher = dat.xor.Cipher.init(
                self.allocator,
                key,
            ) catch |cipher_error| switch (cipher_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Protocol,
            };
        }

        fn installWriteKey(
            self: *@This(),
            auth_hash: [16]u8,
        ) Error!void {
            const key = dat.xor.deriveKey(
                self.allocator,
                &auth_hash,
                dat.xor.default_key_size,
            ) catch return error.OutOfMemory;
            defer self.allocator.free(key);
            if (self.write_cipher) |*old| old.deinit(self.allocator);
            self.write_cipher = dat.xor.Cipher.init(
                self.allocator,
                key,
            ) catch |cipher_error| switch (cipher_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Protocol,
            };
        }

        fn writeIoBytes(self: *@This(), bytes: []const u8) Error!void {
            var offset: usize = 0;
            while (offset < bytes.len) {
                const end = @min(offset + 4096, bytes.len);
                try self.writeBuf(bytes[offset..end]);
                offset = end;
            }
            try self.writeBuf(&.{});
            try self.writeUint(err_ok);
        }

        fn readIoBytes(self: *@This()) Error![]u8 {
            var output: std.ArrayList(u8) = .empty;
            errdefer output.deinit(self.allocator);
            while (true) {
                const chunk = try self.readBuf();
                defer self.allocator.free(chunk);
                if (chunk.len == 0) {
                    const status = try self.readUint();
                    try ensureStatus(status);
                    break;
                }
                output.appendSlice(
                    self.allocator,
                    chunk,
                ) catch return error.OutOfMemory;
            }
            return output.toOwnedSlice(
                self.allocator,
            ) catch return error.OutOfMemory;
        }

        fn writeIoFile(
            self: *@This(),
            io: std.Io,
            file: std.Io.File,
        ) Error!void {
            var buffer: [4096]u8 = undefined;
            while (true) {
                const read_len = file.readStreaming(
                    io,
                    &.{&buffer},
                ) catch |read_error| switch (read_error) {
                    error.EndOfStream => break,
                    else => {
                        try self.writeBuf(&.{});
                        try self.writeUint(err_fread);
                        return error.FileFailed;
                    },
                };
                if (read_len == 0) break;
                try self.writeBuf(buffer[0..read_len]);
            }
            try self.writeBuf(&.{});
            try self.writeUint(err_ok);
        }
    };
}

/// remadm 客户端会话（94–96 共用）。
pub fn ClientSession(comptime Transport: type) type {
    return struct {
        wire: ProtocolIo(Transport),

        /// 绑定已连接的 TCP 传输。
        pub fn init(
            allocator: std.mem.Allocator,
            transport: Transport,
            timeout_sec: u32,
            random_source: *RandomSource,
        ) @This() {
            return .{
                .wire = ProtocolIo(Transport).init(
                    allocator,
                    transport,
                    timeout_sec,
                    random_source,
                ),
            };
        }

        /// 释放协议缓冲与可选 XOR 密钥。
        pub fn deinit(self: *@This()) void {
            self.wire.deinit();
        }

        /// 使用口令完成随机数 MD5 握手。
        pub fn auth(self: *@This(), password: []const u8) Error!void {
            try self.wire.writeUint(command_auth);
            try ensureStatus(try self.wire.readUint());
            const auth_hash = try self.wire.exchangeHashClient(password);
            try self.wire.writeBuf(&auth_hash);
            try ensureStatus(try self.wire.readUint());
        }

        /// 建立双向独立 XOR 流密钥；必须在 AUTH 前调用以对齐原版顺序。
        pub fn cypher(self: *@This(), password: []const u8) Error!void {
            try self.wire.writeUint(command_cypher);
            try ensureStatus(try self.wire.readUint());
            const write_hash = try self.wire.exchangeHashClient(password);
            try self.wire.installWriteKey(write_hash);
            const read_hash = try self.wire.exchangeHashClient(password);
            try self.wire.installReadKey(read_hash);
            try ensureStatus(try self.wire.readUint());
            self.wire.cipher_active = true;
        }

        /// 在服务端执行命令并接收完整输出；非零退出码作为结果返回而非会话错误。
        pub fn exec(self: *@This(), command: []const u8) Error!ExecOutcome {
            try self.wire.writeUint(command_exec);
            try self.wire.writeBuf(command);
            try ensureStatus(try self.wire.readUint());
            const output = try self.wire.readIoBytes();
            errdefer self.wire.allocator.free(output);
            const exit_code = try self.wire.readUint();
            try ensureStatus(try self.wire.readUint());
            return .{
                .output = output,
                .exit_code = exit_code,
            };
        }

        /// 下载远端文件并返回完整内容，调用方负责释放。
        pub fn get(self: *@This(), remote_file: []const u8) Error![]u8 {
            try self.wire.writeUint(command_get);
            try self.wire.writeBuf(remote_file);
            try ensureStatus(try self.wire.readUint());
            const output = try self.wire.readIoBytes();
            errdefer self.wire.allocator.free(output);
            try ensureStatus(try self.wire.readUint());
            return output;
        }

        /// 将本地文件内容上传到服务端指定路径。
        pub fn put(
            self: *@This(),
            remote_file: []const u8,
            contents: []const u8,
        ) Error!void {
            try self.wire.writeUint(command_put);
            try self.wire.writeBuf(remote_file);
            try ensureStatus(try self.wire.readUint());
            try self.wire.writeIoBytes(contents);
            try ensureStatus(try self.wire.readUint());
        }

        /// 发送 QUIT 并等待服务端确认。
        pub fn quit(self: *@This()) Error!void {
            try self.wire.writeUint(command_quit);
            try ensureStatus(try self.wire.readUint());
        }
    };
}

fn ensureStatus(code: u32) Error!void {
    if (code == err_ok) return;
    if (code == err_authneeded or code == err_autherror) {
        return error.Auth;
    }
    if (code == err_notallowed) return error.NotAllowed;
    if (code == err_notfound) return error.FileFailed;
    return error.Channel;
}

fn readBigU32(bytes: []const u8) u32 {
    return (@as(u32, bytes[0]) << 24) |
        (@as(u32, bytes[1]) << 16) |
        (@as(u32, bytes[2]) << 8) |
        @as(u32, bytes[3]);
}

fn decodeUint(bytes: []const u8) ?u32 {
    return switch (bytes.len) {
        1 => bytes[0],
        2 => (@as(u32, bytes[0]) << 8) | bytes[1],
        4 => readBigU32(bytes),
        8 => if (readBigU32(bytes[0..4]) == 0)
            readBigU32(bytes[4..8])
        else
            null,
        else => null,
    };
}

fn mapTransportError(transport_error: err.Error) Error {
    return switch (transport_error) {
        error.OutOfMemory => error.OutOfMemory,
        error.NotImplemented => error.NotImplemented,
        else => error.Channel,
    };
}

/// 处理一个已认证/可认证的 remadm 服务端会话。
pub fn serve(
    allocator: std.mem.Allocator,
    io: std.Io,
    transport: anytype,
    config: Config,
    random_source: *RandomSource,
    executor: anytype,
) Error!void {
    var wire = ProtocolIo(@TypeOf(transport)).init(
        allocator,
        transport,
        config.timeout_sec,
        random_source,
    );
    defer wire.deinit();
    var authenticated = false;
    while (true) {
        const command = try wire.readUint();
        switch (command) {
            command_auth => try serveAuth(&wire, config, &authenticated),
            command_quit => {
                try wire.writeUint(err_ok);
                return;
            },
            command_cypher => try serveCypher(&wire, config),
            command_exec => try serveExec(
                allocator,
                &wire,
                config,
                authenticated,
                executor,
            ),
            command_get => try serveGet(
                allocator,
                io,
                &wire,
                config,
                authenticated,
            ),
            command_put => try servePut(
                allocator,
                io,
                &wire,
                config,
                authenticated,
            ),
            else => return error.Protocol,
        }
    }
}

fn serveAuth(
    wire: anytype,
    config: Config,
    authenticated: *bool,
) Error!void {
    try wire.writeUint(err_ok);
    const expected = try wire.exchangeHashServer(config.password);
    const received = try wire.readBuf();
    defer wire.allocator.free(received);
    if (!std.mem.eql(u8, received, &expected)) {
        try wire.writeUint(err_autherror);
        return error.Auth;
    }
    authenticated.* = true;
    try wire.writeUint(err_ok);
}

fn serveCypher(wire: anytype, config: Config) Error!void {
    try wire.writeUint(err_ok);
    const read_hash = try wire.exchangeHashServer(config.password);
    try wire.installReadKey(read_hash);
    const write_hash = try wire.exchangeHashServer(config.password);
    try wire.installWriteKey(write_hash);
    try wire.writeUint(err_ok);
    wire.cipher_active = true;
}

fn serveExec(
    allocator: std.mem.Allocator,
    wire: anytype,
    config: Config,
    authenticated: bool,
    executor: anytype,
) Error!void {
    if (!authenticated) {
        try wire.writeUint(err_authneeded);
        return error.Auth;
    }
    if (!config.allow_exec) {
        try wire.writeUint(err_notallowed);
        return error.NotAllowed;
    }
    const command = try wire.readBuf();
    defer allocator.free(command);
    const outcome = executor.run(allocator, command) catch |exec_error| {
        if (exec_error == error.OutOfMemory) return error.OutOfMemory;
        try wire.writeUint(err_execle);
        return error.ExecFailed;
    };
    defer allocator.free(outcome.output);
    try wire.writeUint(err_ok);
    try wire.writeIoBytes(outcome.output);
    try wire.writeUint(outcome.exit_code);
    try wire.writeUint(err_ok);
}

fn serveGet(
    allocator: std.mem.Allocator,
    io: std.Io,
    wire: anytype,
    config: Config,
    authenticated: bool,
) Error!void {
    if (!authenticated) {
        try wire.writeUint(err_authneeded);
        return error.Auth;
    }
    if (!config.allow_get) {
        try wire.writeUint(err_notallowed);
        return error.NotAllowed;
    }
    const remote_name = try wire.readBuf();
    defer allocator.free(remote_name);
    const path = resolveJailPath(
        allocator,
        io,
        config.rootdir,
        remote_name,
    ) catch |path_error| {
        switch (path_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                try wire.writeUint(err_pathrootdotdot);
                return error.FileFailed;
            },
        }
    };
    defer allocator.free(path);
    const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch |open_error| {
        const code: u32 = if (open_error == error.FileNotFound)
            err_notfound
        else
            err_fopen;
        try wire.writeUint(code);
        return error.FileFailed;
    };
    defer file.close(io);
    try wire.writeUint(err_ok);
    try wire.writeIoFile(io, file);
    try wire.writeUint(err_ok);
}

fn servePut(
    allocator: std.mem.Allocator,
    io: std.Io,
    wire: anytype,
    config: Config,
    authenticated: bool,
) Error!void {
    if (!authenticated) {
        try wire.writeUint(err_authneeded);
        return error.Auth;
    }
    if (!config.allow_put) {
        try wire.writeUint(err_notallowed);
        return error.NotAllowed;
    }
    const remote_name = try wire.readBuf();
    defer allocator.free(remote_name);
    const path = resolveJailPath(
        allocator,
        io,
        config.rootdir,
        remote_name,
    ) catch |path_error| {
        switch (path_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                try wire.writeUint(err_pathrootdotdot);
                return error.FileFailed;
            },
        }
    };
    defer allocator.free(path);
    const file = std.Io.Dir.cwd().createFile(
        io,
        path,
        .{ .truncate = true },
    ) catch {
        try wire.writeUint(err_createfile);
        return error.FileFailed;
    };
    defer file.close(io);
    try wire.writeUint(err_ok);
    while (true) {
        const chunk = try wire.readBuf();
        defer allocator.free(chunk);
        if (chunk.len == 0) {
            const status = try wire.readUint();
            if (status != err_ok) return error.FileFailed;
            break;
        }
        file.writeStreamingAll(io, chunk) catch return error.FileFailed;
    }
    try wire.writeUint(err_ok);
}

fn resolveJailPath(
    allocator: std.mem.Allocator,
    io: std.Io,
    rootdir: []const u8,
    remote_name: []const u8,
) error{ OutOfMemory, FileFailed }![]u8 {
    var segments: std.ArrayList([]const u8) = .empty;
    defer segments.deinit(allocator);
    var iterator = std.mem.tokenizeAny(u8, remote_name, "/\\");
    while (iterator.next()) |segment| {
        if (std.mem.eql(u8, segment, ".")) continue;
        if (std.mem.eql(u8, segment, "..")) {
            if (segments.items.len == 0) return error.FileFailed;
            _ = segments.pop();
            continue;
        }
        if (std.mem.indexOfScalar(u8, segment, 0) != null) {
            return error.FileFailed;
        }
        segments.append(allocator, segment) catch return error.OutOfMemory;
    }

    var current: std.ArrayList(u8) = .empty;
    defer current.deinit(allocator);
    current.appendSlice(allocator, rootdir) catch return error.OutOfMemory;
    for (segments.items) |segment| {
        if (current.items.len != 0 and
            current.items[current.items.len - 1] != std.fs.path.sep)
        {
            current.append(
                allocator,
                std.fs.path.sep,
            ) catch return error.OutOfMemory;
        }
        current.appendSlice(
            allocator,
            segment,
        ) catch return error.OutOfMemory;
        const stat = std.Io.Dir.cwd().statFile(
            io,
            current.items,
            .{ .follow_symlinks = false },
        ) catch |stat_error| switch (stat_error) {
            error.FileNotFound, error.NotDir => break,
            else => return error.FileFailed,
        };
        if (stat.kind == .sym_link) return error.FileFailed;
    }
    return allocator.dupe(u8, current.items) catch error.OutOfMemory;
}

test "remadm_tlv_uint_and_buf_encoding" {
    const allocator = std.testing.allocator;
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(allocator);
    try appendUint32(allocator, &encoded, 1);
    try appendUint32(allocator, &encoded, 0x1234);
    try appendBuf(allocator, &encoded, "abc");
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0,    0,   0,   2, 0, 0, 0, 1, 1,
            0,    0,   0,   2, 0, 0, 0, 2, 0x12,
            0x34, 0,   0,   0, 1, 0, 0, 0, 3,
            'a',  'b', 'c',
        },
        encoded.items,
    );
}

test "remadm_auth_hash_order" {
    const client_random: [32]u8 = @splat(0x10);
    const server_random: [32]u8 = @splat(0x20);
    const first = computeAuthHash(
        &client_random,
        &server_random,
        "netwox",
    );
    const second = computeAuthHash(
        &client_random,
        &server_random,
        "netwox",
    );
    try std.testing.expectEqualSlices(u8, &first, &second);
    var hasher = dat.hash.Hasher.init(.md5);
    hasher.update(&client_random);
    hasher.update(&server_random);
    hasher.update("netwox");
    try std.testing.expectEqualSlices(
        u8,
        hasher.final().slice(),
        &first,
    );
}

test "remadm_deterministic_random_sequence" {
    var random = DeterministicRandom{};
    var bytes: [4]u8 = undefined;
    random.fill(&bytes);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, &bytes);
    random.fill(&bytes);
    try std.testing.expectEqualSlices(u8, &.{ 5, 6, 7, 8 }, &bytes);
}
