//! FTP 协议文本控制会话与目录列表解析首期实现。
//!
//! 对照 `spec/netwib/proto-ftp.md`、`modules/ftp/ftpclient.c`、
//! `ftpcli.c` 与 `txtproto.c`：支持 220 欢迎、USER/PASS 登录、
//! IPv4 `PASV`/`PORT`、IPv6 `EPSV`/`EPRT`、`LIST` 数据通道及控制流
//! 结束回复。通道保持通用 comptime 接口，测试注入假 TCP 客户端。

const std = @import("std");
const hash = @import("../dat/hash.zig");
const ip = @import("ip.zig");
const sock = @import("sock.zig");

const IpAddress = ip.IpAddress;
const Ipv4Address = ip.Ipv4Address;

/// FTP 协议缺省控制端口。
pub const default_port: u16 = 21;
/// FTP 匿名登录缺省用户名。
pub const default_user = "anonymous";
/// 原工具缺省密码。
pub const default_password = "user@";
/// FTP 控制/数据等待缺省超时（毫秒）。
pub const default_timeout_ms: u32 = 60_000;

/// FTP 客户端会话失败集合。
pub const Error = error{
    /// 参数或构造数据非法。
    InvalidParameter,
    /// 应答码或多行应答格式不符合预期。
    Protocol,
    /// 服务器拒绝用户名或密码。
    Authentication,
    /// 远端文件或目录不存在。
    NotFound,
    /// 命令返回非预期状态。
    CommandFailed,
    /// 在时限内未读到完整应答或数据行。
    Timeout,
    /// 底层 TCP 通道失败。
    Channel,
    /// 当前路径未实现。
    NotImplemented,
    /// 本地文件读写失败。
    FileIo,
    /// 内存不足。
    OutOfMemory,
};

/// FTP 客户端会话配置。
pub const Config = struct {
    /// 服务器 IP。
    destination_ip: IpAddress,
    /// 控制端口，缺省 21。
    destination_port: u16 = default_port,
    /// 登录用户名，缺省 `anonymous`。
    user: []const u8 = default_user,
    /// 登录密码，缺省 `user@`。
    password: []const u8 = default_password,
    /// 是否使用被动模式；缺省主动模式。
    passive: bool = false,
    /// 等待回复毫秒数；0 表示不设总时限。
    timeout_ms: u32 = default_timeout_ms,
};

/// FTP LIST 目录项类型。
pub const EntryKind = enum {
    file,
    directory,
    link,
    socket,
    block_device,
    char_device,
    fifo,
    other,
};

/// 解析后的 Unix 风格 LIST 目录项。
pub const DirectoryEntry = struct {
    /// 文件/目录名。
    name: []u8,
    /// 路径类型。
    kind: EntryKind,
    /// LIST 中的文件大小。
    file_size: u32,
    /// 符号链接目标；仅 `link` 且存在 ` -> ` 时非空。
    link_target: ?[]u8 = null,
};

/// 被动模式返回的数据连接端点。
pub const DataEndpoint = struct {
    /// 数据连接地址。
    ip: IpAddress,
    /// 数据连接端口。
    port: u16,
};

/// 一条完整 FTP 应答。
pub const Reply = struct {
    /// 三位应答码。
    code: u16,
    /// 去除应答码与分隔符后的文本；多行按原顺序拼接。
    message: []u8,

    /// 释放应答文本。
    pub fn deinit(self: *Reply, allocator: std.mem.Allocator) void {
        allocator.free(self.message);
        self.message = &.{};
    }
};

/// 释放目录项数组及其字符串。
pub fn freeDirectoryEntries(
    allocator: std.mem.Allocator,
    entries: []DirectoryEntry,
) void {
    for (entries) |entry| {
        allocator.free(entry.name);
        if (entry.link_target) |target| allocator.free(target);
    }
    allocator.free(entries);
}

/// 基于任意 TCP 文本通道的 FTP 会话。
pub fn Session(comptime Transport: type) type {
    return struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        transport: Transport,
        config: Config,
        line_reader: sock.TcpLineReader(Transport),

        /// 构造会话；不发起网络 I/O。
        pub fn init(
            allocator: std.mem.Allocator,
            io: std.Io,
            transport: Transport,
            config: Config,
        ) @This() {
            return .{
                .allocator = allocator,
                .io = io,
                .transport = transport,
                .config = config,
                .line_reader = sock.TcpLineReader(Transport).init(
                    allocator,
                    transport,
                ),
            };
        }

        /// 释放行读取缓冲；不关闭底层通道。
        pub fn deinit(self: *@This()) void {
            self.line_reader.deinit();
        }

        /// 读取 220 欢迎应答。
        pub fn begin(self: *@This()) Error!void {
            var reply = try self.readReply();
            defer reply.deinit(self.allocator);
            if (reply.code != 220) return error.Protocol;
        }

        /// 执行 USER/PASS 登录。
        pub fn login(self: *@This()) Error!void {
            try self.sendCommand("USER", self.config.user);
            var user_reply = try self.readReply();
            defer user_reply.deinit(self.allocator);
            if (user_reply.code == 230) return;
            if (user_reply.code == 530) return error.Authentication;
            if (user_reply.code != 331) return error.Protocol;

            try self.sendCommand("PASS", self.config.password);
            var pass_reply = try self.readReply();
            defer pass_reply.deinit(self.allocator);
            if (pass_reply.code == 230) return;
            if (pass_reply.code == 530) return error.Authentication;
            return error.Protocol;
        }

        /// 进入被动模式并返回数据端点。
        pub fn enterPassive(self: *@This()) Error!DataEndpoint {
            switch (self.config.destination_ip) {
                .v4 => {
                    try self.sendCommand("PASV", null);
                    var reply = try self.readReply();
                    defer reply.deinit(self.allocator);
                    if (reply.code != 227) return error.Protocol;
                    return parsePassiveReply(reply.message);
                },
                .v6 => {
                    try self.sendCommand("EPSV", null);
                    var reply = try self.readReply();
                    defer reply.deinit(self.allocator);
                    if (reply.code != 229) return error.Protocol;
                    return .{
                        .ip = self.config.destination_ip,
                        .port = try parseExtendedPassiveReply(reply.message),
                    };
                },
            }
        }

        /// 发送主动模式地址信息。
        pub fn enterActive(
            self: *@This(),
            local_ip: IpAddress,
            port: u16,
        ) Error!void {
            if (port == 0) return error.InvalidParameter;
            switch (local_ip) {
                .v4 => |address| {
                    const argument = self.allocator.print(
                        "{d},{d},{d},{d},{d},{d}",
                        .{
                            address.octets[0],
                            address.octets[1],
                            address.octets[2],
                            address.octets[3],
                            port >> 8,
                            port & 0xff,
                        },
                    ) catch return error.OutOfMemory;
                    defer self.allocator.free(argument);
                    try self.sendCommand("PORT", argument);
                },
                .v6 => {
                    var argument: std.ArrayList(u8) = .empty;
                    defer argument.deinit(self.allocator);
                    argument.appendSlice(
                        self.allocator,
                        "|2|",
                    ) catch return error.OutOfMemory;
                    local_ip.writeText(
                        self.allocator,
                        &argument,
                    ) catch return error.OutOfMemory;
                    const suffix = self.allocator.print(
                        "|{d}|",
                        .{port},
                    ) catch return error.OutOfMemory;
                    defer self.allocator.free(suffix);
                    argument.appendSlice(
                        self.allocator,
                        suffix,
                    ) catch return error.OutOfMemory;
                    try self.sendCommand("EPRT", argument.items);
                },
            }
            var reply = try self.readReply();
            defer reply.deinit(self.allocator);
            if (reply.code != 200) return error.Protocol;
        }

        /// 发送 LIST 命令并确认进入数据阶段。
        pub fn startList(self: *@This(), dirname: []const u8) Error!void {
            try self.sendCommand("LIST", dirname);
            var reply = try self.readReply();
            defer reply.deinit(self.allocator);
            if (reply.code != 150) return error.Protocol;
        }

        /// 切换为二进制传输模式（TYPE I）。
        pub fn binary(self: *@This()) Error!void {
            try self.sendCommand("TYPE", "I");
            var reply = try self.readReply();
            defer reply.deinit(self.allocator);
            if (reply.code != 200) return error.Protocol;
        }

        /// 发送 RETR 并确认进入数据阶段；550 映射为 NotFound。
        pub fn startRetr(
            self: *@This(),
            remote_file: []const u8,
        ) Error!void {
            try self.sendCommand("RETR", remote_file);
            var reply = try self.readReply();
            defer reply.deinit(self.allocator);
            if (reply.code == 150) return;
            if (reply.code == 550) return error.NotFound;
            return error.Protocol;
        }

        /// 发送 STOR 并确认进入数据阶段。
        pub fn startStor(
            self: *@This(),
            remote_file: []const u8,
        ) Error!void {
            try self.sendCommand("STOR", remote_file);
            var reply = try self.readReply();
            defer reply.deinit(self.allocator);
            if (reply.code != 150) return error.Protocol;
        }

        /// 删除远端文件（DELE），要求 250 完成应答。
        pub fn deleteFile(
            self: *@This(),
            remote_file: []const u8,
        ) Error!void {
            try self.sendCommand("DELE", remote_file);
            var reply = try self.readReply();
            defer reply.deinit(self.allocator);
            if (reply.code != 250) return error.Protocol;
        }

        /// 切换远端工作目录；550 映射为 NotFound。
        pub fn changeDirectory(
            self: *@This(),
            dirname: []const u8,
        ) Error!void {
            try self.sendCommand("CWD", dirname);
            var reply = try self.readReply();
            defer reply.deinit(self.allocator);
            if (reply.code == 250) return;
            if (reply.code == 550) return error.NotFound;
            return error.Protocol;
        }

        /// 创建远端目录（MKD）；250/257/521/550 均按 C 语义忽略。
        pub fn makeDirectory(
            self: *@This(),
            dirname: []const u8,
        ) Error!void {
            try self.sendCommand("MKD", dirname);
            var reply = try self.readReply();
            defer reply.deinit(self.allocator);
            return switch (reply.code) {
                250, 257, 521, 550 => {},
                else => error.Protocol,
            };
        }

        /// 删除远端目录（RMD），要求 250 完成应答。
        pub fn removeDirectory(
            self: *@This(),
            dirname: []const u8,
        ) Error!void {
            try self.sendCommand("RMD", dirname);
            var reply = try self.readReply();
            defer reply.deinit(self.allocator);
            if (reply.code != 250) return error.Protocol;
        }

        /// 通过 RETR 下载远端文件到已打开的本地文件。
        ///
        /// 按配置选择被动/主动数据通道，数据结束后校验 226。
        pub fn getFile(
            self: *@This(),
            data_backend: anytype,
            local_ip: ?IpAddress,
            remote_file: []const u8,
            local_file: std.Io.File,
        ) Error!u64 {
            if (self.config.passive) {
                const endpoint = try self.enterPassive();
                const data = try data_backend.connectPassive(endpoint);
                defer data.close();
                try self.startRetr(remote_file);
                const written = try receiveFileData(
                    self.io,
                    data,
                    local_file,
                    self.config.timeout_ms,
                );
                data.close();
                try self.finishData();
                return written;
            }

            const active_ip = local_ip orelse return error.InvalidParameter;
            var listener = try data_backend.openActive(active_ip);
            defer listener.close();
            try self.enterActive(active_ip, listener.localPort());
            try self.startRetr(remote_file);
            const data = try listener.accept();
            defer data.close();
            const written = try receiveFileData(
                self.io,
                data,
                local_file,
                self.config.timeout_ms,
            );
            data.close();
            try self.finishData();
            return written;
        }

        /// 通过 SIZE 查询远端文件大小。
        pub fn fileSize(
            self: *@This(),
            remote_file: []const u8,
        ) Error!u32 {
            try self.sendCommand("SIZE", remote_file);
            var reply = try self.readReply();
            defer reply.deinit(self.allocator);
            if (reply.code == 550) return error.NotFound;
            if (reply.code != 213) return error.Protocol;
            const text = std.mem.trim(u8, reply.message, " \t");
            return std.fmt.parseInt(u32, text, 10) catch error.Protocol;
        }

        /// 通过 RETR 下载远端文件并返回 MD5 摘要。
        ///
        /// 数据直接流式送入哈希上下文，不创建本地临时文件。
        pub fn getFileMd5(
            self: *@This(),
            data_backend: anytype,
            local_ip: ?IpAddress,
            remote_file: []const u8,
        ) Error!hash.Digest {
            if (self.config.passive) {
                const endpoint = try self.enterPassive();
                const data = try data_backend.connectPassive(endpoint);
                defer data.close();
                try self.startRetr(remote_file);
                const digest = try receiveFileMd5(
                    data,
                    self.config.timeout_ms,
                );
                data.close();
                try self.finishData();
                return digest;
            }

            const active_ip = local_ip orelse return error.InvalidParameter;
            var listener = try data_backend.openActive(active_ip);
            defer listener.close();
            try self.enterActive(active_ip, listener.localPort());
            try self.startRetr(remote_file);
            const data = try listener.accept();
            defer data.close();
            const digest = try receiveFileMd5(
                data,
                self.config.timeout_ms,
            );
            data.close();
            try self.finishData();
            return digest;
        }

        /// 递归上传本地目录到远端目录。
        pub fn putDirectoryRecursive(
            self: *@This(),
            allocator: std.mem.Allocator,
            data_backend: anytype,
            local_ip: ?IpAddress,
            local_dir: []const u8,
            remote_dir: []const u8,
            trace: ?*std.Io.Writer,
        ) Error!void {
            try self.makeDirectory(remote_dir);
            try self.changeDirectory(remote_dir);
            try self.uploadDirectoryContents(
                allocator,
                data_backend,
                local_ip,
                local_dir,
                trace,
                0,
            );
        }

        /// 递归删除远端目录内容，并按 C 语义清理顶层目录。
        pub fn deleteDirectoryRecursive(
            self: *@This(),
            allocator: std.mem.Allocator,
            data_backend: anytype,
            local_ip: ?IpAddress,
            remote_dir: []const u8,
            trace: ?*std.Io.Writer,
        ) Error!void {
            try printTrace(trace, "Entering directory {s}\n", .{remote_dir});
            try self.changeDirectory(remote_dir);
            try self.deleteDirectoryContents(
                allocator,
                data_backend,
                local_ip,
                trace,
                0,
            );

            if (isProtectedRemoteRoot(remote_dir)) return;
            try printTrace(
                trace,
                "Deleting directory {s}\n",
                .{remote_dir},
            );
            self.changeDirectory("..") catch |return_error| switch (return_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    try printTrace(trace, "Directory not deleted.\n", .{});
                    return;
                },
            };
            const child_name = remoteDirectoryBasename(remote_dir) orelse {
                try printTrace(trace, "Directory not deleted.\n", .{});
                return;
            };
            self.removeDirectory(child_name) catch |remove_error| switch (remove_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    try printTrace(trace, "Directory not deleted.\n", .{});
                    return;
                },
            };
        }

        /// 递归下载远端目录到本地目录。
        ///
        /// `data_backend` 需提供 `connectPassive` 与 `openActive`；
        /// `trace` 非空时按 C 版逐项打印本地完整路径和忽略错误。
        pub fn getDirectoryRecursive(
            self: *@This(),
            allocator: std.mem.Allocator,
            data_backend: anytype,
            local_ip: ?IpAddress,
            remote_dir: []const u8,
            local_dir: []const u8,
            trace: ?*std.Io.Writer,
        ) Error!void {
            try self.changeDirectory(remote_dir);
            try self.getDirectoryContents(
                allocator,
                data_backend,
                local_ip,
                local_dir,
                trace,
                0,
            );
        }

        /// 读取数据阶段结束后的 226 回复。
        pub fn finishData(self: *@This()) Error!void {
            var reply = try self.readReply();
            defer reply.deinit(self.allocator);
            if (reply.code != 226) return error.Protocol;
        }

        /// 尽力发送 QUIT 并读取 221；错误被忽略。
        pub fn quit(self: *@This()) void {
            self.sendCommand("QUIT", null) catch return;
            var reply = self.readReply() catch return;
            reply.deinit(self.allocator);
        }

        fn deleteDirectoryContents(
            self: *@This(),
            allocator: std.mem.Allocator,
            data_backend: anytype,
            local_ip: ?IpAddress,
            trace: ?*std.Io.Writer,
            depth: usize,
        ) Error!void {
            const max_recursion_depth: usize = 64;
            if (depth >= max_recursion_depth) return error.InvalidParameter;

            const entries = try self.listTransferDirectory(
                allocator,
                data_backend,
                local_ip,
                ".",
            );
            defer freeDirectoryEntries(allocator, entries);

            for (entries) |entry| {
                if (!isSafeChildName(entry.name)) {
                    return error.InvalidParameter;
                }
                switch (entry.kind) {
                    .file, .link => {
                        try printTrace(
                            trace,
                            "Deleting file {s}\n",
                            .{entry.name},
                        );
                        try self.deleteFile(entry.name);
                    },
                    .directory => {
                        try printTrace(
                            trace,
                            "Entering directory {s}\n",
                            .{entry.name},
                        );
                        try self.changeDirectory(entry.name);
                        try self.deleteDirectoryContents(
                            allocator,
                            data_backend,
                            local_ip,
                            trace,
                            depth + 1,
                        );
                        try printTrace(
                            trace,
                            "Leaving directory {s}\n",
                            .{entry.name},
                        );
                        try self.changeDirectory("..");
                        try printTrace(
                            trace,
                            "Deleting directory {s}\n",
                            .{entry.name},
                        );
                        try self.removeDirectory(entry.name);
                    },
                    else => {},
                }
            }
        }

        fn getDirectoryContents(
            self: *@This(),
            allocator: std.mem.Allocator,
            data_backend: anytype,
            local_ip: ?IpAddress,
            local_dir: []const u8,
            trace: ?*std.Io.Writer,
            depth: usize,
        ) Error!void {
            const max_recursion_depth: usize = 64;
            if (depth >= max_recursion_depth) return error.InvalidParameter;

            const entries = try self.listTransferDirectory(
                allocator,
                data_backend,
                local_ip,
                ".",
            );
            defer freeDirectoryEntries(allocator, entries);

            for (entries) |entry| {
                if (!isSafeChildName(entry.name)) {
                    logIgnore(trace, error.InvalidParameter);
                    continue;
                }
                const full_path = std.fs.path.join(
                    allocator,
                    &.{ local_dir, entry.name },
                ) catch return error.OutOfMemory;
                defer allocator.free(full_path);
                if (trace) |writer| {
                    writer.print("{s}\n", .{full_path}) catch
                        return error.Channel;
                }

                switch (entry.kind) {
                    .file => self.downloadTransferFile(
                        data_backend,
                        local_ip,
                        entry.name,
                        full_path,
                    ) catch |entry_error| {
                        switch (entry_error) {
                            error.OutOfMemory => return error.OutOfMemory,
                            else => logIgnore(trace, entry_error),
                        }
                    },
                    .directory => {
                        std.Io.Dir.cwd().createDir(
                            self.io,
                            full_path,
                            .default_dir,
                        ) catch |create_error| switch (create_error) {
                            error.PathAlreadyExists => {},
                            else => {
                                logIgnore(trace, create_error);
                                continue;
                            },
                        };
                        self.changeDirectory(entry.name) catch |change_error| {
                            switch (change_error) {
                                error.OutOfMemory => return error.OutOfMemory,
                                else => {
                                    logIgnore(trace, change_error);
                                    continue;
                                },
                            }
                        };
                        self.getDirectoryContents(
                            allocator,
                            data_backend,
                            local_ip,
                            full_path,
                            trace,
                            depth + 1,
                        ) catch |recursive_error| {
                            switch (recursive_error) {
                                error.OutOfMemory => return error.OutOfMemory,
                                else => logIgnore(trace, recursive_error),
                            }
                        };
                        self.changeDirectory("..") catch |return_error| {
                            switch (return_error) {
                                error.OutOfMemory => return error.OutOfMemory,
                                else => logIgnore(trace, return_error),
                            }
                        };
                    },
                    .link => {
                        std.Io.Dir.cwd().symLink(
                            self.io,
                            entry.link_target orelse "",
                            full_path,
                            .{},
                        ) catch |link_error| {
                            logIgnore(trace, link_error);
                        };
                    },
                    else => {},
                }
            }
        }

        fn listTransferDirectory(
            self: *@This(),
            allocator: std.mem.Allocator,
            data_backend: anytype,
            local_ip: ?IpAddress,
            dirname: []const u8,
        ) Error![]DirectoryEntry {
            if (self.config.passive) {
                const endpoint = try self.enterPassive();
                const data = try data_backend.connectPassive(endpoint);
                defer data.close();
                try self.startList(dirname);
                const entries = try readDirectoryEntries(
                    allocator,
                    self.io,
                    data,
                    self.config.timeout_ms,
                );
                data.close();
                errdefer freeDirectoryEntries(allocator, entries);
                try self.finishData();
                return entries;
            }

            const active_ip = local_ip orelse return error.InvalidParameter;
            var listener = try data_backend.openActive(active_ip);
            defer listener.close();
            try self.enterActive(active_ip, listener.localPort());
            try self.startList(dirname);
            const data = try listener.accept();
            defer data.close();
            const entries = try readDirectoryEntries(
                allocator,
                self.io,
                data,
                self.config.timeout_ms,
            );
            data.close();
            errdefer freeDirectoryEntries(allocator, entries);
            try self.finishData();
            return entries;
        }

        fn downloadTransferFile(
            self: *@This(),
            data_backend: anytype,
            local_ip: ?IpAddress,
            remote_file: []const u8,
            local_path: []const u8,
        ) Error!void {
            var file = std.Io.Dir.cwd().createFile(
                self.io,
                local_path,
                .{ .truncate = true },
            ) catch return error.FileIo;
            defer file.close(self.io);

            if (self.config.passive) {
                const endpoint = try self.enterPassive();
                const data = try data_backend.connectPassive(endpoint);
                defer data.close();
                try self.startRetr(remote_file);
                _ = try receiveFileData(
                    self.io,
                    data,
                    file,
                    self.config.timeout_ms,
                );
                data.close();
                try self.finishData();
                return;
            }

            const active_ip = local_ip orelse return error.InvalidParameter;
            var listener = try data_backend.openActive(active_ip);
            defer listener.close();
            try self.enterActive(active_ip, listener.localPort());
            try self.startRetr(remote_file);
            const data = try listener.accept();
            defer data.close();
            _ = try receiveFileData(
                self.io,
                data,
                file,
                self.config.timeout_ms,
            );
            data.close();
            try self.finishData();
        }

        fn uploadDirectoryContents(
            self: *@This(),
            allocator: std.mem.Allocator,
            data_backend: anytype,
            local_ip: ?IpAddress,
            local_dir: []const u8,
            trace: ?*std.Io.Writer,
            depth: usize,
        ) Error!void {
            const max_recursion_depth: usize = 64;
            if (depth >= max_recursion_depth) return error.InvalidParameter;

            const local = std.Io.Dir.cwd().openDir(
                self.io,
                local_dir,
                .{ .iterate = true },
            ) catch return error.FileIo;
            defer local.close(self.io);
            var iterator = local.iterate();
            var entries: std.ArrayList(LocalUploadEntry) = .empty;
            defer {
                for (entries.items) |entry| allocator.free(entry.name);
                entries.deinit(allocator);
            }
            while (true) {
                const maybe_entry = iterator.next(self.io) catch
                    return error.FileIo;
                const directory_entry = maybe_entry orelse break;
                if (!isSafeChildName(directory_entry.name)) {
                    return error.InvalidParameter;
                }
                var kind = directory_entry.kind;
                if (kind == .unknown) {
                    const probe_path = std.fs.path.join(
                        allocator,
                        &.{ local_dir, directory_entry.name },
                    ) catch return error.OutOfMemory;
                    defer allocator.free(probe_path);
                    const stat = std.Io.Dir.cwd().statFile(
                        self.io,
                        probe_path,
                        .{ .follow_symlinks = false },
                    ) catch return error.FileIo;
                    kind = stat.kind;
                }
                const name = allocator.dupe(
                    u8,
                    directory_entry.name,
                ) catch return error.OutOfMemory;
                entries.append(allocator, .{
                    .name = name,
                    .kind = kind,
                }) catch {
                    allocator.free(name);
                    return error.OutOfMemory;
                };
            }
            std.mem.sort(
                LocalUploadEntry,
                entries.items,
                {},
                localUploadEntryLessThan,
            );

            for (entries.items) |directory_entry| {
                const local_path = std.fs.path.join(
                    allocator,
                    &.{ local_dir, directory_entry.name },
                ) catch return error.OutOfMemory;
                defer allocator.free(local_path);
                if (trace) |writer| {
                    writer.print("{s}\n", .{local_path}) catch
                        return error.Channel;
                }

                switch (directory_entry.kind) {
                    .file => try self.uploadTransferFile(
                        data_backend,
                        local_ip,
                        local_path,
                        directory_entry.name,
                    ),
                    .directory => {
                        try self.makeDirectory(directory_entry.name);
                        try self.changeDirectory(directory_entry.name);
                        try self.uploadDirectoryContents(
                            allocator,
                            data_backend,
                            local_ip,
                            local_path,
                            trace,
                            depth + 1,
                        );
                        try self.changeDirectory("..");
                    },
                    else => {},
                }
            }
        }

        fn uploadTransferFile(
            self: *@This(),
            data_backend: anytype,
            local_ip: ?IpAddress,
            local_path: []const u8,
            remote_name: []const u8,
        ) Error!void {
            var file = std.Io.Dir.cwd().openFile(
                self.io,
                local_path,
                .{},
            ) catch return error.FileIo;
            defer file.close(self.io);

            if (self.config.passive) {
                const endpoint = try self.enterPassive();
                const data = try data_backend.connectPassive(endpoint);
                defer data.close();
                try self.startStor(remote_name);
                _ = try sendFileData(self.io, data, file);
                data.close();
                try self.finishData();
                return;
            }

            const active_ip = local_ip orelse return error.InvalidParameter;
            var listener = try data_backend.openActive(active_ip);
            defer listener.close();
            try self.enterActive(active_ip, listener.localPort());
            try self.startStor(remote_name);
            const data = try listener.accept();
            defer data.close();
            _ = try sendFileData(self.io, data, file);
            data.close();
            try self.finishData();
        }

        /// 读取一条完整（可多行）FTP 应答。
        pub fn readReply(self: *@This()) Error!Reply {
            var message: std.ArrayList(u8) = .empty;
            errdefer message.deinit(self.allocator);
            var expected_code: ?u16 = null;
            while (true) {
                const result = self.line_reader.readLine(
                    self.io,
                    if (self.config.timeout_ms == 0)
                        null
                    else
                        self.config.timeout_ms,
                ) catch |read_error| return mapSocketError(read_error);
                const line = switch (result) {
                    .line => |value| value,
                    .ended => return error.Channel,
                    .timeout => return error.Timeout,
                };
                if (expected_code) |code| {
                    if (line.len >= 4 and
                        digitsEqual(line[0..3], code))
                    {
                        if (line[3] == ' ') {
                            message.appendSlice(
                                self.allocator,
                                line[4..],
                            ) catch return error.OutOfMemory;
                            return .{
                                .code = code,
                                .message = message.toOwnedSlice(
                                    self.allocator,
                                ) catch return error.OutOfMemory,
                            };
                        }
                        if (line[3] == '-') {
                            message.appendSlice(
                                self.allocator,
                                line[4..],
                            ) catch return error.OutOfMemory;
                            continue;
                        }
                    }
                    var content = line;
                    while (content.len != 0 and content[0] == ' ') {
                        content = content[1..];
                    }
                    message.append(self.allocator, ' ') catch
                        return error.OutOfMemory;
                    message.appendSlice(
                        self.allocator,
                        content,
                    ) catch return error.OutOfMemory;
                    continue;
                }

                if (line.len < 3 or !allDigits(line[0..3])) {
                    return error.Protocol;
                }
                const code = parseThreeDigits(line[0..3]);
                if (line.len == 3) {
                    return .{
                        .code = code,
                        .message = message.toOwnedSlice(
                            self.allocator,
                        ) catch return error.OutOfMemory,
                    };
                }
                if (line[3] != ' ' and line[3] != '-') {
                    return error.Protocol;
                }
                message.appendSlice(
                    self.allocator,
                    line[4..],
                ) catch return error.OutOfMemory;
                if (line[3] == ' ') {
                    return .{
                        .code = code,
                        .message = message.toOwnedSlice(
                            self.allocator,
                        ) catch return error.OutOfMemory,
                    };
                }
                expected_code = code;
            }
        }

        fn sendCommand(
            self: *@This(),
            verb: []const u8,
            argument: ?[]const u8,
        ) Error!void {
            if (containsLineBreak(verb) or
                (argument != null and containsLineBreak(argument.?)))
            {
                return error.InvalidParameter;
            }
            var line: std.ArrayList(u8) = .empty;
            defer line.deinit(self.allocator);
            line.appendSlice(
                self.allocator,
                verb,
            ) catch return error.OutOfMemory;
            if (argument) |value| {
                line.append(self.allocator, ' ') catch
                    return error.OutOfMemory;
                line.appendSlice(
                    self.allocator,
                    value,
                ) catch return error.OutOfMemory;
            }
            line.appendSlice(
                self.allocator,
                "\r\n",
            ) catch return error.OutOfMemory;
            self.transport.write(line.items) catch |write_error|
                return mapSocketError(write_error);
        }
    };
}

/// 从 LIST 数据通道逐行读取并解析目录项。
pub fn readDirectoryEntries(
    allocator: std.mem.Allocator,
    io: std.Io,
    reader: anytype,
    timeout_ms: u32,
) Error![]DirectoryEntry {
    var line_reader = sock.TcpLineReader(@TypeOf(reader)).init(
        allocator,
        reader,
    );
    defer line_reader.deinit();
    var entries: std.ArrayList(DirectoryEntry) = .empty;
    errdefer freeDirectoryEntries(allocator, entries.items);

    while (true) {
        const result = line_reader.readLine(
            io,
            if (timeout_ms == 0) null else timeout_ms,
        ) catch |read_error| return mapSocketError(read_error);
        switch (result) {
            .ended => break,
            .timeout => return error.Timeout,
            .line => |line| {
                const maybe_entry = try parseDirectoryLine(
                    allocator,
                    line,
                );
                const entry = maybe_entry orelse continue;
                entries.append(allocator, entry) catch {
                    allocator.free(entry.name);
                    if (entry.link_target) |target| allocator.free(target);
                    return error.OutOfMemory;
                };
            },
        }
    }
    return entries.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

/// 从 FTP 数据通道接收原始字节并顺序写入本地文件。
pub fn receiveFileData(
    io: std.Io,
    reader: anytype,
    file: std.Io.File,
    timeout_ms: u32,
) Error!u64 {
    var buffer: [8192]u8 = undefined;
    var total: u64 = 0;
    while (true) {
        const result = reader.read(
            &buffer,
            if (timeout_ms == 0) null else timeout_ms,
        ) catch |read_error| return mapSocketError(read_error);
        switch (result) {
            .data => |bytes| {
                if (bytes.len == 0) return error.Channel;
                file.writeStreamingAll(io, bytes) catch
                    return error.FileIo;
                total += bytes.len;
            },
            .ended => return total,
            .timeout => return error.Timeout,
        }
    }
}

/// 从 FTP 数据通道流式读取原始字节并计算 MD5。
pub fn receiveFileMd5(
    reader: anytype,
    timeout_ms: u32,
) Error!hash.Digest {
    var hasher = hash.Hasher.init(.md5);
    var buffer: [8192]u8 = undefined;
    while (true) {
        const result = reader.read(
            &buffer,
            if (timeout_ms == 0) null else timeout_ms,
        ) catch |read_error| return mapSocketError(read_error);
        switch (result) {
            .data => |bytes| {
                if (bytes.len == 0) return error.Channel;
                hasher.update(bytes);
            },
            .ended => return hasher.final(),
            .timeout => return error.Timeout,
        }
    }
}

/// 将本地文件原始字节顺序写入 FTP 数据通道。
pub fn sendFileData(
    io: std.Io,
    writer: anytype,
    file: std.Io.File,
) Error!u64 {
    var buffer: [8192]u8 = undefined;
    var offset: u64 = 0;
    var total: u64 = 0;
    while (true) {
        const count = file.readPositionalAll(
            io,
            &buffer,
            offset,
        ) catch return error.FileIo;
        if (count == 0) return total;
        writer.write(buffer[0..count]) catch |write_error|
            return mapSocketError(write_error);
        offset += count;
        total += count;
    }
}

/// 解析一条 Unix `ls -l` 风格的 FTP LIST 行。
pub fn parseDirectoryLine(
    allocator: std.mem.Allocator,
    line: []const u8,
) Error!?DirectoryEntry {
    var cursor: usize = 0;
    const mode = nextToken(line, &cursor) orelse return null;
    _ = nextToken(line, &cursor) orelse return null;

    var size_token: ?[]const u8 = null;
    while (nextToken(line, &cursor)) |token| {
        if (allDigits(token)) {
            size_token = token;
            break;
        }
    }
    const size_text = size_token orelse return null;
    const file_size = std.fmt.parseInt(
        u32,
        size_text,
        10,
    ) catch return null;

    _ = nextToken(line, &cursor) orelse return null;
    const day = nextToken(line, &cursor) orelse return null;
    if (!allDigits(day)) return null;
    _ = nextToken(line, &cursor) orelse return null;
    skipSpaces(line, &cursor);
    if (cursor >= line.len) return null;
    var raw_name = line[cursor..];
    while (raw_name.len != 0 and raw_name[raw_name.len - 1] == '\r') {
        raw_name = raw_name[0 .. raw_name.len - 1];
    }
    if (raw_name.len == 0 or
        std.mem.eql(u8, raw_name, ".") or
        std.mem.eql(u8, raw_name, ".."))
    {
        return null;
    }

    const kind: EntryKind = switch (mode[0]) {
        '-' => .file,
        'd' => .directory,
        'l' => .link,
        's' => .socket,
        'b' => .block_device,
        'c' => .char_device,
        'f' => .fifo,
        else => .other,
    };
    var name_text = raw_name;
    var target_text: ?[]const u8 = null;
    if (kind == .link) {
        if (std.mem.indexOf(u8, raw_name, " -> ")) |arrow| {
            name_text = raw_name[0..arrow];
            target_text = raw_name[arrow + 4 ..];
        }
    }
    if (name_text.len == 0 or
        std.mem.eql(u8, name_text, ".") or
        std.mem.eql(u8, name_text, ".."))
    {
        return null;
    }

    const name = allocator.dupe(u8, name_text) catch
        return error.OutOfMemory;
    errdefer allocator.free(name);
    const target: ?[]u8 = if (target_text) |value|
        allocator.dupe(u8, value) catch return error.OutOfMemory
    else
        null;
    return .{
        .name = name,
        .kind = kind,
        .file_size = file_size,
        .link_target = target,
    };
}

/// 解析 IPv4 `227` 被动模式应答，支持有无括号及逗号周围空白。
pub fn parsePassiveReply(message: []const u8) Error!DataEndpoint {
    for (message, 0..) |byte, index| {
        if (!std.ascii.isDigit(byte)) continue;
        if (index != 0 and std.ascii.isDigit(message[index - 1])) {
            continue;
        }
        if (tryParsePassiveAt(message, index)) |endpoint| return endpoint;
    }
    return error.Protocol;
}

/// 解析 `229` 扩展被动模式应答，返回数据端口。
pub fn parseExtendedPassiveReply(message: []const u8) Error!u16 {
    const open = std.mem.indexOfScalar(u8, message, '(') orelse
        return error.Protocol;
    const close = std.mem.indexOfScalarPos(
        u8,
        message,
        open + 1,
        ')',
    ) orelse return error.Protocol;
    const content = message[open + 1 .. close];
    if (content.len < 5) return error.Protocol;
    const delimiter = content[0];
    if (content[1] != delimiter or content[2] != delimiter or
        content[content.len - 1] != delimiter)
    {
        return error.Protocol;
    }
    const digits = content[3 .. content.len - 1];
    if (!allDigits(digits)) return error.Protocol;
    const port = std.fmt.parseInt(u16, digits, 10) catch
        return error.Protocol;
    if (port == 0) return error.Protocol;
    return port;
}

fn tryParsePassiveAt(
    message: []const u8,
    start: usize,
) ?DataEndpoint {
    var values: [6]u8 = undefined;
    var cursor = start;
    for (0..6) |index| {
        var value: u32 = 0;
        const number_start = cursor;
        while (cursor < message.len and
            std.ascii.isDigit(message[cursor]))
        {
            value = value * 10 +
                @as(u32, message[cursor] - '0');
            if (value > 255) return null;
            cursor += 1;
        }
        if (cursor == number_start) return null;
        values[index] = @intCast(value);
        if (index == 5) break;
        while (cursor < message.len and message[cursor] == ' ') {
            cursor += 1;
        }
        if (cursor >= message.len or message[cursor] != ',') return null;
        cursor += 1;
        while (cursor < message.len and message[cursor] == ' ') {
            cursor += 1;
        }
    }
    const port: u16 = (@as(u16, values[4]) << 8) | values[5];
    if (port == 0) return null;
    return .{
        .ip = .{ .v4 = Ipv4Address.fromBytes(.{
            values[0],
            values[1],
            values[2],
            values[3],
        }) },
        .port = port,
    };
}

fn nextToken(line: []const u8, cursor: *usize) ?[]const u8 {
    skipSpaces(line, cursor);
    const start = cursor.*;
    while (cursor.* < line.len and
        line[cursor.*] != ' ' and line[cursor.*] != '\t')
    {
        cursor.* += 1;
    }
    if (cursor.* == start) return null;
    return line[start..cursor.*];
}

fn skipSpaces(line: []const u8, cursor: *usize) void {
    while (cursor.* < line.len and
        (line[cursor.*] == ' ' or line[cursor.*] == '\t'))
    {
        cursor.* += 1;
    }
}

fn allDigits(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (!std.ascii.isDigit(byte)) return false;
    }
    return true;
}

fn parseThreeDigits(text: []const u8) u16 {
    return @as(u16, text[0] - '0') * 100 +
        @as(u16, text[1] - '0') * 10 +
        @as(u16, text[2] - '0');
}

fn digitsEqual(text: []const u8, code: u16) bool {
    if (!allDigits(text)) return false;
    return parseThreeDigits(text) == code;
}

fn containsLineBreak(text: []const u8) bool {
    return std.mem.indexOfAny(u8, text, "\r\n") != null;
}

fn isSafeChildName(name: []const u8) bool {
    if (name.len == 0 or
        std.mem.eql(u8, name, ".") or
        std.mem.eql(u8, name, ".."))
    {
        return false;
    }
    for (name) |byte| {
        if (byte == 0 or byte == '/' or byte == '\\') return false;
    }
    return true;
}

fn isProtectedRemoteRoot(path: []const u8) bool {
    if (path.len == 0 or std.mem.eql(u8, path, ".")) return true;
    for (path) |byte| {
        if (byte != '/') return false;
    }
    return true;
}

fn remoteDirectoryBasename(path: []const u8) ?[]const u8 {
    var end = path.len;
    while (end > 0) {
        while (end > 0 and path[end - 1] == '/') end -= 1;
        if (end == 0) return null;
        const slash = std.mem.lastIndexOfScalar(u8, path[0..end], '/');
        const start = if (slash) |index| index + 1 else 0;
        const component = path[start..end];
        if (std.mem.eql(u8, component, ".")) {
            end = if (slash) |index| index else 0;
            continue;
        }
        if (!isSafeChildName(component)) return null;
        return component;
    }
    return null;
}

const LocalUploadEntry = struct {
    name: []u8,
    kind: std.Io.File.Kind,
};

fn localUploadEntryLessThan(
    context: void,
    left: LocalUploadEntry,
    right: LocalUploadEntry,
) bool {
    _ = context;
    return std.mem.order(u8, left.name, right.name) == .lt;
}

fn logIgnore(trace: ?*std.Io.Writer, value: anyerror) void {
    if (trace) |writer| {
        writer.print(
            "Ignore error: {s}\n",
            .{@errorName(value)},
        ) catch {};
    }
}

fn printTrace(
    trace: ?*std.Io.Writer,
    comptime format: []const u8,
    args: anytype,
) Error!void {
    if (trace) |writer| {
        writer.print(format, args) catch return error.Channel;
    }
}

fn mapSocketError(value: anyerror) Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    if (value == error.NotImplemented) return error.NotImplemented;
    return error.Channel;
}

test "ftp_login_anonymous_default" {
    const config = Config{
        .destination_ip = try IpAddress.parse("192.0.2.1"),
    };
    try std.testing.expectEqual(default_port, config.destination_port);
    try std.testing.expectEqualStrings("anonymous", config.user);
    try std.testing.expectEqualStrings("user@", config.password);
}

test "ftp_passive_off_by_default" {
    const config = Config{
        .destination_ip = try IpAddress.parse("192.0.2.1"),
    };
    try std.testing.expect(!config.passive);
    try std.testing.expectEqual(@as(u32, 60_000), config.timeout_ms);
}

test "ftp_multiline_reply_and_commands" {
    const allocator = std.testing.allocator;
    const events = [_]sock.FakeTcpEvent{.{ .data = "220-Welcome\r\n220 Ready\r\n" ++
        "331 Password required\r\n230 Logged in\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    const config = Config{
        .destination_ip = try IpAddress.parse("192.0.2.10"),
        .user = "alice",
        .password = "secret",
        .passive = true,
    };
    var session = Session(*sock.FakeTcpClient).init(
        allocator,
        std.testing.io,
        &fake,
        config,
    );
    defer session.deinit();

    try session.begin();
    try session.login();
    const endpoint = try session.enterPassive();
    try std.testing.expect(endpoint.ip.eql(
        try IpAddress.parse("192.0.2.10"),
    ));
    try std.testing.expectEqual(@as(u16, 50_000), endpoint.port);
    try session.startList("/pub");
    try session.finishData();
    session.quit();

    try std.testing.expectEqual(@as(usize, 5), fake.sent.items.len);
    try std.testing.expectEqualStrings("USER alice\r\n", fake.sent.items[0]);
    try std.testing.expectEqualStrings("PASS secret\r\n", fake.sent.items[1]);
    try std.testing.expectEqualStrings("PASV\r\n", fake.sent.items[2]);
    try std.testing.expectEqualStrings("LIST /pub\r\n", fake.sent.items[3]);
    try std.testing.expectEqualStrings("QUIT\r\n", fake.sent.items[4]);
}

test "ftp_get_writes_local_file" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "download.bin" },
    );
    defer allocator.free(local_path);

    const control_events = [_]sock.FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening binary data\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    const data_events = [_]sock.FakeTcpEvent{.{ .data = "ab\x00cd" }};
    var control = sock.FakeTcpClient.init(allocator, &control_events);
    defer control.deinit();
    var data = sock.FakeTcpClient.init(allocator, &data_events);
    defer data.deinit();
    var session = Session(*sock.FakeTcpClient).init(
        allocator,
        std.testing.io,
        &control,
        .{
            .destination_ip = try IpAddress.parse("192.0.2.10"),
            .passive = true,
        },
    );
    defer session.deinit();

    try session.begin();
    try session.login();
    try session.binary();
    const endpoint = try session.enterPassive();
    try std.testing.expectEqual(@as(u16, 50_000), endpoint.port);
    var file = try std.Io.Dir.cwd().createFile(
        std.testing.io,
        local_path,
        .{ .truncate = true },
    );
    var file_open = true;
    defer if (file_open) file.close(std.testing.io);
    try session.startRetr("/pub/download.bin");
    const written = try receiveFileData(
        std.testing.io,
        &data,
        file,
        60_000,
    );
    file.close(std.testing.io);
    file_open = false;
    try session.finishData();
    session.quit();
    try std.testing.expectEqual(@as(u64, 5), written);

    const contents = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        local_path,
        allocator,
        .limited(16),
    );
    defer allocator.free(contents);
    try std.testing.expectEqualStrings("ab\x00cd", contents);
    try std.testing.expectEqualStrings("TYPE I\r\n", control.sent.items[2]);
    try std.testing.expectEqualStrings(
        "RETR /pub/download.bin\r\n",
        control.sent.items[4],
    );
}

test "ftp_get_md5_passive" {
    const allocator = std.testing.allocator;
    const control_events = [_]sock.FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening binary data\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    const data_events = [_]sock.FakeTcpEvent{.{ .data = "abc" }};
    var control = sock.FakeTcpClient.init(allocator, &control_events);
    defer control.deinit();
    var data = sock.FakeTcpClient.init(allocator, &data_events);
    defer data.deinit();
    const data_clients = [_]*sock.FakeTcpClient{&data};
    var backend = TestPassiveBackend{ .clients = &data_clients };
    var session = Session(*sock.FakeTcpClient).init(
        allocator,
        std.testing.io,
        &control,
        .{
            .destination_ip = try IpAddress.parse("192.0.2.10"),
            .passive = true,
        },
    );
    defer session.deinit();

    try session.begin();
    try session.login();
    try session.binary();
    const digest = try session.getFileMd5(
        &backend,
        null,
        "/pub/abc.txt",
    );
    session.quit();

    const expected = [_]u8{
        0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
        0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72,
    };
    try std.testing.expectEqualSlices(u8, &expected, digest.slice());
    try std.testing.expectEqual(@as(usize, 1), backend.index);
    try std.testing.expectEqual(@as(usize, 6), control.sent.items.len);
    try std.testing.expectEqualStrings("TYPE I\r\n", control.sent.items[2]);
    try std.testing.expectEqualStrings("PASV\r\n", control.sent.items[3]);
    try std.testing.expectEqualStrings(
        "RETR /pub/abc.txt\r\n",
        control.sent.items[4],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", control.sent.items[5]);
}

test "ftp_size_reply_u32" {
    const allocator = std.testing.allocator;
    const events = [_]sock.FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "213 4321\r\n" ++
        "221 Goodbye\r\n" }};
    var control = sock.FakeTcpClient.init(allocator, &events);
    defer control.deinit();
    var session = Session(*sock.FakeTcpClient).init(
        allocator,
        std.testing.io,
        &control,
        .{ .destination_ip = try IpAddress.parse("192.0.2.10") },
    );
    defer session.deinit();
    try session.begin();
    try session.login();
    try session.binary();
    try std.testing.expectEqual(@as(u32, 4321), try session.fileSize("/pub/file"));
    session.quit();
    try std.testing.expectEqualStrings(
        "SIZE /pub/file\r\n",
        control.sent.items[3],
    );
}

test "ftp_retr_not_found" {
    const allocator = std.testing.allocator;
    const events = [_]sock.FakeTcpEvent{.{ .data = "550 No such file or directory\r\n" }};
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var session = Session(*sock.FakeTcpClient).init(
        allocator,
        std.testing.io,
        &fake,
        .{ .destination_ip = try IpAddress.parse("192.0.2.10") },
    );
    defer session.deinit();

    try std.testing.expectError(
        error.NotFound,
        session.startRetr("/missing"),
    );
    try std.testing.expectEqualStrings(
        "RETR /missing\r\n",
        fake.sent.items[0],
    );
}

test "ftp_put_uploads_local_file" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_path = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "upload.bin" },
    );
    defer allocator.free(local_path);
    const payload = "upload\x00payload";
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = local_path,
        .data = payload,
    });

    const control_events = [_]sock.FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening binary data\r\n" ++
        "226 Transfer complete\r\n" ++
        "221 Goodbye\r\n" }};
    var control = sock.FakeTcpClient.init(allocator, &control_events);
    defer control.deinit();
    var data = sock.FakeTcpClient.init(allocator, &.{});
    defer data.deinit();
    var session = Session(*sock.FakeTcpClient).init(
        allocator,
        std.testing.io,
        &control,
        .{
            .destination_ip = try IpAddress.parse("192.0.2.10"),
            .passive = true,
        },
    );
    defer session.deinit();

    try session.begin();
    try session.login();
    try session.binary();
    _ = try session.enterPassive();
    var file = try std.Io.Dir.cwd().openFile(
        std.testing.io,
        local_path,
        .{},
    );
    defer file.close(std.testing.io);
    try session.startStor("/pub/upload.bin");
    const sent = try sendFileData(std.testing.io, &data, file);
    try session.finishData();
    session.quit();

    try std.testing.expectEqual(@as(u64, payload.len), sent);
    try std.testing.expectEqual(@as(usize, 1), data.sent.items.len);
    try std.testing.expectEqualStrings(payload, data.sent.items[0]);
    try std.testing.expectEqualStrings(
        "STOR /pub/upload.bin\r\n",
        control.sent.items[4],
    );
}

test "ftp_delete_file_command" {
    const allocator = std.testing.allocator;
    const events = [_]sock.FakeTcpEvent{.{ .data = "250 File deleted\r\n" }};
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    var session = Session(*sock.FakeTcpClient).init(
        allocator,
        std.testing.io,
        &fake,
        .{ .destination_ip = try IpAddress.parse("192.0.2.10") },
    );
    defer session.deinit();

    try session.deleteFile("/pub/old.txt");
    try std.testing.expectEqualStrings(
        "DELE /pub/old.txt\r\n",
        fake.sent.items[0],
    );
}

const TestActiveListener = struct {
    fn localPort(self: *const TestActiveListener) u16 {
        _ = self;
        return 0;
    }

    fn accept(
        self: *TestActiveListener,
    ) Error!*sock.FakeTcpClient {
        _ = self;
        return error.NotImplemented;
    }

    fn close(self: *TestActiveListener) void {
        _ = self;
    }
};

const TestPassiveBackend = struct {
    clients: []const *sock.FakeTcpClient,
    index: usize = 0,

    fn connectPassive(
        self: *TestPassiveBackend,
        endpoint: DataEndpoint,
    ) Error!*sock.FakeTcpClient {
        _ = endpoint;
        if (self.index >= self.clients.len) return error.Channel;
        const client = self.clients[self.index];
        self.index += 1;
        return client;
    }

    fn openActive(
        self: *TestPassiveBackend,
        local_ip: IpAddress,
    ) Error!TestActiveListener {
        _ = self;
        _ = local_ip;
        return error.NotImplemented;
    }
};

test "ftp_recursive_get_fake_tree" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_root = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "mirror" },
    );
    defer allocator.free(local_root);
    try std.Io.Dir.cwd().createDir(io, local_root, .default_dir);

    const control_events = [_]sock.FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "250 CWD /pub ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 CWD sub ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 CWD .. ok\r\n" ++
        "250 CWD empty ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 CWD .. ok\r\n" ++
        "221 Goodbye\r\n" }};
    const root_listing =
        "-rw-r--r-- 1 user group 5 Jan 02 12:00 root.txt\r\n" ++
        "drwxr-xr-x 2 user group 4096 Jan 02 12:00 sub\r\n" ++
        "drwxr-xr-x 2 user group 4096 Jan 02 12:00 empty\r\n";
    const sub_listing =
        "-rw-r--r-- 1 user group 6 Jan 02 12:00 nested.bin\r\n";
    const data1_events = [_]sock.FakeTcpEvent{.{ .data = root_listing }};
    const data2_events = [_]sock.FakeTcpEvent{.{ .data = "root!" }};
    const data3_events = [_]sock.FakeTcpEvent{.{ .data = sub_listing }};
    const data4_events = [_]sock.FakeTcpEvent{.{ .data = "nested" }};
    var data1 = sock.FakeTcpClient.init(allocator, &data1_events);
    defer data1.deinit();
    var data2 = sock.FakeTcpClient.init(allocator, &data2_events);
    defer data2.deinit();
    var data3 = sock.FakeTcpClient.init(allocator, &data3_events);
    defer data3.deinit();
    var data4 = sock.FakeTcpClient.init(allocator, &data4_events);
    defer data4.deinit();
    var data5 = sock.FakeTcpClient.init(allocator, &.{});
    defer data5.deinit();
    const data_clients = [_]*sock.FakeTcpClient{
        &data1,
        &data2,
        &data3,
        &data4,
        &data5,
    };
    var backend = TestPassiveBackend{
        .clients = data_clients[0..],
    };

    var control = sock.FakeTcpClient.init(allocator, &control_events);
    defer control.deinit();
    var session = Session(*sock.FakeTcpClient).init(
        allocator,
        io,
        &control,
        .{
            .destination_ip = try IpAddress.parse("192.0.2.10"),
            .passive = true,
        },
    );
    defer session.deinit();

    try session.begin();
    try session.login();
    try session.binary();
    try session.getDirectoryRecursive(
        allocator,
        &backend,
        null,
        "/pub",
        local_root,
        null,
    );
    session.quit();

    try std.testing.expectEqual(@as(usize, 5), backend.index);
    try std.testing.expectEqual(@as(usize, 19), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "CWD /pub\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings(
        "LIST .\r\n",
        control.sent.items[5],
    );
    try std.testing.expectEqualStrings(
        "RETR root.txt\r\n",
        control.sent.items[7],
    );
    try std.testing.expectEqualStrings(
        "CWD sub\r\n",
        control.sent.items[8],
    );
    try std.testing.expectEqualStrings(
        "RETR nested.bin\r\n",
        control.sent.items[12],
    );
    try std.testing.expectEqualStrings(
        "CWD empty\r\n",
        control.sent.items[14],
    );

    const root_path = try std.fs.path.join(
        allocator,
        &.{ local_root, "root.txt" },
    );
    defer allocator.free(root_path);
    const root_contents = try std.Io.Dir.cwd().readFileAlloc(
        io,
        root_path,
        allocator,
        .limited(16),
    );
    defer allocator.free(root_contents);
    try std.testing.expectEqualStrings("root!", root_contents);

    const nested_path = try std.fs.path.join(
        allocator,
        &.{ local_root, "sub", "nested.bin" },
    );
    defer allocator.free(nested_path);
    const nested_contents = try std.Io.Dir.cwd().readFileAlloc(
        io,
        nested_path,
        allocator,
        .limited(16),
    );
    defer allocator.free(nested_contents);
    try std.testing.expectEqualStrings("nested", nested_contents);

    const empty_path = try std.fs.path.join(
        allocator,
        &.{ local_root, "empty" },
    );
    defer allocator.free(empty_path);
    const empty_stat = try std.Io.Dir.cwd().statFile(
        io,
        empty_path,
        .{},
    );
    try std.testing.expectEqual(std.Io.File.Kind.directory, empty_stat.kind);
}

test "ftp_recursive_put_fake_tree" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_root = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "source" },
    );
    defer allocator.free(local_root);
    try std.Io.Dir.cwd().createDir(io, local_root, .default_dir);
    const sub_dir = try std.fs.path.join(
        allocator,
        &.{ local_root, "sub" },
    );
    defer allocator.free(sub_dir);
    const empty_dir = try std.fs.path.join(
        allocator,
        &.{ local_root, "empty" },
    );
    defer allocator.free(empty_dir);
    try std.Io.Dir.cwd().createDir(io, sub_dir, .default_dir);
    try std.Io.Dir.cwd().createDir(io, empty_dir, .default_dir);
    const root_file = try std.fs.path.join(
        allocator,
        &.{ local_root, "root.txt" },
    );
    defer allocator.free(root_file);
    const nested_file = try std.fs.path.join(
        allocator,
        &.{ sub_dir, "nested.bin" },
    );
    defer allocator.free(nested_file);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = root_file,
        .data = "alpha",
    });
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = nested_file,
        .data = "beta",
    });

    const control_events = [_]sock.FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "200 Type set to I\r\n" ++
        "250 MKD /remote ok\r\n" ++
        "250 CWD /remote ok\r\n" ++
        "250 MKD empty ok\r\n" ++
        "250 CWD empty ok\r\n" ++
        "250 CWD .. ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 MKD sub ok\r\n" ++
        "250 CWD sub ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 CWD .. ok\r\n" ++
        "221 Goodbye\r\n" }};
    var data1 = sock.FakeTcpClient.init(allocator, &.{});
    defer data1.deinit();
    var data2 = sock.FakeTcpClient.init(allocator, &.{});
    defer data2.deinit();
    const data_clients = [_]*sock.FakeTcpClient{ &data1, &data2 };
    var backend = TestPassiveBackend{ .clients = &data_clients };
    var control = sock.FakeTcpClient.init(allocator, &control_events);
    defer control.deinit();
    var session = Session(*sock.FakeTcpClient).init(
        allocator,
        io,
        &control,
        .{
            .destination_ip = try IpAddress.parse("192.0.2.10"),
            .passive = true,
        },
    );
    defer session.deinit();

    try session.begin();
    try session.login();
    try session.binary();
    try session.putDirectoryRecursive(
        allocator,
        &backend,
        null,
        local_root,
        "/remote",
        null,
    );
    session.quit();

    try std.testing.expectEqual(@as(usize, 2), backend.index);
    try std.testing.expectEqual(@as(usize, 16), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "MKD /remote\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings(
        "CWD /remote\r\n",
        control.sent.items[4],
    );
    try std.testing.expectEqualStrings(
        "STOR root.txt\r\n",
        control.sent.items[9],
    );
    try std.testing.expectEqualStrings(
        "STOR nested.bin\r\n",
        control.sent.items[13],
    );
    try std.testing.expectEqual(@as(usize, 1), data1.sent.items.len);
    try std.testing.expectEqualStrings("alpha", data1.sent.items[0]);
    try std.testing.expectEqual(@as(usize, 1), data2.sent.items.len);
    try std.testing.expectEqualStrings("beta", data2.sent.items[0]);
}

test "ftp_recursive_delete_fake_tree" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const control_events = [_]sock.FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "250 CWD /tmp/stale ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 DELE old.txt ok\r\n" ++
        "250 CWD sub ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 DELE nested.bin ok\r\n" ++
        "250 CWD .. ok\r\n" ++
        "250 RMD sub ok\r\n" ++
        "250 CWD empty ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 CWD .. ok\r\n" ++
        "250 RMD empty ok\r\n" ++
        "250 DELE linkname ok\r\n" ++
        "250 CWD .. ok\r\n" ++
        "250 RMD stale ok\r\n" ++
        "221 Goodbye\r\n" }};
    const root_listing =
        "-rw-r--r-- 1 user group 5 Jan 02 12:00 old.txt\r\n" ++
        "drwxr-xr-x 2 user group 4096 Jan 02 12:00 sub\r\n" ++
        "drwxr-xr-x 2 user group 4096 Jan 02 12:00 empty\r\n" ++
        "lrwxrwxrwx 1 user group 6 Jan 02 12:00 linkname -> target\r\n";
    const sub_listing =
        "-rw-r--r-- 1 user group 6 Jan 02 12:00 nested.bin\r\n";
    const data1_events = [_]sock.FakeTcpEvent{.{ .data = root_listing }};
    const data2_events = [_]sock.FakeTcpEvent{.{ .data = sub_listing }};
    var data1 = sock.FakeTcpClient.init(allocator, &data1_events);
    defer data1.deinit();
    var data2 = sock.FakeTcpClient.init(allocator, &data2_events);
    defer data2.deinit();
    var data3 = sock.FakeTcpClient.init(allocator, &.{});
    defer data3.deinit();
    const data_clients = [_]*sock.FakeTcpClient{ &data1, &data2, &data3 };
    var backend = TestPassiveBackend{ .clients = &data_clients };

    var control = sock.FakeTcpClient.init(allocator, &control_events);
    defer control.deinit();
    var session = Session(*sock.FakeTcpClient).init(
        allocator,
        io,
        &control,
        .{
            .destination_ip = try IpAddress.parse("192.0.2.10"),
            .passive = true,
        },
    );
    defer session.deinit();

    try session.begin();
    try session.login();
    try session.deleteDirectoryRecursive(
        allocator,
        &backend,
        null,
        "/tmp/stale",
        null,
    );
    session.quit();

    try std.testing.expectEqual(@as(usize, 3), backend.index);
    try std.testing.expectEqual(@as(usize, 21), control.sent.items.len);
    const expected_commands = [_][]const u8{
        "USER anonymous\r\n",
        "PASS user@\r\n",
        "CWD /tmp/stale\r\n",
        "PASV\r\n",
        "LIST .\r\n",
        "DELE old.txt\r\n",
        "CWD sub\r\n",
        "PASV\r\n",
        "LIST .\r\n",
        "DELE nested.bin\r\n",
        "CWD ..\r\n",
        "RMD sub\r\n",
        "CWD empty\r\n",
        "PASV\r\n",
        "LIST .\r\n",
        "CWD ..\r\n",
        "RMD empty\r\n",
        "DELE linkname\r\n",
        "CWD ..\r\n",
        "RMD stale\r\n",
        "QUIT\r\n",
    };
    for (expected_commands, 0..) |expected, index| {
        try std.testing.expectEqualStrings(
            expected,
            control.sent.items[index],
        );
    }
}

test "ftp_recursive_delete_top_level_failure_is_nonfatal" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const control_events = [_]sock.FakeTcpEvent{.{ .data = "220 Ready\r\n" ++
        "331 Password required\r\n" ++
        "230 Logged in\r\n" ++
        "250 CWD /tmp/stale ok\r\n" ++
        "227 Entering Passive Mode (192,0,2,10,195,80).\r\n" ++
        "150 Opening data\r\n" ++
        "226 Transfer complete\r\n" ++
        "250 CWD .. ok\r\n" ++
        "550 RMD failed\r\n" ++
        "221 Goodbye\r\n" }};
    var data = sock.FakeTcpClient.init(allocator, &.{});
    defer data.deinit();
    const data_clients = [_]*sock.FakeTcpClient{&data};
    var backend = TestPassiveBackend{ .clients = &data_clients };

    var control = sock.FakeTcpClient.init(allocator, &control_events);
    defer control.deinit();
    var session = Session(*sock.FakeTcpClient).init(
        allocator,
        io,
        &control,
        .{
            .destination_ip = try IpAddress.parse("192.0.2.10"),
            .passive = true,
        },
    );
    defer session.deinit();

    try session.begin();
    try session.login();
    try session.deleteDirectoryRecursive(
        allocator,
        &backend,
        null,
        "/tmp/stale",
        null,
    );
    session.quit();

    try std.testing.expectEqual(@as(usize, 8), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "RMD stale\r\n",
        control.sent.items[6],
    );
    try std.testing.expectEqualStrings("QUIT\r\n", control.sent.items[7]);
}

test "ftp_active_ipv4_and_ipv6_commands" {
    const allocator = std.testing.allocator;
    const v4_events = [_]sock.FakeTcpEvent{.{ .data = "200 PORT ok\r\n" }};
    var v4_fake = sock.FakeTcpClient.init(allocator, &v4_events);
    defer v4_fake.deinit();
    var v4_session = Session(*sock.FakeTcpClient).init(
        allocator,
        std.testing.io,
        &v4_fake,
        .{ .destination_ip = try IpAddress.parse("192.0.2.10") },
    );
    defer v4_session.deinit();
    try v4_session.enterActive(
        try IpAddress.parse("192.0.2.20"),
        50_000,
    );
    try std.testing.expectEqualStrings(
        "PORT 192,0,2,20,195,80\r\n",
        v4_fake.sent.items[0],
    );

    const v6_events = [_]sock.FakeTcpEvent{.{ .data = "200 EPRT ok\r\n" }};
    var v6_fake = sock.FakeTcpClient.init(allocator, &v6_events);
    defer v6_fake.deinit();
    var v6_session = Session(*sock.FakeTcpClient).init(
        allocator,
        std.testing.io,
        &v6_fake,
        .{ .destination_ip = try IpAddress.parse("2001:db8::1") },
    );
    defer v6_session.deinit();
    try v6_session.enterActive(
        try IpAddress.parse("2001:db8::2"),
        50_000,
    );
    try std.testing.expectEqualStrings(
        "EPRT |2|2001:db8::2|50000|\r\n",
        v6_fake.sent.items[0],
    );
}

test "ftp_passive_reply_parsing" {
    const endpoint = try parsePassiveReply(
        "Entering Passive Mode (192,0,2,10,195,80).",
    );
    try std.testing.expect(endpoint.ip.eql(
        try IpAddress.parse("192.0.2.10"),
    ));
    try std.testing.expectEqual(@as(u16, 50_000), endpoint.port);

    const no_parens = try parsePassiveReply(
        "Entering Passive Mode at 10, 1, 2, 3, 4, 5.",
    );
    try std.testing.expect(no_parens.ip.eql(
        try IpAddress.parse("10.1.2.3"),
    ));
    try std.testing.expectEqual(@as(u16, 1029), no_parens.port);
    try std.testing.expectError(
        error.Protocol,
        parsePassiveReply("Entering Passive Mode (999,0,0,1,1,1)."),
    );
    try std.testing.expectEqual(
        @as(u16, 6446),
        try parseExtendedPassiveReply(
            "Entering Extended Passive Mode (|||6446|).",
        ),
    );
}

test "ftp_list_parser_types_and_links" {
    const allocator = std.testing.allocator;
    const file = (try parseDirectoryLine(
        allocator,
        "-rw-r--r-- 1 alice staff 42 Jan 02 2026 report final.txt",
    )).?;
    defer allocator.free(file.name);
    try std.testing.expectEqual(EntryKind.file, file.kind);
    try std.testing.expectEqual(@as(u32, 42), file.file_size);
    try std.testing.expectEqualStrings("report final.txt", file.name);

    const dir = (try parseDirectoryLine(
        allocator,
        "drwxr-xr-x 2 alice 4096 Jan 02 12:00 docs",
    )).?;
    defer allocator.free(dir.name);
    try std.testing.expectEqual(EntryKind.directory, dir.kind);
    try std.testing.expectEqual(@as(u32, 4096), dir.file_size);

    const link = (try parseDirectoryLine(
        allocator,
        "lrwxrwxrwx 1 alice staff 7 Jan 02 12:00 shortcut -> docs",
    )).?;
    defer {
        allocator.free(link.name);
        allocator.free(link.link_target.?);
    }
    try std.testing.expectEqual(EntryKind.link, link.kind);
    try std.testing.expectEqualStrings("shortcut", link.name);
    try std.testing.expectEqualStrings("docs", link.link_target.?);

    try std.testing.expect((try parseDirectoryLine(
        allocator,
        "total 12",
    )) == null);
    try std.testing.expect((try parseDirectoryLine(
        allocator,
        "drwxr-xr-x 2 alice staff 4096 Jan 02 12:00 .",
    )) == null);
}
