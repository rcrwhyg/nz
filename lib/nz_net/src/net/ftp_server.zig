//! FTP 服务端会话与多客户接受循环。
//!
//! 对照 `spec/netwib/proto-ftp.md`、`modules/ftp/ftpserver.c` 与
//! `modules/ftp/ftpser.c`：支持 USER/PASS 认证、根目录约束、主动/被动
//! 数据通道及 RFC 959 常用文件与目录命令。数据通道通过 comptime
//! 后端注入，真实路径使用 `sock`，测试使用假 TCP 通道。

const std = @import("std");
const builtin = @import("builtin");
const dat_time = @import("../dat/time.zig");
const ip = @import("ip.zig");
const ip_set = @import("ip_set.zig");
const sock = @import("sock.zig");

const IpAddress = ip.IpAddress;
const IpAddressSet = ip_set.IpAddressSet;

/// FTP 服务端缺省超时（毫秒）。
pub const default_timeout_ms: u32 = 180_000;

/// FTP 服务端会话失败集合。
pub const Error = error{
    /// 内存不足。
    OutOfMemory,
    /// 控制通道或监听失败。
    Channel,
};

/// FTP 服务端配置。
pub const Config = struct {
    /// 对外文件的本地根目录，缺省 `.`。
    rootdir: []const u8 = ".",
    /// 可选必需用户名；空表示允许任意用户。
    login: []const u8 = "",
    /// 可选必需密码；空表示允许任意密码。
    password: []const u8 = "",
    /// 控制与数据等待超时毫秒数。
    timeout_ms: u32 = default_timeout_ms,
    /// 可选允许客户端集合；null 表示全部允许。
    allowed_clients: ?*const IpAddressSet = null,
    /// 是否允许 STOR/DELE/MKD/RMD/RNTO 等写操作。
    allow_put: bool = true,
    /// 可选拒绝客户端停靠跟踪。
    trace: ?*std.Io.Writer = null,
};

/// 真实 TCP 数据通道后端。
pub const RealBackend = struct {
    /// 供服务端会话使用、带关闭/写入/读取接口的数据连接类型。
    pub const DataConnection = sock.TcpClient;

    io: std.Io,
    listener: sock.TcpServer = undefined,
    has_listener: bool = false,
    accepted: sock.TcpClient = undefined,
    has_accepted: bool = false,
    active: sock.TcpClient = undefined,
    has_active: bool = false,

    /// 绑定实际 I/O 实现。
    pub fn init(io: std.Io) RealBackend {
        return .{ .io = io };
    }

    /// 建立被动数据监听并返回端口。
    pub fn openPassive(
        self: *RealBackend,
        local_ip: ?IpAddress,
    ) Error!u16 {
        self.closeData();
        const family: sock.AddressFamily = if (local_ip) |address|
            addressFamily(address)
        else
            .ip4;
        self.listener = sock.openTcpServer(self.io, .{
            .socket_type = .tcp_mulser,
            .init_mode = .real_easy,
            .local_ip = local_ip,
            .local_port = 0,
            .address_family = family,
        }) catch |open_error| return mapTransportError(open_error);
        self.has_listener = true;
        return self.listener.localPort();
    }

    /// 接受一个被动数据连接。
    pub fn acceptPassive(self: *RealBackend) Error!*sock.TcpClient {
        if (!self.has_listener) return error.Channel;
        self.accepted = self.listener.accept() catch |accept_error|
            return mapTransportError(accept_error);
        self.has_accepted = true;
        return &self.accepted;
    }

    /// 主动连接客户端告知的数据端点。
    pub fn openActive(
        self: *RealBackend,
        remote_ip: IpAddress,
        remote_port: u16,
    ) Error!void {
        self.closeData();
        self.active = sock.openTcpClient(self.io, .{
            .socket_type = .tcp_client,
            .init_mode = .real_easy,
            .remote_ip = remote_ip,
            .remote_port = remote_port,
            .address_family = addressFamily(remote_ip),
        }) catch |open_error| return mapTransportError(open_error);
        self.has_active = true;
    }

    /// 返回已打开的主动数据连接。
    pub fn activeData(self: *RealBackend) Error!*sock.TcpClient {
        if (!self.has_active) return error.Channel;
        return &self.active;
    }

    /// 关闭当前监听/主动/已接受的数据通道；重复调用安全。
    pub fn closeData(self: *RealBackend) void {
        if (self.has_accepted) {
            self.accepted.close();
            self.has_accepted = false;
        }
        if (self.has_listener) {
            self.listener.close();
            self.has_listener = false;
        }
        if (self.has_active) {
            self.active.close();
            self.has_active = false;
        }
    }
};

/// FTP 服务端实例。
pub const Server = struct {
    allocator: std.mem.Allocator,
    config: Config,

    /// 构造服务端。
    pub fn init(allocator: std.mem.Allocator, config: Config) Server {
        return .{
            .allocator = allocator,
            .config = config,
        };
    }

    /// 真实/假 TCP 多客户接受循环。
    pub fn serve(
        self: *Server,
        io: std.Io,
        listener: anytype,
        backend: anytype,
    ) Error!void {
        while (true) {
            var control = listener.accept() catch |accept_error| switch (accept_error) {
                error.DataEnded => break,
                error.NotAvailable => continue,
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Channel,
            };
            self.serveConnection(io, &control, backend) catch |session_error|
                switch (session_error) {
                    error.OutOfMemory => {
                        control.close();
                        return error.OutOfMemory;
                    },
                    error.Channel => {},
                };
            control.close();
        }
    }

    /// 在一条已接受控制连接上提供 FTP 服务。
    pub fn serveConnection(
        self: *Server,
        io: std.Io,
        control: anytype,
        backend: anytype,
    ) Error!void {
        const Control = @TypeOf(control);
        const BackendPtr = @TypeOf(backend);
        var session = Session(Control, BackendPtr).init(
            self.allocator,
            io,
            self.config,
            control,
            backend,
        );
        defer session.deinit();
        try session.run();
    }
};

const Command = enum {
    user,
    pass,
    cwd,
    cdup,
    quit,
    syst,
    port,
    pasv,
    type,
    stru,
    mode,
    retr,
    stor,
    rnfr,
    rnto,
    dele,
    rmd,
    mkd,
    pwd,
    list,
    nlst,
    noop,
    size,
    eprt,
    epsv,
    stou,
    appe,
    unknown,
};

const ParsedLine = struct {
    command: Command,
    parameter: []const u8,
};

const DataMode = enum {
    none,
    passive,
    active,
};

const Failure = error{
    OutOfMemory,
    BadPath,
    AccessDenied,
};

const CopyError = error{
    OutOfMemory,
    Failed,
};

const AcquireError = error{
    OutOfMemory,
    Unavailable,
    Forbidden,
};

const ResolvedPath = struct {
    virtual: []u8,
    real: []u8,
};

fn Session(comptime Control: type, comptime BackendPtr: type) type {
    const Backend = std.meta.Child(BackendPtr);
    const DataConnection = Backend.DataConnection;

    return struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
        control: Control,
        backend: BackendPtr,
        arena: std.heap.ArenaAllocator,
        cwd: std.ArrayList(u8) = .empty,
        rnfr: std.ArrayList(u8) = .empty,
        user_ok: bool,
        password_ok: bool,
        auth_count: u32 = 0,
        ascii: bool = true,
        data_mode: DataMode = .none,

        fn init(
            allocator: std.mem.Allocator,
            io: std.Io,
            config: Config,
            control: Control,
            backend: BackendPtr,
        ) @This() {
            return .{
                .allocator = allocator,
                .io = io,
                .config = config,
                .control = control,
                .backend = backend,
                .arena = std.heap.ArenaAllocator.init(allocator),
                .user_ok = config.login.len == 0,
                .password_ok = config.password.len == 0,
            };
        }

        fn deinit(self: *@This()) void {
            self.backend.closeData();
            self.cwd.deinit(self.allocator);
            self.rnfr.deinit(self.allocator);
            self.arena.deinit();
        }

        fn run(self: *@This()) Error!void {
            self.cwd.append(self.allocator, '/') catch
                return error.OutOfMemory;
            defer self.backend.closeData();

            if (!self.clientAllowed()) {
                try self.sendReply(421, "Your IP address is forbidden");
                self.traceDeniedClient();
                return;
            }
            try self.sendReply(220, "Welcome");

            var line_reader = sock.TcpLineReader(Control).init(
                self.allocator,
                self.control,
            );
            defer line_reader.deinit();

            while (true) {
                const result = line_reader.readLine(
                    self.io,
                    if (self.config.timeout_ms == 0)
                        null
                    else
                        self.config.timeout_ms,
                ) catch |read_error| switch (read_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.Channel,
                };
                const line = switch (result) {
                    .ended, .timeout => break,
                    .line => |value| value,
                };
                _ = self.arena.reset(.retain_capacity);
                if (!try self.handleLine(line)) break;
            }
        }

        fn clientAllowed(self: *@This()) bool {
            const allowed = self.config.allowed_clients orelse return true;
            const remote_ip = self.control.remoteIp() orelse return false;
            return allowed.contains(remote_ip);
        }

        fn traceDeniedClient(self: *@This()) void {
            const writer = self.config.trace orelse return;
            const remote_ip = self.control.remoteIp() orelse return;
            var text: std.ArrayList(u8) = .empty;
            defer text.deinit(self.allocator);
            remote_ip.writeText(self.allocator, &text) catch return;
            writer.print(
                "IP address {s} is not allowed\n",
                .{text.items},
            ) catch {};
            writer.flush() catch {};
        }

        fn handleLine(self: *@This(), line: []const u8) Error!bool {
            const parsed = parseLine(line) orelse {
                try self.sendReply(500, "Syntax error.");
                return true;
            };

            if ((!self.user_ok or !self.password_ok) and
                parsed.command != .user and
                parsed.command != .pass and
                parsed.command != .quit)
            {
                try self.sendReply(530, "Not logged in.");
                return true;
            }

            if (!self.config.allow_put) {
                switch (parsed.command) {
                    .stor, .stou, .appe, .rnto => {
                        try self.sendReply(532, "Not allowed to write.");
                        return true;
                    },
                    .dele, .rnfr => {
                        try self.sendReply(450, "Not allowed to write.");
                        return true;
                    },
                    .rmd, .mkd => {
                        try self.sendReply(550, "Not allowed to write.");
                        return true;
                    },
                    else => {},
                }
            }

            if (parsed.command == .user or parsed.command == .pass) {
                self.auth_count += 1;
                if (self.auth_count > 2) {
                    try self.sendReply(
                        421,
                        "Too many authentications tried.",
                    );
                    return false;
                }
            }

            switch (parsed.command) {
                .quit, .port, .pasv, .eprt, .epsv => self.finishData(),
                else => {},
            }

            switch (parsed.command) {
                .retr, .stor, .list, .nlst => {
                    if (self.data_mode == .none) {
                        try self.sendReply(
                            425,
                            "Please use PORT, PASV, EPRT or EPSV before.",
                        );
                        return true;
                    }
                },
                else => {},
            }

            switch (parsed.command) {
                .user => try self.handleUser(parsed.parameter),
                .pass => try self.handlePass(parsed.parameter),
                .cwd => try self.handleCwd(parsed.parameter),
                .cdup => try self.handleCwd(".."),
                .quit => {
                    try self.sendReply(
                        221,
                        "Service closing control connection.",
                    );
                    return false;
                },
                .syst => try self.sendReply(215, "UNIX Type: L8"),
                .port => try self.handlePort(parsed.parameter),
                .pasv => try self.handlePasv(),
                .type => try self.handleType(parsed.parameter),
                .stru => try self.handleStru(parsed.parameter),
                .mode => try self.handleMode(parsed.parameter),
                .retr => try self.handleRetr(parsed.parameter),
                .stor => try self.handleStor(parsed.parameter),
                .rnfr => try self.handleRnfr(parsed.parameter),
                .rnto => try self.handleRnto(parsed.parameter),
                .dele => try self.handleDele(parsed.parameter),
                .rmd => try self.handleRmd(parsed.parameter),
                .mkd => try self.handleMkd(parsed.parameter),
                .pwd => try self.handlePwd(),
                .list => try self.handleList(parsed.parameter, true),
                .nlst => try self.handleList(parsed.parameter, false),
                .noop => try self.sendReply(200, "No operation done."),
                .size => try self.handleSize(parsed.parameter),
                .eprt => try self.handleEprt(parsed.parameter),
                .epsv => try self.handleEpsv(),
                .stou, .appe, .unknown => try self.sendReply(
                    502,
                    "Command not implemented.",
                ),
            }
            return true;
        }

        fn handleUser(self: *@This(), parameter: []const u8) Error!void {
            self.user_ok = self.config.login.len == 0 or
                std.mem.eql(u8, parameter, self.config.login);
            if (self.user_ok and self.password_ok) {
                try self.sendReply(
                    230,
                    "User logged in, proceed.",
                );
            } else {
                try self.sendReply(
                    331,
                    "User name ok, need password.",
                );
            }
        }

        fn handlePass(self: *@This(), parameter: []const u8) Error!void {
            self.password_ok = self.config.password.len == 0 or
                std.mem.eql(u8, parameter, self.config.password);
            if (self.user_ok and self.password_ok) {
                try self.sendReply(
                    230,
                    "User logged in, proceed.",
                );
            } else {
                try self.sendReply(530, "Not logged in.");
            }
        }

        fn handleCwd(self: *@This(), parameter: []const u8) Error!void {
            const resolved = (try self.resolveOrReply(
                parameter,
                550,
                "Bad path.",
            )) orelse return;
            const stat = std.Io.Dir.cwd().statFile(
                self.io,
                resolved.real,
                .{ .follow_symlinks = false },
            ) catch {
                try self.sendReply(550, "Path is not a directory.");
                return;
            };
            if (stat.kind != .directory) {
                try self.sendReply(550, "Path is not a directory.");
                return;
            }
            self.cwd.clearRetainingCapacity();
            self.cwd.appendSlice(
                self.allocator,
                resolved.virtual,
            ) catch return error.OutOfMemory;
            try self.sendReplyFmt(
                250,
                "Current directory is now {s}",
                .{resolved.virtual},
            );
        }

        fn handlePwd(self: *@This()) Error!void {
            const quoted = try self.quotePath(self.cwd.items);
            try self.sendReplyFmt(
                257,
                "{s} is current directory",
                .{quoted},
            );
        }

        fn handleType(self: *@This(), parameter: []const u8) Error!void {
            const kind: u8 = if (parameter.len == 0) 0 else parameter[0];
            if (kind == 'A' or kind == 'a') {
                self.ascii = true;
                try self.sendReply(200, "Type is ascii.");
            } else if (kind == 'I' or kind == 'i') {
                self.ascii = false;
                try self.sendReply(200, "Type is binary.");
            } else {
                try self.sendReply(504, "Unsupported type.");
            }
        }

        fn handleStru(self: *@This(), parameter: []const u8) Error!void {
            const kind: u8 = if (parameter.len == 0) 0 else parameter[0];
            if (kind == 'F' or kind == 'f') {
                try self.sendReply(200, "Structure is file.");
            } else {
                try self.sendReply(504, "Unsupported structure.");
            }
        }

        fn handleMode(self: *@This(), parameter: []const u8) Error!void {
            const kind: u8 = if (parameter.len == 0) 0 else parameter[0];
            if (kind == 'S' or kind == 's') {
                try self.sendReply(200, "Mode is stream.");
            } else {
                try self.sendReply(504, "Unsupported mode.");
            }
        }

        fn handlePort(self: *@This(), parameter: []const u8) Error!void {
            var values: [6]u8 = undefined;
            var iterator = std.mem.splitScalar(u8, parameter, ',');
            var index: usize = 0;
            while (iterator.next()) |part| {
                if (index >= values.len) {
                    try self.sendReply(
                        501,
                        "Host,port not recognized.",
                    );
                    return;
                }
                const number = std.fmt.parseInt(u8, part, 10) catch {
                    try self.sendReply(
                        501,
                        "Host,port not recognized.",
                    );
                    return;
                };
                values[index] = number;
                index += 1;
            }
            if (index != values.len) {
                try self.sendReply(501, "Host,port not recognized.");
                return;
            }
            const port: u16 = (@as(u16, values[4]) << 8) |
                @as(u16, values[5]);
            if (port == 0) {
                try self.sendReply(501, "Host,port not recognized.");
                return;
            }
            const remote_ip = IpAddress{ .v4 = .{
                .octets = values[0..4].*,
            } };
            try self.beginActive(remote_ip, port);
        }

        fn handleEprt(self: *@This(), parameter: []const u8) Error!void {
            var iterator = std.mem.splitScalar(u8, parameter, '|');
            const lead = iterator.next() orelse {
                try self.sendReply(
                    501,
                    "Host and port not recognized.",
                );
                return;
            };
            const protocol_text = iterator.next() orelse {
                try self.sendReply(
                    501,
                    "Host and port not recognized.",
                );
                return;
            };
            const address_text = iterator.next() orelse {
                try self.sendReply(
                    501,
                    "Host and port not recognized.",
                );
                return;
            };
            const port_text = iterator.next() orelse {
                try self.sendReply(
                    501,
                    "Host and port not recognized.",
                );
                return;
            };
            const tail = iterator.next() orelse {
                try self.sendReply(
                    501,
                    "Host and port not recognized.",
                );
                return;
            };
            if (lead.len != 0 or tail.len != 0 or iterator.next() != null) {
                try self.sendReply(
                    501,
                    "Host and port not recognized.",
                );
                return;
            }
            const protocol = std.fmt.parseInt(u8, protocol_text, 10) catch {
                try self.sendReply(
                    501,
                    "Host and port not recognized.",
                );
                return;
            };
            const remote_ip = IpAddress.parse(address_text) catch {
                try self.sendReply(
                    501,
                    "Host and port not recognized.",
                );
                return;
            };
            const port = std.fmt.parseInt(u16, port_text, 10) catch {
                try self.sendReply(
                    501,
                    "Host and port not recognized.",
                );
                return;
            };
            if (port == 0) {
                try self.sendReply(
                    501,
                    "Host and port not recognized.",
                );
                return;
            }
            switch (protocol) {
                1 => if (remote_ip != .v4) {
                    try self.sendReply(501, "It is not an IPv4 address.");
                    return;
                },
                2 => if (remote_ip != .v6) {
                    try self.sendReply(501, "It is not an IPv6 address.");
                    return;
                },
                else => {
                    try self.sendReply(
                        501,
                        "This type of address is not supported.",
                    );
                    return;
                },
            }
            try self.beginActive(remote_ip, port);
        }

        fn beginActive(
            self: *@This(),
            remote_ip: IpAddress,
            remote_port: u16,
        ) Error!void {
            if (self.config.allowed_clients) |allowed| {
                if (!allowed.contains(remote_ip)) {
                    try self.sendReply(
                        501,
                        "This IP address is forbidden.",
                    );
                    return;
                }
            }
            self.backend.openActive(
                remote_ip,
                remote_port,
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Channel => {
                    try self.sendReply(501, "Could not connect.");
                    return;
                },
            };
            self.data_mode = .active;
            try self.sendReply(200, "Connected.");
        }

        fn handlePasv(self: *@This()) Error!void {
            const local_ip = self.control.localIp() orelse {
                try self.sendReply(425, "Local address unavailable.");
                return;
            };
            const v4 = switch (local_ip) {
                .v4 => |address| address,
                .v6 => {
                    try self.sendReply(
                        550,
                        "PASV command only supports IPv4.",
                    );
                    return;
                },
            };
            const port = self.backend.openPassive(local_ip) catch |open_error|
                switch (open_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.Channel => {
                        try self.sendReply(
                            425,
                            "Could not open data port.",
                        );
                        return;
                    },
                };
            self.data_mode = .passive;
            try self.sendReplyFmt(
                227,
                "Entering Passive Mode ({d},{d},{d},{d},{d},{d})",
                .{
                    v4.octets[0],
                    v4.octets[1],
                    v4.octets[2],
                    v4.octets[3],
                    port >> 8,
                    port & 0xff,
                },
            );
        }

        fn handleEpsv(self: *@This()) Error!void {
            const port = self.backend.openPassive(
                self.control.localIp(),
            ) catch |open_error| switch (open_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Channel => {
                    try self.sendReply(425, "Could not open data port.");
                    return;
                },
            };
            self.data_mode = .passive;
            try self.sendReplyFmt(
                229,
                "Entering Extended Passive Mode (|||{d}|)",
                .{port},
            );
        }

        fn handleRetr(self: *@This(), parameter: []const u8) Error!void {
            const resolved = (try self.resolveOrReply(
                parameter,
                450,
                "Bad path.",
            )) orelse return;
            const stat = std.Io.Dir.cwd().statFile(
                self.io,
                resolved.real,
                .{ .follow_symlinks = false },
            ) catch {
                try self.sendReply(450, "This path does not exits.");
                return;
            };
            if (stat.kind != .file) {
                try self.sendReply(450, "This path does not exits.");
                return;
            }
            var file = std.Io.Dir.cwd().openFile(
                self.io,
                resolved.real,
                .{},
            ) catch {
                try self.sendReply(
                    450,
                    "Could not open this file for reading.",
                );
                return;
            };
            defer file.close(self.io);

            const data = (try self.acquireData()) orelse return;
            try self.sendReply(150, "Start of transfer.");
            self.copyFileToData(data, file) catch |copy_error| switch (copy_error) {
                error.OutOfMemory => {
                    self.finishData();
                    return error.OutOfMemory;
                },
                error.Failed => {
                    self.finishData();
                    try self.sendReply(451, "An error occurred.");
                    return;
                },
            };
            self.finishData();
            try self.sendReply(226, "Transfer complete.");
        }

        fn handleStor(self: *@This(), parameter: []const u8) Error!void {
            const resolved = (try self.resolveOrReply(
                parameter,
                450,
                "Bad path.",
            )) orelse return;
            const data = (try self.acquireData()) orelse return;
            var file = std.Io.Dir.cwd().createFile(
                self.io,
                resolved.real,
                .{ .truncate = true },
            ) catch {
                try self.sendReply(
                    450,
                    "Could not open this file for writing.",
                );
                return;
            };
            defer file.close(self.io);

            try self.sendReply(150, "Start of transfer.");
            self.copyDataToFile(data, file) catch |copy_error| switch (copy_error) {
                error.OutOfMemory => {
                    self.finishData();
                    return error.OutOfMemory;
                },
                error.Failed => {
                    self.finishData();
                    try self.sendReply(451, "An error occurred.");
                    return;
                },
            };
            self.finishData();
            try self.sendReply(226, "Transfer complete.");
        }

        fn handleList(
            self: *@This(),
            parameter: []const u8,
            long_display: bool,
        ) Error!void {
            const target = if (parameter.len == 0) "." else parameter;
            const resolved = (try self.resolveOrReply(
                target,
                450,
                "Bad path.",
            )) orelse return;
            const stat = std.Io.Dir.cwd().statFile(
                self.io,
                resolved.real,
                .{ .follow_symlinks = false },
            ) catch {
                try self.sendReply(450, "This path does not exits.");
                return;
            };

            const data = (try self.acquireData()) orelse return;
            try self.sendReply(150, "Start of file list.");
            self.writeListing(
                data,
                resolved.real,
                stat,
                long_display,
            ) catch |list_error| switch (list_error) {
                error.OutOfMemory => {
                    self.finishData();
                    return error.OutOfMemory;
                },
                error.Failed => {
                    self.finishData();
                    try self.sendReply(451, "An error occurred.");
                    return;
                },
            };
            self.finishData();
            try self.sendReply(226, "Transfer complete.");
        }

        fn handleDele(self: *@This(), parameter: []const u8) Error!void {
            const resolved = (try self.resolveOrReply(
                parameter,
                550,
                "Bad path.",
            )) orelse return;
            std.Io.Dir.cwd().deleteFile(
                self.io,
                resolved.real,
            ) catch {
                try self.sendReply(550, "File not deleted.");
                return;
            };
            try self.sendReply(250, "File deleted.");
        }

        fn handleRmd(self: *@This(), parameter: []const u8) Error!void {
            const resolved = (try self.resolveOrReply(
                parameter,
                550,
                "Bad path.",
            )) orelse return;
            std.Io.Dir.cwd().deleteDir(
                self.io,
                resolved.real,
            ) catch {
                try self.sendReply(550, "Directory not deleted.");
                return;
            };
            try self.sendReply(250, "Directory deleted.");
        }

        fn handleMkd(self: *@This(), parameter: []const u8) Error!void {
            const resolved = (try self.resolveOrReply(
                parameter,
                550,
                "Bad path.",
            )) orelse return;
            var exists = false;
            var is_directory = false;
            if (std.Io.Dir.cwd().statFile(
                self.io,
                resolved.real,
                .{ .follow_symlinks = false },
            )) |stat| {
                exists = true;
                is_directory = stat.kind == .directory;
            } else |_| {}

            if (exists and is_directory) {
                const quoted = try self.quotePath(resolved.virtual);
                try self.sendReplyFmt(
                    521,
                    "{s} directory already exists",
                    .{quoted},
                );
                return;
            }
            if (exists) {
                try self.sendReply(550, "Directory not created.");
                return;
            }
            std.Io.Dir.cwd().createDir(
                self.io,
                resolved.real,
                .default_dir,
            ) catch {
                try self.sendReply(550, "Directory not created.");
                return;
            };
            const quoted = try self.quotePath(resolved.virtual);
            try self.sendReplyFmt(
                257,
                "{s} directory created",
                .{quoted},
            );
        }

        fn handleSize(self: *@This(), parameter: []const u8) Error!void {
            const resolved = (try self.resolveOrReply(
                parameter,
                550,
                "Bad path.",
            )) orelse return;
            const stat = std.Io.Dir.cwd().statFile(
                self.io,
                resolved.real,
                .{ .follow_symlinks = false },
            ) catch {
                try self.sendReply(550, "File not found.");
                return;
            };
            if (stat.kind != .file) {
                try self.sendReply(550, "File not found.");
                return;
            }
            try self.sendReplyFmt(213, "{d}", .{stat.size});
        }

        fn handleRnfr(self: *@This(), parameter: []const u8) Error!void {
            const resolved = (try self.resolveOrReply(
                parameter,
                550,
                "Bad path.",
            )) orelse return;
            const stat = std.Io.Dir.cwd().statFile(
                self.io,
                resolved.real,
                .{ .follow_symlinks = false },
            ) catch {
                try self.sendReply(
                    550,
                    "Path is not a file/directory.",
                );
                return;
            };
            if (stat.kind != .file and stat.kind != .directory) {
                try self.sendReply(
                    550,
                    "Path is not a file/directory.",
                );
                return;
            }
            self.rnfr.clearRetainingCapacity();
            self.rnfr.appendSlice(
                self.allocator,
                resolved.real,
            ) catch return error.OutOfMemory;
            try self.sendReply(
                350,
                "Now, enter a RNTO command.",
            );
        }

        fn handleRnto(self: *@This(), parameter: []const u8) Error!void {
            if (self.rnfr.items.len == 0) {
                try self.sendReply(
                    503,
                    "Please, use RNFR before.",
                );
                return;
            }
            const resolved = (try self.resolveOrReply(
                parameter,
                553,
                "Bad path.",
            )) orelse return;
            const stat = std.Io.Dir.cwd().statFile(
                self.io,
                self.rnfr.items,
                .{ .follow_symlinks = false },
            ) catch {
                self.rnfr.clearRetainingCapacity();
                try self.sendReply(
                    553,
                    "File/directory not renamed.",
                );
                return;
            };
            if (stat.kind != .file and stat.kind != .directory) {
                self.rnfr.clearRetainingCapacity();
                try self.sendReply(
                    553,
                    "File/directory not renamed.",
                );
                return;
            }
            const renamed = blk: {
                std.Io.Dir.cwd().rename(
                    self.rnfr.items,
                    std.Io.Dir.cwd(),
                    resolved.real,
                    self.io,
                ) catch break :blk false;
                break :blk true;
            };
            self.rnfr.clearRetainingCapacity();
            if (renamed) {
                try self.sendReply(
                    250,
                    "File/directory renamed.",
                );
            } else {
                try self.sendReply(
                    553,
                    "File/directory not renamed.",
                );
            }
        }

        fn resolveOrReply(
            self: *@This(),
            parameter: []const u8,
            code: u16,
            message: []const u8,
        ) Error!?ResolvedPath {
            return self.resolvePath(parameter) catch |resolve_error|
                switch (resolve_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        try self.sendReply(code, message);
                        return null;
                    },
                };
        }

        fn resolvePath(
            self: *@This(),
            parameter: []const u8,
        ) Failure!ResolvedPath {
            const arena_allocator = self.arena.allocator();
            var segments: std.ArrayList([]const u8) = .empty;
            defer segments.deinit(arena_allocator);

            const absolute = parameter.len != 0 and parameter[0] == '/';
            if (!absolute) {
                var cwd_parts = std.mem.splitScalar(
                    u8,
                    self.cwd.items,
                    '/',
                );
                while (cwd_parts.next()) |segment| {
                    if (segment.len != 0) {
                        segments.append(arena_allocator, segment) catch
                            return error.OutOfMemory;
                    }
                }
            }

            var parts = std.mem.splitScalar(u8, parameter, '/');
            while (parts.next()) |segment| {
                if (segment.len == 0 or
                    std.mem.eql(u8, segment, "."))
                {
                    continue;
                }
                if (std.mem.eql(u8, segment, "..")) {
                    if (segments.items.len == 0) return error.BadPath;
                    _ = segments.pop();
                    continue;
                }
                if (std.mem.indexOfScalar(u8, segment, 0) != null or
                    std.mem.indexOfScalar(u8, segment, '\\') != null)
                {
                    return error.AccessDenied;
                }
                if (builtin.target.os.tag == .windows and
                    std.mem.indexOfScalar(u8, segment, ':') != null)
                {
                    return error.AccessDenied;
                }
                segments.append(arena_allocator, segment) catch
                    return error.OutOfMemory;
            }

            var virtual: std.ArrayList(u8) = .empty;
            virtual.append(arena_allocator, '/') catch
                return error.OutOfMemory;
            for (segments.items, 0..) |segment, index| {
                if (index != 0) {
                    virtual.append(arena_allocator, '/') catch
                        return error.OutOfMemory;
                }
                virtual.appendSlice(arena_allocator, segment) catch
                    return error.OutOfMemory;
            }

            var relative: std.ArrayList(u8) = .empty;
            defer relative.deinit(arena_allocator);
            for (segments.items, 0..) |segment, index| {
                if (index != 0) {
                    relative.append(arena_allocator, '/') catch
                        return error.OutOfMemory;
                }
                relative.appendSlice(arena_allocator, segment) catch
                    return error.OutOfMemory;
            }
            const real = if (relative.items.len == 0)
                arena_allocator.dupe(u8, self.config.rootdir) catch
                    return error.OutOfMemory
            else
                std.fs.path.join(
                    arena_allocator,
                    &.{ self.config.rootdir, relative.items },
                ) catch return error.OutOfMemory;

            try self.ensureNoSymlinkTraversal(
                arena_allocator,
                segments.items,
            );
            return .{
                .virtual = virtual.toOwnedSlice(arena_allocator) catch
                    return error.OutOfMemory,
                .real = real,
            };
        }

        fn ensureNoSymlinkTraversal(
            self: *@This(),
            allocator: std.mem.Allocator,
            segments: []const []const u8,
        ) Failure!void {
            var current: std.ArrayList(u8) = .empty;
            defer current.deinit(allocator);
            current.appendSlice(allocator, self.config.rootdir) catch
                return error.OutOfMemory;
            for (segments) |segment| {
                if (current.items.len != 0 and
                    current.items[current.items.len - 1] != std.fs.path.sep)
                {
                    current.append(allocator, std.fs.path.sep) catch
                        return error.OutOfMemory;
                }
                current.appendSlice(allocator, segment) catch
                    return error.OutOfMemory;
                const stat = std.Io.Dir.cwd().statFile(
                    self.io,
                    current.items,
                    .{ .follow_symlinks = false },
                ) catch |stat_error| switch (stat_error) {
                    error.FileNotFound, error.NotDir => break,
                    else => return error.AccessDenied,
                };
                if (stat.kind == .sym_link) return error.AccessDenied;
            }
        }

        fn acquireData(
            self: *@This(),
        ) Error!?*DataConnection {
            switch (self.data_mode) {
                .none => {
                    try self.sendReply(
                        425,
                        "Please use PORT, PASV, EPRT or EPSV before.",
                    );
                    return null;
                },
                .passive => {
                    const data = self.backend.acceptPassive() catch |accept_error|
                        switch (accept_error) {
                            error.OutOfMemory => return error.OutOfMemory,
                            error.Channel => {
                                self.finishData();
                                try self.sendReply(
                                    425,
                                    "No client is connected on data port.",
                                );
                                return null;
                            },
                        };
                    if (self.config.allowed_clients) |allowed| {
                        const remote_ip = data.remoteIp() orelse {
                            self.finishData();
                            try self.sendReply(
                                425,
                                "IP address of client connected on data " ++
                                    "port is not allowed.",
                            );
                            return null;
                        };
                        if (!allowed.contains(remote_ip)) {
                            self.finishData();
                            try self.sendReply(
                                425,
                                "IP address of client connected on data " ++
                                    "port is not allowed.",
                            );
                            return null;
                        }
                    }
                    return data;
                },
                .active => {
                    return self.backend.activeData() catch |active_error|
                        switch (active_error) {
                            error.OutOfMemory => return error.OutOfMemory,
                            error.Channel => {
                                self.finishData();
                                try self.sendReply(
                                    425,
                                    "No client is connected on data port.",
                                );
                                return null;
                            },
                        };
                },
            }
        }

        fn finishData(self: *@This()) void {
            self.backend.closeData();
            self.data_mode = .none;
        }

        fn copyFileToData(
            self: *@This(),
            data: *DataConnection,
            file: std.Io.File,
        ) CopyError!void {
            var input: [8192]u8 = undefined;
            var converted: std.ArrayList(u8) = .empty;
            defer converted.deinit(self.allocator);
            var offset: u64 = 0;
            var pending_cr = false;

            while (true) {
                const count = file.readPositionalAll(
                    self.io,
                    &input,
                    offset,
                ) catch return error.Failed;
                if (count == 0) break;
                offset += count;
                if (!self.ascii) {
                    data.write(input[0..count]) catch |write_error|
                        return mapCopyError(write_error);
                    continue;
                }
                converted.clearRetainingCapacity();
                for (input[0..count]) |byte| {
                    if (pending_cr) {
                        if (byte == '\n') {
                            converted.appendSlice(
                                self.allocator,
                                "\r\n",
                            ) catch return error.OutOfMemory;
                            pending_cr = false;
                            continue;
                        }
                        converted.append(
                            self.allocator,
                            '\r',
                        ) catch return error.OutOfMemory;
                        pending_cr = false;
                    }
                    if (byte == '\r') {
                        pending_cr = true;
                    } else if (byte == '\n') {
                        converted.appendSlice(
                            self.allocator,
                            "\r\n",
                        ) catch return error.OutOfMemory;
                    } else {
                        converted.append(
                            self.allocator,
                            byte,
                        ) catch return error.OutOfMemory;
                    }
                }
                if (converted.items.len != 0) {
                    data.write(converted.items) catch |write_error|
                        return mapCopyError(write_error);
                }
            }
            if (pending_cr) {
                data.write("\r") catch |write_error|
                    return mapCopyError(write_error);
            }
        }

        fn copyDataToFile(
            self: *@This(),
            data: *DataConnection,
            file: std.Io.File,
        ) CopyError!void {
            var input: [8192]u8 = undefined;
            var converted: std.ArrayList(u8) = .empty;
            defer converted.deinit(self.allocator);
            var pending_cr = false;

            while (true) {
                const result = data.read(
                    &input,
                    if (self.config.timeout_ms == 0)
                        null
                    else
                        self.config.timeout_ms,
                ) catch |read_error| return mapCopyError(read_error);
                switch (result) {
                    .data => |bytes| {
                        if (!self.ascii) {
                            file.writeStreamingAll(
                                self.io,
                                bytes,
                            ) catch return error.Failed;
                            continue;
                        }
                        converted.clearRetainingCapacity();
                        for (bytes) |byte| {
                            if (pending_cr) {
                                if (byte == '\n') {
                                    converted.appendSlice(
                                        self.allocator,
                                        localLineEnding(),
                                    ) catch return error.OutOfMemory;
                                    pending_cr = false;
                                    continue;
                                }
                                converted.append(
                                    self.allocator,
                                    '\r',
                                ) catch return error.OutOfMemory;
                                pending_cr = false;
                            }
                            if (byte == '\r') {
                                pending_cr = true;
                            } else if (byte == '\n') {
                                converted.appendSlice(
                                    self.allocator,
                                    localLineEnding(),
                                ) catch return error.OutOfMemory;
                            } else {
                                converted.append(
                                    self.allocator,
                                    byte,
                                ) catch return error.OutOfMemory;
                            }
                        }
                        if (converted.items.len != 0) {
                            file.writeStreamingAll(
                                self.io,
                                converted.items,
                            ) catch return error.Failed;
                        }
                    },
                    .ended => {
                        if (pending_cr) {
                            file.writeStreamingAll(
                                self.io,
                                "\r",
                            ) catch return error.Failed;
                        }
                        return;
                    },
                    .timeout => return error.Failed,
                }
            }
        }

        fn writeListing(
            self: *@This(),
            data: *DataConnection,
            real_path: []const u8,
            stat: std.Io.File.Stat,
            long_display: bool,
        ) CopyError!void {
            const allocator = self.arena.allocator();
            if (stat.kind == .directory) {
                var directory = std.Io.Dir.cwd().openDir(
                    self.io,
                    real_path,
                    .{ .iterate = true },
                ) catch return error.Failed;
                defer directory.close(self.io);
                var iterator = directory.iterate();
                while (true) {
                    const maybe_entry = iterator.next(self.io) catch
                        return error.Failed;
                    const entry = maybe_entry orelse break;
                    const child_path = std.fs.path.join(
                        allocator,
                        &.{ real_path, entry.name },
                    ) catch return error.OutOfMemory;
                    const child_stat = std.Io.Dir.cwd().statFile(
                        self.io,
                        child_path,
                        .{ .follow_symlinks = false },
                    ) catch continue;
                    const line = try self.formatListingLine(
                        allocator,
                        entry.name,
                        child_path,
                        child_stat,
                        long_display,
                    );
                    data.write(line) catch |write_error|
                        return mapCopyError(write_error);
                }
                return;
            }

            const line = try self.formatListingLine(
                allocator,
                std.fs.path.basename(real_path),
                real_path,
                stat,
                long_display,
            );
            data.write(line) catch |write_error|
                return mapCopyError(write_error);
        }

        fn formatListingLine(
            self: *@This(),
            allocator: std.mem.Allocator,
            name: []const u8,
            real_path: []const u8,
            stat: std.Io.File.Stat,
            long_display: bool,
        ) CopyError![]u8 {
            var line: std.ArrayList(u8) = .empty;
            if (!long_display) {
                line.appendSlice(allocator, name) catch
                    return error.OutOfMemory;
                line.appendSlice(allocator, "\r\n") catch
                    return error.OutOfMemory;
                return line.toOwnedSlice(allocator) catch
                    return error.OutOfMemory;
            }

            var mode: u8 = '-';
            switch (stat.kind) {
                .file => mode = '-',
                .directory => mode = 'd',
                .sym_link => mode = 'l',
                .unix_domain_socket => mode = 's',
                .block_device => mode = 'b',
                .character_device => mode = 'c',
                .named_pipe => mode = 'f',
                else => mode = '-',
            }
            line.append(allocator, mode) catch
                return error.OutOfMemory;
            line.appendSlice(
                allocator,
                "rwxrwxrwx 1 ftp ftp ",
            ) catch return error.OutOfMemory;
            line.print(
                allocator,
                "{d: >9} ",
                .{stat.size},
            ) catch return error.OutOfMemory;

            const file_time = dat_time.fromUnixSeconds(
                timestampUnixSeconds(stat.mtime),
                0,
            );
            const current_year = currentUnixYear(self.io);
            const month_names = [_][]const u8{
                "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            };
            line.print(
                allocator,
                "{s} {d: >2} ",
                .{ month_names[file_time.month - 1], file_time.day },
            ) catch return error.OutOfMemory;
            if (file_time.year == current_year) {
                line.print(
                    allocator,
                    "{d:0>2}:{d:0>2} ",
                    .{ file_time.hour, file_time.minute },
                ) catch return error.OutOfMemory;
            } else {
                line.print(
                    allocator,
                    "{d: >4} ",
                    .{file_time.year},
                ) catch return error.OutOfMemory;
            }
            line.appendSlice(allocator, name) catch
                return error.OutOfMemory;
            if (stat.kind == .sym_link) {
                var target: [4096]u8 = undefined;
                const length = std.Io.Dir.cwd().readLink(
                    self.io,
                    real_path,
                    &target,
                ) catch 0;
                if (length != 0) {
                    line.appendSlice(
                        allocator,
                        " -> ",
                    ) catch return error.OutOfMemory;
                    line.appendSlice(
                        allocator,
                        target[0..length],
                    ) catch return error.OutOfMemory;
                }
            }
            line.appendSlice(allocator, "\r\n") catch
                return error.OutOfMemory;
            return line.toOwnedSlice(allocator) catch
                return error.OutOfMemory;
        }

        fn quotePath(self: *@This(), path: []const u8) Error![]u8 {
            const allocator = self.arena.allocator();
            var output: std.ArrayList(u8) = .empty;
            output.append(allocator, '"') catch
                return error.OutOfMemory;
            for (path) |byte| {
                if (byte == '"') {
                    output.append(allocator, '"') catch
                        return error.OutOfMemory;
                }
                output.append(allocator, byte) catch
                    return error.OutOfMemory;
            }
            output.append(allocator, '"') catch
                return error.OutOfMemory;
            return output.toOwnedSlice(allocator) catch
                return error.OutOfMemory;
        }

        fn sendReply(
            self: *@This(),
            code: u16,
            message: []const u8,
        ) Error!void {
            const line = self.allocator.print(
                "{d} {s}\r\n",
                .{ code, message },
            ) catch return error.OutOfMemory;
            defer self.allocator.free(line);
            self.control.write(line) catch |write_error| switch (write_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Channel,
            };
        }

        fn sendReplyFmt(
            self: *@This(),
            code: u16,
            comptime format: []const u8,
            args: anytype,
        ) Error!void {
            const message = self.allocator.print(
                format,
                args,
            ) catch return error.OutOfMemory;
            defer self.allocator.free(message);
            try self.sendReply(code, message);
        }
    };
}

fn parseLine(line: []const u8) ?ParsedLine {
    if (line.len == 0) return null;
    const separator = std.mem.indexOfScalar(u8, line, ' ');
    const command_text = if (separator) |index| line[0..index] else line;
    const parameter = if (separator) |index| line[index + 1 ..] else "";
    return .{
        .command = parseCommand(command_text),
        .parameter = parameter,
    };
}

fn parseCommand(text: []const u8) Command {
    const commands = [_]struct {
        name: []const u8,
        value: Command,
    }{
        .{ .name = "USER", .value = .user },
        .{ .name = "PASS", .value = .pass },
        .{ .name = "CWD", .value = .cwd },
        .{ .name = "CDUP", .value = .cdup },
        .{ .name = "QUIT", .value = .quit },
        .{ .name = "SYST", .value = .syst },
        .{ .name = "PORT", .value = .port },
        .{ .name = "PASV", .value = .pasv },
        .{ .name = "TYPE", .value = .type },
        .{ .name = "STRU", .value = .stru },
        .{ .name = "MODE", .value = .mode },
        .{ .name = "RETR", .value = .retr },
        .{ .name = "STOR", .value = .stor },
        .{ .name = "RNFR", .value = .rnfr },
        .{ .name = "RNTO", .value = .rnto },
        .{ .name = "DELE", .value = .dele },
        .{ .name = "RMD", .value = .rmd },
        .{ .name = "MKD", .value = .mkd },
        .{ .name = "PWD", .value = .pwd },
        .{ .name = "LIST", .value = .list },
        .{ .name = "NLST", .value = .nlst },
        .{ .name = "NOOP", .value = .noop },
        .{ .name = "SIZE", .value = .size },
        .{ .name = "EPRT", .value = .eprt },
        .{ .name = "EPSV", .value = .epsv },
        .{ .name = "STOU", .value = .stou },
        .{ .name = "APPE", .value = .appe },
    };
    for (commands) |entry| {
        if (std.ascii.eqlIgnoreCase(text, entry.name)) {
            return entry.value;
        }
    }
    return .unknown;
}

fn localLineEnding() []const u8 {
    return if (builtin.target.os.tag == .windows) "\r\n" else "\n";
}

fn timestampUnixSeconds(value: std.Io.Timestamp) u32 {
    const seconds = @divFloor(
        value.nanoseconds,
        std.time.ns_per_s,
    );
    if (seconds < 0) return 0;
    if (seconds > std.math.maxInt(u32)) {
        return std.math.maxInt(u32);
    }
    return @intCast(seconds);
}

fn currentUnixYear(io: std.Io) u32 {
    return dat_time.fromUnixSeconds(
        timestampUnixSeconds(std.Io.Timestamp.now(io, .real)),
        0,
    ).year;
}

fn mapCopyError(value: anyerror) CopyError {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    return error.Failed;
}

fn addressFamily(address: IpAddress) sock.AddressFamily {
    return switch (address) {
        .v4 => .ip4,
        .v6 => .ip6,
    };
}

fn mapTransportError(value: anyerror) Error {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    return error.Channel;
}

const TestBackend = struct {
    pub const DataConnection = sock.FakeTcpClient;

    passive_port: u16 = 50_000,
    passive_clients: []const *sock.FakeTcpClient = &.{},
    passive_index: usize = 0,
    active_client: ?*sock.FakeTcpClient = null,
    pending_passive: bool = false,
    active_ready: bool = false,
    current: ?*sock.FakeTcpClient = null,

    fn openPassive(
        self: *TestBackend,
        local_ip: ?IpAddress,
    ) Error!u16 {
        _ = local_ip;
        self.closeData();
        self.pending_passive = true;
        return self.passive_port;
    }

    fn acceptPassive(
        self: *TestBackend,
    ) Error!*sock.FakeTcpClient {
        if (!self.pending_passive or
            self.passive_index >= self.passive_clients.len)
        {
            return error.Channel;
        }
        const client = self.passive_clients[self.passive_index];
        self.passive_index += 1;
        self.current = client;
        self.pending_passive = false;
        return client;
    }

    fn openActive(
        self: *TestBackend,
        remote_ip: IpAddress,
        remote_port: u16,
    ) Error!void {
        _ = remote_ip;
        _ = remote_port;
        self.closeData();
        self.current = self.active_client orelse return error.Channel;
        self.active_ready = true;
    }

    fn activeData(self: *TestBackend) Error!*sock.FakeTcpClient {
        if (!self.active_ready) return error.Channel;
        return self.current orelse error.Channel;
    }

    fn closeData(self: *TestBackend) void {
        if (self.current) |client| {
            if (!client.closed) client.close();
        }
        self.current = null;
        self.pending_passive = false;
        self.active_ready = false;
    }
};

test "ftp_server_commands_and_auth" {
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "root" },
    );
    defer allocator.free(root);
    const pub_dir = try std.fs.path.join(allocator, &.{ root, "pub" });
    defer allocator.free(pub_dir);
    try std.Io.Dir.cwd().createDir(std.testing.io, root, .default_dir);
    try std.Io.Dir.cwd().createDir(std.testing.io, pub_dir, .default_dir);
    const hello_path = try std.fs.path.join(
        allocator,
        &.{ pub_dir, "hello.txt" },
    );
    defer allocator.free(hello_path);
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{
        .sub_path = hello_path,
        .data = "hello",
    });

    const control_events = [_]sock.FakeTcpEvent{.{ .data = "PWD\r\n" ++
        "USER alice\r\n" ++
        "PASS secret\r\n" ++
        "CWD ../\r\n" ++
        "CWD pub\r\n" ++
        "PWD\r\n" ++
        "TYPE I\r\n" ++
        "PASV\r\n" ++
        "LIST .\r\n" ++
        "PASV\r\n" ++
        "RETR hello.txt\r\n" ++
        "PASV\r\n" ++
        "STOR upload.txt\r\n" ++
        "SIZE upload.txt\r\n" ++
        "CDUP\r\n" ++
        "PWD\r\n" ++
        "QUIT\r\n" }};
    const upload_events = [_]sock.FakeTcpEvent{.{ .data = "uploaded" }};
    var control = sock.FakeTcpClient.init(allocator, &control_events);
    defer control.deinit();
    control.local_ip = try IpAddress.parse("192.0.2.10");
    control.peer_ip = try IpAddress.parse("192.0.2.20");
    control.local_port = 21;
    var list_data = sock.FakeTcpClient.init(allocator, &.{});
    defer list_data.deinit();
    var retr_data = sock.FakeTcpClient.init(allocator, &.{});
    defer retr_data.deinit();
    var stor_data = sock.FakeTcpClient.init(allocator, &upload_events);
    defer stor_data.deinit();
    const data_clients = [_]*sock.FakeTcpClient{
        &list_data,
        &retr_data,
        &stor_data,
    };
    var backend = TestBackend{ .passive_clients = data_clients[0..] };
    var connections = [_]*sock.FakeTcpClient{&control};
    var listener = sock.FakeTcpServer.init(connections[0..]);
    var server = Server.init(allocator, .{
        .rootdir = root,
        .login = "alice",
        .password = "secret",
        .timeout_ms = 1000,
    });

    try server.serve(std.testing.io, &listener, &backend);

    try std.testing.expectEqual(@as(usize, 3), backend.passive_index);
    try std.testing.expectEqual(@as(usize, 21), control.sent.items.len);
    try std.testing.expectEqualStrings("220 Welcome\r\n", control.sent.items[0]);
    try std.testing.expectEqualStrings(
        "530 Not logged in.\r\n",
        control.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "331 User name ok, need password.\r\n",
        control.sent.items[2],
    );
    try std.testing.expectEqualStrings(
        "230 User logged in, proceed.\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings(
        "550 Bad path.\r\n",
        control.sent.items[4],
    );
    try std.testing.expectEqualStrings(
        "250 Current directory is now /pub\r\n",
        control.sent.items[5],
    );
    try std.testing.expectEqualStrings(
        "257 \"/pub\" is current directory\r\n",
        control.sent.items[6],
    );
    try std.testing.expectEqualStrings(
        "200 Type is binary.\r\n",
        control.sent.items[7],
    );
    try std.testing.expectEqualStrings(
        "150 Start of file list.\r\n",
        control.sent.items[9],
    );
    try std.testing.expectEqualStrings(
        "226 Transfer complete.\r\n",
        control.sent.items[10],
    );
    try std.testing.expect(std.mem.indexOf(
        u8,
        list_data.sent.items[0],
        "hello.txt",
    ) != null);
    try std.testing.expectEqualStrings("hello", retr_data.sent.items[0]);
    try std.testing.expectEqualStrings("213 8\r\n", control.sent.items[17]);
    try std.testing.expectEqualStrings(
        "250 Current directory is now /\r\n",
        control.sent.items[18],
    );
    try std.testing.expectEqualStrings(
        "257 \"/\" is current directory\r\n",
        control.sent.items[19],
    );
    try std.testing.expectEqualStrings(
        "221 Service closing control connection.\r\n",
        control.sent.items[20],
    );

    const upload_path = try std.fs.path.join(
        allocator,
        &.{ pub_dir, "upload.txt" },
    );
    defer allocator.free(upload_path);
    const uploaded = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        upload_path,
        allocator,
        .limited(32),
    );
    defer allocator.free(uploaded);
    try std.testing.expectEqualStrings("uploaded", uploaded);
}

test "ftp_server_allow_put_blocks_writes" {
    const allocator = std.testing.allocator;
    const control_events = [_]sock.FakeTcpEvent{.{ .data = "STOR x\r\n" ++
        "DELE x\r\n" ++
        "MKD x\r\n" ++
        "RNFR x\r\n" ++
        "RNTO x\r\n" ++
        "QUIT\r\n" }};
    var control = sock.FakeTcpClient.init(allocator, &control_events);
    defer control.deinit();
    control.local_ip = try IpAddress.parse("192.0.2.10");
    var backend = TestBackend{};
    var connections = [_]*sock.FakeTcpClient{&control};
    var listener = sock.FakeTcpServer.init(connections[0..]);
    var server = Server.init(allocator, .{
        .rootdir = ".",
        .allow_put = false,
        .timeout_ms = 1000,
    });

    try server.serve(std.testing.io, &listener, &backend);

    try std.testing.expectEqual(@as(usize, 7), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "532 Not allowed to write.\r\n",
        control.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "450 Not allowed to write.\r\n",
        control.sent.items[2],
    );
    try std.testing.expectEqualStrings(
        "550 Not allowed to write.\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings(
        "450 Not allowed to write.\r\n",
        control.sent.items[4],
    );
    try std.testing.expectEqualStrings(
        "532 Not allowed to write.\r\n",
        control.sent.items[5],
    );
    try std.testing.expectEqualStrings(
        "221 Service closing control connection.\r\n",
        control.sent.items[6],
    );
}

test "ftp_server_epsv_and_eprt" {
    const allocator = std.testing.allocator;
    const control_events = [_]sock.FakeTcpEvent{.{ .data = "EPSV\r\n" ++
        "EPRT |1|192.0.2.30|50000|\r\n" ++
        "NOOP\r\n" ++
        "QUIT\r\n" }};
    var control = sock.FakeTcpClient.init(allocator, &control_events);
    defer control.deinit();
    control.local_ip = try IpAddress.parse("2001:db8::10");
    var active_data = sock.FakeTcpClient.init(allocator, &.{});
    defer active_data.deinit();
    var backend = TestBackend{ .active_client = &active_data };
    var connections = [_]*sock.FakeTcpClient{&control};
    var listener = sock.FakeTcpServer.init(connections[0..]);
    var server = Server.init(allocator, .{ .timeout_ms = 1000 });

    try server.serve(std.testing.io, &listener, &backend);

    try std.testing.expectEqual(@as(usize, 5), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "229 Entering Extended Passive Mode (|||50000|)\r\n",
        control.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "200 Connected.\r\n",
        control.sent.items[2],
    );
    try std.testing.expectEqualStrings(
        "200 No operation done.\r\n",
        control.sent.items[3],
    );
    try std.testing.expectEqualStrings(
        "221 Service closing control connection.\r\n",
        control.sent.items[4],
    );
    try std.testing.expect(active_data.closed);
}

test "ftp_server_port_command" {
    const allocator = std.testing.allocator;
    const control_events = [_]sock.FakeTcpEvent{.{ .data = "PORT 192,0,2,30,195,80\r\nQUIT\r\n" }};
    var control = sock.FakeTcpClient.init(allocator, &control_events);
    defer control.deinit();
    var active_data = sock.FakeTcpClient.init(allocator, &.{});
    defer active_data.deinit();
    var backend = TestBackend{ .active_client = &active_data };
    var connections = [_]*sock.FakeTcpClient{&control};
    var listener = sock.FakeTcpServer.init(connections[0..]);
    var server = Server.init(allocator, .{ .timeout_ms = 1000 });

    try server.serve(std.testing.io, &listener, &backend);

    try std.testing.expectEqual(@as(usize, 3), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "200 Connected.\r\n",
        control.sent.items[1],
    );
    try std.testing.expectEqualStrings(
        "221 Service closing control connection.\r\n",
        control.sent.items[2],
    );
    try std.testing.expect(active_data.closed);
}

test "ftp_server_rejects_unlisted_client" {
    const allocator = std.testing.allocator;
    var allowed = try IpAddressSet.parse(allocator, "192.0.2.11");
    defer allowed.deinit(allocator);
    var trace = std.Io.Writer.Allocating.init(allocator);
    defer trace.deinit();

    var control = sock.FakeTcpClient.init(allocator, &.{});
    defer control.deinit();
    control.peer_ip = try IpAddress.parse("192.0.2.10");
    var backend = TestBackend{};
    var server = Server.init(allocator, .{
        .allowed_clients = &allowed,
        .trace = &trace.writer,
    });
    try server.serveConnection(std.testing.io, &control, &backend);

    try std.testing.expectEqual(@as(usize, 1), control.sent.items.len);
    try std.testing.expectEqualStrings(
        "421 Your IP address is forbidden\r\n",
        control.sent.items[0],
    );
    const traced = try trace.toOwnedSlice();
    defer allocator.free(traced);
    try std.testing.expectEqualStrings(
        "IP address 192.0.2.10 is not allowed\n",
        traced,
    );
}
