//! SMB/CIFS v1 服务端首期实现。
//!
//! 对照 `spec/netwox/smb/217.md`、`modules/smb/smbserver.c`、
//! `smbsercmd.c` 与 `smbser*.c`：监听 TCP 139 的 NetBIOS 会话或
//! 非 139 端口的裸 4 字节长度前缀，使用可选 user/password 认证，
//! 把 `--share` 映射到 `--rootdir` 下的真实目录。所有远端路径都在
//! 根目录内规范化和约束；磁盘容量等元数据使用原版假值。

const std = @import("std");
const ip = @import("ip.zig");
const ip_set = @import("ip_set.zig");
const sock = @import("sock.zig");
const smb = @import("smb.zig");

const IpAddress = ip.IpAddress;
const IpAddressSet = ip_set.IpAddressSet;

const netbios_header_len = 4;
const max_message_size: u32 = 32_000;
const server_capabilities: u32 = 0x0000_c05c;
const server_flags2_common: u16 = 0x0041;
const security_mode: u8 = 0x03;

const windows_epoch_offset: u64 = 116_444_736_000_000_000;
const fake_fs_bytes_per_sector: u16 = 512;
const fake_fs_sectors_per_unit: u16 = 128;
const fake_fs_total_units: u16 = 60_000;
const fake_fs_free_units: u16 = 50_000;
const fake_fs_id: u32 = 0x1234;
const fake_fs_label = "mydisk";
const fake_fs_type = "NTFS";

const command_create_directory: u8 = 0x00;
const command_delete_directory: u8 = 0x01;
const command_create: u8 = 0x02;
const command_create_temporary: u8 = 0x03;
const command_close: u8 = 0x04;
const command_flush: u8 = 0x05;
const command_delete_file: u8 = 0x06;
const command_rename: u8 = 0x07;
const command_query_information: u8 = 0x08;
const command_set_information: u8 = 0x09;
const command_create_new: u8 = 0x0a;
const command_check_directory: u8 = 0x10;
const command_seek: u8 = 0x12;
const command_query_information2: u8 = 0x22;
const command_set_information2: u8 = 0x23;
const command_locking_andx: u8 = 0x24;
const command_transaction: u8 = 0x25;
const command_echo: u8 = 0x2b;
const command_close_tree_disconnect: u8 = 0x2c;
const command_open_andx: u8 = 0x2d;
const command_read_andx: u8 = 0x2e;
const command_write_andx: u8 = 0x2f;
const command_transaction2: u8 = 0x32;
const command_find_close2: u8 = 0x34;
const command_tree_disconnect: u8 = 0x71;
const command_negotiate: u8 = 0x72;
const command_session_setup_andx: u8 = 0x73;
const command_logoff_andx: u8 = 0x74;
const command_tree_connect_andx: u8 = 0x75;
const command_query_information_disk: u8 = 0x80;
const command_nt_transact: u8 = 0xa0;
const command_nt_create_andx: u8 = 0xa2;
const command_nt_cancel: u8 = 0xa3;
const command_nt_rename: u8 = 0xa5;

const nt_transact_subcmd_ioctl: u16 = 2;
const ntioctl_fsctl_is_volume_mounted: u32 = 0x0009_0028;
const ntioctl_fsctl_get_reparse_point: u32 = 0x0009_00a8;

const rap_subcmd_netshareenum: u16 = 0;
const rap_subcmd_netsharegetinfo: u16 = 1;
const rap_subcmd_netservergetinfo: u16 = 13;
const rap_subcmd_netwkstagetinfo: u16 = 63;
const rap_subcmd_netserverenum2: u16 = 104;
const rap_noserver_type: u32 = 0x0040_1001;

const flag_reply: u8 = 0x80;
const flag_case_insensitive_paths: u8 = 0x08;
const flag_canonical_paths: u8 = 0x10;
const flag2_accept_long_path: u16 = 0x0001;
const flag2_use_long_path: u16 = 0x0040;
const flag2_nt_error: u16 = 0x4000;
const flag2_unicode: u16 = 0x8000;

const fileattr16_readonly: u16 = 0x0001;
const fileattr16_directory: u16 = 0x0010;
const openflag_target_is_dir: u16 = 0x0008;
const access_w: u16 = 1;
const access_rw: u16 = 2;
const openfunction_create_mask: u16 = 0x10;
const openfunction_open_mask: u16 = 0x0003;
const action_exist_opened: u32 = 1;
const action_no_exist_created: u32 = 2;
const action_exist_truncated: u32 = 3;

const transaction2_find_first2: u16 = 1;
const transaction2_find_next2: u16 = 2;
const transaction2_query_fs_information: u16 = 3;
const transaction2_query_path_information: u16 = 5;
const find_info_both_directory: u16 = 260;
const find2_flag_close: u16 = 0x0001;
const find2_flag_close_on_eos: u16 = 0x0002;
const locking_andx_large_files: u8 = 0x10;
const locking_andx_max_ranges: u16 = 16;

/// 服务端失败集合。
pub const Error = error{
    /// 内存不足。
    OutOfMemory,
    /// TCP 监听失败。
    Channel,
};

/// SMB 服务端配置。
pub const Config = struct {
    /// 共享名，缺省 `share`。
    share: []const u8 = "share",
    /// 映射的本地根目录，缺省 `.`。
    rootdir: []const u8 = ".",
    /// 可选的必需用户名；空表示不校验。
    user: []const u8 = "",
    /// 可选密码；空表示允许所有连接。
    password: []const u8 = "",
    /// 服务端认证域，缺省 `mydomain`。
    domain: []const u8 = "mydomain",
    /// 每个阶段的等待毫秒数。
    timeout_ms: u32 = 600_000,
    /// 是否允许写操作，缺省开。
    allow_put: bool = true,
    /// 输出阶段跟踪。
    verbose: bool = false,
    /// 输出报文十六进制。
    debug: bool = false,
    /// 是否使用裸 4 字节长度前缀（非 139 端口）。
    is_naked: bool = false,
    /// 跟踪/输出目标。
    trace: ?*std.Io.Writer = null,
    /// 可选允许客户端集合；null 表示全部允许。
    allowed_clients: ?*const ip_set.IpAddressSet = null,
};

const Failure = error{
    OutOfMemory,
    Channel,
    InvalidParameter,
    NotImplemented,
    NotSupported,
    BadName,
    BadPassword,
    BadShareName,
    InvalidName,
    BadFileId,
    FileNotFound,
    FileExists,
    AccessDenied,
    NotADirectory,
    NotAFile,
    NotAReparsePoint,
    DirectoryNotEmpty,
    QuotaExceeded,
    WriteProtected,
    BadData,
};

const OpenKind = enum {
    file,
    directory,
};

const OpenAccess = enum {
    none,
    read,
    write,
    read_write,
};

const OpenHandle = struct {
    id: u16,
    tree_id: u16,
    path: []u8,
    kind: OpenKind,
    access: OpenAccess,
    file: ?std.Io.File = null,
    offset: u64 = 0,
    delete_on_close: bool = false,
};

const SearchEntry = struct {
    name: []u8,
    attributes: u16,
    file_size: u64,
    file_time: u64,
};

const SearchState = struct {
    id: u16,
    tree_id: u16,
    entries: []SearchEntry,
    index: usize = 0,
};

const TreeState = struct {
    id: u16,
    is_ipc: bool,
};

const Request = struct {
    frame: []const u8,
    command: u8,
    flags: u8,
    flags2: u16,
    tree_id: u16,
    process_id: u32,
    user_id: u16,
    multiplex_id: u16,
    words: []const u8,
    data: []const u8,
    data_abs: usize,

    fn isUnicode(self: *const Request) bool {
        return (self.flags2 & flag2_unicode) != 0;
    }
};

const Response = struct {
    status: u32 = 0,
    words: []const u8 = &.{},
    data: []const u8 = &.{},
    user_id: ?u16 = null,
    tree_id: ?u16 = null,
    command: ?u8 = null,
};

/// 有状态 SMB/CIFS 服务端。
pub const Server = struct {
    /// 底层分配器；并发 `serve` 时通过内部锁包装使用。
    allocator: std.mem.Allocator,
    allocator_lock: std.atomic.Value(bool) = .init(false),
    config: Config,
    trace_lock: std.Io.Mutex = .init,

    /// 构造服务端。
    pub fn init(allocator: std.mem.Allocator, config: Config) Server {
        return .{
            .allocator = allocator,
            .config = config,
        };
    }

    /// 真实/假 TCP 多客户接受循环。
    pub fn serve(self: *Server, io: std.Io, server: anytype) Error!void {
        const AcceptResult = @TypeOf(server.accept());
        const Transport = switch (@typeInfo(AcceptResult)) {
            .error_union => |info| info.payload,
            else => AcceptResult,
        };
        var failed_oom = std.atomic.Value(bool).init(false);
        var group: std.Io.Group = .init;

        const Worker = struct {
            fn run(
                owner: *Server,
                worker_io: std.Io,
                transport: Transport,
                failed: *std.atomic.Value(bool),
            ) void {
                var client = transport;
                owner.serveConnection(worker_io, &client) catch {
                    failed.store(true, .release);
                };
                client.close();
            }
        };

        while (true) {
            const client = server.accept() catch |accept_error| switch (accept_error) {
                error.DataEnded => break,
                error.NotAvailable => continue,
                error.OutOfMemory => {
                    group.cancel(io);
                    return error.OutOfMemory;
                },
                else => {
                    group.cancel(io);
                    return error.Channel;
                },
            };
            group.concurrent(
                io,
                Worker.run,
                .{ self, io, client, &failed_oom },
            ) catch {
                Worker.run(self, io, client, &failed_oom);
            };
        }
        group.await(io) catch return error.Channel;
        if (failed_oom.load(.acquire)) return error.OutOfMemory;
    }

    /// 在单条已接受连接上服务 SMB 会话。
    pub fn serveConnection(
        self: *Server,
        io: std.Io,
        transport: anytype,
    ) error{OutOfMemory}!void {
        if (!self.clientAllowed(io, transport)) return;

        var state = SessionState.init(self, io);
        defer state.deinit(io);
        try state.run(io, transport);
    }

    fn clientAllowed(self: *Server, io: std.Io, transport: anytype) bool {
        const allowed = self.config.allowed_clients orelse return true;
        const remote_ip = transport.remoteIp() orelse return false;
        if (allowed.contains(remote_ip)) return true;

        if (self.config.trace) |writer| {
            self.trace_lock.lock(io) catch return false;
            defer self.trace_lock.unlock(io);
            var text: std.ArrayList(u8) = .empty;
            const allocator = self.threadSafeAllocator();
            defer text.deinit(allocator);
            remote_ip.writeText(allocator, &text) catch {};
            writer.print(
                "IP address {s} is not allowed\n",
                .{text.items},
            ) catch {};
            writer.flush() catch {};
        }
        return false;
    }

    fn threadSafeAllocator(self: *Server) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &thread_safe_allocator_vtable,
        };
    }

    fn lockAllocator(self: *Server) void {
        while (self.allocator_lock.cmpxchgWeak(
            false,
            true,
            .acquire,
            .monotonic,
        ) != null) {
            std.atomic.spinLoopHint();
        }
    }

    fn unlockAllocator(self: *Server) void {
        self.allocator_lock.store(false, .release);
    }
};

const thread_safe_allocator_vtable = std.mem.Allocator.VTable{
    .alloc = threadSafeAlloc,
    .resize = threadSafeResize,
    .remap = threadSafeRemap,
    .free = threadSafeFree,
};

fn serverFromAllocatorContext(context: *anyopaque) *Server {
    return @ptrCast(@alignCast(context));
}

fn threadSafeAlloc(
    context: *anyopaque,
    len: usize,
    alignment: std.mem.Alignment,
    ret_addr: usize,
) ?[*]u8 {
    const server = serverFromAllocatorContext(context);
    server.lockAllocator();
    defer server.unlockAllocator();
    return server.allocator.rawAlloc(len, alignment, ret_addr);
}

fn threadSafeResize(
    context: *anyopaque,
    memory: []u8,
    alignment: std.mem.Alignment,
    new_len: usize,
    ret_addr: usize,
) bool {
    const server = serverFromAllocatorContext(context);
    server.lockAllocator();
    defer server.unlockAllocator();
    return server.allocator.rawResize(
        memory,
        alignment,
        new_len,
        ret_addr,
    );
}

fn threadSafeRemap(
    context: *anyopaque,
    memory: []u8,
    alignment: std.mem.Alignment,
    new_len: usize,
    ret_addr: usize,
) ?[*]u8 {
    const server = serverFromAllocatorContext(context);
    server.lockAllocator();
    defer server.unlockAllocator();
    return server.allocator.rawRemap(
        memory,
        alignment,
        new_len,
        ret_addr,
    );
}

fn threadSafeFree(
    context: *anyopaque,
    memory: []u8,
    alignment: std.mem.Alignment,
    ret_addr: usize,
) void {
    const server = serverFromAllocatorContext(context);
    server.lockAllocator();
    defer server.unlockAllocator();
    server.allocator.rawFree(memory, alignment, ret_addr);
}

const SessionState = struct {
    server: *Server,
    io: std.Io,
    allocator: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    challenge: [8]u8,
    negotiated: bool = false,
    session_set: bool = false,
    user_id: u16 = 0,
    next_user_id: u16 = 1,
    next_tree_id: u16 = 2,
    next_file_id: u16 = 1,
    next_search_id: u16 = 1,
    trees: std.ArrayList(TreeState) = .empty,
    handles: std.ArrayList(OpenHandle) = .empty,
    searches: std.ArrayList(SearchState) = .empty,

    fn init(server: *Server, io: std.Io) SessionState {
        var challenge: [8]u8 = undefined;
        io.random(&challenge);
        return .{
            .server = server,
            .io = io,
            .allocator = server.threadSafeAllocator(),
            .arena = std.heap.ArenaAllocator.init(
                server.threadSafeAllocator(),
            ),
            .challenge = challenge,
        };
    }

    fn deinit(self: *SessionState, io: std.Io) void {
        self.closeAllHandles(io);
        self.handles.deinit(self.allocator);
        self.clearSearches();
        self.searches.deinit(self.allocator);
        self.trees.deinit(self.allocator);
        self.arena.deinit();
    }

    fn run(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
    ) error{OutOfMemory}!void {
        while (true) {
            _ = self.arena.reset(.retain_capacity);
            const maybe_frame = self.readFrame(transport) catch |frame_error| switch (frame_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return,
            };
            const frame = maybe_frame orelse continue;
            self.tracePacket("recv", frame) catch return;
            const request = parseRequest(frame) catch return;
            self.tracePhase(commandTraceName(request.command)) catch return;
            self.dispatch(io, transport, &request) catch |dispatch_error| switch (dispatch_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Channel => return,
                else => self.sendReply(
                    self.arena.allocator(),
                    transport,
                    &request,
                    .{ .status = failureStatus(dispatch_error) },
                ) catch |reply_error| switch (reply_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return,
                },
            };
        }
    }

    fn readFrame(
        self: *SessionState,
        transport: anytype,
    ) error{ OutOfMemory, Channel, Ended, Timeout, BadData }!?[]const u8 {
        var prefix: [netbios_header_len]u8 = undefined;
        try self.readExact(transport, &prefix);

        if (!self.server.config.is_naked and prefix[0] == 0x81) {
            if (prefix[1] != 0 or prefix[2] != 0 or prefix[3] != 68) {
                return error.BadData;
            }
            var session_request: [68]u8 = undefined;
            try self.readExact(transport, &session_request);
            transport.write(&.{ 0x82, 0, 0, 0 }) catch |write_error|
                return mapChannelError(write_error);
            return null;
        }
        if (!self.server.config.is_naked and prefix[0] != 0) {
            return error.BadData;
        }

        const length = std.mem.readInt(u32, &prefix, .big);
        if (length > 0x00ff_ffff or length < smb.SMB_HEADER_LEN + 3) {
            return error.BadData;
        }
        const frame = self.arena.allocator().alloc(u8, length) catch
            return error.OutOfMemory;
        try self.readExact(transport, frame);
        return frame;
    }

    fn readExact(
        self: *SessionState,
        transport: anytype,
        buffer: []u8,
    ) error{ OutOfMemory, Channel, Ended, Timeout }!void {
        var offset: usize = 0;
        while (offset < buffer.len) {
            const result = transport.read(
                buffer[offset..],
                self.server.config.timeout_ms,
            ) catch |read_error| return mapChannelError(read_error);
            switch (result) {
                .data => |bytes| {
                    if (bytes.len == 0) return error.Channel;
                    offset += bytes.len;
                },
                .ended => return error.Ended,
                .timeout => return error.Timeout,
            }
        }
    }

    fn dispatch(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        if (!self.server.config.allow_put and isWriteCommand(request.command)) {
            return error.WriteProtected;
        }
        if (self.findTree(request.tree_id)) |tree| {
            if (tree.is_ipc and !isIpcCommand(request.command)) {
                return error.NotSupported;
            }
        }

        switch (request.command) {
            command_negotiate => try self.handleNegotiate(
                io,
                transport,
                request,
            ),
            command_session_setup_andx => try self.handleSessionSetup(
                transport,
                request,
            ),
            command_tree_connect_andx => try self.handleTreeConnect(
                transport,
                request,
            ),
            command_tree_disconnect => try self.handleTreeDisconnect(
                io,
                transport,
                request,
            ),
            command_logoff_andx => try self.handleLogoff(
                io,
                transport,
                request,
            ),
            command_transaction => try self.handleTransaction(
                transport,
                request,
            ),
            command_echo => try self.handleEcho(transport, request),
            command_query_information_disk => try self.handleQueryDisk(
                transport,
                request,
            ),
            command_query_information => try self.handleQueryInformation(
                io,
                transport,
                request,
            ),
            command_set_information => try self.handleSetInformation(
                io,
                transport,
                request,
            ),
            command_create_directory => try self.handleCreateDirectory(
                io,
                transport,
                request,
            ),
            command_delete_directory => try self.handleDeleteDirectory(
                io,
                transport,
                request,
            ),
            command_create => try self.handleCreate(
                io,
                transport,
                request,
            ),
            command_create_temporary => try self.handleCreateTemporary(
                io,
                transport,
                request,
            ),
            command_create_new => try self.handleCreateNew(
                io,
                transport,
                request,
            ),
            command_check_directory => try self.handleCheckDirectory(
                io,
                transport,
                request,
            ),
            command_seek => try self.handleSeek(io, transport, request),
            command_query_information2 => try self.handleQueryInformation2(
                io,
                transport,
                request,
            ),
            command_set_information2 => try self.handleSetInformation2(
                transport,
                request,
            ),
            command_delete_file => try self.handleDeleteFile(
                io,
                transport,
                request,
            ),
            command_rename => try self.handleRename(io, transport, request),
            command_nt_rename => try self.handleNtRename(
                io,
                transport,
                request,
            ),
            command_open_andx => try self.handleOpenAndX(
                io,
                transport,
                request,
            ),
            command_nt_create_andx => try self.handleNtCreateAndX(
                io,
                transport,
                request,
            ),
            command_read_andx => try self.handleReadAndX(io, transport, request),
            command_write_andx => try self.handleWriteAndX(io, transport, request),
            command_close => try self.handleClose(io, transport, request),
            command_close_tree_disconnect => try self.handleCloseTreeDisconnect(
                io,
                transport,
                request,
            ),
            command_flush => try self.handleFlush(io, transport, request),
            command_locking_andx => try self.handleLockingAndX(
                transport,
                request,
            ),
            command_nt_transact => try self.handleNtTransact(
                transport,
                request,
            ),
            command_nt_cancel => try self.handleNtCancel(
                transport,
                request,
            ),
            command_transaction2 => try self.handleTransaction2(
                io,
                transport,
                request,
            ),
            command_find_close2 => try self.handleFindClose2(
                transport,
                request,
            ),
            else => return error.NotImplemented,
        }
    }

    fn sendReply(
        self: *SessionState,
        allocator: std.mem.Allocator,
        transport: anytype,
        request: *const Request,
        response: Response,
    ) Failure!void {
        var message: std.ArrayList(u8) = .empty;
        defer message.deinit(allocator);
        try message.appendSlice(allocator, &.{ 0xff, 'S', 'M', 'B' });
        message.append(allocator, response.command orelse request.command) catch
            return error.OutOfMemory;
        try appendU32Be(&message, allocator, response.status);
        message.append(
            allocator,
            flag_reply | flag_case_insensitive_paths |
                flag_canonical_paths,
        ) catch return error.OutOfMemory;
        try appendU16Le(
            &message,
            allocator,
            server_flags2_common |
                (request.flags2 & (flag2_unicode | flag2_nt_error)),
        );
        try appendU16Le(
            &message,
            allocator,
            @truncate(request.process_id >> 16),
        );
        message.appendNTimes(allocator, 0, 8) catch
            return error.OutOfMemory;
        try appendU16Le(&message, allocator, 0);
        try appendU16Le(
            &message,
            allocator,
            response.tree_id orelse request.tree_id,
        );
        try appendU16Le(
            &message,
            allocator,
            @truncate(request.process_id),
        );
        try appendU16Le(
            &message,
            allocator,
            response.user_id orelse request.user_id,
        );
        try appendU16Le(&message, allocator, request.multiplex_id);
        try appendCommandBody(
            &message,
            allocator,
            response.words,
            response.data,
        );
        try self.tracePacket("send", message.items);

        const framed = allocator.alloc(u8, message.items.len + 4) catch
            return error.OutOfMemory;
        std.mem.writeInt(
            u32,
            framed[0..4],
            @intCast(message.items.len),
            .big,
        );
        @memcpy(framed[4..], message.items);
        transport.write(framed) catch |write_error|
            return mapChannelError(write_error);
    }

    fn tracePhase(self: *SessionState, name: []const u8) Failure!void {
        if (!self.server.config.verbose) return;
        if (self.server.config.trace) |writer| {
            self.server.trace_lock.lock(self.io) catch
                return error.Channel;
            defer self.server.trace_lock.unlock(self.io);
            writer.print("Function {s}\n", .{name}) catch
                return error.Channel;
        }
    }

    fn tracePacket(
        self: *SessionState,
        direction: []const u8,
        packet: []const u8,
    ) Failure!void {
        if (!self.server.config.debug) return;
        if (self.server.config.trace) |writer| {
            self.server.trace_lock.lock(self.io) catch
                return error.Channel;
            defer self.server.trace_lock.unlock(self.io);
            writer.print("SMB {s}: ", .{direction}) catch
                return error.Channel;
            for (packet) |byte| {
                writer.print("{x:0>2}", .{byte}) catch
                    return error.Channel;
            }
            writer.writeByte('\n') catch return error.Channel;
        }
    }

    fn handleNegotiate(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        if (self.negotiated or
            std.mem.indexOf(u8, request.data, "NT LM 0.12") == null)
        {
            return error.InvalidParameter;
        }
        self.negotiated = true;

        const allocator = self.arena.allocator();
        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendU16Le(&words, allocator, 0);
        words.append(allocator, security_mode) catch
            return error.OutOfMemory;
        try appendU16Le(&words, allocator, 1);
        try appendU16Le(&words, allocator, 1);
        try appendU32Le(&words, allocator, max_message_size);
        try appendU32Le(&words, allocator, 65_536);
        try appendU32Le(&words, allocator, 0);
        try appendU32Le(&words, allocator, server_capabilities);
        try appendU64Le(&words, allocator, currentFiletime(io));
        try appendU16Le(&words, allocator, 0);
        words.append(allocator, 8) catch return error.OutOfMemory;

        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        data.appendSlice(allocator, &self.challenge) catch
            return error.OutOfMemory;
        appendUtf16Plain(
            &data,
            allocator,
            self.server.config.domain,
        ) catch return error.OutOfMemory;

        try self.sendReply(allocator, transport, request, .{
            .words = words.items,
            .data = data.items,
        });
    }

    fn handleSessionSetup(
        self: *SessionState,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        if (!self.negotiated or request.words.len < 26) {
            return error.InvalidParameter;
        }
        const allocator = self.arena.allocator();
        const params = request.words[4..];
        const password_len = readU16Le(params, 10);
        const unicode_password_len = readU16Le(params, 12);
        if (@as(usize, password_len) + unicode_password_len >
            request.data.len)
        {
            return error.BadData;
        }

        const password = request.data[0..password_len];
        const unicode_password = request.data[password_len..][0..unicode_password_len];
        if (self.server.config.password.len != 0) {
            var cursor = StringCursor{
                .data = request.data,
                .abs_base = request.data_abs,
                .offset = password_len + unicode_password_len,
            };
            const supplied_user = cursor.takeRaw(
                allocator,
                request.isUnicode(),
                false,
            ) catch return error.BadPassword;
            if (self.server.config.user.len != 0 and
                !std.ascii.eqlIgnoreCase(
                    supplied_user,
                    self.server.config.user,
                ))
            {
                return error.BadPassword;
            }
            if (!try self.verifyAuthentication(
                supplied_user,
                password,
                unicode_password,
            )) return error.BadPassword;
        }

        self.user_id = self.allocateSessionId();
        self.session_set = true;

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendAndxHeader(&words, allocator);
        try appendU16Le(&words, allocator, 0);

        const data_start = smb.SMB_HEADER_LEN + 1 + words.items.len + 2;
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        try appendRawString(
            &data,
            allocator,
            data_start,
            "Netwox",
            request.isUnicode(),
        );
        try appendRawString(
            &data,
            allocator,
            data_start,
            "Netwox",
            request.isUnicode(),
        );
        try appendRawString(
            &data,
            allocator,
            data_start,
            self.server.config.domain,
            request.isUnicode(),
        );

        try self.sendReply(allocator, transport, request, .{
            .words = words.items,
            .data = data.items,
            .user_id = self.user_id,
        });
    }

    fn verifyAuthentication(
        self: *SessionState,
        supplied_user: []const u8,
        password: []const u8,
        unicode_password: []const u8,
    ) Failure!bool {
        const configured = self.server.config.password;
        const lm_hash = smb.lmHash(configured);
        const expected_lm = smb.challengeResponse(self.challenge, lm_hash);
        if (std.mem.eql(u8, password, &expected_lm)) return true;

        const ntlm_hash = smb.ntlmV1Hash(configured);
        const expected_ntlm1 = smb.challengeResponse(
            self.challenge,
            ntlm_hash,
        );
        if (std.mem.eql(u8, password, &expected_ntlm1) or
            std.mem.eql(u8, unicode_password, &expected_ntlm1))
        {
            return true;
        }

        if (unicode_password.len > 16) {
            var client_challenge: [8]u8 = @splat(0);
            if (password.len >= 8) {
                @memcpy(
                    &client_challenge,
                    password[password.len - 8 ..],
                );
            }
            const result = smb.ntlmV2ResponsesWithBlob(
                self.arena.allocator(),
                self.challenge,
                supplied_user,
                configured,
                self.server.config.domain,
                unicode_password[16..],
                client_challenge,
            ) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return false,
            };
            if (std.mem.eql(u8, password, &result.lm_response) or
                std.mem.eql(u8, unicode_password, result.ntlm_response))
            {
                return true;
            }
        }
        return false;
    }

    fn handleTreeConnect(
        self: *SessionState,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        if (!self.session_set or request.words.len < 8) {
            return error.InvalidParameter;
        }
        const allocator = self.arena.allocator();
        const params = request.words[4..];
        const password_len = readU16Le(params, 2);
        if (password_len > request.data.len) return error.BadData;

        var cursor = StringCursor{
            .data = request.data,
            .abs_base = request.data_abs,
            .offset = password_len,
        };
        const path = cursor.takeRaw(
            allocator,
            request.isUnicode(),
            false,
        ) catch return error.BadShareName;
        if (path.len < 2 or path[0] != '\\' or path[1] != '\\') {
            return error.BadShareName;
        }
        const rest = path[2..];
        const separator = std.mem.indexOfScalar(u8, rest, '\\') orelse
            return error.BadShareName;
        const share = rest[separator + 1 ..];

        const is_ipc = std.ascii.eqlIgnoreCase(share, "IPC$");
        if (!is_ipc and self.server.config.share.len != 0 and
            !std.ascii.eqlIgnoreCase(share, self.server.config.share))
        {
            return error.BadShareName;
        }

        const tree_id = self.allocateTreeId();
        self.trees.append(self.allocator, .{
            .id = tree_id,
            .is_ipc = is_ipc,
        }) catch return error.OutOfMemory;

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendAndxHeader(&words, allocator);
        if (!is_ipc) try appendU16Le(&words, allocator, 0);

        const data_start = smb.SMB_HEADER_LEN + 1 + words.items.len + 2;
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        if (is_ipc) {
            data.appendSlice(allocator, "IPC\x00") catch
                return error.OutOfMemory;
        } else {
            data.appendSlice(allocator, "A:\x00") catch
                return error.OutOfMemory;
            try appendRawString(
                &data,
                allocator,
                data_start,
                fake_fs_type,
                request.isUnicode(),
            );
        }

        try self.sendReply(allocator, transport, request, .{
            .words = words.items,
            .data = data.items,
            .tree_id = tree_id,
        });
    }

    fn handleTreeDisconnect(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        const tree_index = self.findTreeIndex(request.tree_id) orelse
            return error.InvalidParameter;
        self.closeHandlesForTree(io, request.tree_id);
        self.clearSearchesForTree(request.tree_id);
        _ = self.trees.orderedRemove(tree_index);
        try self.sendReply(
            self.arena.allocator(),
            transport,
            request,
            .{},
        );
    }

    fn handleLogoff(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        if (!self.session_set) return error.InvalidParameter;
        self.closeAllHandles(io);
        self.clearSearches();
        self.trees.clearRetainingCapacity();
        self.session_set = false;
        self.user_id = 0;

        const allocator = self.arena.allocator();
        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendAndxHeader(&words, allocator);
        try self.sendReply(allocator, transport, request, .{
            .words = words.items,
        });
    }

    fn handleTransaction(
        self: *SessionState,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len < 28) return error.InvalidParameter;
        const setup_count = request.words[26];
        if (request.words.len != 28 + @as(usize, setup_count) * 2) {
            return error.InvalidParameter;
        }
        if (setup_count != 0) return error.NotImplemented;
        const parameter_count = readU16Le(request.words, 18);
        const parameter_offset = readU16Le(request.words, 20);
        const parameter = try absoluteFrameSlice(
            request.frame,
            parameter_offset,
            parameter_count,
        );
        if (parameter.len < 2) return error.BadData;
        const subcommand = readU16Le(parameter, 0);
        const allocator = self.arena.allocator();
        var cursor = RapCursor{ .data = parameter, .offset = 2 };
        _ = try cursor.takeCString();
        _ = try cursor.takeCString();

        var para: std.ArrayList(u8) = .empty;
        defer para.deinit(allocator);
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        const configured_share = if (self.server.config.share.len == 0)
            "share"
        else
            self.server.config.share;

        switch (subcommand) {
            rap_subcmd_netshareenum => {
                if (try cursor.takeU16() != 1) return error.BadData;
                _ = try cursor.takeU16();
                try appendRapCounts(&para, allocator, 2, 2);
                try buildShareEnumData(
                    &data,
                    allocator,
                    configured_share,
                );
            },
            rap_subcmd_netsharegetinfo => {
                const requested_share = try cursor.takeCString();
                if (try cursor.takeU16() != 1) return error.BadData;
                _ = try cursor.takeU16();
                if (!std.ascii.eqlIgnoreCase(
                    requested_share,
                    configured_share,
                )) {
                    return error.BadShareName;
                }
                try appendFixedAsciiName(
                    &data,
                    allocator,
                    configured_share,
                    14,
                );
                try appendU16Le(&data, allocator, 0);
                try appendU16Le(&data, allocator, 20);
                try appendU16Le(&data, allocator, 0);
                data.appendSlice(allocator, "Netwox share\x00") catch
                    return error.OutOfMemory;
                try appendRapAvailable(&para, allocator, data.items.len);
            },
            rap_subcmd_netservergetinfo => {
                if (try cursor.takeU16() != 1) return error.BadData;
                _ = try cursor.takeU16();
                try appendFixedAsciiName(
                    &data,
                    allocator,
                    "server",
                    16,
                );
                data.appendSlice(allocator, &.{ 4, 0 }) catch
                    return error.OutOfMemory;
                try appendU32Le(&data, allocator, rap_noserver_type);
                try appendU16Le(&data, allocator, 26);
                try appendU16Le(&data, allocator, 0);
                data.appendSlice(allocator, "Netwox server\x00") catch
                    return error.OutOfMemory;
                try appendRapAvailable(&para, allocator, data.items.len);
            },
            rap_subcmd_netwkstagetinfo => {
                if (try cursor.takeU16() != 10) return error.BadData;
                _ = try cursor.takeU16();
                try appendU16Le(&data, allocator, 22);
                try appendU16Le(&data, allocator, 0);
                try appendU16Le(&data, allocator, 29);
                try appendU16Le(&data, allocator, 0);
                try appendU16Le(&data, allocator, 30);
                try appendU16Le(&data, allocator, 0);
                data.appendSlice(allocator, &.{ 4, 0 }) catch
                    return error.OutOfMemory;
                try appendU16Le(&data, allocator, 31);
                try appendU16Le(&data, allocator, 0);
                try appendU16Le(&data, allocator, 32);
                try appendU16Le(&data, allocator, 0);
                data.appendSlice(
                    allocator,
                    "server\x00\x00\x00\x00\x00",
                ) catch return error.OutOfMemory;
                try appendRapAvailable(&para, allocator, data.items.len);
            },
            rap_subcmd_netserverenum2 => {
                if (try cursor.takeU16() != 1) return error.BadData;
                _ = try cursor.takeU16();
                _ = try cursor.takeU32();
                try appendRapCounts(&para, allocator, 1, 1);
                try appendFixedAsciiName(
                    &data,
                    allocator,
                    "server",
                    16,
                );
                data.appendSlice(allocator, &.{ 4, 0 }) catch
                    return error.OutOfMemory;
                try appendU32Le(&data, allocator, rap_noserver_type);
                try appendU32Le(&data, allocator, 26);
                data.appendSlice(allocator, "Netwox server\x00") catch
                    return error.OutOfMemory;
            },
            else => return error.NotImplemented,
        }

        try self.sendTransactionReply(
            allocator,
            transport,
            request,
            para.items,
            data.items,
        );
    }

    fn handleEcho(
        self: *SessionState,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        if (!self.session_set or request.words.len < 2) {
            return error.InvalidParameter;
        }
        const count = readU16Le(request.words, 0);
        if (count > 16) return error.InvalidParameter;
        const allocator = self.arena.allocator();
        var number: u16 = 1;
        while (number <= count) : (number += 1) {
            var words: [2]u8 = undefined;
            std.mem.writeInt(u16, &words, number, .little);
            try self.sendReply(allocator, transport, request, .{
                .words = &words,
                .data = request.data,
            });
        }
    }

    fn handleQueryDisk(
        self: *SessionState,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        const allocator = self.arena.allocator();
        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendU16Le(&words, allocator, fake_fs_total_units);
        try appendU16Le(&words, allocator, fake_fs_sectors_per_unit);
        try appendU16Le(&words, allocator, fake_fs_bytes_per_sector);
        try appendU16Le(&words, allocator, fake_fs_free_units);
        try self.sendReply(allocator, transport, request, .{
            .words = words.items,
        });
    }

    fn handleQueryInformation(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        const allocator = self.arena.allocator();
        const smb_path = try self.decodeRequestPath(
            allocator,
            request,
            0,
        );
        const real_path = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            smb_path,
        );
        const stat = try statPath(io, real_path);

        const attributes: u16 =
            (if (stat.kind == .directory) fileattr16_directory else 0) |
            (if (!self.server.config.allow_put) fileattr16_readonly else 0);
        const mtime = unixSecondsFromNanoseconds(stat.mtime.nanoseconds);
        const file_size: u32 = if (stat.kind == .directory)
            0
        else
            @truncate(stat.size);

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendU16Le(&words, allocator, attributes);
        try appendU32Le(&words, allocator, mtime);
        try appendU32Le(&words, allocator, file_size);
        try words.appendNTimes(allocator, 0, 10);
        try self.sendReply(allocator, transport, request, .{
            .words = words.items,
        });
    }

    fn handleSetInformation(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        const allocator = self.arena.allocator();
        const smb_path = try self.decodeRequestPath(allocator, request, 0);
        const real_path = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            smb_path,
        );
        _ = try statPath(io, real_path);
        try self.sendReply(allocator, transport, request, .{});
    }

    fn handleCreateDirectory(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (!self.server.config.allow_put) return error.WriteProtected;
        const allocator = self.arena.allocator();
        const smb_path = try self.decodeRequestPath(allocator, request, 0);
        const real_path = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            smb_path,
        );
        std.Io.Dir.cwd().createDir(
            io,
            real_path,
            .default_dir,
        ) catch |create_error| return mapFilesystemError(create_error);
        try self.sendReply(allocator, transport, request, .{});
    }

    fn handleDeleteDirectory(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (!self.server.config.allow_put) return error.WriteProtected;
        const allocator = self.arena.allocator();
        const smb_path = try self.decodeRequestPath(allocator, request, 0);
        if (isSmbRootPath(smb_path)) return error.AccessDenied;
        const real_path = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            smb_path,
        );
        std.Io.Dir.cwd().deleteDir(io, real_path) catch |delete_error|
            return mapFilesystemError(delete_error);
        try self.sendReply(allocator, transport, request, .{});
    }

    fn handleDeleteFile(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (!self.server.config.allow_put) return error.WriteProtected;
        const allocator = self.arena.allocator();
        const smb_path = try self.decodeRequestPath(allocator, request, 0);
        const real_path = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            smb_path,
        );
        std.Io.Dir.cwd().deleteFile(io, real_path) catch |delete_error|
            return mapFilesystemError(delete_error);
        try self.sendReply(allocator, transport, request, .{});
    }

    fn handleRename(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (!self.server.config.allow_put) return error.WriteProtected;
        if (request.words.len < 2) return error.BadData;
        const allocator = self.arena.allocator();
        var cursor = StringCursor{
            .data = request.data,
            .abs_base = request.data_abs,
            .offset = 0,
        };
        const old_name = try cursor.takeBufferPath(allocator);
        const new_name = try cursor.takeBufferPath(allocator);
        if (isSmbRootPath(old_name) or isSmbRootPath(new_name)) {
            return error.AccessDenied;
        }
        const real_old = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            old_name,
        );
        const real_new = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            new_name,
        );
        std.Io.Dir.cwd().rename(
            real_old,
            std.Io.Dir.cwd(),
            real_new,
            io,
        ) catch |rename_error| return mapFilesystemError(rename_error);
        try self.sendReply(allocator, transport, request, .{});
    }

    fn handleCreate(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (!self.server.config.allow_put) return error.WriteProtected;
        if (request.words.len < 6) return error.InvalidParameter;
        const allocator = self.arena.allocator();
        const smb_path = try self.decodeRequestPath(allocator, request, 0);
        const real_path = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            smb_path,
        );
        const existing = try statPathOptional(io, real_path);
        const file: ?std.Io.File = if (existing) |stat| blk: {
            if (stat.kind == .directory) return error.NotAFile;
            break :blk try openExistingFile(
                io,
                real_path,
                .read_write,
                true,
            );
        } else try createRegularFile(
            io,
            real_path,
            .read_write,
            false,
            false,
        );
        const file_id = try self.registerHandle(
            request.tree_id,
            real_path,
            .file,
            .read_write,
            file,
            false,
        );
        var words: [2]u8 = undefined;
        std.mem.writeInt(u16, &words, file_id, .little);
        try self.sendReply(allocator, transport, request, .{
            .words = &words,
        });
    }

    fn handleCreateNew(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (!self.server.config.allow_put) return error.WriteProtected;
        if (request.words.len < 6) return error.InvalidParameter;
        const allocator = self.arena.allocator();
        const smb_path = try self.decodeRequestPath(allocator, request, 0);
        const real_path = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            smb_path,
        );
        const file = try createRegularFile(
            io,
            real_path,
            .read_write,
            true,
            false,
        );
        const file_id = try self.registerHandle(
            request.tree_id,
            real_path,
            .file,
            .read_write,
            file,
            false,
        );
        var words: [2]u8 = undefined;
        std.mem.writeInt(u16, &words, file_id, .little);
        try self.sendReply(allocator, transport, request, .{
            .words = &words,
        });
    }

    fn handleCreateTemporary(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (!self.server.config.allow_put) return error.WriteProtected;
        if (request.words.len < 6) return error.InvalidParameter;
        const allocator = self.arena.allocator();
        const smb_dir = try self.decodeRequestPath(allocator, request, 0);
        const real_dir = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            smb_dir,
        );
        const dir_stat = try statPath(io, real_dir);
        if (dir_stat.kind != .directory) return error.NotADirectory;

        var attempts: usize = 0;
        while (attempts < 16) : (attempts += 1) {
            var random: [8]u8 = undefined;
            io.random(&random);
            var name_buffer: [32]u8 = undefined;
            const temp_name = std.fmt.bufPrint(
                &name_buffer,
                "~smbtmp-{x:0>16}.tmp",
                .{std.mem.readInt(u64, &random, .native)},
            ) catch return error.OutOfMemory;
            const real_temp = std.fs.path.join(
                allocator,
                &.{ real_dir, temp_name },
            ) catch return error.OutOfMemory;
            const file_result = std.Io.Dir.cwd().createFile(
                io,
                real_temp,
                .{
                    .read = true,
                    .truncate = false,
                    .exclusive = true,
                    .permissions = std.Io.File.Permissions.fromMode(
                        0o600,
                    ),
                },
            ) catch |create_error| {
                allocator.free(real_temp);
                if (create_error == error.PathAlreadyExists) continue;
                return mapFilesystemError(create_error);
            };
            const file_id = self.registerHandle(
                request.tree_id,
                real_temp,
                .file,
                .read_write,
                file_result,
                false,
            ) catch |register_error| {
                std.Io.Dir.cwd().deleteFile(io, real_temp) catch {};
                allocator.free(real_temp);
                return register_error;
            };
            allocator.free(real_temp);

            var words: std.ArrayList(u8) = .empty;
            defer words.deinit(allocator);
            try appendU16Le(&words, allocator, file_id);

            var returned_path: std.ArrayList(u8) = .empty;
            defer returned_path.deinit(allocator);
            var segments = std.mem.tokenizeAny(u8, smb_dir, "/\\");
            while (segments.next()) |segment| {
                try returned_path.append(allocator, '\\');
                returned_path.appendSlice(allocator, segment) catch
                    return error.OutOfMemory;
            }
            try returned_path.append(allocator, '\\');
            returned_path.appendSlice(allocator, temp_name) catch
                return error.OutOfMemory;

            const data_start_abs = smb.SMB_HEADER_LEN + 1 +
                words.items.len + 2;
            var data: std.ArrayList(u8) = .empty;
            defer data.deinit(allocator);
            data.append(
                allocator,
                if (request.isUnicode()) 0x05 else 0x04,
            ) catch return error.OutOfMemory;
            try appendRawString(
                &data,
                allocator,
                data_start_abs,
                returned_path.items,
                request.isUnicode(),
            );
            try self.sendReply(allocator, transport, request, .{
                .words = words.items,
                .data = data.items,
            });
            return;
        }
        return error.FileExists;
    }

    fn handleCheckDirectory(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        const allocator = self.arena.allocator();
        const smb_path = try self.decodeRequestPath(allocator, request, 0);
        const real_path = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            smb_path,
        );
        const stat = try statPath(io, real_path);
        if (stat.kind != .directory) return error.NotADirectory;
        try self.sendReply(allocator, transport, request, .{});
    }

    fn handleSeek(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len < 8) return error.InvalidParameter;
        const file_id = readU16Le(request.words, 0);
        const seek_type = readU16Le(request.words, 2);
        const raw_offset = readU32Le(request.words, 4);
        const offset: i64 = @as(i32, @bitCast(raw_offset));
        const handle = try self.findHandle(request.tree_id, file_id);
        if (handle.kind != .file or handle.access == .none) {
            return error.BadFileId;
        }
        const file = handle.file orelse return error.BadFileId;
        const base: u64 = switch (seek_type) {
            0 => 0,
            1 => handle.offset,
            2 => (file.stat(io) catch return error.FileNotFound).size,
            else => return error.NotImplemented,
        };
        const new_offset: u64 = if (offset >= 0)
            std.math.add(u64, base, @intCast(offset)) catch
                return error.FileNotFound
        else blk: {
            const magnitude: u64 = @intCast(-offset);
            if (magnitude > base) return error.FileNotFound;
            break :blk base - magnitude;
        };
        if (new_offset > std.math.maxInt(u32)) return error.FileNotFound;
        handle.offset = new_offset;
        var words: [4]u8 = undefined;
        std.mem.writeInt(u32, &words, @intCast(new_offset), .little);
        try self.sendReply(
            self.arena.allocator(),
            transport,
            request,
            .{ .words = &words },
        );
    }

    fn handleQueryInformation2(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len < 2) return error.InvalidParameter;
        const handle = try self.findHandle(
            request.tree_id,
            readU16Le(request.words, 0),
        );
        if (handle.kind != .file) return error.BadFileId;
        const stat = try statPath(io, handle.path);
        const dos = dosTimestamp(
            unixSecondsFromNanoseconds(stat.mtime.nanoseconds),
        );
        const attributes: u16 =
            (if (!self.server.config.allow_put) fileattr16_readonly else 0);
        const allocator = self.arena.allocator();
        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendDosTimestamp(&words, allocator, dos);
        try appendDosTimestamp(&words, allocator, dos);
        try appendDosTimestamp(&words, allocator, dos);
        try appendU32Le(&words, allocator, @truncate(stat.size));
        try appendU32Le(&words, allocator, @truncate(stat.size));
        try appendU16Le(&words, allocator, attributes);
        try self.sendReply(allocator, transport, request, .{
            .words = words.items,
        });
    }

    fn handleSetInformation2(
        self: *SessionState,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len < 14) return error.InvalidParameter;
        const handle = try self.findHandle(
            request.tree_id,
            readU16Le(request.words, 0),
        );
        if (handle.kind != .file) return error.BadFileId;
        try self.sendReply(
            self.arena.allocator(),
            transport,
            request,
            .{},
        );
    }

    fn handleNtRename(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (!self.server.config.allow_put) return error.WriteProtected;
        if (request.words.len < 8) return error.InvalidParameter;
        const allocator = self.arena.allocator();
        var cursor = StringCursor{
            .data = request.data,
            .abs_base = request.data_abs,
            .offset = 0,
        };
        const old_name = try cursor.takeBufferPath(allocator);
        const new_name = try cursor.takeBufferPath(allocator);
        if (isSmbRootPath(old_name) or isSmbRootPath(new_name)) {
            return error.AccessDenied;
        }
        const real_old = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            old_name,
        );
        const real_new = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            new_name,
        );
        std.Io.Dir.cwd().rename(
            real_old,
            std.Io.Dir.cwd(),
            real_new,
            io,
        ) catch |rename_error| return mapFilesystemError(rename_error);
        try self.sendReply(allocator, transport, request, .{});
    }

    fn handleOpenAndX(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len < 30) {
            return error.InvalidParameter;
        }
        const allocator = self.arena.allocator();
        const params = request.words[4..];
        const open_flags = readU16Le(params, 0);
        const desired_access = readU16Le(params, 2);
        const open_function = readU16Le(params, 12);
        const target_is_directory =
            (open_flags & openflag_target_is_dir) != 0;
        const access: OpenAccess = switch (desired_access & 0x0007) {
            0, 3 => .read,
            1 => .write,
            2 => .read_write,
            else => return error.NotSupported,
        };
        if ((access == .write or access == .read_write) and
            !self.server.config.allow_put)
        {
            return error.WriteProtected;
        }

        const smb_path = try self.decodeRequestPath(
            allocator,
            request,
            0,
        );
        const real_path = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            smb_path,
        );
        const existing = try statPathOptional(io, real_path);
        const create_if_missing =
            (open_function & openfunction_create_mask) != 0;
        const existing_operation = open_function & openfunction_open_mask;

        var kind: OpenKind = .file;
        var file: ?std.Io.File = null;
        var action: u32 = action_exist_opened;
        var file_size: u64 = 0;
        var mtime_unix: u32 = 0;

        if (existing) |stat| {
            if (stat.kind == .directory) {
                if (!target_is_directory) return error.NotAFile;
                kind = .directory;
                if (existing_operation == 0) return error.FileExists;
                action = action_exist_opened;
                mtime_unix = unixSecondsFromNanoseconds(
                    stat.mtime.nanoseconds,
                );
            } else {
                if (target_is_directory) return error.NotADirectory;
                if (existing_operation == 0) return error.FileExists;
                const truncate = existing_operation == 2;
                file = try openExistingFile(
                    io,
                    real_path,
                    access,
                    truncate,
                );
                action = if (truncate)
                    action_exist_truncated
                else
                    action_exist_opened;
                const after = try statPath(io, real_path);
                file_size = after.size;
                mtime_unix = unixSecondsFromNanoseconds(
                    after.mtime.nanoseconds,
                );
            }
        } else {
            if (!create_if_missing) return error.FileNotFound;
            if (target_is_directory) {
                std.Io.Dir.cwd().createDir(
                    io,
                    real_path,
                    .default_dir,
                ) catch |create_error|
                    return mapFilesystemError(create_error);
                kind = .directory;
                action = action_no_exist_created;
                mtime_unix = currentUnixSeconds(io);
            } else {
                file = std.Io.Dir.cwd().createFile(
                    io,
                    real_path,
                    .{
                        .read = access != .write,
                        .truncate = true,
                        .permissions = std.Io.File.Permissions.fromMode(
                            0o600,
                        ),
                    },
                ) catch |create_error|
                    return mapFilesystemError(create_error);
                action = action_no_exist_created;
                mtime_unix = currentUnixSeconds(io);
            }
        }

        const file_id = try self.registerHandle(
            request.tree_id,
            real_path,
            kind,
            access,
            file,
            false,
        );

        const attributes: u16 =
            (if (kind == .directory) fileattr16_directory else 0) |
            (if (!self.server.config.allow_put) fileattr16_readonly else 0);
        const access_bits: u16 = switch (access) {
            .none, .read => 0,
            .write => access_w,
            .read_write => access_rw,
        };

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendAndxHeader(&words, allocator);
        try appendU16Le(&words, allocator, file_id);
        try appendU16Le(&words, allocator, attributes);
        try appendU32Le(&words, allocator, mtime_unix);
        try appendU32Le(&words, allocator, @truncate(file_size));
        try appendU16Le(&words, allocator, 0x1000 | access_bits);
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, 0);
        try appendU32Le(&words, allocator, action);
        try appendU32Le(&words, allocator, 0);

        try self.sendReply(allocator, transport, request, .{
            .words = words.items,
        });
    }

    fn handleNtCreateAndX(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len != 48) return error.InvalidParameter;
        const allocator = self.arena.allocator();
        const params = request.words[4..];
        const open_flags = readU32Le(params, 3);
        const access_mask = readU32Le(params, 11);
        const create_function = readU32Le(params, 31);
        const create_options = readU32Le(params, 35);

        const wants_read = (access_mask & (0x0001 | 0x0020)) != 0;
        const wants_write = (access_mask & (0x0002 | 0x0004)) != 0;
        const access: OpenAccess = if (wants_read and wants_write)
            .read_write
        else if (wants_read)
            .read
        else if (wants_write)
            .write
        else
            .none;
        if (wants_write and !self.server.config.allow_put) {
            return error.WriteProtected;
        }
        const delete_on_close = (create_options & 0x1000) != 0;
        if (delete_on_close and !self.server.config.allow_put) {
            return error.WriteProtected;
        }

        const Target = enum { any, file, directory };
        var target: Target = .any;
        if ((open_flags & 0x0008) != 0) target = .directory;
        if ((create_options & 0x0001) != 0) target = .directory;
        if ((create_options & 0x0040) != 0) target = .file;

        const smb_path = try self.decodeRawRequestPath(
            allocator,
            request,
            0,
        );
        const real_path = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            smb_path,
        );
        const existing = try statPathOptional(io, real_path);

        var kind: OpenKind = .file;
        var file: ?std.Io.File = null;
        var action: u32 = action_exist_opened;

        if (existing) |stat| {
            if (stat.kind == .directory) {
                if (target == .file) return error.NotAFile;
                switch (create_function) {
                    1, 3 => {
                        kind = .directory;
                        action = action_exist_opened;
                    },
                    0, 2, 4, 5 => return error.FileExists,
                    else => return error.NotImplemented,
                }
            } else {
                if (target == .directory) return error.NotADirectory;
                switch (create_function) {
                    0, 4, 5 => {
                        if (access != .none) {
                            file = try openExistingFile(
                                io,
                                real_path,
                                access,
                                true,
                            );
                        }
                        action = action_exist_truncated;
                    },
                    1, 3 => {
                        if (access != .none) {
                            file = try openExistingFile(
                                io,
                                real_path,
                                access,
                                false,
                            );
                        }
                        action = action_exist_opened;
                    },
                    2 => return error.FileExists,
                    else => return error.NotImplemented,
                }
            }
        } else {
            const create_allowed = switch (create_function) {
                0, 2, 3, 5 => true,
                1, 4 => false,
                else => return error.NotImplemented,
            };
            if (!create_allowed) return error.FileNotFound;
            if (target == .directory) {
                std.Io.Dir.cwd().createDir(
                    io,
                    real_path,
                    .default_dir,
                ) catch |create_error|
                    return mapFilesystemError(create_error);
                kind = .directory;
            } else {
                file = try createRegularFile(
                    io,
                    real_path,
                    access,
                    false,
                    true,
                );
            }
            action = action_no_exist_created;
        }

        const file_id = try self.registerHandle(
            request.tree_id,
            real_path,
            kind,
            access,
            file,
            delete_on_close,
        );
        const stat = try statPath(io, real_path);
        const timestamp = filetimeFromNanoseconds(stat.mtime.nanoseconds);
        const attributes: u32 =
            (if (kind == .directory) @as(u32, 0x10) else 0) |
            (if (!self.server.config.allow_put) @as(u32, 0x01) else 0);
        const file_size: u64 = if (kind == .directory) 0 else stat.size;

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendAndxHeader(&words, allocator);
        words.append(allocator, 0) catch return error.OutOfMemory;
        try appendU16Le(&words, allocator, file_id);
        try appendU32Le(&words, allocator, action);
        try appendU64Le(&words, allocator, timestamp);
        try appendU64Le(&words, allocator, timestamp);
        try appendU64Le(&words, allocator, timestamp);
        try appendU64Le(&words, allocator, timestamp);
        try appendU32Le(&words, allocator, attributes);
        try appendU64Le(&words, allocator, file_size);
        try appendU64Le(&words, allocator, file_size);
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, 0);
        words.append(
            allocator,
            if (kind == .directory) 1 else 0,
        ) catch return error.OutOfMemory;
        try self.sendReply(allocator, transport, request, .{
            .words = words.items,
        });
    }

    fn handleReadAndX(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len < 20) {
            return error.InvalidParameter;
        }
        const allocator = self.arena.allocator();
        const params = request.words[4..];
        const file_id = readU16Le(params, 0);
        const offset_low = readU32Le(params, 2);
        const max_size = readU16Le(params, 6);
        const offset_high: u32 = if (params.len >= 20)
            readU32Le(params, 16)
        else
            0;
        const offset = @as(u64, offset_low) |
            (@as(u64, offset_high) << 32);

        const handle = try self.findHandle(
            request.tree_id,
            file_id,
        );
        if (handle.kind != .file or
            handle.access == .none or handle.access == .write)
        {
            return error.BadFileId;
        }
        const file = handle.file orelse return error.BadFileId;
        const buffer = allocator.alloc(u8, max_size) catch
            return error.OutOfMemory;
        const read_size = file.readPositionalAll(
            io,
            buffer,
            offset,
        ) catch |read_error| return mapFilesystemError(read_error);

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendAndxHeader(&words, allocator);
        try appendU16Le(
            &words,
            allocator,
            if (read_size == 0) 0 else 0xffff,
        );
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, @intCast(read_size));
        try appendU16Le(
            &words,
            allocator,
            if (read_size == 0) 0 else 60,
        );
        try words.appendNTimes(allocator, 0, 10);

        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        if (read_size != 0) {
            data.append(allocator, 0) catch return error.OutOfMemory;
            data.appendSlice(
                allocator,
                buffer[0..read_size],
            ) catch return error.OutOfMemory;
        }
        try self.sendReply(allocator, transport, request, .{
            .words = words.items,
            .data = data.items,
        });
    }

    fn handleWriteAndX(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len < 24) {
            return error.InvalidParameter;
        }
        if (!self.server.config.allow_put) return error.WriteProtected;
        const allocator = self.arena.allocator();
        const params = request.words[4..];
        const file_id = readU16Le(params, 0);
        const offset_low = readU32Le(params, 2);
        const data_size = readU16Le(params, 16);
        const data_offset = readU16Le(params, 18);
        const offset_high: u32 = if (params.len >= 24)
            readU32Le(params, 20)
        else
            0;
        const offset = @as(u64, offset_low) |
            (@as(u64, offset_high) << 32);

        const handle = try self.findHandle(
            request.tree_id,
            file_id,
        );
        if (handle.kind != .file or
            handle.access == .none or handle.access == .read)
        {
            return error.BadFileId;
        }
        const file = handle.file orelse return error.BadFileId;
        const payload = if (data_size == 0)
            &[_]u8{}
        else
            try absoluteFrameSlice(
                request.frame,
                data_offset,
                data_size,
            );
        file.writePositionalAll(io, payload, offset) catch
            return error.QuotaExceeded;

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendAndxHeader(&words, allocator);
        try appendU16Le(&words, allocator, data_size);
        try appendU16Le(&words, allocator, 0xffff);
        try appendU32Le(&words, allocator, 0);
        try self.sendReply(allocator, transport, request, .{
            .words = words.items,
        });
    }

    fn handleClose(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len < 6) {
            return error.InvalidParameter;
        }
        try self.closeHandle(
            io,
            request.tree_id,
            readU16Le(request.words, 0),
        );
        try self.sendReply(
            self.arena.allocator(),
            transport,
            request,
            .{},
        );
    }

    fn handleCloseTreeDisconnect(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len < 6) return error.InvalidParameter;
        try self.closeHandle(
            io,
            request.tree_id,
            readU16Le(request.words, 0),
        );
        const tree_index = self.findTreeIndex(request.tree_id) orelse
            return error.InvalidParameter;
        self.closeHandlesForTree(io, request.tree_id);
        self.clearSearchesForTree(request.tree_id);
        _ = self.trees.orderedRemove(tree_index);
        try self.sendReply(
            self.arena.allocator(),
            transport,
            request,
            .{},
        );
    }

    fn handleFlush(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len < 2) {
            return error.InvalidParameter;
        }
        const handle = try self.findHandle(
            request.tree_id,
            readU16Le(request.words, 0),
        );
        if (handle.file) |file| {
            file.sync(io) catch return error.AccessDenied;
        }
        try self.sendReply(
            self.arena.allocator(),
            transport,
            request,
            .{},
        );
    }

    fn handleLockingAndX(
        self: *SessionState,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len != 16) return error.InvalidParameter;
        const unlock_count = readU16Le(request.words, 12);
        const lock_count = readU16Le(request.words, 14);
        if (unlock_count > locking_andx_max_ranges or
            lock_count > locking_andx_max_ranges)
        {
            return error.InvalidParameter;
        }
        const range_size: usize = if ((request.words[6] &
            locking_andx_large_files) != 0)
            20
        else
            10;
        const expected_data =
            (@as(usize, unlock_count) + lock_count) * range_size;
        if (request.data.len != expected_data) {
            return error.InvalidParameter;
        }
        const handle = try self.findHandle(
            request.tree_id,
            readU16Le(request.words, 4),
        );
        if (handle.kind != .file) return error.BadFileId;
        // 对照上游：验证请求形状与 FID 后返回成功，不维护锁区间。
        try self.sendReply(
            self.arena.allocator(),
            transport,
            request,
            .{},
        );
    }

    fn handleNtTransact(
        self: *SessionState,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len < 38) return error.InvalidParameter;
        const setup_count = request.words[35];
        if (request.words.len !=
            38 + @as(usize, setup_count) * 2)
        {
            return error.InvalidParameter;
        }
        const subcommand = readU16Le(request.words, 36);
        if (subcommand != nt_transact_subcmd_ioctl) {
            return error.NotImplemented;
        }
        if (setup_count != 4) return error.InvalidParameter;
        const function = (@as(u32, readU16Le(request.words, 40)) << 16) |
            readU16Le(request.words, 38);
        const is_fsctl = (request.words[44] & 0xff) != 0;
        if (!is_fsctl) return error.NotImplemented;
        switch (function) {
            ntioctl_fsctl_is_volume_mounted => {},
            ntioctl_fsctl_get_reparse_point => return error.NotAReparsePoint,
            else => return error.NotImplemented,
        }
        try self.sendNtTransactReply(
            self.arena.allocator(),
            transport,
            request,
            &.{},
            &.{},
        );
    }

    fn handleNtCancel(
        self: *SessionState,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        try self.sendReply(
            self.arena.allocator(),
            transport,
            request,
            .{},
        );
    }

    fn handleTransaction2(
        self: *SessionState,
        io: std.Io,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len < 30) {
            return error.InvalidParameter;
        }
        const setup_count = request.words[26];
        if (setup_count == 0 or
            request.words.len < 28 + @as(usize, setup_count) * 2)
        {
            return error.BadData;
        }
        const allocator = self.arena.allocator();
        const subcommand = readU16Le(request.words, 28);
        const parameter_count = readU16Le(request.words, 18);
        const parameter_offset = readU16Le(request.words, 20);
        const max_data = readU16Le(request.words, 6);
        const parameter = if (parameter_count == 0)
            &[_]u8{}
        else
            try absoluteFrameSlice(
                request.frame,
                parameter_offset,
                parameter_count,
            );

        switch (subcommand) {
            transaction2_find_first2 => try self.handleFindFirst2(
                io,
                allocator,
                transport,
                request,
                parameter,
                parameter_offset,
                max_data,
            ),
            transaction2_find_next2 => try self.handleFindNext2(
                allocator,
                transport,
                request,
                parameter,
                max_data,
            ),
            transaction2_query_path_information => try self.handleQueryPathInformation(
                io,
                allocator,
                transport,
                request,
                parameter,
                parameter_offset,
            ),
            transaction2_query_fs_information => try self.handleQueryFsInformation(
                allocator,
                transport,
                request,
                parameter,
            ),
            else => return error.NotImplemented,
        }
    }

    fn handleFindClose2(
        self: *SessionState,
        transport: anytype,
        request: *const Request,
    ) Failure!void {
        _ = try self.requireTree(request);
        if (request.words.len < 2) {
            return error.InvalidParameter;
        }
        self.removeSearch(
            request.tree_id,
            readU16Le(request.words, 0),
        );
        try self.sendReply(
            self.arena.allocator(),
            transport,
            request,
            .{},
        );
    }

    fn allocateSessionId(self: *SessionState) u16 {
        const id = self.next_user_id;
        self.next_user_id = if (self.next_user_id == std.math.maxInt(u16))
            1
        else
            self.next_user_id + 1;
        return id;
    }

    fn allocateTreeId(self: *SessionState) u16 {
        const id = self.next_tree_id;
        self.next_tree_id = if (self.next_tree_id == std.math.maxInt(u16))
            2
        else
            self.next_tree_id + 1;
        return id;
    }

    fn findTree(self: *SessionState, tree_id: u16) ?*TreeState {
        for (self.trees.items) |*tree| {
            if (tree.id == tree_id) return tree;
        }
        return null;
    }

    fn findTreeIndex(self: *SessionState, tree_id: u16) ?usize {
        for (self.trees.items, 0..) |tree, index| {
            if (tree.id == tree_id) return index;
        }
        return null;
    }

    fn requireTree(
        self: *SessionState,
        request: *const Request,
    ) Failure!*TreeState {
        return self.findTree(request.tree_id) orelse
            error.InvalidParameter;
    }

    fn closeAllHandles(self: *SessionState, io: std.Io) void {
        for (self.handles.items) |*handle| {
            self.releaseHandle(io, handle.*);
        }
        self.handles.clearRetainingCapacity();
    }

    fn closeHandlesForTree(
        self: *SessionState,
        io: std.Io,
        tree_id: u16,
    ) void {
        var index: usize = 0;
        while (index < self.handles.items.len) {
            if (self.handles.items[index].tree_id != tree_id) {
                index += 1;
                continue;
            }
            const removed = self.handles.orderedRemove(index);
            self.releaseHandle(io, removed);
        }
    }

    fn clearSearches(self: *SessionState) void {
        for (self.searches.items) |*search| {
            for (search.entries) |entry| self.allocator.free(entry.name);
            self.allocator.free(search.entries);
        }
        self.searches.clearRetainingCapacity();
    }

    fn clearSearchesForTree(
        self: *SessionState,
        tree_id: u16,
    ) void {
        var index: usize = 0;
        while (index < self.searches.items.len) {
            if (self.searches.items[index].tree_id != tree_id) {
                index += 1;
                continue;
            }
            const removed = self.searches.orderedRemove(index);
            for (removed.entries) |entry| self.allocator.free(entry.name);
            self.allocator.free(removed.entries);
        }
    }

    fn decodeRequestPath(
        self: *SessionState,
        allocator: std.mem.Allocator,
        request: *const Request,
        offset: usize,
    ) Failure![]u8 {
        _ = self;
        var cursor = StringCursor{
            .data = request.data,
            .abs_base = request.data_abs,
            .offset = offset,
        };
        return cursor.takeBufferPath(allocator);
    }

    fn decodeRawRequestPath(
        self: *SessionState,
        allocator: std.mem.Allocator,
        request: *const Request,
        offset: usize,
    ) Failure![]u8 {
        _ = self;
        var cursor = StringCursor{
            .data = request.data,
            .abs_base = request.data_abs,
            .offset = offset,
        };
        return cursor.takeRaw(
            allocator,
            request.isUnicode(),
            true,
        );
    }

    fn registerHandle(
        self: *SessionState,
        tree_id: u16,
        path: []const u8,
        kind: OpenKind,
        access: OpenAccess,
        file: ?std.Io.File,
        delete_on_close: bool,
    ) Failure!u16 {
        const stored_path = self.allocator.dupe(u8, path) catch {
            if (file) |opened| opened.close(self.io);
            return error.OutOfMemory;
        };
        const file_id = self.nextFileId();
        self.handles.append(self.allocator, .{
            .id = file_id,
            .tree_id = tree_id,
            .path = stored_path,
            .kind = kind,
            .access = access,
            .file = file,
            .delete_on_close = delete_on_close,
        }) catch {
            if (file) |opened| opened.close(self.io);
            self.allocator.free(stored_path);
            return error.OutOfMemory;
        };
        return file_id;
    }

    fn releaseHandle(
        self: *SessionState,
        io: std.Io,
        handle: OpenHandle,
    ) void {
        if (handle.file) |file| file.close(io);
        if (handle.delete_on_close) {
            std.Io.Dir.cwd().deleteFile(io, handle.path) catch {};
        }
        self.allocator.free(handle.path);
    }

    fn nextFileId(self: *SessionState) u16 {
        while (true) {
            const id = self.next_file_id;
            self.next_file_id = if (self.next_file_id ==
                std.math.maxInt(u16))
                1
            else
                self.next_file_id + 1;
            var used = false;
            for (self.handles.items) |handle| {
                if (handle.id == id) {
                    used = true;
                    break;
                }
            }
            if (!used) return id;
        }
    }

    fn allocateSearchId(self: *SessionState) u16 {
        while (true) {
            const id = self.next_search_id;
            self.next_search_id = if (self.next_search_id ==
                std.math.maxInt(u16))
                1
            else
                self.next_search_id + 1;
            var used = false;
            for (self.searches.items) |search| {
                if (search.id == id) {
                    used = true;
                    break;
                }
            }
            if (!used) return id;
        }
    }

    fn findHandle(
        self: *SessionState,
        tree_id: u16,
        id: u16,
    ) Failure!*OpenHandle {
        for (self.handles.items) |*handle| {
            if (handle.tree_id == tree_id and handle.id == id) {
                return handle;
            }
        }
        return error.BadFileId;
    }

    fn closeHandle(
        self: *SessionState,
        io: std.Io,
        tree_id: u16,
        id: u16,
    ) Failure!void {
        for (self.handles.items, 0..) |handle, index| {
            if (handle.tree_id != tree_id or handle.id != id) continue;
            const removed = self.handles.orderedRemove(index);
            self.releaseHandle(io, removed);
            return;
        }
        return error.BadFileId;
    }

    fn removeSearch(
        self: *SessionState,
        tree_id: u16,
        id: u16,
    ) void {
        for (self.searches.items, 0..) |search, index| {
            if (search.tree_id != tree_id or search.id != id) continue;
            const removed = self.searches.orderedRemove(index);
            for (removed.entries) |entry| self.allocator.free(entry.name);
            self.allocator.free(removed.entries);
            return;
        }
    }

    fn sendTransactionReply(
        self: *SessionState,
        allocator: std.mem.Allocator,
        transport: anytype,
        request: *const Request,
        para: []const u8,
        data: []const u8,
    ) Failure!void {
        const base_abs = smb.SMB_HEADER_LEN + 1 + 20 + 2;
        const para_offset = if (para.len == 0)
            0
        else
            base_abs + 1;
        const data_offset = if (data.len == 0)
            0
        else
            base_abs + 1 + para.len;
        if (para.len > std.math.maxInt(u16) or
            data.len > std.math.maxInt(u16) or
            data_offset > std.math.maxInt(u16))
        {
            return error.BadData;
        }

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendU16Le(&words, allocator, @intCast(para.len));
        try appendU16Le(&words, allocator, @intCast(data.len));
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, @intCast(para.len));
        try appendU16Le(&words, allocator, @intCast(para_offset));
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, @intCast(data.len));
        try appendU16Le(&words, allocator, @intCast(data_offset));
        try appendU16Le(&words, allocator, 0);
        words.append(allocator, 0) catch return error.OutOfMemory;
        words.append(allocator, 0) catch return error.OutOfMemory;

        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(allocator);
        body.append(allocator, 0) catch return error.OutOfMemory;
        body.appendSlice(allocator, para) catch return error.OutOfMemory;
        body.appendSlice(allocator, data) catch return error.OutOfMemory;

        try self.sendReply(allocator, transport, request, .{
            .words = words.items,
            .data = body.items,
        });
    }

    fn sendNtTransactReply(
        self: *SessionState,
        allocator: std.mem.Allocator,
        transport: anytype,
        request: *const Request,
        para: []const u8,
        data: []const u8,
    ) Failure!void {
        const response_words_len: usize = 36;
        const base_abs = smb.SMB_HEADER_LEN + 1 + response_words_len + 2;
        const para_offset = if (para.len == 0)
            0
        else
            base_abs + 1;
        const data_offset = if (data.len == 0)
            0
        else
            base_abs + 1 + para.len;
        if (para.len > std.math.maxInt(u32) or
            data.len > std.math.maxInt(u32) or
            data_offset > std.math.maxInt(u32))
        {
            return error.BadData;
        }

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        words.appendNTimes(allocator, 0, 3) catch
            return error.OutOfMemory;
        try appendU32Le(&words, allocator, @intCast(para.len));
        try appendU32Le(&words, allocator, @intCast(data.len));
        try appendU32Le(&words, allocator, @intCast(para.len));
        try appendU32Le(&words, allocator, @intCast(para_offset));
        try appendU32Le(&words, allocator, 0);
        try appendU32Le(&words, allocator, @intCast(data.len));
        try appendU32Le(&words, allocator, @intCast(data_offset));
        try appendU32Le(&words, allocator, 0);
        words.append(allocator, 0) catch return error.OutOfMemory;

        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(allocator);
        body.append(allocator, 0) catch return error.OutOfMemory;
        body.appendSlice(allocator, para) catch
            return error.OutOfMemory;
        body.appendSlice(allocator, data) catch
            return error.OutOfMemory;
        try self.sendReply(allocator, transport, request, .{
            .words = words.items,
            .data = body.items,
        });
    }

    fn handleFindFirst2(
        self: *SessionState,
        io: std.Io,
        allocator: std.mem.Allocator,
        transport: anytype,
        request: *const Request,
        parameter: []const u8,
        parameter_abs: usize,
        max_data: u16,
    ) Failure!void {
        if (parameter.len < 12) return error.BadData;
        const max_entries = readU16Le(parameter, 2);
        const flags = readU16Le(parameter, 4);
        const info_level = readU16Le(parameter, 6);
        if (info_level != find_info_both_directory) {
            return error.NotSupported;
        }

        var cursor = StringCursor{
            .data = parameter,
            .abs_base = parameter_abs,
            .offset = 12,
        };
        const search_pattern = try cursor.takeRaw(
            allocator,
            request.isUnicode(),
            true,
        );
        var dirname: []const u8 = "";
        var pattern: []const u8 = search_pattern;
        if (std.mem.lastIndexOfScalar(u8, search_pattern, '/')) |index| {
            dirname = search_pattern[0..index];
            pattern = search_pattern[index + 1 ..];
        }
        if (pattern.len == 0) pattern = "*";

        const real_dir = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            dirname,
        );
        const local_dir = std.Io.Dir.cwd().openDir(
            io,
            real_dir,
            .{ .iterate = true },
        ) catch |open_error| return mapFilesystemError(open_error);
        defer local_dir.close(io);

        var collected: std.ArrayList(SearchEntry) = .empty;
        errdefer {
            for (collected.items) |entry| {
                self.allocator.free(entry.name);
            }
            collected.deinit(self.allocator);
        }

        var iterator = local_dir.iterate();
        while (true) {
            const maybe_entry = iterator.next(io) catch
                return error.AccessDenied;
            const entry = maybe_entry orelse break;
            if (!globMatch(pattern, entry.name)) continue;
            if (!isSafeSearchName(entry.name)) continue;

            const child_path = std.fs.path.join(
                allocator,
                &.{ real_dir, entry.name },
            ) catch return error.OutOfMemory;
            const stat = std.Io.Dir.cwd().statFile(
                io,
                child_path,
                .{ .follow_symlinks = false },
            ) catch continue;
            if (stat.kind == .sym_link) continue;

            const is_directory = stat.kind == .directory;
            const attributes: u16 =
                (if (is_directory) fileattr16_directory else 0) |
                (if (!self.server.config.allow_put)
                    fileattr16_readonly
                else
                    0);
            const name_copy = self.allocator.dupe(
                u8,
                entry.name,
            ) catch return error.OutOfMemory;
            collected.append(self.allocator, .{
                .name = name_copy,
                .attributes = attributes,
                .file_size = if (is_directory) 0 else stat.size,
                .file_time = filetimeFromNanoseconds(
                    stat.mtime.nanoseconds,
                ),
            }) catch {
                self.allocator.free(name_copy);
                return error.OutOfMemory;
            };
        }

        const entries = collected.toOwnedSlice(self.allocator) catch
            return error.OutOfMemory;
        const search_id = self.allocateSearchId();
        self.searches.append(self.allocator, .{
            .id = search_id,
            .tree_id = request.tree_id,
            .entries = entries,
        }) catch {
            for (entries) |entry| self.allocator.free(entry.name);
            self.allocator.free(entries);
            return error.OutOfMemory;
        };

        const state = &self.searches.items[self.searches.items.len - 1];
        const end = try self.sendFindPage(
            allocator,
            transport,
            request,
            state,
            max_entries,
            max_data,
            true,
        );
        if ((flags & find2_flag_close) != 0 or
            (end and (flags & find2_flag_close_on_eos) != 0))
        {
            self.removeSearch(request.tree_id, search_id);
        }
    }

    fn handleFindNext2(
        self: *SessionState,
        allocator: std.mem.Allocator,
        transport: anytype,
        request: *const Request,
        parameter: []const u8,
        max_data: u16,
    ) Failure!void {
        if (parameter.len < 12) return error.BadData;
        const search_id = readU16Le(parameter, 0);
        const max_entries = readU16Le(parameter, 2);
        const info_level = readU16Le(parameter, 4);
        const flags = readU16Le(parameter, 10);
        if (info_level != find_info_both_directory) {
            return error.NotSupported;
        }

        var state: ?*SearchState = null;
        for (self.searches.items) |*search| {
            if (search.tree_id == request.tree_id and
                search.id == search_id)
            {
                state = search;
                break;
            }
        }
        const active = state orelse return error.BadFileId;
        const end = try self.sendFindPage(
            allocator,
            transport,
            request,
            active,
            max_entries,
            max_data,
            false,
        );
        if ((flags & find2_flag_close) != 0 or
            (end and (flags & find2_flag_close_on_eos) != 0))
        {
            self.removeSearch(request.tree_id, search_id);
        }
    }

    fn sendFindPage(
        self: *SessionState,
        allocator: std.mem.Allocator,
        transport: anytype,
        request: *const Request,
        state: *SearchState,
        max_entries_input: u16,
        max_data_input: u16,
        is_first: bool,
    ) Failure!bool {
        const unicode = request.isUnicode();
        const max_entries: usize = if (max_entries_input == 0)
            state.entries.len
        else
            max_entries_input;
        const max_data: usize = if (max_data_input == 0)
            16_384
        else
            @min(@as(usize, max_data_input), 16_384);

        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        var count: u16 = 0;
        var last_name_offset: u16 = 0;
        var previous_start: ?usize = null;
        while (state.index < state.entries.len and
            count < max_entries)
        {
            const entry = state.entries[state.index];
            const name_len = entry.name.len *
                (if (unicode) @as(usize, 2) else 1);
            const padded_len = std.mem.alignForward(
                usize,
                94 + name_len,
                4,
            );
            if (count != 0 and
                data.items.len + padded_len > max_data)
            {
                break;
            }

            const start = data.items.len;
            if (previous_start) |previous| {
                std.mem.writeInt(
                    u32,
                    data.items[previous..][0..4],
                    @intCast(start - previous),
                    .little,
                );
            }
            try appendFindEntry(
                &data,
                allocator,
                entry,
                unicode,
            );
            previous_start = start;
            last_name_offset = @intCast(start);
            state.index += 1;
            count += 1;
        }

        const end_of_search = state.index >= state.entries.len;
        var para: std.ArrayList(u8) = .empty;
        defer para.deinit(allocator);
        if (is_first) {
            try appendU16Le(&para, allocator, state.id);
            try appendU16Le(&para, allocator, count);
            try appendU16Le(
                &para,
                allocator,
                if (end_of_search) 1 else 0,
            );
            try appendU16Le(&para, allocator, 0);
            try appendU16Le(&para, allocator, last_name_offset);
        } else {
            try appendU16Le(&para, allocator, count);
            try appendU16Le(
                &para,
                allocator,
                if (end_of_search) 1 else 0,
            );
            try appendU16Le(&para, allocator, 0);
            try appendU16Le(&para, allocator, last_name_offset);
        }

        try self.sendTransactionReply(
            allocator,
            transport,
            request,
            para.items,
            data.items,
        );
        return end_of_search;
    }

    fn handleQueryPathInformation(
        self: *SessionState,
        io: std.Io,
        allocator: std.mem.Allocator,
        transport: anytype,
        request: *const Request,
        parameter: []const u8,
        parameter_abs: usize,
    ) Failure!void {
        if (parameter.len < 6) return error.BadData;
        const info_level = readU16Le(parameter, 0);
        var cursor = StringCursor{
            .data = parameter,
            .abs_base = parameter_abs,
            .offset = 6,
        };
        const smb_path = try cursor.takeRaw(
            allocator,
            request.isUnicode(),
            true,
        );
        const real_path = try resolveSmbPath(
            io,
            allocator,
            self.server.config.rootdir,
            smb_path,
        );
        const stat = try statPath(io, real_path);

        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        switch (info_level) {
            257, 1004 => try appendFileBasicInfo(
                &data,
                allocator,
                stat,
                self.server.config.allow_put,
            ),
            258, 1005 => try appendFileStandardInfo(
                &data,
                allocator,
                stat,
            ),
            259, 1007 => try appendU32Le(&data, allocator, 0),
            260, 1009 => {
                const name = std.fs.path.basename(real_path);
                const multiplier: usize = if (request.isUnicode()) 2 else 1;
                const encoded_len = name.len * multiplier;
                try appendU32Le(
                    &data,
                    allocator,
                    @intCast(encoded_len),
                );
                try appendEncodedText(
                    &data,
                    allocator,
                    name,
                    request.isUnicode(),
                );
            },
            263, 1018 => {
                try appendFileAllInfo(
                    &data,
                    allocator,
                    stat,
                    self.server.config.allow_put,
                    std.fs.path.basename(real_path),
                    request.isUnicode(),
                );
            },
            else => return error.NotSupported,
        }

        try self.sendTransactionReply(
            allocator,
            transport,
            request,
            &.{},
            data.items,
        );
    }

    fn handleQueryFsInformation(
        self: *SessionState,
        allocator: std.mem.Allocator,
        transport: anytype,
        request: *const Request,
        parameter: []const u8,
    ) Failure!void {
        if (parameter.len < 2) return error.BadData;
        const info_level = readU16Le(parameter, 0);
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);

        switch (info_level) {
            1 => {
                try appendU32Le(&data, allocator, fake_fs_id);
                try appendU32Le(
                    &data,
                    allocator,
                    fake_fs_sectors_per_unit,
                );
                try appendU32Le(
                    &data,
                    allocator,
                    fake_fs_total_units,
                );
                try appendU32Le(&data, allocator, fake_fs_free_units);
                try appendU16Le(
                    &data,
                    allocator,
                    fake_fs_bytes_per_sector,
                );
            },
            2 => {
                try appendU32Le(&data, allocator, fake_fs_id);
                data.append(
                    allocator,
                    @intCast(fake_fs_label.len),
                ) catch
                    return error.OutOfMemory;
                data.appendNTimes(allocator, 0, 12) catch
                    return error.OutOfMemory;
                @memcpy(
                    data.items[data.items.len - 12 ..][0..fake_fs_label.len],
                    fake_fs_label,
                );
            },
            258 => {
                try appendU64Le(&data, allocator, 0);
                try appendU32Le(&data, allocator, fake_fs_id);
                const multiplier: usize = if (request.isUnicode()) 2 else 1;
                const label_len = fake_fs_label.len * multiplier;
                try appendU32Le(
                    &data,
                    allocator,
                    @intCast(label_len),
                );
                try appendU16Le(&data, allocator, 0);
                try appendEncodedText(
                    &data,
                    allocator,
                    fake_fs_label,
                    request.isUnicode(),
                );
            },
            259 => {
                try appendU64Le(
                    &data,
                    allocator,
                    fake_fs_total_units,
                );
                try appendU64Le(&data, allocator, fake_fs_free_units);
                try appendU32Le(
                    &data,
                    allocator,
                    fake_fs_sectors_per_unit,
                );
                try appendU32Le(
                    &data,
                    allocator,
                    fake_fs_bytes_per_sector,
                );
            },
            260 => {
                try appendU32Le(&data, allocator, 7);
                try appendU32Le(
                    &data,
                    allocator,
                    if (self.server.config.allow_put) 0 else 0x0002,
                );
            },
            261 => {
                try appendU32Le(&data, allocator, 0x0000_0003);
                try appendU32Le(&data, allocator, 255);
                const multiplier: usize = if (request.isUnicode()) 2 else 1;
                const type_len = fake_fs_type.len * multiplier;
                try appendU32Le(
                    &data,
                    allocator,
                    @intCast(type_len),
                );
                try appendEncodedText(
                    &data,
                    allocator,
                    fake_fs_type,
                    request.isUnicode(),
                );
            },
            1007 => {
                try appendU64Le(
                    &data,
                    allocator,
                    fake_fs_total_units,
                );
                try appendU64Le(&data, allocator, fake_fs_free_units);
                try appendU64Le(&data, allocator, fake_fs_free_units);
                try appendU32Le(
                    &data,
                    allocator,
                    fake_fs_sectors_per_unit,
                );
                try appendU32Le(
                    &data,
                    allocator,
                    fake_fs_bytes_per_sector,
                );
            },
            else => return error.NotSupported,
        }

        try self.sendTransactionReply(
            allocator,
            transport,
            request,
            &.{},
            data.items,
        );
    }
};

const StringCursor = struct {
    data: []const u8,
    abs_base: usize,
    offset: usize,

    fn takeBufferPath(
        self: *StringCursor,
        allocator: std.mem.Allocator,
    ) Failure![]u8 {
        if (self.offset >= self.data.len) return error.BadName;
        const format = self.data[self.offset];
        self.offset += 1;
        const unicode = switch (format) {
            0x04 => false,
            0x05 => true,
            else => return error.BadName,
        };
        return self.takeRaw(allocator, unicode, true);
    }

    fn takeRaw(
        self: *StringCursor,
        allocator: std.mem.Allocator,
        unicode: bool,
        convert_slashes: bool,
    ) Failure![]u8 {
        if (!unicode) {
            if (self.offset >= self.data.len) return error.BadData;
            const start = self.offset;
            const end = std.mem.indexOfScalarPos(
                u8,
                self.data,
                start,
                0,
            ) orelse return error.BadData;
            self.offset = end + 1;
            return normalizeString(
                allocator,
                self.data[start..end],
                convert_slashes,
            );
        }

        if (((self.abs_base + self.offset) & 1) != 0) {
            if (self.offset >= self.data.len or self.data[self.offset] != 0) {
                return error.BadData;
            }
            self.offset += 1;
        }
        var output: std.ArrayList(u8) = .empty;
        errdefer output.deinit(allocator);
        while (self.offset + 1 < self.data.len) {
            const low = self.data[self.offset];
            const high = self.data[self.offset + 1];
            self.offset += 2;
            if (low == 0 and high == 0) {
                return output.toOwnedSlice(allocator) catch
                    return error.OutOfMemory;
            }
            if (high != 0) return error.BadName;
            const value = if (convert_slashes and low == '\\') '/' else low;
            output.append(allocator, value) catch
                return error.OutOfMemory;
        }
        return error.BadData;
    }
};

const RapCursor = struct {
    data: []const u8,
    offset: usize,

    fn takeU16(self: *RapCursor) Failure!u16 {
        if (self.offset + 2 > self.data.len) return error.BadData;
        const value = readU16Le(self.data, self.offset);
        self.offset += 2;
        return value;
    }

    fn takeU32(self: *RapCursor) Failure!u32 {
        if (self.offset + 4 > self.data.len) return error.BadData;
        const value = readU32Le(self.data, self.offset);
        self.offset += 4;
        return value;
    }

    fn takeCString(self: *RapCursor) Failure![]const u8 {
        if (self.offset >= self.data.len) return error.BadData;
        const end = std.mem.indexOfScalarPos(
            u8,
            self.data,
            self.offset,
            0,
        ) orelse return error.BadData;
        const value = self.data[self.offset..end];
        self.offset = end + 1;
        return value;
    }
};

fn normalizeString(
    allocator: std.mem.Allocator,
    input: []const u8,
    convert_slashes: bool,
) Failure![]u8 {
    const output = allocator.alloc(u8, input.len) catch
        return error.OutOfMemory;
    for (input, 0..) |byte, index| {
        output[index] = if (convert_slashes and byte == '\\') '/' else byte;
    }
    return output;
}

fn resolveSmbPath(
    io: std.Io,
    allocator: std.mem.Allocator,
    rootdir: []const u8,
    smb_path: []const u8,
) Failure![]u8 {
    var relative: std.ArrayList(u8) = .empty;
    defer relative.deinit(allocator);

    var segments = std.mem.tokenizeAny(u8, smb_path, "/\\");
    while (segments.next()) |segment| {
        if (std.mem.eql(u8, segment, ".")) continue;
        if (std.mem.eql(u8, segment, "..")) return error.AccessDenied;
        if (std.mem.indexOfScalar(u8, segment, 0) != null or
            std.mem.indexOfScalar(u8, segment, ':') != null)
        {
            return error.AccessDenied;
        }
        if (relative.items.len != 0) {
            relative.append(allocator, '/') catch
                return error.OutOfMemory;
        }
        relative.appendSlice(allocator, segment) catch
            return error.OutOfMemory;
    }

    var prefix: std.ArrayList(u8) = .empty;
    defer prefix.deinit(allocator);
    prefix.appendSlice(allocator, rootdir) catch
        return error.OutOfMemory;
    var check_segments = std.mem.tokenizeScalar(
        u8,
        relative.items,
        '/',
    );
    while (check_segments.next()) |segment| {
        if (prefix.items.len != 0 and
            prefix.items[prefix.items.len - 1] != std.fs.path.sep)
        {
            prefix.append(allocator, std.fs.path.sep) catch
                return error.OutOfMemory;
        }
        prefix.appendSlice(allocator, segment) catch
            return error.OutOfMemory;
        const stat = std.Io.Dir.cwd().statFile(
            io,
            prefix.items,
            .{ .follow_symlinks = false },
        ) catch |stat_error| switch (stat_error) {
            error.FileNotFound, error.NotDir => break,
            else => return mapFilesystemError(stat_error),
        };
        if (stat.kind == .sym_link) return error.AccessDenied;
    }

    if (relative.items.len == 0) {
        return allocator.dupe(u8, rootdir) catch return error.OutOfMemory;
    }
    return std.fs.path.join(
        allocator,
        &.{ rootdir, relative.items },
    ) catch return error.OutOfMemory;
}

fn statPath(
    io: std.Io,
    path: []const u8,
) Failure!std.Io.File.Stat {
    const stat = std.Io.Dir.cwd().statFile(
        io,
        path,
        .{ .follow_symlinks = false },
    ) catch |stat_error| return mapFilesystemError(stat_error);
    if (stat.kind == .sym_link) return error.AccessDenied;
    return stat;
}

fn statPathOptional(
    io: std.Io,
    path: []const u8,
) Failure!?std.Io.File.Stat {
    const stat = std.Io.Dir.cwd().statFile(
        io,
        path,
        .{ .follow_symlinks = false },
    ) catch |stat_error| {
        if (stat_error == error.FileNotFound) return null;
        return mapFilesystemError(stat_error);
    };
    if (stat.kind == .sym_link) return error.AccessDenied;
    return stat;
}

fn openExistingFile(
    io: std.Io,
    path: []const u8,
    access: OpenAccess,
    truncate: bool,
) Failure!std.Io.File {
    if (truncate) {
        return std.Io.Dir.cwd().createFile(
            io,
            path,
            .{
                .read = access == .read_write,
                .truncate = true,
            },
        ) catch |open_error| return mapFilesystemError(open_error);
    }
    const mode: std.Io.Dir.OpenFileOptions.Mode = switch (access) {
        .none, .read => .read_only,
        .write => .write_only,
        .read_write => .read_write,
    };
    return std.Io.Dir.cwd().openFile(
        io,
        path,
        .{
            .mode = mode,
            .allow_directory = false,
        },
    ) catch |open_error| return mapFilesystemError(open_error);
}

fn absoluteFrameSlice(
    frame: []const u8,
    offset_abs: usize,
    size: usize,
) Failure![]const u8 {
    const end = std.math.add(usize, offset_abs, size) catch
        return error.BadData;
    if (offset_abs > frame.len or end > frame.len) return error.BadData;
    return frame[offset_abs..end];
}

fn buildShareEnumData(
    data: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    share_name: []const u8,
) Failure!void {
    const real_share = if (share_name.len == 0) "share" else share_name;
    if (real_share.len > 13) return error.BadShareName;

    const ipc_comment_offset: u16 = 40;
    const share_comment_offset: u16 = 44;
    try appendShareEnumItem(
        data,
        allocator,
        "IPC$",
        3,
        ipc_comment_offset,
    );
    try appendShareEnumItem(
        data,
        allocator,
        real_share,
        0,
        share_comment_offset,
    );
    data.appendSlice(allocator, "IPC\x00") catch
        return error.OutOfMemory;
    data.appendSlice(allocator, "Netwox share\x00") catch
        return error.OutOfMemory;
}

fn appendRapCounts(
    para: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    count: u16,
    total: u16,
) Failure!void {
    try appendU16Le(para, allocator, 0);
    try appendU16Le(para, allocator, 0);
    try appendU16Le(para, allocator, count);
    try appendU16Le(para, allocator, total);
}

fn appendRapAvailable(
    para: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    available: usize,
) Failure!void {
    if (available > std.math.maxInt(u16)) return error.BadData;
    try appendU16Le(para, allocator, 0);
    try appendU16Le(para, allocator, 0);
    try appendU16Le(para, allocator, @intCast(available));
}

fn appendFixedAsciiName(
    data: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    name: []const u8,
    field_size: usize,
) Failure!void {
    if (name.len >= field_size) return error.BadShareName;
    const start = data.items.len;
    data.appendNTimes(allocator, 0, field_size) catch
        return error.OutOfMemory;
    @memcpy(data.items[start .. start + name.len], name);
}

fn appendShareEnumItem(
    data: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    name: []const u8,
    share_type: u16,
    comment_offset: u16,
) Failure!void {
    if (name.len > 13) return error.BadShareName;
    var name_field: [14]u8 = @splat(0);
    @memcpy(name_field[0..name.len], name);
    data.appendSlice(allocator, &name_field) catch
        return error.OutOfMemory;
    try appendU16Le(data, allocator, share_type);
    try appendU16Le(data, allocator, comment_offset);
    try appendU16Le(data, allocator, 0);
}

fn appendFindEntry(
    data: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    entry: SearchEntry,
    unicode: bool,
) Failure!void {
    const name_bytes = entry.name.len *
        (if (unicode) @as(usize, 2) else 1);
    if (name_bytes > std.math.maxInt(u32)) return error.BadData;

    try appendU32Le(data, allocator, 0);
    try appendU32Le(data, allocator, 0);
    try appendU64Le(data, allocator, entry.file_time);
    try appendU64Le(data, allocator, entry.file_time);
    try appendU64Le(data, allocator, entry.file_time);
    try appendU64Le(data, allocator, entry.file_time);
    try appendU64Le(data, allocator, entry.file_size);
    try appendU64Le(data, allocator, entry.file_size);
    try appendU32Le(data, allocator, entry.attributes);
    try appendU32Le(data, allocator, @intCast(name_bytes));
    try appendU32Le(data, allocator, 0);
    data.append(allocator, 0) catch return error.OutOfMemory;
    data.append(allocator, 0) catch return error.OutOfMemory;
    data.appendNTimes(allocator, 0, 24) catch
        return error.OutOfMemory;
    if (unicode) {
        for (entry.name) |byte| {
            data.append(allocator, byte) catch
                return error.OutOfMemory;
            data.append(allocator, 0) catch
                return error.OutOfMemory;
        }
    } else {
        data.appendSlice(allocator, entry.name) catch
            return error.OutOfMemory;
    }
    while ((data.items.len & 3) != 0) {
        data.append(allocator, 0) catch return error.OutOfMemory;
    }
}

fn appendFileBasicInfo(
    data: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    stat: std.Io.File.Stat,
    allow_put: bool,
) Failure!void {
    const file_time = filetimeFromNanoseconds(stat.mtime.nanoseconds);
    try appendU64Le(data, allocator, file_time);
    try appendU64Le(data, allocator, file_time);
    try appendU64Le(data, allocator, file_time);
    try appendU64Le(data, allocator, file_time);
    const attributes: u32 =
        (if (stat.kind == .directory) @as(u32, 0x10) else 0) |
        (if (!allow_put) @as(u32, 0x01) else 0);
    try appendU32Le(data, allocator, attributes);
    try appendU32Le(data, allocator, 0);
}

fn appendFileStandardInfo(
    data: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    stat: std.Io.File.Stat,
) Failure!void {
    const is_directory = stat.kind == .directory;
    const file_size: u64 = if (is_directory) 0 else stat.size;
    try appendU64Le(data, allocator, file_size);
    try appendU64Le(data, allocator, file_size);
    try appendU32Le(data, allocator, 1);
    try appendU16Le(data, allocator, 0);
    data.append(allocator, if (is_directory) 1 else 0) catch
        return error.OutOfMemory;
    data.append(allocator, 0) catch return error.OutOfMemory;
}

fn appendFileAllInfo(
    data: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    stat: std.Io.File.Stat,
    allow_put: bool,
    name: []const u8,
    unicode: bool,
) Failure!void {
    const file_time = filetimeFromNanoseconds(stat.mtime.nanoseconds);
    try appendU64Le(data, allocator, file_time);
    try appendU64Le(data, allocator, file_time);
    try appendU64Le(data, allocator, file_time);
    try appendU64Le(data, allocator, file_time);
    const is_directory = stat.kind == .directory;
    const attributes: u32 =
        (if (is_directory) @as(u32, 0x10) else 0) |
        (if (!allow_put) @as(u32, 0x01) else 0);
    try appendU32Le(data, allocator, attributes);
    try appendU32Le(data, allocator, 0);
    const file_size: u64 = if (is_directory) 0 else stat.size;
    try appendU64Le(data, allocator, file_size);
    try appendU64Le(data, allocator, file_size);
    try appendU32Le(data, allocator, 1);
    data.append(allocator, 0) catch return error.OutOfMemory;
    data.append(allocator, if (is_directory) 1 else 0) catch
        return error.OutOfMemory;
    try appendU16Le(data, allocator, 0);
    try appendU32Le(data, allocator, 0);
    const multiplier: usize = if (unicode) 2 else 1;
    const encoded_len = name.len * multiplier;
    try appendU32Le(data, allocator, @intCast(encoded_len));
    try appendEncodedText(data, allocator, name, unicode);
}

fn globMatch(pattern: []const u8, name: []const u8) bool {
    var pattern_index: usize = 0;
    var name_index: usize = 0;
    var star_index: ?usize = null;
    var retry_name_index: usize = 0;

    while (name_index < name.len) {
        if (pattern_index < pattern.len and
            (pattern[pattern_index] == '?' or
                std.ascii.toLower(pattern[pattern_index]) ==
                    std.ascii.toLower(name[name_index])))
        {
            pattern_index += 1;
            name_index += 1;
            continue;
        }
        if (pattern_index < pattern.len and
            pattern[pattern_index] == '*')
        {
            star_index = pattern_index;
            pattern_index += 1;
            retry_name_index = name_index;
            continue;
        }
        if (star_index) |star| {
            retry_name_index += 1;
            if (retry_name_index > name.len) return false;
            name_index = retry_name_index;
            pattern_index = star + 1;
            continue;
        }
        return false;
    }
    while (pattern_index < pattern.len and
        pattern[pattern_index] == '*')
    {
        pattern_index += 1;
    }
    return pattern_index == pattern.len;
}

fn isSafeSearchName(name: []const u8) bool {
    if (name.len == 0 or
        std.mem.eql(u8, name, ".") or
        std.mem.eql(u8, name, ".."))
    {
        return false;
    }
    for (name) |byte| {
        if (byte < 0x20 or byte > 0x7e or
            byte == '/' or byte == '\\')
        {
            return false;
        }
    }
    return true;
}

fn isSmbRootPath(path: []const u8) bool {
    var segments = std.mem.tokenizeAny(u8, path, "/\\");
    while (segments.next()) |segment| {
        if (!std.mem.eql(u8, segment, ".")) return false;
    }
    return true;
}

fn currentUnixSeconds(io: std.Io) u32 {
    return unixSecondsFromNanoseconds(
        std.Io.Timestamp.now(io, .real).nanoseconds,
    );
}

fn createRegularFile(
    io: std.Io,
    path: []const u8,
    access: OpenAccess,
    exclusive: bool,
    truncate: bool,
) Failure!?std.Io.File {
    const file = std.Io.Dir.cwd().createFile(
        io,
        path,
        .{
            .read = access == .read or access == .read_write,
            .truncate = truncate,
            .exclusive = exclusive,
            .permissions = std.Io.File.Permissions.fromMode(0o600),
        },
    ) catch |create_error| return mapFilesystemError(create_error);
    if (access == .none) {
        file.close(io);
        return null;
    }
    return file;
}

fn parseRequest(frame: []const u8) Failure!Request {
    if (frame.len < smb.SMB_HEADER_LEN + 3) return error.BadData;
    if (!std.mem.eql(u8, frame[0..4], &.{ 0xff, 'S', 'M', 'B' })) {
        return error.BadData;
    }
    const word_count = frame[smb.SMB_HEADER_LEN];
    const words_start = smb.SMB_HEADER_LEN + 1;
    const words_len = @as(usize, word_count) * 2;
    const byte_count_offset = words_start + words_len;
    if (byte_count_offset + 2 > frame.len) return error.BadData;
    const byte_count = readU16Le(frame, byte_count_offset);
    const data_start = byte_count_offset + 2;
    if (data_start + byte_count > frame.len) return error.BadData;

    return .{
        .frame = frame,
        .command = frame[4],
        .flags = frame[9],
        .flags2 = readU16Le(frame, 10),
        .tree_id = readU16Le(frame, 24),
        .process_id = (@as(u32, readU16Le(frame, 12)) << 16) |
            readU16Le(frame, 26),
        .user_id = readU16Le(frame, 28),
        .multiplex_id = readU16Le(frame, 30),
        .words = frame[words_start..byte_count_offset],
        .data = frame[data_start .. data_start + byte_count],
        .data_abs = data_start,
    };
}

fn isWriteCommand(command: u8) bool {
    return switch (command) {
        command_create_directory,
        command_delete_directory,
        command_create,
        command_create_temporary,
        command_create_new,
        command_flush,
        command_delete_file,
        command_rename,
        command_set_information,
        command_set_information2,
        command_write_andx,
        command_nt_rename,
        => true,
        else => false,
    };
}

fn commandTraceName(command: u8) []const u8 {
    return switch (command) {
        command_create_directory => "netwox_smbsercmd_createdirectory",
        command_delete_directory => "netwox_smbsercmd_deletedirectory",
        command_create => "netwox_smbsercmd_create",
        command_create_temporary => "netwox_smbsercmd_createtemporary",
        command_create_new => "netwox_smbsercmd_createnew",
        command_check_directory => "netwox_smbsercmd_checkdirpath",
        command_seek => "netwox_smbsercmd_seek",
        command_query_information2 => "netwox_smbsercmd_queryinformation2",
        command_set_information2 => "netwox_smbsercmd_setinformation2",
        command_close => "netwox_smbsercmd_close",
        command_flush => "netwox_smbsercmd_flush",
        command_delete_file => "netwox_smbsercmd_delete",
        command_rename => "netwox_smbsercmd_rename",
        command_locking_andx => "netwox_smbsercmd_lockingandx",
        command_query_information => "netwox_smbsercmd_queryinformation",
        command_set_information => "netwox_smbsercmd_setinformation",
        command_transaction => "netwox_smbsercmd_transaction",
        command_echo => "netwox_smbsercmd_echo",
        command_open_andx => "netwox_smbsercmd_openandx",
        command_nt_create_andx => "netwox_smbsercmd_ntcreateandx",
        command_read_andx => "netwox_smbsercmd_readandx",
        command_write_andx => "netwox_smbsercmd_writeandx",
        command_close_tree_disconnect => "netwox_smbsercmd_closetreedisconnect",
        command_transaction2 => "netwox_smbsercmd_transaction2",
        command_find_close2 => "netwox_smbsercmd_findclose2",
        command_tree_disconnect => "netwox_smbsercmd_treedisconnect",
        command_negotiate => "netwox_smbsercmd_negotiate",
        command_session_setup_andx => "netwox_smbsercmd_sessionsetupandx",
        command_logoff_andx => "netwox_smbsercmd_logoffandx",
        command_tree_connect_andx => "netwox_smbsercmd_treeconnectandx",
        command_query_information_disk => "netwox_smbsercmd_queryinformationdisk",
        command_nt_transact => "netwox_smbsercmd_nttransact",
        command_nt_cancel => "netwox_smbsercmd_ntcancel",
        command_nt_rename => "netwox_smbsercmd_ntrename",
        else => "netwox_smbsercmd_unknown",
    };
}

fn isIpcCommand(command: u8) bool {
    return switch (command) {
        command_transaction,
        command_echo,
        command_tree_disconnect,
        command_logoff_andx,
        command_negotiate,
        command_session_setup_andx,
        command_tree_connect_andx,
        => true,
        else => false,
    };
}

fn failureStatus(value: anyerror) u32 {
    if (value == error.OutOfMemory) return 0xc000_009a;
    if (value == error.InvalidParameter) return 0xc000_000d;
    if (value == error.NotImplemented) return 0xc000_0002;
    if (value == error.NotSupported) return 0xc000_00bb;
    if (value == error.BadName) return 0xc000_0033;
    if (value == error.BadPassword) return 0xc000_006d;
    if (value == error.BadShareName) return 0xc000_00cc;
    if (value == error.InvalidName) return 0xc000_0033;
    if (value == error.BadFileId) return 0xc000_0008;
    if (value == error.FileNotFound) return 0xc000_000f;
    if (value == error.FileExists) return 0xc000_0035;
    if (value == error.AccessDenied) return 0xc000_0022;
    if (value == error.NotADirectory) return 0xc000_0103;
    if (value == error.NotAFile) return 0xc000_00ba;
    if (value == error.NotAReparsePoint) return 0xc000_0275;
    if (value == error.DirectoryNotEmpty) return 0xc000_0101;
    if (value == error.QuotaExceeded) return 0xc000_0044;
    if (value == error.WriteProtected) return 0xc000_00a2;
    if (value == error.BadData) return 0xc000_003e;
    return 0xc000_0001;
}

fn mapChannelError(value: anyerror) error{ OutOfMemory, Channel } {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    return error.Channel;
}

fn mapFilesystemError(value: anyerror) Failure {
    if (value == error.OutOfMemory) return error.OutOfMemory;
    if (value == error.DirNotEmpty) return error.DirectoryNotEmpty;
    if (value == error.FileNotFound) return error.FileNotFound;
    if (value == error.PathAlreadyExists) return error.FileExists;
    if (value == error.IsDir) return error.NotAFile;
    if (value == error.NotDir) return error.NotADirectory;
    return error.AccessDenied;
}

fn readU16Le(data: []const u8, offset: usize) u16 {
    return std.mem.readInt(u16, data[offset..][0..2], .little);
}

fn readU32Le(data: []const u8, offset: usize) u32 {
    return std.mem.readInt(u32, data[offset..][0..4], .little);
}

fn appendAndxHeader(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
) Failure!void {
    list.appendSlice(allocator, &.{ 0xff, 0, 0, 0 }) catch
        return error.OutOfMemory;
}

fn appendCommandBody(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    words: []const u8,
    data: []const u8,
) Failure!void {
    if ((words.len & 1) != 0 or words.len / 2 > 255 or
        data.len > 65535)
    {
        return error.BadData;
    }
    out.append(allocator, @intCast(words.len / 2)) catch
        return error.OutOfMemory;
    out.appendSlice(allocator, words) catch return error.OutOfMemory;
    try appendU16Le(out, allocator, @intCast(data.len));
    out.appendSlice(allocator, data) catch return error.OutOfMemory;
}

fn appendU16Le(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: u16,
) Failure!void {
    var buffer: [2]u8 = undefined;
    std.mem.writeInt(u16, &buffer, value, .little);
    list.appendSlice(allocator, &buffer) catch return error.OutOfMemory;
}

fn appendU32Le(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: u32,
) Failure!void {
    var buffer: [4]u8 = undefined;
    std.mem.writeInt(u32, &buffer, value, .little);
    list.appendSlice(allocator, &buffer) catch return error.OutOfMemory;
}

fn appendU32Be(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: u32,
) Failure!void {
    var buffer: [4]u8 = undefined;
    std.mem.writeInt(u32, &buffer, value, .big);
    list.appendSlice(allocator, &buffer) catch return error.OutOfMemory;
}

fn appendU64Le(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: u64,
) Failure!void {
    var buffer: [8]u8 = undefined;
    std.mem.writeInt(u64, &buffer, value, .little);
    list.appendSlice(allocator, &buffer) catch return error.OutOfMemory;
}

fn appendUtf16Plain(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    text: []const u8,
) Failure!void {
    for (text) |byte| {
        list.append(allocator, byte) catch return error.OutOfMemory;
        list.append(allocator, 0) catch return error.OutOfMemory;
    }
    list.appendSlice(allocator, &.{ 0, 0 }) catch
        return error.OutOfMemory;
}

fn appendEncodedText(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    text: []const u8,
    unicode: bool,
) Failure!void {
    if (unicode) {
        for (text) |byte| {
            list.append(allocator, byte) catch
                return error.OutOfMemory;
            list.append(allocator, 0) catch
                return error.OutOfMemory;
        }
    } else {
        list.appendSlice(allocator, text) catch
            return error.OutOfMemory;
    }
}

fn appendRawString(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    data_start_abs: usize,
    text: []const u8,
    unicode: bool,
) Failure!void {
    if (unicode) {
        if (((data_start_abs + list.items.len) & 1) != 0) {
            list.append(allocator, 0) catch return error.OutOfMemory;
        }
        appendUtf16Plain(list, allocator, text) catch
            return error.OutOfMemory;
    } else {
        list.appendSlice(allocator, text) catch return error.OutOfMemory;
        list.append(allocator, 0) catch return error.OutOfMemory;
    }
}

fn currentFiletime(io: std.Io) u64 {
    return filetimeFromNanoseconds(
        std.Io.Timestamp.now(io, .real).nanoseconds,
    );
}

fn unixSecondsFromNanoseconds(nanoseconds: i96) u32 {
    if (nanoseconds <= 0) return 0;
    const seconds = @divTrunc(nanoseconds, std.time.ns_per_s);
    if (seconds > std.math.maxInt(u32)) return std.math.maxInt(u32);
    return @intCast(seconds);
}

fn filetimeFromNanoseconds(nanoseconds: i96) u64 {
    if (nanoseconds <= 0) return 0;
    const ticks: u64 = @intCast(@divTrunc(nanoseconds, 100));
    return ticks + windows_epoch_offset;
}

const DosTimestamp = struct {
    date: u16,
    time: u16,
};

fn dosTimestamp(unix_seconds: u32) DosTimestamp {
    if (unix_seconds < std.time.epoch.dos) {
        return .{ .date = 0, .time = 0 };
    }
    const epoch_seconds = std.time.epoch.EpochSeconds{
        .secs = unix_seconds,
    };
    const year_day = epoch_seconds.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day_seconds = epoch_seconds.getDaySeconds();
    const year = @min(
        year_day.year,
        @as(std.time.epoch.Year, 2107),
    );
    const date: u16 =
        (@as(u16, year - 1980) << 9) |
        (@as(u16, month_day.month.numeric()) << 5) |
        (@as(u16, month_day.day_index) + 1);
    const time: u16 =
        (@as(u16, day_seconds.getHoursIntoDay()) << 11) |
        (@as(u16, day_seconds.getMinutesIntoHour()) << 5) |
        (@as(u16, day_seconds.getSecondsIntoMinute()) >> 1);
    return .{ .date = date, .time = time };
}

fn appendDosTimestamp(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    timestamp: DosTimestamp,
) Failure!void {
    try appendU16Le(list, allocator, timestamp.date);
    try appendU16Le(list, allocator, timestamp.time);
}

test "smb_server_allow_put_default_on" {
    const allocator = std.testing.allocator;
    const default_config = Config{};
    try std.testing.expect(default_config.allow_put);
    try std.testing.expectEqualStrings("share", default_config.share);
    try std.testing.expectEqual(@as(u32, 600_000), default_config.timeout_ms);

    var server = Server.init(allocator, .{ .allow_put = false });
    var state = SessionState.init(&server, std.testing.io);
    defer state.deinit(std.testing.io);
    var client = sock.FakeTcpClient.init(allocator, &.{});
    defer client.deinit();
    const request = Request{
        .frame = &.{},
        .command = command_create_directory,
        .flags = 0,
        .flags2 = 0,
        .tree_id = 2,
        .process_id = 1,
        .user_id = 1,
        .multiplex_id = 1,
        .words = &.{},
        .data = &.{},
        .data_abs = smb.SMB_HEADER_LEN + 3,
    };
    try std.testing.expectError(
        error.WriteProtected,
        state.dispatch(std.testing.io, &client, &request),
    );
}

test "smb_server_allowed_clients_reject" {
    const allocator = std.testing.allocator;
    var allowed = try IpAddressSet.parse(allocator, "192.0.2.11");
    defer allowed.deinit(allocator);

    var denied = sock.FakeTcpClient.init(allocator, &.{});
    defer denied.deinit();
    denied.peer_ip = try IpAddress.parse("192.0.2.10");
    var trace_bytes: [128]u8 = @splat(0);
    var trace = std.Io.Writer.fixed(&trace_bytes);
    var server = Server.init(allocator, .{
        .allowed_clients = &allowed,
        .trace = &trace,
    });
    try server.serveConnection(std.testing.io, &denied);

    try std.testing.expectEqual(@as(usize, 0), denied.sent.items.len);
    try std.testing.expectEqual(
        @as(usize, 0),
        denied.timeout_requests.items.len,
    );
    try std.testing.expectEqualStrings(
        "IP address 192.0.2.10 is not allowed\n",
        trace.buffered(),
    );
}

test "smb_server_path_resolution_stays_in_root" {
    const allocator = std.testing.allocator;
    const root = try resolveSmbPath(
        std.testing.io,
        allocator,
        "/srv/share",
        "\\a//b\\",
    );
    defer allocator.free(root);
    try std.testing.expectEqualStrings("/srv/share/a/b", root);
    try std.testing.expectError(
        error.AccessDenied,
        resolveSmbPath(
            std.testing.io,
            allocator,
            "/srv/share",
            "../outside",
        ),
    );
    try std.testing.expectError(
        error.AccessDenied,
        resolveSmbPath(
            std.testing.io,
            allocator,
            "/srv/share",
            "a/../../outside",
        ),
    );
}

test "smb_server_glob_match_and_safe_names" {
    try std.testing.expect(globMatch("*.txt", "README.TXT"));
    try std.testing.expect(globMatch("file?.bin", "file7.bin"));
    try std.testing.expect(!globMatch("*.txt", "readme.md"));
    try std.testing.expect(isSafeSearchName("normal-name.txt"));
    try std.testing.expect(!isSafeSearchName(".."));
    try std.testing.expect(!isSafeSearchName("a/b"));
    try std.testing.expect(!isSafeSearchName("\xc3\xa9.txt"));
    try std.testing.expect(isSmbRootPath(""));
    try std.testing.expect(isSmbRootPath("\\."));
    try std.testing.expect(!isSmbRootPath("a"));
}

test "smb_server_ntlmv2_uses_supplied_username" {
    const allocator = std.testing.allocator;
    var server = Server.init(allocator, .{
        .password = "secret",
        .domain = "mydomain",
    });
    var state = SessionState.init(&server, std.testing.io);
    defer state.deinit(std.testing.io);
    state.challenge = .{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const client_challenge = [8]u8{ 9, 10, 11, 12, 13, 14, 15, 16 };

    var blob: std.ArrayList(u8) = .empty;
    defer blob.deinit(allocator);
    var word: [8]u8 = undefined;
    std.mem.writeInt(u32, word[0..4], 0x01010000, .big);
    blob.appendSlice(allocator, word[0..4]) catch return error.OutOfMemory;
    blob.appendNTimes(allocator, 0, 4) catch return error.OutOfMemory;
    std.mem.writeInt(u64, &word, 123_456_789, .big);
    blob.appendSlice(allocator, &word) catch return error.OutOfMemory;
    blob.appendSlice(allocator, &client_challenge) catch
        return error.OutOfMemory;
    blob.appendNTimes(allocator, 0, 4) catch return error.OutOfMemory;
    appendU16Le(&blob, allocator, 0x0002) catch
        return error.OutOfMemory;
    appendU16Le(
        &blob,
        allocator,
        @intCast(server.config.domain.len * 2),
    ) catch return error.OutOfMemory;
    blob.appendSlice(allocator, "m\x00y\x00d\x00o\x00m\x00a\x00i\x00n\x00") catch
        return error.OutOfMemory;
    blob.appendNTimes(allocator, 0, 8) catch return error.OutOfMemory;

    const response = smb.ntlmV2ResponsesWithBlob(
        allocator,
        state.challenge,
        "alice",
        "secret",
        "mydomain",
        blob.items,
        client_challenge,
    ) catch return error.TestUnexpectedResult;
    defer allocator.free(response.ntlm_response);

    try std.testing.expect(try state.verifyAuthentication(
        "alice",
        &response.lm_response,
        response.ntlm_response,
    ));
    try std.testing.expect(!try state.verifyAuthentication(
        "bob",
        &response.lm_response,
        response.ntlm_response,
    ));
}

test "smb_server_share_enum" {
    const allocator = std.testing.allocator;
    var exchange: std.ArrayList(u8) = .empty;
    defer exchange.deinit(allocator);
    try appendServerTestSession(&exchange, allocator, "IPC$");

    var words: [28]u8 = @splat(0);
    std.mem.writeInt(u16, words[4..6], 1024, .little);
    std.mem.writeInt(u16, words[6..8], 16384, .little);
    words[8] = 16;
    const parameter = [_]u8{
        0,   0,   'W', 'r', 'L', 'e', 'h', 0,
        'B', '1', '3', 'B', 'W', 'z', 0,   1,
        0,   0,   16,
    };
    std.mem.writeInt(u16, words[18..20], @intCast(parameter.len), .little);
    std.mem.writeInt(u16, words[20..22], 63, .little);
    try appendServerTestFrame(
        &exchange,
        allocator,
        0x25,
        0x8041,
        2,
        1,
        &words,
        &parameter,
    );

    const events = [_]sock.FakeTcpEvent{.{ .data = exchange.items }};
    var client = sock.FakeTcpClient.init(allocator, &events);
    defer client.deinit();
    var server = Server.init(allocator, .{ .is_naked = true });
    try server.serveConnection(std.testing.io, &client);

    try std.testing.expectEqual(@as(usize, 4), client.sent.items.len);
    for (client.sent.items) |wire| {
        try std.testing.expectEqual(@as(u32, 0), testSmbStatus(wire));
    }
    const reply = client.sent.items[3];
    const reply_words = testSmbWords(reply);
    try std.testing.expectEqual(@as(usize, 20), reply_words.len);
    const body = testSmbData(reply);
    const para_offset = @as(usize, readU16Le(reply_words, 8)) - 55;
    const data_offset = @as(usize, readU16Le(reply_words, 14)) - 55;
    const para = body[para_offset..][0..8];
    try std.testing.expectEqual(@as(u16, 0), readU16Le(para, 0));
    try std.testing.expectEqual(@as(u16, 2), readU16Le(para, 4));
    try std.testing.expectEqual(@as(u16, 2), readU16Le(para, 6));

    const shares = body[data_offset..];
    try std.testing.expectEqualStrings("IPC$", shares[0..4]);
    try std.testing.expectEqual(@as(u16, 3), readU16Le(shares, 14));
    try std.testing.expectEqual(@as(u16, 40), readU16Le(shares, 16));
    try std.testing.expectEqualStrings("share", shares[20..25]);
    try std.testing.expectEqual(@as(u16, 0), readU16Le(shares, 34));
    try std.testing.expectEqual(@as(u16, 44), readU16Le(shares, 36));
    try std.testing.expectEqualStrings("IPC", shares[40..43]);
    try std.testing.expectEqualStrings("Netwox share", shares[44..56]);
}

test "smb_server_rap_management_subcommands" {
    const allocator = std.testing.allocator;
    var exchange: std.ArrayList(u8) = .empty;
    defer exchange.deinit(allocator);
    try appendServerTestSession(&exchange, allocator, "IPC$");

    var share_param: std.ArrayList(u8) = .empty;
    defer share_param.deinit(allocator);
    try appendU16Le(&share_param, allocator, rap_subcmd_netsharegetinfo);
    share_param.appendSlice(allocator, "zWrLh\x00B13BWz\x00share\x00") catch
        return error.OutOfMemory;
    try appendU16Le(&share_param, allocator, 1);
    try appendU16Le(&share_param, allocator, 4096);
    try appendServerTestRap(
        &exchange,
        allocator,
        share_param.items,
    );

    var server_param: std.ArrayList(u8) = .empty;
    defer server_param.deinit(allocator);
    try appendU16Le(&server_param, allocator, rap_subcmd_netservergetinfo);
    server_param.appendSlice(allocator, "WrLh\x00B16BBDz\x00") catch
        return error.OutOfMemory;
    try appendU16Le(&server_param, allocator, 1);
    try appendU16Le(&server_param, allocator, 4096);
    try appendServerTestRap(
        &exchange,
        allocator,
        server_param.items,
    );

    var wksta_param: std.ArrayList(u8) = .empty;
    defer wksta_param.deinit(allocator);
    try appendU16Le(&wksta_param, allocator, rap_subcmd_netwkstagetinfo);
    wksta_param.appendSlice(allocator, "WrLh\x00zzzBBzz\x00") catch
        return error.OutOfMemory;
    try appendU16Le(&wksta_param, allocator, 10);
    try appendU16Le(&wksta_param, allocator, 4096);
    try appendServerTestRap(
        &exchange,
        allocator,
        wksta_param.items,
    );

    var enum2_param: std.ArrayList(u8) = .empty;
    defer enum2_param.deinit(allocator);
    try appendU16Le(&enum2_param, allocator, rap_subcmd_netserverenum2);
    enum2_param.appendSlice(allocator, "WrLehDO\x00B16BBDz\x00") catch
        return error.OutOfMemory;
    try appendU16Le(&enum2_param, allocator, 1);
    try appendU16Le(&enum2_param, allocator, 4096);
    try appendU32Le(&enum2_param, allocator, 0);
    try appendServerTestRap(
        &exchange,
        allocator,
        enum2_param.items,
    );

    const events = [_]sock.FakeTcpEvent{.{ .data = exchange.items }};
    var client = sock.FakeTcpClient.init(allocator, &events);
    defer client.deinit();
    var server = Server.init(allocator, .{ .is_naked = true });
    try server.serveConnection(std.testing.io, &client);

    try std.testing.expectEqual(@as(usize, 7), client.sent.items.len);
    for (client.sent.items[3..]) |wire| {
        try std.testing.expectEqual(@as(u32, 0), testSmbStatus(wire));
        try std.testing.expectEqual(
            @as(usize, 20),
            testSmbWords(wire).len,
        );
    }

    const share_reply = client.sent.items[3];
    const share_words = testSmbWords(share_reply);
    const share_body = testSmbData(share_reply);
    const share_data_offset = @as(usize, readU16Le(share_words, 14)) - 55;
    const share_data = share_body[share_data_offset..];
    try std.testing.expect(std.mem.indexOf(
        u8,
        share_data,
        "Netwox share",
    ) != null);

    const server_reply = client.sent.items[4];
    const server_words = testSmbWords(server_reply);
    const server_body = testSmbData(server_reply);
    const server_data_offset = @as(usize, readU16Le(server_words, 14)) - 55;
    try std.testing.expect(std.mem.startsWith(
        u8,
        server_body[server_data_offset..],
        "server",
    ));

    const enum_reply = client.sent.items[6];
    const enum_words = testSmbWords(enum_reply);
    const enum_body = testSmbData(enum_reply);
    const enum_para_offset = @as(usize, readU16Le(enum_words, 8)) - 55;
    const enum_para = enum_body[enum_para_offset..][0..8];
    try std.testing.expectEqual(@as(u16, 1), readU16Le(enum_para, 4));
    try std.testing.expectEqual(@as(u16, 1), readU16Le(enum_para, 6));
}

test "smb_server_verbose_debug_trace" {
    const allocator = std.testing.allocator;
    var exchange: std.ArrayList(u8) = .empty;
    defer exchange.deinit(allocator);
    try appendServerTestFrame(
        &exchange,
        allocator,
        0x72,
        0x0041,
        0,
        0,
        &.{},
        &.{ 0x02, 'N', 'T', ' ', 'L', 'M', ' ', '0', '.', '1', '2', 0 },
    );
    const events = [_]sock.FakeTcpEvent{.{ .data = exchange.items }};
    var client = sock.FakeTcpClient.init(allocator, &events);
    defer client.deinit();
    var trace_buffer: [4096]u8 = @splat(0);
    var trace = std.Io.Writer.fixed(&trace_buffer);
    var server = Server.init(allocator, .{
        .is_naked = true,
        .verbose = true,
        .debug = true,
        .trace = &trace,
    });
    try server.serveConnection(std.testing.io, &client);

    const output = trace.buffered();
    try std.testing.expect(std.mem.indexOf(
        u8,
        output,
        "Function netwox_smbsercmd_negotiate",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "SMB recv: ") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "SMB send: ") != null);
}

test "smb_server_transaction2_metadata" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path },
    );
    defer allocator.free(root);
    const file_path = try std.fs.path.join(allocator, &.{ root, "info.bin" });
    defer allocator.free(file_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = file_path,
        .data = "12345",
    });

    var exchange: std.ArrayList(u8) = .empty;
    defer exchange.deinit(allocator);
    try appendServerTestSession(&exchange, allocator, "share");

    var path_parameter: std.ArrayList(u8) = .empty;
    defer path_parameter.deinit(allocator);
    try appendU16Le(&path_parameter, allocator, 1018);
    try path_parameter.appendNTimes(allocator, 0, 4);
    try appendUtf16Plain(&path_parameter, allocator, "info.bin");
    try appendServerTestTransaction2(
        &exchange,
        allocator,
        5,
        path_parameter.items,
    );

    var fs_parameter: [2]u8 = undefined;
    std.mem.writeInt(u16, &fs_parameter, 261, .little);
    try appendServerTestTransaction2(
        &exchange,
        allocator,
        3,
        &fs_parameter,
    );

    const events = [_]sock.FakeTcpEvent{.{ .data = exchange.items }};
    var client = sock.FakeTcpClient.init(allocator, &events);
    defer client.deinit();
    var server = Server.init(allocator, .{
        .rootdir = root,
        .is_naked = true,
    });
    try server.serveConnection(io, &client);
    try std.testing.expectEqual(@as(usize, 5), client.sent.items.len);
    for (client.sent.items) |wire| {
        try std.testing.expectEqual(@as(u32, 0), testSmbStatus(wire));
    }

    const file_info = testSmbData(client.sent.items[3])[1..];
    try std.testing.expectEqual(@as(usize, 88), file_info.len);
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(
        u32,
        file_info[32..36],
        .little,
    ));
    try std.testing.expectEqual(@as(u64, 5), std.mem.readInt(
        u64,
        file_info[40..48],
        .little,
    ));
    try std.testing.expectEqual(@as(u64, 5), std.mem.readInt(
        u64,
        file_info[48..56],
        .little,
    ));
    try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(
        u32,
        file_info[56..60],
        .little,
    ));
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(
        u32,
        file_info[64..68],
        .little,
    ));
    try std.testing.expectEqual(@as(u32, 16), std.mem.readInt(
        u32,
        file_info[68..72],
        .little,
    ));
    try std.testing.expectEqualSlices(
        u8,
        &.{ 'i', 0, 'n', 0, 'f', 0, 'o', 0, '.', 0, 'b', 0, 'i', 0, 'n', 0 },
        file_info[72..88],
    );

    const fs_info = testSmbData(client.sent.items[4])[1..];
    try std.testing.expectEqual(@as(usize, 20), fs_info.len);
    try std.testing.expectEqual(@as(u32, 3), std.mem.readInt(
        u32,
        fs_info[0..4],
        .little,
    ));
    try std.testing.expectEqual(@as(u32, 255), std.mem.readInt(
        u32,
        fs_info[4..8],
        .little,
    ));
    try std.testing.expectEqual(@as(u32, 8), std.mem.readInt(
        u32,
        fs_info[8..12],
        .little,
    ));
    try std.testing.expectEqualSlices(
        u8,
        &.{ 'N', 0, 'T', 0, 'F', 0, 'S', 0 },
        fs_info[12..20],
    );
}

test "smb_server_roundtrip_core" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path },
    );
    defer allocator.free(root);
    const hello_path = try std.fs.path.join(
        allocator,
        &.{ root, "hello.txt" },
    );
    defer allocator.free(hello_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = hello_path,
        .data = "hello",
    });

    var exchange: std.ArrayList(u8) = .empty;
    defer exchange.deinit(allocator);
    try appendServerTestSession(&exchange, allocator, "share");

    var query_path: std.ArrayList(u8) = .empty;
    defer query_path.deinit(allocator);
    try appendTestBufferPath(
        &query_path,
        allocator,
        smb.SMB_HEADER_LEN + 1 + 2,
        "hello.txt",
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        0x08,
        0x8041,
        2,
        1,
        &.{},
        query_path.items,
    );

    var open_words: std.ArrayList(u8) = .empty;
    defer open_words.deinit(allocator);
    try open_words.appendSlice(allocator, &.{ 0xff, 0, 0, 0 });
    try appendU16Le(&open_words, allocator, 0);
    try appendU16Le(&open_words, allocator, 0);
    try appendU16Le(&open_words, allocator, 0);
    try appendU16Le(&open_words, allocator, 0);
    try appendU32Le(&open_words, allocator, 0);
    try appendU16Le(&open_words, allocator, 1);
    try appendU32Le(&open_words, allocator, 0);
    try appendU32Le(&open_words, allocator, 0);
    try appendU32Le(&open_words, allocator, 0);
    var open_path: std.ArrayList(u8) = .empty;
    defer open_path.deinit(allocator);
    try appendTestBufferPath(
        &open_path,
        allocator,
        smb.SMB_HEADER_LEN + 1 + 30 + 2,
        "hello.txt",
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        0x2d,
        0x8041,
        2,
        1,
        open_words.items,
        open_path.items,
    );

    var read_words: std.ArrayList(u8) = .empty;
    defer read_words.deinit(allocator);
    try read_words.appendSlice(allocator, &.{ 0xff, 0, 0, 0 });
    try appendU16Le(&read_words, allocator, 1);
    try appendU32Le(&read_words, allocator, 0);
    try appendU16Le(&read_words, allocator, 256);
    try appendU16Le(&read_words, allocator, 256);
    try appendU32Le(&read_words, allocator, 0);
    try appendU16Le(&read_words, allocator, 256);
    try appendServerTestFrame(
        &exchange,
        allocator,
        0x2e,
        0x8041,
        2,
        1,
        read_words.items,
        &.{},
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        0x04,
        0x8041,
        2,
        1,
        &.{ 1, 0, 0xff, 0xff, 0xff, 0xff },
        &.{},
    );

    var find_parameter: std.ArrayList(u8) = .empty;
    defer find_parameter.deinit(allocator);
    try appendU16Le(&find_parameter, allocator, 0x0036);
    try appendU16Le(&find_parameter, allocator, 100);
    try appendU16Le(&find_parameter, allocator, find2_flag_close_on_eos);
    try appendU16Le(&find_parameter, allocator, find_info_both_directory);
    try appendU32Le(&find_parameter, allocator, 0);
    try appendUtf16Plain(&find_parameter, allocator, "\\*");
    var find_words: std.ArrayList(u8) = .empty;
    defer find_words.deinit(allocator);
    try appendU16Le(
        &find_words,
        allocator,
        @intCast(find_parameter.items.len),
    );
    try appendU16Le(&find_words, allocator, 0);
    try appendU16Le(&find_words, allocator, 1024);
    try appendU16Le(&find_words, allocator, 16384);
    find_words.append(allocator, 16) catch return error.OutOfMemory;
    find_words.append(allocator, 0) catch return error.OutOfMemory;
    try appendU16Le(&find_words, allocator, 0);
    try appendU32Le(&find_words, allocator, 1000);
    try appendU16Le(&find_words, allocator, 0);
    try appendU16Le(
        &find_words,
        allocator,
        @intCast(find_parameter.items.len),
    );
    try appendU16Le(&find_words, allocator, 66);
    try appendU16Le(&find_words, allocator, 0);
    try appendU16Le(
        &find_words,
        allocator,
        66 + @as(u16, @intCast(find_parameter.items.len)),
    );
    find_words.append(allocator, 1) catch return error.OutOfMemory;
    find_words.append(allocator, 0) catch return error.OutOfMemory;
    try appendU16Le(&find_words, allocator, 1);
    var find_data: std.ArrayList(u8) = .empty;
    defer find_data.deinit(allocator);
    try find_data.append(allocator, 0);
    try find_data.appendSlice(allocator, find_parameter.items);
    try appendServerTestFrame(
        &exchange,
        allocator,
        0x32,
        0x8041,
        2,
        1,
        find_words.items,
        find_data.items,
    );

    var create_words: std.ArrayList(u8) = .empty;
    defer create_words.deinit(allocator);
    try create_words.appendSlice(allocator, &.{ 0xff, 0, 0, 0 });
    try appendU16Le(&create_words, allocator, 0);
    try appendU16Le(&create_words, allocator, 1);
    try appendU16Le(&create_words, allocator, 0);
    try appendU16Le(&create_words, allocator, 0);
    try appendU32Le(&create_words, allocator, 0);
    try appendU16Le(&create_words, allocator, 0x12);
    try appendU32Le(&create_words, allocator, 0);
    try appendU32Le(&create_words, allocator, 0);
    try appendU32Le(&create_words, allocator, 0);
    var create_path: std.ArrayList(u8) = .empty;
    defer create_path.deinit(allocator);
    try appendTestBufferPath(
        &create_path,
        allocator,
        smb.SMB_HEADER_LEN + 1 + 30 + 2,
        "new.txt",
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        0x2d,
        0x8041,
        2,
        1,
        create_words.items,
        create_path.items,
    );

    var write_words: std.ArrayList(u8) = .empty;
    defer write_words.deinit(allocator);
    try write_words.appendSlice(allocator, &.{ 0xff, 0, 0, 0 });
    try appendU16Le(&write_words, allocator, 2);
    try appendU32Le(&write_words, allocator, 0);
    try appendU32Le(&write_words, allocator, 0);
    try appendU16Le(&write_words, allocator, 0);
    try appendU16Le(&write_words, allocator, 3);
    try appendU16Le(&write_words, allocator, 0);
    try appendU16Le(&write_words, allocator, 3);
    try appendU16Le(&write_words, allocator, 60);
    try appendServerTestFrame(
        &exchange,
        allocator,
        0x2f,
        0x8041,
        2,
        1,
        write_words.items,
        &.{ 0, 'a', 'b', 'c' },
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        0x04,
        0x8041,
        2,
        1,
        &.{ 2, 0, 0xff, 0xff, 0xff, 0xff },
        &.{},
    );

    const events = [_]sock.FakeTcpEvent{.{ .data = exchange.items }};
    var client = sock.FakeTcpClient.init(allocator, &events);
    defer client.deinit();
    var server = Server.init(allocator, .{
        .rootdir = root,
        .is_naked = true,
    });
    try server.serveConnection(io, &client);
    try std.testing.expectEqual(@as(usize, 11), client.sent.items.len);
    for (client.sent.items) |wire| {
        try std.testing.expectEqual(@as(u32, 0), testSmbStatus(wire));
    }

    const read_reply = client.sent.items[5];
    const read_words_reply = testSmbWords(read_reply);
    try std.testing.expectEqual(@as(usize, 24), read_words_reply.len);
    const read_params = read_words_reply[4..];
    try std.testing.expectEqual(@as(u16, 5), readU16Le(read_params, 6));
    const read_data = testSmbData(read_reply);
    try std.testing.expect(std.mem.endsWith(u8, read_data, "hello"));

    const find_reply = client.sent.items[7];
    const find_words_reply = testSmbWords(find_reply);
    const find_body = testSmbData(find_reply);
    const para_offset = @as(usize, readU16Le(find_words_reply, 8)) - 55;
    const data_offset = @as(usize, readU16Le(find_words_reply, 14)) - 55;
    const para = find_body[para_offset..][0..10];
    try std.testing.expectEqual(@as(u16, 1), readU16Le(para, 2));
    try std.testing.expectEqual(@as(u16, 1), readU16Le(para, 4));
    const find_reply_data = find_body[data_offset..];
    try std.testing.expect(std.mem.indexOf(
        u8,
        find_reply_data,
        &[_]u8{ 'h', 0, 'e', 0, 'l', 0, 'l', 0, 'o', 0 },
    ) != null);

    const new_path = try std.fs.path.join(allocator, &.{ root, "new.txt" });
    defer allocator.free(new_path);
    const written = try std.Io.Dir.cwd().readFileAlloc(
        io,
        new_path,
        allocator,
        .limited(16),
    );
    defer allocator.free(written);
    try std.testing.expectEqualStrings("abc", written);
}

test "smb_server_extended_commands_and_metadata" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path },
    );
    defer allocator.free(root);
    const dir_path = try std.fs.path.join(allocator, &.{ root, "dir" });
    defer allocator.free(dir_path);
    try std.Io.Dir.cwd().createDir(io, dir_path, .default_dir);

    var exchange: std.ArrayList(u8) = .empty;
    defer exchange.deinit(allocator);
    try appendServerTestSession(&exchange, allocator, "share");
    const zero6 = [_]u8{ 0, 0, 0, 0, 0, 0 };
    const zero8 = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0 };
    var zero14 = [_]u8{
        0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0,
    };
    std.mem.writeInt(u16, zero14[0..2], 1, .little);

    var create_data: std.ArrayList(u8) = .empty;
    defer create_data.deinit(allocator);
    try appendAsciiBufferPath(&create_data, allocator, "created.txt");
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_create,
        0x0041,
        2,
        1,
        &zero6,
        create_data.items,
    );

    var new_data: std.ArrayList(u8) = .empty;
    defer new_data.deinit(allocator);
    try appendAsciiBufferPath(&new_data, allocator, "new.txt");
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_create_new,
        0x0041,
        2,
        1,
        &zero6,
        new_data.items,
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_create_new,
        0x0041,
        2,
        1,
        &zero6,
        new_data.items,
    );

    var temp_data: std.ArrayList(u8) = .empty;
    defer temp_data.deinit(allocator);
    try appendAsciiBufferPath(&temp_data, allocator, "\\");
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_create_temporary,
        0x0041,
        2,
        1,
        &zero6,
        temp_data.items,
    );

    var dir_data: std.ArrayList(u8) = .empty;
    defer dir_data.deinit(allocator);
    try appendAsciiBufferPath(&dir_data, allocator, "dir");
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_check_directory,
        0x0041,
        2,
        1,
        &.{},
        dir_data.items,
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_check_directory,
        0x0041,
        2,
        1,
        &.{},
        create_data.items,
    );

    var seek_begin: [8]u8 = @splat(0);
    std.mem.writeInt(u16, seek_begin[0..2], 1, .little);
    std.mem.writeInt(u16, seek_begin[2..4], 0, .little);
    std.mem.writeInt(u32, seek_begin[4..8], 5, .little);
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_seek,
        0x0041,
        2,
        1,
        &seek_begin,
        &.{},
    );
    var seek_current = seek_begin;
    std.mem.writeInt(u16, seek_current[2..4], 1, .little);
    std.mem.writeInt(u32, seek_current[4..8], 2, .little);
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_seek,
        0x0041,
        2,
        1,
        &seek_current,
        &.{},
    );
    var seek_end = seek_begin;
    std.mem.writeInt(u16, seek_end[2..4], 2, .little);
    std.mem.writeInt(u32, seek_end[4..8], 0, .little);
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_seek,
        0x0041,
        2,
        1,
        &seek_end,
        &.{},
    );

    const file_words = [_]u8{ 1, 0 };
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_query_information2,
        0x0041,
        2,
        1,
        &file_words,
        &.{},
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_set_information2,
        0x0041,
        2,
        1,
        &zero14,
        &.{},
    );

    var nt_create_words: [48]u8 = @splat(0);
    nt_create_words[0..4].* = .{ 0xff, 0, 0, 0 };
    const nt_name = "nt-new.txt";
    std.mem.writeInt(
        u16,
        nt_create_words[5..7],
        @intCast(nt_name.len + 1),
        .little,
    );
    std.mem.writeInt(u32, nt_create_words[15..19], 3, .little);
    std.mem.writeInt(u32, nt_create_words[35..39], 2, .little);
    var nt_create_data: [nt_name.len + 1]u8 = undefined;
    @memcpy(nt_create_data[0..nt_name.len], nt_name);
    nt_create_data[nt_name.len] = 0;
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_nt_create_andx,
        0x0041,
        2,
        1,
        &nt_create_words,
        &nt_create_data,
    );

    var rename_data: std.ArrayList(u8) = .empty;
    defer rename_data.deinit(allocator);
    try appendAsciiBufferPath(&rename_data, allocator, "nt-new.txt");
    try appendAsciiBufferPath(&rename_data, allocator, "nt-renamed.txt");
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_nt_rename,
        0x0041,
        2,
        1,
        &zero8,
        rename_data.items,
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_nt_cancel,
        0x0041,
        2,
        1,
        &.{},
        &.{},
    );

    var nt_transact_words: [46]u8 = @splat(0);
    nt_transact_words[35] = 4;
    std.mem.writeInt(u16, nt_transact_words[36..38], 2, .little);
    std.mem.writeInt(
        u16,
        nt_transact_words[38..40],
        @truncate(ntioctl_fsctl_is_volume_mounted),
        .little,
    );
    std.mem.writeInt(
        u16,
        nt_transact_words[40..42],
        @truncate(ntioctl_fsctl_is_volume_mounted >> 16),
        .little,
    );
    nt_transact_words[44] = 1;
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_nt_transact,
        0x0041,
        2,
        1,
        &nt_transact_words,
        &.{},
    );
    std.mem.writeInt(
        u16,
        nt_transact_words[38..40],
        @truncate(ntioctl_fsctl_get_reparse_point),
        .little,
    );
    std.mem.writeInt(
        u16,
        nt_transact_words[40..42],
        @truncate(ntioctl_fsctl_get_reparse_point >> 16),
        .little,
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_nt_transact,
        0x0041,
        2,
        1,
        &nt_transact_words,
        &.{},
    );

    const close_tree_words = [_]u8{ 4, 0, 0, 0, 0, 0 };
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_close_tree_disconnect,
        0x0041,
        2,
        1,
        &close_tree_words,
        &.{},
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_close,
        0x0041,
        2,
        1,
        &close_tree_words,
        &.{},
    );

    const events = [_]sock.FakeTcpEvent{.{ .data = exchange.items }};
    var client = sock.FakeTcpClient.init(allocator, &events);
    defer client.deinit();
    var server = Server.init(allocator, .{
        .rootdir = root,
        .is_naked = true,
    });
    try server.serveConnection(io, &client);
    try std.testing.expectEqual(@as(usize, 21), client.sent.items.len);

    const expected_statuses = [_]u32{
        0,
        0,
        0,
        0,
        0,
        0xc000_0035,
        0,
        0,
        0xc000_0103,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0xc000_0275,
        0,
        0xc000_000d,
    };
    for (client.sent.items, expected_statuses) |wire, expected| {
        try std.testing.expectEqual(expected, testSmbStatus(wire));
    }

    const create_reply_words = testSmbWords(client.sent.items[3]);
    try std.testing.expectEqual(@as(usize, 2), create_reply_words.len);
    const created_file_id = readU16Le(create_reply_words, 0);
    try std.testing.expect(created_file_id != 0);
    const temp_reply_words = testSmbWords(client.sent.items[6]);
    const temp_reply_data = testSmbData(client.sent.items[6]);
    try std.testing.expectEqual(@as(usize, 2), temp_reply_words.len);
    try std.testing.expect(temp_reply_data[0] == 0x04);
    const temp_path_text = std.mem.sliceTo(temp_reply_data[1..], 0);
    try std.testing.expect(std.mem.startsWith(u8, temp_path_text, "\\~smbtmp-"));

    try std.testing.expectEqual(
        @as(u32, 5),
        readU32Le(testSmbWords(client.sent.items[9]), 0),
    );
    try std.testing.expectEqual(
        @as(u32, 7),
        readU32Le(testSmbWords(client.sent.items[10]), 0),
    );
    try std.testing.expectEqual(
        @as(u32, 0),
        readU32Le(testSmbWords(client.sent.items[11]), 0),
    );
    try std.testing.expectEqual(
        @as(usize, 22),
        testSmbWords(client.sent.items[12]).len,
    );

    const nt_create_reply = testSmbWords(client.sent.items[14]);
    try std.testing.expectEqual(@as(usize, 68), nt_create_reply.len);
    const nt_file_id = readU16Le(nt_create_reply, 5);
    try std.testing.expect(nt_file_id != 0);
    const renamed_path = try std.fs.path.join(
        allocator,
        &.{ root, "nt-renamed.txt" },
    );
    defer allocator.free(renamed_path);
    _ = try statPath(io, renamed_path);
    try std.testing.expectEqual(
        @as(usize, 36),
        testSmbWords(client.sent.items[17]).len,
    );

    const created_path = try std.fs.path.join(
        allocator,
        &.{ root, "created.txt" },
    );
    defer allocator.free(created_path);
    _ = try statPath(io, created_path);
}

const ConcurrentProbeState = struct {
    io: std.Io,
    entered: std.atomic.Value(usize) = .init(0),
    overlap: std.atomic.Value(bool) = .init(false),
    closed: std.atomic.Value(usize) = .init(0),
};

const ConcurrentProbeTransport = struct {
    state: *ConcurrentProbeState,
    closed: bool = false,

    pub fn write(self: *ConcurrentProbeTransport, data: []const u8) !void {
        _ = self;
        _ = data;
    }

    pub fn read(
        self: *ConcurrentProbeTransport,
        buffer: []u8,
        timeout_ms: ?u32,
    ) !sock.TcpReadResult {
        _ = buffer;
        _ = timeout_ms;
        _ = self.state.entered.fetchAdd(1, .acq_rel);
        var attempts: usize = 0;
        while (attempts < 50) : (attempts += 1) {
            if (self.state.entered.load(.acquire) >= 2) {
                self.state.overlap.store(true, .release);
                break;
            }
            std.Io.sleep(
                self.state.io,
                std.Io.Duration.fromMilliseconds(1),
                .awake,
            ) catch break;
        }
        _ = self.state.entered.fetchSub(1, .acq_rel);
        return .ended;
    }

    pub fn remoteIp(self: *const ConcurrentProbeTransport) ?IpAddress {
        _ = self;
        return null;
    }

    pub fn close(self: *ConcurrentProbeTransport) void {
        if (self.closed) return;
        self.closed = true;
        _ = self.state.closed.fetchAdd(1, .acq_rel);
    }
};

const ConcurrentProbeServer = struct {
    state: *ConcurrentProbeState,
    remaining: usize,

    pub fn accept(self: *ConcurrentProbeServer) anyerror!ConcurrentProbeTransport {
        if (self.remaining == 0) return error.DataEnded;
        self.remaining -= 1;
        return .{ .state = self.state };
    }

    pub fn close(self: *ConcurrentProbeServer) void {
        _ = self;
    }
};

test "smb_server_serve_runs_clients_concurrently" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    var state = ConcurrentProbeState{ .io = threaded.io() };
    var listener = ConcurrentProbeServer{
        .state = &state,
        .remaining = 2,
    };
    var server = Server.init(std.testing.allocator, .{});
    try server.serve(threaded.io(), &listener);
    try std.testing.expect(state.overlap.load(.acquire));
    try std.testing.expectEqual(@as(usize, 2), state.closed.load(.acquire));
}

const TestBridge = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    session: *SessionState,
    to_server: std.ArrayList(u8) = .empty,
    server_offset: usize = 0,
    to_client: std.ArrayList(u8) = .empty,
    client_offset: usize = 0,

    fn deinit(self: *TestBridge) void {
        self.to_server.deinit(self.allocator);
        self.to_client.deinit(self.allocator);
    }

    fn appendFromClient(
        self: *TestBridge,
        data: []const u8,
    ) error{OutOfMemory}!void {
        if (self.server_offset == self.to_server.items.len) {
            self.to_server.clearRetainingCapacity();
            self.server_offset = 0;
        }
        self.to_server.appendSlice(self.allocator, data) catch
            return error.OutOfMemory;
    }

    fn readForServer(
        self: *TestBridge,
        buffer: []u8,
    ) error{OutOfMemory}!sock.TcpReadResult {
        const pending = self.to_server.items[self.server_offset..];
        if (pending.len == 0) return .ended;
        const count = @min(buffer.len, pending.len);
        @memcpy(buffer[0..count], pending[0..count]);
        self.server_offset += count;
        return .{ .data = buffer[0..count] };
    }

    fn appendFromServer(
        self: *TestBridge,
        data: []const u8,
    ) error{OutOfMemory}!void {
        self.to_client.appendSlice(self.allocator, data) catch
            return error.OutOfMemory;
    }

    fn pumpServer(
        self: *TestBridge,
        endpoint: *TestBridgeServer,
    ) error{ OutOfMemory, Channel }!void {
        _ = self.session.arena.reset(.retain_capacity);
        const maybe_frame = self.session.readFrame(endpoint) catch |failure|
            switch (failure) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Channel,
            };
        const frame = maybe_frame orelse return;
        const request = parseRequest(frame) catch return error.Channel;
        self.session.dispatch(self.io, endpoint, &request) catch |dispatch_failure| {
            self.session.sendReply(
                self.session.arena.allocator(),
                endpoint,
                &request,
                .{ .status = failureStatus(dispatch_failure) },
            ) catch |reply_failure| switch (reply_failure) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Channel,
            };
        };
    }

    fn readForClient(
        self: *TestBridge,
        buffer: []u8,
    ) error{ OutOfMemory, Channel }!sock.TcpReadResult {
        if (self.client_offset == self.to_client.items.len) {
            self.to_client.clearRetainingCapacity();
            self.client_offset = 0;
            var endpoint = TestBridgeServer{ .bridge = self };
            try self.pumpServer(&endpoint);
        }
        const pending = self.to_client.items[self.client_offset..];
        if (pending.len == 0) return .ended;
        const count = @min(buffer.len, pending.len);
        @memcpy(buffer[0..count], pending[0..count]);
        self.client_offset += count;
        return .{ .data = buffer[0..count] };
    }
};

const TestBridgeServer = struct {
    bridge: *TestBridge,

    pub fn write(self: *TestBridgeServer, data: []const u8) !void {
        return self.bridge.appendFromServer(data);
    }

    pub fn read(
        self: *TestBridgeServer,
        buffer: []u8,
        timeout_ms: ?u32,
    ) !sock.TcpReadResult {
        _ = timeout_ms;
        return self.bridge.readForServer(buffer);
    }

    fn remoteIp(self: *const TestBridgeServer) ?IpAddress {
        _ = self;
        return null;
    }
};

const TestBridgeClient = struct {
    bridge: *TestBridge,
    closed: bool = false,

    pub fn write(
        self: *TestBridgeClient,
        data: []const u8,
    ) error{ OutOfMemory, Channel, NotImplemented, InvalidParameter }!void {
        if (self.closed) return error.InvalidParameter;
        return self.bridge.appendFromClient(data);
    }

    pub fn read(
        self: *TestBridgeClient,
        buffer: []u8,
        timeout_ms: ?u32,
    ) error{ OutOfMemory, Channel, NotImplemented, InvalidParameter }!sock.TcpReadResult {
        _ = timeout_ms;
        if (self.closed) return error.InvalidParameter;
        return self.bridge.readForClient(buffer);
    }

    fn remoteIp(self: *const TestBridgeClient) ?IpAddress {
        _ = self;
        return null;
    }

    fn close(self: *TestBridgeClient) void {
        self.closed = true;
    }
};

test "smb_file_get_put_roundtrip" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path },
    );
    defer allocator.free(root);

    var server = Server.init(allocator, .{
        .share = "PUBLIC",
        .rootdir = root,
        .is_naked = true,
    });
    var session = SessionState.init(&server, io);
    defer session.deinit(io);
    var bridge = TestBridge{
        .allocator = allocator,
        .io = io,
        .session = &session,
    };
    defer bridge.deinit();
    var transport = TestBridgeClient{ .bridge = &bridge };

    const config = smb.Config{
        .server_ip = try IpAddress.parse("192.0.2.1"),
        .is_naked = true,
        .is_ipc = false,
        .netbios_name = "",
        .share = "PUBLIC",
        .user = "",
        .password = "",
        .auth_version = .ntlmv2,
        .timeout_ms = 5000,
    };
    var client = smb.Client.init(allocator, config, 0x1234);
    try client.begin(io, &transport);

    var payload: [1500]u8 = undefined;
    for (&payload, 0..) |*byte, index| {
        byte.* = @truncate(index * 37 + 11);
    }
    var file = try client.openFileForWrite(
        io,
        &transport,
        "roundtrip.bin",
        0,
    );
    var offset: usize = 0;
    while (offset < payload.len) {
        const end = @min(offset + 1024, payload.len);
        try client.writeFile(io, &transport, &file, payload[offset..end]);
        offset = end;
    }
    try client.closeFile(io, &transport, file);

    var read_file = try client.openFileForRead(
        io,
        &transport,
        "roundtrip.bin",
    );
    var downloaded: std.ArrayList(u8) = .empty;
    defer downloaded.deinit(allocator);
    while (true) {
        const chunk = try client.readFile(
            io,
            &transport,
            allocator,
            &read_file,
        );
        defer allocator.free(chunk);
        if (chunk.len == 0) break;
        try downloaded.appendSlice(allocator, chunk);
    }
    try client.closeFile(io, &transport, read_file);
    try client.end(io, &transport);
    try std.testing.expectEqualSlices(u8, &payload, downloaded.items);

    const stored_path = try std.fs.path.join(
        allocator,
        &.{ root, "roundtrip.bin" },
    );
    defer allocator.free(stored_path);
    const stored = try std.Io.Dir.cwd().readFileAlloc(
        io,
        stored_path,
        allocator,
        .limited(payload.len + 1),
    );
    defer allocator.free(stored);
    try std.testing.expectEqualSlices(u8, &payload, stored);
}

test "smb_server_multiple_trees_per_session" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path },
    );
    defer allocator.free(root);

    var exchange: std.ArrayList(u8) = .empty;
    defer exchange.deinit(allocator);
    try appendServerTestSession(&exchange, allocator, "PUBLIC");
    try appendServerTestTreeConnect(&exchange, allocator, 0, "PUBLIC");
    try appendServerTestTreeConnect(&exchange, allocator, 0, "IPC$");
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_query_information_disk,
        0x8041,
        2,
        1,
        &.{},
        &.{},
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_query_information_disk,
        0x8041,
        4,
        1,
        &.{},
        &.{},
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_query_information_disk,
        0x8041,
        99,
        1,
        &.{},
        &.{},
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_tree_disconnect,
        0x8041,
        4,
        1,
        &.{},
        &.{},
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_query_information_disk,
        0x8041,
        2,
        1,
        &.{},
        &.{},
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_query_information_disk,
        0x8041,
        4,
        1,
        &.{},
        &.{},
    );
    try appendServerTestFrame(
        &exchange,
        allocator,
        command_tree_disconnect,
        0x8041,
        2,
        1,
        &.{},
        &.{},
    );

    const events = [_]sock.FakeTcpEvent{.{ .data = exchange.items }};
    var client = sock.FakeTcpClient.init(allocator, &events);
    defer client.deinit();
    var server = Server.init(allocator, .{
        .share = "PUBLIC",
        .rootdir = root,
        .is_naked = true,
    });
    try server.serveConnection(io, &client);

    try std.testing.expectEqual(@as(usize, 12), client.sent.items.len);
    try std.testing.expectEqual(@as(u16, 2), testSmbTreeId(client.sent.items[2]));
    try std.testing.expectEqual(@as(u16, 3), testSmbTreeId(client.sent.items[3]));
    try std.testing.expectEqual(@as(u16, 4), testSmbTreeId(client.sent.items[4]));
    try std.testing.expectEqual(@as(u32, 0), testSmbStatus(client.sent.items[5]));
    try std.testing.expectEqual(
        @as(u32, 0xc000_00bb),
        testSmbStatus(client.sent.items[6]),
    );
    try std.testing.expectEqual(
        @as(u32, 0xc000_000d),
        testSmbStatus(client.sent.items[7]),
    );
    try std.testing.expectEqual(@as(u32, 0), testSmbStatus(client.sent.items[8]));
    try std.testing.expectEqual(@as(u32, 0), testSmbStatus(client.sent.items[9]));
    try std.testing.expectEqual(
        @as(u32, 0xc000_000d),
        testSmbStatus(client.sent.items[10]),
    );
    try std.testing.expectEqual(@as(u32, 0), testSmbStatus(client.sent.items[11]));
}

test "smb_server_locking_andx_matches_upstream_stub" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var server = Server.init(allocator, .{});
    var state = SessionState.init(&server, io);
    defer state.deinit(io);
    state.session_set = true;
    state.user_id = 1;
    try state.trees.append(allocator, .{
        .id = 2,
        .is_ipc = false,
    });
    const handle_path = try allocator.dupe(u8, "locked.bin");
    try state.handles.append(allocator, .{
        .id = 7,
        .tree_id = 2,
        .path = handle_path,
        .kind = .file,
        .access = .none,
    });

    var large_words: [16]u8 = @splat(0);
    large_words[0] = 0xFF;
    std.mem.writeInt(u16, large_words[4..6], 7, .little);
    large_words[6] = locking_andx_large_files;
    std.mem.writeInt(u16, large_words[12..14], 1, .little);
    std.mem.writeInt(u16, large_words[14..16], 1, .little);
    const large_data: [40]u8 = @splat(0);
    const large_request = Request{
        .frame = &.{},
        .command = command_locking_andx,
        .flags = 0,
        .flags2 = 0,
        .tree_id = 2,
        .process_id = 1,
        .user_id = 1,
        .multiplex_id = 1,
        .words = &large_words,
        .data = &large_data,
        .data_abs = 0,
    };
    const no_events = [_]sock.FakeTcpEvent{};
    var transport = sock.FakeTcpClient.init(allocator, &no_events);
    defer transport.deinit();
    try state.handleLockingAndX(&transport, &large_request);
    try std.testing.expectEqual(@as(usize, 1), transport.sent.items.len);
    try std.testing.expectEqual(@as(u32, 0), testSmbStatus(transport.sent.items[0]));

    var small_words: [16]u8 = @splat(0);
    small_words[0] = 0xFF;
    std.mem.writeInt(u16, small_words[4..6], 7, .little);
    std.mem.writeInt(u16, small_words[12..14], 1, .little);
    const small_data: [10]u8 = @splat(0);
    const small_request = Request{
        .frame = &.{},
        .command = command_locking_andx,
        .flags = 0,
        .flags2 = 0,
        .tree_id = 2,
        .process_id = 1,
        .user_id = 1,
        .multiplex_id = 1,
        .words = &small_words,
        .data = &small_data,
        .data_abs = 0,
    };
    try state.handleLockingAndX(&transport, &small_request);
    try std.testing.expectEqual(@as(usize, 2), transport.sent.items.len);

    var bad_data_request = small_request;
    bad_data_request.data = &large_data;
    try std.testing.expectError(
        error.InvalidParameter,
        state.handleLockingAndX(&transport, &bad_data_request),
    );

    var bad_count_words = small_words;
    std.mem.writeInt(u16, bad_count_words[12..14], 17, .little);
    var bad_count_request = small_request;
    bad_count_request.words = &bad_count_words;
    try std.testing.expectError(
        error.InvalidParameter,
        state.handleLockingAndX(&transport, &bad_count_request),
    );

    var missing_words = small_words;
    std.mem.writeInt(u16, missing_words[4..6], 99, .little);
    var missing_request = small_request;
    missing_request.words = &missing_words;
    try std.testing.expectError(
        error.BadFileId,
        state.handleLockingAndX(&transport, &missing_request),
    );

    state.handles.items[0].kind = .directory;
    try std.testing.expectError(
        error.BadFileId,
        state.handleLockingAndX(&transport, &small_request),
    );
}

fn appendServerTestTransaction2(
    output: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    subcommand: u16,
    parameter: []const u8,
) Failure!void {
    var words: std.ArrayList(u8) = .empty;
    defer words.deinit(allocator);
    try appendU16Le(&words, allocator, @intCast(parameter.len));
    try appendU16Le(&words, allocator, 0);
    try appendU16Le(&words, allocator, 1024);
    try appendU16Le(&words, allocator, 16384);
    words.append(allocator, 16) catch return error.OutOfMemory;
    words.append(allocator, 0) catch return error.OutOfMemory;
    try appendU16Le(&words, allocator, 0);
    try appendU32Le(&words, allocator, 1000);
    try appendU16Le(&words, allocator, 0);
    try appendU16Le(&words, allocator, @intCast(parameter.len));
    try appendU16Le(&words, allocator, 66);
    try appendU16Le(&words, allocator, 0);
    try appendU16Le(
        &words,
        allocator,
        66 + @as(u16, @intCast(parameter.len)),
    );
    words.append(allocator, 1) catch return error.OutOfMemory;
    words.append(allocator, 0) catch return error.OutOfMemory;
    try appendU16Le(&words, allocator, subcommand);
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(allocator);
    data.append(allocator, 0) catch return error.OutOfMemory;
    data.appendSlice(allocator, parameter) catch
        return error.OutOfMemory;
    try appendServerTestFrame(
        output,
        allocator,
        0x32,
        0x8041,
        2,
        1,
        words.items,
        data.items,
    );
}

fn appendServerTestRap(
    output: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    parameter: []const u8,
) Failure!void {
    var words: [28]u8 = @splat(0);
    std.mem.writeInt(u16, words[4..6], 1024, .little);
    std.mem.writeInt(u16, words[6..8], 16384, .little);
    words[8] = 16;
    std.mem.writeInt(
        u16,
        words[18..20],
        @intCast(parameter.len),
        .little,
    );
    std.mem.writeInt(u16, words[20..22], 63, .little);
    try appendServerTestFrame(
        output,
        allocator,
        0x25,
        0x0041,
        2,
        1,
        &words,
        parameter,
    );
}

fn appendServerTestSession(
    output: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    share: []const u8,
) Failure!void {
    try appendServerTestFrame(
        output,
        allocator,
        0x72,
        0x0041,
        0,
        0,
        &.{},
        &.{ 0x02, 'N', 'T', ' ', 'L', 'M', ' ', '0', '.', '1', '2', 0 },
    );

    var session_words: std.ArrayList(u8) = .empty;
    defer session_words.deinit(allocator);
    try session_words.appendSlice(allocator, &.{ 0xff, 0, 0, 0 });
    try appendU16Le(&session_words, allocator, 0xffff);
    try appendU16Le(&session_words, allocator, 1);
    try appendU16Le(&session_words, allocator, 0);
    try appendU32Le(&session_words, allocator, 1);
    try appendU16Le(&session_words, allocator, 0);
    try appendU16Le(&session_words, allocator, 0);
    try session_words.appendNTimes(allocator, 0, 4);
    try appendU32Le(&session_words, allocator, server_capabilities);
    try appendServerTestFrame(
        output,
        allocator,
        0x73,
        0x8041,
        0,
        0,
        session_words.items,
        &.{},
    );

    try appendServerTestTreeConnect(output, allocator, 0, share);
}

fn appendServerTestTreeConnect(
    output: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    tree_id: u16,
    share: []const u8,
) Failure!void {
    var tree_words: std.ArrayList(u8) = .empty;
    defer tree_words.deinit(allocator);
    try tree_words.appendSlice(allocator, &.{ 0xff, 0, 0, 0 });
    try appendU16Le(&tree_words, allocator, 0);
    try appendU16Le(&tree_words, allocator, 1);
    var full_share: std.ArrayList(u8) = .empty;
    defer full_share.deinit(allocator);
    try full_share.appendSlice(allocator, "\\\\server\\");
    try full_share.appendSlice(allocator, share);
    var tree_data: std.ArrayList(u8) = .empty;
    defer tree_data.deinit(allocator);
    try tree_data.append(allocator, 0);
    try appendUtf16Plain(&tree_data, allocator, full_share.items);
    try tree_data.appendSlice(allocator, "A:\x00");
    try appendServerTestFrame(
        output,
        allocator,
        0x75,
        0x8041,
        tree_id,
        1,
        tree_words.items,
        tree_data.items,
    );
}

fn appendServerTestFrame(
    output: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    command: u8,
    flags2: u16,
    tree_id: u16,
    user_id: u16,
    words: []const u8,
    data: []const u8,
) Failure!void {
    var message: std.ArrayList(u8) = .empty;
    defer message.deinit(allocator);
    message.appendSlice(allocator, &.{ 0xff, 'S', 'M', 'B' }) catch
        return error.OutOfMemory;
    message.append(allocator, command) catch return error.OutOfMemory;
    try appendU32Be(&message, allocator, 0);
    message.append(allocator, 0x18) catch return error.OutOfMemory;
    try appendU16Le(&message, allocator, flags2);
    try appendU16Le(&message, allocator, 0);
    message.appendNTimes(allocator, 0, 10) catch
        return error.OutOfMemory;
    try appendU16Le(&message, allocator, tree_id);
    try appendU16Le(&message, allocator, 0x1234);
    try appendU16Le(&message, allocator, user_id);
    try appendU16Le(&message, allocator, 0x5678);
    try appendCommandBody(&message, allocator, words, data);

    try appendU32Be(output, allocator, @intCast(message.items.len));
    output.appendSlice(allocator, message.items) catch
        return error.OutOfMemory;
}

fn appendTestBufferPath(
    output: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    data_start_abs: usize,
    path: []const u8,
) Failure!void {
    output.append(allocator, 0x05) catch return error.OutOfMemory;
    if (((data_start_abs + output.items.len) & 1) != 0) {
        output.append(allocator, 0) catch return error.OutOfMemory;
    }
    var utf16: std.ArrayList(u8) = .empty;
    defer utf16.deinit(allocator);
    try appendUtf16Plain(&utf16, allocator, path);
    output.appendSlice(allocator, utf16.items) catch
        return error.OutOfMemory;
}

fn appendAsciiBufferPath(
    output: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    path: []const u8,
) Failure!void {
    output.append(allocator, 0x04) catch return error.OutOfMemory;
    output.appendSlice(allocator, path) catch return error.OutOfMemory;
    output.append(allocator, 0) catch return error.OutOfMemory;
}

fn testSmbWords(wire_frame: []const u8) []const u8 {
    const message = wire_frame[4..];
    const word_count = message[smb.SMB_HEADER_LEN];
    const start = smb.SMB_HEADER_LEN + 1;
    return message[start .. start + @as(usize, word_count) * 2];
}

fn testSmbData(wire_frame: []const u8) []const u8 {
    const message = wire_frame[4..];
    const words = testSmbWords(wire_frame);
    const byte_count_offset = smb.SMB_HEADER_LEN + 1 + words.len;
    const byte_count = readU16Le(message, byte_count_offset);
    const data_start = byte_count_offset + 2;
    return message[data_start .. data_start + byte_count];
}

fn testSmbStatus(wire_frame: []const u8) u32 {
    return std.mem.readInt(u32, wire_frame[9..13], .big);
}

fn testSmbTreeId(wire_frame: []const u8) u16 {
    return readU16Le(wire_frame, 28);
}
