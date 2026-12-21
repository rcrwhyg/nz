//! SMB/CIFS v1 客户端能力首期。
//!
//! 对照 `spec/netwib/proto-smb.md`、`modules/smb/smbcli.c` 与相关 SMB 命令
//! 模块：支持 TCP/139 的 NetBIOS 会话及 445/裸 4 字节分帧，完成
//! Negotiate、SessionSetupAndX（LM/NTLMv1/NTLMv2）、TreeConnectAndX
//! IPC$、Transaction NetShareEnum、TreeDisconnect 与 Logoff。文件名仅
//! ASCII；测试通过脚本化 TCP 通道，不访问公网。

const std = @import("std");
const hash = @import("../dat/hash.zig");
const ip = @import("ip.zig");
const sock = @import("sock.zig");

const IpAddress = ip.IpAddress;

/// SMBv1 报文头固定长度。
pub const SMB_HEADER_LEN: usize = 32;
const default_max_message_size: u32 = 1400;
const netbios_header_len: usize = 4;

const command_negotiate: u8 = 0x72;
const command_session_setup_andx: u8 = 0x73;
const command_logoff_andx: u8 = 0x74;
const command_tree_connect_andx: u8 = 0x75;
const command_tree_disconnect: u8 = 0x71;
const command_transaction: u8 = 0x25;
const command_transaction2: u8 = 0x32;
const command_create_directory: u8 = 0x00;
const command_delete_directory: u8 = 0x01;
const command_close: u8 = 0x04;
const command_delete_file: u8 = 0x06;
const command_rename: u8 = 0x07;
const command_query_information: u8 = 0x08;
const command_open_andx: u8 = 0x2d;
const command_read_andx: u8 = 0x2e;
const command_write_andx: u8 = 0x2f;

const flag_reply: u8 = 0x80;
const flag_case_insensitive_paths: u8 = 0x08;
const flag_canonical_paths: u8 = 0x10;
const header_flags_default: u8 = flag_case_insensitive_paths |
    flag_canonical_paths;
const flag2_accept_long_path: u16 = 0x0001;
const flag2_use_long_path: u16 = 0x0040;
const flag2_nt_error: u16 = 0x4000;
const flag2_unicode: u16 = 0x8000;

const capability_unicode: u32 = 0x00000004;
const capability_large_files: u32 = 0x00000008;
const capability_nt_error: u32 = 0x00000040;
const capability_large_read: u32 = 0x00004000;
const capability_large_write: u32 = 0x00008000;
const capability_extended_security: u32 = 0x80000000;

const fileattr16_hidden: u16 = 0x0002;
const fileattr16_system: u16 = 0x0004;
const fileattr16_directory: u16 = 0x0010;
const fileattr16_archive: u16 = 0x0020;
const directory_search_attributes: u16 = fileattr16_directory |
    fileattr16_hidden | fileattr16_system | fileattr16_archive;
const file_search_attributes: u16 = fileattr16_hidden |
    fileattr16_system | fileattr16_archive;
const fileattr32_directory: u32 = 0x00000010;
const desired_access_write: u16 = 0x0001;
const open_function_open_existing: u16 = 0x0001;
const open_function_overwrite_existing: u16 = 0x0012;
const open_action_exist_opened: u32 = 0x0001;
const open_action_no_exist_created: u32 = 0x0002;
const open_action_exist_truncated: u32 = 0x0003;
const access_mode_mask: u16 = 0x0007;
const create_action_mask: u32 = 0x0003;
const file_block_len: u16 = 1024;
const time_no_change: u32 = 0xffffffff;

const security_mode_user_level: u8 = 0x01;

const transaction_name_pip_elanman = "\\PIPE\\LANMAN";
const transport_name_ipc = "IPC";
const negotiate_dialect = "NT LM 0.12";
const smb_buffer_format_ascii: u8 = 0x04;
const smb_buffer_format_unicode: u8 = 0x05;
const transaction2_query_words_len: usize = 30;
const transaction2_param_base_abs: usize = SMB_HEADER_LEN + 1 +
    transaction2_query_words_len + 2 + 1;
const transaction2_max_parameter_size: u16 = 1024;
const transaction2_max_data_size: u16 = 16384;
const transaction2_max_setup_count: u8 = 16;
const transaction2_subcommand_find_first2: u16 = 1;
const transaction2_subcommand_find_next2: u16 = 2;
const find2_flag_close_on_eos: u16 = 0x0002;
const find_info_both_directory: u16 = 260;
const find_max_entries: u16 = 100;
const max_find_pages: usize = 65_535;
const find_entry_header_len: usize = 66;
const find_short_name_storage_len: usize = 24;
const find_name_field_offset: usize =
    find_entry_header_len + find_short_name_storage_len;
const find_entry_padding_max: usize = 7;
const find_next_entry_offset_size: usize = 4;
const find_entry_file_size_offset: usize = 36;
const find_entry_attributes_offset: usize = 52;
const find_entry_name_length_offset: usize = 56;
const find_entry_short_name_length_offset: usize = 64;

/// SMB 客户端认证版本。
pub const AuthVersion = enum(u8) {
    /// LAN Manager。
    lm = 0,
    /// NTLMv1。
    ntlmv1 = 1,
    /// NTLMv2。
    ntlmv2 = 2,
    /// C 的未指定值：依次尝试 NTLMv2、NTLMv1、Lanman。
    unset = 3,
};

/// SMB 客户端失败分类。
pub const Error = error{
    /// 参数非法。
    InvalidParameter,
    /// 对端报文不符合 SMBv1 预期。
    Protocol,
    /// 会话建立或树连接认证失败。
    Authentication,
    /// 对端接受会话但命令返回非零状态。
    CommandFailed,
    /// 等待响应超时。
    Timeout,
    /// 底层 TCP 通道失败。
    Channel,
    /// 尚未实现的能力。
    NotImplemented,
    /// 本地文件系统操作失败。
    FileIo,
    /// 内存分配失败。
    OutOfMemory,
};

/// SMB 客户端配置。
pub const Config = struct {
    /// 服务器地址（用于 `\\server\share` TreeConnect 路径）。
    server_ip: IpAddress,
    /// 使用 445 式 4 字节长度前缀并跳过 NetBIOS 会话请求。
    is_naked: bool,
    /// 访问 IPC$（列共享）。
    is_ipc: bool,
    /// 可选 NetBIOS 服务器名。
    netbios_name: []const u8,
    /// 共享名；IPC 模式由客户端覆盖为 `IPC$`。
    share: []const u8,
    /// 用户名。
    user: []const u8,
    /// 密码。
    password: []const u8,
    /// 认证版本。
    auth_version: AuthVersion,
    /// 等待响应毫秒数。
    timeout_ms: u32,
    /// 打印阶段跟踪。
    verbose: bool = false,
    /// 打印报文十六进制。
    debug: bool = false,
    /// 跟踪/调试输出；null 时丢弃。
    trace: ?*std.Io.Writer = null,
    /// NTLMv2 时间戳（1601 起的 100ns 数）。
    ntlmv2_timestamp: u64 = 0,
    /// NTLMv2 客户端挑战。
    ntlmv2_client_challenge: [8]u8 = @splat(0),
};

/// 一条共享信息。
pub const Share = struct {
    /// 共享名。
    name: []u8,
    /// 注释。
    comment: []u8,
    /// 0=disk、1=printer、2=comm、3=IPC。
    share_type: u16,
};

/// 目录项。
pub const DirectoryEntry = struct {
    /// 文件名（解码为单字节 ASCII 风格，`\` 归一化为 `/`）。
    name: []u8,
    /// SMB 32 位文件属性。
    attributes: u32,
    /// EndOfFile 大小。
    file_size: u64,

    /// 是否为目录。
    pub fn isDirectory(self: *const DirectoryEntry) bool {
        return (self.attributes & fileattr32_directory) != 0;
    }
};

/// 同共享内重命名的源路径与目标路径。
pub const RenameNames = struct {
    /// 原路径。
    old_path: []const u8,
    /// 新路径。
    new_path: []const u8,
};

/// 已打开的远端文件游标。
pub const RemoteFile = struct {
    /// 服务端分配的 SMB 文件标识。
    file_id: u16,
    /// 下一次读取偏移。
    offset: u64 = 0,
};

/// 释放共享数组及其字符串。
pub fn freeShares(allocator: std.mem.Allocator, shares: []Share) void {
    for (shares) |share| {
        allocator.free(share.name);
        allocator.free(share.comment);
    }
    allocator.free(shares);
}

/// 释放目录项数组及其字符串。
pub fn freeDirectoryEntries(
    allocator: std.mem.Allocator,
    entries: []DirectoryEntry,
) void {
    for (entries) |entry| allocator.free(entry.name);
    allocator.free(entries);
}

/// 默认认证顺序：未指定时先试 NTLMv2。
pub fn authAttempts(config: Config) [3]AuthVersion {
    return switch (config.auth_version) {
        .unset => .{ .ntlmv2, .ntlmv1, .lm },
        else => .{ config.auth_version, config.auth_version, config.auth_version },
    };
}

const Header = struct {
    command: u8,
    status: u32,
    flags: u8,
    flags2: u16,
    tree_id: u16,
    process_id: u32,
    user_id: u16,
    multiplex_id: u16,
};

const ParsedMessage = struct {
    frame: []u8,
    header: Header,
    words: []const u8,
    data: []const u8,

    fn deinit(self: *ParsedMessage, allocator: std.mem.Allocator) void {
        allocator.free(self.frame);
        self.* = undefined;
    }
};

const Transaction2Reply = struct {
    para: []u8,
    data: []u8,
    is_unicode: bool,

    fn deinit(
        self: *Transaction2Reply,
        allocator: std.mem.Allocator,
    ) void {
        allocator.free(self.para);
        allocator.free(self.data);
        self.* = undefined;
    }
};

const FindResult = struct {
    search_id: u16 = 0,
    end_of_search: bool = false,
    last_name: ?[]u8 = null,

    fn deinit(
        self: *FindResult,
        allocator: std.mem.Allocator,
    ) void {
        if (self.last_name) |last_name| allocator.free(last_name);
        self.last_name = null;
    }
};

const FileOpenMode = enum {
    read,
    write,
};

/// 有状态 SMBv1 客户端。
pub const Client = struct {
    allocator: std.mem.Allocator,
    config: Config,
    process_id: u32,
    multiplex_id: u16 = 0,
    capabilities: u32 = 0,
    security_mode: u8 = 0,
    max_message_size: u32 = default_max_message_size,
    vcid: u32 = 0,
    challenge: [8]u8 = @splat(0),
    domain_buffer: [64]u8 = @splat(0),
    domain_len: usize = 0,
    user_id: u16 = 0,
    tree_id: u16 = 0,
    session_set: bool = false,
    tree_set: bool = false,

    /// 构造客户端状态；`process_id` 对齐 C 的随机进程标识。
    pub fn init(
        allocator: std.mem.Allocator,
        config: Config,
        process_id: u32,
    ) Client {
        return .{
            .allocator = allocator,
            .config = config,
            .process_id = process_id,
        };
    }

    /// 建立 NetBIOS（如需要）、会话与共享树连接。
    pub fn begin(self: *Client, io: std.Io, transport: anytype) Error!void {
        if (!self.config.is_naked) {
            try self.sessionInit(io, transport);
        }
        try self.negotiate(io, transport);

        const attempts = authAttempts(self.config);
        const attempt_count: usize = if (self.config.auth_version == .unset) 3 else 1;
        var last_auth_error: ?Error = null;
        for (attempts[0..attempt_count]) |auth_version| {
            self.sessionSetup(io, transport, auth_version) catch |auth_error| {
                if (auth_error == Error.Authentication) {
                    last_auth_error = auth_error;
                    continue;
                }
                return auth_error;
            };
            last_auth_error = null;
            break;
        }
        if (last_auth_error) |auth_error| return auth_error;
        try self.treeConnect(io, transport);
    }

    /// 结束树连接并注销会话。
    pub fn end(self: *Client, io: std.Io, transport: anytype) Error!void {
        if (self.tree_set) {
            try self.treeDisconnect(io, transport);
        }
        if (self.session_set) {
            try self.logoff(io, transport);
        }
    }

    /// 通过 IPC$ 的 `NetShareEnum` 列举共享。
    pub fn listShares(
        self: *Client,
        io: std.Io,
        transport: anytype,
        allocator: std.mem.Allocator,
    ) Error![]Share {
        if (!self.config.is_ipc) return Error.InvalidParameter;
        try self.tracePhase("netwox_smbcli_shares");
        try self.sendTransactionRead(io, transport);

        var para: std.ArrayList(u8) = .empty;
        defer para.deinit(allocator);
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        var total_para: ?usize = null;
        var total_data: ?usize = null;

        while (true) {
            var reply = try self.readMessage(io, transport, allocator);
            defer reply.deinit(allocator);
            try self.validateReply(&reply, command_transaction, false);
            if (reply.header.status != 0) return Error.Protocol;

            const words = reply.words;
            if (words.len < 20) return Error.Protocol;
            const setup_count = words[18];
            if (words.len != 20 + @as(usize, setup_count) * 2) {
                return Error.Protocol;
            }
            if (setup_count != 0) return Error.Protocol;

            const reply_total_para = readU16Le(words, 0);
            const reply_total_data = readU16Le(words, 2);
            const para_size = readU16Le(words, 6);
            const para_offset_abs = readU16Le(words, 8);
            const para_disp = readU16Le(words, 10);
            const data_size = readU16Le(words, 12);
            const data_offset_abs = readU16Le(words, 14);
            const data_disp = readU16Le(words, 16);
            const base_abs = SMB_HEADER_LEN + 1 + words.len + 2;

            const para_chunk = try absoluteSlice(
                reply.data,
                base_abs,
                para_offset_abs,
                para_size,
            );
            const data_chunk = try absoluteSlice(
                reply.data,
                base_abs,
                data_offset_abs,
                data_size,
            );

            const is_first = para_disp == 0 and data_disp == 0;
            if (is_first) {
                if (total_para != null) return Error.Protocol;
                total_para = reply_total_para;
                total_data = reply_total_data;
            } else {
                if (total_para == null) return Error.Protocol;
                if (para_chunk.len != 0 and para_disp != para.items.len) {
                    return Error.Protocol;
                }
                if (data_chunk.len != 0 and data_disp != data.items.len) {
                    return Error.Protocol;
                }
            }
            if (para.items.len + para_chunk.len > total_para.?) {
                return Error.Protocol;
            }
            if (data.items.len + data_chunk.len > total_data.?) {
                return Error.Protocol;
            }
            const para_len_before = para.items.len;
            const data_len_before = data.items.len;
            para.appendSlice(allocator, para_chunk) catch return Error.OutOfMemory;
            data.appendSlice(allocator, data_chunk) catch return Error.OutOfMemory;
            if (para.items.len == total_para.? and
                data.items.len == total_data.?)
            {
                break;
            }
            if (para.items.len == para_len_before and
                data.items.len == data_len_before)
            {
                return Error.Protocol;
            }
        }

        return parseNetShareEnum(allocator, para.items, data.items);
    }

    /// 在当前共享树中创建目录。
    pub fn createDirectory(
        self: *Client,
        io: std.Io,
        transport: anytype,
        dirname: []const u8,
    ) Error!void {
        return self.pathCommand(
            io,
            transport,
            dirname,
            null,
            command_create_directory,
            "netwox_smbcli_dir_create",
        );
    }

    /// 删除当前共享树中的空目录。
    pub fn deleteDirectory(
        self: *Client,
        io: std.Io,
        transport: anytype,
        dirname: []const u8,
    ) Error!void {
        return self.pathCommand(
            io,
            transport,
            dirname,
            null,
            command_delete_directory,
            "netwox_smbcli_dir_delete",
        );
    }

    /// 删除当前共享树中的文件。
    pub fn deleteFile(
        self: *Client,
        io: std.Io,
        transport: anytype,
        filename: []const u8,
    ) Error!void {
        return self.pathCommand(
            io,
            transport,
            filename,
            file_search_attributes,
            command_delete_file,
            "netwox_smbcli_file_delete",
        );
    }

    /// 在当前共享树中重命名目录。
    pub fn renameDirectory(
        self: *Client,
        io: std.Io,
        transport: anytype,
        names: RenameNames,
    ) Error!void {
        return self.renamePath(
            io,
            transport,
            names,
            directory_search_attributes,
            "netwox_smbcli_dir_rename",
        );
    }

    /// 在当前共享树中重命名文件。
    pub fn renameFile(
        self: *Client,
        io: std.Io,
        transport: anytype,
        names: RenameNames,
    ) Error!void {
        return self.renamePath(
            io,
            transport,
            names,
            file_search_attributes,
            "netwox_smbcli_file_rename",
        );
    }

    /// 在当前共享树打开文件供顺序读取。
    pub fn openFileForRead(
        self: *Client,
        io: std.Io,
        transport: anytype,
        filename: []const u8,
    ) Error!RemoteFile {
        return self.openFile(
            io,
            transport,
            filename,
            .read,
            time_no_change,
        );
    }

    /// 在当前共享树创建或截断文件供顺序写入。
    pub fn openFileForWrite(
        self: *Client,
        io: std.Io,
        transport: anytype,
        filename: []const u8,
        creation_time: u32,
    ) Error!RemoteFile {
        return self.openFile(
            io,
            transport,
            filename,
            .write,
            creation_time,
        );
    }

    fn openFile(
        self: *Client,
        io: std.Io,
        transport: anytype,
        filename: []const u8,
        mode: FileOpenMode,
        creation_time: u32,
    ) Error!RemoteFile {
        try self.tracePathPhase("netwox_smbcli_file_open", filename);
        const allocator = self.allocator;
        const unicode = (self.capabilities & capability_unicode) != 0;
        const words_len = 4 + 26;
        const data_start = SMB_HEADER_LEN + 1 + words_len + 2;
        const desired_access: u16 = switch (mode) {
            .read => 0,
            .write => desired_access_write,
        };
        const search_attributes: u16 = switch (mode) {
            .read => file_search_attributes,
            .write => 0,
        };
        const open_function: u16 = switch (mode) {
            .read => open_function_open_existing,
            .write => open_function_overwrite_existing,
        };

        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        try appendSmbPathData(
            allocator,
            &data,
            data_start,
            filename,
            unicode,
        );

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendAndxHeader(&words, allocator);
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, desired_access);
        try appendU16Le(&words, allocator, search_attributes);
        try appendU16Le(&words, allocator, 0);
        try appendU32Le(&words, allocator, creation_time);
        try appendU16Le(&words, allocator, open_function);
        try appendU32Le(&words, allocator, 0);
        try appendU32Le(&words, allocator, 0);
        try appendU32Le(&words, allocator, 0);

        var request: std.ArrayList(u8) = .empty;
        defer request.deinit(allocator);
        try self.appendHeader(
            allocator,
            &request,
            command_open_andx,
            header_flags_default,
            self.requestFlags2(),
            self.tree_id,
            self.user_id,
        );
        try appendCommandBody(
            &request,
            allocator,
            words.items,
            data.items,
        );
        try self.writeFrame(transport, request.items);

        var reply = try self.readMessage(io, transport, allocator);
        defer reply.deinit(allocator);
        try self.validateReply(&reply, command_open_andx, true);
        if (reply.header.status != 0) return Error.CommandFailed;
        if (reply.words.len != words_len or reply.data.len != 0) {
            return Error.Protocol;
        }
        const parameters = reply.words[4..];
        const granted_access = readU16Le(parameters, 12);
        const action = readU32Le(parameters, 18);
        switch (mode) {
            .read => {
                if ((granted_access & access_mode_mask) != 0 or
                    (action & create_action_mask) !=
                        open_action_exist_opened)
                {
                    return Error.Protocol;
                }
            },
            .write => {
                const action_kind = action & create_action_mask;
                if (action_kind != open_action_no_exist_created and
                    action_kind != open_action_exist_truncated)
                {
                    return Error.Protocol;
                }
            },
        }
        return .{
            .file_id = readU16Le(parameters, 0),
        };
    }

    /// 从已打开远端文件读取下一块；空切片表示到达 EOF。
    pub fn readFile(
        self: *Client,
        io: std.Io,
        transport: anytype,
        allocator: std.mem.Allocator,
        file: *RemoteFile,
    ) Error![]u8 {
        try self.tracePhase("netwox_smbcli_file_read");
        const query_allocator = self.allocator;
        const has_offset_high = file.offset > std.math.maxInt(u32);

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(query_allocator);
        try appendAndxHeader(&words, query_allocator);
        try appendU16Le(&words, query_allocator, file.file_id);
        try appendU32Le(
            &words,
            query_allocator,
            @truncate(file.offset),
        );
        try appendU16Le(&words, query_allocator, file_block_len);
        try appendU16Le(&words, query_allocator, file_block_len);
        try appendU32Le(&words, query_allocator, 0);
        try appendU16Le(&words, query_allocator, file_block_len);
        if (has_offset_high) {
            try appendU32Le(
                &words,
                query_allocator,
                @truncate(file.offset >> 32),
            );
        }

        var request: std.ArrayList(u8) = .empty;
        defer request.deinit(query_allocator);
        try self.appendHeader(
            query_allocator,
            &request,
            command_read_andx,
            header_flags_default,
            self.requestFlags2(),
            self.tree_id,
            self.user_id,
        );
        try appendCommandBody(
            &request,
            query_allocator,
            words.items,
            &.{},
        );
        try self.writeFrame(transport, request.items);

        var reply = try self.readMessage(io, transport, query_allocator);
        defer reply.deinit(query_allocator);
        try self.validateReply(&reply, command_read_andx, true);
        if (reply.header.status != 0) return Error.CommandFailed;
        if (reply.words.len != 24) return Error.Protocol;

        const parameters = reply.words[4..];
        const data_size = readU16Le(parameters, 6);
        const data_offset = readU16Le(parameters, 8);
        if (data_size == 0 and data_offset == 0) {
            if (reply.data.len != 0) return Error.Protocol;
            return allocator.alloc(u8, 0) catch return Error.OutOfMemory;
        }

        const min_offset = SMB_HEADER_LEN + 1 + reply.words.len + 2;
        if (data_offset < min_offset) return Error.Protocol;
        const relative_offset = data_offset - min_offset;
        if (relative_offset > reply.data.len) return Error.Protocol;
        const remaining = reply.data.len - relative_offset;
        if (remaining != data_size) return Error.Protocol;

        const chunk = allocator.alloc(u8, data_size) catch
            return Error.OutOfMemory;
        @memcpy(
            chunk,
            reply.data[relative_offset..][0..data_size],
        );
        file.offset += data_size;
        return chunk;
    }

    /// 将一块数据顺序写入已打开远端文件。
    pub fn writeFile(
        self: *Client,
        io: std.Io,
        transport: anytype,
        file: *RemoteFile,
        data: []const u8,
    ) Error!void {
        if (data.len == 0 or
            data.len > @as(usize, file_block_len))
        {
            return Error.InvalidParameter;
        }
        try self.tracePhase("netwox_smbcli_file_write");
        const allocator = self.allocator;
        const has_offset_high = file.offset > std.math.maxInt(u32);
        const words_len: usize = 4 + 20 +
            (if (has_offset_high) @as(usize, 4) else 0);
        const data_start = SMB_HEADER_LEN + 1 + words_len + 2;
        const data_offset_abs = data_start + 1;
        if (data_offset_abs > std.math.maxInt(u16)) {
            return Error.InvalidParameter;
        }
        const data_size: u16 = @intCast(data.len);

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendAndxHeader(&words, allocator);
        try appendU16Le(&words, allocator, file.file_id);
        try appendU32Le(&words, allocator, @truncate(file.offset));
        try appendU32Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, data_size);
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, data_size);
        try appendU16Le(&words, allocator, @intCast(data_offset_abs));
        if (has_offset_high) {
            try appendU32Le(
                &words,
                allocator,
                @truncate(file.offset >> 32),
            );
        }

        var body_data: std.ArrayList(u8) = .empty;
        defer body_data.deinit(allocator);
        body_data.append(allocator, 0) catch return Error.OutOfMemory;
        body_data.appendSlice(allocator, data) catch
            return Error.OutOfMemory;

        var request: std.ArrayList(u8) = .empty;
        defer request.deinit(allocator);
        try self.appendHeader(
            allocator,
            &request,
            command_write_andx,
            header_flags_default,
            self.requestFlags2(),
            self.tree_id,
            self.user_id,
        );
        try appendCommandBody(
            &request,
            allocator,
            words.items,
            body_data.items,
        );
        try self.writeFrame(transport, request.items);

        var reply = try self.readMessage(io, transport, allocator);
        defer reply.deinit(allocator);
        try self.validateReply(&reply, command_write_andx, true);
        if (reply.header.status != 0) return Error.CommandFailed;
        if (reply.words.len != 12 or reply.data.len != 0) {
            return Error.Protocol;
        }
        if (readU16Le(reply.words, 4) != data_size) {
            return Error.Protocol;
        }
        file.offset += data.len;
    }

    /// 关闭已打开的远端文件。
    pub fn closeFile(
        self: *Client,
        io: std.Io,
        transport: anytype,
        file: RemoteFile,
    ) Error!void {
        try self.tracePhase("netwox_smbcli_file_close");
        const allocator = self.allocator;

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendU16Le(&words, allocator, file.file_id);
        try appendU32Le(&words, allocator, time_no_change);

        var request: std.ArrayList(u8) = .empty;
        defer request.deinit(allocator);
        try self.appendHeader(
            allocator,
            &request,
            command_close,
            header_flags_default,
            self.requestFlags2(),
            self.tree_id,
            self.user_id,
        );
        try appendCommandBody(
            &request,
            allocator,
            words.items,
            &.{},
        );
        try self.writeFrame(transport, request.items);

        var reply = try self.readMessage(io, transport, allocator);
        defer reply.deinit(allocator);
        try self.validateReply(&reply, command_close, false);
        if (reply.header.status != 0) return Error.CommandFailed;
        if (reply.words.len != 0 or reply.data.len != 0) {
            return Error.Protocol;
        }
    }

    /// 列举当前共享树中的目录内容；过滤 `.` 与 `..`。
    pub fn listDirectory(
        self: *Client,
        io: std.Io,
        transport: anytype,
        allocator: std.mem.Allocator,
        dirname: []const u8,
    ) Error![]DirectoryEntry {
        try self.tracePathPhase("netwox_smbcli_dir_ls", dirname);
        var entries: std.ArrayList(DirectoryEntry) = .empty;
        errdefer {
            for (entries.items) |entry| allocator.free(entry.name);
            entries.deinit(allocator);
        }

        var current: ?FindResult = try self.findFirst2(
            io,
            transport,
            allocator,
            dirname,
            &entries,
        );
        defer if (current) |*result| result.deinit(allocator);

        var page_count: usize = 0;
        while (current) |*result| {
            if (result.end_of_search) break;
            const last_name = result.last_name orelse break;
            if (page_count >= max_find_pages) return Error.Protocol;
            page_count += 1;
            const next_page = try self.findNext2(
                io,
                transport,
                allocator,
                result.search_id,
                last_name,
                &entries,
            );
            result.deinit(allocator);
            current = next_page;
        }
        return entries.toOwnedSlice(allocator) catch return Error.OutOfMemory;
    }

    /// 递归删除远端目录及其内容；共享根路径仅清空内容。
    pub fn deleteDirectoryRecursive(
        self: *Client,
        io: std.Io,
        transport: anytype,
        allocator: std.mem.Allocator,
        dirname: []const u8,
    ) Error!void {
        try self.tracePathPhase("netwox_smbcli_dirrec_del", dirname);
        const entries = try self.listDirectory(
            io,
            transport,
            allocator,
            dirname,
        );
        defer freeDirectoryEntries(allocator, entries);

        for (entries) |entry| {
            if (!isSafeChildName(entry.name)) return Error.Protocol;
            const child = std.fmt.allocPrint(
                allocator,
                "{s}/{s}",
                .{ dirname, entry.name },
            ) catch return Error.OutOfMemory;
            defer allocator.free(child);

            if (entry.isDirectory()) {
                try self.deleteDirectoryRecursive(
                    io,
                    transport,
                    allocator,
                    child,
                );
            } else {
                try self.deleteFile(io, transport, child);
            }
        }
        if (!isSmbShareRoot(dirname)) {
            try self.deleteDirectory(io, transport, dirname);
        }
    }

    /// 递归下载远端目录到本地目录。
    pub fn getDirectoryRecursive(
        self: *Client,
        io: std.Io,
        transport: anytype,
        allocator: std.mem.Allocator,
        remote_dirname: []const u8,
        local_dirname: []const u8,
    ) Error!void {
        try self.tracePathPhase(
            "netwox_smbcli_dirrec_get",
            remote_dirname,
        );
        std.Io.Dir.cwd().createDirPath(io, local_dirname) catch
            return Error.FileIo;

        const entries = try self.listDirectory(
            io,
            transport,
            allocator,
            remote_dirname,
        );
        defer freeDirectoryEntries(allocator, entries);

        for (entries) |entry| {
            if (!isSafeChildName(entry.name)) return Error.Protocol;
            const remote_path = std.fmt.allocPrint(
                allocator,
                "{s}/{s}",
                .{ remote_dirname, entry.name },
            ) catch return Error.OutOfMemory;
            defer allocator.free(remote_path);
            const local_path = std.fs.path.join(
                allocator,
                &.{ local_dirname, entry.name },
            ) catch return Error.OutOfMemory;
            defer allocator.free(local_path);

            if (entry.isDirectory()) {
                try self.getDirectoryRecursive(
                    io,
                    transport,
                    allocator,
                    remote_path,
                    local_path,
                );
            } else {
                try self.downloadFileToDisk(
                    io,
                    transport,
                    allocator,
                    remote_path,
                    local_path,
                );
            }
        }
    }

    fn downloadFileToDisk(
        self: *Client,
        io: std.Io,
        transport: anytype,
        allocator: std.mem.Allocator,
        remote_path: []const u8,
        local_path: []const u8,
    ) Error!void {
        if (std.fs.path.dirname(local_path)) |parent| {
            if (parent.len != 0 and !std.mem.eql(u8, parent, ".")) {
                std.Io.Dir.cwd().createDirPath(io, parent) catch
                    return Error.FileIo;
            }
        }
        const local_file = std.Io.Dir.cwd().createFile(io, local_path, .{
            .truncate = true,
            .permissions = std.Io.File.Permissions.fromMode(0o600),
        }) catch return Error.FileIo;
        defer local_file.close(io);

        var remote_file = try self.openFileForRead(
            io,
            transport,
            remote_path,
        );
        var remote_closed = false;
        defer if (!remote_closed) self.closeFile(
            io,
            transport,
            remote_file,
        ) catch {};

        while (true) {
            const chunk = try self.readFile(
                io,
                transport,
                allocator,
                &remote_file,
            );
            defer allocator.free(chunk);
            if (chunk.len == 0) break;
            local_file.writeStreamingAll(io, chunk) catch
                return Error.FileIo;
        }

        remote_closed = true;
        try self.closeFile(io, transport, remote_file);
    }

    /// 递归上传本地目录到远端目录。
    pub fn putDirectoryRecursive(
        self: *Client,
        io: std.Io,
        transport: anytype,
        allocator: std.mem.Allocator,
        local_dirname: []const u8,
        remote_dirname: []const u8,
    ) Error!void {
        try self.tracePathPhase("netwox_smbcli_dirrec_put", local_dirname);
        return self.putDirectoryAt(
            io,
            transport,
            allocator,
            local_dirname,
            remote_dirname,
            unixSeconds(io),
        );
    }

    fn putDirectoryAt(
        self: *Client,
        io: std.Io,
        transport: anytype,
        allocator: std.mem.Allocator,
        local_dirname: []const u8,
        remote_dirname: []const u8,
        creation_time: u32,
    ) Error!void {
        self.queryInformation(
            io,
            transport,
            remote_dirname,
        ) catch |query_error| switch (query_error) {
            error.CommandFailed => try self.createDirectory(
                io,
                transport,
                remote_dirname,
            ),
            else => return query_error,
        };

        const local_dir = std.Io.Dir.cwd().openDir(
            io,
            local_dirname,
            .{ .iterate = true },
        ) catch return Error.FileIo;
        defer local_dir.close(io);
        var iterator = local_dir.iterate();

        while (true) {
            const maybe_entry = iterator.next(io) catch
                return Error.FileIo;
            const entry = maybe_entry orelse break;
            if (!isSafeChildName(entry.name)) return Error.Protocol;

            const local_path = std.fs.path.join(
                allocator,
                &.{ local_dirname, entry.name },
            ) catch return Error.OutOfMemory;
            defer allocator.free(local_path);
            const remote_path = std.fmt.allocPrint(
                allocator,
                "{s}/{s}",
                .{ remote_dirname, entry.name },
            ) catch return Error.OutOfMemory;
            defer allocator.free(remote_path);

            var kind = entry.kind;
            if (kind == .unknown) {
                const metadata = std.Io.Dir.cwd().statFile(
                    io,
                    local_path,
                    .{ .follow_symlinks = false },
                ) catch return Error.FileIo;
                kind = metadata.kind;
            }
            switch (kind) {
                .directory => try self.putDirectoryAt(
                    io,
                    transport,
                    allocator,
                    local_path,
                    remote_path,
                    creation_time,
                ),
                .file => try self.uploadFileFromDisk(
                    io,
                    transport,
                    creation_time,
                    local_path,
                    remote_path,
                ),
                else => {},
            }
        }
    }

    fn uploadFileFromDisk(
        self: *Client,
        io: std.Io,
        transport: anytype,
        creation_time: u32,
        local_path: []const u8,
        remote_path: []const u8,
    ) Error!void {
        const local_file = std.Io.Dir.cwd().openFile(
            io,
            local_path,
            .{},
        ) catch return Error.FileIo;
        defer local_file.close(io);

        var remote_file = try self.openFileForWrite(
            io,
            transport,
            remote_path,
            creation_time,
        );
        var remote_closed = false;
        defer if (!remote_closed) self.closeFile(
            io,
            transport,
            remote_file,
        ) catch {};

        var buffer: [file_block_len]u8 = undefined;
        while (true) {
            const read_len = local_file.readStreaming(
                io,
                &.{&buffer},
            ) catch |read_error| switch (read_error) {
                error.EndOfStream => break,
                else => return Error.FileIo,
            };
            if (read_len == 0) break;
            try self.writeFile(
                io,
                transport,
                &remote_file,
                buffer[0..read_len],
            );
        }

        remote_closed = true;
        try self.closeFile(io, transport, remote_file);
    }

    fn queryInformation(
        self: *Client,
        io: std.Io,
        transport: anytype,
        path: []const u8,
    ) Error!void {
        try self.tracePathPhase("netwox_smbcli_stat_32", path);
        const allocator = self.allocator;
        const unicode = (self.capabilities & capability_unicode) != 0;
        const data_start = SMB_HEADER_LEN + 1 + 2;

        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        try appendSmbPathData(
            allocator,
            &data,
            data_start,
            path,
            unicode,
        );

        var request: std.ArrayList(u8) = .empty;
        defer request.deinit(allocator);
        try self.appendHeader(
            allocator,
            &request,
            command_query_information,
            header_flags_default,
            self.requestFlags2(),
            self.tree_id,
            self.user_id,
        );
        try appendCommandBody(
            &request,
            allocator,
            &.{},
            data.items,
        );
        try self.writeFrame(transport, request.items);

        var reply = try self.readMessage(io, transport, allocator);
        defer reply.deinit(allocator);
        try self.validateReply(
            &reply,
            command_query_information,
            false,
        );
        if (reply.header.status != 0) return Error.CommandFailed;
        if (reply.words.len != 20 or reply.data.len != 0) {
            return Error.Protocol;
        }
    }

    fn pathCommand(
        self: *Client,
        io: std.Io,
        transport: anytype,
        path: []const u8,
        search_attributes: ?u16,
        command: u8,
        trace_name: []const u8,
    ) Error!void {
        try self.tracePathPhase(trace_name, path);
        const allocator = self.allocator;
        const unicode = (self.capabilities & capability_unicode) != 0;
        const words_len: usize = if (search_attributes == null) 0 else 2;
        const data_start = SMB_HEADER_LEN + 1 + words_len + 2;

        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        try appendSmbPathData(
            allocator,
            &data,
            data_start,
            path,
            unicode,
        );

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        if (search_attributes) |attributes| {
            try appendU16Le(&words, allocator, attributes);
        }

        var request: std.ArrayList(u8) = .empty;
        defer request.deinit(allocator);
        try self.appendHeader(
            allocator,
            &request,
            command,
            header_flags_default,
            self.requestFlags2(),
            self.tree_id,
            self.user_id,
        );
        try appendCommandBody(
            &request,
            allocator,
            words.items,
            data.items,
        );
        try self.writeFrame(transport, request.items);

        var reply = try self.readMessage(io, transport, allocator);
        defer reply.deinit(allocator);
        try self.validateReply(&reply, command, false);
        if (reply.header.status != 0) return Error.CommandFailed;
        if (reply.words.len != 0 or reply.data.len != 0) {
            return Error.Protocol;
        }
    }

    fn renamePath(
        self: *Client,
        io: std.Io,
        transport: anytype,
        names: RenameNames,
        search_attributes: u16,
        trace_name: []const u8,
    ) Error!void {
        try self.traceRenamePhase(trace_name, names);
        const allocator = self.allocator;
        const unicode = (self.capabilities & capability_unicode) != 0;
        const data_start = SMB_HEADER_LEN + 1 + 2 + 2;

        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        try appendSmbPathData(
            allocator,
            &data,
            data_start,
            names.old_path,
            unicode,
        );
        try appendSmbPathData(
            allocator,
            &data,
            data_start,
            names.new_path,
            unicode,
        );

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendU16Le(&words, allocator, search_attributes);

        var request: std.ArrayList(u8) = .empty;
        defer request.deinit(allocator);
        try self.appendHeader(
            allocator,
            &request,
            command_rename,
            header_flags_default,
            self.requestFlags2(),
            self.tree_id,
            self.user_id,
        );
        try appendCommandBody(
            &request,
            allocator,
            words.items,
            data.items,
        );
        try self.writeFrame(transport, request.items);

        var reply = try self.readMessage(io, transport, allocator);
        defer reply.deinit(allocator);
        try self.validateReply(&reply, command_rename, false);
        if (reply.header.status != 0) return Error.CommandFailed;
        if (reply.words.len != 0 or reply.data.len != 0) {
            return Error.Protocol;
        }
    }

    fn findFirst2(
        self: *Client,
        io: std.Io,
        transport: anytype,
        allocator: std.mem.Allocator,
        dirname: []const u8,
        entries: *std.ArrayList(DirectoryEntry),
    ) Error!FindResult {
        const query_allocator = self.allocator;
        const unicode = (self.capabilities & capability_unicode) != 0;
        var parameter: std.ArrayList(u8) = .empty;
        defer parameter.deinit(query_allocator);
        try appendU16Le(
            &parameter,
            query_allocator,
            directory_search_attributes,
        );
        try appendU16Le(&parameter, query_allocator, find_max_entries);
        try appendU16Le(
            &parameter,
            query_allocator,
            find2_flag_close_on_eos,
        );
        try appendU16Le(
            &parameter,
            query_allocator,
            find_info_both_directory,
        );
        try appendU32Le(&parameter, query_allocator, 0);

        var pattern: std.ArrayList(u8) = .empty;
        defer pattern.deinit(query_allocator);
        for (dirname) |byte| {
            pattern.append(
                query_allocator,
                if (byte == '/') '\\' else byte,
            ) catch return Error.OutOfMemory;
        }
        if (dirname.len != 0) {
            const last = dirname[dirname.len - 1];
            if (last == '/' or last == '\\') {
                pattern.append(query_allocator, '*') catch
                    return Error.OutOfMemory;
            } else {
                pattern.appendSlice(query_allocator, "\\*") catch
                    return Error.OutOfMemory;
            }
        } else {
            pattern.appendSlice(query_allocator, "\\*") catch
                return Error.OutOfMemory;
        }
        try appendSmbString(
            query_allocator,
            &parameter,
            transaction2_param_base_abs,
            pattern.items,
            unicode,
            false,
        );
        return self.findPage(
            io,
            transport,
            allocator,
            transaction2_subcommand_find_first2,
            parameter.items,
            true,
            entries,
        );
    }

    fn findNext2(
        self: *Client,
        io: std.Io,
        transport: anytype,
        allocator: std.mem.Allocator,
        search_id: u16,
        last_name: []const u8,
        entries: *std.ArrayList(DirectoryEntry),
    ) Error!FindResult {
        const query_allocator = self.allocator;
        const unicode = (self.capabilities & capability_unicode) != 0;
        var parameter: std.ArrayList(u8) = .empty;
        defer parameter.deinit(query_allocator);
        try appendU16Le(&parameter, query_allocator, search_id);
        try appendU16Le(&parameter, query_allocator, find_max_entries);
        try appendU16Le(
            &parameter,
            query_allocator,
            find_info_both_directory,
        );
        try appendU32Le(&parameter, query_allocator, 0);
        try appendU16Le(
            &parameter,
            query_allocator,
            find2_flag_close_on_eos,
        );
        try appendSmbString(
            query_allocator,
            &parameter,
            transaction2_param_base_abs,
            last_name,
            unicode,
            false,
        );
        return self.findPage(
            io,
            transport,
            allocator,
            transaction2_subcommand_find_next2,
            parameter.items,
            false,
            entries,
        );
    }

    fn findPage(
        self: *Client,
        io: std.Io,
        transport: anytype,
        allocator: std.mem.Allocator,
        subcommand: u16,
        parameter: []const u8,
        is_first: bool,
        entries: *std.ArrayList(DirectoryEntry),
    ) Error!FindResult {
        try self.sendTransaction2Query(transport, subcommand, parameter);
        var reply = try self.collectTransaction2Reply(
            io,
            transport,
            self.allocator,
        );
        defer reply.deinit(self.allocator);
        return parseFindPage(
            allocator,
            reply.para,
            reply.data,
            reply.is_unicode,
            is_first,
            entries,
        );
    }

    fn sendTransaction2Query(
        self: *Client,
        transport: anytype,
        subcommand: u16,
        parameter: []const u8,
    ) Error!void {
        const data_offset_abs = transaction2_param_base_abs + parameter.len;
        if (data_offset_abs > std.math.maxInt(u16)) {
            return Error.InvalidParameter;
        }
        const allocator = self.allocator;
        const parameter_offset: u16 = @intCast(transaction2_param_base_abs);
        const data_offset: u16 = @intCast(data_offset_abs);
        const parameter_len: u16 = @intCast(parameter.len);

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendU16Le(&words, allocator, parameter_len);
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(
            &words,
            allocator,
            transaction2_max_parameter_size,
        );
        try appendU16Le(&words, allocator, transaction2_max_data_size);
        words.append(
            allocator,
            transaction2_max_setup_count,
        ) catch return Error.OutOfMemory;
        words.append(allocator, 0) catch return Error.OutOfMemory;
        try appendU16Le(&words, allocator, 0);
        try appendU32Le(&words, allocator, self.config.timeout_ms);
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, parameter_len);
        try appendU16Le(&words, allocator, parameter_offset);
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, data_offset);
        words.append(allocator, 1) catch return Error.OutOfMemory;
        words.append(allocator, 0) catch return Error.OutOfMemory;
        try appendU16Le(&words, allocator, subcommand);

        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        data.append(allocator, 0) catch return Error.OutOfMemory;
        data.appendSlice(allocator, parameter) catch
            return Error.OutOfMemory;

        var request: std.ArrayList(u8) = .empty;
        defer request.deinit(allocator);
        try self.appendHeader(
            allocator,
            &request,
            command_transaction2,
            header_flags_default,
            self.requestFlags2(),
            self.tree_id,
            self.user_id,
        );
        try appendCommandBody(
            &request,
            allocator,
            words.items,
            data.items,
        );
        try self.writeFrame(transport, request.items);
    }

    fn collectTransaction2Reply(
        self: *Client,
        io: std.Io,
        transport: anytype,
        allocator: std.mem.Allocator,
    ) Error!Transaction2Reply {
        var para: std.ArrayList(u8) = .empty;
        defer para.deinit(allocator);
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        var total_para: ?usize = null;
        var total_data: ?usize = null;
        var is_unicode = false;

        while (true) {
            var reply = try self.readMessage(io, transport, allocator);
            defer reply.deinit(allocator);
            try self.validateReply(&reply, command_transaction2, false);
            if (reply.header.status != 0) return Error.CommandFailed;
            is_unicode = (reply.header.flags2 & flag2_unicode) != 0;

            const words = reply.words;
            if (words.len < 20) return Error.Protocol;
            const setup_count = words[18];
            if (setup_count != 0) return Error.Protocol;
            if (words.len != 20 + @as(usize, setup_count) * 2) {
                return Error.Protocol;
            }

            const reply_total_para = readU16Le(words, 0);
            const reply_total_data = readU16Le(words, 2);
            const para_size = readU16Le(words, 6);
            const para_offset_abs = readU16Le(words, 8);
            const para_disp = readU16Le(words, 10);
            const data_size = readU16Le(words, 12);
            const data_offset_abs = readU16Le(words, 14);
            const data_disp = readU16Le(words, 16);
            const base_abs = SMB_HEADER_LEN + 1 + words.len + 2;

            const para_chunk = try absoluteSlice(
                reply.data,
                base_abs,
                para_offset_abs,
                para_size,
            );
            const data_chunk = try absoluteSlice(
                reply.data,
                base_abs,
                data_offset_abs,
                data_size,
            );

            const is_first = para_disp == 0 and data_disp == 0;
            if (is_first) {
                if (total_para != null) return Error.Protocol;
                total_para = reply_total_para;
                total_data = reply_total_data;
            } else {
                if (total_para == null) return Error.Protocol;
                if (para_chunk.len != 0 and para_disp != para.items.len) {
                    return Error.Protocol;
                }
                if (data_chunk.len != 0 and data_disp != data.items.len) {
                    return Error.Protocol;
                }
            }
            if (para.items.len + para_chunk.len > total_para.?) {
                return Error.Protocol;
            }
            if (data.items.len + data_chunk.len > total_data.?) {
                return Error.Protocol;
            }
            const para_len_before = para.items.len;
            const data_len_before = data.items.len;
            para.appendSlice(allocator, para_chunk) catch
                return Error.OutOfMemory;
            data.appendSlice(allocator, data_chunk) catch
                return Error.OutOfMemory;
            if (para.items.len == total_para.? and
                data.items.len == total_data.?)
            {
                break;
            }
            if (para.items.len == para_len_before and
                data.items.len == data_len_before)
            {
                return Error.Protocol;
            }
        }

        const owned_para = para.toOwnedSlice(allocator) catch
            return Error.OutOfMemory;
        errdefer allocator.free(owned_para);
        const owned_data = data.toOwnedSlice(allocator) catch
            return Error.OutOfMemory;
        return .{
            .para = owned_para,
            .data = owned_data,
            .is_unicode = is_unicode,
        };
    }

    fn sessionInit(self: *Client, io: std.Io, transport: anytype) Error!void {
        try self.tracePhase("netwox_smbcli_sessioninit");
        const request = encodeNetbiosSessionRequest(
            self.config.netbios_name,
        ) catch return Error.InvalidParameter;
        try self.writeRaw(transport, &request);

        var header: [netbios_header_len]u8 = undefined;
        var deadline = ReadDeadline.init(io, self.config.timeout_ms);
        try readExact(transport, &header, &deadline);
        if (header[0] != 0x82 or
            header[1] != 0 or header[2] != 0 or header[3] != 0)
        {
            return Error.Protocol;
        }
    }

    fn negotiate(
        self: *Client,
        io: std.Io,
        transport: anytype,
    ) Error!void {
        try self.tracePhase("netwox_smbcli_negotiate");
        const allocator = self.allocator;
        var request: std.ArrayList(u8) = .empty;
        defer request.deinit(allocator);
        try self.appendHeader(
            allocator,
            &request,
            command_negotiate,
            header_flags_default,
            0x0041,
            0,
            0,
        );
        request.append(allocator, 0) catch return Error.OutOfMemory;
        try appendU16Le(
            &request,
            allocator,
            @intCast(1 + negotiate_dialect.len + 1),
        );
        request.append(allocator, 0x02) catch return Error.OutOfMemory;
        request.appendSlice(allocator, negotiate_dialect) catch
            return Error.OutOfMemory;
        request.append(allocator, 0) catch return Error.OutOfMemory;
        try self.writeFrame(transport, request.items);

        var reply = try self.readMessage(io, transport, allocator);
        defer reply.deinit(allocator);
        try self.validateReply(&reply, command_negotiate, false);
        if (reply.header.status != 0) return Error.Protocol;
        if (reply.words.len != 34) return Error.Protocol;
        if (readU16Le(reply.words, 0) != 0) return Error.Protocol;
        self.security_mode = reply.words[2];
        self.max_message_size = readU32Le(reply.words, 7);
        self.vcid = readU32Le(reply.words, 15);
        const capabilities = readU32Le(reply.words, 19);
        if ((capabilities & capability_extended_security) != 0) {
            return Error.Protocol;
        }
        self.capabilities = capabilities & (capability_unicode |
            capability_large_files |
            capability_nt_error |
            capability_large_read |
            capability_large_write);
        const challenge_len = reply.words[33];
        if (challenge_len != 8 or reply.data.len < 8) {
            return Error.Protocol;
        }
        @memcpy(&self.challenge, reply.data[0..8]);
        self.domain_len = decodeUnicodeString(
            reply.data[8..],
            &self.domain_buffer,
        ) catch return Error.Protocol;
    }

    fn sessionSetup(
        self: *Client,
        io: std.Io,
        transport: anytype,
        auth_version: AuthVersion,
    ) Error!void {
        try self.tracePhase("netwox_smbcli_sessionsetup");
        const allocator = self.allocator;
        const unicode = (self.capabilities & capability_unicode) != 0;

        var password: std.ArrayList(u8) = .empty;
        defer password.deinit(allocator);
        var unicode_password: std.ArrayList(u8) = .empty;
        defer unicode_password.deinit(allocator);

        var ntlmv2_owned: ?[]u8 = null;
        defer if (ntlmv2_owned) |owned| allocator.free(owned);
        if ((self.security_mode & security_mode_user_level) != 0) {
            if (self.config.password.len == 0) {
                password.append(allocator, 0) catch
                    return Error.OutOfMemory;
            } else switch (auth_version) {
                .lm => {
                    const lm_hash = lmHash(self.config.password);
                    const answer = challengeResponse(self.challenge, lm_hash);
                    password.appendSlice(allocator, &answer) catch
                        return Error.OutOfMemory;
                },
                .ntlmv1 => {
                    const ntlm_hash = ntlmV1Hash(self.config.password);
                    const answer = challengeResponse(self.challenge, ntlm_hash);
                    password.appendSlice(allocator, &answer) catch
                        return Error.OutOfMemory;
                    unicode_password.appendSlice(allocator, &answer) catch
                        return Error.OutOfMemory;
                },
                .ntlmv2 => {
                    const domain = self.domain_buffer[0..self.domain_len];
                    const ntlmv2 = try ntlmV2Responses(
                        allocator,
                        self.challenge,
                        self.config.user,
                        self.config.password,
                        domain,
                        self.config.ntlmv2_timestamp,
                        self.config.ntlmv2_client_challenge,
                    );
                    ntlmv2_owned = ntlmv2.ntlm_response;
                    password.appendSlice(allocator, &ntlmv2.lm_response) catch
                        return Error.OutOfMemory;
                    unicode_password.appendSlice(
                        allocator,
                        ntlmv2.ntlm_response,
                    ) catch return Error.OutOfMemory;
                },
                .unset => return Error.InvalidParameter,
            }
        } else {
            password.append(allocator, 0) catch return Error.OutOfMemory;
            unicode_password.append(allocator, 0) catch
                return Error.OutOfMemory;
        }

        const words_len = 4 + 22;
        const data_start = SMB_HEADER_LEN + 1 + words_len + 2;
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        data.appendSlice(allocator, password.items) catch
            return Error.OutOfMemory;
        data.appendSlice(allocator, unicode_password.items) catch
            return Error.OutOfMemory;
        try appendSmbString(
            allocator,
            &data,
            data_start,
            self.config.user,
            unicode,
            false,
        );
        try appendSmbString(
            allocator,
            &data,
            data_start,
            self.domain_buffer[0..self.domain_len],
            unicode,
            false,
        );
        try appendSmbString(
            allocator,
            &data,
            data_start,
            "Netwox",
            unicode,
            false,
        );
        try appendSmbString(
            allocator,
            &data,
            data_start,
            "Netwox",
            unicode,
            false,
        );

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendAndxHeader(&words, allocator);
        try appendU16Le(&words, allocator, @truncate(self.max_message_size));
        try appendU16Le(&words, allocator, 1);
        try appendU16Le(&words, allocator, 0);
        try appendU32Le(&words, allocator, self.vcid);
        try appendU16Le(&words, allocator, @intCast(password.items.len));
        try appendU16Le(
            &words,
            allocator,
            @intCast(unicode_password.items.len),
        );
        words.appendNTimes(allocator, 0, 4) catch return Error.OutOfMemory;
        try appendU32Le(&words, allocator, self.capabilities);

        var request: std.ArrayList(u8) = .empty;
        defer request.deinit(allocator);
        try self.appendHeader(
            allocator,
            &request,
            command_session_setup_andx,
            header_flags_default,
            self.requestFlags2(),
            0,
            0,
        );
        try appendCommandBody(
            &request,
            allocator,
            words.items,
            data.items,
        );
        try self.writeFrame(transport, request.items);

        var reply = try self.readMessage(io, transport, allocator);
        defer reply.deinit(allocator);
        try self.validateReply(&reply, command_session_setup_andx, true);
        if (reply.header.status != 0) return Error.Authentication;
        if (reply.words.len != 6) return Error.Protocol;
        self.user_id = reply.header.user_id;
        self.session_set = true;
    }

    fn treeConnect(
        self: *Client,
        io: std.Io,
        transport: anytype,
    ) Error!void {
        try self.tracePhase("netwox_smbcli_treeconnect");
        const allocator = self.allocator;
        const unicode = (self.capabilities & capability_unicode) != 0;

        var password: [24]u8 = @splat(0);
        var password_len: u16 = 1;
        if ((self.security_mode & security_mode_user_level) == 0 and
            self.config.password.len != 0)
        {
            if (self.config.auth_version != .lm and
                self.config.auth_version != .unset)
            {
                return Error.Protocol;
            }
            const lm_hash = lmHash(self.config.password);
            password = challengeResponse(self.challenge, lm_hash);
            password_len = 24;
        }

        var path: std.ArrayList(u8) = .empty;
        defer path.deinit(allocator);
        path.appendSlice(allocator, "\\\\") catch return Error.OutOfMemory;
        if (self.config.netbios_name.len != 0) {
            path.appendSlice(
                allocator,
                self.config.netbios_name,
            ) catch return Error.OutOfMemory;
        } else {
            self.config.server_ip.writeText(allocator, &path) catch
                return Error.OutOfMemory;
        }
        path.append(allocator, '\\') catch return Error.OutOfMemory;
        const share = if (self.config.is_ipc) "IPC$" else self.config.share;
        path.appendSlice(allocator, share) catch return Error.OutOfMemory;

        const words_len = 8;
        const data_start = SMB_HEADER_LEN + 1 + words_len + 2;
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        data.appendSlice(allocator, password[0..password_len]) catch
            return Error.OutOfMemory;
        try appendSmbString(
            allocator,
            &data,
            data_start,
            path.items,
            unicode,
            true,
        );
        data.appendSlice(
            allocator,
            if (self.config.is_ipc) transport_name_ipc else "A:",
        ) catch return Error.OutOfMemory;
        data.append(allocator, 0) catch return Error.OutOfMemory;

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendAndxHeader(&words, allocator);
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, password_len);

        var request: std.ArrayList(u8) = .empty;
        defer request.deinit(allocator);
        try self.appendHeader(
            allocator,
            &request,
            command_tree_connect_andx,
            header_flags_default,
            self.requestFlags2(),
            0,
            self.user_id,
        );
        try appendCommandBody(
            &request,
            allocator,
            words.items,
            data.items,
        );
        try self.writeFrame(transport, request.items);

        var reply = try self.readMessage(io, transport, allocator);
        defer reply.deinit(allocator);
        try self.validateReply(&reply, command_tree_connect_andx, true);
        if (reply.header.status != 0) return Error.Authentication;
        if (reply.words.len < 4) return Error.Protocol;
        const param_len = reply.words.len - 4;
        if (param_len != 0 and param_len != 2 and param_len != 10) {
            return Error.Protocol;
        }
        self.tree_id = reply.header.tree_id;
        self.tree_set = true;
    }

    fn treeDisconnect(
        self: *Client,
        io: std.Io,
        transport: anytype,
    ) Error!void {
        try self.tracePhase("netwox_smbcli_treedisconnect");
        const allocator = self.allocator;
        var request: std.ArrayList(u8) = .empty;
        defer request.deinit(allocator);
        try self.appendHeader(
            allocator,
            &request,
            command_tree_disconnect,
            header_flags_default,
            self.requestFlags2(),
            self.tree_id,
            self.user_id,
        );
        try appendCommandBody(&request, allocator, &.{}, &.{});
        try self.writeFrame(transport, request.items);

        var reply = try self.readMessage(io, transport, allocator);
        defer reply.deinit(allocator);
        try self.validateReply(&reply, command_tree_disconnect, false);
        if (reply.header.status != 0) return Error.Protocol;
        if (reply.words.len != 0 or reply.data.len != 0) return Error.Protocol;
        self.tree_set = false;
        self.tree_id = 0;
    }

    fn logoff(self: *Client, io: std.Io, transport: anytype) Error!void {
        try self.tracePhase("netwox_smbcli_logoff");
        const allocator = self.allocator;
        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendAndxHeader(&words, allocator);
        var request: std.ArrayList(u8) = .empty;
        defer request.deinit(allocator);
        try self.appendHeader(
            allocator,
            &request,
            command_logoff_andx,
            header_flags_default,
            self.requestFlags2(),
            0,
            self.user_id,
        );
        try appendCommandBody(&request, allocator, words.items, &.{});
        try self.writeFrame(transport, request.items);

        var reply = try self.readMessage(io, transport, allocator);
        defer reply.deinit(allocator);
        try self.validateReply(&reply, command_logoff_andx, true);
        if (reply.header.status != 0) return Error.Protocol;
        if (reply.words.len != 4 or reply.data.len != 0) return Error.Protocol;
        self.session_set = false;
        self.user_id = 0;
    }

    fn sendTransactionRead(
        self: *Client,
        io: std.Io,
        transport: anytype,
    ) Error!void {
        _ = io;
        const allocator = self.allocator;
        const unicode = (self.capabilities & capability_unicode) != 0;
        const words_len = 28;
        const data_start = SMB_HEADER_LEN + 1 + words_len + 2;

        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        try appendSmbString(
            allocator,
            &data,
            data_start,
            transaction_name_pip_elanman,
            unicode,
            false,
        );
        const para_offset = data_start + data.items.len;
        var param_query: std.ArrayList(u8) = .empty;
        defer param_query.deinit(allocator);
        try appendU16Le(&param_query, allocator, 0);
        param_query.appendSlice(allocator, "WrLeh\x00") catch
            return Error.OutOfMemory;
        param_query.appendSlice(allocator, "B13BWz\x00") catch
            return Error.OutOfMemory;
        try appendU16Le(&param_query, allocator, 1);
        try appendU16Le(&param_query, allocator, 4096);
        data.appendSlice(allocator, param_query.items) catch
            return Error.OutOfMemory;
        const data_offset = data_start + data.items.len;

        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(allocator);
        try appendU16Le(
            &words,
            allocator,
            @intCast(param_query.items.len),
        );
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, 1024);
        try appendU16Le(&words, allocator, 16384);
        words.append(allocator, 16) catch return Error.OutOfMemory;
        words.append(allocator, 0) catch return Error.OutOfMemory;
        try appendU16Le(&words, allocator, 0);
        try appendU32Le(&words, allocator, self.config.timeout_ms);
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(
            &words,
            allocator,
            @intCast(param_query.items.len),
        );
        try appendU16Le(&words, allocator, @intCast(para_offset));
        try appendU16Le(&words, allocator, 0);
        try appendU16Le(&words, allocator, @intCast(data_offset));
        words.append(allocator, 0) catch return Error.OutOfMemory;
        words.append(allocator, 0) catch return Error.OutOfMemory;

        var request: std.ArrayList(u8) = .empty;
        defer request.deinit(allocator);
        try self.appendHeader(
            allocator,
            &request,
            command_transaction,
            header_flags_default,
            self.requestFlags2(),
            self.tree_id,
            self.user_id,
        );
        try appendCommandBody(
            &request,
            allocator,
            words.items,
            data.items,
        );
        try self.writeFrame(transport, request.items);
    }

    fn readMessage(
        self: *Client,
        io: std.Io,
        transport: anytype,
        allocator: std.mem.Allocator,
    ) Error!ParsedMessage {
        var deadline = ReadDeadline.init(io, self.config.timeout_ms);
        var frame_header: [4]u8 = undefined;
        try readExact(transport, &frame_header, &deadline);
        const length = std.mem.readInt(u32, &frame_header, .big);
        if (length > 0x00ffffff) return Error.Protocol;
        if (!self.config.is_naked and frame_header[0] != 0) {
            return Error.Protocol;
        }
        const frame = allocator.alloc(u8, length) catch
            return Error.OutOfMemory;
        errdefer allocator.free(frame);
        try readExact(transport, frame, &deadline);
        try self.tracePacket("recv", frame);
        return parseMessage(frame);
    }

    fn validateReply(
        self: *Client,
        message: *const ParsedMessage,
        command: u8,
        is_andx: bool,
    ) Error!void {
        if (message.header.command != command) return Error.Protocol;
        if ((message.header.flags & flag_reply) == 0) return Error.Protocol;
        if (message.header.process_id != self.process_id) {
            return Error.Protocol;
        }
        if (message.header.multiplex_id != self.multiplex_id) {
            return Error.Protocol;
        }
        if (self.session_set and message.header.user_id != self.user_id) {
            return Error.Protocol;
        }
        if (self.tree_set and message.header.tree_id != self.tree_id) {
            return Error.Protocol;
        }
        if (is_andx and message.words.len < 4) return Error.Protocol;
    }

    fn readExact(
        transport: anytype,
        buffer: []u8,
        deadline: *ReadDeadline,
    ) Error!void {
        var offset: usize = 0;
        while (offset < buffer.len) {
            const wait_ms = try deadline.nextWaitMs();
            const result = transport.read(buffer[offset..], wait_ms) catch |read_error|
                switch (read_error) {
                    error.OutOfMemory => return Error.OutOfMemory,
                    error.NotImplemented => return Error.NotImplemented,
                    else => return Error.Channel,
                };
            switch (result) {
                .data => |bytes| {
                    if (bytes.len == 0) return Error.Protocol;
                    offset += bytes.len;
                },
                .ended => return Error.Protocol,
                .timeout => return Error.Timeout,
            }
        }
    }

    fn writeFrame(
        self: *Client,
        transport: anytype,
        message: []const u8,
    ) Error!void {
        if (message.len > 0x00ffffff) return Error.Protocol;
        const allocator = self.allocator;
        const framed = allocator.alloc(u8, message.len + 4) catch
            return Error.OutOfMemory;
        defer allocator.free(framed);
        std.mem.writeInt(u32, framed[0..4], @intCast(message.len), .big);
        @memcpy(framed[4..], message);
        try self.tracePacket("send", framed[4..]);
        try self.writeRaw(transport, framed);
    }

    fn writeRaw(
        self: *Client,
        transport: anytype,
        data: []const u8,
    ) Error!void {
        _ = self;
        transport.write(data) catch |write_error| switch (write_error) {
            error.OutOfMemory => return Error.OutOfMemory,
            error.NotImplemented => return Error.NotImplemented,
            else => return Error.Channel,
        };
    }

    fn appendHeader(
        self: *Client,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(u8),
        command: u8,
        flags: u8,
        flags2: u16,
        tree_id: u16,
        user_id: u16,
    ) Error!void {
        const prefix = [_]u8{ 0xff, 'S', 'M', 'B', command };
        out.appendSlice(allocator, &prefix) catch return Error.OutOfMemory;
        try appendU32Be(out, allocator, 0);
        out.append(allocator, flags) catch return Error.OutOfMemory;
        try appendU16Le(out, allocator, flags2);
        try appendU16Le(out, allocator, @truncate(self.process_id >> 16));
        out.appendNTimes(allocator, 0, 8) catch return Error.OutOfMemory;
        try appendU16Le(out, allocator, 0);
        try appendU16Le(out, allocator, tree_id);
        try appendU16Le(out, allocator, @truncate(self.process_id));
        try appendU16Le(out, allocator, user_id);
        try appendU16Le(out, allocator, self.multiplex_id);
    }

    fn requestFlags2(self: *const Client) u16 {
        var flags2: u16 = flag2_accept_long_path | flag2_use_long_path;
        if ((self.capabilities & capability_nt_error) != 0) {
            flags2 |= flag2_nt_error;
        }
        if ((self.capabilities & capability_unicode) != 0) {
            flags2 |= flag2_unicode;
        }
        return flags2;
    }

    fn tracePhase(self: *Client, name: []const u8) Error!void {
        if (!self.config.verbose) return;
        if (self.config.trace) |writer| {
            writer.print("Function {s}\n", .{name}) catch return Error.Channel;
        }
    }

    fn tracePathPhase(
        self: *Client,
        name: []const u8,
        path: []const u8,
    ) Error!void {
        if (!self.config.verbose) return;
        if (self.config.trace) |writer| {
            writer.print("Function {s} of {s}\n", .{ name, path }) catch
                return Error.Channel;
        }
    }

    fn traceRenamePhase(
        self: *Client,
        name: []const u8,
        names: RenameNames,
    ) Error!void {
        if (!self.config.verbose) return;
        if (self.config.trace) |writer| {
            writer.print(
                "Function {s} of {s} to {s}\n",
                .{ name, names.old_path, names.new_path },
            ) catch return Error.Channel;
        }
    }

    fn tracePacket(
        self: *Client,
        direction: []const u8,
        packet: []const u8,
    ) Error!void {
        if (!self.config.debug) return;
        if (self.config.trace) |writer| {
            writer.print("SMB {s}: ", .{direction}) catch
                return Error.Channel;
            for (packet) |byte| {
                writer.print("{x:0>2}", .{byte}) catch
                    return Error.Channel;
            }
            writer.writeByte('\n') catch return Error.Channel;
        }
    }
};

const ReadDeadline = struct {
    io: std.Io,
    deadline: std.Io.Clock.Timestamp,
    timeout_ms: u32,
    first: bool,

    fn init(io: std.Io, timeout_ms: u32) ReadDeadline {
        return .{
            .io = io,
            .deadline = std.Io.Clock.Timestamp.fromNow(io, .{
                .clock = .awake,
                .raw = std.Io.Duration.fromMilliseconds(
                    @intCast(timeout_ms),
                ),
            }),
            .timeout_ms = timeout_ms,
            .first = true,
        };
    }

    fn nextWaitMs(self: *ReadDeadline) Error!u32 {
        if (self.first) {
            self.first = false;
            if (self.timeout_ms == 0) return Error.Timeout;
            return self.timeout_ms;
        }
        if (self.timeout_ms == 0) return Error.Timeout;
        const remaining = self.deadline.durationFromNow(self.io);
        if (remaining.raw.nanoseconds <= 0) return Error.Timeout;
        const value = @divCeil(
            remaining.raw.nanoseconds,
            std.time.ns_per_ms,
        );
        return @intCast(@min(value, @as(i96, std.math.maxInt(u32))));
    }
};

fn parseMessage(frame: []u8) Error!ParsedMessage {
    if (frame.len < SMB_HEADER_LEN + 3) return Error.Protocol;
    if (frame[0] != 0xff or frame[1] != 'S' or
        frame[2] != 'M' or frame[3] != 'B')
    {
        return Error.Protocol;
    }
    const word_count = frame[SMB_HEADER_LEN];
    const words_len = @as(usize, word_count) * 2;
    const words_start = SMB_HEADER_LEN + 1;
    const byte_count_offset = words_start + words_len;
    if (byte_count_offset + 2 > frame.len) return Error.Protocol;
    const byte_count = std.mem.readInt(
        u16,
        frame[byte_count_offset..][0..2],
        .little,
    );
    const data_start = byte_count_offset + 2;
    if (data_start + byte_count > frame.len) return Error.Protocol;

    const process_id_high = std.mem.readInt(
        u16,
        frame[12..14],
        .little,
    );
    const process_id_low = std.mem.readInt(
        u16,
        frame[26..28],
        .little,
    );
    const header = Header{
        .command = frame[4],
        .status = std.mem.readInt(u32, frame[5..9], .big),
        .flags = frame[9],
        .flags2 = std.mem.readInt(u16, frame[10..12], .little),
        .tree_id = std.mem.readInt(u16, frame[24..26], .little),
        .process_id = (@as(u32, process_id_high) << 16) |
            process_id_low,
        .user_id = std.mem.readInt(u16, frame[28..30], .little),
        .multiplex_id = std.mem.readInt(u16, frame[30..32], .little),
    };
    return .{
        .frame = frame,
        .header = header,
        .words = frame[words_start..byte_count_offset],
        .data = frame[data_start .. data_start + byte_count],
    };
}

fn appendAndxHeader(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
) Error!void {
    out.appendSlice(allocator, &.{ 0xff, 0, 0, 0 }) catch
        return Error.OutOfMemory;
}

fn appendCommandBody(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    words: []const u8,
    data: []const u8,
) Error!void {
    if ((words.len % 2) != 0 or words.len / 2 > 255 or data.len > 65535) {
        return Error.Protocol;
    }
    out.append(allocator, @intCast(words.len / 2)) catch
        return Error.OutOfMemory;
    out.appendSlice(allocator, words) catch return Error.OutOfMemory;
    try appendU16Le(out, allocator, @intCast(data.len));
    out.appendSlice(allocator, data) catch return Error.OutOfMemory;
}

fn appendSmbString(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    data_start_offset: usize,
    text: []const u8,
    unicode: bool,
    uppercase: bool,
) Error!void {
    if (unicode) {
        const absolute = data_start_offset + out.items.len;
        if ((absolute % 2) != 0) {
            out.append(allocator, 0) catch return Error.OutOfMemory;
        }
        for (text) |byte| {
            const value = if (uppercase)
                std.ascii.toUpper(byte)
            else
                byte;
            out.append(allocator, value) catch return Error.OutOfMemory;
            out.append(allocator, 0) catch return Error.OutOfMemory;
        }
        out.appendNTimes(allocator, 0, 2) catch return Error.OutOfMemory;
    } else {
        for (text) |byte| {
            const value = if (uppercase)
                std.ascii.toUpper(byte)
            else
                byte;
            out.append(allocator, value) catch return Error.OutOfMemory;
        }
        out.append(allocator, 0) catch return Error.OutOfMemory;
    }
}

fn appendSmbPathData(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    data_start_offset: usize,
    path: []const u8,
    unicode: bool,
) Error!void {
    if (unicode) {
        out.append(allocator, smb_buffer_format_unicode) catch
            return Error.OutOfMemory;
        const string_offset = data_start_offset + out.items.len;
        if ((string_offset % 2) != 0) {
            out.append(allocator, 0) catch return Error.OutOfMemory;
        }
        for (path) |byte| {
            const value = if (byte == '/') '\\' else byte;
            out.append(allocator, value) catch return Error.OutOfMemory;
            out.append(allocator, 0) catch return Error.OutOfMemory;
        }
        out.appendNTimes(allocator, 0, 2) catch return Error.OutOfMemory;
    } else {
        out.append(allocator, smb_buffer_format_ascii) catch
            return Error.OutOfMemory;
        for (path) |byte| {
            const value = if (byte == '/') '\\' else byte;
            out.append(allocator, value) catch return Error.OutOfMemory;
        }
        out.append(allocator, 0) catch return Error.OutOfMemory;
    }
}

fn decodeUnicodeString(
    input: []const u8,
    output: []u8,
) error{InvalidEncoding}!usize {
    if (input.len == 0) return 0;
    var source_index: usize = 0;
    var output_len: usize = 0;
    while (source_index + 1 < input.len) {
        const low = input[source_index];
        const high = input[source_index + 1];
        source_index += 2;
        if (low == 0 and high == 0) return output_len;
        if (high != 0) return error.InvalidEncoding;
        if (output_len >= output.len) return error.InvalidEncoding;
        output[output_len] = low;
        output_len += 1;
    }
    return error.InvalidEncoding;
}

fn readU32Le(data: []const u8, offset: usize) u32 {
    return std.mem.readInt(u32, data[offset..][0..4], .little);
}

pub const NtlmV2Result = struct {
    ntlm_response: []u8,
    lm_response: [24]u8,
};

pub fn lmHash(password: []const u8) [16]u8 {
    var padded: [14]u8 = @splat(0);
    const length = @min(password.len, padded.len);
    for (password[0..length], 0..) |byte, index| {
        padded[index] = std.ascii.toUpper(byte);
    }
    const magic = "KGS!@#$%".*;
    var result: [16]u8 = undefined;
    @memcpy(result[0..8], &desEncrypt(desKeyFrom7(padded[0..7]), magic));
    @memcpy(result[8..16], &desEncrypt(desKeyFrom7(padded[7..14]), magic));
    return result;
}

pub fn challengeResponse(
    challenge: [8]u8,
    password_hash: [16]u8,
) [24]u8 {
    var keys: [3][8]u8 = undefined;
    keys[0] = desKeyFrom7(password_hash[0..7]);
    keys[1] = desKeyFrom7(password_hash[7..14]);
    var third_key: [7]u8 = @splat(0);
    third_key[0] = password_hash[14];
    third_key[1] = password_hash[15];
    keys[2] = desKeyFrom7(&third_key);

    var result: [24]u8 = undefined;
    for (keys, 0..) |key, index| {
        const encrypted = desEncrypt(key, challenge);
        @memcpy(result[index * 8 ..][0..8], &encrypted);
    }
    return result;
}

pub fn ntlmV1Hash(password: []const u8) [16]u8 {
    const length: usize = @min(password.len, 14);
    var utf16: [28]u8 = @splat(0);
    for (password[0..length], 0..) |byte, index| {
        utf16[index * 2] = byte;
    }
    return hash.hash(.md4, utf16[0 .. length * 2]).bytes[0..16].*;
}

fn hmacMd5(message: []const u8, key: []const u8) [16]u8 {
    var output: [16]u8 = undefined;
    std.crypto.auth.hmac.HmacMd5.create(
        &output,
        message,
        key,
    );
    return output;
}

fn ntlmV2Responses(
    allocator: std.mem.Allocator,
    challenge: [8]u8,
    username: []const u8,
    password: []const u8,
    domain: []const u8,
    timestamp: u64,
    client_challenge: [8]u8,
) Error!NtlmV2Result {
    var blob: std.ArrayList(u8) = .empty;
    defer blob.deinit(allocator);
    appendU32Be(&blob, allocator, 0x01010000) catch
        return Error.OutOfMemory;
    appendU32Be(&blob, allocator, 0) catch return Error.OutOfMemory;
    appendU64Be(&blob, allocator, timestamp) catch
        return Error.OutOfMemory;
    blob.appendSlice(allocator, &client_challenge) catch
        return Error.OutOfMemory;
    appendU32Be(&blob, allocator, 0) catch return Error.OutOfMemory;
    appendU16Le(&blob, allocator, 0x0002) catch
        return Error.OutOfMemory;
    appendU16Le(
        &blob,
        allocator,
        @intCast(domain.len * 2),
    ) catch return Error.OutOfMemory;
    for (domain) |byte| {
        blob.append(allocator, byte) catch return Error.OutOfMemory;
        blob.append(allocator, 0) catch return Error.OutOfMemory;
    }
    appendU16Le(&blob, allocator, 0) catch return Error.OutOfMemory;
    appendU16Le(&blob, allocator, 0) catch return Error.OutOfMemory;
    appendU32Be(&blob, allocator, 0) catch return Error.OutOfMemory;
    return ntlmV2ResponsesWithBlob(
        allocator,
        challenge,
        username,
        password,
        domain,
        blob.items,
        client_challenge,
    );
}

pub fn ntlmV2ResponsesWithBlob(
    allocator: std.mem.Allocator,
    challenge: [8]u8,
    username: []const u8,
    password: []const u8,
    domain: []const u8,
    blob: []const u8,
    client_challenge: [8]u8,
) Error!NtlmV2Result {
    const ntlm_hash = ntlmV1Hash(password);

    var user_and_domain: std.ArrayList(u8) = .empty;
    defer user_and_domain.deinit(allocator);
    appendUpperCaseUtf16Le(allocator, &user_and_domain, username) catch
        return Error.OutOfMemory;
    appendUpperCaseUtf16Le(allocator, &user_and_domain, domain) catch
        return Error.OutOfMemory;
    const response_key = hmacMd5(
        user_and_domain.items,
        &ntlm_hash,
    );

    var challenge_and_blob = allocator.alloc(
        u8,
        challenge.len + blob.len,
    ) catch return Error.OutOfMemory;
    defer allocator.free(challenge_and_blob);
    @memcpy(challenge_and_blob[0..8], &challenge);
    @memcpy(challenge_and_blob[8..], blob);
    const ntlm_digest = hmacMd5(
        challenge_and_blob,
        &response_key,
    );

    const ntlm_response = allocator.alloc(
        u8,
        16 + blob.len,
    ) catch return Error.OutOfMemory;
    errdefer allocator.free(ntlm_response);
    @memcpy(ntlm_response[0..16], &ntlm_digest);
    @memcpy(ntlm_response[16..], blob);

    var lm_input: [16]u8 = undefined;
    @memcpy(lm_input[0..8], &challenge);
    @memcpy(lm_input[8..16], &client_challenge);
    const lm_digest = hmacMd5(&lm_input, &response_key);
    var lm_response: [24]u8 = undefined;
    @memcpy(lm_response[0..16], &lm_digest);
    @memcpy(lm_response[16..24], &client_challenge);
    return .{
        .ntlm_response = ntlm_response,
        .lm_response = lm_response,
    };
}

fn appendUpperCaseUtf16Le(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    text: []const u8,
) !void {
    for (text) |byte| {
        try out.append(allocator, std.ascii.toUpper(byte));
        try out.append(allocator, 0);
    }
}

fn desKeyFrom7(key: []const u8) [8]u8 {
    var result: [8]u8 = undefined;
    result[0] = key[0] >> 1;
    result[1] = ((key[0] & 0x01) << 6) | (key[1] >> 2);
    result[2] = ((key[1] & 0x03) << 5) | (key[2] >> 3);
    result[3] = ((key[2] & 0x07) << 4) | (key[3] >> 4);
    result[4] = ((key[3] & 0x0f) << 3) | (key[4] >> 5);
    result[5] = ((key[4] & 0x1f) << 2) | (key[5] >> 6);
    result[6] = ((key[5] & 0x3f) << 1) | (key[6] >> 7);
    result[7] = key[6] & 0x7f;
    for (&result) |*byte| byte.* <<= 1;
    return result;
}

const des_ip = [_]u8{
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9,  1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
};

const des_fp = [_]u8{
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9,  49, 17, 57, 25,
};

const des_e = [_]u8{
    32, 1,  2,  3,  4,  5,  4,  5,  6,  7,  8,  9,
    8,  9,  10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
};

const des_p = [_]u8{
    16, 7, 20, 21, 29, 12, 28, 17, 1,  15, 23, 26, 5,  18, 31, 10,
    2,  8, 24, 14, 32, 27, 3,  9,  19, 13, 30, 6,  22, 11, 4,  25,
};

const des_pc1 = [_]u8{
    57, 49, 41, 33, 25, 17, 9,  1,  58, 50, 42, 34, 26, 18,
    10, 2,  59, 51, 43, 35, 27, 19, 11, 3,  60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7,  62, 54, 46, 38, 30, 22,
    14, 6,  61, 53, 45, 37, 29, 21, 13, 5,  28, 20, 12, 4,
};

const des_pc2 = [_]u8{
    14, 17, 11, 24, 1,  5,  3,  28, 15, 6,  21, 10,
    23, 19, 12, 4,  26, 8,  16, 7,  27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
};

const des_shifts = [_]u5{ 1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1 };

const des_sboxes = [8][64]u8{
    .{
        14, 4,  13, 1, 2,  15, 11, 8,  3,  10, 6,  12, 5,  9,  0, 7,
        0,  15, 7,  4, 14, 2,  13, 1,  10, 6,  12, 11, 9,  5,  3, 8,
        4,  1,  14, 8, 13, 6,  2,  11, 15, 12, 9,  7,  3,  10, 5, 0,
        15, 12, 8,  2, 4,  9,  1,  7,  5,  11, 3,  14, 10, 0,  6, 13,
    },
    .{
        15, 1,  8,  14, 6,  11, 3,  4,  9,  7, 2,  13, 12, 0, 5,  10,
        3,  13, 4,  7,  15, 2,  8,  14, 12, 0, 1,  10, 6,  9, 11, 5,
        0,  14, 7,  11, 10, 4,  13, 1,  5,  8, 12, 6,  9,  3, 2,  15,
        13, 8,  10, 1,  3,  15, 4,  2,  11, 6, 7,  12, 0,  5, 14, 9,
    },
    .{
        10, 0,  9,  14, 6, 3,  15, 5,  1,  13, 12, 7,  11, 4,  2,  8,
        13, 7,  0,  9,  3, 4,  6,  10, 2,  8,  5,  14, 12, 11, 15, 1,
        13, 6,  4,  9,  8, 15, 3,  0,  11, 1,  2,  12, 5,  10, 14, 7,
        1,  10, 13, 0,  6, 9,  8,  7,  4,  15, 14, 3,  11, 5,  2,  12,
    },
    .{
        7,  13, 14, 3, 0,  6,  9,  10, 1,  2, 8, 5,  11, 12, 4,  15,
        13, 8,  11, 5, 6,  15, 0,  3,  4,  7, 2, 12, 1,  10, 14, 9,
        10, 6,  9,  0, 12, 11, 7,  13, 15, 1, 3, 14, 5,  2,  8,  4,
        3,  15, 0,  6, 10, 1,  13, 8,  9,  4, 5, 11, 12, 7,  2,  14,
    },
    .{
        2,  12, 4,  1,  7,  10, 11, 6,  8,  5,  3,  15, 13, 0, 14, 9,
        14, 11, 2,  12, 4,  7,  13, 1,  5,  0,  15, 10, 3,  9, 8,  6,
        4,  2,  1,  11, 10, 13, 7,  8,  15, 9,  12, 5,  6,  3, 0,  14,
        11, 8,  12, 7,  1,  14, 2,  13, 6,  15, 0,  9,  10, 4, 5,  3,
    },
    .{
        12, 1,  10, 15, 9, 2,  6,  8,  0,  13, 3,  4,  14, 7,  5,  11,
        10, 15, 4,  2,  7, 12, 9,  5,  6,  1,  13, 14, 0,  11, 3,  8,
        9,  14, 15, 5,  2, 8,  12, 3,  7,  0,  4,  10, 1,  13, 11, 6,
        4,  3,  2,  12, 9, 5,  15, 10, 11, 14, 1,  7,  6,  0,  8,  13,
    },
    .{
        4,  11, 2,  14, 15, 0, 8,  13, 3,  12, 9, 7,  5,  10, 6, 1,
        13, 0,  11, 7,  4,  9, 1,  10, 14, 3,  5, 12, 2,  15, 8, 6,
        1,  4,  11, 13, 12, 3, 7,  14, 10, 15, 6, 8,  0,  5,  9, 2,
        6,  11, 13, 8,  1,  4, 10, 7,  9,  5,  0, 15, 14, 2,  3, 12,
    },
    .{
        13, 2,  8,  4, 6,  15, 11, 1,  10, 9,  3,  14, 5,  0,  12, 7,
        1,  15, 13, 8, 10, 3,  7,  4,  12, 5,  6,  11, 0,  14, 9,  2,
        7,  11, 4,  1, 9,  12, 14, 2,  0,  6,  10, 13, 15, 3,  5,  8,
        2,  1,  14, 7, 4,  10, 8,  13, 15, 12, 9,  0,  3,  5,  6,  11,
    },
};

fn desPermute(
    comptime input_bits: u8,
    input: u64,
    table: []const u8,
) u64 {
    var output: u64 = 0;
    for (table) |position| {
        output = (output << 1) |
            ((input >> @intCast(input_bits - position)) & 1);
    }
    return output;
}

fn desRound(right: u32, subkey: u64) u32 {
    const expanded = desPermute(32, right, &des_e);
    const mixed = expanded ^ subkey;
    var substituted: u32 = 0;
    for (0..8) |index| {
        const shift: u6 = @intCast(42 - index * 6);
        const chunk: u8 = @truncate((mixed >> shift) & 0x3f);
        const row: usize = ((chunk >> 4) & 2) | (chunk & 1);
        const column: usize = (chunk >> 1) & 0x0f;
        substituted = (substituted << 4) |
            des_sboxes[index][row * 16 + column];
    }
    return @truncate(desPermute(32, substituted, &des_p));
}

fn desEncrypt(key: [8]u8, block: [8]u8) [8]u8 {
    const key_value = std.mem.readInt(u64, &key, .big);
    const block_value = std.mem.readInt(u64, &block, .big);
    const key56 = desPermute(64, key_value, &des_pc1);
    var left_key: u28 = @truncate(key56 >> 28);
    var right_key: u28 = @truncate(key56);
    var subkeys: [16]u64 = undefined;
    for (des_shifts, 0..) |shift, index| {
        left_key = (left_key << shift) | (left_key >> (28 - shift));
        right_key = (right_key << shift) | (right_key >> (28 - shift));
        const combined = (@as(u64, left_key) << 28) | right_key;
        subkeys[index] = desPermute(56, combined, &des_pc2);
    }

    const initial = desPermute(64, block_value, &des_ip);
    var left: u32 = @truncate(initial >> 32);
    var right: u32 = @truncate(initial);
    for (subkeys) |subkey| {
        const next_left = right;
        const next_right = left ^ desRound(right, subkey);
        left = next_left;
        right = next_right;
    }
    const preoutput = (@as(u64, right) << 32) | left;
    const encrypted = desPermute(64, preoutput, &des_fp);
    var result: [8]u8 = undefined;
    std.mem.writeInt(u64, &result, encrypted, .big);
    return result;
}

fn encodeNetbiosSessionRequest(netbios_name: []const u8) ![72]u8 {
    var result: [72]u8 = @splat(0);
    result[0] = 0x81;
    result[3] = 68;

    var called_name: [16]u8 = @splat(' ');
    if (netbios_name.len != 0) {
        if (netbios_name.len > 15) return error.InvalidName;
        for (netbios_name, 0..) |byte, index| {
            called_name[index] = std.ascii.toUpper(byte);
        }
    } else {
        @memcpy(called_name[0..10], "*SMBSERVER");
    }

    const calling_name = "*SMBCLIENT     \x00".*;
    result[4] = 0x20;
    encodeNetbiosName(&called_name, result[5..37]);
    result[37] = 0;
    result[38] = 0x20;
    encodeNetbiosName(&calling_name, result[39..71]);
    result[71] = 0;
    return result;
}

fn encodeNetbiosName(name: *const [16]u8, output: *[32]u8) void {
    for (name, 0..) |byte, index| {
        output[index * 2] = 'A' + (byte >> 4);
        output[index * 2 + 1] = 'A' + (byte & 0x0f);
    }
}

test "smb_des_and_ntlm_crypto_vectors" {
    const allocator = std.testing.allocator;

    const key = [_]u8{
        0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1,
    };
    const block = [_]u8{
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    };
    const encrypted = desEncrypt(key, block);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x85, 0xe8, 0x13, 0x54, 0x0f, 0x0a, 0xb4, 0x05 },
        &encrypted,
    );

    const welcome_hash = lmHash("WELCOME");
    const expected_welcome_hash = try decodeHexFixed(
        16,
        "c23413a8a1e7665faad3b435b51404ee",
    );
    try std.testing.expectEqualSlices(
        u8,
        &expected_welcome_hash,
        &welcome_hash,
    );
    const lm_hash = lmHash("123456");
    const challenge = try decodeHexFixed(
        8,
        "46b0f8ab00335086",
    );
    const lm_response = challengeResponse(challenge, lm_hash);
    const expected_lm_response = try decodeHexFixed(
        24,
        "154e0de15a54bc54008d80188e37fd9c8cde93e6961c6915",
    );
    try std.testing.expectEqualSlices(
        u8,
        &expected_lm_response,
        &lm_response,
    );
    const ntlm_hash = ntlmV1Hash("123456");
    const expected_ntlm_hash = try decodeHexFixed(
        16,
        "32ed87bdb5fdc5e9cba88547376818d4",
    );
    try std.testing.expectEqualSlices(
        u8,
        &expected_ntlm_hash,
        &ntlm_hash,
    );

    const known_blob = try decodeHexAlloc(
        allocator,
        "01010000000000000090d336b734c301" ++
            "ffffff001122334400000000" ++
            "02000c0044004f004d00410049004e00" ++
            "01000c00530045005200560045005200" ++
            "0400140064006f006d00610069006e002e0063006f006d00" ++
            "030022007300650072007600650072002e0064006f006d00610069006e002e0063006f006d00" ++
            "0000000000000000",
    );
    defer allocator.free(known_blob);
    const known_challenge = [_]u8{
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    };
    const client_challenge = [_]u8{
        0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44,
    };
    const result = try ntlmV2ResponsesWithBlob(
        allocator,
        known_challenge,
        "user",
        "SecREt01",
        "DOMAIN",
        known_blob,
        client_challenge,
    );
    defer allocator.free(result.ntlm_response);
    const ntlm_expected = try decodeHexFixed(
        146,
        "cbabbca713eb795d04c97abc01ee4983" ++
            "01010000000000000090d336b734c301" ++
            "ffffff001122334400000000" ++
            "02000c0044004f004d00410049004e00" ++
            "01000c00530045005200560045005200" ++
            "0400140064006f006d00610069006e002e0063006f006d00" ++
            "030022007300650072007600650072002e0064006f006d00610069006e002e0063006f006d00" ++
            "0000000000000000",
    );
    try std.testing.expectEqualSlices(
        u8,
        &ntlm_expected,
        result.ntlm_response,
    );
    const lm_expected = try decodeHexFixed(
        24,
        "d6e6152ea25d03b7c6ba6629c2d6aaf0ffffff0011223344",
    );
    try std.testing.expectEqualSlices(
        u8,
        &lm_expected,
        &result.lm_response,
    );
}

test "smb_client_authversion_default_2" {
    const config = Config{
        .server_ip = try IpAddress.parse("192.0.2.1"),
        .is_naked = true,
        .is_ipc = true,
        .netbios_name = "",
        .share = "",
        .user = "",
        .password = "",
        .auth_version = .unset,
        .timeout_ms = 60000,
    };
    try std.testing.expectEqual(AuthVersion.ntlmv2, authAttempts(config)[0]);
}

fn decodeHexFixed(comptime length: usize, text: []const u8) ![length]u8 {
    var output: [length]u8 = undefined;
    _ = try std.fmt.hexToBytes(&output, text);
    return output;
}

fn decodeHexAlloc(allocator: std.mem.Allocator, text: []const u8) ![]u8 {
    const output = try allocator.alloc(u8, text.len / 2);
    errdefer allocator.free(output);
    _ = try std.fmt.hexToBytes(output, text);
    return output;
}

fn appendTestSmbMessage(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    command: u8,
    tree_id: u16,
    process_id: u32,
    user_id: u16,
    words: []const u8,
    data: []const u8,
) !void {
    return appendTestSmbMessageWithFlags(
        stream,
        allocator,
        command,
        tree_id,
        process_id,
        user_id,
        0x4001,
        words,
        data,
    );
}

fn appendTestSmbMessageWithFlags(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    command: u8,
    tree_id: u16,
    process_id: u32,
    user_id: u16,
    flags2: u16,
    words: []const u8,
    data: []const u8,
) !void {
    return appendTestSmbMessageFull(
        stream,
        allocator,
        command,
        tree_id,
        process_id,
        user_id,
        0,
        flags2,
        words,
        data,
    );
}

fn appendTestSmbMessageWithStatus(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    command: u8,
    tree_id: u16,
    process_id: u32,
    user_id: u16,
    status: u32,
    words: []const u8,
    data: []const u8,
) !void {
    return appendTestSmbMessageFull(
        stream,
        allocator,
        command,
        tree_id,
        process_id,
        user_id,
        status,
        0x4001,
        words,
        data,
    );
}

fn appendTestSmbMessageFull(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    command: u8,
    tree_id: u16,
    process_id: u32,
    user_id: u16,
    status: u32,
    flags2: u16,
    words: []const u8,
    data: []const u8,
) !void {
    var message: std.ArrayList(u8) = .empty;
    defer message.deinit(allocator);
    try message.appendSlice(allocator, &.{ 0xff, 'S', 'M', 'B', command });
    try appendU32Be(&message, allocator, status);
    try message.append(allocator, 0x98);
    try appendU16Le(&message, allocator, flags2);
    try appendU16Le(&message, allocator, @truncate(process_id >> 16));
    try message.appendNTimes(allocator, 0, 8);
    try appendU16Le(&message, allocator, 0);
    try appendU16Le(&message, allocator, tree_id);
    try appendU16Le(&message, allocator, @truncate(process_id));
    try appendU16Le(&message, allocator, user_id);
    try appendU16Le(&message, allocator, 0);
    try appendCommandBody(&message, allocator, words, data);

    var prefix: [4]u8 = undefined;
    std.mem.writeInt(u32, &prefix, @intCast(message.items.len), .big);
    try stream.appendSlice(allocator, &prefix);
    try stream.appendSlice(allocator, message.items);
}

fn appendTestNegotiateResponse(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    process_id: u32,
) !void {
    var words: std.ArrayList(u8) = .empty;
    defer words.deinit(allocator);
    try appendU16Le(&words, allocator, 0);
    try words.append(allocator, security_mode_user_level);
    try appendU16Le(&words, allocator, 1);
    try appendU16Le(&words, allocator, 1);
    try appendU32Le(&words, allocator, 16644);
    try appendU32Le(&words, allocator, 65536);
    try appendU32Le(&words, allocator, 0);
    try appendU32Le(
        &words,
        allocator,
        capability_unicode | capability_large_files |
            capability_nt_error | capability_large_read |
            capability_large_write,
    );
    try appendU64Be(&words, allocator, 0);
    try appendU16Le(&words, allocator, 0);
    try words.append(allocator, 8);

    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(allocator);
    try data.appendSlice(allocator, &.{
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    });
    for ("WORKGROUP") |byte| {
        try data.append(allocator, byte);
        try data.append(allocator, 0);
    }
    try data.appendNTimes(allocator, 0, 2);
    try appendTestSmbMessage(
        stream,
        allocator,
        command_negotiate,
        0,
        process_id,
        0,
        words.items,
        data.items,
    );
}

fn appendTestSessionResponse(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    process_id: u32,
) !void {
    var words: std.ArrayList(u8) = .empty;
    defer words.deinit(allocator);
    try appendAndxHeader(&words, allocator);
    try appendU16Le(&words, allocator, 0);
    try appendTestSmbMessage(
        stream,
        allocator,
        command_session_setup_andx,
        0,
        process_id,
        0x1234,
        words.items,
        &.{},
    );
}

fn appendTestTreeConnectResponse(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    process_id: u32,
) !void {
    var words: std.ArrayList(u8) = .empty;
    defer words.deinit(allocator);
    try appendAndxHeader(&words, allocator);
    try appendTestSmbMessage(
        stream,
        allocator,
        command_tree_connect_andx,
        0x0042,
        process_id,
        0x1234,
        words.items,
        "IPC\x00",
    );
}

fn appendTestTransactionResponse(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    process_id: u32,
) !void {
    var para_payload: std.ArrayList(u8) = .empty;
    defer para_payload.deinit(allocator);
    try appendU16Le(&para_payload, allocator, 0);
    try appendU16Le(&para_payload, allocator, 0);
    try appendU16Le(&para_payload, allocator, 2);
    try appendU16Le(&para_payload, allocator, 2);

    var share_data: std.ArrayList(u8) = .empty;
    defer share_data.deinit(allocator);
    try share_data.appendNTimes(allocator, 0, 40);
    @memcpy(share_data.items[0..4], "IPC$");
    std.mem.writeInt(u16, share_data.items[14..16], 3, .little);
    std.mem.writeInt(u16, share_data.items[16..18], 40, .little);
    @memcpy(share_data.items[20..26], "PUBLIC");
    std.mem.writeInt(u16, share_data.items[34..36], 0, .little);
    std.mem.writeInt(u16, share_data.items[36..38], 51, .little);
    try share_data.appendSlice(allocator, "Remote IPC\x00");
    try share_data.appendSlice(allocator, "Public files\x00");

    var words: std.ArrayList(u8) = .empty;
    defer words.deinit(allocator);
    try appendU16Le(&words, allocator, 8);
    try appendU16Le(&words, allocator, @intCast(share_data.items.len));
    try appendU16Le(&words, allocator, 0);
    try appendU16Le(&words, allocator, 8);
    try appendU16Le(&words, allocator, 55);
    try appendU16Le(&words, allocator, 0);
    try appendU16Le(&words, allocator, @intCast(share_data.items.len));
    try appendU16Le(&words, allocator, 63);
    try appendU16Le(&words, allocator, 0);
    try words.append(allocator, 0);
    try words.append(allocator, 0);

    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(allocator);
    try data.appendSlice(allocator, para_payload.items);
    try data.appendSlice(allocator, share_data.items);
    try appendTestSmbMessage(
        stream,
        allocator,
        command_transaction,
        0x0042,
        process_id,
        0x1234,
        words.items,
        data.items,
    );
}

fn appendTestTransactionChunk(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    process_id: u32,
    para: []const u8,
    data: []const u8,
    total_para: u16,
    total_data: u16,
    para_disp: u16,
    data_disp: u16,
) !void {
    const base_abs = SMB_HEADER_LEN + 1 + 20 + 2;
    const para_offset: u16 = if (para.len == 0)
        0
    else
        @intCast(base_abs);
    const data_offset: u16 = if (data.len == 0)
        0
    else
        @intCast(base_abs + para.len);

    var words: std.ArrayList(u8) = .empty;
    defer words.deinit(allocator);
    try appendU16Le(&words, allocator, total_para);
    try appendU16Le(&words, allocator, total_data);
    try appendU16Le(&words, allocator, 0);
    try appendU16Le(&words, allocator, @intCast(para.len));
    try appendU16Le(&words, allocator, para_offset);
    try appendU16Le(&words, allocator, para_disp);
    try appendU16Le(&words, allocator, @intCast(data.len));
    try appendU16Le(&words, allocator, data_offset);
    try appendU16Le(&words, allocator, data_disp);
    try words.append(allocator, 0);
    try words.append(allocator, 0);

    var body_data: std.ArrayList(u8) = .empty;
    defer body_data.deinit(allocator);
    try body_data.appendSlice(allocator, para);
    try body_data.appendSlice(allocator, data);
    try appendTestSmbMessage(
        stream,
        allocator,
        command_transaction,
        0x0042,
        process_id,
        0x1234,
        words.items,
        body_data.items,
    );
}

const TestFindEntry = struct {
    name: []const u8,
    attributes: u32 = 0,
    file_size: u64 = 0,
};

const TestFindData = struct {
    bytes: []u8,
    last_name_offset: u16,
};

fn buildTestFindData(
    allocator: std.mem.Allocator,
    entries: []const TestFindEntry,
) !TestFindData {
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    var last_name_offset: u16 = 0;
    for (entries, 0..) |entry, index| {
        const entry_start = output.items.len;
        const is_last = index + 1 == entries.len;
        if (is_last) last_name_offset = @intCast(entry_start);

        var raw: std.ArrayList(u8) = .empty;
        defer raw.deinit(allocator);
        try appendU32Le(&raw, allocator, 0);
        try appendU32Le(&raw, allocator, @intCast(index));
        for (0..4) |_| try appendU64Le(&raw, allocator, 0);
        try appendU64Le(&raw, allocator, entry.file_size);
        try appendU64Le(&raw, allocator, entry.file_size);
        try appendU32Le(&raw, allocator, entry.attributes);
        try appendU32Le(
            &raw,
            allocator,
            @intCast(entry.name.len * 2),
        );
        try appendU32Le(&raw, allocator, 0);
        try raw.append(allocator, 0);
        try raw.append(allocator, 0);
        try raw.appendNTimes(allocator, 0, find_short_name_storage_len);
        for (entry.name) |byte| {
            try raw.append(allocator, byte);
            try raw.append(allocator, 0);
        }
        if (!is_last) {
            while ((raw.items.len % 4) != 0) try raw.append(allocator, 0);
            std.mem.writeInt(
                u32,
                raw.items[0..4],
                @intCast(raw.items.len),
                .little,
            );
        }
        try output.appendSlice(allocator, raw.items);
    }
    return .{
        .bytes = try output.toOwnedSlice(allocator),
        .last_name_offset = last_name_offset,
    };
}

fn appendTestTransaction2Chunk(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    process_id: u32,
    para: []const u8,
    data: []const u8,
    total_para: u16,
    total_data: u16,
    para_disp: u16,
    data_disp: u16,
) !void {
    const data_area_abs = SMB_HEADER_LEN + 1 + 20 + 2;
    const para_offset: u16 = if (para.len == 0)
        0
    else
        @intCast(data_area_abs + 1);
    const data_offset: u16 = if (data.len == 0)
        0
    else
        @intCast(data_area_abs + 1 + para.len);

    var words: std.ArrayList(u8) = .empty;
    defer words.deinit(allocator);
    try appendU16Le(&words, allocator, total_para);
    try appendU16Le(&words, allocator, total_data);
    try appendU16Le(&words, allocator, 0);
    try appendU16Le(&words, allocator, @intCast(para.len));
    try appendU16Le(&words, allocator, para_offset);
    try appendU16Le(&words, allocator, para_disp);
    try appendU16Le(&words, allocator, @intCast(data.len));
    try appendU16Le(&words, allocator, data_offset);
    try appendU16Le(&words, allocator, data_disp);
    try words.append(allocator, 0);
    try words.append(allocator, 0);

    var body_data: std.ArrayList(u8) = .empty;
    defer body_data.deinit(allocator);
    try body_data.append(allocator, 0);
    try body_data.appendSlice(allocator, para);
    try body_data.appendSlice(allocator, data);
    try appendTestSmbMessageWithFlags(
        stream,
        allocator,
        command_transaction2,
        0x0042,
        process_id,
        0x1234,
        0x4001 | flag2_unicode,
        words.items,
        body_data.items,
    );
}

fn appendTestNoPayloadResponse(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    process_id: u32,
    command: u8,
) !void {
    try appendTestSmbMessage(
        stream,
        allocator,
        command,
        0x0042,
        process_id,
        0x1234,
        &.{},
        &.{},
    );
}

fn appendTestOpenAndXResponse(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    process_id: u32,
    file_id: u16,
    action: u32,
) !void {
    var words: std.ArrayList(u8) = .empty;
    defer words.deinit(allocator);
    try appendAndxHeader(&words, allocator);
    try appendU16Le(&words, allocator, file_id);
    try appendU16Le(&words, allocator, 0);
    try appendU32Le(&words, allocator, time_no_change);
    try appendU32Le(&words, allocator, 0);
    try appendU16Le(&words, allocator, 0);
    try appendU16Le(&words, allocator, 0);
    try appendU16Le(&words, allocator, 0);
    try appendU32Le(&words, allocator, action);
    try appendU32Le(&words, allocator, 0);
    try appendTestSmbMessage(
        stream,
        allocator,
        command_open_andx,
        0x0042,
        process_id,
        0x1234,
        words.items,
        &.{},
    );
}

fn appendTestReadAndXResponse(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    process_id: u32,
    payload: []const u8,
) !void {
    const data_size: u16 = @intCast(payload.len);
    const data_offset: u16 = if (payload.len == 0)
        0
    else
        @intCast(SMB_HEADER_LEN + 1 + 24 + 2 + 1);

    var words: std.ArrayList(u8) = .empty;
    defer words.deinit(allocator);
    try appendAndxHeader(&words, allocator);
    try appendU16Le(&words, allocator, 0);
    try appendU16Le(&words, allocator, 0);
    try appendU16Le(&words, allocator, 0);
    try appendU16Le(&words, allocator, data_size);
    try appendU16Le(&words, allocator, data_offset);
    try words.appendNTimes(allocator, 0, 10);

    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(allocator);
    if (payload.len != 0) {
        try data.append(allocator, 0);
        try data.appendSlice(allocator, payload);
    }
    try appendTestSmbMessage(
        stream,
        allocator,
        command_read_andx,
        0x0042,
        process_id,
        0x1234,
        words.items,
        data.items,
    );
}

fn appendTestWriteAndXResponse(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    process_id: u32,
    written_size: u16,
) !void {
    var words: std.ArrayList(u8) = .empty;
    defer words.deinit(allocator);
    try appendAndxHeader(&words, allocator);
    try appendU16Le(&words, allocator, written_size);
    try appendU16Le(&words, allocator, 0xffff);
    try appendU32Le(&words, allocator, 0);
    try appendTestSmbMessage(
        stream,
        allocator,
        command_write_andx,
        0x0042,
        process_id,
        0x1234,
        words.items,
        &.{},
    );
}

fn appendTestQueryInformationResponse(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    process_id: u32,
    attributes: u16,
) !void {
    var words: std.ArrayList(u8) = .empty;
    defer words.deinit(allocator);
    try appendU16Le(&words, allocator, attributes);
    try appendU32Le(&words, allocator, time_no_change);
    try appendU32Le(&words, allocator, 0);
    try words.appendNTimes(allocator, 0, 10);
    try appendTestSmbMessage(
        stream,
        allocator,
        command_query_information,
        0x0042,
        process_id,
        0x1234,
        words.items,
        &.{},
    );
}

fn appendTestQueryInformationError(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    process_id: u32,
) !void {
    try appendTestSmbMessageWithStatus(
        stream,
        allocator,
        command_query_information,
        0x0042,
        process_id,
        0x1234,
        0xc000_0034,
        &.{},
        &.{},
    );
}

fn appendTestFindFirst2Page(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    process_id: u32,
    entries: []const TestFindEntry,
    end_of_search: bool,
) !void {
    const data = try buildTestFindData(allocator, entries);
    var para: std.ArrayList(u8) = .empty;
    defer para.deinit(allocator);
    try appendU16Le(&para, allocator, 0x2345);
    try appendU16Le(&para, allocator, @intCast(entries.len));
    try appendU16Le(&para, allocator, if (end_of_search) 1 else 0);
    try appendU16Le(&para, allocator, 0);
    try appendU16Le(&para, allocator, data.last_name_offset);
    try appendTestTransaction2Chunk(
        stream,
        allocator,
        process_id,
        para.items,
        data.bytes,
        @intCast(para.items.len),
        @intCast(data.bytes.len),
        0,
        0,
    );
}

fn appendTestDisconnectAndLogoff(
    stream: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    process_id: u32,
) !void {
    try appendTestSmbMessage(
        stream,
        allocator,
        command_tree_disconnect,
        0x0042,
        process_id,
        0x1234,
        &.{},
        &.{},
    );
    var logoff_words: std.ArrayList(u8) = .empty;
    defer logoff_words.deinit(allocator);
    try appendAndxHeader(&logoff_words, allocator);
    try appendTestSmbMessage(
        stream,
        allocator,
        command_logoff_andx,
        0,
        process_id,
        0x1234,
        logoff_words.items,
        &.{},
    );
}

test "smb_ipc_lists_shares" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var responses: std.ArrayList(u8) = .empty;
    try responses.appendSlice(allocator, &.{ 0x82, 0, 0, 0 });
    try appendTestNegotiateResponse(&responses, allocator, 0x1234);
    try appendTestSessionResponse(&responses, allocator, 0x1234);
    try appendTestTreeConnectResponse(&responses, allocator, 0x1234);
    try appendTestTransactionResponse(&responses, allocator, 0x1234);
    try appendTestDisconnectAndLogoff(&responses, allocator, 0x1234);

    const events = [_]sock.FakeTcpEvent{
        .{ .data = responses.items },
    };
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    const config = Config{
        .server_ip = try IpAddress.parse("192.0.2.1"),
        .is_naked = false,
        .is_ipc = true,
        .netbios_name = "",
        .share = "",
        .user = "",
        .password = "",
        .auth_version = .ntlmv2,
        .timeout_ms = 5000,
    };
    var client = Client.init(allocator, config, 0x1234);
    try client.begin(io, &fake);
    const shares = try client.listShares(io, &fake, allocator);
    try client.end(io, &fake);

    try std.testing.expectEqual(@as(usize, 2), shares.len);
    try std.testing.expectEqualStrings("IPC$", shares[0].name);
    try std.testing.expectEqualStrings("Remote IPC", shares[0].comment);
    try std.testing.expectEqual(@as(u16, 3), shares[0].share_type);
    try std.testing.expectEqualStrings("PUBLIC", shares[1].name);
    try std.testing.expectEqualStrings("Public files", shares[1].comment);
    try std.testing.expectEqual(@as(u16, 0), shares[1].share_type);

    try std.testing.expectEqual(@as(usize, 7), fake.sent.items.len);
    try std.testing.expectEqual(@as(u8, 0x81), fake.sent.items[0][0]);
    try std.testing.expectEqual(@as(usize, 72), fake.sent.items[0].len);
    const expected_commands = [_]u8{
        command_negotiate,
        command_session_setup_andx,
        command_tree_connect_andx,
        command_transaction,
        command_tree_disconnect,
        command_logoff_andx,
    };
    for (expected_commands, 0..) |command, index| {
        try std.testing.expectEqual(
            command,
            fake.sent.items[index + 1][8],
        );
    }
    const negotiate_request = fake.sent.items[1];
    try std.testing.expectEqual(@as(usize, 51), negotiate_request.len);
    try std.testing.expectEqual(@as(u8, 0), negotiate_request[36]);
    try std.testing.expectEqual(@as(u8, 12), negotiate_request[37]);
    try std.testing.expectEqual(@as(u8, 0), negotiate_request[38]);
    try std.testing.expectEqual(@as(u8, 0x02), negotiate_request[39]);
    try std.testing.expectEqualStrings(
        negotiate_dialect,
        negotiate_request[40..50],
    );
    try std.testing.expectEqual(@as(u8, 0), negotiate_request[50]);
}

test "smb_ipc_lists_shares_multiresponse" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var para: std.ArrayList(u8) = .empty;
    defer para.deinit(allocator);
    try appendU16Le(&para, allocator, 0);
    try appendU16Le(&para, allocator, 0);
    try appendU16Le(&para, allocator, 1);
    try appendU16Le(&para, allocator, 1);

    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(allocator);
    try data.appendNTimes(allocator, 0, 20);
    @memcpy(data.items[0..3], "ONE");
    std.mem.writeInt(u16, data.items[14..16], 0, .little);
    std.mem.writeInt(u16, data.items[16..18], 20, .little);
    try data.appendSlice(allocator, "hello\x00");

    var responses: std.ArrayList(u8) = .empty;
    try appendTestNegotiateResponse(&responses, allocator, 0x1234);
    try appendTestSessionResponse(&responses, allocator, 0x1234);
    try appendTestTreeConnectResponse(&responses, allocator, 0x1234);
    try appendTestTransactionChunk(
        &responses,
        allocator,
        0x1234,
        para.items,
        data.items[0..20],
        @intCast(para.items.len),
        @intCast(data.items.len),
        0,
        0,
    );
    try appendTestTransactionChunk(
        &responses,
        allocator,
        0x1234,
        &.{},
        data.items[20..],
        @intCast(para.items.len),
        @intCast(data.items.len),
        0,
        20,
    );
    try appendTestDisconnectAndLogoff(&responses, allocator, 0x1234);

    const events = [_]sock.FakeTcpEvent{
        .{ .data = responses.items },
    };
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    const config = Config{
        .server_ip = try IpAddress.parse("192.0.2.1"),
        .is_naked = true,
        .is_ipc = true,
        .netbios_name = "",
        .share = "",
        .user = "",
        .password = "",
        .auth_version = .ntlmv2,
        .timeout_ms = 5000,
    };
    var client = Client.init(allocator, config, 0x1234);
    try client.begin(io, &fake);
    const shares = try client.listShares(io, &fake, allocator);
    try client.end(io, &fake);

    try std.testing.expectEqual(@as(usize, 1), shares.len);
    try std.testing.expectEqualStrings("ONE", shares[0].name);
    try std.testing.expectEqualStrings("hello", shares[0].comment);
    try std.testing.expectEqual(@as(u16, 0), shares[0].share_type);
}

const DirectoryTestOperation = enum {
    create,
    delete,
};

fn runDirectoryOperationTest(operation: DirectoryTestOperation) !void {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var responses: std.ArrayList(u8) = .empty;
    try appendTestNegotiateResponse(&responses, allocator, 0x1234);
    try appendTestSessionResponse(&responses, allocator, 0x1234);
    try appendTestTreeConnectResponse(&responses, allocator, 0x1234);
    const command: u8 = switch (operation) {
        .create => command_create_directory,
        .delete => command_delete_directory,
    };
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command,
    );
    try appendTestDisconnectAndLogoff(&responses, allocator, 0x1234);

    const events = [_]sock.FakeTcpEvent{
        .{ .data = responses.items },
    };
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    const config = Config{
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
    var client = Client.init(allocator, config, 0x1234);
    try client.begin(io, &fake);
    switch (operation) {
        .create => try client.createDirectory(io, &fake, "new/dir"),
        .delete => try client.deleteDirectory(io, &fake, "new/dir"),
    }
    try client.end(io, &fake);

    try std.testing.expectEqual(@as(usize, 6), fake.sent.items.len);
    const request = fake.sent.items[3];
    try std.testing.expectEqual(@as(usize, 56), request.len);
    try std.testing.expectEqual(command, request[8]);
    try std.testing.expectEqual(@as(u8, 0), request[36]);
    try std.testing.expectEqual(@as(u8, 17), request[37]);
    try std.testing.expectEqual(@as(u8, 0), request[38]);
    try std.testing.expectEqual(smb_buffer_format_unicode, request[39]);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            'n', 0, 'e', 0, 'w', 0, '\\', 0,
            'd', 0, 'i', 0, 'r', 0, 0,    0,
        },
        request[40..56],
    );
}

test "smb_dir_create" {
    try runDirectoryOperationTest(.create);
}

test "smb_dir_delete" {
    try runDirectoryOperationTest(.delete);
}

const RenameTestOperation = enum {
    directory,
    file,
};

fn runRenameOperationTest(operation: RenameTestOperation) !void {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var responses: std.ArrayList(u8) = .empty;
    try appendTestNegotiateResponse(&responses, allocator, 0x1234);
    try appendTestSessionResponse(&responses, allocator, 0x1234);
    try appendTestTreeConnectResponse(&responses, allocator, 0x1234);
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_rename,
    );
    try appendTestDisconnectAndLogoff(&responses, allocator, 0x1234);

    const events = [_]sock.FakeTcpEvent{
        .{ .data = responses.items },
    };
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    const config = Config{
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
    var client = Client.init(allocator, config, 0x1234);
    try client.begin(io, &fake);
    const names: RenameNames = .{
        .old_path = "old/dir",
        .new_path = "new/dir2",
    };
    switch (operation) {
        .directory => try client.renameDirectory(io, &fake, names),
        .file => try client.renameFile(io, &fake, names),
    }
    try client.end(io, &fake);

    try std.testing.expectEqual(@as(usize, 6), fake.sent.items.len);
    const request = fake.sent.items[3];
    try std.testing.expectEqual(@as(usize, 78), request.len);
    try std.testing.expectEqual(command_rename, request[8]);
    try std.testing.expectEqual(@as(u8, 1), request[36]);
    const attributes: u8 = switch (operation) {
        .directory => 0x36,
        .file => 0x26,
    };
    try std.testing.expectEqualSlices(
        u8,
        &.{ attributes, 0 },
        request[37..39],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 37, 0 },
        request[39..41],
    );
    try std.testing.expectEqual(smb_buffer_format_unicode, request[41]);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            'o', 0, 'l', 0, 'd', 0, '\\', 0,
            'd', 0, 'i', 0, 'r', 0, 0,    0,
        },
        request[42..58],
    );
    try std.testing.expectEqual(smb_buffer_format_unicode, request[58]);
    try std.testing.expectEqual(@as(u8, 0), request[59]);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            'n', 0, 'e', 0, 'w', 0, '\\', 0,
            'd', 0, 'i', 0, 'r', 0, '2',  0,
            0,   0,
        },
        request[60..78],
    );
}

test "smb_dir_rename" {
    try runRenameOperationTest(.directory);
}

test "smb_file_rename" {
    try runRenameOperationTest(.file);
}

test "smb_file_get" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const first_chunk = "hello ";
    const second_chunk = "world";
    var responses: std.ArrayList(u8) = .empty;
    try appendTestNegotiateResponse(&responses, allocator, 0x1234);
    try appendTestSessionResponse(&responses, allocator, 0x1234);
    try appendTestTreeConnectResponse(&responses, allocator, 0x1234);
    try appendTestOpenAndXResponse(
        &responses,
        allocator,
        0x1234,
        0x0044,
        open_action_exist_opened,
    );
    try appendTestReadAndXResponse(
        &responses,
        allocator,
        0x1234,
        first_chunk,
    );
    try appendTestReadAndXResponse(
        &responses,
        allocator,
        0x1234,
        second_chunk,
    );
    try appendTestReadAndXResponse(
        &responses,
        allocator,
        0x1234,
        &.{},
    );
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_close,
    );
    try appendTestDisconnectAndLogoff(&responses, allocator, 0x1234);

    const events = [_]sock.FakeTcpEvent{
        .{ .data = responses.items },
    };
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    const config = Config{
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
    var client = Client.init(allocator, config, 0x1234);
    try client.begin(io, &fake);
    var file = try client.openFileForRead(io, &fake, "docs/report.txt");

    const chunks = [_][]const u8{ first_chunk, second_chunk };
    for (chunks) |expected| {
        const chunk = try client.readFile(io, &fake, allocator, &file);
        defer allocator.free(chunk);
        try std.testing.expectEqualSlices(u8, expected, chunk);
    }
    const eof = try client.readFile(io, &fake, allocator, &file);
    defer allocator.free(eof);
    try std.testing.expectEqual(@as(usize, 0), eof.len);
    try client.closeFile(io, &fake, file);
    try client.end(io, &fake);

    try std.testing.expectEqual(@as(u16, 0x0044), file.file_id);
    try std.testing.expectEqual(
        @as(u64, first_chunk.len + second_chunk.len),
        file.offset,
    );
    try std.testing.expectEqual(@as(usize, 10), fake.sent.items.len);

    const open_request = fake.sent.items[3];
    try std.testing.expectEqual(@as(usize, 102), open_request.len);
    try std.testing.expectEqual(command_open_andx, open_request[8]);
    try std.testing.expectEqual(@as(u8, 15), open_request[36]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0xff, 0, 0, 0 },
        open_request[37..41],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x26, 0 },
        open_request[45..47],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0xff, 0xff, 0xff, 0xff },
        open_request[49..53],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 1, 0 },
        open_request[53..55],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 33, 0 },
        open_request[67..69],
    );
    try std.testing.expectEqual(smb_buffer_format_unicode, open_request[69]);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            'd', 0, 'o', 0, 'c', 0, 's', 0, '\\', 0, 'r', 0,
            'e', 0, 'p', 0, 'o', 0, 'r', 0, 't',  0, '.', 0,
            't', 0, 'x', 0, 't', 0, 0,   0,
        },
        open_request[70..102],
    );

    const first_read = fake.sent.items[4];
    try std.testing.expectEqual(command_read_andx, first_read[8]);
    try std.testing.expectEqual(@as(u8, 10), first_read[36]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x44, 0 },
        first_read[41..43],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 0 },
        first_read[43..47],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 4, 0, 4 },
        first_read[47..51],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 4 },
        first_read[55..57],
    );

    const second_read = fake.sent.items[5];
    try std.testing.expectEqual(@as(u8, 10), second_read[36]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 6, 0, 0, 0 },
        second_read[43..47],
    );
    const eof_read = fake.sent.items[6];
    try std.testing.expectEqual(@as(u8, 10), eof_read[36]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 11, 0, 0, 0 },
        eof_read[43..47],
    );

    const close_request = fake.sent.items[7];
    try std.testing.expectEqual(@as(usize, 45), close_request.len);
    try std.testing.expectEqual(command_close, close_request[8]);
    try std.testing.expectEqual(@as(u8, 3), close_request[36]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x44, 0, 0xff, 0xff, 0xff, 0xff },
        close_request[37..43],
    );
}

test "smb_file_put" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const first_chunk = "hello ";
    const second_chunk = "world";
    const creation_time: u32 = 0x65d1_2345;
    var responses: std.ArrayList(u8) = .empty;
    try appendTestNegotiateResponse(&responses, allocator, 0x1234);
    try appendTestSessionResponse(&responses, allocator, 0x1234);
    try appendTestTreeConnectResponse(&responses, allocator, 0x1234);
    try appendTestOpenAndXResponse(
        &responses,
        allocator,
        0x1234,
        0x0056,
        open_action_no_exist_created,
    );
    try appendTestWriteAndXResponse(
        &responses,
        allocator,
        0x1234,
        @intCast(first_chunk.len),
    );
    try appendTestWriteAndXResponse(
        &responses,
        allocator,
        0x1234,
        @intCast(second_chunk.len),
    );
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_close,
    );
    try appendTestDisconnectAndLogoff(&responses, allocator, 0x1234);

    const events = [_]sock.FakeTcpEvent{
        .{ .data = responses.items },
    };
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    const config = Config{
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
    var client = Client.init(allocator, config, 0x1234);
    try client.begin(io, &fake);
    var file = try client.openFileForWrite(
        io,
        &fake,
        "upload/report.txt",
        creation_time,
    );
    try client.writeFile(io, &fake, &file, first_chunk);
    try client.writeFile(io, &fake, &file, second_chunk);
    try client.closeFile(io, &fake, file);
    try client.end(io, &fake);

    try std.testing.expectEqual(@as(u16, 0x0056), file.file_id);
    try std.testing.expectEqual(
        @as(u64, first_chunk.len + second_chunk.len),
        file.offset,
    );
    try std.testing.expectEqual(@as(usize, 9), fake.sent.items.len);

    const open_request = fake.sent.items[3];
    try std.testing.expectEqual(@as(usize, 106), open_request.len);
    try std.testing.expectEqual(command_open_andx, open_request[8]);
    try std.testing.expectEqual(@as(u8, 15), open_request[36]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0xff, 0, 0, 0 },
        open_request[37..41],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 1, 0 },
        open_request[43..45],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0 },
        open_request[45..47],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x45, 0x23, 0xd1, 0x65 },
        open_request[49..53],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x12, 0 },
        open_request[53..55],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 37, 0 },
        open_request[67..69],
    );
    try std.testing.expectEqual(smb_buffer_format_unicode, open_request[69]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 'u', 0, 'p', 0, 'l', 0, 'o', 0, 'a', 0, 'd', 0 },
        open_request[70..82],
    );

    const first_write = fake.sent.items[4];
    try std.testing.expectEqual(@as(usize, 70), first_write.len);
    try std.testing.expectEqual(command_write_andx, first_write[8]);
    try std.testing.expectEqual(@as(u8, 12), first_write[36]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0xff, 0, 0, 0 },
        first_write[37..41],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x56, 0 },
        first_write[41..43],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 0 },
        first_write[43..47],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 6, 0 },
        first_write[53..55],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 6, 0 },
        first_write[57..59],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 60, 0 },
        first_write[59..61],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 7, 0, 0 },
        first_write[61..64],
    );
    try std.testing.expectEqualStrings("hello ", first_write[64..70]);

    const second_write = fake.sent.items[5];
    try std.testing.expectEqual(@as(usize, 69), second_write.len);
    try std.testing.expectEqual(@as(u8, 12), second_write[36]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 6, 0, 0, 0 },
        second_write[43..47],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 5, 0 },
        second_write[53..55],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 5, 0 },
        second_write[57..59],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 6, 0, 0 },
        second_write[61..64],
    );
    try std.testing.expectEqualStrings("world", second_write[64..69]);

    const close_request = fake.sent.items[6];
    try std.testing.expectEqual(@as(usize, 45), close_request.len);
    try std.testing.expectEqual(command_close, close_request[8]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x56, 0, 0xff, 0xff, 0xff, 0xff },
        close_request[37..43],
    );
}

test "smb_dirrec_get_fake_tree" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const root_entries = [_]TestFindEntry{
        .{ .name = "a.txt", .file_size = 5 },
        .{ .name = "sub", .attributes = fileattr32_directory },
    };
    const sub_entries = [_]TestFindEntry{
        .{ .name = "b.txt", .file_size = 4 },
        .{ .name = "empty", .attributes = fileattr32_directory },
    };
    const empty_entries: [0]TestFindEntry = .{};

    var responses: std.ArrayList(u8) = .empty;
    try appendTestNegotiateResponse(&responses, allocator, 0x1234);
    try appendTestSessionResponse(&responses, allocator, 0x1234);
    try appendTestTreeConnectResponse(&responses, allocator, 0x1234);
    try appendTestFindFirst2Page(
        &responses,
        allocator,
        0x1234,
        &root_entries,
        true,
    );
    try appendTestOpenAndXResponse(
        &responses,
        allocator,
        0x1234,
        0x0047,
        open_action_exist_opened,
    );
    try appendTestReadAndXResponse(&responses, allocator, 0x1234, "alpha");
    try appendTestReadAndXResponse(&responses, allocator, 0x1234, &.{});
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_close,
    );
    try appendTestFindFirst2Page(
        &responses,
        allocator,
        0x1234,
        &sub_entries,
        true,
    );
    try appendTestOpenAndXResponse(
        &responses,
        allocator,
        0x1234,
        0x0048,
        open_action_exist_opened,
    );
    try appendTestReadAndXResponse(&responses, allocator, 0x1234, "beta");
    try appendTestReadAndXResponse(&responses, allocator, 0x1234, &.{});
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_close,
    );
    try appendTestFindFirst2Page(
        &responses,
        allocator,
        0x1234,
        &empty_entries,
        true,
    );
    try appendTestDisconnectAndLogoff(&responses, allocator, 0x1234);

    const events = [_]sock.FakeTcpEvent{
        .{ .data = responses.items },
    };
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    const config = Config{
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
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_root = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "out", "tree" },
    );

    var client = Client.init(allocator, config, 0x1234);
    try client.begin(io, &fake);
    try client.getDirectoryRecursive(
        io,
        &fake,
        std.testing.allocator,
        "pub",
        local_root,
    );
    try client.end(io, &fake);

    const a_path = try std.fs.path.join(allocator, &.{ local_root, "a.txt" });
    const a_data = try std.Io.Dir.cwd().readFileAlloc(
        io,
        a_path,
        allocator,
        .limited(1024),
    );
    try std.testing.expectEqualStrings("alpha", a_data);
    const b_path = try std.fs.path.join(
        allocator,
        &.{ local_root, "sub", "b.txt" },
    );
    const b_data = try std.Io.Dir.cwd().readFileAlloc(
        io,
        b_path,
        allocator,
        .limited(1024),
    );
    try std.testing.expectEqualStrings("beta", b_data);
    const empty_path = try std.fs.path.join(
        allocator,
        &.{ local_root, "sub", "empty" },
    );
    var empty_dir = try std.Io.Dir.cwd().openDir(io, empty_path, .{});
    empty_dir.close(io);

    try std.testing.expectEqual(@as(usize, 16), fake.sent.items.len);
    try std.testing.expectEqual(command_transaction2, fake.sent.items[3][8]);
    try std.testing.expectEqual(command_open_andx, fake.sent.items[4][8]);
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            fake.sent.items[4],
            "a\x00.\x00t\x00x\x00t\x00",
        ) != null,
    );
    try std.testing.expectEqual(command_transaction2, fake.sent.items[8][8]);
    try std.testing.expectEqual(command_open_andx, fake.sent.items[9][8]);
    try std.testing.expect(
        std.mem.indexOf(
            u8,
            fake.sent.items[9],
            "b\x00.\x00t\x00x\x00t\x00",
        ) != null,
    );
    try std.testing.expectEqual(command_transaction2, fake.sent.items[13][8]);
}

test "smb_dirrec_child_name_rejects_traversal" {
    try std.testing.expect(isSafeChildName("file.txt"));
    try std.testing.expect(!isSafeChildName(""));
    try std.testing.expect(!isSafeChildName("."));
    try std.testing.expect(!isSafeChildName(".."));
    try std.testing.expect(!isSafeChildName("sub/file"));
    try std.testing.expect(!isSafeChildName("sub\\file"));
}

test "smb_dirrec_put_fake_tree" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_root = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "root" },
    );
    const local_level = try std.fs.path.join(
        allocator,
        &.{ local_root, "level1" },
    );
    try std.Io.Dir.cwd().createDirPath(io, local_level);
    const local_file = try std.fs.path.join(
        allocator,
        &.{ local_level, "only.txt" },
    );
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = local_file,
        .data = "alpha",
    });

    var responses: std.ArrayList(u8) = .empty;
    try appendTestNegotiateResponse(&responses, allocator, 0x1234);
    try appendTestSessionResponse(&responses, allocator, 0x1234);
    try appendTestTreeConnectResponse(&responses, allocator, 0x1234);
    try appendTestQueryInformationError(&responses, allocator, 0x1234);
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_create_directory,
    );
    try appendTestQueryInformationResponse(
        &responses,
        allocator,
        0x1234,
        fileattr16_directory,
    );
    try appendTestOpenAndXResponse(
        &responses,
        allocator,
        0x1234,
        0x0057,
        open_action_no_exist_created,
    );
    try appendTestWriteAndXResponse(&responses, allocator, 0x1234, 5);
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_close,
    );
    try appendTestDisconnectAndLogoff(&responses, allocator, 0x1234);

    const events = [_]sock.FakeTcpEvent{
        .{ .data = responses.items },
    };
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    const config = Config{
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

    var client = Client.init(allocator, config, 0x1234);
    try client.begin(io, &fake);
    try client.putDirectoryRecursive(
        io,
        &fake,
        std.testing.allocator,
        local_root,
        "remote/root",
    );
    try client.end(io, &fake);

    try std.testing.expectEqual(@as(usize, 11), fake.sent.items.len);
    try std.testing.expectEqual(
        command_query_information,
        fake.sent.items[3][8],
    );
    try std.testing.expectEqual(
        command_create_directory,
        fake.sent.items[4][8],
    );
    try std.testing.expectEqual(
        command_query_information,
        fake.sent.items[5][8],
    );
    try std.testing.expectEqual(
        command_open_andx,
        fake.sent.items[6][8],
    );
    try std.testing.expectEqual(
        command_write_andx,
        fake.sent.items[7][8],
    );
    try std.testing.expectEqual(command_close, fake.sent.items[8][8]);
    try std.testing.expect(
        std.mem.indexOf(u8, fake.sent.items[4], "r\x00e\x00m\x00") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, fake.sent.items[6], "o\x00n\x00l\x00y\x00") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, fake.sent.items[7], "alpha") != null,
    );
}

test "smb_dirrec_put_empty_directory" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const local_root = try std.fs.path.join(
        allocator,
        &.{ ".zig-cache", "tmp", &temp.sub_path, "root" },
    );
    const local_empty = try std.fs.path.join(
        allocator,
        &.{ local_root, "empty" },
    );
    try std.Io.Dir.cwd().createDirPath(io, local_empty);

    var responses: std.ArrayList(u8) = .empty;
    try appendTestNegotiateResponse(&responses, allocator, 0x1234);
    try appendTestSessionResponse(&responses, allocator, 0x1234);
    try appendTestTreeConnectResponse(&responses, allocator, 0x1234);
    try appendTestQueryInformationResponse(
        &responses,
        allocator,
        0x1234,
        fileattr16_directory,
    );
    try appendTestQueryInformationError(&responses, allocator, 0x1234);
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_create_directory,
    );
    try appendTestDisconnectAndLogoff(&responses, allocator, 0x1234);

    const events = [_]sock.FakeTcpEvent{
        .{ .data = responses.items },
    };
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    const config = Config{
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

    var client = Client.init(allocator, config, 0x1234);
    try client.begin(io, &fake);
    try client.putDirectoryRecursive(
        io,
        &fake,
        std.testing.allocator,
        local_root,
        "remote/root",
    );
    try client.end(io, &fake);

    try std.testing.expectEqual(@as(usize, 8), fake.sent.items.len);
    try std.testing.expectEqual(
        command_query_information,
        fake.sent.items[3][8],
    );
    try std.testing.expectEqual(
        command_query_information,
        fake.sent.items[4][8],
    );
    try std.testing.expectEqual(
        command_create_directory,
        fake.sent.items[5][8],
    );
    try std.testing.expect(
        std.mem.indexOf(u8, fake.sent.items[5], "e\x00m\x00p\x00t\x00y\x00") !=
            null,
    );
}

test "smb_dirrec_delete_fake_tree" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const root_entries = [_]TestFindEntry{
        .{ .name = "a.txt", .file_size = 5 },
        .{ .name = "sub", .attributes = fileattr32_directory },
    };
    const sub_entries = [_]TestFindEntry{
        .{ .name = "b.txt", .file_size = 4 },
        .{ .name = "empty", .attributes = fileattr32_directory },
    };
    const empty_entries: [0]TestFindEntry = .{};

    var responses: std.ArrayList(u8) = .empty;
    try appendTestNegotiateResponse(&responses, allocator, 0x1234);
    try appendTestSessionResponse(&responses, allocator, 0x1234);
    try appendTestTreeConnectResponse(&responses, allocator, 0x1234);
    try appendTestFindFirst2Page(
        &responses,
        allocator,
        0x1234,
        &root_entries,
        true,
    );
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_delete_file,
    );
    try appendTestFindFirst2Page(
        &responses,
        allocator,
        0x1234,
        &sub_entries,
        true,
    );
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_delete_file,
    );
    try appendTestFindFirst2Page(
        &responses,
        allocator,
        0x1234,
        &empty_entries,
        true,
    );
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_delete_directory,
    );
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_delete_directory,
    );
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_delete_directory,
    );
    try appendTestDisconnectAndLogoff(&responses, allocator, 0x1234);

    const events = [_]sock.FakeTcpEvent{
        .{ .data = responses.items },
    };
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    const config = Config{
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

    var client = Client.init(allocator, config, 0x1234);
    try client.begin(io, &fake);
    try client.deleteDirectoryRecursive(
        io,
        &fake,
        std.testing.allocator,
        "remote/tree",
    );
    try client.end(io, &fake);

    try std.testing.expectEqual(@as(usize, 13), fake.sent.items.len);
    try std.testing.expectEqual(
        command_transaction2,
        fake.sent.items[3][8],
    );
    try std.testing.expectEqual(
        command_delete_file,
        fake.sent.items[4][8],
    );
    try std.testing.expectEqual(
        command_transaction2,
        fake.sent.items[5][8],
    );
    try std.testing.expectEqual(
        command_delete_file,
        fake.sent.items[6][8],
    );
    try std.testing.expectEqual(
        command_transaction2,
        fake.sent.items[7][8],
    );
    const delete_commands = [_]u8{
        fake.sent.items[8][8],
        fake.sent.items[9][8],
        fake.sent.items[10][8],
    };
    for (delete_commands) |command| {
        try std.testing.expectEqual(command_delete_directory, command);
    }
    try std.testing.expect(
        std.mem.indexOf(u8, fake.sent.items[8], "e\x00m\x00p\x00t\x00y\x00") !=
            null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, fake.sent.items[9], "s\x00u\x00b\x00") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, fake.sent.items[10], "t\x00r\x00e\x00e\x00") !=
            null,
    );
}

test "smb_dirrec_delete_root_keeps_directory" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const root_entries = [_]TestFindEntry{
        .{ .name = "a.txt", .file_size = 5 },
    };
    var responses: std.ArrayList(u8) = .empty;
    try appendTestNegotiateResponse(&responses, allocator, 0x1234);
    try appendTestSessionResponse(&responses, allocator, 0x1234);
    try appendTestTreeConnectResponse(&responses, allocator, 0x1234);
    try appendTestFindFirst2Page(
        &responses,
        allocator,
        0x1234,
        &root_entries,
        true,
    );
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_delete_file,
    );
    try appendTestDisconnectAndLogoff(&responses, allocator, 0x1234);

    const events = [_]sock.FakeTcpEvent{
        .{ .data = responses.items },
    };
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    const config = Config{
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

    var client = Client.init(allocator, config, 0x1234);
    try client.begin(io, &fake);
    try client.deleteDirectoryRecursive(
        io,
        &fake,
        std.testing.allocator,
        "/",
    );
    try client.end(io, &fake);

    try std.testing.expectEqual(@as(usize, 7), fake.sent.items.len);
    try std.testing.expectEqual(
        command_transaction2,
        fake.sent.items[3][8],
    );
    try std.testing.expectEqual(
        command_delete_file,
        fake.sent.items[4][8],
    );
    for (fake.sent.items) |frame| {
        try std.testing.expect(frame[8] != command_delete_directory);
    }
}

test "smb_dir_ls_file_and_dir_lines" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const first_entries = [_]TestFindEntry{
        .{ .name = ".", .attributes = fileattr32_directory },
        .{ .name = "..", .attributes = fileattr32_directory },
        .{ .name = "docs", .attributes = fileattr32_directory },
        .{ .name = "readme.txt", .file_size = 123 },
    };
    const first_data = try buildTestFindData(allocator, &first_entries);
    var first_para: std.ArrayList(u8) = .empty;
    try appendU16Le(&first_para, allocator, 0x2345);
    try appendU16Le(&first_para, allocator, first_entries.len);
    try appendU16Le(&first_para, allocator, 0);
    try appendU16Le(&first_para, allocator, 0);
    try appendU16Le(
        &first_para,
        allocator,
        first_data.last_name_offset,
    );

    const second_entries = [_]TestFindEntry{
        .{ .name = "..", .attributes = fileattr32_directory },
    };
    const second_data = try buildTestFindData(allocator, &second_entries);
    var second_para: std.ArrayList(u8) = .empty;
    try appendU16Le(&second_para, allocator, second_entries.len);
    try appendU16Le(&second_para, allocator, 1);
    try appendU16Le(&second_para, allocator, 0);
    try appendU16Le(&second_para, allocator, 0);

    var responses: std.ArrayList(u8) = .empty;
    try appendTestNegotiateResponse(&responses, allocator, 0x1234);
    try appendTestSessionResponse(&responses, allocator, 0x1234);
    try appendTestTreeConnectResponse(&responses, allocator, 0x1234);
    const first_data_split = first_data.bytes.len / 2;
    try appendTestTransaction2Chunk(
        &responses,
        allocator,
        0x1234,
        first_para.items,
        first_data.bytes[0..first_data_split],
        @intCast(first_para.items.len),
        @intCast(first_data.bytes.len),
        0,
        0,
    );
    try appendTestTransaction2Chunk(
        &responses,
        allocator,
        0x1234,
        &.{},
        first_data.bytes[first_data_split..],
        @intCast(first_para.items.len),
        @intCast(first_data.bytes.len),
        0,
        @intCast(first_data_split),
    );
    try appendTestTransaction2Chunk(
        &responses,
        allocator,
        0x1234,
        second_para.items,
        second_data.bytes,
        @intCast(second_para.items.len),
        @intCast(second_data.bytes.len),
        0,
        0,
    );
    try appendTestDisconnectAndLogoff(&responses, allocator, 0x1234);

    const events = [_]sock.FakeTcpEvent{
        .{ .data = responses.items },
    };
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    const config = Config{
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
    var client = Client.init(allocator, config, 0x1234);
    try client.begin(io, &fake);
    const entries = try client.listDirectory(
        io,
        &fake,
        allocator,
        "docs",
    );
    try client.end(io, &fake);

    try std.testing.expectEqual(@as(usize, 2), entries.len);
    try std.testing.expectEqualStrings("docs", entries[0].name);
    try std.testing.expect(entries[0].isDirectory());
    try std.testing.expectEqual(@as(u64, 0), entries[0].file_size);
    try std.testing.expectEqualStrings("readme.txt", entries[1].name);
    try std.testing.expect(!entries[1].isDirectory());
    try std.testing.expectEqual(@as(u64, 123), entries[1].file_size);

    try std.testing.expectEqual(@as(usize, 7), fake.sent.items.len);
    const find_first = fake.sent.items[3];
    const find_next = fake.sent.items[4];
    try std.testing.expectEqual(command_transaction2, find_first[8]);
    try std.testing.expectEqual(command_transaction2, find_next[8]);
    try std.testing.expectEqual(@as(u8, 15), find_first[36]);
    try std.testing.expectEqual(@as(u8, 1), find_first[63]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 1, 0 },
        find_first[65..67],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 2, 0 },
        find_next[65..67],
    );
}

test "smb_file_delete" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var responses: std.ArrayList(u8) = .empty;
    try appendTestNegotiateResponse(&responses, allocator, 0x1234);
    try appendTestSessionResponse(&responses, allocator, 0x1234);
    try appendTestTreeConnectResponse(&responses, allocator, 0x1234);
    try appendTestNoPayloadResponse(
        &responses,
        allocator,
        0x1234,
        command_delete_file,
    );
    try appendTestDisconnectAndLogoff(&responses, allocator, 0x1234);

    const events = [_]sock.FakeTcpEvent{
        .{ .data = responses.items },
    };
    var fake = sock.FakeTcpClient.init(allocator, &events);
    defer fake.deinit();
    const config = Config{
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
    var client = Client.init(allocator, config, 0x1234);
    try client.begin(io, &fake);
    try client.deleteFile(io, &fake, "todo.txt");
    try client.end(io, &fake);

    try std.testing.expectEqual(@as(usize, 6), fake.sent.items.len);
    const request = fake.sent.items[3];
    try std.testing.expectEqual(@as(usize, 60), request.len);
    try std.testing.expectEqual(command_delete_file, request[8]);
    try std.testing.expectEqual(@as(u8, 1), request[36]);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x26, 0 },
        request[37..39],
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 19, 0 },
        request[39..41],
    );
    try std.testing.expectEqual(smb_buffer_format_unicode, request[41]);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            't', 0, 'o', 0, 'd', 0, 'o', 0, '.', 0,
            't', 0, 'x', 0, 't', 0, 0,   0,
        },
        request[42..60],
    );
}

fn parseFindPage(
    allocator: std.mem.Allocator,
    para: []const u8,
    data: []const u8,
    is_unicode: bool,
    is_first: bool,
    entries: *std.ArrayList(DirectoryEntry),
) Error!FindResult {
    var result: FindResult = .{};
    errdefer result.deinit(allocator);
    var count: usize = undefined;
    var last_name_offset: usize = undefined;
    if (is_first) {
        if (para.len != 10) return Error.Protocol;
        result.search_id = readU16Le(para, 0);
        count = readU16Le(para, 2);
        result.end_of_search = readU16Le(para, 4) != 0;
        last_name_offset = readU16Le(para, 8);
    } else {
        if (para.len != 8) return Error.Protocol;
        count = readU16Le(para, 0);
        result.end_of_search = readU16Le(para, 2) != 0;
        last_name_offset = readU16Le(para, 6);
    }

    if (count == 0) {
        if (data.len > find_entry_padding_max) return Error.Protocol;
        if (last_name_offset != 0) {
            if (is_unicode) return Error.Protocol;
            if (last_name_offset != find_next_entry_offset_size +
                find_name_field_offset)
            {
                return Error.Protocol;
            }
        }
        result.end_of_search = true;
        return result;
    }

    var offset: usize = 0;
    var last_entry_offset: usize = 0;
    for (0..count) |index| {
        if (offset > data.len or
            data.len - offset < find_next_entry_offset_size)
        {
            return Error.Protocol;
        }
        const remaining = data.len - offset;
        const next_offset = readU32Le(data, offset);
        const is_last = index + 1 == count;
        const entry_len: usize = if (is_last)
            remaining
        else if (next_offset < find_next_entry_offset_size or
            next_offset > remaining)
            return Error.Protocol
        else
            next_offset;

        const entry_info = data[offset + find_next_entry_offset_size .. offset + entry_len];
        if (entry_info.len < find_name_field_offset) {
            return Error.Protocol;
        }
        if (entry_info[find_entry_short_name_length_offset] >
            find_short_name_storage_len)
        {
            return Error.Protocol;
        }
        const long_name_len: usize = readU32Le(
            entry_info,
            find_entry_name_length_offset,
        );
        if (long_name_len > entry_info.len - find_name_field_offset) {
            return Error.Protocol;
        }
        const padding_len =
            entry_info.len - find_name_field_offset - long_name_len;
        if (padding_len > find_entry_padding_max) return Error.Protocol;

        const name_bytes = entry_info[find_name_field_offset..][0..long_name_len];
        const name = try decodeFindName(allocator, name_bytes, is_unicode);
        const is_dot = std.mem.eql(u8, name, ".") or
            std.mem.eql(u8, name, "..");
        if (is_last) {
            result.last_name = allocator.dupe(u8, name) catch {
                allocator.free(name);
                return Error.OutOfMemory;
            };
        }
        if (is_dot) {
            allocator.free(name);
        } else {
            entries.append(allocator, .{
                .name = name,
                .attributes = readU32Le(
                    entry_info,
                    find_entry_attributes_offset,
                ),
                .file_size = readU64Le(
                    entry_info,
                    find_entry_file_size_offset,
                ),
            }) catch {
                allocator.free(name);
                return Error.OutOfMemory;
            };
        }

        last_entry_offset = offset;
        offset = if (is_last) data.len else offset + entry_len;
    }

    if (offset != data.len) return Error.Protocol;
    if (is_unicode) {
        if (last_name_offset != last_entry_offset) return Error.Protocol;
    } else if (last_name_offset != last_entry_offset and
        last_name_offset != last_entry_offset +
            find_next_entry_offset_size + find_name_field_offset)
    {
        return Error.Protocol;
    }
    return result;
}

fn decodeFindName(
    allocator: std.mem.Allocator,
    raw: []const u8,
    is_unicode: bool,
) Error![]u8 {
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    if (is_unicode) {
        if ((raw.len % 2) != 0) return Error.Protocol;
        var index: usize = 0;
        while (index < raw.len) : (index += 2) {
            if (raw[index + 1] != 0) return Error.Protocol;
            const byte = raw[index];
            if (byte == 0) break;
            output.append(
                allocator,
                if (byte == '\\') '/' else byte,
            ) catch return Error.OutOfMemory;
        }
    } else {
        for (raw) |byte| {
            if (byte == 0) break;
            output.append(
                allocator,
                if (byte == '\\') '/' else byte,
            ) catch return Error.OutOfMemory;
        }
    }
    return output.toOwnedSlice(allocator) catch return Error.OutOfMemory;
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

fn isSmbShareRoot(path: []const u8) bool {
    return path.len == 1 and (path[0] == '/' or path[0] == '\\');
}

fn unixSeconds(io: std.Io) u32 {
    const nanoseconds = std.Io.Timestamp.now(io, .real).nanoseconds;
    const seconds = @divTrunc(nanoseconds, std.time.ns_per_s);
    if (seconds <= 0) return 0;
    if (seconds > std.math.maxInt(u32)) return std.math.maxInt(u32);
    return @intCast(seconds);
}

fn absoluteSlice(
    data: []const u8,
    base_abs: usize,
    offset_abs: u16,
    size: u16,
) Error![]const u8 {
    if (size == 0) return &.{};
    const offset: usize = offset_abs;
    if (offset < base_abs) return Error.Protocol;
    const relative = offset - base_abs;
    const end = relative + @as(usize, size);
    if (end > data.len) return Error.Protocol;
    return data[relative..end];
}

fn parseNetShareEnum(
    allocator: std.mem.Allocator,
    para: []const u8,
    data: []const u8,
) Error![]Share {
    if (para.len < 8) return Error.Protocol;
    const status = readU16Le(para, 0);
    if (status != 0) return Error.Protocol;
    const convert = readU16Le(para, 2);
    const count = readU16Le(para, 4);
    var shares: std.ArrayList(Share) = .empty;
    errdefer {
        for (shares.items) |share| {
            allocator.free(share.name);
            allocator.free(share.comment);
        }
        shares.deinit(allocator);
    }

    var offset: usize = 0;
    for (0..count) |_| {
        if (offset + 20 > data.len) return Error.Protocol;
        const name_field = data[offset..][0..14];
        const nul_index = std.mem.indexOfScalar(u8, name_field, 0) orelse
            return Error.Protocol;
        const share_type = readU16Le(data, offset + 14);
        const comment_offset_field = readU16Le(data, offset + 16);
        if (comment_offset_field < convert) return Error.Protocol;
        const comment_start: usize = comment_offset_field - convert;
        if (comment_start >= data.len) return Error.Protocol;
        const comment_tail = data[comment_start..];
        const comment_end = std.mem.indexOfScalar(u8, comment_tail, 0) orelse
            return Error.Protocol;

        const name = allocator.dupe(u8, name_field[0..nul_index]) catch
            return Error.OutOfMemory;
        errdefer allocator.free(name);
        const comment = allocator.dupe(
            u8,
            comment_tail[0..comment_end],
        ) catch return Error.OutOfMemory;
        errdefer allocator.free(comment);
        shares.append(allocator, .{
            .name = name,
            .comment = comment,
            .share_type = share_type,
        }) catch return Error.OutOfMemory;
        offset += 20;
    }
    return shares.toOwnedSlice(allocator) catch return Error.OutOfMemory;
}

fn readU16Le(data: []const u8, offset: usize) u16 {
    return std.mem.readInt(u16, data[offset..][0..2], .little);
}

fn readU64Le(data: []const u8, offset: usize) u64 {
    return std.mem.readInt(u64, data[offset..][0..8], .little);
}

fn appendU16Le(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: u16,
) Error!void {
    var buffer: [2]u8 = undefined;
    std.mem.writeInt(u16, &buffer, value, .little);
    list.appendSlice(allocator, &buffer) catch return Error.OutOfMemory;
}

fn appendU32Le(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: u32,
) Error!void {
    var buffer: [4]u8 = undefined;
    std.mem.writeInt(u32, &buffer, value, .little);
    list.appendSlice(allocator, &buffer) catch return Error.OutOfMemory;
}

fn appendU32Be(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: u32,
) Error!void {
    var buffer: [4]u8 = undefined;
    std.mem.writeInt(u32, &buffer, value, .big);
    list.appendSlice(allocator, &buffer) catch return Error.OutOfMemory;
}

fn appendU64Le(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: u64,
) Error!void {
    var buffer: [8]u8 = undefined;
    std.mem.writeInt(u64, &buffer, value, .little);
    list.appendSlice(allocator, &buffer) catch return Error.OutOfMemory;
}

fn appendU64Be(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: u64,
) Error!void {
    var buffer: [8]u8 = undefined;
    std.mem.writeInt(u64, &buffer, value, .big);
    list.appendSlice(allocator, &buffer) catch return Error.OutOfMemory;
}
