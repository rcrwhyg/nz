//! TELNET 客户端协议子集（RFC 854 / RFC 855）。
//!
//! 覆盖 IAC 数据转义、CR NUL/CR LF 规范化，以及 netwox 工具 99/100
//! 使用的 ECHO/SGA 字符模式、行模式和回退策略。子协商不解析，按原版
//! 固定命令集合处理。

const std = @import("std");
const err = @import("../err.zig");

/// Interpret As Command。
pub const iac: u8 = 255;
/// SUSP 命令。
pub const cmd_susp: u8 = 237;
/// NOP 命令。
pub const cmd_nop: u8 = 241;
/// SE 命令。
pub const cmd_se: u8 = 240;
/// SB 命令。
pub const cmd_sb: u8 = 250;
/// IP（interrupt process）命令。
pub const cmd_ip: u8 = 244;
/// WILL 命令。
pub const cmd_will: u8 = 251;
/// WONT 命令。
pub const cmd_wont: u8 = 252;
/// DO 命令。
pub const cmd_do: u8 = 253;
/// DONT 命令。
pub const cmd_dont: u8 = 254;

/// ECHO 选项。
pub const opt_echo: u8 = 1;
/// Suppress Go Ahead 选项。
pub const opt_sga: u8 = 3;
/// 原版协商坚持次数上限。
pub const insist_limit: u32 = 4;

/// 协商得到的传输模式。
pub const Mode = enum {
    /// 尚未协商。
    none,
    /// 客户端按行发送、本地负责行编辑/回显。
    line,
    /// 客户端逐字符发送、服务器负责回显。
    character,
};

/// 服务端从客户端输入中提取的控制事件。
pub const ServerState = struct {
    /// 客户端请求中断（`IAC IP` 或数据字节 `0x03`）。
    ctrl_c: bool = false,
    /// 客户端请求文件结束（数据字节 `0x04`）。
    ctrl_d: bool = false,
    /// 客户端请求挂起（`IAC SUSP` 或数据字节 `0x1A`）。
    ctrl_z: bool = false,
};

/// TELNET 协商状态。
pub const State = struct {
    /// 当前端是否为客户端。
    is_client: bool = true,
    /// 已协商模式。
    mode: Mode = .none,
    /// 期望模式。
    wanted_mode: Mode = .character,
    /// 已重复发送请求的次数。
    insist_count: u32 = 0,
    /// 服务端控制事件；客户端模式下保持关闭。
    server: ServerState = .{},
};

/// 有状态的服务端字节解码器。
pub const Decoder = struct {
    allocator: std.mem.Allocator,
    state: State,
    pending_iac: std.ArrayList(u8) = .empty,
    /// 已去掉 IAC 命令并完成换行规范化的普通数据。
    ready: std.ArrayList(u8) = .empty,

    /// 构造客户端解码器。
    pub fn initClient(allocator: std.mem.Allocator) Decoder {
        return .{
            .allocator = allocator,
            .state = .{ .is_client = true },
        };
    }

    /// 构造服务端解码器。
    pub fn initServer(allocator: std.mem.Allocator) Decoder {
        return .{
            .allocator = allocator,
            .state = .{ .is_client = false },
        };
    }

    /// 释放内部缓冲。
    pub fn deinit(self: *Decoder) void {
        self.pending_iac.deinit(self.allocator);
        self.ready.deinit(self.allocator);
        self.pending_iac = .empty;
        self.ready = .empty;
    }

    /// 写入初始协商命令。
    pub fn beginNegotiation(
        self: *Decoder,
        wanted: Mode,
        out: *std.ArrayList(u8),
    ) err.Error!void {
        if (wanted != .line and wanted != .character) {
            return err.Error.InvalidParameter;
        }
        self.state.wanted_mode = wanted;
        if (wanted == .line) {
            try appendOption(out, self.allocator, self.cliDont(), opt_echo);
            try appendOption(out, self.allocator, self.cliDont(), opt_sga);
            self.state.mode = .line;
            return;
        }
        try appendOption(out, self.allocator, self.cliDo(), opt_echo);
        try appendOption(out, self.allocator, self.cliDo(), opt_sga);
    }

    /// 处理一段网络字节：剥离 IAC 命令并生成必要应答。
    pub fn process(
        self: *Decoder,
        input: []const u8,
        replies: *std.ArrayList(u8),
    ) err.Error!void {
        var raw: std.ArrayList(u8) = .empty;
        defer raw.deinit(self.allocator);
        raw.appendSlice(
            self.allocator,
            self.pending_iac.items,
        ) catch return err.Error.OutOfMemory;
        raw.appendSlice(self.allocator, input) catch
            return err.Error.OutOfMemory;
        self.pending_iac.clearRetainingCapacity();

        var cursor: usize = 0;
        while (cursor < raw.items.len) {
            const byte = raw.items[cursor];
            if (byte != iac) {
                self.ready.append(self.allocator, byte) catch
                    return err.Error.OutOfMemory;
                self.noteServerDataByte(byte);
                cursor += 1;
                continue;
            }
            if (cursor + 1 >= raw.items.len) break;
            const command = raw.items[cursor + 1];
            if (command == iac) {
                self.ready.append(self.allocator, iac) catch
                    return err.Error.OutOfMemory;
                cursor += 2;
                continue;
            }
            if (command == cmd_will or command == cmd_wont or
                command == cmd_do or command == cmd_dont)
            {
                if (cursor + 2 >= raw.items.len) break;
                try self.handleOption(
                    command,
                    raw.items[cursor + 2],
                    replies,
                );
                cursor += 3;
                continue;
            }
            if (!self.state.is_client) {
                if (command == cmd_ip) {
                    self.state.server.ctrl_c = true;
                } else if (command == cmd_susp) {
                    self.state.server.ctrl_z = true;
                }
            }
            // NOP、IP、SUSP、SB/SE 等固定或未解析命令均按 2 字节跳过。
            cursor += 2;
        }
        if (cursor < raw.items.len) {
            self.pending_iac.appendSlice(
                self.allocator,
                raw.items[cursor..],
            ) catch return err.Error.OutOfMemory;
        }
        normalizeCrNul(self.ready.items);
    }

    fn noteServerDataByte(self: *Decoder, byte: u8) void {
        if (self.state.is_client) return;
        switch (byte) {
            0x03 => self.state.server.ctrl_c = true,
            0x04 => self.state.server.ctrl_d = true,
            0x1A => self.state.server.ctrl_z = true,
            else => {},
        }
    }

    /// 清空已消费的普通数据。
    pub fn clearReady(self: *Decoder) void {
        self.ready.clearRetainingCapacity();
    }

    fn handleOption(
        self: *Decoder,
        command: u8,
        option: u8,
        replies: *std.ArrayList(u8),
    ) err.Error!void {
        const cli_will = self.cliWill();
        const cli_wont = self.cliWont();
        const cli_do = self.cliDo();
        const cli_dont = self.cliDont();

        if (option == opt_echo or option == opt_sga) {
            if (self.state.wanted_mode == .character) {
                if (command == cli_will) {
                    if (option == opt_echo) {
                        self.state.mode = .character;
                    }
                    return;
                }
                if (command == cli_wont) {
                    self.state.insist_count += 1;
                    if (self.state.insist_count <= insist_limit) {
                        return appendOption(
                            replies,
                            self.allocator,
                            cli_do,
                            option,
                        );
                    }
                    return;
                }
            } else if (self.state.wanted_mode == .line) {
                if (command == cli_wont) return;
                if (command == cli_will) {
                    self.state.insist_count += 1;
                    if (self.state.insist_count <= insist_limit) {
                        return appendOption(
                            replies,
                            self.allocator,
                            cli_dont,
                            option,
                        );
                    }
                    return;
                }
            }
        }

        if (command == cmd_do or command == cmd_dont) {
            return appendOption(
                replies,
                self.allocator,
                cmd_wont,
                option,
            );
        }
        if (command == cmd_will or command == cmd_wont) {
            return appendOption(
                replies,
                self.allocator,
                cmd_dont,
                option,
            );
        }
        return err.Error.InvalidParameter;
    }

    fn cliDo(self: *Decoder) u8 {
        return if (self.state.is_client) cmd_do else cmd_will;
    }

    fn cliDont(self: *Decoder) u8 {
        return if (self.state.is_client) cmd_dont else cmd_wont;
    }

    fn cliWill(self: *Decoder) u8 {
        return if (self.state.is_client) cmd_will else cmd_do;
    }

    fn cliWont(self: *Decoder) u8 {
        return if (self.state.is_client) cmd_wont else cmd_dont;
    }
};

/// 编码用户数据：重复 IAC，并在裸 LF 前插入 CR。
pub fn encodeUserData(
    allocator: std.mem.Allocator,
    input: []const u8,
) err.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var r_seen = false;
    for (input) |byte| {
        if (byte == iac) {
            out.append(allocator, iac) catch return err.Error.OutOfMemory;
            r_seen = false;
        } else if (byte == '\r') {
            r_seen = true;
        } else if (byte == '\n') {
            if (!r_seen) {
                out.append(allocator, '\r') catch
                    return err.Error.OutOfMemory;
            } else {
                r_seen = false;
            }
        } else {
            r_seen = false;
        }
        out.append(allocator, byte) catch return err.Error.OutOfMemory;
    }
    return out.toOwnedSlice(allocator) catch err.Error.OutOfMemory;
}

fn appendOption(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    command: u8,
    option: u8,
) err.Error!void {
    out.appendSlice(allocator, &.{ iac, command, option }) catch
        return err.Error.OutOfMemory;
}

fn normalizeCrNul(bytes: []u8) void {
    var index: usize = 0;
    while (index + 1 < bytes.len) : (index += 1) {
        if (bytes[index] == '\r' and bytes[index + 1] == 0) {
            bytes[index + 1] = '\n';
        }
    }
}

test "telnet_encode_escapes_iac_and_normalizes_eol" {
    const input = [_]u8{ 'a', 0xFF, '\n', 'b', '\r', '\n' };
    const encoded = try encodeUserData(std.testing.allocator, &input);
    defer std.testing.allocator.free(encoded);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 'a', 0xFF, 0xFF, '\r', '\n', 'b', '\r', '\n' },
        encoded,
    );
}

test "telnet_decode_handles_negotiation_and_data" {
    const allocator = std.testing.allocator;
    var decoder = Decoder.initClient(allocator);
    defer decoder.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try decoder.beginNegotiation(.character, &out);
    out.clearRetainingCapacity();

    const incoming = [_]u8{
        0xFF, cmd_will, opt_echo,
        'h',  'i',      0xFF,
        0xFF, '\r',     0,
    };
    try decoder.process(&incoming, &out);
    try std.testing.expectEqual(Mode.character, decoder.state.mode);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 'h', 'i', 0xFF, '\r', '\n' },
        decoder.ready.items,
    );
}

test "telnet_line_mode_negotiation" {
    const allocator = std.testing.allocator;
    var decoder = Decoder.initClient(allocator);
    defer decoder.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try decoder.beginNegotiation(.line, &out);
    try std.testing.expectEqual(Mode.line, decoder.state.mode);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0xFF, cmd_dont, opt_echo,
            0xFF, cmd_dont, opt_sga,
        },
        out.items,
    );
}

test "telnet_server_control_signals" {
    const allocator = std.testing.allocator;
    const incoming = [_]u8{
        0xFF, cmd_ip,
        0xFF, cmd_susp,
        'x',  0x03,
        0x04, 0x1A,
        0xFF, 0xFF,
    };
    var server = Decoder.initServer(allocator);
    defer server.deinit();
    var replies: std.ArrayList(u8) = .empty;
    defer replies.deinit(allocator);
    try server.process(&incoming, &replies);
    try std.testing.expect(server.state.server.ctrl_c);
    try std.testing.expect(server.state.server.ctrl_d);
    try std.testing.expect(server.state.server.ctrl_z);
    try std.testing.expectEqual(@as(usize, 0), replies.items.len);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 'x', 0x03, 0x04, 0x1A, 0xFF },
        server.ready.items,
    );

    var client = Decoder.initClient(allocator);
    defer client.deinit();
    try client.process(&incoming, &replies);
    try std.testing.expect(!client.state.server.ctrl_c);
    try std.testing.expect(!client.state.server.ctrl_d);
    try std.testing.expect(!client.state.server.ctrl_z);
}

test "telnet_server_negotiation_and_unsupported_options" {
    const allocator = std.testing.allocator;
    var decoder = Decoder.initServer(allocator);
    defer decoder.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try decoder.beginNegotiation(.character, &out);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0xFF, cmd_will, opt_echo,
            0xFF, cmd_will, opt_sga,
        },
        out.items,
    );

    out.clearRetainingCapacity();
    const accept = [_]u8{
        0xFF, cmd_do, opt_echo,
        0xFF, cmd_do, opt_sga,
    };
    try decoder.process(&accept, &out);
    try std.testing.expectEqual(Mode.character, decoder.state.mode);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);

    const unsupported = [_]u8{
        0xFF, cmd_do,   5,
        0xFF, cmd_will, 24,
    };
    try decoder.process(&unsupported, &out);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0xFF, cmd_wont, 5,
            0xFF, cmd_dont, 24,
        },
        out.items,
    );

    out.clearRetainingCapacity();
    try decoder.beginNegotiation(.line, &out);
    try std.testing.expectEqual(Mode.line, decoder.state.mode);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0xFF, cmd_wont, opt_echo,
            0xFF, cmd_wont, opt_sga,
        },
        out.items,
    );
}

test "telnet_negotiation_resumes_across_fragments" {
    const allocator = std.testing.allocator;
    var decoder = Decoder.initClient(allocator);
    defer decoder.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try decoder.beginNegotiation(.character, &out);
    out.clearRetainingCapacity();

    try decoder.process(&.{0xFF}, &out);
    try std.testing.expectEqual(@as(usize, 1), decoder.pending_iac.items.len);
    try decoder.process(&.{cmd_will}, &out);
    try std.testing.expectEqual(@as(usize, 2), decoder.pending_iac.items.len);
    try decoder.process(&.{ opt_echo, 'o', '\r' }, &out);
    try std.testing.expectEqual(Mode.character, decoder.state.mode);
    try std.testing.expectEqual(@as(usize, 0), decoder.pending_iac.items.len);
    try decoder.process(&.{0}, &out);
    try std.testing.expectEqualSlices(u8, "o\r\n", decoder.ready.items);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
}

test "telnet_character_fallback_after_insist_limit" {
    const allocator = std.testing.allocator;
    var decoder = Decoder.initClient(allocator);
    defer decoder.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try decoder.beginNegotiation(.character, &out);

    const refused = [_]u8{ 0xFF, cmd_wont, opt_echo };
    var attempt: u32 = 0;
    while (attempt < insist_limit) : (attempt += 1) {
        out.clearRetainingCapacity();
        try decoder.process(&refused, &out);
        try std.testing.expectEqualSlices(
            u8,
            &.{ 0xFF, cmd_do, opt_echo },
            out.items,
        );
    }
    out.clearRetainingCapacity();
    try decoder.process(&refused, &out);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    try std.testing.expectEqual(Mode.none, decoder.state.mode);
    try std.testing.expect(decoder.state.insist_count > insist_limit);

    try decoder.beginNegotiation(.line, &out);
    try std.testing.expectEqual(Mode.line, decoder.state.mode);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0xFF, cmd_dont, opt_echo,
            0xFF, cmd_dont, opt_sga,
        },
        out.items,
    );
}
