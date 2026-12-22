//! DNS 工具回放测试用的动态 ID UDP/TCP 通道。

const std = @import("std");
const nz_net = @import("nz_net");
const Dns = nz_net.pkt.dns;

/// 动态 UDP 客户端：收到 question 后把模板应答 ID 改为请求 ID。
pub const DynamicUdp = struct {
    allocator: std.mem.Allocator,
    response_template: []const u8,
    sent: std.ArrayList([]u8) = .empty,
    pending: ?[]u8 = null,

    /// 释放发送记录与待读应答。
    pub fn deinit(self: *DynamicUdp) void {
        for (self.sent.items) |payload| self.allocator.free(payload);
        self.sent.deinit(self.allocator);
        if (self.pending) |payload| self.allocator.free(payload);
    }

    /// 记录 question 并准备匹配 ID 的应答。
    pub fn send(self: *DynamicUdp, payload: []const u8) nz_net.err.Error!void {
        const recorded = self.allocator.dupe(u8, payload) catch
            return error.OutOfMemory;
        self.sent.append(self.allocator, recorded) catch {
            self.allocator.free(recorded);
            return error.OutOfMemory;
        };
        if (payload.len < Dns.header_wire_len) return error.InvalidParameter;
        if (self.pending) |old| self.allocator.free(old);
        const response = self.allocator.dupe(
            u8,
            self.response_template,
        ) catch return error.OutOfMemory;
        self.pending = response;
        const id = std.mem.readInt(u16, payload[0..2], .big);
        std.mem.writeInt(u16, response[0..2], id, .big);
    }

    /// 返回一次已准备的数据报，随后耗尽。
    pub fn receive(
        self: *DynamicUdp,
        buffer: []u8,
        timeout_ms: u32,
    ) nz_net.err.Error!?Datagram {
        _ = timeout_ms;
        const payload = self.pending orelse return null;
        self.pending = null;
        defer self.allocator.free(payload);
        const length = @min(buffer.len, payload.len);
        @memcpy(buffer[0..length], payload[0..length]);
        return .{
            .data = buffer[0..length],
            .truncated = payload.len > buffer.len,
        };
    }
};

/// 动态 UDP 数据报。
pub const Datagram = struct {
    data: []const u8,
    truncated: bool,
};

/// 动态 TCP 客户端：解析请求帧 ID 并返回带长度前缀的模板应答。
pub const DynamicTcp = struct {
    allocator: std.mem.Allocator,
    response_template: []const u8,
    sent: std.ArrayList([]u8) = .empty,
    pending: std.ArrayList(u8) = .empty,
    cursor: usize = 0,

    /// 释放发送记录与待读帧。
    pub fn deinit(self: *DynamicTcp) void {
        for (self.sent.items) |payload| self.allocator.free(payload);
        self.sent.deinit(self.allocator);
        self.pending.deinit(self.allocator);
    }

    /// 记录带长度前缀的 question 并准备匹配 ID 的应答帧。
    pub fn write(self: *DynamicTcp, payload: []const u8) nz_net.err.Error!void {
        const recorded = self.allocator.dupe(u8, payload) catch
            return error.OutOfMemory;
        self.sent.append(self.allocator, recorded) catch {
            self.allocator.free(recorded);
            return error.OutOfMemory;
        };
        if (payload.len < 2 + Dns.header_wire_len) return error.InvalidParameter;
        const id = std.mem.readInt(u16, payload[2..4], .big);
        const response = self.allocator.dupe(
            u8,
            self.response_template,
        ) catch return error.OutOfMemory;
        defer self.allocator.free(response);
        std.mem.writeInt(u16, response[0..2], id, .big);
        self.pending.clearRetainingCapacity();
        var prefix: [2]u8 = undefined;
        std.mem.writeInt(u16, &prefix, @intCast(response.len), .big);
        self.pending.appendSlice(self.allocator, &prefix) catch
            return error.OutOfMemory;
        self.pending.appendSlice(self.allocator, response) catch
            return error.OutOfMemory;
        self.cursor = 0;
    }

    /// 顺序交出应答帧字节。
    pub fn read(
        self: *DynamicTcp,
        buffer: []u8,
        timeout_ms: ?u32,
    ) nz_net.err.Error!TcpResult {
        _ = timeout_ms;
        if (self.cursor >= self.pending.items.len) return .ended;
        const length = @min(
            buffer.len,
            self.pending.items.len - self.cursor,
        );
        @memcpy(
            buffer[0..length],
            self.pending.items[self.cursor..][0..length],
        );
        self.cursor += length;
        return .{ .data = buffer[0..length] };
    }
};

/// TCP 读取结果。
pub const TcpResult = union(enum) {
    data: []u8,
    ended,
    timeout,
};
