//! 嗅探通道（对照 `spec/netwib/net-sniff.md`；首期切片）。
//!
//! 已实现：Linux AF_PACKET / macOS BPF 嗅探、BPF 子集过滤器、rawip
//! 链路头剥离与 DLT 映射、带超时 `read()`、可叠加 IP 重组/TCP 重排读过滤器；
//! 假后端（预置帧）供测试注入。待续（见 spec）：`--losepriv` 降权与过滤器扩展。
//!
//! 真路径需 CAP_NET_RAW/root；GitHub Actions 以 sudo 运行打开/关闭探针且
//! `require-privileged-tests` 禁止跳过。

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const err = @import("../err.zig");
const af_packet = @import("af_packet.zig");
const bpf = @import("bpf.zig");
const bpf_filter = @import("bpf_filter.zig");
const system_inventory = @import("system_inventory.zig");
const ipfrag = @import("../pkt/ipfrag.zig");
const ipv4 = @import("../pkt/ipv4.zig");
const reasm = @import("../pkt/reasm.zig");
const tcp = @import("../pkt/tcp.zig");

/// 通道链路层类型。
pub const Dlt = enum {
    /// 以太网帧。
    ether,
    /// 从 IP 头起（rawip）。
    raw,
    /// 其它。
    other,

    /// 稳定小写名（工具 13 展示用；对齐工具 12 参数值名）。
    pub fn asText(self: Dlt) []const u8 {
        return switch (self) {
            .ether => "ether",
            .raw => "raw",
            .other => "unknown",
        };
    }
};

/// 打开嗅探通道的可选能力。
pub const OpenOptions = struct {
    /// BPF/pcap 子集过滤器。
    filter: ?[]const u8 = null,
    /// 为 true 时剥掉链路头，只返回 IPv4/IPv6 报文并把 DLT 报为 `raw`。
    rawip: bool = false,
};

fn compileFilter(
    io: ?std.Io,
    allocator: std.mem.Allocator,
    filter: ?[]const u8,
) err.Error!?bpf_filter.Program {
    const text = filter orelse return null;
    if (text.len == 0) return null;
    const program = if (io) |runtime_io| blk: {
        const service_text = std.Io.Dir.cwd().readFileAlloc(
            runtime_io,
            "/etc/services",
            allocator,
            .limited(1 << 20),
        ) catch break :blk bpf_filter.compile(allocator, text);
        defer allocator.free(service_text);
        break :blk bpf_filter.compileWithServiceText(
            allocator,
            text,
            service_text,
        );
    } else bpf_filter.compile(allocator, text);
    return program catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidParameter,
    };
}

const PrivilegeTarget = struct {
    uid: u32,
    gid: u32,
};

const PrivilegeDropOps = struct {
    context: *anyopaque,
    set_gid: *const fn (*anyopaque, u32) bool,
    clear_groups: *const fn (*anyopaque) bool,
    set_uid: *const fn (*anyopaque, u32) bool,
};

/// Linux 打开 sniff/spoof 通道后降到 `nobody`。
///
/// 顺序对照 `netwox_losepriv`：`setgid`、清空附加组、`setuid`。任一系统调用
/// 失败即返回 `System`；非 Linux 与上游一致为无操作。
pub fn dropPrivilegesToNobody(
    io: std.Io,
    allocator: std.mem.Allocator,
) err.Error!void {
    if (comptime builtin.target.os.tag != .linux) {
        return;
    }
    const passwd = std.Io.Dir.cwd().readFileAlloc(
        io,
        "/etc/passwd",
        allocator,
        .limited(1 << 20),
    ) catch |read_error| switch (read_error) {
        error.OutOfMemory => return err.Error.OutOfMemory,
        else => return err.Error.System,
    };
    defer allocator.free(passwd);
    const target = parseNobodyIdentity(passwd) orelse return err.Error.NotAvailable;
    var context: u8 = 0;
    try applyPrivilegeDrop(target, .{
        .context = &context,
        .set_gid = linuxDropSetgid,
        .clear_groups = linuxDropClearGroups,
        .set_uid = linuxDropSetuid,
    });
}

fn parseNobodyIdentity(passwd: []const u8) ?PrivilegeTarget {
    var lines = std.mem.splitScalar(u8, passwd, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        var fields = std.mem.splitScalar(u8, line, ':');
        const name = fields.next() orelse continue;
        if (!std.mem.eql(u8, name, "nobody")) continue;
        _ = fields.next() orelse return null;
        const uid_text = fields.next() orelse return null;
        const gid_text = fields.next() orelse return null;
        const uid = std.fmt.parseInt(u32, uid_text, 10) catch return null;
        const gid = std.fmt.parseInt(u32, gid_text, 10) catch return null;
        return .{ .uid = uid, .gid = gid };
    }
    return null;
}

fn applyPrivilegeDrop(
    target: PrivilegeTarget,
    ops: PrivilegeDropOps,
) err.Error!void {
    if (!ops.set_gid(ops.context, target.gid)) return err.Error.System;
    if (!ops.clear_groups(ops.context)) return err.Error.System;
    if (!ops.set_uid(ops.context, target.uid)) return err.Error.System;
}

fn linuxDropSetgid(_: *anyopaque, gid: u32) bool {
    const result = std.os.linux.setgid(gid);
    return std.os.linux.errno(result) == .SUCCESS;
}

fn linuxDropClearGroups(_: *anyopaque) bool {
    const empty: [0]std.os.linux.gid_t = .{};
    const result = std.os.linux.setgroups(0, &empty);
    return std.os.linux.errno(result) == .SUCCESS;
}

fn linuxDropSetuid(_: *anyopaque, uid: u32) bool {
    const result = std.os.linux.setuid(uid);
    return std.os.linux.errno(result) == .SUCCESS;
}

/// 真嗅探通道（Linux AF_PACKET / macOS BPF）。
pub const Sniff = struct {
    fd: i32,
    /// 对外报告 DLT；rawip 模式为 `raw`。
    dlt_type: Dlt = .ether,
    /// 底层捕获帧的 DLT（rawip 模式用于判断如何剥离链路头）。
    source_dlt: Dlt = .ether,
    /// 是否只交付从 IP 头开始的报文。
    rawip: bool = false,
    /// macOS BPF 的缓冲状态（Linux 为 null）。
    bpf_state: ?*BpfState = null,
    /// 释放 `bpf_state` 用的分配器。
    allocator: ?std.mem.Allocator = null,

    /// 打开设备上的嗅探通道。
    pub fn open(io: std.Io, allocator: std.mem.Allocator, device: []const u8, filter: ?[]const u8) err.Error!Sniff {
        return openWithOptions(io, allocator, device, .{ .filter = filter });
    }

    /// 按显式选项打开设备上的嗅探通道。
    pub fn openWithOptions(
        io: std.Io,
        allocator: std.mem.Allocator,
        device: []const u8,
        options: OpenOptions,
    ) err.Error!Sniff {
        if (comptime builtin.target.os.tag == .linux) {
            return openLinux(io, allocator, device, options);
        }
        if (comptime builtin.target.os.tag == .macos) {
            return openMac(io, allocator, device, options);
        }
        return err.Error.NotImplemented;
    }

    fn openLinux(
        io: std.Io,
        allocator: std.mem.Allocator,
        device: []const u8,
        options: OpenOptions,
    ) err.Error!Sniff {
        const program = try compileFilter(io, allocator, options.filter);
        var program_owned = program;
        defer if (program_owned) |*owned| owned.deinit();
        const fd = try af_packet.openSocket(af_packet.ETH_P_ALL_BE);
        errdefer af_packet.closeSocket(fd);
        const index = try af_packet.ifIndex(device);
        try af_packet.bindToInterface(fd, index, af_packet.ETH_P_ALL_BE);
        if (program_owned) |*owned| try af_packet.attachFilter(fd, owned.insns);
        return .{
            .fd = fd,
            .dlt_type = reportedDlt(.ether, options.rawip),
            .source_dlt = .ether,
            .rawip = options.rawip,
        };
    }

    fn openMac(
        io: std.Io,
        allocator: std.mem.Allocator,
        device: []const u8,
        options: OpenOptions,
    ) err.Error!Sniff {
        const program = try compileFilter(io, allocator, options.filter);
        var program_owned = program;
        defer if (program_owned) |*owned| owned.deinit();
        const opened = try bpf.openDevice(allocator, device);
        const state = allocator.create(BpfState) catch {
            bpf.closeHandle(opened.fd);
            return err.Error.OutOfMemory;
        };
        errdefer allocator.destroy(state);
        state.* = .{};
        if (program_owned) |*owned| {
            bpf.attachFilter(opened.fd, owned.insns) catch {
                bpf.closeHandle(opened.fd);
                return err.Error.System;
            };
        }
        const source_dlt: Dlt = switch (opened.dlt) {
            bpf.dlt_en10mb => .ether,
            bpf.dlt_raw => .raw,
            else => .other,
        };
        return .{
            .fd = opened.fd,
            .dlt_type = reportedDlt(source_dlt, options.rawip),
            .source_dlt = source_dlt,
            .rawip = options.rawip,
            .bpf_state = state,
            .allocator = allocator,
        };
    }

    /// 通道 DLT。
    pub fn dlt(self: *const Sniff) Dlt {
        return self.dlt_type;
    }

    /// 真通道恒未读尽（`read` 的 null 表示超时，应继续读）。
    pub fn ended(self: *const Sniff) bool {
        _ = self;
        return false;
    }

    /// 读下一帧；`timeout_ms` 内无帧返回 null。返回切片指向 `buffer`。
    pub fn read(self: *Sniff, buffer: []u8, timeout_ms: u32) err.Error!?[]u8 {
        while (true) {
            const frame = (try self.readLinkFrame(buffer, timeout_ms)) orelse return null;
            if (!self.rawip) return frame;
            if (rawIpSlice(self.source_dlt, frame)) |packet| return packet;
        }
    }

    fn readLinkFrame(self: *Sniff, buffer: []u8, timeout_ms: u32) err.Error!?[]u8 {
        if (comptime builtin.target.os.tag == .macos) return self.readMac(buffer, timeout_ms);
        if (comptime builtin.target.os.tag == .linux) {
            if (!try af_packet.waitReadable(self.fd, timeout_ms)) return null;
            const received = try af_packet.receiveFrame(self.fd, buffer);
            return buffer[0..received];
        }
        return null;
    }

    fn readMac(self: *Sniff, buffer: []u8, timeout_ms: u32) err.Error!?[]u8 {
        const state = self.bpf_state.?;
        while (true) {
            var iterator = bpf.FrameIterator{
                .buffer = state.buffer[0..state.len],
                .offset = state.offset,
            };
            if (iterator.next()) |frame| {
                state.offset = iterator.offset;
                const length = @min(frame.len, buffer.len);
                @memcpy(buffer[0..length], frame[0..length]);
                return buffer[0..length];
            }
            state.len = 0;
            state.offset = 0;
            if (!try bpf.waitReadable(self.fd, timeout_ms)) return null;
            state.len = try bpf.readChunk(self.fd, &state.buffer);
            if (state.len == 0) return null;
        }
    }

    /// 关闭通道。
    pub fn close(self: *Sniff) void {
        if (comptime builtin.target.os.tag == .linux) {
            af_packet.closeSocket(self.fd);
        } else if (comptime builtin.target.os.tag == .macos) {
            bpf.closeHandle(self.fd);
        }
        if (self.bpf_state) |state| {
            if (self.allocator) |allocator| allocator.destroy(state);
            self.bpf_state = null;
        }
    }
};

fn reportedDlt(source_dlt: Dlt, rawip: bool) Dlt {
    return if (rawip) .raw else source_dlt;
}

/// 按底层 DLT 提取 IP 报文；非 IPv4/IPv6 或无法解码的帧返回 null。
fn rawIpSlice(source_dlt: Dlt, frame: []u8) ?[]u8 {
    return switch (source_dlt) {
        .ether => blk: {
            if (frame.len < 14) break :blk null;
            const ether_type = std.mem.readInt(u16, frame[12..14], .big);
            if (ether_type != 0x0800 and ether_type != 0x86dd) break :blk null;
            break :blk frame[14..];
        },
        .raw => blk: {
            if (frame.len == 0) break :blk null;
            const version = frame[0] >> 4;
            if (version != 4 and version != 6) break :blk null;
            break :blk frame;
        },
        .other => null,
    };
}

/// 可叠加的读过滤器开关。
pub const ReadFilterOptions = struct {
    /// 先重组 IPv4/IPv6 分片；缺片允许丢失。
    ip_reassembly: bool = false,
    /// 再按 TCP 五元组与序号重排；窗口外或重复包允许丢弃。
    tcp_reorder: bool = false,
};

/// 给 `Sniff` / `FakeSniff` 等读源叠加 IP 重组与 TCP 重排。
///
/// 顺序对照 `netwib_io_init_sniff_ip`：先 IP 重组，再 TCP 重排。
/// `source` 按值保存，调用期间不要把同一源同时交给其他读者；底层关闭仍由
/// 调用方负责。
pub fn ReadFilters(comptime Source: type) type {
    return struct {
        const Self = @This();

        source: Source,
        allocator: std.mem.Allocator,
        io: std.Io,
        dlt_type: Dlt,
        ip_reassembler: ?reasm.IpReassembler = null,
        tcp_reorderer: ?reasm.TcpReorderer = null,

        /// 构造过滤包装器；不分配内存，内部缓存随读取增长。
        pub fn init(
            allocator: std.mem.Allocator,
            io: std.Io,
            source: Source,
            options: ReadFilterOptions,
        ) Self {
            const dlt_type = source.dlt();
            return .{
                .source = source,
                .allocator = allocator,
                .io = io,
                .dlt_type = dlt_type,
                .ip_reassembler = if (options.ip_reassembly)
                    reasm.IpReassembler.init(
                        allocator,
                        reassemblyDlt(dlt_type),
                    )
                else
                    null,
                .tcp_reorderer = if (options.tcp_reorder)
                    reasm.TcpReorderer.init(allocator)
                else
                    null,
            };
        }

        /// 释放过滤器拥有的缓存；不关闭底层 `source`。
        pub fn deinit(self: *Self) void {
            if (self.ip_reassembler) |*reassembler| reassembler.deinit();
            if (self.tcp_reorderer) |*reorderer| reorderer.deinit();
            self.ip_reassembler = null;
            self.tcp_reorderer = null;
        }

        /// 通道 DLT，与底层源一致。
        pub fn dlt(self: *const Self) Dlt {
            return self.dlt_type;
        }

        /// 底层读尽且没有可按序交付的 TCP 缓存时返回 true。
        pub fn ended(self: *const Self) bool {
            if (!self.source.ended()) return false;
            if (self.tcp_reorderer) |*reorderer| {
                return !reorderer.hasPending();
            }
            return true;
        }

        /// 读下一个过滤后的完整包；`timeout_ms` 覆盖整次调用的等待预算。
        ///
        /// 重组结果或重排缓存大于 `buffer` 时返回参数错误。分片未齐、乱序缓存
        /// 和窗口外重复包不会交付，调用方会继续向底层读取。
        pub fn read(
            self: *Self,
            buffer: []u8,
            timeout_ms: u32,
        ) err.Error!?[]u8 {
            const deadline_ns: ?i96 = if (timeout_ms == 0)
                null
            else
                monotonicNanoseconds(self.io) +
                    @as(i96, timeout_ms) * std.time.ns_per_ms;
            var wait_ms = timeout_ms;

            while (true) {
                if (self.tcp_reorderer) |*reorderer| {
                    if (try reorderer.popPending()) |packet| {
                        defer self.allocator.free(packet);
                        return try copyToBuffer(buffer, packet);
                    }
                }

                const raw = (try self.source.read(buffer, wait_ms)) orelse
                    return null;
                var packet_len = raw.len;
                if (self.ip_reassembler) |*reassembler| {
                    switch (try reassembler.push(raw)) {
                        .passthrough => {},
                        .pending, .rejected => {
                            wait_ms = remainingWaitMs(
                                deadline_ns,
                                self.io,
                                wait_ms,
                            ) orelse return null;
                            continue;
                        },
                        .packet => |assembled| {
                            defer self.allocator.free(assembled);
                            if (assembled.len > buffer.len) {
                                return err.Error.InvalidParameter;
                            }
                            @memcpy(buffer[0..assembled.len], assembled);
                            packet_len = assembled.len;
                        },
                    }
                }

                if (self.tcp_reorderer) |*reorderer| {
                    const result = try reorderer.push(
                        reassemblyDlt(self.dlt_type),
                        buffer[0..packet_len],
                        monotonicMilliseconds(self.io),
                    );
                    switch (result) {
                        .passthrough, .deliver => return buffer[0..packet_len],
                        .pending, .dropped => {
                            wait_ms = remainingWaitMs(
                                deadline_ns,
                                self.io,
                                wait_ms,
                            ) orelse return null;
                            continue;
                        },
                    }
                }
                return buffer[0..packet_len];
            }
        }
    };
}

fn reassemblyDlt(dlt: Dlt) ?reasm.Dlt {
    return switch (dlt) {
        .ether => reasm.Dlt.ether,
        .raw => reasm.Dlt.raw,
        .other => null,
    };
}

fn copyToBuffer(buffer: []u8, packet: []const u8) err.Error![]u8 {
    if (packet.len > buffer.len) return err.Error.InvalidParameter;
    @memcpy(buffer[0..packet.len], packet);
    return buffer[0..packet.len];
}

fn remainingWaitMs(
    deadline_ns: ?i96,
    io: std.Io,
    fallback_ms: u32,
) ?u32 {
    const deadline = deadline_ns orelse return fallback_ms;
    const remaining_ns = deadline - monotonicNanoseconds(io);
    if (remaining_ns <= 0) return null;
    const remaining_ms = @divCeil(
        remaining_ns,
        @as(i96, std.time.ns_per_ms),
    );
    return @intCast(@min(
        remaining_ms,
        @as(i96, std.math.maxInt(u32)),
    ));
}

fn monotonicNanoseconds(io: std.Io) i96 {
    return std.Io.Timestamp.now(io, .awake).nanoseconds;
}

fn monotonicMilliseconds(io: std.Io) u64 {
    const nanoseconds = monotonicNanoseconds(io);
    if (nanoseconds <= 0) return 0;
    return @intCast(@min(
        @divTrunc(nanoseconds, std.time.ns_per_ms),
        @as(i96, std.math.maxInt(u64)),
    ));
}

/// macOS BPF 读缓冲与游标。
pub const BpfState = struct {
    buffer: [bpf.buffer_size]u8 = undefined,
    len: usize = 0,
    offset: usize = 0,
};

/// 假嗅探通道：按序交出预置帧（测试注入）。
pub const FakeSniff = struct {
    frames: []const []const u8,
    next_index: usize = 0,
    /// 通道 DLT（缺省以太网；`withDlt` 可改为 raw/other）。
    dlt_type: Dlt = .ether,
    /// 由 `withFilter` 编译的 BPF 程序；由本对象拥有，`close()` 释放。
    filter_program: ?bpf_filter.Program = null,

    /// 由预置帧构造（DLT 以太网）。
    pub fn fromFrames(frames: []const []const u8) FakeSniff {
        return .{ .frames = frames };
    }

    /// 由预置帧与指定 DLT 构造。
    pub fn withDlt(frames: []const []const u8, dlt_type: Dlt) FakeSniff {
        return .{ .frames = frames, .dlt_type = dlt_type };
    }

    /// 由预置帧、指定 DLT 与过滤器构造。
    ///
    /// 过滤器在构造时编译；读取时仅交付匹配帧，跳过非匹配帧。
    /// 调用方必须 `close()` 释放编译产物。
    pub fn withFilter(
        allocator: std.mem.Allocator,
        frames: []const []const u8,
        dlt_type: Dlt,
        filter: ?[]const u8,
    ) err.Error!FakeSniff {
        const program = compileFilter(null, allocator, filter) catch |compile_error| switch (compile_error) {
            error.OutOfMemory => return err.Error.OutOfMemory,
            else => return err.Error.InvalidParameter,
        };
        return .{
            .frames = frames,
            .dlt_type = dlt_type,
            .filter_program = program,
        };
    }

    /// 通道 DLT。
    pub fn dlt(self: *const FakeSniff) Dlt {
        return self.dlt_type;
    }

    /// 读下一帧；耗尽返回 null（`timeout_ms` 对假通道无意义）。
    ///
    /// 返回类型与真通道一致（错误联合），便于同一段调用代码注入两种后端。
    pub fn read(self: *FakeSniff, buffer: []u8, timeout_ms: u32) err.Error!?[]u8 {
        _ = timeout_ms;
        while (self.next_index < self.frames.len) {
            const frame = self.frames[self.next_index];
            self.next_index += 1;
            if (self.filter_program) |*program| {
                if (!bpf_filter.matches(program, frame)) continue;
            }
            if (frame.len > buffer.len) return null;
            @memcpy(buffer[0..frame.len], frame);
            return buffer[0..frame.len];
        }
        return null;
    }

    /// 假通道是否已读尽（`null` 且 `ended()` 为 true 表示回放结束）。
    pub fn ended(self: *const FakeSniff) bool {
        return self.next_index >= self.frames.len;
    }

    /// 释放假通道拥有的过滤程序（无过滤时为空操作）。
    pub fn close(self: *FakeSniff) void {
        if (self.filter_program) |*program| program.deinit();
        self.filter_program = null;
    }
};

test "sniff_fake_yields_injected" {
    const frame_a: [60]u8 = @splat(0x01);
    const frame_b: [60]u8 = @splat(0x02);
    var fake = FakeSniff.fromFrames(&.{ &frame_a, &frame_b });
    try std.testing.expectEqual(Dlt.ether, fake.dlt());
    var buffer: [128]u8 = undefined;
    const first = (try fake.read(&buffer, 0)).?;
    try std.testing.expectEqualSlices(u8, &frame_a, first);
    const second = (try fake.read(&buffer, 0)).?;
    try std.testing.expectEqualSlices(u8, &frame_b, second);
    try std.testing.expectEqual(@as(?[]u8, null), try fake.read(&buffer, 0));
}

test "sniff_fake_dlt_ether" {
    var fake = FakeSniff.fromFrames(&.{});
    try std.testing.expectEqual(Dlt.ether, fake.dlt());
}

// spec `sniff_rawip_dlt_raw`
test "sniff_rawip_dlt_raw" {
    try std.testing.expectEqual(Dlt.raw, reportedDlt(.ether, true));
    try std.testing.expectEqual(Dlt.ether, reportedDlt(.ether, false));

    var ethernet_packet: [34]u8 = @splat(0);
    ethernet_packet[12] = 0x08;
    ethernet_packet[13] = 0x00;
    ethernet_packet[14] = 0x45;
    const ip_packet = rawIpSlice(.ether, &ethernet_packet).?;
    try std.testing.expectEqual(@as(usize, 20), ip_packet.len);
    try std.testing.expectEqual(@as(u8, 0x45), ip_packet[0]);

    ethernet_packet[12] = 0x08;
    ethernet_packet[13] = 0x06;
    try std.testing.expect(rawIpSlice(.ether, &ethernet_packet) == null);
}

test "sniff_filter_compiles_and_attaches_on_real_path" {
    // 过滤器编译失败显式报参数错误（真通道打开前）。
    try std.testing.expectError(
        err.Error.InvalidParameter,
        Sniff.open(std.testing.io, std.testing.allocator, "lo", "bogus-filter"),
    );
}

// spec `sniff_real_privileged_probe`
test "sniff_real_privileged_probe" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();

    const snapshot = system_inventory.SystemLocalConfiguration.query(
        allocator,
        threaded.io(),
    ) catch |query_error| {
        if (build_options.require_privileged_tests) return query_error;
        return error.SkipZigTest;
    };
    defer {
        snapshot.deinit();
        allocator.destroy(snapshot);
    }

    var device_name: ?[]const u8 = null;
    for (snapshot.devices) |device| {
        if (device.hardware_type == .ethernet) {
            device_name = device.real_name;
            break;
        }
    }
    if (device_name == null) {
        for (snapshot.devices) |device| {
            if (device.hardware_type == .loopback) {
                device_name = device.real_name;
                break;
            }
        }
    }
    const device = device_name orelse {
        if (build_options.require_privileged_tests) return error.NotAvailable;
        return error.SkipZigTest;
    };

    var channel = Sniff.open(
        threaded.io(),
        allocator,
        device,
        null,
    ) catch |open_error| switch (open_error) {
        error.NotAvailable,
        error.NotImplemented,
        error.System,
        error.UserDefined,
        => {
            if (build_options.require_privileged_tests) return open_error;
            return error.SkipZigTest;
        },
        else => return open_error,
    };
    defer channel.close();

    const dlt = channel.dlt();
    try std.testing.expect(dlt == .ether or dlt == .raw or dlt == .other);
    try std.testing.expect(!channel.ended());
}

test "sniff_filter_host_predicate" {
    // 假后端语义：编译 "host 1.2.3.4" 后对帧求值（CI 不碰真网卡）。
    const allocator = std.testing.allocator;
    var program = try bpf_filter.compile(allocator, "host 1.2.3.4");
    defer program.deinit();
    var packet: [38]u8 = @splat(0);
    packet[12] = 0x08;
    packet[13] = 0x00;
    packet[23] = 17;
    packet[26] = 1;
    packet[27] = 2;
    packet[28] = 3;
    packet[29] = 4;
    try std.testing.expect(bpf_filter.matches(&program, &packet));
    packet[26] = 9;
    try std.testing.expect(!bpf_filter.matches(&program, &packet));
}

// spec `sniff_fake_filter_host_predicate`
test "sniff_fake_filter_host_predicate" {
    var matching: [40]u8 = @splat(0);
    matching[12] = 0x08;
    matching[13] = 0x00;
    @memcpy(matching[26..30], &[_]u8{ 192, 0, 2, 1 });
    @memcpy(matching[30..34], &[_]u8{ 1, 2, 3, 4 });

    var nonmatching: [40]u8 = @splat(0);
    nonmatching[12] = 0x08;
    nonmatching[13] = 0x00;
    @memcpy(nonmatching[26..30], &[_]u8{ 192, 0, 2, 2 });
    @memcpy(nonmatching[30..34], &[_]u8{ 198, 51, 100, 7 });

    var arp: [60]u8 = @splat(0);
    arp[12] = 0x08;
    arp[13] = 0x06;

    const frames = [_][]const u8{ &nonmatching, &matching, &arp };
    var fake = try FakeSniff.withFilter(
        std.testing.allocator,
        &frames,
        .ether,
        "host 1.2.3.4",
    );
    defer fake.close();

    var buffer: [64]u8 = undefined;
    const received = (try fake.read(&buffer, 0)).?;
    try std.testing.expectEqualSlices(u8, &matching, received);
    try std.testing.expect(!fake.ended());
    try std.testing.expectEqual(@as(?[]u8, null), try fake.read(&buffer, 0));
    try std.testing.expect(fake.ended());
}

fn testTcpIpv4Packet(
    allocator: std.mem.Allocator,
    sequence_number: u32,
    payload: []const u8,
) err.Error![]u8 {
    return testTcpIpv4PacketWithSyn(
        allocator,
        sequence_number,
        payload,
        false,
    );
}

fn testTcpIpv4PacketWithSyn(
    allocator: std.mem.Allocator,
    sequence_number: u32,
    payload: []const u8,
    syn: bool,
) err.Error![]u8 {
    const source = ipv4.Ipv4Address.fromBytes(.{ 192, 0, 2, 10 });
    const destination = ipv4.Ipv4Address.fromBytes(.{ 192, 0, 2, 20 });
    var tcp_header = tcp.TcpHeader{
        .source_port = 40000,
        .destination_port = 80,
        .sequence_number = sequence_number,
        .acknowledgement_number = 0,
        .data_offset = null,
        .cwr = false,
        .ece = false,
        .fin = false,
        .syn = syn,
        .rst = false,
        .psh = false,
        .ack = false,
        .urg = false,
        .window = 64240,
        .checksum = null,
        .urgent_pointer = 0,
        .options = &.{},
    };
    const tcp_bytes = try tcp_header.encodeWithIpv4Pseudo(
        allocator,
        source,
        destination,
        .tcp,
        payload,
    );
    defer allocator.free(tcp_bytes);

    var ip_header = ipv4.Ipv4Packet{
        .type_of_service = 0,
        .identification = 0x4242,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .tcp,
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    };
    return ip_header.encodeWithPayload(allocator, tcp_bytes);
}

// spec `sniff_ip_reassembly_filter`
test "sniff_ip_reassembly_filter" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();

    const original = try testTcpIpv4Packet(
        allocator,
        100,
        "0123456789abcdef",
    );
    defer allocator.free(original);
    const fragments = try ipfrag.split(allocator, original, 12, 0);
    defer ipfrag.freeFragments(allocator, fragments);
    try std.testing.expectEqual(@as(usize, 3), fragments.len);
    const conflict = try allocator.dupe(u8, fragments[0]);
    defer allocator.free(conflict);
    conflict[20] ^= 0xFF;

    const frames = [_][]const u8{
        fragments[2],
        fragments[0],
        fragments[1],
        conflict,
        fragments[0],
        original,
    };
    var filtered = ReadFilters(FakeSniff).init(
        allocator,
        threaded.io(),
        FakeSniff.withDlt(&frames, .raw),
        .{ .ip_reassembly = true },
    );
    defer filtered.deinit();

    var buffer: [128]u8 = undefined;
    const result = (try filtered.read(&buffer, 0)).?;
    try std.testing.expectEqual(Dlt.raw, filtered.dlt());
    try std.testing.expectEqualSlices(u8, original, result);
    try std.testing.expectEqualSlices(
        u8,
        original,
        (try filtered.read(&buffer, 0)).?,
    );
    try std.testing.expectEqual(@as(?[]u8, null), try filtered.read(&buffer, 0));
    try std.testing.expect(filtered.ended());
}

// spec `sniff_tcp_reorder_filter`
test "sniff_tcp_reorder_filter" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();

    const a = try testTcpIpv4Packet(allocator, 100, "A");
    defer allocator.free(a);
    const b = try testTcpIpv4Packet(allocator, 101, "B");
    defer allocator.free(b);
    const c = try testTcpIpv4Packet(allocator, 102, "C");
    defer allocator.free(c);
    const d = try testTcpIpv4Packet(allocator, 103, "D");
    defer allocator.free(d);

    const frames = [_][]const u8{ a, a, d, c, b };
    var filtered = ReadFilters(FakeSniff).init(
        allocator,
        threaded.io(),
        FakeSniff.withDlt(&frames, .raw),
        .{ .tcp_reorder = true },
    );
    defer filtered.deinit();

    var buffer: [128]u8 = undefined;
    try std.testing.expectEqualSlices(
        u8,
        a,
        (try filtered.read(&buffer, 0)).?,
    );
    try std.testing.expectEqualSlices(
        u8,
        b,
        (try filtered.read(&buffer, 0)).?,
    );
    try std.testing.expect(!filtered.ended());
    try std.testing.expectEqualSlices(
        u8,
        c,
        (try filtered.read(&buffer, 0)).?,
    );
    try std.testing.expectEqualSlices(
        u8,
        d,
        (try filtered.read(&buffer, 0)).?,
    );
    try std.testing.expectEqual(@as(?[]u8, null), try filtered.read(&buffer, 0));
    try std.testing.expect(filtered.ended());
}

// spec `sniff_tcp_reorder_syn_and_wrap`
test "sniff_tcp_reorder_syn_and_wrap" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();

    const syn_packet = try testTcpIpv4PacketWithSyn(
        allocator,
        0xFFFF_FFFE,
        "",
        true,
    );
    defer allocator.free(syn_packet);
    const before_wrap = try testTcpIpv4Packet(
        allocator,
        0xFFFF_FFFF,
        "a",
    );
    defer allocator.free(before_wrap);
    const after_wrap = try testTcpIpv4Packet(allocator, 0, "b");
    defer allocator.free(after_wrap);

    const frames = [_][]const u8{ syn_packet, after_wrap, before_wrap };
    var filtered = ReadFilters(FakeSniff).init(
        allocator,
        threaded.io(),
        FakeSniff.withDlt(&frames, .raw),
        .{ .tcp_reorder = true },
    );
    defer filtered.deinit();

    var buffer: [128]u8 = undefined;
    try std.testing.expectEqualSlices(
        u8,
        syn_packet,
        (try filtered.read(&buffer, 0)).?,
    );
    try std.testing.expectEqualSlices(
        u8,
        before_wrap,
        (try filtered.read(&buffer, 0)).?,
    );
    try std.testing.expectEqualSlices(
        u8,
        after_wrap,
        (try filtered.read(&buffer, 0)).?,
    );
    try std.testing.expectEqual(@as(?[]u8, null), try filtered.read(&buffer, 0));
}

// spec `sniff_ip_reasm_tcp_reorder_stack`
test "sniff_ip_reasm_tcp_reorder_stack" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();

    const first = try testTcpIpv4Packet(allocator, 100, "a");
    defer allocator.free(first);
    const middle = try testTcpIpv4Packet(allocator, 101, "b");
    defer allocator.free(middle);
    const late = try testTcpIpv4Packet(allocator, 102, "c");
    defer allocator.free(late);

    const first_fragments = try ipfrag.split(allocator, first, 12, 0);
    defer ipfrag.freeFragments(allocator, first_fragments);
    const middle_fragments = try ipfrag.split(allocator, middle, 12, 0);
    defer ipfrag.freeFragments(allocator, middle_fragments);
    const late_fragments = try ipfrag.split(allocator, late, 12, 0);
    defer ipfrag.freeFragments(allocator, late_fragments);
    try std.testing.expectEqual(@as(usize, 2), first_fragments.len);
    try std.testing.expectEqual(@as(usize, 2), middle_fragments.len);
    try std.testing.expectEqual(@as(usize, 2), late_fragments.len);

    const frames = [_][]const u8{
        first_fragments[1],
        first_fragments[0],
        late_fragments[1],
        late_fragments[0],
        middle_fragments[1],
        middle_fragments[0],
    };
    var filtered = ReadFilters(FakeSniff).init(
        allocator,
        threaded.io(),
        FakeSniff.withDlt(&frames, .raw),
        .{ .ip_reassembly = true, .tcp_reorder = true },
    );
    defer filtered.deinit();

    var buffer: [128]u8 = undefined;
    try std.testing.expectEqualSlices(
        u8,
        first,
        (try filtered.read(&buffer, 0)).?,
    );
    try std.testing.expectEqualSlices(
        u8,
        middle,
        (try filtered.read(&buffer, 0)).?,
    );
    try std.testing.expectEqualSlices(
        u8,
        late,
        (try filtered.read(&buffer, 0)).?,
    );
    try std.testing.expectEqual(@as(?[]u8, null), try filtered.read(&buffer, 0));
    try std.testing.expect(filtered.ended());
}

const DropStep = enum { set_gid, clear_groups, set_uid };

const FakePrivilegeDrop = struct {
    calls: [3]DropStep = undefined,
    len: usize = 0,
    gid: u32 = 0,
    uid: u32 = 0,
    fail_call: ?usize = null,

    fn record(self: *FakePrivilegeDrop, step: DropStep) bool {
        self.calls[self.len] = step;
        const failed = self.fail_call != null and self.fail_call.? == self.len;
        self.len += 1;
        return !failed;
    }

    fn setGid(context: *anyopaque, gid: u32) bool {
        const self: *FakePrivilegeDrop = @ptrCast(@alignCast(context));
        self.gid = gid;
        return self.record(.set_gid);
    }

    fn clearGroups(context: *anyopaque) bool {
        const self: *FakePrivilegeDrop = @ptrCast(@alignCast(context));
        return self.record(.clear_groups);
    }

    fn setUid(context: *anyopaque, uid: u32) bool {
        const self: *FakePrivilegeDrop = @ptrCast(@alignCast(context));
        self.uid = uid;
        return self.record(.set_uid);
    }

    fn ops(self: *FakePrivilegeDrop) PrivilegeDropOps {
        return .{
            .context = self,
            .set_gid = FakePrivilegeDrop.setGid,
            .clear_groups = FakePrivilegeDrop.clearGroups,
            .set_uid = FakePrivilegeDrop.setUid,
        };
    }
};

test "sniff_drop_privileges_sequence" {
    const passwd =
        "root:x:0:0:root:/root:/bin/sh\n" ++
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";
    const target = parseNobodyIdentity(passwd).?;
    try std.testing.expectEqual(@as(u32, 65534), target.uid);
    try std.testing.expectEqual(@as(u32, 65534), target.gid);
    try std.testing.expect(parseNobodyIdentity("root:x:0:0:root:/root:/bin/sh\n") == null);

    var fake = FakePrivilegeDrop{};
    try applyPrivilegeDrop(target, fake.ops());
    try std.testing.expectEqual(@as(usize, 3), fake.len);
    try std.testing.expectEqual(DropStep.set_gid, fake.calls[0]);
    try std.testing.expectEqual(DropStep.clear_groups, fake.calls[1]);
    try std.testing.expectEqual(DropStep.set_uid, fake.calls[2]);
    try std.testing.expectEqual(@as(u32, 65534), fake.gid);
    try std.testing.expectEqual(@as(u32, 65534), fake.uid);

    for (0..3) |fail_index| {
        var failing = FakePrivilegeDrop{ .fail_call = fail_index };
        try std.testing.expectError(
            err.Error.System,
            applyPrivilegeDrop(target, failing.ops()),
        );
        try std.testing.expectEqual(fail_index + 1, failing.len);
    }
}
