//! 工具 7：抓包并显示/落盘（sniff）。
//!
//! 对照 `spec/netwox/sniff/007.md` 与 `tools/000007.c`。v1 切片：
//! - 屏幕显示：头（默认 `array`）与载荷（默认 `dump`）按 `-H/-D` 编码；
//! - record 落盘：`-o` + `-R`（bin/pcap/文本，走 `nz_net.sys.record`）；
//! - 切文件：`-c`（字节数，对齐 C 不乘 1024）与 `-C`（秒），命名
//!   `basename.YYYYMMDD_HHMMSS.N`（v1 用 UTC）；超限先换文件再写触发包；
//! - 暂停：`-p` 时 `p/P` 切换屏幕、`q/Q` 退出、其它键提示。
//!
//! `--rawip`、`--ipreas`、`--tcpreord` 经 `sniff_common.FilteredChannel`
//! 复用库层链路剥离/IP 重组/TCP 重排；过滤串交给嗅探通道 BPF 子集。
//! v1 键盘按行读取（需回车且终端回显）；终端 raw 模式待续。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const sniff_common = @import("../common/sniff_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const EncodeFormat = nz_net.dat.EncodeFormat;
const RecordEncode = nz_net.sys.RecordEncode;
const RecordWriter = nz_net.sys.RecordWriter;

/// 工具 7 失败。
pub const SniffToolError = error{
    /// 参数解析失败。
    Parse,
    /// 底层通道或平台不支持（显式拒绝）。
    Unsupported,
    /// 嗅探通道打开失败。
    Channel,
    /// record 读写失败。
    Record,
    /// 屏幕输出失败。
    Output,
} || error{OutOfMemory};

/// 暂停键事件。
pub const KeyEvent = enum { none, toggle_screen, quit };

/// 假键盘（测试注入）：按脚本逐个给出事件。
pub const FakeKeySource = struct {
    /// 事件序列。
    events: []const KeyEvent,
    index: usize = 0,

    /// 下一个事件；耗尽恒 `none`。
    pub fn next(self: *FakeKeySource) KeyEvent {
        if (self.index >= self.events.len) return .none;
        const event = self.events[self.index];
        self.index += 1;
        return event;
    }
};

/// 生产键盘：零超时 poll stdin 一个字节（v1 行模式，需回车）。
pub const StdinKeySource = struct {
    /// 非阻塞取一个键事件。
    pub fn next(self: *StdinKeySource) KeyEvent {
        _ = self;
        const stdin = std.Io.File.stdin();
        var poll_fds = [_]std.posix.pollfd{.{
            .fd = stdin.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const ready = std.posix.poll(&poll_fds, 0) catch return .none;
        if (ready == 0) return .none;
        var byte: [1]u8 = undefined;
        const read = std.posix.read(stdin.handle, &byte) catch return .none;
        if (read != 1) return .none;
        return switch (byte[0]) {
            'p', 'P' => .toggle_screen,
            'q', 'Q' => .quit,
            else => .none,
        };
    }
};

/// 假通道工厂（测试注入；见 `sniff_common`）。
pub const FakeChannelFactory = sniff_common.FakeChannelFactory;

/// 生产通道工厂（真 AF_PACKET；见 `sniff_common`）。
pub const SystemChannelFactory = sniff_common.SystemChannelFactory;

/// 解析后的选项。
const Options = struct {
    device: ?[]const u8,
    filter: ?[]const u8,
    rawip: bool,
    pause: bool,
    extended: bool,
    ipreas: bool,
    tcpreord: bool,
    screen: bool,
    hdr_encode: EncodeFormat,
    data_encode: EncodeFormat,
    outfile: ?[]const u8,
    record_encode: RecordEncode,
    split_size: u32,
    split_age: u32,
    lose_priv: bool,
};

/// 切文件状态（`-c/-C` 非 0 时启用）。
const SplitState = struct {
    base: []const u8,
    encode: RecordEncode,
    num: u32 = 0,
    size: u64 = 0,
    expire_sec: u32 = 0,
    writer: ?RecordWriter = null,

    fn openNext(self: *SplitState, ctx: *RunCtx, split_age: u32) SniffToolError!void {
        if (self.writer) |*writer| {
            writer.close();
            self.writer = null;
        }
        self.num += 1;
        const now_ns = std.Io.Timestamp.now(ctx.io, .real).nanoseconds;
        const now_sec = clampSeconds(@divFloor(now_ns, std.time.ns_per_s));
        const name = try splitFileName(ctx.allocator, self.base, self.num, now_sec);
        self.writer = RecordWriter.open(ctx.io, ctx.allocator, name, self.encode, false) catch
            return SniffToolError.Record;
        self.size = 0;
        self.expire_sec = now_sec +| split_age;
    }

    /// 超限先换文件，再写触发包（对齐 C）。
    fn maybeSplit(self: *SplitState, ctx: *RunCtx, split_size: u32, split_age: u32, packet_len: usize) SniffToolError!void {
        var split_needed = false;
        if (split_size != 0) {
            self.size +|= packet_len;
            if (self.size >= split_size) split_needed = true;
        }
        if (split_age != 0) {
            const now_ns = std.Io.Timestamp.now(ctx.io, .real).nanoseconds;
            if (clampSeconds(@divFloor(now_ns, std.time.ns_per_s)) >= self.expire_sec) split_needed = true;
        }
        if (split_needed) try self.openNext(ctx, split_age);
    }

    fn close(self: *SplitState) void {
        if (self.writer) |*writer| writer.close();
        self.writer = null;
    }
};

/// 默认入口：真通道 + 生产键盘。
pub fn runSniff(ctx: *RunCtx, tool_arguments: []const []const u8, failure: ?*Fail) SniffToolError![]u8 {
    var factory = SystemChannelFactory{ .ctx = ctx };
    var keys = StdinKeySource{};
    return runSniffWith(ctx, tool_arguments, &factory, &keys, failure);
}

/// 注入通道与键盘运行（测试/回放）。
pub fn runSniffWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    channel_factory: anytype,
    keys: anytype,
    failure: ?*Fail,
) SniffToolError![]u8 {
    const schema = tool_schemas.tool7Schema();
    const outcome = cli_mod.parseArgs(ctx.allocator, ctx.io, &schema, tool_arguments, .cli, failure) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return SniffToolError.Parse,
    };
    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const options = try parseOptions(values, failure);

            var channel = channel_factory.open(options.device, options.filter) catch |e| switch (e) {
                error.NotImplemented => {
                    if (failure) |f| {
                        f.* = .{
                            .unsupported = .{
                                .subject = "sniff",
                                .platform = true,
                            },
                        };
                    }
                    return error.Unsupported;
                },
                error.InvalidParameter => {
                    if (failure) |f| f.* = .{ .invalid_argument = "filter" };
                    return error.Parse;
                },
                else => {
                    if (failure) |f| {
                        f.* = .{
                            .io_failure = .{
                                .operation = .open,
                                .subject = "sniff channel",
                            },
                        };
                    }
                    return error.Channel;
                },
            };
            defer channel.close();
            var prepared = sniff_common.FilteredChannel(@TypeOf(channel)).init(
                ctx.allocator,
                ctx.io,
                &channel,
                options.rawip,
                options.ipreas,
                options.tcpreord,
            );
            defer prepared.deinit();
            if (options.lose_priv) {
                channel_factory.dropPrivileges() catch {
                    if (failure) |f| f.* = .{ .operation_failed = "drop privileges" };
                    return SniffToolError.Channel;
                };
            }
            try runLoop(ctx, options, &prepared, keys, failure);
            // 屏幕输出已流式写出；返回空串避免外层再补换行。
            return ctx.allocator.dupe(u8, "");
        },
    }
}

fn parseOptions(values: *const nz_arg.ParsedArgs, failure: ?*Fail) SniffToolError!Options {
    const hdr_text = values.getString('H').?;
    const data_text = values.getString('D').?;
    const record_text = values.getString('R').?;
    const hdr_encode = EncodeFormat.parse(hdr_text) catch {
        if (failure) |f| {
            f.* = .{
                .invalid_value = .{ .field = "-H encode", .value = hdr_text },
            };
        }
        return error.Parse;
    };
    const data_encode = EncodeFormat.parse(data_text) catch {
        if (failure) |f| {
            f.* = .{
                .invalid_value = .{ .field = "-D encode", .value = data_text },
            };
        }
        return error.Parse;
    };
    const record_encode = RecordEncode.parse(record_text) catch {
        if (failure) |f| {
            f.* = .{
                .invalid_value = .{
                    .field = "-R recordencode",
                    .value = record_text,
                },
            };
        }
        return error.Parse;
    };
    return .{
        .device = optionalNonEmpty(values.getString('d')),
        .filter = optionalNonEmpty(values.getString('f')),
        .rawip = values.getBool('r') == true,
        .pause = values.getBool('p') == true,
        .extended = values.getBool('x') == true,
        .ipreas = values.getBool('i') == true,
        .tcpreord = values.getBool('t') == true,
        .screen = values.getBool('s') == true,
        .hdr_encode = hdr_encode,
        .data_encode = data_encode,
        .outfile = if (values.isset('o'))
            optionalNonEmpty(values.getString('o'))
        else
            null,
        .record_encode = record_encode,
        .split_size = values.getU32('c') orelse 0,
        .split_age = values.getU32('C') orelse 0,
        .lose_priv = values.getBool('Q') == true,
    };
}

fn optionalNonEmpty(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return null;
    return if (value.len == 0) null else value;
}

fn runLoop(
    ctx: *RunCtx,
    options: Options,
    channel: anytype,
    keys: anytype,
    failure: ?*Fail,
) SniffToolError!void {
    var screen = options.screen;
    var record: ?RecordWriter = null;
    defer if (record) |*writer| writer.close();
    var split = SplitState{
        .base = options.outfile orelse "",
        .encode = options.record_encode,
    };
    defer split.close();
    const uses_split = options.split_size != 0 or options.split_age != 0;
    if (options.outfile != null) {
        if (uses_split) {
            split.openNext(ctx, options.split_age) catch {
                if (failure) |f| {
                    f.* = .{
                        .io_failure = .{
                            .operation = .open,
                            .subject = "split record file",
                        },
                    };
                }
                return SniffToolError.Record;
            };
        } else {
            record = RecordWriter.open(ctx.io, ctx.allocator, options.outfile.?, options.record_encode, false) catch {
                if (failure) |f| {
                    f.* = .{
                        .io_failure = .{
                            .operation = .open,
                            .subject = "record file",
                            .path = options.outfile.?,
                        },
                    };
                }
                return SniffToolError.Record;
            };
        }
    }

    var buffer: [65536]u8 = undefined;
    while (true) {
        if (options.pause) {
            switch (keys.next()) {
                .quit => break,
                .toggle_screen => {
                    screen = !screen;
                    if (!screen) {
                        ctx.stdout.print("Paused. Press p to restart.\n", .{}) catch
                            return SniffToolError.Output;
                    }
                },
                .none => {},
            }
        }
        const timeout_ms: u32 = if (options.pause) 200 else 1000;
        const received = channel.read(&buffer, timeout_ms) catch |e| switch (e) {
            else => break,
        };
        const packet = received orelse {
            // 假通道/回放读尽 → 结束；真通道超时 → 继续等。
            if (channel.ended()) break;
            continue;
        };
        if (screen) displayPacket(ctx, options, packet) catch return SniffToolError.Output;
        if (options.outfile != null) {
            if (uses_split) {
                split.maybeSplit(ctx, options.split_size, options.split_age, packet.len) catch {
                    if (failure) |f| {
                        f.* = .{
                            .io_failure = .{
                                .operation = .split,
                                .subject = "record file",
                            },
                        };
                    }
                    return SniffToolError.Record;
                };
                split.writer.?.write(packet) catch {
                    if (failure) |f| {
                        f.* = .{
                            .io_failure = .{
                                .operation = .write,
                                .subject = "record",
                            },
                        };
                    }
                    return SniffToolError.Record;
                };
            } else {
                record.?.write(packet) catch {
                    if (failure) |f| {
                        f.* = .{
                            .io_failure = .{
                                .operation = .write,
                                .subject = "record",
                            },
                        };
                    }
                    return SniffToolError.Record;
                };
            }
        }
    }
}

/// 屏幕一行包：`ts=<sec>.<usec> len=<n>` + 头/载荷编码。
fn displayPacket(ctx: *RunCtx, options: Options, packet: []const u8) error{ OutOfMemory, WriteFailed }!void {
    const now_ns = std.Io.Timestamp.now(ctx.io, .real).nanoseconds;
    const sec = clampSeconds(@divFloor(now_ns, std.time.ns_per_s));
    const usec: u32 = @intCast(@divTrunc(@mod(now_ns, std.time.ns_per_s), 1000));
    const header_len: usize = if (options.rawip)
        switch (if (packet.len == 0) 0 else packet[0] >> 4) {
            6 => @min(packet.len, 40),
            else => @min(packet.len, 20),
        }
    else
        @min(packet.len, 14);
    const header_text = try nz_net.dat.encodeBytes(ctx.allocator, packet[0..header_len], options.hdr_encode);
    defer ctx.allocator.free(header_text);
    const data_text = try nz_net.dat.encodeBytes(ctx.allocator, packet[header_len..], options.data_encode);
    defer ctx.allocator.free(data_text);
    try ctx.stdout.print("ts={d}.{d:0>6} len={d}\nhdr {s}\ndata {s}\n", .{
        sec, usec, packet.len, header_text, data_text,
    });
}

/// 切文件名：`basename.YYYYMMDD_HHMMSS.N`（UTC；v1）。
fn splitFileName(allocator: std.mem.Allocator, base: []const u8, number: u32, unix_sec: u32) ![]u8 {
    const date_time = nz_net.dat.fromUnixSeconds(unix_sec, 0);
    return std.fmt.allocPrint(allocator, "{s}.{d:0>4}{d:0>2}{d:0>2}_{d:0>2}{d:0>2}{d:0>2}.{d}", .{
        base,
        date_time.year,
        date_time.month,
        date_time.day,
        date_time.hour,
        date_time.minute,
        date_time.second,
        number,
    });
}

fn clampSeconds(value: i96) u32 {
    if (value < 0) return 0;
    if (value > std.math.maxInt(u32)) return std.math.maxInt(u32);
    return @intCast(value);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(7).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -d|--device       device to sniff (default: first ethernet)");
    try buf.writeAll("\n  -f|--filter       pcap filter (subset: host/net/port/tcp/udp/icmp/arp/ether host)");
    try buf.writeAll("\n  -p|--pause        can pause (p toggles screen, q quits)");
    try buf.writeAll("\n  -H|--hdrencode    header encoding type (default: array)");
    try buf.writeAll("\n  -D|--dataencode   data encoding type (default: dump)");
    try buf.writeAll("\n  -r|--rawip        sniff at IP level (advanced)");
    try buf.writeAll("\n  -x|--extended     display other protocols (advanced, default on)");
    try buf.writeAll("\n  -i|--ipreas       reassemble IP packets (advanced)");
    try buf.writeAll("\n  -t|--tcpreord     reorder TCP packets (advanced)");
    try buf.writeAll("\n  -s|--screen       display to screen (advanced, default on)");
    try buf.writeAll("\n  -o|--outfile      save in record file (advanced)");
    try buf.writeAll("\n  -R|--recordencode encoding type for record file (advanced, default: bin)");
    try buf.writeAll("\n  -c|--split-size   maximum size of record in bytes (advanced)");
    try buf.writeAll("\n  -C|--split-age    maximum age of record in seconds (advanced)");
    try buf.writeAll("\n  -Q|--losepriv     drop privileges (advanced, not supported yet)");
    if (include_advanced) {
        try buf.writeAll("\n(advanced options listed above)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

/// 16 字节假帧：14 字节以太网头 + "AB"。
fn sampleFrame() [16]u8 {
    var frame: [16]u8 = @splat(0);
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[14] = 'A';
    frame[15] = 'B';
    return frame;
}

var unique_counter = std.atomic.Value(u64).init(0);

fn tempPath(allocator: std.mem.Allocator, tag: []const u8) ![]const u8 {
    const unique = unique_counter.fetchAdd(1, .monotonic);
    return std.fmt.allocPrint(allocator, "/tmp/nz-sniff-{s}-{d}.tmp", .{ tag, unique });
}

fn deleteQuietly(io: std.Io, path: []const u8) void {
    std.Io.Dir.cwd().deleteFile(io, path) catch {};
}

// spec `t007_help_parses`
test "t007_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var factory = FakeChannelFactory{ .frames = &.{} };
    var keys = FakeKeySource{ .events = &.{} };
    const output = try runSniffWith(&t.ctx, &.{"--help"}, &factory, &keys, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "outfile") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "recordencode") != null);
}

test "t007_outfile_requires_explicit_option" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const schema = tool_schemas.tool7Schema();
    const outcome = try cli_mod.parseArgs(
        t.ctx.allocator,
        t.ctx.io,
        &schema,
        &.{},
        .cli,
        null,
    );
    switch (outcome) {
        .help => return error.TestUnexpectedResult,
        .parsed => |*values| {
            const options = try parseOptions(values, null);
            try std.testing.expectEqual(@as(?[]const u8, null), options.outfile);
        },
    }
}

// spec `t007_screen_default_on`：假通道包出现在屏幕输出
test "t007_screen_default_on" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = sampleFrame();
    var factory = FakeChannelFactory{ .frames = &.{&frame} };
    var keys = FakeKeySource{ .events = &.{} };
    const output = try runSniffWith(&t.ctx, &.{ "-H", "data", "-D", "data" }, &factory, &keys, null);
    try std.testing.expectEqual(@as(usize, 0), output.len);
    const screen = t.stdoutText();
    try std.testing.expect(std.mem.indexOf(u8, screen, "AB") != null);
    try std.testing.expect(std.mem.indexOf(u8, screen, "len=16") != null);
}

// spec `t007_outfile_writes_record`：`-o` 写入的 bin 能读回
test "t007_outfile_writes_record" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = sampleFrame();
    var factory = FakeChannelFactory{ .frames = &.{&frame} };
    var keys = FakeKeySource{ .events = &.{} };
    const path = try tempPath(t.ctx.allocator, "record");
    defer deleteQuietly(t.ctx.io, path);
    _ = try runSniffWith(&t.ctx, &.{ "+s", "-o", path }, &factory, &keys, null);

    var reader = try nz_net.sys.RecordReader.open(t.ctx.io, t.ctx.allocator, path, null);
    defer reader.close();
    const packet = (try reader.next()).?;
    try std.testing.expectEqualSlices(u8, &frame, packet);
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}

// spec `t007_pause_p_toggles_screen`：假键盘 `p` 后不再打屏，仍可落盘
test "t007_pause_p_toggles_screen" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = sampleFrame();
    var factory = FakeChannelFactory{ .frames = &.{ &frame, &frame } };
    var keys = FakeKeySource{ .events = &.{.toggle_screen} };
    const path = try tempPath(t.ctx.allocator, "pause");
    defer deleteQuietly(t.ctx.io, path);
    _ = try runSniffWith(&t.ctx, &.{ "-p", "-H", "data", "-D", "data", "-o", path }, &factory, &keys, null);

    const screen = t.stdoutText();
    try std.testing.expect(std.mem.indexOf(u8, screen, "Paused. Press p to restart.\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, screen, "len=16") == null);

    var reader = try nz_net.sys.RecordReader.open(t.ctx.io, t.ctx.allocator, path, null);
    defer reader.close();
    try std.testing.expect((try reader.next()) != null);
    try std.testing.expect((try reader.next()) != null);
    try std.testing.expectEqual(@as(?[]const u8, null), try reader.next());
}

// 暂停时 `q` 退出：不再读包
test "t007_pause_q_quits" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = sampleFrame();
    var factory = FakeChannelFactory{ .frames = &.{&frame} };
    var keys = FakeKeySource{ .events = &.{.quit} };
    _ = try runSniffWith(&t.ctx, &.{ "-p", "-H", "data", "-D", "data" }, &factory, &keys, null);
    try std.testing.expect(std.mem.indexOf(u8, t.stdoutText(), "len=16") == null);
}

// spec `t007_split_name_pattern`：`basename.YYYYMMDD_HHMMSS.N`
test "t007_split_name_pattern" {
    const allocator = std.testing.allocator;
    const epoch = try splitFileName(allocator, "cap", 1, 0);
    defer allocator.free(epoch);
    try std.testing.expectEqualStrings("cap.19700101_000000.1", epoch);

    // 2020-01-02 03:04:05 UTC = 1577934245。
    const named = try splitFileName(allocator, "cap", 2, 1577934245);
    defer allocator.free(named);
    try std.testing.expectEqualStrings("cap.20200102_030405.2", named);
}

// 切文件触发：超限先换文件再写触发包（-c 1 时每包各一件）
test "t007_split_size_rotates" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const frame = sampleFrame();
    var factory = FakeChannelFactory{ .frames = &.{ &frame, &frame } };
    var keys = FakeKeySource{ .events = &.{} };
    const base = try tempPath(t.ctx.allocator, "split");
    defer deleteQuietly(t.ctx.io, base);
    _ = try runSniffWith(&t.ctx, &.{ "+s", "-o", base, "-c", "1" }, &factory, &keys, null);

    // 对照 C：启动即建 .1，之后每包超限先换文件再写；两包 → .1/.2/.3 三件。
    const base_name = std.fs.path.basename(base);
    var dir = try std.Io.Dir.cwd().openDir(t.ctx.io, "/tmp", .{ .iterate = true });
    defer dir.close(t.ctx.io);
    var count: usize = 0;
    var iterator = dir.iterate();
    while (try iterator.next(t.ctx.io)) |entry| {
        if (!std.mem.startsWith(u8, entry.name, base_name)) continue;
        count += 1;
        const full = try std.fmt.allocPrint(t.ctx.allocator, "/tmp/{s}", .{entry.name});
        deleteQuietly(t.ctx.io, full);
    }
    try std.testing.expectEqual(@as(usize, 3), count);
}

// raw-IP + IP 重组 + TCP 重排共用库层读取过滤器
test "t007_rawip_reassembly_reorder_supported" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const source = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 1 });
    const destination = nz_net.net.ip.Ipv4Address.fromBytes(.{ 192, 0, 2, 2 });
    const udp = try (nz_net.pkt.UdpDatagram{
        .source_port = 12345,
        .destination_port = 5353,
        .length = null,
        .checksum = null,
        .payload = "test",
    }).encodeWithIpv4Pseudo(t.ctx.allocator, source, destination, .udp);
    defer t.ctx.allocator.free(udp);
    const ip = try (nz_net.pkt.Ipv4Packet{
        .type_of_service = 0,
        .identification = 1,
        .dont_fragment = false,
        .more_fragments = false,
        .fragment_offset = 0,
        .time_to_live = 64,
        .protocol = .udp,
        .header_checksum = null,
        .source = source,
        .destination = destination,
        .options = &.{},
        .total_length = null,
        .internet_header_length = null,
    }).encodeWithPayload(t.ctx.allocator, udp);
    defer t.ctx.allocator.free(ip);
    const frame = try (nz_net.pkt.EthernetFrame{
        .destination = nz_net.net.ethernet.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 2 }),
        .source = nz_net.net.ethernet.EthernetAddress.fromBytes(.{ 0x02, 0, 0, 0, 0, 1 }),
        .ether_type = .ipv4,
    }).encodeWithPayload(t.ctx.allocator, ip);
    defer t.ctx.allocator.free(frame);
    var factory = FakeChannelFactory{ .frames = &.{frame} };
    var keys = FakeKeySource{ .events = &.{} };
    _ = try runSniffWith(
        &t.ctx,
        &.{ "-r", "-i", "-t", "-H", "data", "-D", "data" },
        &factory,
        &keys,
        null,
    );
    try std.testing.expect(std.mem.indexOf(
        u8,
        t.stdoutText(),
        "len=32",
    ) != null);
}

test "t007_losepriv_invokes_dropper" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var factory = FakeChannelFactory{ .frames = &.{} };
    var keys = FakeKeySource{ .events = &.{} };
    _ = try runSniffWith(&t.ctx, &.{"-Q"}, &factory, &keys, null);
    try std.testing.expectEqual(@as(u32, 1), factory.privilege_drop_calls);
}

test "t007_losepriv_failure" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var factory = FakeChannelFactory{
        .frames = &.{},
        .privilege_drop_fails = true,
    };
    var keys = FakeKeySource{ .events = &.{} };
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        SniffToolError.Channel,
        runSniffWith(&t.ctx, &.{"-Q"}, &factory, &keys, &failure),
    );
    const message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, message, "drop privileges failed") != null);
}

// 非法编码报参数错误
test "t007_invalid_encode_fails" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var factory = FakeChannelFactory{ .frames = &.{} };
    var keys = FakeKeySource{ .events = &.{} };
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(
        SniffToolError.Parse,
        runSniffWith(&t.ctx, &.{ "-H", "nope" }, &factory, &keys, &failure),
    );
    const encode_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, encode_message, "nope") != null);
}
