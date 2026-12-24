//! 链路 IPv6 spoof 工具族共用参数与基础组包（工具 140–143）。
//!
//! 统一 Ethernet + IPv6 固定头的解析、扩展链处理与初始组包；传输层
//! 字段、高级覆盖与显示由各工具处理。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const cli_mod = @import("../../runtime.zig");
const spoof_common = @import("../common/spoof_common.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;
const EthernetAddress = nz_net.net.ethernet.EthernetAddress;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const EthernetFrame = nz_net.pkt.EthernetFrame;
const Ipv6Packet = nz_net.pkt.Ipv6Packet;

/// 各工具平移后的参数键。
pub const ParseKeys = struct {
    /// 设备短键；无设备参数时为 null。
    device: ?u8 = null,
    /// Ethernet 源 MAC 短键；无链路参数时为 null。
    eth_src: ?u8 = null,
    /// Ethernet 目的 MAC 短键；无链路参数时为 null。
    eth_dst: ?u8 = null,
    /// Ethernet type 高级短键；无链路参数时为 null。
    eth_type: ?u8 = null,
    /// IPv6 traffic class 短键。
    ipv6_traffic_class: u8 = 'c',
    /// IPv6 flow label 短键。
    ipv6_flow_label: u8 = 'l',
    /// IPv6 payload length 高级短键。
    ipv6_payload_length: u8 = 'e',
    /// IPv6 next header 短键。
    ipv6_protocol: u8 = 'f',
    /// IPv6 hop limit 短键。
    ipv6_ttl: u8 = 'g',
    /// IPv6 源地址短键。
    ipv6_src: u8 = 'h',
    /// IPv6 目的地址短键。
    ipv6_dst: u8 = 'i',
    /// IPv6 扩展参数短键。
    ipv6_exts: u8 = 'j',
};

/// 链路 IPv6 头参数。
pub const HeaderOptions = struct {
    /// 设备名；null 表示由调用方选择默认设备。
    device: ?[]const u8 = null,
    /// Ethernet 源 MAC。
    eth_src: EthernetAddress = spoof_common.default_eth_src,
    /// Ethernet 目的 MAC。
    eth_dst: EthernetAddress = spoof_common.default_eth_dst,
    /// 显式 Ethernet type 覆盖。
    eth_type_override: ?u16 = null,
    /// traffic class。
    traffic_class: u8 = 0,
    /// 20 位 flow label。
    flow_label: u20 = 0,
    /// 无扩展链时的 next header。
    protocol: u8 = 0,
    /// hop limit。
    hop_limit: u8 = 0,
    /// 源 IPv6。
    source: Ipv6Address = Ipv6Address.zero(),
    /// 目的 IPv6。
    destination: Ipv6Address = Ipv6Address.zero(),
    /// `--ip6-exts` 原始输入：首字节为固定头 next header，其余为扩展。
    extensions_input: []u8 = &.{},
    /// 是否显式给出 `--ip6-exts`。
    extensions_set: bool = false,
    /// 显式 IPv6 payload length 覆盖。
    payload_length_override: ?u16 = null,
    /// 扩展缓冲是否由本对象持有。
    extensions_owned: bool = false,

    /// 释放解析阶段持有的扩展缓冲。
    pub fn deinit(self: *const HeaderOptions, allocator: std.mem.Allocator) void {
        if (self.extensions_owned) allocator.free(self.extensions_input);
    }

    /// 是否显式覆盖链路/IPv6 高级字段。
    pub fn hasHeaderOverrides(self: *const HeaderOptions) bool {
        return self.eth_type_override != null or
            self.payload_length_override != null;
    }
};

/// 公共头参数解析错误。
pub const ParseError = error{
    /// 参数文本非法或越界。
    Parse,
} || error{OutOfMemory};

/// 解析 Ethernet/IPv6 公共头参数。
pub fn parseHeaderOptions(
    ctx: *RunCtx,
    values: *const nz_arg.ParsedArgs,
    keys: ParseKeys,
    failure: ?*Fail,
) ParseError!HeaderOptions {
    var options = HeaderOptions{};

    if (keys.device) |key| {
        if (values.isset(key)) options.device = values.getString(key).?;
    }
    if (keys.eth_src) |key| {
        options.eth_src = try parseEthernetOption(
            values,
            key,
            "eth-src",
            spoof_common.default_eth_src,
            failure,
        );
    }
    if (keys.eth_dst) |key| {
        options.eth_dst = try parseEthernetOption(
            values,
            key,
            "eth-dst",
            spoof_common.default_eth_dst,
            failure,
        );
    }
    if (keys.eth_type) |key| {
        options.eth_type_override = try parseOptionalU16(
            values,
            key,
            "eth-type",
            failure,
        );
    }
    options.traffic_class = try parseU8Default(
        values,
        keys.ipv6_traffic_class,
        "ip6-trafficclass",
        0,
        failure,
    );
    const flow_label_raw = values.getU32(keys.ipv6_flow_label) orelse 0;
    if (flow_label_raw > 0xFFFFF) {
        setInvalid(failure, "ip6-flowlabel", "expected 0-1048575");
        return error.Parse;
    }
    options.flow_label = @intCast(flow_label_raw);
    options.protocol = try parseU8Default(
        values,
        keys.ipv6_protocol,
        "ip6-protocol",
        0,
        failure,
    );
    options.hop_limit = try parseU8Default(
        values,
        keys.ipv6_ttl,
        "ip6-ttl",
        0,
        failure,
    );
    options.payload_length_override = try parseOptionalU16(
        values,
        keys.ipv6_payload_length,
        "ip6-payloadlength",
        failure,
    );
    options.source = try parseIpv6Option(
        values,
        keys.ipv6_src,
        "ip6-src",
        Ipv6Address.zero(),
        failure,
    );
    options.destination = try parseIpv6Option(
        values,
        keys.ipv6_dst,
        "ip6-dst",
        Ipv6Address.zero(),
        failure,
    );
    options.extensions_set = values.isset(keys.ipv6_exts);
    if (options.extensions_set) {
        const exts_text = values.getString(keys.ipv6_exts) orelse "";
        options.extensions_input = nz_net.dat.decodeInput(
            ctx.allocator,
            exts_text,
            .mixed,
        ) catch |decode_error| switch (decode_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                setInvalid(failure, "ip6-exts", exts_text);
                return error.Parse;
            },
        };
        options.extensions_owned = true;
    }
    return options;
}

/// 组包 IPv6 固定头 + 扩展链 + 上层载荷。
///
/// `forced_protocol` 非 null 时按 netwib `iphdr_set_proto` 语义改写扩展链
/// 末层 next header（无扩展时改写固定头）。返回从 IPv6 头开始的字节。
pub fn encodeIpPacket(
    allocator: std.mem.Allocator,
    options: *HeaderOptions,
    upper_payload: []const u8,
    forced_protocol: ?u8,
    failure: ?*Fail,
) error{ Encode, OutOfMemory }![]u8 {
    var next_header: u8 = undefined;
    var extension_bytes: []const u8 = &.{};
    if (options.extensions_set) {
        if (options.extensions_input.len == 0) {
            if (failure) |f| f.* = .{ .operation_failed = "ip6exts" };
            return error.Encode;
        }
        extension_bytes = options.extensions_input[1..];
        if (extension_bytes.len % 4 != 0) {
            if (failure) |f| f.* = .{ .operation_failed = "ip6exts alignment" };
            return error.Encode;
        }
        var fixed_next_header = options.extensions_input[0];
        if (forced_protocol) |protocol| {
            nz_net.pkt.setIpv6UpperProtocol(
                &fixed_next_header,
                options.extensions_input[1..],
                protocol,
            ) catch {
                if (failure) |f| f.* = .{ .operation_failed = "ip6exts chain" };
                return error.Encode;
            };
        }
        next_header = fixed_next_header;
    } else {
        next_header = forced_protocol orelse options.protocol;
    }

    const payload_len = std.math.add(
        usize,
        extension_bytes.len,
        upper_payload.len,
    ) catch return error.Encode;
    const payload = allocator.alloc(u8, payload_len) catch return error.OutOfMemory;
    defer allocator.free(payload);
    @memcpy(payload[0..extension_bytes.len], extension_bytes);
    @memcpy(payload[extension_bytes.len..], upper_payload);

    const ipv6 = Ipv6Packet{
        .traffic_class = options.traffic_class,
        .flow_label = options.flow_label,
        .next_header = next_header,
        .hop_limit = options.hop_limit,
        .source = options.source,
        .destination = options.destination,
        .payload = payload,
        .payload_length = null,
    };
    const ip_bytes = ipv6.encode(allocator) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return error.Encode;
    };

    return ip_bytes;
}

/// 组包 Ethernet + IPv6 + 上层载荷。
///
/// `forced_protocol` 语义同 [`encodeIpPacket`]。返回完整 Ethernet 帧。
pub fn encodeLinkPacket(
    allocator: std.mem.Allocator,
    options: *HeaderOptions,
    upper_payload: []const u8,
    forced_protocol: ?u8,
    failure: ?*Fail,
) error{ Encode, OutOfMemory }![]u8 {
    const ip_bytes = try encodeIpPacket(
        allocator,
        options,
        upper_payload,
        forced_protocol,
        failure,
    );
    defer allocator.free(ip_bytes);

    const frame = EthernetFrame{
        .destination = options.eth_dst,
        .source = options.eth_src,
        .ether_type = .ipv6,
    };
    return frame.encodeWithPayload(allocator, ip_bytes) catch {
        if (failure) |f| f.* = .{ .operation_failed = "packet encode" };
        return error.Encode;
    };
}

fn parseEthernetOption(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: EthernetAddress,
    failure: ?*Fail,
) ParseError!EthernetAddress {
    if (!values.isset(key)) return default_value;
    const text = values.getString(key).?;
    return nz_net.net.ethernet.parseEthernetAddress(text) catch {
        setInvalid(failure, field, text);
        return error.Parse;
    };
}

fn parseIpv6Option(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: Ipv6Address,
    failure: ?*Fail,
) ParseError!Ipv6Address {
    if (!values.isset(key)) return default_value;
    const text = values.getString(key).?;
    return Ipv6Address.parse(text) catch {
        setInvalid(failure, field, text);
        return error.Parse;
    };
}

fn parseU8Default(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    default_value: u8,
    failure: ?*Fail,
) ParseError!u8 {
    const raw = values.getU32(key) orelse default_value;
    if (raw > std.math.maxInt(u8)) {
        setInvalid(failure, field, "expected 0-255");
        return error.Parse;
    }
    return @intCast(raw);
}

fn parseOptionalU16(
    values: *const nz_arg.ParsedArgs,
    key: u8,
    field: []const u8,
    failure: ?*Fail,
) ParseError!?u16 {
    if (!values.isset(key)) return null;
    const raw = values.getU32(key).?;
    if (raw > std.math.maxInt(u16)) {
        setInvalid(failure, field, "expected 0-65535");
        return error.Parse;
    }
    return @intCast(raw);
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
