//! 网卡捕获过滤器：pcap 常用子集的纯 Zig 编译器（方案 A）。
//!
//! 语法子集（大小写不敏感）：
//! - 协议：`ip`、`ip6`、`arp`、`rarp`、`tcp`、`udp`、`icmp`、`icmp6`
//! - 地址：`[src|dst] host A.B.C.D` / IPv6、`[src|dst] net A.B.C.D/n` /
//!   IPv6 CIDR
//! - 端口：`[src|dst] port N`、`[src|dst] portrange A-B`（IPv4 或 IPv6
//!   TCP/UDP；IPv6 最多追踪 4 个 Hop-by-Hop/Routing/Destination/AH 扩展头）
//! - 长度：`len <op> N`、`less N`（`<=`）、`greater N`（`>=`），`N` 为常量
//! - 字节：`byte offset (=|==|<|>) value`，按帧内字节偏移读取单字节
//! - 载荷：`ether|ip|ip6[expr(:size)] relop expr`；索引/宽度与比较两侧
//!   都支持常量、`len`、嵌套访问器、括号及 `+ - * / % & | ^ << >>` 算术
//! - 以太网：`ether [src|dst] host aa:bb:cc:dd:ee:ff`
//! - 组合：`and`/`&&`、`or`/`||`、`not`/`!`、括号
//!
//! 编译为经典 BPF 指令（Linux `SO_ATTACH_FILTER` / macOS `BIOCSETF` 共用）。
//! 端口名可来自注入服务表或系统 `/etc/services`；超出子集（`tcp[...]`/
//! `udp[...]`、`protochain` 等）返回 `Unsupported`，显式报错而非静默降级。
//! `matches` 为解释器，供测试与假通道预过滤使用。

const std = @import("std");
const err = @import("../err.zig");
const ip = @import("../net/ip.zig");
const ethernet = @import("../net/ethernet.zig");

/// 经典 BPF 指令（linux/filter.h 的 `struct sock_filter` 布局）。
pub const Insn = extern struct {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
};

/// 编译产物（调用方负责 `deinit`）。
pub const Program = struct {
    allocator: std.mem.Allocator,
    insns: []Insn,

    /// 释放指令内存。
    pub fn deinit(self: *Program) void {
        self.allocator.free(self.insns);
    }
};

/// 编译错误。
pub const CompileError = error{
    /// 语法或字面量非法。
    InvalidFilter,
    /// 超出子集（显式拒绝）。
    Unsupported,
    /// 内存不足。
    OutOfMemory,
};

// 经典 BPF 编码（net/bpf.h）。
const BPF_LD: u16 = 0x00;
const BPF_LDX: u16 = 0x01;
const BPF_ST: u16 = 0x02;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_MISC: u16 = 0x07;
const BPF_W: u16 = 0x00;
const BPF_H: u16 = 0x08;
const BPF_B: u16 = 0x10;
const BPF_IMM: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_IND: u16 = 0x40;
const BPF_MEM: u16 = 0x60;
const BPF_LEN: u16 = 0x80;
const BPF_ADD: u16 = 0x00;
const BPF_SUB: u16 = 0x10;
const BPF_MUL: u16 = 0x20;
const BPF_DIV: u16 = 0x30;
const BPF_OR: u16 = 0x40;
const BPF_AND: u16 = 0x50;
const BPF_LSH: u16 = 0x60;
const BPF_RSH: u16 = 0x70;
const BPF_NEG: u16 = 0x80;
const BPF_MOD: u16 = 0x90;
const BPF_XOR: u16 = 0xa0;
const BPF_X: u16 = 0x08;
const BPF_JA: u16 = 0x00;
const BPF_JEQ: u16 = 0x10;
const BPF_JGT: u16 = 0x20;
const BPF_JGE: u16 = 0x30;
const BPF_K: u16 = 0x00;
const BPF_TAX: u16 = 0x00;
const BPF_TXA: u16 = 0x80;

const ethertype_ip4: u16 = 0x0800;
const ethertype_arp: u16 = 0x0806;
const ethertype_ip6: u16 = 0x86dd;
const ethertype_rarp: u16 = 0x8035;

/// `/etc/services` 中 TCP/UDP 端口名条目。
pub const ServiceEntry = struct {
    /// 主名或别名。
    name: []const u8,
    /// 端口号。
    port: u16,
    /// 传输协议号（6=TCP，17=UDP）。
    protocol: u8,
};

const default_services = [_]ServiceEntry{
    .{ .name = "ftp-data", .port = 20, .protocol = 6 },
    .{ .name = "ftp", .port = 21, .protocol = 6 },
    .{ .name = "ssh", .port = 22, .protocol = 6 },
    .{ .name = "telnet", .port = 23, .protocol = 6 },
    .{ .name = "smtp", .port = 25, .protocol = 6 },
    .{ .name = "domain", .port = 53, .protocol = 6 },
    .{ .name = "domain", .port = 53, .protocol = 17 },
    .{ .name = "bootps", .port = 67, .protocol = 17 },
    .{ .name = "bootpc", .port = 68, .protocol = 17 },
    .{ .name = "tftp", .port = 69, .protocol = 17 },
    .{ .name = "http", .port = 80, .protocol = 6 },
    .{ .name = "www", .port = 80, .protocol = 6 },
    .{ .name = "pop3", .port = 110, .protocol = 6 },
    .{ .name = "ntp", .port = 123, .protocol = 17 },
    .{ .name = "imap", .port = 143, .protocol = 6 },
    .{ .name = "snmp", .port = 161, .protocol = 17 },
    .{ .name = "snmptrap", .port = 162, .protocol = 17 },
    .{ .name = "bgp", .port = 179, .protocol = 6 },
    .{ .name = "ldap", .port = 389, .protocol = 6 },
    .{ .name = "ldap", .port = 389, .protocol = 17 },
    .{ .name = "https", .port = 443, .protocol = 6 },
    .{ .name = "syslog", .port = 514, .protocol = 17 },
    .{ .name = "ldaps", .port = 636, .protocol = 6 },
    .{ .name = "submission", .port = 587, .protocol = 6 },
    .{ .name = "imaps", .port = 993, .protocol = 6 },
    .{ .name = "pop3s", .port = 995, .protocol = 6 },
    .{ .name = "openvpn", .port = 1194, .protocol = 17 },
};

const Dir = enum { any, src, dst };

const MacValue = struct {
    high: u32, // 前 4 字节
    low: u16, // 后 2 字节
};

const Ipv6Match = struct {
    address: ip.Ipv6Address,
    prefix_len: u8,
    dir: Dir,
};

const PortBinding = struct {
    port: u16,
    protocol: ?u8 = null,
};

const RelOp = enum { lt, le, gt, ge, eq, ne };

const LengthCheck = struct {
    op: RelOp,
    value: u32,
};

const ByteCheck = struct {
    offset: u32,
    op: RelOp,
    value: u32,
};

const PacketAccessLayer = enum { ether, ip, ip6 };

const AccessArithOp = enum {
    add,
    sub,
    mul,
    div,
    mod,
    and_,
    or_,
    xor,
    lsh,
    rsh,
};

const ArithProgram = struct {
    nodes: []const ArithNode,
};

const ArithAccess = struct {
    layer: PacketAccessLayer,
    width: u8,
    offset: *const ArithProgram,
};

const ArithNode = union(enum) {
    constant: u32,
    length,
    access: ArithAccess,
    negate,
    binary: AccessArithOp,
};

const ArithComparison = struct {
    left: *const ArithProgram,
    op: RelOp,
    right: *const ArithProgram,
};

const Pred = struct {
    ether_type: ?u16 = null,
    ip_proto: ?u8 = null,
    /// true 表示 icmp6（需 ip6 + proto 58）。
    icmp6: bool = false,
    host: ?struct { value: u32, dir: Dir } = null,
    net: ?struct { network: u32, mask: u32, dir: Dir } = null,
    ipv6_host: ?Ipv6Match = null,
    ipv6_net: ?Ipv6Match = null,
    mac: ?struct { value: MacValue, dir: Dir } = null,
    port: ?struct { value: u16, protocol: ?u8 = null, dir: Dir } = null,
    port_range: ?struct {
        low: u16,
        high: u16,
        protocol: ?u8 = null,
        dir: Dir,
    } = null,
    length: ?LengthCheck = null,
    byte_check: ?ByteCheck = null,
    arithmetic: ?ArithComparison = null,
};

const Expr = union(enum) {
    pred: Pred,
    and_: struct { left: *Expr, right: *Expr },
    or_: struct { left: *Expr, right: *Expr },
    not_: *Expr,
};

// ---------------------------------------------------------------- 词法

const TokenKind = enum { word, lparen, rparen, and_, or_, not_ };

const Token = struct {
    kind: TokenKind,
    text: []const u8 = "",
};

fn tokenize(allocator: std.mem.Allocator, text: []const u8) CompileError![]Token {
    var tokens: std.ArrayList(Token) = .empty;
    errdefer tokens.deinit(allocator);
    var index: usize = 0;
    while (index < text.len) {
        const ch = text[index];
        switch (ch) {
            ' ', '\t', '\r', '\n' => index += 1,
            '(' => {
                tokens.append(allocator, .{ .kind = .lparen }) catch return error.OutOfMemory;
                index += 1;
            },
            ')' => {
                tokens.append(allocator, .{ .kind = .rparen }) catch return error.OutOfMemory;
                index += 1;
            },
            '!' => {
                if (index + 1 < text.len and text[index + 1] == '=') {
                    tokens.append(allocator, .{
                        .kind = .word,
                        .text = text[index .. index + 2],
                    }) catch return error.OutOfMemory;
                    index += 2;
                } else {
                    tokens.append(allocator, .{ .kind = .not_ }) catch
                        return error.OutOfMemory;
                    index += 1;
                }
            },
            '=', '<', '>' => {
                const start = index;
                index += 1;
                if (index < text.len and
                    (text[index] == '=' or text[index] == '<' or text[index] == '>'))
                {
                    index += 1;
                }
                tokens.append(allocator, .{
                    .kind = .word,
                    .text = text[start..index],
                }) catch return error.OutOfMemory;
            },
            '&' => {
                if (index + 1 < text.len and text[index + 1] == '&') {
                    tokens.append(allocator, .{ .kind = .and_ }) catch
                        return error.OutOfMemory;
                    index += 2;
                } else {
                    tokens.append(allocator, .{
                        .kind = .word,
                        .text = text[index .. index + 1],
                    }) catch return error.OutOfMemory;
                    index += 1;
                }
            },
            '|' => {
                if (index + 1 < text.len and text[index + 1] == '|') {
                    tokens.append(allocator, .{ .kind = .or_ }) catch
                        return error.OutOfMemory;
                    index += 2;
                } else {
                    tokens.append(allocator, .{
                        .kind = .word,
                        .text = text[index .. index + 1],
                    }) catch return error.OutOfMemory;
                    index += 1;
                }
            },
            else => {
                const start = index;
                var bracket_depth: usize = 0;
                while (index < text.len) : (index += 1) {
                    const c = text[index];
                    if (bracket_depth > 0) {
                        if (c == '[') {
                            bracket_depth += 1;
                        } else if (c == ']') {
                            bracket_depth -= 1;
                        }
                        continue;
                    }
                    if (c == '[') {
                        bracket_depth = 1;
                        continue;
                    }
                    if (c == ' ' or c == '\t' or c == '\r' or c == '\n' or
                        c == '(' or c == ')' or c == '&' or c == '|' or c == '!' or
                        c == '=' or c == '<' or c == '>') break;
                }
                const word = text[start..index];
                const kind: TokenKind = if (std.ascii.eqlIgnoreCase(word, "and"))
                    .and_
                else if (std.ascii.eqlIgnoreCase(word, "or"))
                    .or_
                else if (std.ascii.eqlIgnoreCase(word, "not"))
                    .not_
                else
                    .word;
                tokens.append(allocator, .{ .kind = kind, .text = word }) catch
                    return error.OutOfMemory;
            },
        }
    }
    return tokens.toOwnedSlice(allocator) catch error.OutOfMemory;
}

// ---------------------------------------------------------------- 语法

const Parser = struct {
    allocator: std.mem.Allocator,
    tokens: []const Token,
    services: []const ServiceEntry,
    index: usize = 0,

    fn peek(self: *Parser) ?Token {
        if (self.index >= self.tokens.len) return null;
        return self.tokens[self.index];
    }

    fn next(self: *Parser) ?Token {
        const token = self.peek() orelse return null;
        self.index += 1;
        return token;
    }

    fn isWord(self: *Parser, text: []const u8) bool {
        const token = self.peek() orelse return false;
        return token.kind == .word and std.ascii.eqlIgnoreCase(token.text, text);
    }

    fn parseOr(self: *Parser) CompileError!*Expr {
        var left = try self.parseAnd();
        while (true) {
            const token = self.peek() orelse break;
            if (token.kind != .or_) break;
            _ = self.next();
            const right = try self.parseAnd();
            const node = self.allocator.create(Expr) catch return error.OutOfMemory;
            node.* = .{ .or_ = .{ .left = left, .right = right } };
            left = node;
        }
        return left;
    }

    fn parseAnd(self: *Parser) CompileError!*Expr {
        var left = try self.parseNot();
        while (true) {
            const token = self.peek() orelse break;
            if (token.kind != .and_) break;
            _ = self.next();
            const right = try self.parseNot();
            const node = self.allocator.create(Expr) catch return error.OutOfMemory;
            node.* = .{ .and_ = .{ .left = left, .right = right } };
            left = node;
        }
        return left;
    }

    fn parseNot(self: *Parser) CompileError!*Expr {
        const token = self.peek() orelse return error.InvalidFilter;
        if (token.kind == .not_) {
            _ = self.next();
            const inner = try self.parseNot();
            const node = self.allocator.create(Expr) catch return error.OutOfMemory;
            node.* = .{ .not_ = inner };
            return node;
        }
        return self.parsePrimary();
    }

    fn parsePrimary(self: *Parser) CompileError!*Expr {
        const start = self.index;
        const token = self.next() orelse return error.InvalidFilter;
        if (token.kind == .lparen) {
            self.index = start;
            if (try self.tryParseArithmeticComparison()) |comparison| {
                const node = self.allocator.create(Expr) catch
                    return error.OutOfMemory;
                node.* = .{ .pred = .{ .arithmetic = comparison } };
                return node;
            }
            self.index = start + 1;
            const inner = try self.parseOr();
            const close = self.next() orelse return error.InvalidFilter;
            if (close.kind != .rparen) return error.InvalidFilter;
            return inner;
        }
        if (token.kind != .word) return error.InvalidFilter;
        if (std.mem.indexOfScalar(u8, token.text, '[') != null) {
            self.index = start;
            const comparison = try self.parseArithmeticComparison();
            const node = self.allocator.create(Expr) catch
                return error.OutOfMemory;
            node.* = .{ .pred = .{ .arithmetic = comparison } };
            return node;
        }
        const pred = try self.parsePredicate(token.text);
        const node = self.allocator.create(Expr) catch return error.OutOfMemory;
        node.* = .{ .pred = pred };
        return node;
    }

    fn parsePredicate(self: *Parser, first: []const u8) CompileError!Pred {
        var pred = Pred{};
        var direction: Dir = .any;
        var ether_mode = false;
        var current = first;
        while (true) {
            if (std.ascii.eqlIgnoreCase(current, "src")) {
                direction = .src;
            } else if (std.ascii.eqlIgnoreCase(current, "dst")) {
                direction = .dst;
            } else if (std.ascii.eqlIgnoreCase(current, "ether")) {
                ether_mode = true;
            } else if (std.ascii.eqlIgnoreCase(current, "ip")) {
                try setEtherType(&pred, ethertype_ip4);
            } else if (std.ascii.eqlIgnoreCase(current, "ip6")) {
                try setEtherType(&pred, ethertype_ip6);
            } else if (std.ascii.eqlIgnoreCase(current, "arp")) {
                try setEtherType(&pred, ethertype_arp);
            } else if (std.ascii.eqlIgnoreCase(current, "rarp")) {
                try setEtherType(&pred, ethertype_rarp);
            } else if (std.ascii.eqlIgnoreCase(current, "tcp")) {
                try setDualStackProtocol(&pred, 6);
            } else if (std.ascii.eqlIgnoreCase(current, "udp")) {
                try setDualStackProtocol(&pred, 17);
            } else if (std.ascii.eqlIgnoreCase(current, "icmp")) {
                try setIpv4Protocol(&pred, 1);
            } else if (std.ascii.eqlIgnoreCase(current, "icmp6")) {
                if (pred.ip_proto != null or pred.icmp6) {
                    return error.Unsupported;
                }
                try setEtherType(&pred, ethertype_ip6);
                pred.icmp6 = true;
            } else if (std.ascii.eqlIgnoreCase(current, "len")) {
                const op_token = self.next() orelse return error.InvalidFilter;
                if (op_token.kind != .word) return error.InvalidFilter;
                const op = parseRelOp(op_token.text) orelse {
                    if (isArithmeticOperator(op_token.text)) return error.Unsupported;
                    return error.InvalidFilter;
                };
                const value_token = self.next() orelse return error.InvalidFilter;
                if (value_token.kind != .word) return error.InvalidFilter;
                const value = parseLengthConstant(value_token.text) orelse
                    return error.InvalidFilter;
                pred.length = .{ .op = op, .value = value };
            } else if (std.ascii.eqlIgnoreCase(current, "less")) {
                const value_token = self.next() orelse return error.InvalidFilter;
                if (value_token.kind != .word) return error.InvalidFilter;
                const value = parseLengthConstant(value_token.text) orelse
                    return error.InvalidFilter;
                pred.length = .{ .op = .le, .value = value };
            } else if (std.ascii.eqlIgnoreCase(current, "greater")) {
                const value_token = self.next() orelse return error.InvalidFilter;
                if (value_token.kind != .word) return error.InvalidFilter;
                const value = parseLengthConstant(value_token.text) orelse
                    return error.InvalidFilter;
                pred.length = .{ .op = .ge, .value = value };
            } else if (std.ascii.eqlIgnoreCase(current, "byte")) {
                const offset_token = self.next() orelse return error.InvalidFilter;
                if (offset_token.kind != .word) return error.InvalidFilter;
                const offset = parseLengthConstant(offset_token.text) orelse
                    return error.InvalidFilter;
                const op_token = self.next() orelse return error.InvalidFilter;
                if (op_token.kind != .word) return error.InvalidFilter;
                const op = parseRelOp(op_token.text) orelse return error.InvalidFilter;
                if (op != .eq and op != .lt and op != .gt) {
                    return error.InvalidFilter;
                }
                const value_token = self.next() orelse return error.InvalidFilter;
                if (value_token.kind != .word) return error.InvalidFilter;
                const value = parseLengthConstant(value_token.text) orelse
                    return error.InvalidFilter;
                pred.byte_check = .{
                    .offset = offset,
                    .op = op,
                    .value = value,
                };
            } else if (std.ascii.eqlIgnoreCase(current, "host")) {
                const value = self.next() orelse return error.InvalidFilter;
                if (value.kind != .word) return error.InvalidFilter;
                if (ether_mode) {
                    const mac = ethernet.parseEthernetAddress(value.text) catch
                        return error.InvalidFilter;
                    pred.mac = .{ .value = macValue(mac), .dir = direction };
                } else if (std.mem.indexOfScalar(u8, value.text, ':') != null) {
                    try setEtherType(&pred, ethertype_ip6);
                    const address = ip.Ipv6Address.parse(value.text) catch
                        return error.InvalidFilter;
                    pred.ipv6_host = .{
                        .address = address,
                        .prefix_len = 128,
                        .dir = direction,
                    };
                } else {
                    try setEtherType(&pred, ethertype_ip4);
                    const address = ip.Ipv4Address.parse(value.text) catch
                        return error.InvalidFilter;
                    pred.host = .{ .value = address.toU32(), .dir = direction };
                }
            } else if (std.ascii.eqlIgnoreCase(current, "net")) {
                const value = self.next() orelse return error.InvalidFilter;
                if (value.kind != .word) return error.InvalidFilter;
                if (std.mem.indexOfScalar(u8, value.text, ':') != null) {
                    try setEtherType(&pred, ethertype_ip6);
                    const net = try parseIpv6Net(value.text);
                    pred.ipv6_net = .{
                        .address = net.address,
                        .prefix_len = net.prefix_len,
                        .dir = direction,
                    };
                } else {
                    try setEtherType(&pred, ethertype_ip4);
                    const net = try parseNet(value.text);
                    pred.net = .{ .network = net.network, .mask = net.mask, .dir = direction };
                }
            } else if (std.ascii.eqlIgnoreCase(current, "port")) {
                const value = self.next() orelse return error.InvalidFilter;
                if (value.kind != .word) return error.InvalidFilter;
                const port = try parsePortValue(value.text, self.services);
                pred.port = .{
                    .value = port.port,
                    .protocol = port.protocol,
                    .dir = direction,
                };
            } else if (std.ascii.eqlIgnoreCase(current, "portrange")) {
                const value = self.next() orelse return error.InvalidFilter;
                if (value.kind != .word) return error.InvalidFilter;
                const range = try parsePortRangeValue(value.text, self.services);
                pred.port_range = .{
                    .low = range.low,
                    .high = range.high,
                    .protocol = range.protocol,
                    .dir = direction,
                };
            } else if (std.mem.indexOfScalar(u8, current, ':') != null and ether_mode) {
                const mac = ethernet.parseEthernetAddress(current) catch
                    return error.InvalidFilter;
                pred.mac = .{ .value = macValue(mac), .dir = direction };
            } else if (isUnsupportedKeyword(current)) {
                return error.Unsupported;
            } else {
                return error.InvalidFilter;
            }
            const token = self.peek() orelse break;
            if (token.kind != .word) break;
            current = token.text;
            _ = self.next();
        }
        if (pred.port != null or pred.port_range != null) {
            if (pred.icmp6) return error.Unsupported;
            if (pred.ip_proto) |protocol| {
                if (protocol != 6 and protocol != 17) {
                    return error.Unsupported;
                }
                const port_protocol = if (pred.port) |port|
                    port.protocol
                else
                    pred.port_range.?.protocol;
                if (port_protocol) |required| {
                    if (required != protocol) return error.InvalidFilter;
                }
            }
            if (pred.ether_type) |ether_type| {
                if (ether_type != ethertype_ip4 and ether_type != ethertype_ip6) {
                    return error.Unsupported;
                }
            }
        }
        if (pred.host == null and pred.net == null and pred.mac == null and
            pred.ipv6_host == null and pred.ipv6_net == null and
            pred.port == null and pred.port_range == null and pred.ip_proto == null and
            pred.length == null and pred.byte_check == null and
            pred.arithmetic == null and !pred.icmp6 and pred.ether_type == null)
        {
            return error.InvalidFilter;
        }
        return pred;
    }

    fn tryParseArithmeticComparison(
        self: *Parser,
    ) CompileError!?ArithComparison {
        const start = self.index;
        const comparison = self.parseArithmeticComparison() catch |parse_error|
            switch (parse_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    self.index = start;
                    return null;
                },
            };
        if (self.peek()) |token| {
            if (token.kind != .and_ and token.kind != .or_ and
                token.kind != .rparen)
            {
                self.index = start;
                return null;
            }
        }
        return comparison;
    }

    fn parseArithmeticComparison(
        self: *Parser,
    ) CompileError!ArithComparison {
        var left: std.ArrayList(ArithNode) = .empty;
        try self.parseArithOr(&left);
        const op_token = self.next() orelse return error.InvalidFilter;
        if (op_token.kind != .word) return error.InvalidFilter;
        const op = parseRelOp(op_token.text) orelse return error.InvalidFilter;
        var right: std.ArrayList(ArithNode) = .empty;
        try self.parseArithOr(&right);
        return .{
            .left = try self.finishArithProgram(&left),
            .op = op,
            .right = try self.finishArithProgram(&right),
        };
    }

    fn parseArithProgram(
        self: *Parser,
    ) CompileError!*const ArithProgram {
        var nodes: std.ArrayList(ArithNode) = .empty;
        try self.parseArithOr(&nodes);
        if (self.next() != null) return error.InvalidFilter;
        return self.finishArithProgram(&nodes);
    }

    fn finishArithProgram(
        self: *Parser,
        nodes: *std.ArrayList(ArithNode),
    ) CompileError!*const ArithProgram {
        if (nodes.items.len == 0) return error.InvalidFilter;
        const owned = nodes.toOwnedSlice(self.allocator) catch
            return error.OutOfMemory;
        const program = self.allocator.create(ArithProgram) catch
            return error.OutOfMemory;
        program.* = .{ .nodes = owned };
        return program;
    }

    fn appendArithNode(
        self: *Parser,
        nodes: *std.ArrayList(ArithNode),
        node: ArithNode,
    ) CompileError!void {
        nodes.append(self.allocator, node) catch return error.OutOfMemory;
    }

    fn consumeArithOp(self: *Parser, wanted: AccessArithOp) bool {
        const token = self.peek() orelse return false;
        if (token.kind != .word) return false;
        const op = accessOpFromText(token.text) orelse return false;
        if (op != wanted) return false;
        _ = self.next();
        return true;
    }

    fn consumeArithShift(self: *Parser) ?AccessArithOp {
        if (self.consumeArithOp(.lsh)) return .lsh;
        if (self.consumeArithOp(.rsh)) return .rsh;
        return null;
    }

    fn parseArithOr(
        self: *Parser,
        nodes: *std.ArrayList(ArithNode),
    ) CompileError!void {
        try self.parseArithXor(nodes);
        while (self.consumeArithOp(.or_)) {
            try self.parseArithXor(nodes);
            try self.appendArithNode(nodes, .{ .binary = .or_ });
        }
    }

    fn parseArithXor(
        self: *Parser,
        nodes: *std.ArrayList(ArithNode),
    ) CompileError!void {
        try self.parseArithAnd(nodes);
        while (self.consumeArithOp(.xor)) {
            try self.parseArithAnd(nodes);
            try self.appendArithNode(nodes, .{ .binary = .xor });
        }
    }

    fn parseArithAnd(
        self: *Parser,
        nodes: *std.ArrayList(ArithNode),
    ) CompileError!void {
        try self.parseArithShift(nodes);
        while (self.consumeArithOp(.and_)) {
            try self.parseArithShift(nodes);
            try self.appendArithNode(nodes, .{ .binary = .and_ });
        }
    }

    fn parseArithShift(
        self: *Parser,
        nodes: *std.ArrayList(ArithNode),
    ) CompileError!void {
        try self.parseArithAdd(nodes);
        while (self.consumeArithShift()) |op| {
            try self.parseArithAdd(nodes);
            try self.appendArithNode(nodes, .{ .binary = op });
        }
    }

    fn parseArithAdd(
        self: *Parser,
        nodes: *std.ArrayList(ArithNode),
    ) CompileError!void {
        try self.parseArithMul(nodes);
        while (true) {
            const op: AccessArithOp = if (self.consumeArithOp(.add))
                .add
            else if (self.consumeArithOp(.sub))
                .sub
            else
                break;
            try self.parseArithMul(nodes);
            try self.appendArithNode(nodes, .{ .binary = op });
        }
    }

    fn parseArithMul(
        self: *Parser,
        nodes: *std.ArrayList(ArithNode),
    ) CompileError!void {
        try self.parseArithUnary(nodes);
        while (true) {
            const op: AccessArithOp = if (self.consumeArithOp(.mul))
                .mul
            else if (self.consumeArithOp(.div))
                .div
            else if (self.consumeArithOp(.mod))
                .mod
            else
                break;
            try self.parseArithUnary(nodes);
            try self.appendArithNode(nodes, .{ .binary = op });
        }
    }

    fn parseArithUnary(
        self: *Parser,
        nodes: *std.ArrayList(ArithNode),
    ) CompileError!void {
        if (self.peek()) |token| {
            if (token.kind == .word and std.mem.eql(u8, token.text, "+")) {
                _ = self.next();
                return self.parseArithUnary(nodes);
            }
            if (token.kind == .word and std.mem.eql(u8, token.text, "-")) {
                _ = self.next();
                try self.parseArithUnary(nodes);
                return self.appendArithNode(nodes, .negate);
            }
        }
        return self.parseArithPrimary(nodes);
    }

    fn parseArithPrimary(
        self: *Parser,
        nodes: *std.ArrayList(ArithNode),
    ) CompileError!void {
        const token = self.next() orelse return error.InvalidFilter;
        if (token.kind == .lparen) {
            try self.parseArithOr(nodes);
            const close = self.next() orelse return error.InvalidFilter;
            if (close.kind != .rparen) return error.InvalidFilter;
            return;
        }
        if (token.kind != .word) return error.InvalidFilter;
        if (std.mem.eql(u8, token.text, "len")) {
            return self.appendArithNode(nodes, .length);
        }
        if (std.mem.indexOfScalar(u8, token.text, '[') != null) {
            const access = try parseAccessorLeaf(self.allocator, token.text);
            return self.appendArithNode(nodes, .{ .access = access });
        }
        if (evalConstantExpr(token.text)) |constant| {
            return self.appendArithNode(nodes, .{ .constant = constant });
        } else |eval_error| switch (eval_error) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        }
        if (containsArithmeticSyntax(token.text)) {
            const subtokens = try tokenizeArith(self.allocator, token.text);
            var sub = Parser{
                .allocator = self.allocator,
                .tokens = subtokens,
                .services = self.services,
            };
            const program = try sub.parseArithProgram();
            nodes.appendSlice(self.allocator, program.nodes) catch
                return error.OutOfMemory;
            return;
        }
        return error.InvalidFilter;
    }
};

fn setEtherType(pred: *Pred, value: u16) CompileError!void {
    if (pred.ether_type) |existing| {
        if (existing != value) return error.Unsupported;
    }
    if (pred.icmp6 and value != ethertype_ip6) return error.Unsupported;
    if (pred.ip_proto) |protocol| {
        if (value != ethertype_ip4 and value != ethertype_ip6) {
            return error.Unsupported;
        }
        if (value == ethertype_ip6 and protocol != 6 and protocol != 17) {
            return error.Unsupported;
        }
    }
    pred.ether_type = value;
}

fn setIpv4Protocol(pred: *Pred, protocol: u8) CompileError!void {
    if (pred.ip_proto) |existing| {
        if (existing != protocol) return error.Unsupported;
    }
    if (pred.icmp6) return error.Unsupported;
    try setEtherType(pred, ethertype_ip4);
    pred.ip_proto = protocol;
}

fn setDualStackProtocol(pred: *Pred, protocol: u8) CompileError!void {
    if (pred.icmp6) return error.Unsupported;
    if (pred.ip_proto) |existing| {
        if (existing != protocol) return error.Unsupported;
    }
    if (pred.ether_type) |existing| {
        if (existing != ethertype_ip4 and existing != ethertype_ip6) {
            return error.Unsupported;
        }
    }
    pred.ip_proto = protocol;
}

fn isUnsupportedKeyword(word: []const u8) bool {
    if (std.mem.indexOfScalar(u8, word, '[') != null) return true;
    const keywords = [_][]const u8{
        "proto",     "protochain", "vlan",         "mpls",   "gateway", "netmask",
        "broadcast", "multicast",  "ip broadcast", "pppoes", "pppoed",  "inbound",
        "outbound",  "ifindex",    "llc",          "atalk",  "decnet",
    };
    for (keywords) |keyword| {
        if (std.ascii.eqlIgnoreCase(word, keyword)) return true;
    }
    return false;
}

fn parseRelOp(text: []const u8) ?RelOp {
    if (std.mem.eql(u8, text, "=") or std.mem.eql(u8, text, "==")) return .eq;
    if (std.mem.eql(u8, text, "!=")) return .ne;
    if (std.mem.eql(u8, text, "<")) return .lt;
    if (std.mem.eql(u8, text, "<=")) return .le;
    if (std.mem.eql(u8, text, ">")) return .gt;
    if (std.mem.eql(u8, text, ">=")) return .ge;
    return null;
}

fn isArithmeticOperator(text: []const u8) bool {
    const operators = [_][]const u8{
        "+", "-", "*", "/", "%", "^", "&", "|", "<<", ">>",
    };
    for (operators) |operator| {
        if (std.mem.eql(u8, text, operator)) return true;
    }
    return false;
}

fn parseLengthConstant(text: []const u8) ?u32 {
    if (text.len == 0) return null;
    var radix: u8 = 10;
    var digits = text;
    if (text.len >= 2 and text[0] == '0') {
        switch (text[1]) {
            'x', 'X' => {
                radix = 16;
                digits = text[2..];
            },
            'o', 'O' => {
                radix = 8;
                digits = text[2..];
            },
            'b', 'B' => {
                radix = 2;
                digits = text[2..];
            },
            else => {},
        }
    }
    if (digits.len == 0) return null;
    return std.fmt.parseInt(u32, digits, radix) catch null;
}

const ConstExprParser = struct {
    text: []const u8,
    index: usize = 0,

    fn parse(self: *ConstExprParser) CompileError!u32 {
        const value = try self.parseBinary(1);
        self.skipSpace();
        if (self.index != self.text.len) return error.InvalidFilter;
        return value;
    }

    fn parseBinary(self: *ConstExprParser, min_precedence: u8) CompileError!u32 {
        var left = try self.parseUnary();
        while (true) {
            self.skipSpace();
            const candidate = peekArithOperator(self.text, self.index) orelse break;
            const precedence = accessOpPrecedence(candidate.op);
            if (precedence < min_precedence) break;
            self.index += candidate.len;
            const right = try self.parseBinary(precedence + 1);
            left = try applyAccessOp(candidate.op, left, right);
        }
        return left;
    }

    fn parseUnary(self: *ConstExprParser) CompileError!u32 {
        self.skipSpace();
        if (self.index >= self.text.len) return error.InvalidFilter;
        const byte = self.text[self.index];
        if (byte == '+') {
            self.index += 1;
            return self.parseUnary();
        }
        if (byte == '-') {
            self.index += 1;
            return 0 -% try self.parseUnary();
        }
        if (byte == '(') {
            self.index += 1;
            const value = try self.parseBinary(1);
            self.skipSpace();
            if (self.index >= self.text.len or self.text[self.index] != ')') {
                return error.InvalidFilter;
            }
            self.index += 1;
            return value;
        }
        if (std.ascii.isAlphabetic(byte) or byte == '_') {
            return error.Unsupported;
        }
        return self.parseNumber();
    }

    fn parseNumber(self: *ConstExprParser) CompileError!u32 {
        self.skipSpace();
        if (self.index >= self.text.len or !std.ascii.isDigit(self.text[self.index])) {
            return error.InvalidFilter;
        }
        var radix: u8 = 10;
        var digits_start = self.index;
        if (self.text[self.index] == '0' and self.index + 1 < self.text.len) {
            switch (self.text[self.index + 1]) {
                'x', 'X' => {
                    radix = 16;
                    digits_start += 2;
                },
                'o', 'O' => {
                    radix = 8;
                    digits_start += 2;
                },
                'b', 'B' => {
                    radix = 2;
                    digits_start += 2;
                },
                else => {},
            }
        }
        self.index = digits_start;
        while (self.index < self.text.len and
            (std.ascii.isAlphanumeric(self.text[self.index]) or self.text[self.index] == '_'))
        {
            self.index += 1;
        }
        if (self.index == digits_start) return error.InvalidFilter;
        return std.fmt.parseInt(u32, self.text[digits_start..self.index], radix) catch
            return error.InvalidFilter;
    }

    fn skipSpace(self: *ConstExprParser) void {
        while (self.index < self.text.len) {
            switch (self.text[self.index]) {
                ' ', '\t', '\r', '\n' => self.index += 1,
                else => break,
            }
        }
    }
};

fn evalConstantExpr(text: []const u8) CompileError!u32 {
    var parser = ConstExprParser{ .text = text };
    return parser.parse();
}

fn accessOpFromText(text: []const u8) ?AccessArithOp {
    if (std.mem.eql(u8, text, "+")) return .add;
    if (std.mem.eql(u8, text, "-")) return .sub;
    if (std.mem.eql(u8, text, "*")) return .mul;
    if (std.mem.eql(u8, text, "/")) return .div;
    if (std.mem.eql(u8, text, "%")) return .mod;
    if (std.mem.eql(u8, text, "&")) return .and_;
    if (std.mem.eql(u8, text, "|")) return .or_;
    if (std.mem.eql(u8, text, "^")) return .xor;
    if (std.mem.eql(u8, text, "<<")) return .lsh;
    if (std.mem.eql(u8, text, ">>")) return .rsh;
    return null;
}

fn peekArithOperator(text: []const u8, index: usize) ?struct {
    op: AccessArithOp,
    len: u8,
} {
    if (index >= text.len) return null;
    if (index + 1 < text.len) {
        if (text[index] == '<' and text[index + 1] == '<') {
            return .{ .op = .lsh, .len = 2 };
        }
        if (text[index] == '>' and text[index + 1] == '>') {
            return .{ .op = .rsh, .len = 2 };
        }
    }
    const op = switch (text[index]) {
        '+' => AccessArithOp.add,
        '-' => .sub,
        '*' => .mul,
        '/' => .div,
        '%' => .mod,
        '&' => .and_,
        '|' => .or_,
        '^' => .xor,
        else => return null,
    };
    return .{ .op = op, .len = 1 };
}

fn accessOpPrecedence(op: AccessArithOp) u8 {
    return switch (op) {
        .or_ => 1,
        .xor => 2,
        .and_ => 3,
        .lsh, .rsh => 4,
        .add, .sub => 5,
        .mul, .div, .mod => 6,
    };
}

fn applyAccessOp(op: AccessArithOp, left: u32, right: u32) CompileError!u32 {
    return switch (op) {
        .add => left +% right,
        .sub => left -% right,
        .mul => left *% right,
        .div => if (right == 0) error.InvalidFilter else left / right,
        .mod => if (right == 0) error.InvalidFilter else left % right,
        .and_ => left & right,
        .or_ => left | right,
        .xor => left ^ right,
        .lsh => if (right >= 32) error.InvalidFilter else left << @intCast(right),
        .rsh => if (right >= 32) error.InvalidFilter else left >> @intCast(right),
    };
}

fn containsArithmeticSyntax(text: []const u8) bool {
    for (text) |byte| {
        switch (byte) {
            '+', '-', '*', '/', '%', '^', '&', '|', '<', '>' => return true,
            else => {},
        }
    }
    return false;
}

fn isArithWhitespace(byte: u8) bool {
    return byte == ' ' or byte == '\t' or byte == '\r' or byte == '\n';
}

fn isArithDelimiter(byte: u8) bool {
    return isArithWhitespace(byte) or byte == '(' or byte == ')' or
        byte == '+' or byte == '-' or byte == '*' or byte == '/' or
        byte == '%' or byte == '^' or byte == '&' or byte == '|' or
        byte == '<' or byte == '>' or byte == '=' or byte == '!';
}

fn tokenizeArith(
    allocator: std.mem.Allocator,
    text: []const u8,
) CompileError![]Token {
    var tokens: std.ArrayList(Token) = .empty;
    errdefer tokens.deinit(allocator);
    var index: usize = 0;
    while (index < text.len) {
        const byte = text[index];
        if (isArithWhitespace(byte)) {
            index += 1;
            continue;
        }
        if (byte == '(' or byte == ')') {
            tokens.append(allocator, .{
                .kind = if (byte == '(') .lparen else .rparen,
            }) catch return error.OutOfMemory;
            index += 1;
            continue;
        }
        if (isArithDelimiter(byte)) {
            var end = index + 1;
            if (end < text.len and
                (byte == '<' or byte == '>' or byte == '=' or byte == '!') and
                (text[end] == '=' or text[end] == '<' or text[end] == '>'))
            {
                end += 1;
            }
            tokens.append(allocator, .{
                .kind = .word,
                .text = text[index..end],
            }) catch return error.OutOfMemory;
            index = end;
            continue;
        }

        const start = index;
        var bracket_depth: usize = 0;
        while (index < text.len) {
            const current = text[index];
            if (bracket_depth > 0) {
                if (current == '[') {
                    bracket_depth += 1;
                } else if (current == ']') {
                    bracket_depth -= 1;
                }
                index += 1;
                continue;
            }
            if (current == '[') {
                bracket_depth = 1;
                index += 1;
                continue;
            }
            if (isArithDelimiter(current)) break;
            index += 1;
        }
        if (index == start) {
            index += 1;
        }
        tokens.append(allocator, .{
            .kind = .word,
            .text = text[start..index],
        }) catch return error.OutOfMemory;
    }
    return tokens.toOwnedSlice(allocator) catch error.OutOfMemory;
}

fn parseAccessorLeaf(
    allocator: std.mem.Allocator,
    text: []const u8,
) CompileError!ArithAccess {
    const open = std.mem.indexOfScalar(u8, text, '[') orelse
        return error.InvalidFilter;
    if (open == 0 or text.len < open + 2 or text[text.len - 1] != ']') {
        return error.InvalidFilter;
    }
    const layer: PacketAccessLayer = if (std.ascii.eqlIgnoreCase(text[0..open], "ether"))
        .ether
    else if (std.ascii.eqlIgnoreCase(text[0..open], "ip"))
        .ip
    else if (std.ascii.eqlIgnoreCase(text[0..open], "ip6"))
        .ip6
    else
        return error.Unsupported;

    const inner = text[open + 1 .. text.len - 1];
    if (inner.len == 0) return error.InvalidFilter;
    var colon: ?usize = null;
    var paren_depth: usize = 0;
    var bracket_depth: usize = 0;
    for (inner, 0..) |byte, index| {
        switch (byte) {
            '(' => paren_depth += 1,
            ')' => {
                if (paren_depth == 0) return error.InvalidFilter;
                paren_depth -= 1;
            },
            '[' => bracket_depth += 1,
            ']' => {
                if (bracket_depth == 0) return error.InvalidFilter;
                bracket_depth -= 1;
            },
            ':' => {
                if (paren_depth == 0 and bracket_depth == 0) {
                    if (colon != null) return error.InvalidFilter;
                    colon = index;
                }
            },
            else => {},
        }
    }
    if (paren_depth != 0 or bracket_depth != 0) return error.InvalidFilter;
    const offset_text = if (colon) |position| inner[0..position] else inner;
    if (offset_text.len == 0) return error.InvalidFilter;
    var width: u8 = 1;
    if (colon) |position| {
        const width_text = inner[position + 1 ..];
        if (width_text.len == 0) return error.InvalidFilter;
        const parsed_width = try evalConstantExpr(width_text);
        if (parsed_width != 1 and parsed_width != 2 and parsed_width != 4) {
            return error.InvalidFilter;
        }
        width = @intCast(parsed_width);
    }
    const offset_tokens = try tokenizeArith(allocator, offset_text);
    var offset_parser = Parser{
        .allocator = allocator,
        .tokens = offset_tokens,
        .services = &default_services,
    };
    return .{
        .layer = layer,
        .width = width,
        .offset = try offset_parser.parseArithProgram(),
    };
}

fn macValue(mac: ethernet.EthernetAddress) MacValue {
    return .{
        .high = std.mem.readInt(u32, mac.octets[0..4], .big),
        .low = std.mem.readInt(u16, mac.octets[4..6], .big),
    };
}

fn parseNet(text: []const u8) CompileError!struct { network: u32, mask: u32 } {
    const slash = std.mem.indexOfScalar(u8, text, '/') orelse return error.InvalidFilter;
    const address_text = text[0..slash];
    const prefix_text = text[slash + 1 ..];
    const address = ip.Ipv4Address.parse(address_text) catch return error.InvalidFilter;
    const prefix = std.fmt.parseInt(u5, prefix_text, 10) catch return error.InvalidFilter;
    const mask: u32 = if (prefix == 0) 0 else blk: {
        const shift: u5 = @intCast(32 - @as(u6, prefix));
        break :blk @as(u32, 0xFFFFFFFF) << shift;
    };
    return .{ .network = address.toU32() & mask, .mask = mask };
}

fn parseIpv6Net(text: []const u8) CompileError!struct {
    address: ip.Ipv6Address,
    prefix_len: u8,
} {
    const slash = std.mem.indexOfScalar(u8, text, '/') orelse return error.InvalidFilter;
    const address_text = text[0..slash];
    const prefix_text = text[slash + 1 ..];
    const address = ip.Ipv6Address.parse(address_text) catch return error.InvalidFilter;
    const prefix = std.fmt.parseInt(u8, prefix_text, 10) catch return error.InvalidFilter;
    if (prefix > 128) return error.InvalidFilter;
    return .{ .address = address, .prefix_len = prefix };
}

fn parsePortValue(
    text: []const u8,
    services: []const ServiceEntry,
) CompileError!PortBinding {
    if (text.len == 0) return error.InvalidFilter;
    var numeric = true;
    for (text) |ch| {
        if (!std.ascii.isDigit(ch)) {
            numeric = false;
            break;
        }
    }
    if (numeric) {
        const port = std.fmt.parseInt(u16, text, 10) catch
            return error.InvalidFilter;
        return .{ .port = port };
    }

    var found = false;
    var port: u16 = 0;
    var protocol: u8 = 0;
    var mixed_protocol = false;
    for (services) |entry| {
        if (!std.ascii.eqlIgnoreCase(entry.name, text)) continue;
        if (!found) {
            found = true;
            port = entry.port;
            protocol = entry.protocol;
            continue;
        }
        if (entry.port != port) return error.Unsupported;
        if (entry.protocol != protocol) mixed_protocol = true;
    }
    if (!found) return error.InvalidFilter;
    return .{
        .port = port,
        .protocol = if (mixed_protocol) null else protocol,
    };
}

fn parsePortRangeValue(
    text: []const u8,
    services: []const ServiceEntry,
) CompileError!struct {
    low: u16,
    high: u16,
    protocol: ?u8,
} {
    var search_from: usize = 0;
    while (std.mem.indexOfScalarPos(u8, text, search_from, '-')) |dash| {
        search_from = dash + 1;
        if (dash == 0 or dash + 1 >= text.len) continue;
        const low = parsePortValue(text[0..dash], services) catch |parse_error|
            switch (parse_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
        const high = parsePortValue(text[dash + 1 ..], services) catch |parse_error|
            switch (parse_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
        if (low.port > high.port) continue;
        var protocol = low.protocol;
        if (protocol) |low_protocol| {
            if (high.protocol) |high_protocol| {
                if (low_protocol != high_protocol) continue;
            }
        } else {
            protocol = high.protocol;
        }
        return .{
            .low = low.port,
            .high = high.port,
            .protocol = protocol,
        };
    }
    return error.InvalidFilter;
}

fn parseServices(
    allocator: std.mem.Allocator,
    text: []const u8,
) CompileError![]ServiceEntry {
    var entries: std.ArrayList(ServiceEntry) = .empty;
    errdefer entries.deinit(allocator);

    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw_line| {
        const without_comment = if (std.mem.indexOfScalar(u8, raw_line, '#')) |comment|
            raw_line[0..comment]
        else
            raw_line;
        const line = std.mem.trim(u8, without_comment, " \t\r");
        if (line.len == 0) continue;

        var fields = std.mem.tokenizeAny(u8, line, " \t\r");
        const name = fields.next() orelse continue;
        const port_spec = fields.next() orelse continue;
        const slash = std.mem.indexOfScalar(u8, port_spec, '/') orelse continue;
        const port = std.fmt.parseInt(u16, port_spec[0..slash], 10) catch
            continue;
        const protocol: u8 = if (std.ascii.eqlIgnoreCase(port_spec[slash + 1 ..], "tcp"))
            6
        else if (std.ascii.eqlIgnoreCase(port_spec[slash + 1 ..], "udp"))
            17
        else
            continue;

        entries.append(allocator, .{
            .name = name,
            .port = port,
            .protocol = protocol,
        }) catch return error.OutOfMemory;
        while (fields.next()) |alias| {
            entries.append(allocator, .{
                .name = alias,
                .port = port,
                .protocol = protocol,
            }) catch return error.OutOfMemory;
        }
    }
    return entries.toOwnedSlice(allocator) catch error.OutOfMemory;
}

// ---------------------------------------------------------------- 发射

const Emitter = struct {
    allocator: std.mem.Allocator,
    insns: std.ArrayList(Insn) = .empty,
    labels: std.ArrayList(?usize) = .empty,
    // 待回填：指令下标、目标标签、字段（jt/jf/k 之一）。
    patches: std.ArrayList(Patch) = .empty,

    const Patch = struct { pc: usize, label: usize, slot: enum { jt, jf, k } };

    fn emit(self: *Emitter, insn: Insn) CompileError!usize {
        self.insns.append(self.allocator, insn) catch return error.OutOfMemory;
        return self.insns.items.len - 1;
    }

    fn newLabel(self: *Emitter) CompileError!usize {
        self.labels.append(self.allocator, null) catch return error.OutOfMemory;
        return self.labels.items.len - 1;
    }

    fn place(self: *Emitter, label: usize) void {
        self.labels.items[label] = self.insns.items.len;
    }

    fn jumpTo(self: *Emitter, code: u16, k: u32, jt: usize, jf: usize) CompileError!void {
        const pc = try self.emit(.{ .code = code, .jt = 0, .jf = 0, .k = k });
        self.patches.append(self.allocator, .{ .pc = pc, .label = jt, .slot = .jt }) catch
            return error.OutOfMemory;
        self.patches.append(self.allocator, .{ .pc = pc, .label = jf, .slot = .jf }) catch
            return error.OutOfMemory;
    }

    fn jumpA(self: *Emitter, label: usize) CompileError!void {
        const pc = try self.emit(.{ .code = BPF_JMP | BPF_JA, .jt = 0, .jf = 0, .k = 0 });
        self.patches.append(self.allocator, .{ .pc = pc, .label = label, .slot = .k }) catch
            return error.OutOfMemory;
    }

    fn finish(self: *Emitter) CompileError![]Insn {
        for (self.patches.items) |patch| {
            const target = self.labels.items[patch.label] orelse return error.InvalidFilter;
            const origin = patch.pc + 1;
            if (target < origin) return error.Unsupported; // 只支持前向跳转
            const relative = target - origin;
            switch (patch.slot) {
                .jt => self.insns.items[patch.pc].jt = std.math.cast(u8, relative) orelse
                    return error.Unsupported,
                .jf => self.insns.items[patch.pc].jf = std.math.cast(u8, relative) orelse
                    return error.Unsupported,
                .k => self.insns.items[patch.pc].k = std.math.cast(u32, relative) orelse
                    return error.Unsupported,
            }
        }
        return self.insns.toOwnedSlice(self.allocator) catch error.OutOfMemory;
    }
};

fn compileExpr(e: *Emitter, expr: *const Expr, true_label: usize, false_label: usize) CompileError!void {
    switch (expr.*) {
        .and_ => |pair| {
            const middle = try e.newLabel();
            try compileExpr(e, pair.left, middle, false_label);
            e.place(middle);
            try compileExpr(e, pair.right, true_label, false_label);
        },
        .or_ => |pair| {
            const middle = try e.newLabel();
            try compileExpr(e, pair.left, true_label, middle);
            e.place(middle);
            try compileExpr(e, pair.right, true_label, false_label);
        },
        .not_ => |inner| try compileExpr(e, inner, false_label, true_label),
        .pred => |pred| try compilePred(e, pred, true_label, false_label),
    }
}

fn compilePred(e: *Emitter, pred: Pred, true_label: usize, false_label: usize) CompileError!void {
    if (pred.arithmetic) |comparison| {
        try compileArithmeticComparison(
            e,
            true_label,
            false_label,
            comparison,
        );
        return;
    }
    // 以太网类型校验。
    if (pred.ether_type) |wanted| {
        const next = try e.newLabel();
        _ = try e.emit(.{ .code = BPF_LD | BPF_H | BPF_ABS, .jt = 0, .jf = 0, .k = 12 });
        try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, wanted, next, false_label);
        e.place(next);
    }
    if (pred.length) |check| try compileLengthCheck(e, false_label, check);
    if (pred.byte_check) |check| try compileByteCheck(e, false_label, check);
    const has_port = pred.port != null or pred.port_range != null;
    // 传输协议校验；未限定地址族时同时检查 IPv4 与 IPv6 固定头。
    if (pred.ip_proto) |proto| {
        if (!has_port) {
            if (pred.ether_type) |ether_type| {
                const protocol_offset: u32 = if (ether_type == ethertype_ip6) 20 else 23;
                try checkProtocol(
                    e,
                    false_label,
                    protocol_offset,
                    proto,
                );
            } else {
                try checkDualStackProtocol(e, false_label, proto);
            }
        }
    }
    // ICMPv6：IPv6 固定头 next header @14+6=20。
    if (pred.icmp6) {
        const next = try e.newLabel();
        _ = try e.emit(.{ .code = BPF_LD | BPF_B | BPF_ABS, .jt = 0, .jf = 0, .k = 20 });
        try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, 58, next, false_label);
        e.place(next);
    }

    if (pred.host) |host| {
        try compileHost(e, true_label, false_label, host.value, host.dir);
    }
    if (pred.net) |net| {
        try compileNet(e, true_label, false_label, net.network, net.mask, net.dir);
    }
    if (pred.ipv6_host) |host| {
        try compileIpv6Match(
            e,
            true_label,
            false_label,
            host.address,
            host.prefix_len,
            host.dir,
        );
    }
    if (pred.ipv6_net) |net| {
        try compileIpv6Match(
            e,
            true_label,
            false_label,
            net.address,
            net.prefix_len,
            net.dir,
        );
    }
    if (pred.mac) |mac| {
        try compileMac(e, true_label, false_label, mac.value, mac.dir);
    }
    if (pred.port) |port| {
        try compilePorts(
            e,
            true_label,
            false_label,
            port.value,
            port.value,
            port.dir,
            try portFamily(pred.ether_type),
            pred.ip_proto orelse port.protocol,
        );
    }
    if (pred.port_range) |range| {
        try compilePorts(
            e,
            true_label,
            false_label,
            range.low,
            range.high,
            range.dir,
            try portFamily(pred.ether_type),
            pred.ip_proto orelse range.protocol,
        );
    }
    try e.jumpA(true_label);
}

fn compileLengthCheck(
    e: *Emitter,
    false_label: usize,
    check: LengthCheck,
) CompileError!void {
    _ = try e.emit(.{
        .code = BPF_LD | BPF_W | BPF_LEN,
        .jt = 0,
        .jf = 0,
        .k = 0,
    });
    const next = try e.newLabel();
    switch (check.op) {
        .lt => try e.jumpTo(
            BPF_JMP | BPF_JGE | BPF_K,
            check.value,
            false_label,
            next,
        ),
        .le => try e.jumpTo(
            BPF_JMP | BPF_JGT | BPF_K,
            check.value,
            false_label,
            next,
        ),
        .gt => try e.jumpTo(
            BPF_JMP | BPF_JGT | BPF_K,
            check.value,
            next,
            false_label,
        ),
        .ge => try e.jumpTo(
            BPF_JMP | BPF_JGE | BPF_K,
            check.value,
            next,
            false_label,
        ),
        .eq => try e.jumpTo(
            BPF_JMP | BPF_JEQ | BPF_K,
            check.value,
            next,
            false_label,
        ),
        .ne => try e.jumpTo(
            BPF_JMP | BPF_JEQ | BPF_K,
            check.value,
            false_label,
            next,
        ),
    }
    e.place(next);
}

fn compileByteCheck(
    e: *Emitter,
    false_label: usize,
    check: ByteCheck,
) CompileError!void {
    _ = try e.emit(.{
        .code = BPF_LD | BPF_B | BPF_ABS,
        .jt = 0,
        .jf = 0,
        .k = check.offset,
    });
    const next = try e.newLabel();
    switch (check.op) {
        .eq => try e.jumpTo(
            BPF_JMP | BPF_JEQ | BPF_K,
            check.value,
            next,
            false_label,
        ),
        .lt => try e.jumpTo(
            BPF_JMP | BPF_JGE | BPF_K,
            check.value,
            false_label,
            next,
        ),
        .gt => try e.jumpTo(
            BPF_JMP | BPF_JGT | BPF_K,
            check.value,
            next,
            false_label,
        ),
        else => return error.InvalidFilter,
    }
    e.place(next);
}

fn compileArithmeticComparison(
    e: *Emitter,
    true_label: usize,
    false_label: usize,
    comparison: ArithComparison,
) CompileError!void {
    try emitArithProgram(e, comparison.left, 0, false_label);
    try emitArithProgram(e, comparison.right, 1, false_label);
    _ = try e.emit(.{
        .code = BPF_LD | BPF_W | BPF_MEM,
        .jt = 0,
        .jf = 0,
        .k = 0,
    });
    _ = try e.emit(.{
        .code = BPF_LDX | BPF_W | BPF_MEM,
        .jt = 0,
        .jf = 0,
        .k = 1,
    });
    const jump_code: u16 = switch (comparison.op) {
        .eq, .ne => BPF_JMP | BPF_JEQ | BPF_X,
        .gt, .le => BPF_JMP | BPF_JGT | BPF_X,
        .ge, .lt => BPF_JMP | BPF_JGE | BPF_X,
    };
    const jump_true = comparison.op == .eq or
        comparison.op == .gt or comparison.op == .ge;
    try e.jumpTo(
        jump_code,
        0,
        if (jump_true) true_label else false_label,
        if (jump_true) false_label else true_label,
    );
}

fn emitArithProgram(
    e: *Emitter,
    program: *const ArithProgram,
    start_slot: usize,
    false_label: usize,
) CompileError!void {
    if (start_slot >= 16) return error.Unsupported;
    var known: [16]?u32 = @splat(null);
    var depth = start_slot;
    for (program.nodes) |node| {
        switch (node) {
            .constant => |value| {
                if (depth >= 16) return error.Unsupported;
                _ = try e.emit(.{
                    .code = BPF_LD | BPF_W | BPF_IMM,
                    .jt = 0,
                    .jf = 0,
                    .k = value,
                });
                _ = try e.emit(.{
                    .code = BPF_ST | BPF_W | BPF_MEM,
                    .jt = 0,
                    .jf = 0,
                    .k = @intCast(depth),
                });
                known[depth] = value;
                depth += 1;
            },
            .length => {
                if (depth >= 16) return error.Unsupported;
                _ = try e.emit(.{
                    .code = BPF_LD | BPF_W | BPF_LEN,
                    .jt = 0,
                    .jf = 0,
                    .k = 0,
                });
                _ = try e.emit(.{
                    .code = BPF_ST | BPF_W | BPF_MEM,
                    .jt = 0,
                    .jf = 0,
                    .k = @intCast(depth),
                });
                known[depth] = null;
                depth += 1;
            },
            .access => |access| {
                if (depth >= 16) return error.Unsupported;
                try emitAccessEtherType(e, false_label, access.layer);
                try emitArithProgram(e, access.offset, depth, false_label);
                _ = try e.emit(.{
                    .code = BPF_LD | BPF_W | BPF_MEM,
                    .jt = 0,
                    .jf = 0,
                    .k = @intCast(depth),
                });
                if (access.layer != .ether) {
                    _ = try e.emit(.{
                        .code = BPF_ALU | BPF_ADD | BPF_K,
                        .jt = 0,
                        .jf = 0,
                        .k = 14,
                    });
                }
                _ = try e.emit(.{
                    .code = BPF_MISC | BPF_TAX,
                    .jt = 0,
                    .jf = 0,
                    .k = 0,
                });
                const width_code: u16 = switch (access.width) {
                    1 => BPF_B,
                    2 => BPF_H,
                    4 => BPF_W,
                    else => return error.InvalidFilter,
                };
                _ = try e.emit(.{
                    .code = BPF_LD | width_code | BPF_IND,
                    .jt = 0,
                    .jf = 0,
                    .k = 0,
                });
                _ = try e.emit(.{
                    .code = BPF_ST | BPF_W | BPF_MEM,
                    .jt = 0,
                    .jf = 0,
                    .k = @intCast(depth),
                });
                known[depth] = null;
                depth += 1;
            },
            .negate => {
                if (depth <= start_slot) return error.InvalidFilter;
                _ = try e.emit(.{
                    .code = BPF_LD | BPF_W | BPF_MEM,
                    .jt = 0,
                    .jf = 0,
                    .k = @intCast(depth - 1),
                });
                _ = try e.emit(.{
                    .code = BPF_ALU | BPF_NEG,
                    .jt = 0,
                    .jf = 0,
                    .k = 0,
                });
                _ = try e.emit(.{
                    .code = BPF_ST | BPF_W | BPF_MEM,
                    .jt = 0,
                    .jf = 0,
                    .k = @intCast(depth - 1),
                });
                if (known[depth - 1]) |value| {
                    known[depth - 1] = 0 -% value;
                }
            },
            .binary => |op| {
                if (depth < start_slot + 2) return error.InvalidFilter;
                const right_known = known[depth - 1];
                const left_known = known[depth - 2];
                if ((op == .div or op == .mod) and
                    right_known != null and right_known.? == 0)
                {
                    return error.InvalidFilter;
                }
                if ((op == .lsh or op == .rsh) and
                    right_known != null and right_known.? >= 32)
                {
                    return error.InvalidFilter;
                }
                if (left_known != null and right_known != null) {
                    known[depth - 2] = try applyAccessOp(
                        op,
                        left_known.?,
                        right_known.?,
                    );
                } else {
                    known[depth - 2] = null;
                }
                _ = try e.emit(.{
                    .code = BPF_LD | BPF_W | BPF_MEM,
                    .jt = 0,
                    .jf = 0,
                    .k = @intCast(depth - 2),
                });
                _ = try e.emit(.{
                    .code = BPF_LDX | BPF_W | BPF_MEM,
                    .jt = 0,
                    .jf = 0,
                    .k = @intCast(depth - 1),
                });
                _ = try e.emit(.{
                    .code = BPF_ALU | accessAluCode(op) | BPF_X,
                    .jt = 0,
                    .jf = 0,
                    .k = 0,
                });
                _ = try e.emit(.{
                    .code = BPF_ST | BPF_W | BPF_MEM,
                    .jt = 0,
                    .jf = 0,
                    .k = @intCast(depth - 2),
                });
                depth -= 1;
            },
        }
    }
    if (depth != start_slot + 1) return error.InvalidFilter;
}

fn accessAluCode(op: AccessArithOp) u16 {
    return switch (op) {
        .add => BPF_ADD,
        .sub => BPF_SUB,
        .mul => BPF_MUL,
        .div => BPF_DIV,
        .mod => BPF_MOD,
        .and_ => BPF_AND,
        .or_ => BPF_OR,
        .xor => BPF_XOR,
        .lsh => BPF_LSH,
        .rsh => BPF_RSH,
    };
}

fn emitAccessEtherType(
    e: *Emitter,
    false_label: usize,
    layer: PacketAccessLayer,
) CompileError!void {
    const wanted: u16 = switch (layer) {
        .ether => return,
        .ip => ethertype_ip4,
        .ip6 => ethertype_ip6,
    };
    const next = try e.newLabel();
    _ = try e.emit(.{
        .code = BPF_LD | BPF_H | BPF_ABS,
        .jt = 0,
        .jf = 0,
        .k = 12,
    });
    try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, wanted, next, false_label);
    e.place(next);
}

fn checkProtocol(
    e: *Emitter,
    false_label: usize,
    offset: u32,
    protocol: u8,
) CompileError!void {
    const next = try e.newLabel();
    _ = try e.emit(.{
        .code = BPF_LD | BPF_B | BPF_ABS,
        .jt = 0,
        .jf = 0,
        .k = offset,
    });
    try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, protocol, next, false_label);
    e.place(next);
}

fn checkDualStackProtocol(
    e: *Emitter,
    false_label: usize,
    protocol: u8,
) CompileError!void {
    const ipv4_label = try e.newLabel();
    const ipv6_label = try e.newLabel();
    const ipv6_ok_label = try e.newLabel();
    const matched_label = try e.newLabel();

    _ = try e.emit(.{
        .code = BPF_LD | BPF_H | BPF_ABS,
        .jt = 0,
        .jf = 0,
        .k = 12,
    });
    try e.jumpTo(
        BPF_JMP | BPF_JEQ | BPF_K,
        ethertype_ip4,
        ipv4_label,
        ipv6_label,
    );

    e.place(ipv4_label);
    _ = try e.emit(.{
        .code = BPF_LD | BPF_B | BPF_ABS,
        .jt = 0,
        .jf = 0,
        .k = 23,
    });
    try e.jumpTo(
        BPF_JMP | BPF_JEQ | BPF_K,
        protocol,
        matched_label,
        false_label,
    );

    e.place(ipv6_label);
    try e.jumpTo(
        BPF_JMP | BPF_JEQ | BPF_K,
        ethertype_ip6,
        ipv6_ok_label,
        false_label,
    );
    e.place(ipv6_ok_label);
    _ = try e.emit(.{
        .code = BPF_LD | BPF_B | BPF_ABS,
        .jt = 0,
        .jf = 0,
        .k = 20,
    });
    try e.jumpTo(
        BPF_JMP | BPF_JEQ | BPF_K,
        protocol,
        matched_label,
        false_label,
    );
    e.place(matched_label);
}

fn checkWord(
    e: *Emitter,
    true_label: usize,
    false_label: usize,
    offset: u32,
    value: u32,
) CompileError!void {
    const next = try e.newLabel();
    _ = try e.emit(.{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = offset });
    try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, value, true_label, next);
    e.place(next);
    _ = false_label; // 未匹配时落到调用方安排的下一检查
}

fn compileHost(e: *Emitter, true_label: usize, false_label: usize, value: u32, dir: Dir) CompileError!void {
    switch (dir) {
        .src => try checkWordEnd(e, true_label, false_label, 26, value),
        .dst => try checkWordEnd(e, true_label, false_label, 30, value),
        .any => {
            const middle = try e.newLabel();
            try checkWord(e, true_label, middle, 26, value);
            e.place(middle);
            try checkWordEnd(e, true_label, false_label, 30, value);
        },
    }
}

/// 单侧 host 检查：未匹配直接跳 false。
fn checkWordEnd(
    e: *Emitter,
    true_label: usize,
    false_label: usize,
    offset: u32,
    value: u32,
) CompileError!void {
    _ = try e.emit(.{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = offset });
    try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, value, true_label, false_label);
}

fn checkNetWord(
    e: *Emitter,
    true_label: usize,
    middle_label: usize,
    offset: u32,
    network: u32,
    mask: u32,
) CompileError!void {
    _ = try e.emit(.{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = offset });
    if (mask != 0) {
        _ = try e.emit(.{ .code = BPF_ALU | BPF_AND | BPF_K, .jt = 0, .jf = 0, .k = mask });
    }
    try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, network, true_label, middle_label);
}

fn compileNet(
    e: *Emitter,
    true_label: usize,
    false_label: usize,
    network: u32,
    mask: u32,
    dir: Dir,
) CompileError!void {
    switch (dir) {
        .src => try checkNetWord(e, true_label, false_label, 26, network, mask),
        .dst => try checkNetWord(e, true_label, false_label, 30, network, mask),
        .any => {
            const middle = try e.newLabel();
            try checkNetWord(e, true_label, middle, 26, network, mask);
            e.place(middle);
            try checkNetWord(e, true_label, false_label, 30, network, mask);
        },
    }
}

fn compileIpv6Match(
    e: *Emitter,
    true_label: usize,
    false_label: usize,
    address: ip.Ipv6Address,
    prefix_len: u8,
    dir: Dir,
) CompileError!void {
    if (prefix_len == 0) {
        try e.jumpA(true_label);
        return;
    }
    const words = ipv6AddressWords(address);
    const masks = ipv6PrefixMasks(prefix_len);
    switch (dir) {
        .src => try checkIpv6Words(e, true_label, false_label, 22, words, masks),
        .dst => try checkIpv6Words(e, true_label, false_label, 38, words, masks),
        .any => {
            const destination_label = try e.newLabel();
            try checkIpv6Words(
                e,
                true_label,
                destination_label,
                22,
                words,
                masks,
            );
            e.place(destination_label);
            try checkIpv6Words(
                e,
                true_label,
                false_label,
                38,
                words,
                masks,
            );
        },
    }
}

fn checkIpv6Words(
    e: *Emitter,
    match_label: usize,
    false_label: usize,
    base_offset: u32,
    words: [4]u32,
    masks: [4]u32,
) CompileError!void {
    for (words, masks, 0..) |word, mask, index| {
        if (mask == 0) continue;
        const next = try e.newLabel();
        _ = try e.emit(.{
            .code = BPF_LD | BPF_W | BPF_ABS,
            .jt = 0,
            .jf = 0,
            .k = base_offset + @as(u32, @intCast(index * 4)),
        });
        if (mask != std.math.maxInt(u32)) {
            _ = try e.emit(.{
                .code = BPF_ALU | BPF_AND | BPF_K,
                .jt = 0,
                .jf = 0,
                .k = mask,
            });
        }
        try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, word & mask, next, false_label);
        e.place(next);
    }
    try e.jumpA(match_label);
}

fn ipv6AddressWords(address: ip.Ipv6Address) [4]u32 {
    var words: [4]u32 = undefined;
    inline for (0..4) |index| {
        words[index] = std.mem.readInt(
            u32,
            address.octets[index * 4 ..][0..4],
            .big,
        );
    }
    return words;
}

fn ipv6PrefixMasks(prefix_len: u8) [4]u32 {
    var masks: [4]u32 = @splat(0);
    var remaining: usize = prefix_len;
    var index: usize = 0;
    while (index < masks.len and remaining != 0) : (index += 1) {
        if (remaining >= 32) {
            masks[index] = std.math.maxInt(u32);
            remaining -= 32;
        } else {
            const shift: u5 = @intCast(32 - remaining);
            masks[index] = @as(u32, std.math.maxInt(u32)) << shift;
            remaining = 0;
        }
    }
    return masks;
}

fn checkMacWord(
    e: *Emitter,
    true_label: usize,
    false_label: usize,
    offset: u32,
    value: MacValue,
) CompileError!void {
    const next = try e.newLabel();
    _ = try e.emit(.{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = offset });
    try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, value.high, next, false_label);
    e.place(next);
    _ = try e.emit(.{ .code = BPF_LD | BPF_H | BPF_ABS, .jt = 0, .jf = 0, .k = offset + 4 });
    try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, value.low, true_label, false_label);
}

fn compileMac(e: *Emitter, true_label: usize, false_label: usize, value: MacValue, dir: Dir) CompileError!void {
    switch (dir) {
        .dst => try checkMacWord(e, true_label, false_label, 0, value),
        .src => try checkMacWord(e, true_label, false_label, 6, value),
        .any => {
            const middle = try e.newLabel();
            // 目的侧：高位或低位不匹配都落到 middle 再查源。
            const dst_next = try e.newLabel();
            _ = try e.emit(.{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = 0 });
            try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, value.high, dst_next, middle);
            e.place(dst_next);
            _ = try e.emit(.{ .code = BPF_LD | BPF_H | BPF_ABS, .jt = 0, .jf = 0, .k = 4 });
            try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, value.low, true_label, middle);
            e.place(middle);
            try checkMacWord(e, true_label, false_label, 6, value);
        },
    }
}

fn checkPortWord(
    e: *Emitter,
    true_label: usize,
    false_label: usize,
    offset: u32,
    low: u16,
    high: u16,
) CompileError!void {
    _ = try e.emit(.{ .code = BPF_LD | BPF_H | BPF_ABS, .jt = 0, .jf = 0, .k = offset });
    if (low == high) {
        try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, low, true_label, false_label);
        return;
    }
    const next = try e.newLabel();
    try e.jumpTo(BPF_JMP | BPF_JGE | BPF_K, low, next, false_label);
    e.place(next);
    // 大于上界则拒绝，否则接受。
    try e.jumpTo(BPF_JMP | BPF_JGT | BPF_K, high, false_label, true_label);
}

const PortFamily = enum {
    ipv4,
    ipv6,
    any,
};

fn portFamily(ether_type: ?u16) CompileError!PortFamily {
    const value = ether_type orelse return .any;
    if (value == ethertype_ip4) return .ipv4;
    if (value == ethertype_ip6) return .ipv6;
    return error.Unsupported;
}

fn compilePorts(
    e: *Emitter,
    true_label: usize,
    false_label: usize,
    low: u16,
    high: u16,
    dir: Dir,
    family: PortFamily,
    required_protocol: ?u8,
) CompileError!void {
    switch (family) {
        .ipv4 => try compileIpv4Ports(
            e,
            true_label,
            false_label,
            low,
            high,
            dir,
            required_protocol,
        ),
        .ipv6 => try compileIpv6Ports(
            e,
            true_label,
            false_label,
            low,
            high,
            dir,
            required_protocol,
        ),
        .any => try compileDualStackPorts(
            e,
            true_label,
            false_label,
            low,
            high,
            dir,
            required_protocol,
        ),
    }
}

fn compileIpv4Ports(
    e: *Emitter,
    true_label: usize,
    false_label: usize,
    low: u16,
    high: u16,
    dir: Dir,
    required_protocol: ?u8,
) CompileError!void {
    const port_label = try e.newLabel();
    if (required_protocol) |protocol| {
        _ = try e.emit(.{
            .code = BPF_LD | BPF_B | BPF_ABS,
            .jt = 0,
            .jf = 0,
            .k = 23,
        });
        try e.jumpTo(
            BPF_JMP | BPF_JEQ | BPF_K,
            protocol,
            port_label,
            false_label,
        );
    } else {
        const udp_label = try e.newLabel();
        _ = try e.emit(.{
            .code = BPF_LD | BPF_B | BPF_ABS,
            .jt = 0,
            .jf = 0,
            .k = 23,
        });
        try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, 6, port_label, udp_label);
        e.place(udp_label);
        try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, 17, port_label, false_label);
    }
    e.place(port_label);
    switch (dir) {
        .src => try checkPortWord(
            e,
            true_label,
            false_label,
            34,
            low,
            high,
        ),
        .dst => try checkPortWord(
            e,
            true_label,
            false_label,
            36,
            low,
            high,
        ),
        .any => {
            const middle = try e.newLabel();
            try checkPortWord(
                e,
                true_label,
                middle,
                34,
                low,
                high,
            );
            e.place(middle);
            try checkPortWord(
                e,
                true_label,
                false_label,
                36,
                low,
                high,
            );
        },
    }
}

fn compileIpv6Ports(
    e: *Emitter,
    true_label: usize,
    false_label: usize,
    low: u16,
    high: u16,
    dir: Dir,
    required_protocol: ?u8,
) CompileError!void {
    const max_extension_headers: usize = 4;
    const ports_label = try e.newLabel();
    _ = try e.emit(.{
        .code = BPF_LDX | BPF_W | BPF_IMM,
        .jt = 0,
        .jf = 0,
        .k = 54,
    });
    _ = try e.emit(.{
        .code = BPF_LD | BPF_B | BPF_ABS,
        .jt = 0,
        .jf = 0,
        .k = 20,
    });

    var stage: usize = 0;
    while (stage <= max_extension_headers) : (stage += 1) {
        if (required_protocol) |protocol| {
            const next = try e.newLabel();
            try e.jumpTo(
                BPF_JMP | BPF_JEQ | BPF_K,
                protocol,
                ports_label,
                next,
            );
            e.place(next);
        } else {
            const not_tcp = try e.newLabel();
            try e.jumpTo(
                BPF_JMP | BPF_JEQ | BPF_K,
                6,
                ports_label,
                not_tcp,
            );
            e.place(not_tcp);
            const not_udp = try e.newLabel();
            try e.jumpTo(
                BPF_JMP | BPF_JEQ | BPF_K,
                17,
                ports_label,
                not_udp,
            );
            e.place(not_udp);
        }
        if (stage == max_extension_headers) {
            try e.jumpA(false_label);
            break;
        }

        const generic_label = try e.newLabel();
        const ah_label = try e.newLabel();
        const finish_length_label = try e.newLabel();
        const next_stage_label = try e.newLabel();

        for ([_]u8{ 0, 43, 60 }) |header_type| {
            const next = try e.newLabel();
            try e.jumpTo(
                BPF_JMP | BPF_JEQ | BPF_K,
                header_type,
                generic_label,
                next,
            );
            e.place(next);
        }
        {
            const next = try e.newLabel();
            try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, 51, ah_label, next);
            e.place(next);
        }
        try e.jumpA(false_label);

        e.place(generic_label);
        _ = try e.emit(.{
            .code = BPF_LD | BPF_B | BPF_IND,
            .jt = 0,
            .jf = 0,
            .k = 1,
        });
        _ = try e.emit(.{ .code = BPF_ALU | BPF_ADD | BPF_K, .jt = 0, .jf = 0, .k = 1 });
        _ = try e.emit(.{ .code = BPF_ALU | BPF_LSH | BPF_K, .jt = 0, .jf = 0, .k = 3 });
        try e.jumpA(finish_length_label);

        e.place(ah_label);
        _ = try e.emit(.{
            .code = BPF_LD | BPF_B | BPF_IND,
            .jt = 0,
            .jf = 0,
            .k = 1,
        });
        _ = try e.emit(.{ .code = BPF_ALU | BPF_ADD | BPF_K, .jt = 0, .jf = 0, .k = 2 });
        _ = try e.emit(.{ .code = BPF_ALU | BPF_LSH | BPF_K, .jt = 0, .jf = 0, .k = 2 });

        e.place(finish_length_label);
        _ = try e.emit(.{
            .code = BPF_ST | BPF_W | BPF_MEM,
            .jt = 0,
            .jf = 0,
            .k = 0,
        });
        _ = try e.emit(.{
            .code = BPF_LD | BPF_B | BPF_IND,
            .jt = 0,
            .jf = 0,
            .k = 0,
        });
        _ = try e.emit(.{
            .code = BPF_ST | BPF_W | BPF_MEM,
            .jt = 0,
            .jf = 0,
            .k = 1,
        });
        _ = try e.emit(.{ .code = BPF_MISC | BPF_TXA, .jt = 0, .jf = 0, .k = 0 });
        _ = try e.emit(.{
            .code = BPF_LDX | BPF_W | BPF_MEM,
            .jt = 0,
            .jf = 0,
            .k = 0,
        });
        _ = try e.emit(.{
            .code = BPF_ALU | BPF_ADD | BPF_X,
            .jt = 0,
            .jf = 0,
            .k = 0,
        });
        _ = try e.emit(.{ .code = BPF_MISC | BPF_TAX, .jt = 0, .jf = 0, .k = 0 });
        _ = try e.emit(.{
            .code = BPF_LD | BPF_W | BPF_MEM,
            .jt = 0,
            .jf = 0,
            .k = 1,
        });
        try e.jumpA(next_stage_label);
        e.place(next_stage_label);
    }

    e.place(ports_label);
    switch (dir) {
        .src => try checkIndirectPortWord(
            e,
            true_label,
            false_label,
            0,
            low,
            high,
        ),
        .dst => try checkIndirectPortWord(
            e,
            true_label,
            false_label,
            2,
            low,
            high,
        ),
        .any => {
            const middle = try e.newLabel();
            try checkIndirectPortWord(
                e,
                true_label,
                middle,
                0,
                low,
                high,
            );
            e.place(middle);
            try checkIndirectPortWord(
                e,
                true_label,
                false_label,
                2,
                low,
                high,
            );
        },
    }
}

fn checkIndirectPortWord(
    e: *Emitter,
    true_label: usize,
    false_label: usize,
    offset: u32,
    low: u16,
    high: u16,
) CompileError!void {
    _ = try e.emit(.{
        .code = BPF_LD | BPF_H | BPF_IND,
        .jt = 0,
        .jf = 0,
        .k = offset,
    });
    if (low == high) {
        try e.jumpTo(BPF_JMP | BPF_JEQ | BPF_K, low, true_label, false_label);
        return;
    }
    const next = try e.newLabel();
    try e.jumpTo(BPF_JMP | BPF_JGE | BPF_K, low, next, false_label);
    e.place(next);
    try e.jumpTo(BPF_JMP | BPF_JGT | BPF_K, high, false_label, true_label);
}

fn compileDualStackPorts(
    e: *Emitter,
    true_label: usize,
    false_label: usize,
    low: u16,
    high: u16,
    dir: Dir,
    required_protocol: ?u8,
) CompileError!void {
    const ipv4_label = try e.newLabel();
    const ipv6_label = try e.newLabel();
    const ipv6_ok_label = try e.newLabel();

    _ = try e.emit(.{
        .code = BPF_LD | BPF_H | BPF_ABS,
        .jt = 0,
        .jf = 0,
        .k = 12,
    });
    try e.jumpTo(
        BPF_JMP | BPF_JEQ | BPF_K,
        ethertype_ip4,
        ipv4_label,
        ipv6_label,
    );

    e.place(ipv4_label);
    try compileIpv4Ports(
        e,
        true_label,
        false_label,
        low,
        high,
        dir,
        required_protocol,
    );

    e.place(ipv6_label);
    try e.jumpTo(
        BPF_JMP | BPF_JEQ | BPF_K,
        ethertype_ip6,
        ipv6_ok_label,
        false_label,
    );
    e.place(ipv6_ok_label);
    try compileIpv6Ports(
        e,
        true_label,
        false_label,
        low,
        high,
        dir,
        required_protocol,
    );
}

// ---------------------------------------------------------------- 入口与解释器

/// 编译过滤器文本。
pub fn compile(allocator: std.mem.Allocator, text: []const u8) CompileError!Program {
    return compileWithServices(allocator, text, &default_services);
}

/// 使用调用方提供的端口名表编译过滤器。
pub fn compileWithServices(
    allocator: std.mem.Allocator,
    text: []const u8,
    services: []const ServiceEntry,
) CompileError!Program {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const tokens = try tokenize(allocator, text);
    defer allocator.free(tokens);
    var parser = Parser{
        .allocator = arena.allocator(),
        .tokens = tokens,
        .services = services,
    };
    const root = try parser.parseOr();
    if (parser.next() != null) return error.InvalidFilter;

    var emitter = Emitter{ .allocator = allocator };
    defer {
        emitter.insns.deinit(allocator);
        emitter.labels.deinit(allocator);
        emitter.patches.deinit(allocator);
    }
    const accept = try emitter.newLabel();
    const reject = try emitter.newLabel();
    try compileExpr(&emitter, root, accept, reject);
    emitter.place(accept);
    _ = try emitter.emit(.{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = 65535 });
    emitter.place(reject);
    _ = try emitter.emit(.{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = 0 });
    const insns = try emitter.finish();
    return .{ .allocator = allocator, .insns = insns };
}

/// 使用 `/etc/services` 文本编译过滤器；`services_text` 在调用期间有效即可。
pub fn compileWithServiceText(
    allocator: std.mem.Allocator,
    text: []const u8,
    services_text: []const u8,
) CompileError!Program {
    const services = try parseServices(allocator, services_text);
    defer allocator.free(services);
    return compileWithServices(allocator, text, services);
}

/// 在给定帧上执行程序（经典 BPF 子集解释器）；返回是否接受。
pub fn matches(program: *const Program, packet: []const u8) bool {
    var accumulator: u32 = 0;
    var index_register: u32 = 0;
    var scratch: [16]u32 = @splat(0);
    var pc: usize = 0;
    while (pc < program.insns.len) {
        const insn = program.insns[pc];
        const cls = insn.code & 0x07;
        if (cls == BPF_LD) {
            const mode = insn.code & 0xE0;
            const size = insn.code & 0x18;
            if (mode == BPF_ABS or mode == BPF_IND) {
                const width: usize = switch (size) {
                    BPF_W => 4,
                    BPF_H => 2,
                    else => 1,
                };
                const base: u64 = if (mode == BPF_IND) index_register else 0;
                const absolute = base + insn.k;
                const offset = std.math.cast(usize, absolute) orelse return false;
                if (offset > packet.len or width > packet.len - offset) return false;
                accumulator = switch (size) {
                    BPF_W => std.mem.readInt(u32, packet[offset..][0..4], .big),
                    BPF_H => std.mem.readInt(u16, packet[offset..][0..2], .big),
                    else => packet[offset],
                };
            } else if (mode == BPF_MEM) {
                if (insn.k >= scratch.len) return false;
                accumulator = scratch[insn.k];
            } else if (mode == BPF_IMM) {
                accumulator = insn.k;
            } else if (mode == BPF_LEN) {
                accumulator = @intCast(packet.len);
            } else {
                return false;
            }
            pc += 1;
        } else if (cls == BPF_LDX) {
            const mode = insn.code & 0xE0;
            if (mode == BPF_IMM) {
                index_register = insn.k;
            } else if (mode == BPF_MEM) {
                if (insn.k >= scratch.len) return false;
                index_register = scratch[insn.k];
            } else if (mode == BPF_LEN) {
                index_register = @intCast(packet.len);
            } else {
                return false;
            }
            pc += 1;
        } else if (cls == BPF_ST) {
            const mode = insn.code & 0xE0;
            if (mode != BPF_MEM or insn.k >= scratch.len) return false;
            scratch[insn.k] = accumulator;
            pc += 1;
        } else if (cls == BPF_ALU) {
            const op = insn.code & 0xF0;
            const operand: u32 = if (insn.code & BPF_X != 0)
                index_register
            else
                insn.k;
            switch (op) {
                BPF_AND => accumulator &= operand,
                BPF_ADD => accumulator +%= operand,
                BPF_SUB => accumulator -%= operand,
                BPF_MUL => accumulator *%= operand,
                BPF_DIV => {
                    if (operand == 0) return false;
                    accumulator /= operand;
                },
                BPF_OR => accumulator |= operand,
                BPF_LSH => accumulator = accumulator << @intCast(operand & 31),
                BPF_RSH => accumulator = accumulator >> @intCast(operand & 31),
                BPF_NEG => accumulator = 0 -% accumulator,
                BPF_MOD => {
                    if (operand == 0) return false;
                    accumulator %= operand;
                },
                BPF_XOR => accumulator ^= operand,
                else => return false,
            }
            pc += 1;
        } else if (cls == BPF_MISC) {
            switch (insn.code & 0xF8) {
                BPF_TAX => index_register = accumulator,
                BPF_TXA => accumulator = index_register,
                else => return false,
            }
            pc += 1;
        } else if (cls == BPF_JMP) {
            const op = insn.code & 0xF0;
            const operand: u32 = if (insn.code & BPF_X != 0)
                index_register
            else
                insn.k;
            switch (op) {
                BPF_JA => pc += 1 + insn.k,
                BPF_JEQ => pc += 1 + (if (accumulator == operand) insn.jt else insn.jf),
                BPF_JGT => pc += 1 + (if (accumulator > operand) insn.jt else insn.jf),
                BPF_JGE => pc += 1 + (if (accumulator >= operand) insn.jt else insn.jf),
                else => return false,
            }
        } else if (cls == BPF_RET) {
            return insn.k != 0;
        } else {
            return false;
        }
    }
    return false;
}

test "bpf_filter_tokenize_rejects_unsupported" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.Unsupported, compile(allocator, "tcp[12] = 0"));
    try std.testing.expectError(error.Unsupported, compile(allocator, "len >> 1"));
}

// ---------------------------------------------------------------- 语义测试

fn ipv4Frame(proto: u8, source: [4]u8, destination: [4]u8, source_port: u16, destination_port: u16, payload_len: usize) [14 + 20 + 8]u8 {
    var frame: [14 + 20 + 8]u8 = @splat(0);
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[14] = 0x45;
    frame[23] = proto; // IPv4 protocol
    @memcpy(frame[26..30], &source);
    @memcpy(frame[30..34], &destination);
    std.mem.writeInt(u16, frame[34..36], source_port, .big);
    std.mem.writeInt(u16, frame[36..38], destination_port, .big);
    _ = payload_len;
    return frame;
}

fn ipv6Frame(
    source: ip.Ipv6Address,
    destination: ip.Ipv6Address,
) [14 + 40 + 8]u8 {
    var frame: [14 + 40 + 8]u8 = @splat(0);
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[20] = 6;
    @memcpy(frame[22..38], &source.octets);
    @memcpy(frame[38..54], &destination.octets);
    return frame;
}

fn ipv6TransportFrame(
    source: ip.Ipv6Address,
    destination: ip.Ipv6Address,
    protocol: u8,
    source_port: u16,
    destination_port: u16,
) [14 + 40 + 8]u8 {
    var frame = ipv6Frame(source, destination);
    frame[20] = protocol;
    std.mem.writeInt(u16, frame[54..56], source_port, .big);
    std.mem.writeInt(u16, frame[56..58], destination_port, .big);
    return frame;
}

const TestIpv6Extension = struct {
    kind: u8,
    length_byte: u8,
};

const TestIpv6ExtensionFrame = struct {
    bytes: [128]u8,
    len: usize,
};

fn testIpv6ExtensionFrame(
    extensions: []const TestIpv6Extension,
    transport_protocol: u8,
    source_port: u16,
    destination_port: u16,
) !TestIpv6ExtensionFrame {
    var frame = TestIpv6ExtensionFrame{
        .bytes = @splat(0),
        .len = 0,
    };
    frame.bytes[12] = 0x86;
    frame.bytes[13] = 0xdd;
    frame.bytes[14] = 0x60;
    var previous_next_header: usize = 20;
    var cursor: usize = 54;
    for (extensions, 0..) |extension, extension_index| {
        frame.bytes[previous_next_header] = extension.kind;
        const next_header = if (extension_index + 1 < extensions.len)
            extensions[extension_index + 1].kind
        else
            transport_protocol;
        frame.bytes[cursor] = next_header;
        frame.bytes[cursor + 1] = extension.length_byte;
        const extension_len: usize = if (extension.kind == 51)
            4 * (@as(usize, extension.length_byte) + 2)
        else
            8 * (@as(usize, extension.length_byte) + 1);
        previous_next_header = cursor;
        cursor += extension_len;
    }
    if (extensions.len == 0) frame.bytes[20] = transport_protocol;
    if (cursor + 8 > frame.bytes.len) return error.TestUnexpectedResult;
    std.mem.writeInt(u16, frame.bytes[cursor..][0..2], source_port, .big);
    std.mem.writeInt(u16, frame.bytes[cursor + 2 ..][0..2], destination_port, .big);
    frame.len = cursor + 8;
    return frame;
}

fn arpFrame() [42]u8 {
    var frame: [42]u8 = @splat(0);
    frame[12] = 0x08;
    frame[13] = 0x06;
    return frame;
}

fn etherFrame(destination: [6]u8, source: [6]u8) [60]u8 {
    var frame: [60]u8 = @splat(0);
    @memcpy(frame[0..6], &destination);
    @memcpy(frame[6..12], &source);
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[14] = 0x45;
    frame[23] = 17;
    return frame;
}

test "bpf_filter_udp_port" {
    const allocator = std.testing.allocator;
    var program = try compile(allocator, "udp port 53");
    defer program.deinit();
    const udp53 = ipv4Frame(17, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 1234, 53, 0);
    try std.testing.expect(matches(&program, &udp53));
    const udp54 = ipv4Frame(17, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 1234, 54, 0);
    try std.testing.expect(!matches(&program, &udp54));
    const tcp53 = ipv4Frame(6, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 1234, 53, 0);
    try std.testing.expect(!matches(&program, &tcp53));
}

test "bpf_filter_bare_port_matches_tcp_or_udp" {
    const allocator = std.testing.allocator;
    var program = try compile(allocator, "port 80");
    defer program.deinit();
    try std.testing.expect(matches(&program, &ipv4Frame(6, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 80, 1, 0)));
    try std.testing.expect(matches(&program, &ipv4Frame(17, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 1, 80, 0)));
    try std.testing.expect(!matches(&program, &ipv4Frame(1, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 80, 80, 0)));
    try std.testing.expect(!matches(&program, &arpFrame()));
}

test "bpf_filter_src_dst_host" {
    const allocator = std.testing.allocator;
    var any = try compile(allocator, "host 1.2.3.4");
    defer any.deinit();
    try std.testing.expect(matches(&any, &ipv4Frame(17, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 1, 2, 0)));
    try std.testing.expect(matches(&any, &ipv4Frame(17, .{ 5, 6, 7, 8 }, .{ 1, 2, 3, 4 }, 1, 2, 0)));
    try std.testing.expect(!matches(&any, &ipv4Frame(17, .{ 9, 9, 9, 9 }, .{ 5, 6, 7, 8 }, 1, 2, 0)));

    var src = try compile(allocator, "src host 1.2.3.4");
    defer src.deinit();
    try std.testing.expect(matches(&src, &ipv4Frame(17, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 1, 2, 0)));
    try std.testing.expect(!matches(&src, &ipv4Frame(17, .{ 5, 6, 7, 8 }, .{ 1, 2, 3, 4 }, 1, 2, 0)));
}

test "bpf_filter_net_and_boolean" {
    const allocator = std.testing.allocator;
    var program = try compile(allocator, "net 192.168.1.0/24 and udp");
    defer program.deinit();
    try std.testing.expect(matches(&program, &ipv4Frame(17, .{ 192, 168, 1, 10 }, .{ 5, 6, 7, 8 }, 1, 2, 0)));
    try std.testing.expect(!matches(&program, &ipv4Frame(17, .{ 192, 168, 2, 10 }, .{ 5, 6, 7, 8 }, 1, 2, 0)));
    try std.testing.expect(!matches(&program, &ipv4Frame(6, .{ 192, 168, 1, 10 }, .{ 5, 6, 7, 8 }, 1, 2, 0)));

    var negated = try compile(allocator, "not arp");
    defer negated.deinit();
    try std.testing.expect(!matches(&negated, &arpFrame()));
    try std.testing.expect(matches(&negated, &ipv4Frame(17, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 1, 2, 0)));
}

test "bpf_filter_ether_host" {
    const allocator = std.testing.allocator;
    var program = try compile(allocator, "ether host aa:bb:cc:dd:ee:ff");
    defer program.deinit();
    const hit = etherFrame(.{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff }, .{ 0x02, 0, 0, 0, 0, 1 });
    try std.testing.expect(matches(&program, &hit));
    const src_hit = etherFrame(.{ 0x02, 0, 0, 0, 0, 1 }, .{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff });
    try std.testing.expect(matches(&program, &src_hit));
    const miss = etherFrame(.{ 0x02, 0, 0, 0, 0, 1 }, .{ 0x02, 0, 0, 0, 0, 2 });
    try std.testing.expect(!matches(&program, &miss));
}

test "bpf_filter_ipv6_host_and_net" {
    const allocator = std.testing.allocator;
    const target = ip.Ipv6Address.fromGroups(.{
        0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
    });
    const other = ip.Ipv6Address.fromGroups(.{
        0x2001, 0xdb8, 0, 0, 0, 0, 0, 2,
    });
    const source_hit = ipv6Frame(target, other);
    const destination_hit = ipv6Frame(other, target);
    const miss = ipv6Frame(other, other);
    const ipv4 = ipv4Frame(17, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 1, 2, 0);

    var host = try compile(allocator, "ip6 host 2001:db8::1");
    defer host.deinit();
    try std.testing.expect(matches(&host, &source_hit));
    try std.testing.expect(matches(&host, &destination_hit));
    try std.testing.expect(!matches(&host, &miss));
    try std.testing.expect(!matches(&host, &ipv4));

    var source_only = try compile(allocator, "src host 2001:db8::1");
    defer source_only.deinit();
    try std.testing.expect(matches(&source_only, &source_hit));
    try std.testing.expect(!matches(&source_only, &destination_hit));

    const net_hit = ip.Ipv6Address.fromGroups(.{
        0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1,
    });
    const net_miss = ip.Ipv6Address.fromGroups(.{
        0x2001, 0xdb8, 0x7fff, 0, 0, 0, 0, 1,
    });
    var network = try compile(allocator, "ip6 net 2001:db8:8000::/33");
    defer network.deinit();
    try std.testing.expect(matches(&network, &ipv6Frame(net_hit, other)));
    try std.testing.expect(matches(&network, &ipv6Frame(other, net_hit)));
    try std.testing.expect(!matches(&network, &ipv6Frame(net_miss, other)));

    var all_ipv6 = try compile(allocator, "ip6 net ::/0");
    defer all_ipv6.deinit();
    try std.testing.expect(matches(&all_ipv6, &source_hit));
    try std.testing.expect(!matches(&all_ipv6, &ipv4));
}

test "bpf_filter_portrange" {
    const allocator = std.testing.allocator;
    var program = try compile(allocator, "tcp portrange 80-90");
    defer program.deinit();
    try std.testing.expect(matches(&program, &ipv4Frame(6, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 1, 80, 0)));
    try std.testing.expect(matches(&program, &ipv4Frame(6, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 90, 1, 0)));
    try std.testing.expect(!matches(&program, &ipv4Frame(6, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 1, 91, 0)));
    try std.testing.expect(!matches(&program, &ipv4Frame(17, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 1, 85, 0)));
}

test "bpf_filter_ipv6_transport_ports" {
    const allocator = std.testing.allocator;
    const source = ip.Ipv6Address.fromGroups(.{
        0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
    });
    const destination = ip.Ipv6Address.fromGroups(.{
        0x2001, 0xdb8, 0, 0, 0, 0, 0, 2,
    });
    const tcp_tls = ipv6TransportFrame(source, destination, 6, 50000, 443);
    const tcp_tls_source = ipv6TransportFrame(source, destination, 6, 443, 50000);
    const udp_dns = ipv6TransportFrame(source, destination, 17, 5353, 53);
    const udp_dns_source = ipv6TransportFrame(source, destination, 17, 53, 5353);
    const icmp6 = ipv6TransportFrame(source, destination, 58, 443, 443);
    const tcp_v4 = ipv4Frame(6, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 50000, 443, 0);

    var tcp_port = try compile(allocator, "ip6 tcp port 443");
    defer tcp_port.deinit();
    try std.testing.expect(matches(&tcp_port, &tcp_tls));
    try std.testing.expect(matches(&tcp_port, &tcp_tls_source));
    try std.testing.expect(!matches(&tcp_port, &udp_dns));
    try std.testing.expect(!matches(&tcp_port, &icmp6));
    try std.testing.expect(!matches(&tcp_port, &tcp_v4));

    var udp_destination = try compile(allocator, "ip6 udp dst port 53");
    defer udp_destination.deinit();
    try std.testing.expect(matches(&udp_destination, &udp_dns));
    try std.testing.expect(!matches(&udp_destination, &udp_dns_source));
    try std.testing.expect(!matches(&udp_destination, &tcp_tls));

    var dual_port = try compile(allocator, "port 53");
    defer dual_port.deinit();
    try std.testing.expect(matches(&dual_port, &udp_dns));
    try std.testing.expect(matches(
        &dual_port,
        &ipv4Frame(17, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 5353, 53, 0),
    ));
    try std.testing.expect(!matches(&dual_port, &icmp6));

    var dual_tcp_port = try compile(allocator, "tcp port 443");
    defer dual_tcp_port.deinit();
    try std.testing.expect(matches(&dual_tcp_port, &tcp_tls));
    try std.testing.expect(matches(&dual_tcp_port, &tcp_v4));
    try std.testing.expect(!matches(&dual_tcp_port, &udp_dns));

    var composed = try compile(allocator, "ip6 and tcp port 443");
    defer composed.deinit();
    try std.testing.expect(matches(&composed, &tcp_tls));
    try std.testing.expect(!matches(&composed, &tcp_v4));

    var port_range = try compile(allocator, "ip6 portrange 8000-8010");
    defer port_range.deinit();
    try std.testing.expect(matches(
        &port_range,
        &ipv6TransportFrame(source, destination, 6, 8005, 9000),
    ));
    try std.testing.expect(!matches(
        &port_range,
        &ipv6TransportFrame(source, destination, 6, 7999, 9000),
    ));
}

test "bpf_filter_ipv6_extension_port_chain" {
    const allocator = std.testing.allocator;
    const extensions_two = [_]TestIpv6Extension{
        .{ .kind = 0, .length_byte = 0 },
        .{ .kind = 60, .length_byte = 0 },
    };
    const extensions_four = [_]TestIpv6Extension{
        .{ .kind = 0, .length_byte = 0 },
        .{ .kind = 60, .length_byte = 0 },
        .{ .kind = 43, .length_byte = 0 },
        .{ .kind = 51, .length_byte = 1 },
    };
    const extensions_five = [_]TestIpv6Extension{
        .{ .kind = 60, .length_byte = 0 },
        .{ .kind = 60, .length_byte = 0 },
        .{ .kind = 60, .length_byte = 0 },
        .{ .kind = 60, .length_byte = 0 },
        .{ .kind = 60, .length_byte = 0 },
    };
    const extensions_fragment = [_]TestIpv6Extension{
        .{ .kind = 44, .length_byte = 0 },
    };

    const direct = try testIpv6ExtensionFrame(&.{}, 6, 40000, 443);
    const tcp_two = try testIpv6ExtensionFrame(&extensions_two, 6, 40000, 443);
    const tcp_four = try testIpv6ExtensionFrame(&extensions_four, 6, 40000, 443);
    const tcp_five = try testIpv6ExtensionFrame(&extensions_five, 6, 40000, 443);
    const tcp_fragment = try testIpv6ExtensionFrame(
        &extensions_fragment,
        6,
        40000,
        443,
    );
    const udp_two = try testIpv6ExtensionFrame(&extensions_two, 17, 40000, 53);
    const http_two = try testIpv6ExtensionFrame(&extensions_two, 6, 40000, 80);

    var tcp_port = try compile(allocator, "ip6 tcp dst port 443");
    defer tcp_port.deinit();
    try std.testing.expect(matches(&tcp_port, direct.bytes[0..direct.len]));
    try std.testing.expect(matches(&tcp_port, tcp_two.bytes[0..tcp_two.len]));
    try std.testing.expect(matches(&tcp_port, tcp_four.bytes[0..tcp_four.len]));
    try std.testing.expect(!matches(&tcp_port, tcp_five.bytes[0..tcp_five.len]));
    try std.testing.expect(!matches(&tcp_port, tcp_fragment.bytes[0..tcp_fragment.len]));
    try std.testing.expect(!matches(&tcp_port, udp_two.bytes[0..udp_two.len]));

    var udp_port = try compile(allocator, "ip6 udp dst port 53");
    defer udp_port.deinit();
    try std.testing.expect(matches(&udp_port, udp_two.bytes[0..udp_two.len]));
    try std.testing.expect(!matches(&udp_port, tcp_two.bytes[0..tcp_two.len]));

    var composed = try compile(allocator, "ip6 and tcp dst port 443");
    defer composed.deinit();
    try std.testing.expect(matches(&composed, tcp_two.bytes[0..tcp_two.len]));
    try std.testing.expect(!matches(&composed, udp_two.bytes[0..udp_two.len]));

    var bare_port = try compile(allocator, "port 80");
    defer bare_port.deinit();
    try std.testing.expect(matches(&bare_port, http_two.bytes[0..http_two.len]));
    try std.testing.expect(!matches(&bare_port, tcp_two.bytes[0..tcp_two.len]));
}

test "bpf_filter_service_names" {
    const allocator = std.testing.allocator;
    const ipv6_source = ip.Ipv6Address.fromGroups(.{
        0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
    });
    const ipv6_destination = ip.Ipv6Address.fromGroups(.{
        0x2001, 0xdb8, 0, 0, 0, 0, 0, 2,
    });

    var http = try compile(allocator, "port http");
    defer http.deinit();
    try std.testing.expect(matches(
        &http,
        &ipv4Frame(6, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 50000, 80, 0),
    ));
    try std.testing.expect(matches(
        &http,
        &ipv6TransportFrame(ipv6_source, ipv6_destination, 6, 50000, 80),
    ));
    try std.testing.expect(!matches(
        &http,
        &ipv4Frame(17, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 50000, 80, 0),
    ));
    try std.testing.expect(!matches(
        &http,
        &ipv6TransportFrame(ipv6_source, ipv6_destination, 17, 50000, 80),
    ));

    var domain = try compile(allocator, "port domain");
    defer domain.deinit();
    try std.testing.expect(matches(
        &domain,
        &ipv4Frame(6, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 50000, 53, 0),
    ));
    try std.testing.expect(matches(
        &domain,
        &ipv6TransportFrame(ipv6_source, ipv6_destination, 17, 5353, 53),
    ));

    var range = try compile(allocator, "portrange ftp-data-ftp");
    defer range.deinit();
    try std.testing.expect(matches(
        &range,
        &ipv4Frame(6, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 20, 21, 0),
    ));
    try std.testing.expect(!matches(
        &range,
        &ipv4Frame(17, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 20, 21, 0),
    ));

    try std.testing.expectError(
        error.InvalidFilter,
        compile(allocator, "udp port http"),
    );
    try std.testing.expectError(
        error.InvalidFilter,
        compile(allocator, "port no-such-service"),
    );

    const service_text =
        "# service fixture\n" ++
        "my-http 8080/tcp web-alt # alias\n" ++
        "my-dns 5353/tcp\n" ++
        "my-dns 5353/udp\n" ++
        "ignored 4444/sctp\n";
    var custom = try compileWithServiceText(
        allocator,
        "port my-http",
        service_text,
    );
    defer custom.deinit();
    try std.testing.expect(matches(
        &custom,
        &ipv4Frame(6, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 50000, 8080, 0),
    ));
    try std.testing.expect(!matches(
        &custom,
        &ipv4Frame(17, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 50000, 8080, 0),
    ));

    var alias = try compileWithServiceText(
        allocator,
        "tcp dst port web-alt",
        service_text,
    );
    defer alias.deinit();
    try std.testing.expect(matches(
        &alias,
        &ipv4Frame(6, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 50000, 8080, 0),
    ));

    const ambiguous = [_]ServiceEntry{
        .{ .name = "ambiguous", .port = 100, .protocol = 6 },
        .{ .name = "ambiguous", .port = 200, .protocol = 17 },
    };
    try std.testing.expectError(
        error.Unsupported,
        compileWithServices(allocator, "port ambiguous", &ambiguous),
    );
}

test "bpf_filter_length_expressions" {
    const allocator = std.testing.allocator;
    const frame_42 = ipv4Frame(
        17,
        .{ 1, 2, 3, 4 },
        .{ 5, 6, 7, 8 },
        1,
        2,
        0,
    );
    const frame_62 = ipv6TransportFrame(
        ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 }),
        ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 }),
        6,
        1,
        2,
    );
    const frame_41: [41]u8 = @splat(0);
    const frame_63: [63]u8 = @splat(0);

    var less = try compile(allocator, "less 42");
    defer less.deinit();
    try std.testing.expect(matches(&less, &frame_42));
    try std.testing.expect(!matches(&less, &frame_62));

    var greater = try compile(allocator, "greater 62");
    defer greater.deinit();
    try std.testing.expect(matches(&greater, &frame_62));
    try std.testing.expect(!matches(&greater, &frame_42));

    var lt = try compile(allocator, "len<42");
    defer lt.deinit();
    try std.testing.expect(matches(&lt, &frame_41));
    try std.testing.expect(!matches(&lt, &frame_42));

    var le = try compile(allocator, "len <= 42");
    defer le.deinit();
    try std.testing.expect(matches(&le, &frame_42));
    try std.testing.expect(!matches(&le, &frame_62));

    var gt = try compile(allocator, "len>62");
    defer gt.deinit();
    try std.testing.expect(matches(&gt, &frame_63));
    try std.testing.expect(!matches(&gt, &frame_62));

    var ge = try compile(allocator, "len >= 0x3e");
    defer ge.deinit();
    try std.testing.expect(matches(&ge, &frame_62));
    try std.testing.expect(!matches(&ge, &frame_42));

    var eq = try compile(allocator, "len == 42");
    defer eq.deinit();
    try std.testing.expect(matches(&eq, &frame_42));
    try std.testing.expect(!matches(&eq, &frame_62));

    var ne = try compile(allocator, "len!=42");
    defer ne.deinit();
    try std.testing.expect(matches(&ne, &frame_62));
    try std.testing.expect(!matches(&ne, &frame_42));

    var composed = try compile(allocator, "less 42 and ip");
    defer composed.deinit();
    try std.testing.expect(matches(&composed, &frame_42));
    try std.testing.expect(!matches(&composed, &frame_62));
}

test "bpf_filter_byte_expressions" {
    const allocator = std.testing.allocator;
    const frame = [_]u8{ 0, 1, 5, 127, 255 };
    const non_zero = [_]u8{ 1, 1, 5, 127, 255 };

    var equal = try compile(allocator, "byte 0 = 0");
    defer equal.deinit();
    try std.testing.expect(matches(&equal, &frame));
    try std.testing.expect(!matches(&equal, &non_zero));

    var equal_equal = try compile(allocator, "byte 1 == 1");
    defer equal_equal.deinit();
    try std.testing.expect(matches(&equal_equal, &frame));

    var greater = try compile(allocator, "byte 2 > 4");
    defer greater.deinit();
    try std.testing.expect(matches(&greater, &frame));
    var greater_miss = try compile(allocator, "byte 2 > 5");
    defer greater_miss.deinit();
    try std.testing.expect(!matches(&greater_miss, &frame));

    var less = try compile(allocator, "byte 2 < 6");
    defer less.deinit();
    try std.testing.expect(matches(&less, &frame));
    var less_miss = try compile(allocator, "byte 2 < 5");
    defer less_miss.deinit();
    try std.testing.expect(!matches(&less_miss, &frame));

    var max_value = try compile(allocator, "byte 4 = 255");
    defer max_value.deinit();
    try std.testing.expect(matches(&max_value, &frame));

    var wide_value = try compile(allocator, "byte 0 = 256");
    defer wide_value.deinit();
    try std.testing.expect(!matches(&wide_value, &frame));

    var hex_offset = try compile(allocator, "byte 0x0c = 0x86");
    defer hex_offset.deinit();
    try std.testing.expect(matches(
        &hex_offset,
        &ipv6Frame(
            ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 }),
            ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 }),
        ),
    ));

    var out_of_range = try compile(allocator, "byte 100 = 0");
    defer out_of_range.deinit();
    try std.testing.expect(!matches(&out_of_range, &frame));

    var composed = try compile(allocator, "byte 0 = 0 and len >= 5");
    defer composed.deinit();
    try std.testing.expect(matches(&composed, &frame));
    try std.testing.expect(!matches(&composed, &non_zero));

    try std.testing.expectError(error.InvalidFilter, compile(allocator, "byte 0 != 0"));
    try std.testing.expectError(error.InvalidFilter, compile(allocator, "byte 0 & 1 = 1"));
    try std.testing.expectError(error.InvalidFilter, compile(allocator, "byte 1+2 = 3"));
    try std.testing.expectError(error.InvalidFilter, compile(allocator, "byte 0"));
}

test "bpf_filter_packet_accessors" {
    const allocator = std.testing.allocator;
    const ethernet_hit = [_]u8{ 1, 2, 3, 4 };
    const ethernet_miss = [_]u8{ 2, 2, 3, 4 };
    const ipv4 = ipv4Frame(6, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 1, 2, 0);
    var ipv4_options = ipv4;
    ipv4_options[14] = 0x46;
    var ipv4_fragment = ipv4;
    ipv4_fragment[21] = 0x01;
    const ipv6 = ipv6Frame(
        ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 }),
        ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 }),
    );
    const udp_ipv6 = ipv6TransportFrame(
        ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 }),
        ip.Ipv6Address.fromGroups(.{ 0x2001, 0xdb8, 0, 0, 0, 0, 0, 2 }),
        17,
        1,
        2,
    );

    var ether_mask = try compile(allocator, "ether[0] & 1 != 0");
    defer ether_mask.deinit();
    try std.testing.expect(matches(&ether_mask, &ethernet_hit));
    try std.testing.expect(!matches(&ether_mask, &ethernet_miss));

    var ip_ihl = try compile(allocator, "ip[0] & 0xf != 5");
    defer ip_ihl.deinit();
    try std.testing.expect(matches(&ip_ihl, &ipv4_options));
    try std.testing.expect(!matches(&ip_ihl, &ipv4));
    try std.testing.expect(!matches(&ip_ihl, &ipv6));

    var ip_fragment = try compile(allocator, "ip[6:2] & 0x1fff = 0");
    defer ip_fragment.deinit();
    try std.testing.expect(matches(&ip_fragment, &ipv4));
    try std.testing.expect(!matches(&ip_fragment, &ipv4_fragment));

    var ether_type = try compile(allocator, "ether[12:2] = 0x0800");
    defer ether_type.deinit();
    try std.testing.expect(matches(&ether_type, &ipv4));
    try std.testing.expect(!matches(&ether_type, &ipv6));

    var ip6_next = try compile(allocator, "ip6[6] = 6");
    defer ip6_next.deinit();
    try std.testing.expect(matches(&ip6_next, &ipv6));
    try std.testing.expect(!matches(&ip6_next, &udp_ipv6));
    try std.testing.expect(!matches(&ip6_next, &ipv4));

    var wider = try compile(allocator, "ether[0:4] > 0x01020303");
    defer wider.deinit();
    try std.testing.expect(matches(&wider, &ethernet_hit));

    var out_of_range = try compile(allocator, "ether[100:2] = 0");
    defer out_of_range.deinit();
    try std.testing.expect(!matches(&out_of_range, &ethernet_hit));

    try std.testing.expectError(error.Unsupported, compile(allocator, "tcp[12] = 0"));
    try std.testing.expectError(error.InvalidFilter, compile(allocator, "ip[0:3] = 0"));
    try std.testing.expectError(error.InvalidFilter, compile(allocator, "ip[] = 0"));
}

test "bpf_filter_packet_arithmetic" {
    const allocator = std.testing.allocator;
    const ethernet_hit = [_]u8{ 1, 2, 3, 4 };
    const ipv4 = ipv4Frame(6, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 1, 2, 0);

    var offset_expr = try compile(allocator, "ether[(1 + 2)] = 4");
    defer offset_expr.deinit();
    try std.testing.expect(matches(&offset_expr, &ethernet_hit));

    var width_expr = try compile(allocator, "ether[0:(1+1)] = 0x102");
    defer width_expr.deinit();
    try std.testing.expect(matches(&width_expr, &ethernet_hit));

    var bitwise = try compile(allocator, "ether[0] & 1 | 2 = 3");
    defer bitwise.deinit();
    try std.testing.expect(matches(&bitwise, &ethernet_hit));

    var shifted = try compile(allocator, "ether[0] << 1 = 2");
    defer shifted.deinit();
    try std.testing.expect(matches(&shifted, &ethernet_hit));

    var right_shifted = try compile(allocator, "ether[0] >> 1 = 0");
    defer right_shifted.deinit();
    try std.testing.expect(matches(&right_shifted, &ethernet_hit));

    var precedence = try compile(allocator, "ether[0] + 1 * 2 = 3");
    defer precedence.deinit();
    try std.testing.expect(matches(&precedence, &ethernet_hit));

    var arithmetic = try compile(allocator, "ether[0] * 3 - 2 ^ 1 = 0");
    defer arithmetic.deinit();
    try std.testing.expect(matches(&arithmetic, &ethernet_hit));

    var divide = try compile(allocator, "ether[0] / 2 = 0");
    defer divide.deinit();
    try std.testing.expect(matches(&divide, &ethernet_hit));

    var modulo = try compile(allocator, "ether[0] % 2 = 1");
    defer modulo.deinit();
    try std.testing.expect(matches(&modulo, &ethernet_hit));

    var value_expr = try compile(allocator, "ether[0] = 1+2");
    defer value_expr.deinit();
    try std.testing.expect(!matches(&value_expr, &ethernet_hit));

    var ip_arithmetic = try compile(allocator, "ip[0] - 0x45 = 0");
    defer ip_arithmetic.deinit();
    try std.testing.expect(matches(&ip_arithmetic, &ipv4));

    var dynamic_frame: [100]u8 = @splat(0);
    dynamic_frame[dynamic_frame.len - 1] = 0x44;
    var dynamic_offset = try compile(allocator, "ether[len-1] = 0x44");
    defer dynamic_offset.deinit();
    try std.testing.expect(matches(&dynamic_offset, &dynamic_frame));
    dynamic_frame[dynamic_frame.len - 1] = 0x45;
    try std.testing.expect(!matches(&dynamic_offset, &dynamic_frame));

    var nested_access = try compile(allocator, "ether[ether[0]+1] = 3");
    defer nested_access.deinit();
    try std.testing.expect(matches(&nested_access, &ethernet_hit));

    var multi_access = try compile(
        allocator,
        "ip[2:2] - ((ip[0]&0xf)<<2) != 0",
    );
    defer multi_access.deinit();
    try std.testing.expect(matches(&multi_access, &ipv4));
    var ipv4_empty: [34]u8 = @splat(0);
    ipv4_empty[12] = 0x08;
    ipv4_empty[13] = 0x00;
    ipv4_empty[14] = 0x45;
    std.mem.writeInt(u16, ipv4_empty[16..18], 20, .big);
    try std.testing.expect(!matches(&multi_access, &ipv4_empty));

    var parenthesized = try compile(allocator, "(ether[0] & 1) != 0");
    defer parenthesized.deinit();
    try std.testing.expect(matches(&parenthesized, &ethernet_hit));

    var mixed_or = try compile(allocator, "ip[0] = 0x45 or ether[0] = 1");
    defer mixed_or.deinit();
    var mixed_frame: [18]u8 = @splat(0);
    mixed_frame[0] = 1;
    mixed_frame[12] = 0x08;
    mixed_frame[13] = 0x06;
    try std.testing.expect(matches(&mixed_or, &mixed_frame));

    try std.testing.expectError(error.InvalidFilter, compile(allocator, "ether[0] / 0 = 1"));
    try std.testing.expectError(error.InvalidFilter, compile(allocator, "ether[0] << 32 = 0"));
}

test "bpf_filter_official_ip_or_not_ip" {
    // 官方 netwibtest_net_sniff.c 使用的过滤器 "ip or not ip"（恒真）。
    const allocator = std.testing.allocator;
    var program = try compile(allocator, "ip or not ip");
    defer program.deinit();
    try std.testing.expect(matches(&program, &ipv4Frame(17, .{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 1, 2, 0)));
    try std.testing.expect(matches(&program, &arpFrame()));
    var ip6: [60]u8 = @splat(0);
    ip6[12] = 0x86;
    ip6[13] = 0xdd;
    try std.testing.expect(matches(&program, &ip6));
}

test "bpf_filter_rejects_unsupported_and_invalid" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.Unsupported, compile(allocator, "icmp port 80"));
    try std.testing.expectError(error.Unsupported, compile(allocator, "ip6 protochain 6"));
    try std.testing.expectError(error.InvalidFilter, compile(allocator, "len >="));
    try std.testing.expectError(error.InvalidFilter, compile(allocator, "len > abc"));
    try std.testing.expectError(error.InvalidFilter, compile(allocator, "host"));
    try std.testing.expectError(error.InvalidFilter, compile(allocator, "net 1.2.3.0/33"));
    try std.testing.expectError(error.InvalidFilter, compile(allocator, "ip6 host 2001:db8::1::2"));
    try std.testing.expectError(error.InvalidFilter, compile(allocator, "tcp or"));
}
