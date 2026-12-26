//! TLS 握手元数据解析（只解析明文握手，不执行解密）。

const std = @import("std");
const err = @import("../err.zig");

pub const record_header_len = 5;
pub const max_record_payload_len = std.crypto.tls.max_ciphertext_len;
pub const random_len = 32;

pub const Limits = struct {
    max_input_bytes: usize = 1 << 20,
    max_records: usize = 256,
    max_handshake_messages: usize = 64,
    max_handshake_bytes: usize = 1 << 20,
    max_extensions: usize = 256,
    max_certificates: usize = 32,
    max_alpn_protocols: usize = 64,
};

pub const ContentType = enum(u8) {
    change_cipher_spec = 20,
    alert = 21,
    handshake = 22,
    application_data = 23,
    _,

    pub fn name(self: ContentType) []const u8 {
        return switch (self) {
            .change_cipher_spec => "change_cipher_spec",
            .alert => "alert",
            .handshake => "handshake",
            .application_data => "application_data",
            else => "unknown",
        };
    }
};

pub const HandshakeType = enum(u8) {
    hello_request = 0,
    client_hello = 1,
    server_hello = 2,
    new_session_ticket = 4,
    end_of_early_data = 5,
    encrypted_extensions = 8,
    certificate = 11,
    server_key_exchange = 12,
    certificate_request = 13,
    server_hello_done = 14,
    certificate_verify = 15,
    client_key_exchange = 16,
    finished = 20,
    key_update = 24,
    message_hash = 254,
    _,

    pub fn name(self: HandshakeType) []const u8 {
        return switch (self) {
            .hello_request => "hello_request",
            .client_hello => "client_hello",
            .server_hello => "server_hello",
            .new_session_ticket => "new_session_ticket",
            .end_of_early_data => "end_of_early_data",
            .encrypted_extensions => "encrypted_extensions",
            .certificate => "certificate",
            .server_key_exchange => "server_key_exchange",
            .certificate_request => "certificate_request",
            .server_hello_done => "server_hello_done",
            .certificate_verify => "certificate_verify",
            .client_key_exchange => "client_key_exchange",
            .finished => "finished",
            .key_update => "key_update",
            .message_hash => "message_hash",
            else => "unknown",
        };
    }
};

pub const ProtocolVersion = enum(u16) {
    ssl_3_0 = 0x0300,
    tls_1_0 = 0x0301,
    tls_1_1 = 0x0302,
    tls_1_2 = 0x0303,
    tls_1_3 = 0x0304,
    _,

    pub fn name(self: ProtocolVersion) []const u8 {
        return switch (self) {
            .ssl_3_0 => "SSL 3.0",
            .tls_1_0 => "TLS 1.0",
            .tls_1_1 => "TLS 1.1",
            .tls_1_2 => "TLS 1.2",
            .tls_1_3 => "TLS 1.3",
            else => "unknown",
        };
    }
};

pub const Record = struct {
    offset: usize,
    content_type: ContentType,
    legacy_version: u16,
    length: u16,
};

pub const Extension = struct {
    kind: u16,
    name: []const u8,
    length: u16,
};

pub const ClientHello = struct {
    legacy_version: u16,
    random: [random_len]u8,
    session_id: []const u8,
    cipher_suites: []u16,
    compression_methods: []const u8,
    extensions: []Extension,
    supported_versions: []u16,
    server_name: ?[]const u8,
    alpn_protocols: []const []const u8,
    supported_groups: []u16,
    signature_algorithms: []u16,
    key_share_groups: []u16,
};

pub const ServerHello = struct {
    legacy_version: u16,
    random: [random_len]u8,
    session_id: []const u8,
    cipher_suite: u16,
    compression_method: u8,
    extensions: []Extension,
    supported_version: ?u16,
    key_share_group: ?u16,
    alpn_protocol: ?[]const u8,
    pre_shared_key_selected: bool,
};

pub const CertificateEntry = struct {
    der_sha256: [32]u8,
    common_name: ?[]const u8,
    not_before: ?u64,
    not_after: ?u64,
    public_key_algorithm: ?[]const u8,
};

pub const Alert = struct {
    level: u8,
    description: u8,
};

pub const Handshake = union(enum) {
    client_hello: ClientHello,
    server_hello: ServerHello,
    certificates: []CertificateEntry,
    other: struct {
        kind: u8,
        length: u32,
    },
};

pub const Decoded = struct {
    arena: std.heap.ArenaAllocator,
    records: []Record,
    messages: []Handshake,
    alerts: []Alert,

    pub fn deinit(self: *Decoded) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub fn decode(
    allocator: std.mem.Allocator,
    input: []const u8,
    limits: Limits,
) err.Error!Decoded {
    if (input.len > limits.max_input_bytes) return err.Error.InvalidParameter;
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();

    var records: std.ArrayList(Record) = .empty;
    var alerts: std.ArrayList(Alert) = .empty;
    var handshake_bytes: std.ArrayList(u8) = .empty;
    var cursor: usize = 0;
    while (cursor < input.len) {
        if (input.len - cursor < record_header_len) {
            return err.Error.InvalidParameter;
        }
        const content_type: ContentType = @fromBackingInt(input[cursor]);
        const version = std.mem.readInt(u16, input[cursor + 1 ..][0..2], .big);
        const length = std.mem.readInt(u16, input[cursor + 3 ..][0..2], .big);
        if (length > max_record_payload_len) return err.Error.InvalidParameter;
        const payload_start = cursor + record_header_len;
        const payload_end = payload_start + @as(usize, length);
        if (payload_end > input.len) return err.Error.InvalidParameter;
        if (records.items.len >= limits.max_records) {
            return err.Error.InvalidParameter;
        }
        records.append(scratch, .{
            .offset = cursor,
            .content_type = content_type,
            .legacy_version = version,
            .length = length,
        }) catch return err.Error.OutOfMemory;

        const payload = input[payload_start..payload_end];
        if (content_type == .handshake) {
            if (handshake_bytes.items.len + payload.len >
                limits.max_handshake_bytes)
            {
                return err.Error.InvalidParameter;
            }
            handshake_bytes.appendSlice(scratch, payload) catch
                return err.Error.OutOfMemory;
        } else if (content_type == .alert) {
            if (payload.len != 2) return err.Error.InvalidParameter;
            alerts.append(scratch, .{
                .level = payload[0],
                .description = payload[1],
            }) catch return err.Error.OutOfMemory;
        }
        cursor = payload_end;
    }

    var messages: std.ArrayList(Handshake) = .empty;
    var stream_offset: usize = 0;
    while (stream_offset < handshake_bytes.items.len) {
        if (handshake_bytes.items.len - stream_offset < 4) {
            return err.Error.InvalidParameter;
        }
        const kind = handshake_bytes.items[stream_offset];
        const length = decodeU24(handshake_bytes.items[stream_offset + 1 ..]);
        const body_start = stream_offset + 4;
        const body_end = body_start + length;
        if (body_end > handshake_bytes.items.len) {
            return err.Error.InvalidParameter;
        }
        if (messages.items.len >= limits.max_handshake_messages) {
            return err.Error.InvalidParameter;
        }
        const body = handshake_bytes.items[body_start..body_end];
        const message: Handshake = switch (kind) {
            1 => .{ .client_hello = try parseClientHello(
                scratch,
                body,
                limits,
            ) },
            2 => .{ .server_hello = try parseServerHello(
                scratch,
                body,
                limits,
            ) },
            11 => .{ .certificates = try parseCertificates(
                scratch,
                body,
                limits,
            ) },
            else => .{ .other = .{
                .kind = kind,
                .length = length,
            } },
        };
        messages.append(scratch, message) catch return err.Error.OutOfMemory;
        stream_offset = body_end;
    }
    return .{
        .arena = arena,
        .records = try records.toOwnedSlice(scratch),
        .messages = try messages.toOwnedSlice(scratch),
        .alerts = try alerts.toOwnedSlice(scratch),
    };
}

pub fn extensionName(kind: u16) []const u8 {
    return switch (kind) {
        0 => "server_name",
        1 => "max_fragment_length",
        5 => "status_request",
        10 => "supported_groups",
        13 => "signature_algorithms",
        14 => "use_srtp",
        15 => "heartbeat",
        16 => "application_layer_protocol_negotiation",
        18 => "signed_certificate_timestamp",
        21 => "padding",
        41 => "pre_shared_key",
        42 => "early_data",
        43 => "supported_versions",
        44 => "cookie",
        45 => "psk_key_exchange_modes",
        47 => "certificate_authorities",
        50 => "signature_algorithms_cert",
        51 => "key_share",
        57 => "quic_transport_parameters",
        else => "unknown",
    };
}

const Reader = struct {
    bytes: []const u8,
    index: usize = 0,

    fn remaining(self: Reader) usize {
        return self.bytes.len - self.index;
    }

    fn readU8(self: *Reader) err.Error!u8 {
        if (self.remaining() < 1) return err.Error.InvalidParameter;
        const value = self.bytes[self.index];
        self.index += 1;
        return value;
    }

    fn readU16(self: *Reader) err.Error!u16 {
        if (self.remaining() < 2) return err.Error.InvalidParameter;
        const value = std.mem.readInt(u16, self.bytes[self.index..][0..2], .big);
        self.index += 2;
        return value;
    }

    fn readU24(self: *Reader) err.Error!u24 {
        if (self.remaining() < 3) return err.Error.InvalidParameter;
        const value = decodeU24(self.bytes[self.index..]);
        self.index += 3;
        return value;
    }

    fn readBytes(self: *Reader, length: usize) err.Error![]const u8 {
        if (length > self.remaining()) return err.Error.InvalidParameter;
        const out = self.bytes[self.index .. self.index + length];
        self.index += length;
        return out;
    }
};

fn decodeU24(bytes: []const u8) u24 {
    return (@as(u24, bytes[0]) << 16) |
        (@as(u24, bytes[1]) << 8) |
        @as(u24, bytes[2]);
}

fn parseClientHello(
    allocator: std.mem.Allocator,
    body: []const u8,
    limits: Limits,
) err.Error!ClientHello {
    var reader = Reader{ .bytes = body };
    const legacy_version = try reader.readU16();
    var random: [random_len]u8 = undefined;
    @memcpy(&random, try reader.readBytes(random_len));
    const session_id = try reader.readBytes(try reader.readU8());
    const cipher_len = try reader.readU16();
    if (cipher_len % 2 != 0) return err.Error.InvalidParameter;
    const cipher_bytes = try reader.readBytes(cipher_len);
    const cipher_suites = allocator.alloc(u16, cipher_len / 2) catch
        return err.Error.OutOfMemory;
    for (cipher_suites, 0..) |*suite, index| {
        suite.* = std.mem.readInt(
            u16,
            cipher_bytes[index * 2 ..][0..2],
            .big,
        );
    }
    const compression_methods = try reader.readBytes(try reader.readU8());
    var extensions: []Extension = &.{};
    var supported_versions: []u16 = &.{};
    var server_name: ?[]const u8 = null;
    var alpn_protocols: []const []const u8 = &.{};
    var supported_groups: []u16 = &.{};
    var signature_algorithms: []u16 = &.{};
    var key_share_groups: []u16 = &.{};
    if (reader.remaining() > 0) {
        const parsed = try parseExtensions(
            allocator,
            &reader,
            false,
            limits,
        );
        extensions = parsed.extensions;
        supported_versions = parsed.supported_versions;
        server_name = parsed.server_name;
        alpn_protocols = parsed.alpn_protocols;
        supported_groups = parsed.supported_groups;
        signature_algorithms = parsed.signature_algorithms;
        key_share_groups = parsed.key_share_groups;
    }
    if (reader.remaining() != 0) return err.Error.InvalidParameter;
    return .{
        .legacy_version = legacy_version,
        .random = random,
        .session_id = session_id,
        .cipher_suites = cipher_suites,
        .compression_methods = compression_methods,
        .extensions = extensions,
        .supported_versions = supported_versions,
        .server_name = server_name,
        .alpn_protocols = alpn_protocols,
        .supported_groups = supported_groups,
        .signature_algorithms = signature_algorithms,
        .key_share_groups = key_share_groups,
    };
}

fn parseServerHello(
    allocator: std.mem.Allocator,
    body: []const u8,
    limits: Limits,
) err.Error!ServerHello {
    var reader = Reader{ .bytes = body };
    const legacy_version = try reader.readU16();
    var random: [random_len]u8 = undefined;
    @memcpy(&random, try reader.readBytes(random_len));
    const session_id = try reader.readBytes(try reader.readU8());
    const cipher_suite = try reader.readU16();
    const compression_method = try reader.readU8();
    var extensions: []Extension = &.{};
    var supported_version: ?u16 = null;
    var key_share_group: ?u16 = null;
    var alpn_protocol: ?[]const u8 = null;
    var pre_shared_key_selected = false;
    if (reader.remaining() > 0) {
        const parsed = try parseExtensions(
            allocator,
            &reader,
            true,
            limits,
        );
        extensions = parsed.extensions;
        if (parsed.supported_versions.len != 0) {
            supported_version = parsed.supported_versions[0];
        }
        if (parsed.key_share_groups.len != 0) {
            key_share_group = parsed.key_share_groups[0];
        }
        if (parsed.alpn_protocols.len != 0) {
            alpn_protocol = parsed.alpn_protocols[0];
        }
        pre_shared_key_selected = parsed.pre_shared_key_selected;
    }
    if (reader.remaining() != 0) return err.Error.InvalidParameter;
    return .{
        .legacy_version = legacy_version,
        .random = random,
        .session_id = session_id,
        .cipher_suite = cipher_suite,
        .compression_method = compression_method,
        .extensions = extensions,
        .supported_version = supported_version,
        .key_share_group = key_share_group,
        .alpn_protocol = alpn_protocol,
        .pre_shared_key_selected = pre_shared_key_selected,
    };
}

const ParsedExtensions = struct {
    extensions: []Extension,
    supported_versions: []u16 = &.{},
    server_name: ?[]const u8 = null,
    alpn_protocols: []const []const u8 = &.{},
    supported_groups: []u16 = &.{},
    signature_algorithms: []u16 = &.{},
    key_share_groups: []u16 = &.{},
    pre_shared_key_selected: bool = false,
};

fn parseExtensions(
    allocator: std.mem.Allocator,
    reader: *Reader,
    server: bool,
    limits: Limits,
) err.Error!ParsedExtensions {
    const total_len = try reader.readU16();
    if (total_len != reader.remaining()) return err.Error.InvalidParameter;
    var extensions: std.ArrayList(Extension) = .empty;
    var versions: std.ArrayList(u16) = .empty;
    var alpn: std.ArrayList([]const u8) = .empty;
    var groups: std.ArrayList(u16) = .empty;
    var signatures: std.ArrayList(u16) = .empty;
    var key_shares: std.ArrayList(u16) = .empty;
    var server_name: ?[]const u8 = null;
    var pre_shared_key_selected = false;

    var extension_count: usize = 0;
    while (reader.remaining() > 0) {
        if (extension_count >= limits.max_extensions) {
            return err.Error.InvalidParameter;
        }
        const kind = try reader.readU16();
        const length = try reader.readU16();
        const data = try reader.readBytes(length);
        extensions.append(allocator, .{
            .kind = kind,
            .name = extensionName(kind),
            .length = length,
        }) catch return err.Error.OutOfMemory;
        switch (kind) {
            0 => if (!server) {
                server_name = try parseServerName(data);
            },
            10 => try parseU16Vector(allocator, &groups, data),
            13 => try parseU16Vector(allocator, &signatures, data),
            16 => try parseAlpn(
                allocator,
                &alpn,
                data,
                limits.max_alpn_protocols,
            ),
            43 => try parseSupportedVersions(
                allocator,
                &versions,
                data,
                server,
            ),
            51 => if (server)
                try parseServerKeyShare(allocator, &key_shares, data)
            else
                try parseClientKeyShare(allocator, &key_shares, data),
            41 => pre_shared_key_selected = server and length == 2,
            else => {},
        }
        extension_count += 1;
    }
    return .{
        .extensions = try extensions.toOwnedSlice(allocator),
        .supported_versions = try versions.toOwnedSlice(allocator),
        .server_name = server_name,
        .alpn_protocols = try alpn.toOwnedSlice(allocator),
        .supported_groups = try groups.toOwnedSlice(allocator),
        .signature_algorithms = try signatures.toOwnedSlice(allocator),
        .key_share_groups = try key_shares.toOwnedSlice(allocator),
        .pre_shared_key_selected = pre_shared_key_selected,
    };
}

fn parseServerName(data: []const u8) err.Error!?[]const u8 {
    var reader = Reader{ .bytes = data };
    const list_len = try reader.readU16();
    if (list_len != reader.remaining()) return err.Error.InvalidParameter;
    var result: ?[]const u8 = null;
    while (reader.remaining() > 0) {
        const kind = try reader.readU8();
        const name = try reader.readBytes(try reader.readU16());
        if (name.len == 0) return err.Error.InvalidParameter;
        if (kind == 0 and result == null) result = name;
    }
    return result;
}

fn parseU16List(
    allocator: std.mem.Allocator,
    output: *std.ArrayList(u16),
    data: []const u8,
) err.Error!void {
    if (data.len % 2 != 0) return err.Error.InvalidParameter;
    output.ensureUnusedCapacity(allocator, data.len / 2) catch
        return err.Error.OutOfMemory;
    var index: usize = 0;
    while (index < data.len) : (index += 2) {
        output.appendAssumeCapacity(std.mem.readInt(
            u16,
            data[index..][0..2],
            .big,
        ));
    }
}

fn parseU16Vector(
    allocator: std.mem.Allocator,
    output: *std.ArrayList(u16),
    data: []const u8,
) err.Error!void {
    var reader = Reader{ .bytes = data };
    const list_len = try reader.readU16();
    if (list_len != reader.remaining()) return err.Error.InvalidParameter;
    try parseU16List(allocator, output, data[2..]);
}

fn parseAlpn(
    allocator: std.mem.Allocator,
    output: *std.ArrayList([]const u8),
    data: []const u8,
    max_protocols: usize,
) err.Error!void {
    var reader = Reader{ .bytes = data };
    const list_len = try reader.readU16();
    if (list_len != reader.remaining()) return err.Error.InvalidParameter;
    while (reader.remaining() > 0) {
        if (output.items.len >= max_protocols) {
            return err.Error.InvalidParameter;
        }
        const protocol = try reader.readBytes(try reader.readU8());
        if (protocol.len == 0) return err.Error.InvalidParameter;
        output.append(allocator, protocol) catch return err.Error.OutOfMemory;
    }
}

fn parseSupportedVersions(
    allocator: std.mem.Allocator,
    output: *std.ArrayList(u16),
    data: []const u8,
    server: bool,
) err.Error!void {
    if (server) {
        if (data.len != 2) return err.Error.InvalidParameter;
        output.append(
            allocator,
            std.mem.readInt(u16, data[0..2], .big),
        ) catch return err.Error.OutOfMemory;
        return;
    }
    if (data.len < 1 or data[0] != data.len - 1 or data.len % 2 == 0) {
        return err.Error.InvalidParameter;
    }
    try parseU16List(allocator, output, data[1..]);
}

fn parseClientKeyShare(
    allocator: std.mem.Allocator,
    output: *std.ArrayList(u16),
    data: []const u8,
) err.Error!void {
    var reader = Reader{ .bytes = data };
    const shares_len = try reader.readU16();
    if (shares_len != reader.remaining()) return err.Error.InvalidParameter;
    while (reader.remaining() > 0) {
        const group = try reader.readU16();
        const key_len = try reader.readU16();
        if (key_len == 0) return err.Error.InvalidParameter;
        _ = try reader.readBytes(key_len);
        output.append(allocator, group) catch return err.Error.OutOfMemory;
    }
}

fn parseServerKeyShare(
    allocator: std.mem.Allocator,
    output: *std.ArrayList(u16),
    data: []const u8,
) err.Error!void {
    var reader = Reader{ .bytes = data };
    const group = try reader.readU16();
    const key_len = try reader.readU16();
    if (key_len == 0 or key_len != reader.remaining()) {
        return err.Error.InvalidParameter;
    }
    output.append(allocator, group) catch return err.Error.OutOfMemory;
}

fn parseCertificates(
    allocator: std.mem.Allocator,
    body: []const u8,
    limits: Limits,
) err.Error![]CertificateEntry {
    var reader = Reader{ .bytes = body };
    const list_len = try reader.readU24();
    if (list_len != reader.remaining()) return err.Error.InvalidParameter;
    var certificates: std.ArrayList(CertificateEntry) = .empty;
    while (reader.remaining() > 0) {
        if (certificates.items.len >= limits.max_certificates) {
            return err.Error.InvalidParameter;
        }
        const length = try reader.readU24();
        if (length == 0) return err.Error.InvalidParameter;
        const der = try reader.readBytes(length);
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(der, &digest, .{});
        var entry: CertificateEntry = .{
            .der_sha256 = digest,
            .common_name = null,
            .not_before = null,
            .not_after = null,
            .public_key_algorithm = null,
        };
        if (std.crypto.Certificate.parse(.{
            .buffer = der,
            .index = 0,
        }) catch null) |parsed| {
            entry.common_name = parsed.commonName();
            entry.not_before = parsed.validity.not_before;
            entry.not_after = parsed.validity.not_after;
            entry.public_key_algorithm = switch (parsed.pub_key_algo) {
                .rsaEncryption => "rsa",
                .rsassa_pss => "rsa-pss",
                .X9_62_id_ecPublicKey => "ecdsa",
                .curveEd25519 => "ed25519",
            };
        }
        certificates.append(allocator, entry) catch
            return err.Error.OutOfMemory;
    }
    return certificates.toOwnedSlice(allocator) catch
        return err.Error.OutOfMemory;
}

fn appendU16(allocator: std.mem.Allocator, out: *std.ArrayList(u8), v: u16) !void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, v, .big);
    try out.appendSlice(allocator, &bytes);
}

fn appendHandshake(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    kind: u8,
    body: []const u8,
) !void {
    try out.append(allocator, kind);
    try out.append(allocator, @truncate(body.len >> 16));
    try out.append(allocator, @truncate(body.len >> 8));
    try out.append(allocator, @truncate(body.len));
    try out.appendSlice(allocator, body);
}

fn appendRecord(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    content_type: u8,
    body: []const u8,
) !void {
    try out.append(allocator, content_type);
    try appendU16(allocator, out, 0x0303);
    try appendU16(allocator, out, @intCast(body.len));
    try out.appendSlice(allocator, body);
}

test "tls_decodes_client_hello_extensions_and_fragmented_record" {
    const allocator = std.testing.allocator;
    var hello_body: std.ArrayList(u8) = .empty;
    defer hello_body.deinit(allocator);
    try appendU16(allocator, &hello_body, 0x0303);
    try hello_body.appendNTimes(allocator, 0x11, random_len);
    try hello_body.append(allocator, 1);
    try hello_body.append(allocator, 0xAA);
    try appendU16(allocator, &hello_body, 4);
    try appendU16(allocator, &hello_body, 0x1301);
    try appendU16(allocator, &hello_body, 0x1302);
    try hello_body.append(allocator, 1);
    try hello_body.append(allocator, 0);

    var extensions: std.ArrayList(u8) = .empty;
    defer extensions.deinit(allocator);
    const server_name = "example.com";
    try appendU16(allocator, &extensions, 0);
    try appendU16(allocator, &extensions, @intCast(2 + 1 + 2 + server_name.len));
    try appendU16(allocator, &extensions, @intCast(1 + 2 + server_name.len));
    try extensions.append(allocator, 0);
    try appendU16(allocator, &extensions, @intCast(server_name.len));
    try extensions.appendSlice(allocator, server_name);

    try appendU16(allocator, &extensions, 16);
    try appendU16(allocator, &extensions, 14);
    try appendU16(allocator, &extensions, 12);
    try extensions.append(allocator, 2);
    try extensions.appendSlice(allocator, "h2");
    try extensions.append(allocator, 8);
    try extensions.appendSlice(allocator, "http/1.1");

    try appendU16(allocator, &extensions, 43);
    try appendU16(allocator, &extensions, 5);
    try extensions.append(allocator, 4);
    try appendU16(allocator, &extensions, 0x0304);
    try appendU16(allocator, &extensions, 0x0303);

    try appendU16(allocator, &extensions, 10);
    try appendU16(allocator, &extensions, 6);
    try appendU16(allocator, &extensions, 4);
    try appendU16(allocator, &extensions, 0x001d);
    try appendU16(allocator, &extensions, 0x0017);

    try appendU16(allocator, &extensions, 13);
    try appendU16(allocator, &extensions, 6);
    try appendU16(allocator, &extensions, 4);
    try appendU16(allocator, &extensions, 0x0804);
    try appendU16(allocator, &extensions, 0x0403);

    try appendU16(allocator, &extensions, 51);
    try appendU16(allocator, &extensions, 2 + 4 + 32);
    try appendU16(allocator, &extensions, 4 + 32);
    try appendU16(allocator, &extensions, 0x001d);
    try appendU16(allocator, &extensions, 32);
    try extensions.appendNTimes(allocator, 0x22, 32);

    try appendU16(allocator, &hello_body, @intCast(extensions.items.len));
    try hello_body.appendSlice(allocator, extensions.items);

    var handshake: std.ArrayList(u8) = .empty;
    defer handshake.deinit(allocator);
    try appendHandshake(allocator, &handshake, 1, hello_body.items);
    const split = handshake.items.len / 2;
    var records: std.ArrayList(u8) = .empty;
    defer records.deinit(allocator);
    try appendRecord(allocator, &records, 22, handshake.items[0..split]);
    try appendRecord(allocator, &records, 22, handshake.items[split..]);

    var decoded = try decode(allocator, records.items, .{});
    defer decoded.deinit();
    try std.testing.expectEqual(@as(usize, 2), decoded.records.len);
    try std.testing.expectEqual(@as(usize, 1), decoded.messages.len);
    const hello = decoded.messages[0].client_hello;
    try std.testing.expectEqual(@as(u16, 0x0303), hello.legacy_version);
    try std.testing.expectEqualStrings("example.com", hello.server_name.?);
    try std.testing.expectEqual(@as(usize, 2), hello.alpn_protocols.len);
    try std.testing.expectEqualStrings("h2", hello.alpn_protocols[0]);
    try std.testing.expectEqualStrings("http/1.1", hello.alpn_protocols[1]);
    try std.testing.expectEqual(@as(u16, 0x0304), hello.supported_versions[0]);
    try std.testing.expectEqual(@as(u16, 0x001d), hello.supported_groups[0]);
    try std.testing.expectEqual(@as(u16, 0x0804), hello.signature_algorithms[0]);
    try std.testing.expectEqual(@as(u16, 0x001d), hello.key_share_groups[0]);
}

test "tls_decodes_server_hello_and_alert" {
    const allocator = std.testing.allocator;
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    try appendU16(allocator, &body, 0x0303);
    try body.appendNTimes(allocator, 0x33, random_len);
    try body.append(allocator, 0);
    try appendU16(allocator, &body, 0x1301);
    try body.append(allocator, 0);

    var extensions: std.ArrayList(u8) = .empty;
    defer extensions.deinit(allocator);
    try appendU16(allocator, &extensions, 43);
    try appendU16(allocator, &extensions, 2);
    try appendU16(allocator, &extensions, 0x0304);
    try appendU16(allocator, &extensions, 51);
    try appendU16(allocator, &extensions, 36);
    try appendU16(allocator, &extensions, 0x001d);
    try appendU16(allocator, &extensions, 32);
    try extensions.appendNTimes(allocator, 0x44, 32);
    try appendU16(allocator, &body, @intCast(extensions.items.len));
    try body.appendSlice(allocator, extensions.items);

    var handshake: std.ArrayList(u8) = .empty;
    defer handshake.deinit(allocator);
    try appendHandshake(allocator, &handshake, 2, body.items);
    var records: std.ArrayList(u8) = .empty;
    defer records.deinit(allocator);
    try appendRecord(allocator, &records, 22, handshake.items);
    try appendRecord(allocator, &records, 21, &.{ 2, 40 });

    var decoded = try decode(allocator, records.items, .{});
    defer decoded.deinit();
    try std.testing.expectEqual(@as(usize, 1), decoded.messages.len);
    const hello = decoded.messages[0].server_hello;
    try std.testing.expectEqual(@as(u16, 0x1301), hello.cipher_suite);
    try std.testing.expectEqual(@as(?u16, 0x0304), hello.supported_version);
    try std.testing.expectEqual(@as(?u16, 0x001d), hello.key_share_group);
    try std.testing.expectEqual(@as(usize, 1), decoded.alerts.len);
    try std.testing.expectEqual(@as(u8, 40), decoded.alerts[0].description);
}

test "tls_decodes_tls12_certificate_metadata" {
    const allocator = std.testing.allocator;
    const cert_hex =
        "308202a030820188020900f333d238cb10a727300d06092a864886f70d01010b" ++
        "050030123110300e06035504030c076e7a2d74657374301e170d323631323236" ++
        "3133333734395a170d3236313232373133333734395a30123110300e06035504" ++
        "030c076e7a2d7465737430820122300d06092a864886f70d0101010500038201" ++
        "0f003082010a0282010100ef8ada5b93343ed919c1a717a57eeb262b657e471d" ++
        "3d2e58b5dd1ed270997805037adad0ad3005cbfa440ed6bbba60bb9e1d65ffeb" ++
        "b614cdb655ddb87f54a6c9f0b1910d4e04800744b489eabee0c50ba83e95a390" ++
        "0b85d9f6878b280a04339d926a32c74afd0a5ac9a94e2c9e51a6b2901699d3a9" ++
        "1c111eeb3f82ca5b70b9120bd3c0353ebb2ed05021e40de72833549a4ea3f51e" ++
        "238e68d15ca469abbc4753a5a30754e268c53fb868d20f43d58cc838b3cd051e" ++
        "4923f34bb605c8e922fe6958b2116a089383fe9f7ac1d75a82c7c2bbe9019874" ++
        "abcc128613a55cb379b768cd1ccc25a924833e809a20dc4434b51914a226d8ca" ++
        "e9a621eb43c88560f9dc310203010001300d06092a864886f70d01010b050003" ++
        "82010100219ab9041225bc330db30b5599499eedbc93567fb89a8fff33df386b" ++
        "07570a326c35f88bb97e5e61b019835d3d91d8a8eb7b52188ab42c71eb9b7e63" ++
        "42759e999f0b9fa34e5545ff6c419d34f780b2407df01f9dccc80f2f0dc9beb2" ++
        "f43cee3b3698f53d72c72b7816000f6470c29aa0c4fa08c987e046f0f643dd1a" ++
        "156cf6f6d582887592ca5d4d3c58300c513e48eb40ff83f844ab89846052555b" ++
        "7d1cf3a82540d9d0321a40eb6ac2deaac79bdf1007a2551d25a81e5bd614258f" ++
        "acfc43589280efe49f7f0b8711413d8cf86c20ac315288afb07294742f6b154d" ++
        "72aa518e8a42cd4e0ba1c82d224e5396e4e0512bcdf6e804186e5ace4fa77c70" ++
        "824de9cf";
    var cert_buf: [1024]u8 = undefined;
    const cert = try std.fmt.hexToBytes(&cert_buf, cert_hex);
    try std.testing.expectEqual(@as(usize, 676), cert.len);

    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    const list_len = cert.len + 3;
    try body.append(allocator, @truncate(list_len >> 16));
    try body.append(allocator, @truncate(list_len >> 8));
    try body.append(allocator, @truncate(list_len));
    try body.append(allocator, @truncate(cert.len >> 16));
    try body.append(allocator, @truncate(cert.len >> 8));
    try body.append(allocator, @truncate(cert.len));
    try body.appendSlice(allocator, cert);

    var handshake: std.ArrayList(u8) = .empty;
    defer handshake.deinit(allocator);
    try appendHandshake(allocator, &handshake, 11, body.items);
    var records: std.ArrayList(u8) = .empty;
    defer records.deinit(allocator);
    try appendRecord(allocator, &records, 22, handshake.items);

    var decoded = try decode(allocator, records.items, .{});
    defer decoded.deinit();
    const certificates = decoded.messages[0].certificates;
    try std.testing.expectEqual(@as(usize, 1), certificates.len);
    try std.testing.expectEqualStrings("nz-test", certificates[0].common_name.?);
    try std.testing.expectEqualStrings("rsa", certificates[0].public_key_algorithm.?);
    try std.testing.expect(certificates[0].not_before.? < certificates[0].not_after.?);
}
