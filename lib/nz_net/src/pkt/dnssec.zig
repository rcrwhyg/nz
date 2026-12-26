//! DNSSEC 线格式与签名验证。
//!
//! 依据 RFC 4034/4035、RFC 5155 与 RFC 9904；默认使用 Zig 标准库密码学
//! provider。只做验证，不实现签名器或完整信任链递归。

const std = @import("std");
const err = @import("../err.zig");
const crypto_provider = @import("../crypto/provider.zig");
const dns = @import("dns.zig");

const rsa = std.crypto.Certificate.rsa;

pub const Limits = struct {
    max_bitmap_bytes: usize = 8_192,
    max_signer_name_len: usize = 255,
    max_nsec3_iterations: u16 = 10_000,
};

pub const Algorithm = union(enum) {
    rsamd5,
    dsa,
    rsasha1,
    dsa_nsec3_sha1,
    rsasha1_nsec3_sha1,
    rsasha256,
    rsasha512,
    ecc_gost,
    ecdsap256sha256,
    ecdsap384sha384,
    ed25519,
    ed448,
    other: u8,

    pub fn fromU8(value: u8) Algorithm {
        return switch (value) {
            1 => .rsamd5,
            3 => .dsa,
            5 => .rsasha1,
            6 => .dsa_nsec3_sha1,
            7 => .rsasha1_nsec3_sha1,
            8 => .rsasha256,
            10 => .rsasha512,
            12 => .ecc_gost,
            13 => .ecdsap256sha256,
            14 => .ecdsap384sha384,
            15 => .ed25519,
            16 => .ed448,
            else => |tag| .{ .other = tag },
        };
    }

    pub fn asU8(self: Algorithm) u8 {
        return switch (self) {
            .rsamd5 => 1,
            .dsa => 3,
            .rsasha1 => 5,
            .dsa_nsec3_sha1 => 6,
            .rsasha1_nsec3_sha1 => 7,
            .rsasha256 => 8,
            .rsasha512 => 10,
            .ecc_gost => 12,
            .ecdsap256sha256 => 13,
            .ecdsap384sha384 => 14,
            .ed25519 => 15,
            .ed448 => 16,
            .other => |value| value,
        };
    }

    pub fn name(self: Algorithm) []const u8 {
        return switch (self) {
            .rsamd5 => "RSAMD5",
            .dsa => "DSA",
            .rsasha1 => "RSASHA1",
            .dsa_nsec3_sha1 => "DSA-NSEC3-SHA1",
            .rsasha1_nsec3_sha1 => "RSASHA1-NSEC3-SHA1",
            .rsasha256 => "RSASHA256",
            .rsasha512 => "RSASHA512",
            .ecc_gost => "ECC-GOST",
            .ecdsap256sha256 => "ECDSAP256SHA256",
            .ecdsap384sha384 => "ECDSAP384SHA384",
            .ed25519 => "ED25519",
            .ed448 => "ED448",
            .other => "UNKNOWN",
        };
    }

    pub fn validationSupported(self: Algorithm) bool {
        return crypto_provider.dnssecAlgorithmSupported(self.asU8());
    }
};

pub const DigestType = union(enum) {
    sha1,
    sha256,
    gost,
    sha384,
    other: u8,

    pub fn fromU8(value: u8) DigestType {
        return switch (value) {
            1 => .sha1,
            2 => .sha256,
            3 => .gost,
            4 => .sha384,
            else => |tag| .{ .other = tag },
        };
    }

    pub fn asU8(self: DigestType) u8 {
        return switch (self) {
            .sha1 => 1,
            .sha256 => 2,
            .gost => 3,
            .sha384 => 4,
            .other => |value| value,
        };
    }

    pub fn name(self: DigestType) []const u8 {
        return switch (self) {
            .sha1 => "SHA-1",
            .sha256 => "SHA-256",
            .gost => "GOST R 34.11-94",
            .sha384 => "SHA-384",
            .other => "UNKNOWN",
        };
    }

    pub fn validationSupported(self: DigestType) bool {
        return crypto_provider.dsDigestSupported(self.asU8());
    }
};

pub const Dnskey = struct {
    flags: u16,
    protocol: u8,
    algorithm: Algorithm,
    public_key: []const u8,

    pub fn isZoneKey(self: Dnskey) bool {
        return (self.flags & 0x0100) != 0;
    }
};

pub const Ds = struct {
    key_tag: u16,
    algorithm: Algorithm,
    digest_type: DigestType,
    digest: []const u8,
};

pub const Rrsig = struct {
    type_covered: dns.RecordType,
    algorithm: Algorithm,
    labels: u8,
    original_ttl: u32,
    expiration: u32,
    inception: u32,
    key_tag: u16,
    signer_name: []const u8,
    signer_name_wire: []u8,
    signed_prefix: []const u8,
    signature: []const u8,

    pub fn deinit(self: *Rrsig, allocator: std.mem.Allocator) void {
        allocator.free(self.signer_name);
        allocator.free(self.signer_name_wire);
        self.* = undefined;
    }
};

pub const TypeBitmap = struct {
    bytes: []const u8,

    pub fn validate(bytes: []const u8, limits: Limits) err.Error!TypeBitmap {
        if (bytes.len > limits.max_bitmap_bytes) return err.Error.InvalidParameter;
        var cursor: usize = 0;
        var previous_window: ?u8 = null;
        while (cursor < bytes.len) {
            if (bytes.len - cursor < 2) return err.Error.InvalidParameter;
            const window = bytes[cursor];
            const length = bytes[cursor + 1];
            if (length == 0 or length > 32) return err.Error.InvalidParameter;
            if (previous_window) |previous| {
                if (window <= previous) return err.Error.InvalidParameter;
            }
            cursor += 2;
            if (bytes.len - cursor < length) return err.Error.InvalidParameter;
            if (bytes[cursor + length - 1] == 0) {
                return err.Error.InvalidParameter;
            }
            previous_window = window;
            cursor += length;
        }
        return .{ .bytes = bytes };
    }

    pub fn contains(self: TypeBitmap, record_type: u16) bool {
        const window = record_type >> 8;
        const bit = record_type & 0xFF;
        const byte_index = bit / 8;
        const mask = @as(u8, 0x80) >> @intCast(bit % 8);
        var cursor: usize = 0;
        while (cursor < self.bytes.len) {
            const current_window = self.bytes[cursor];
            const length = self.bytes[cursor + 1];
            cursor += 2;
            if (current_window == window) {
                if (byte_index >= length) return false;
                return (self.bytes[cursor + byte_index] & mask) != 0;
            }
            cursor += length;
        }
        return false;
    }
};

pub const Nsec = struct {
    next_domain_name: []u8,
    next_domain_wire: []u8,
    bitmap: TypeBitmap,

    pub fn deinit(self: *Nsec, allocator: std.mem.Allocator) void {
        allocator.free(self.next_domain_name);
        allocator.free(self.next_domain_wire);
        self.* = undefined;
    }
};

pub const Nsec3 = struct {
    hash_algorithm: u8,
    flags: u8,
    iterations: u16,
    salt: []const u8,
    next_hashed_owner: []const u8,
    bitmap: TypeBitmap,
};

pub const Nsec3Param = struct {
    hash_algorithm: u8,
    flags: u8,
    iterations: u16,
    salt: []const u8,
};

pub fn decodeDnskey(rdata: []const u8) err.Error!Dnskey {
    if (rdata.len < 5) return err.Error.InvalidParameter;
    const public_key = rdata[4..];
    if (public_key.len == 0) return err.Error.InvalidParameter;
    return .{
        .flags = std.mem.readInt(u16, rdata[0..2], .big),
        .protocol = rdata[2],
        .algorithm = Algorithm.fromU8(rdata[3]),
        .public_key = public_key,
    };
}

pub fn decodeDs(rdata: []const u8) err.Error!Ds {
    if (rdata.len < 5) return err.Error.InvalidParameter;
    const digest = rdata[4..];
    if (digest.len == 0) return err.Error.InvalidParameter;
    return .{
        .key_tag = std.mem.readInt(u16, rdata[0..2], .big),
        .algorithm = Algorithm.fromU8(rdata[2]),
        .digest_type = DigestType.fromU8(rdata[3]),
        .digest = digest,
    };
}

pub fn decodeRrsig(
    allocator: std.mem.Allocator,
    rdata: []const u8,
    limits: Limits,
) err.Error!Rrsig {
    if (rdata.len < 19) return err.Error.InvalidParameter;
    var wire: std.ArrayList(u8) = .empty;
    errdefer wire.deinit(allocator);
    const next_offset = try appendCanonicalName(
        allocator,
        rdata,
        18,
        rdata.len,
        false,
        &wire,
    );
    if (wire.items.len > limits.max_signer_name_len) {
        return err.Error.InvalidParameter;
    }
    const signature = rdata[next_offset..];
    if (signature.len == 0) return err.Error.InvalidParameter;
    const signer_wire = try wire.toOwnedSlice(allocator);
    errdefer allocator.free(signer_wire);
    const signer_name = try nameWireToDotted(allocator, signer_wire);
    return .{
        .type_covered = dns.RecordType.fromU16(std.mem.readInt(u16, rdata[0..2], .big)),
        .algorithm = Algorithm.fromU8(rdata[2]),
        .labels = rdata[3],
        .original_ttl = std.mem.readInt(u32, rdata[4..8], .big),
        .expiration = std.mem.readInt(u32, rdata[8..12], .big),
        .inception = std.mem.readInt(u32, rdata[12..16], .big),
        .key_tag = std.mem.readInt(u16, rdata[16..18], .big),
        .signer_name = signer_name,
        .signer_name_wire = signer_wire,
        .signed_prefix = rdata[0..next_offset],
        .signature = signature,
    };
}

pub fn decodeNsec(
    allocator: std.mem.Allocator,
    rdata: []const u8,
    limits: Limits,
) err.Error!Nsec {
    if (rdata.len < 2) return err.Error.InvalidParameter;
    var wire: std.ArrayList(u8) = .empty;
    errdefer wire.deinit(allocator);
    const next_offset = try appendCanonicalName(
        allocator,
        rdata,
        0,
        rdata.len,
        false,
        &wire,
    );
    if (next_offset >= rdata.len) return err.Error.InvalidParameter;
    const bitmap = try TypeBitmap.validate(rdata[next_offset..], limits);
    const next_wire = try wire.toOwnedSlice(allocator);
    errdefer allocator.free(next_wire);
    return .{
        .next_domain_name = try nameWireToDotted(allocator, next_wire),
        .next_domain_wire = next_wire,
        .bitmap = bitmap,
    };
}

pub fn decodeNsec3(rdata: []const u8, limits: Limits) err.Error!Nsec3 {
    if (rdata.len < 6) return err.Error.InvalidParameter;
    const salt_len = rdata[4];
    var cursor: usize = 5;
    if (cursor + salt_len + 1 > rdata.len) return err.Error.InvalidParameter;
    const salt = rdata[cursor .. cursor + salt_len];
    cursor += salt_len;
    const hash_len = rdata[cursor];
    cursor += 1;
    if (hash_len == 0 or cursor + hash_len >= rdata.len) {
        return err.Error.InvalidParameter;
    }
    const next_hashed = rdata[cursor .. cursor + hash_len];
    cursor += hash_len;
    return .{
        .hash_algorithm = rdata[0],
        .flags = rdata[1],
        .iterations = std.mem.readInt(u16, rdata[2..4], .big),
        .salt = salt,
        .next_hashed_owner = next_hashed,
        .bitmap = try TypeBitmap.validate(rdata[cursor..], limits),
    };
}

pub fn decodeNsec3Param(rdata: []const u8) err.Error!Nsec3Param {
    if (rdata.len < 5) return err.Error.InvalidParameter;
    const salt_len = rdata[4];
    if (5 + @as(usize, salt_len) != rdata.len) {
        return err.Error.InvalidParameter;
    }
    return .{
        .hash_algorithm = rdata[0],
        .flags = rdata[1],
        .iterations = std.mem.readInt(u16, rdata[2..4], .big),
        .salt = rdata[5..],
    };
}

pub fn keyTag(rdata: []const u8) u16 {
    if (rdata.len >= 7 and rdata[3] == 1) {
        var cursor: usize = 5;
        var exponent_len: usize = rdata[4];
        if (exponent_len == 0) {
            exponent_len = std.mem.readInt(u16, rdata[5..7], .big);
            cursor = 7;
        }
        const modulus_start = cursor + exponent_len;
        if (modulus_start + 4 <= rdata.len) {
            const offset = rdata.len - 4;
            return (@as(u16, rdata[offset]) << 8) | rdata[offset + 1];
        }
    }
    var accumulator: u32 = 0;
    for (rdata, 0..) |byte, index| {
        if ((index & 1) == 1) {
            accumulator += byte;
        } else {
            accumulator += @as(u32, byte) << 8;
        }
    }
    accumulator += (accumulator >> 16) & 0xFFFF;
    return @truncate(accumulator & 0xFFFF);
}

pub fn dsDigest(
    allocator: std.mem.Allocator,
    owner_name: []const u8,
    dnskey_rdata: []const u8,
    digest_type: DigestType,
) err.Error![]u8 {
    if (!digest_type.validationSupported()) return err.Error.NotImplemented;
    var owner_wire: std.ArrayList(u8) = .empty;
    defer owner_wire.deinit(allocator);
    try encodeDottedName(allocator, owner_name, &owner_wire);
    switch (digest_type) {
        .sha1 => {
            const out = allocator.alloc(u8, 20) catch return err.Error.OutOfMemory;
            var hasher = std.crypto.hash.Sha1.init(.{});
            hasher.update(owner_wire.items);
            hasher.update(dnskey_rdata);
            hasher.final(out[0..20]);
            return out;
        },
        .sha256 => {
            const out = allocator.alloc(u8, 32) catch return err.Error.OutOfMemory;
            var hasher = std.crypto.hash.sha2.Sha256.init(.{});
            hasher.update(owner_wire.items);
            hasher.update(dnskey_rdata);
            hasher.final(out[0..32]);
            return out;
        },
        .sha384 => {
            const out = allocator.alloc(u8, 48) catch return err.Error.OutOfMemory;
            var hasher = std.crypto.hash.sha2.Sha384.init(.{});
            hasher.update(owner_wire.items);
            hasher.update(dnskey_rdata);
            hasher.final(out[0..48]);
            return out;
        },
        else => return err.Error.NotImplemented,
    }
}

pub fn dsMatches(
    allocator: std.mem.Allocator,
    owner_name: []const u8,
    dnskey_rdata: []const u8,
    ds: Ds,
) err.Error!bool {
    if (ds.key_tag != keyTag(dnskey_rdata)) return false;
    const dnskey = try decodeDnskey(dnskey_rdata);
    if (ds.algorithm.asU8() != dnskey.algorithm.asU8()) return false;
    const computed = try dsDigest(allocator, owner_name, dnskey_rdata, ds.digest_type);
    defer allocator.free(computed);
    return std.mem.eql(u8, computed, ds.digest);
}

pub fn nsec3Hash(
    allocator: std.mem.Allocator,
    owner_name: []const u8,
    salt: []const u8,
    iterations: u16,
    limits: Limits,
) err.Error![]u8 {
    if (iterations > limits.max_nsec3_iterations) {
        return err.Error.InvalidParameter;
    }
    var owner_wire: std.ArrayList(u8) = .empty;
    defer owner_wire.deinit(allocator);
    try encodeDottedName(allocator, owner_name, &owner_wire);
    const Sha1 = std.crypto.hash.Sha1;
    var digest: [Sha1.digest_length]u8 = undefined;
    var hasher = Sha1.init(.{});
    hasher.update(owner_wire.items);
    hasher.update(salt);
    hasher.final(&digest);
    var round: u16 = 0;
    while (round < iterations) : (round += 1) {
        hasher = Sha1.init(.{});
        hasher.update(&digest);
        hasher.update(salt);
        hasher.final(&digest);
    }
    const out = allocator.alloc(u8, digest.len) catch return err.Error.OutOfMemory;
    @memcpy(out, &digest);
    return out;
}

pub fn verifyRrsig(
    allocator: std.mem.Allocator,
    packet: []const u8,
    records: []const dns.ResourceRecord,
    rrsig: Rrsig,
    dnskey_rdata: []const u8,
    dnskey: Dnskey,
    now_unix: u32,
) err.Error!void {
    if (records.len == 0) return err.Error.InvalidParameter;
    const covered = records[0].record_type;
    const record_class = records[0].record_class;
    for (records) |record| {
        if (!record.record_type.eql(covered) or
            !record.record_class.eql(record_class) or
            !record.record_type.eql(rrsig.type_covered))
        {
            return err.Error.InvalidParameter;
        }
    }
    if (dnskey.protocol != 3 or !dnskey.isZoneKey()) {
        return err.Error.InvalidParameter;
    }
    if (rrsig.key_tag != keyTag(dnskey_rdata) or
        rrsig.algorithm.asU8() != dnskey.algorithm.asU8())
    {
        return err.Error.InvalidParameter;
    }
    if (!rrsigValidTime(now_unix, rrsig.inception, rrsig.expiration)) {
        return err.Error.InvalidParameter;
    }
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const signed_data = try buildSignedData(
        scratch,
        packet,
        records,
        rrsig,
    );
    try verifySignature(
        rrsig.algorithm,
        dnskey.public_key,
        rrsig.signature,
        signed_data,
    );
}

pub fn verifySignature(
    algorithm: Algorithm,
    public_key: []const u8,
    signature: []const u8,
    message: []const u8,
) err.Error!void {
    if (!algorithm.validationSupported()) return err.Error.NotImplemented;
    switch (algorithm) {
        .rsasha1, .rsasha1_nsec3_sha1 => try verifyRsa(
            std.crypto.hash.Sha1,
            public_key,
            signature,
            message,
        ),
        .rsasha256 => try verifyRsa(
            std.crypto.hash.sha2.Sha256,
            public_key,
            signature,
            message,
        ),
        .rsasha512 => try verifyRsa(
            std.crypto.hash.sha2.Sha512,
            public_key,
            signature,
            message,
        ),
        .ecdsap256sha256 => try verifyEcdsaP256(public_key, signature, message),
        .ecdsap384sha384 => try verifyEcdsaP384(public_key, signature, message),
        .ed25519 => try verifyEd25519(public_key, signature, message),
        else => return err.Error.NotImplemented,
    }
}

fn buildSignedData(
    allocator: std.mem.Allocator,
    packet: []const u8,
    records: []const dns.ResourceRecord,
    rrsig: Rrsig,
) err.Error![]const u8 {
    var owner_wire: std.ArrayList(u8) = .empty;
    defer owner_wire.deinit(allocator);
    try encodeDottedName(allocator, records[0].name, &owner_wire);
    var wildcard_owner: std.ArrayList(u8) = .empty;
    defer wildcard_owner.deinit(allocator);
    const signed_owner = try signedOwnerWire(
        allocator,
        owner_wire.items,
        rrsig.labels,
        &wildcard_owner,
    );
    var canonical_rdatas: std.ArrayList([]u8) = .empty;
    defer {
        for (canonical_rdatas.items) |rdata| allocator.free(rdata);
        canonical_rdatas.deinit(allocator);
    }
    for (records) |record| {
        {
            var record_owner: std.ArrayList(u8) = .empty;
            defer record_owner.deinit(allocator);
            try encodeDottedName(allocator, record.name, &record_owner);
            if (!std.mem.eql(u8, record_owner.items, owner_wire.items)) {
                return err.Error.InvalidParameter;
            }
        }
        const canonical = try canonicalizeRdata(
            allocator,
            packet,
            record.rdata_offset,
            record.rdata_length,
            record.record_type,
        );
        errdefer allocator.free(canonical);
        canonical_rdatas.append(allocator, canonical) catch
            return err.Error.OutOfMemory;
    }
    std.mem.sort(
        []u8,
        canonical_rdatas.items,
        {},
        canonicalRdataLessThan,
    );
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    out.appendSlice(allocator, rrsig.signed_prefix) catch
        return err.Error.OutOfMemory;
    for (canonical_rdatas.items) |rdata| {
        if (rdata.len > std.math.maxInt(u16)) return err.Error.InvalidParameter;
        out.appendSlice(allocator, signed_owner) catch
            return err.Error.OutOfMemory;
        try appendU16Big(allocator, &out, rrsig.type_covered.asU16());
        try appendU16Big(allocator, &out, records[0].record_class.asU16());
        try appendU32Big(allocator, &out, rrsig.original_ttl);
        try appendU16Big(allocator, &out, @intCast(rdata.len));
        out.appendSlice(allocator, rdata) catch return err.Error.OutOfMemory;
    }
    return out.toOwnedSlice(allocator) catch err.Error.OutOfMemory;
}

fn signedOwnerWire(
    allocator: std.mem.Allocator,
    owner_wire: []const u8,
    labels: u8,
    wildcard_out: *std.ArrayList(u8),
) err.Error![]const u8 {
    var label_count: usize = 0;
    var cursor: usize = 0;
    while (cursor < owner_wire.len) {
        const length = owner_wire[cursor];
        if (length == 0) break;
        if (cursor + 1 + length >= owner_wire.len) {
            return err.Error.InvalidParameter;
        }
        label_count += 1;
        cursor += 1 + length;
    }
    if (cursor >= owner_wire.len or owner_wire[cursor] != 0 or
        @as(usize, labels) > label_count)
    {
        return err.Error.InvalidParameter;
    }
    if (@as(usize, labels) == label_count) return owner_wire;

    var skip = label_count - @as(usize, labels);
    cursor = 0;
    while (skip > 0) : (skip -= 1) {
        const length = owner_wire[cursor];
        if (length == 0) return err.Error.InvalidParameter;
        cursor += 1 + length;
    }
    wildcard_out.append(allocator, 1) catch return err.Error.OutOfMemory;
    wildcard_out.append(allocator, '*') catch return err.Error.OutOfMemory;
    wildcard_out.appendSlice(allocator, owner_wire[cursor..]) catch
        return err.Error.OutOfMemory;
    return wildcard_out.items;
}

fn canonicalRdataLessThan(_: void, left: []u8, right: []u8) bool {
    return std.mem.order(u8, left, right) == .lt;
}

fn canonicalizeRdata(
    allocator: std.mem.Allocator,
    packet: []const u8,
    offset: usize,
    length: u16,
    record_type: dns.RecordType,
) err.Error![]u8 {
    const end = offset + length;
    if (end > packet.len) return err.Error.InvalidParameter;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    switch (record_type.asU16()) {
        2, 3, 4, 5, 7, 8, 9, 12, 39 => {
            // NS, MD, MF, CNAME, MB, MG, MR, PTR, DNAME.
            const next = try appendCanonicalName(
                allocator,
                packet,
                offset,
                end,
                true,
                &out,
            );
            if (next != end) return err.Error.InvalidParameter;
        },
        6 => {
            // SOA: MNAME, RNAME, then five 32-bit fields.
            const first = try appendCanonicalName(
                allocator,
                packet,
                offset,
                end,
                true,
                &out,
            );
            const second = try appendCanonicalName(
                allocator,
                packet,
                first,
                end,
                true,
                &out,
            );
            if (end - second != 20) return err.Error.InvalidParameter;
            out.appendSlice(allocator, packet[second..end]) catch
                return err.Error.OutOfMemory;
        },
        14, 17 => {
            // MINFO and RP contain two domain names.
            const first = try appendCanonicalName(
                allocator,
                packet,
                offset,
                end,
                true,
                &out,
            );
            const second = try appendCanonicalName(
                allocator,
                packet,
                first,
                end,
                true,
                &out,
            );
            if (second != end) return err.Error.InvalidParameter;
        },
        15, 18, 21, 36 => {
            // MX, AFSDB, RT and KX: 16-bit preference/subtype followed by a name.
            if (length < 3) return err.Error.InvalidParameter;
            out.appendSlice(allocator, packet[offset .. offset + 2]) catch
                return err.Error.OutOfMemory;
            const next = try appendCanonicalName(
                allocator,
                packet,
                offset + 2,
                end,
                true,
                &out,
            );
            if (next != end) return err.Error.InvalidParameter;
        },
        33 => {
            // SRV: priority, weight, port, then target name.
            if (length < 7) return err.Error.InvalidParameter;
            out.appendSlice(allocator, packet[offset .. offset + 6]) catch
                return err.Error.OutOfMemory;
            const next = try appendCanonicalName(
                allocator,
                packet,
                offset + 6,
                end,
                true,
                &out,
            );
            if (next != end) return err.Error.InvalidParameter;
        },
        26 => {
            // PX: 16-bit preference followed by MAP822 and MAPX400 names.
            if (length < 3) return err.Error.InvalidParameter;
            out.appendSlice(allocator, packet[offset .. offset + 2]) catch
                return err.Error.OutOfMemory;
            const first = try appendCanonicalName(
                allocator,
                packet,
                offset + 2,
                end,
                true,
                &out,
            );
            const second = try appendCanonicalName(
                allocator,
                packet,
                first,
                end,
                true,
                &out,
            );
            if (second != end) return err.Error.InvalidParameter;
        },
        24, 46 => {
            // SIG and RRSIG share the 18-byte prefix, signer name and signature.
            if (length < 19) return err.Error.InvalidParameter;
            out.appendSlice(allocator, packet[offset .. offset + 18]) catch
                return err.Error.OutOfMemory;
            const signer_end = try appendCanonicalName(
                allocator,
                packet,
                offset + 18,
                end,
                true,
                &out,
            );
            if (signer_end >= end) return err.Error.InvalidParameter;
            out.appendSlice(allocator, packet[signer_end..end]) catch
                return err.Error.OutOfMemory;
        },
        30 => {
            // NXT: next domain name followed by a raw type bitmap.
            const next = try appendCanonicalName(
                allocator,
                packet,
                offset,
                end,
                true,
                &out,
            );
            if (next >= end) return err.Error.InvalidParameter;
            out.appendSlice(allocator, packet[next..end]) catch
                return err.Error.OutOfMemory;
        },
        47 => {
            // NSEC: next domain name followed by a windowed type bitmap.
            const next = try appendCanonicalName(
                allocator,
                packet,
                offset,
                end,
                true,
                &out,
            );
            _ = try TypeBitmap.validate(packet[next..end], .{});
            out.appendSlice(allocator, packet[next..end]) catch
                return err.Error.OutOfMemory;
        },
        35 => {
            // NAPTR: order, preference, three character-strings, replacement name.
            if (length < 7) return err.Error.InvalidParameter;
            out.appendSlice(allocator, packet[offset .. offset + 4]) catch
                return err.Error.OutOfMemory;
            var cursor: usize = offset + 4;
            for (0..3) |_| {
                cursor = try appendCharacterString(
                    allocator,
                    packet,
                    cursor,
                    end,
                    &out,
                );
            }
            const replacement_end = try appendCanonicalName(
                allocator,
                packet,
                cursor,
                end,
                true,
                &out,
            );
            if (replacement_end != end) return err.Error.InvalidParameter;
        },
        38 => {
            // A6: prefix length, address suffix, optional prefix name.
            if (length < 2) return err.Error.InvalidParameter;
            const prefix_length = packet[offset];
            if (prefix_length > 128) return err.Error.InvalidParameter;
            out.append(allocator, prefix_length) catch
                return err.Error.OutOfMemory;
            const suffix_length = (128 - @as(usize, prefix_length) + 7) / 8;
            const suffix_end = offset + 1 + suffix_length;
            if (suffix_end > end) return err.Error.InvalidParameter;
            out.appendSlice(allocator, packet[offset + 1 .. suffix_end]) catch
                return err.Error.OutOfMemory;
            if (prefix_length == 0) {
                if (suffix_end != end) return err.Error.InvalidParameter;
            } else {
                const next = try appendCanonicalName(
                    allocator,
                    packet,
                    suffix_end,
                    end,
                    true,
                    &out,
                );
                if (next != end) return err.Error.InvalidParameter;
            }
        },
        else => {
            out.appendSlice(allocator, packet[offset..end]) catch
                return err.Error.OutOfMemory;
        },
    }
    return out.toOwnedSlice(allocator) catch err.Error.OutOfMemory;
}

fn appendCharacterString(
    allocator: std.mem.Allocator,
    packet: []const u8,
    offset: usize,
    end: usize,
    out: *std.ArrayList(u8),
) err.Error!usize {
    if (offset >= end) return err.Error.InvalidParameter;
    const length = packet[offset];
    if (offset + 1 + length > end) return err.Error.InvalidParameter;
    out.appendSlice(allocator, packet[offset .. offset + 1 + length]) catch
        return err.Error.OutOfMemory;
    return offset + 1 + length;
}

fn appendCanonicalName(
    allocator: std.mem.Allocator,
    packet: []const u8,
    start_offset: usize,
    consumed_limit: usize,
    allow_pointer: bool,
    out: *std.ArrayList(u8),
) err.Error!usize {
    if (start_offset >= packet.len or consumed_limit > packet.len or
        start_offset >= consumed_limit)
    {
        return err.Error.InvalidParameter;
    }
    const name_start = out.items.len;
    var cursor = start_offset;
    var next_offset: ?usize = null;
    var last_was_pointer = false;
    var steps: usize = 0;
    while (steps < packet.len) : (steps += 1) {
        if (cursor >= packet.len) return err.Error.InvalidParameter;
        const length_byte = packet[cursor];
        if (length_byte == 0) {
            if (next_offset == null) {
                if (cursor + 1 > consumed_limit) return err.Error.InvalidParameter;
                next_offset = cursor + 1;
            }
            out.append(allocator, 0) catch return err.Error.OutOfMemory;
            if (out.items.len - name_start > 255) return err.Error.InvalidParameter;
            return next_offset.?;
        }
        const kind = length_byte >> 6;
        if (kind == 0) {
            const label_len: usize = length_byte & 0x3F;
            if (label_len == 0 or cursor + 1 + label_len > packet.len) {
                return err.Error.InvalidParameter;
            }
            if (next_offset == null and cursor + 1 + label_len > consumed_limit) {
                return err.Error.InvalidParameter;
            }
            out.append(allocator, @intCast(label_len)) catch
                return err.Error.OutOfMemory;
            for (packet[cursor + 1 .. cursor + 1 + label_len]) |byte| {
                out.append(
                    allocator,
                    if (byte >= 'A' and byte <= 'Z') byte + 32 else byte,
                ) catch return err.Error.OutOfMemory;
            }
            if (out.items.len - name_start > 255) return err.Error.InvalidParameter;
            cursor += 1 + label_len;
            last_was_pointer = false;
            continue;
        }
        if (kind == 3) {
            if (!allow_pointer or last_was_pointer) return err.Error.InvalidParameter;
            if (cursor + 2 > packet.len) return err.Error.InvalidParameter;
            if (next_offset == null and cursor + 2 > consumed_limit) {
                return err.Error.InvalidParameter;
            }
            const pointer =
                (@as(usize, length_byte & 0x3F) << 8) | packet[cursor + 1];
            if (pointer >= packet.len) return err.Error.InvalidParameter;
            if (next_offset == null) next_offset = cursor + 2;
            cursor = pointer;
            last_was_pointer = true;
            continue;
        }
        return err.Error.InvalidParameter;
    }
    return err.Error.InvalidParameter;
}

fn encodeDottedName(
    allocator: std.mem.Allocator,
    name: []const u8,
    out: *std.ArrayList(u8),
) err.Error!void {
    if (name.len == 0 or name.len > 255) return err.Error.InvalidParameter;
    var label_start: usize = 0;
    var label_length: usize = 0;
    var total_len: usize = 0;
    for (name, 0..) |byte, index| {
        if (byte == '.') {
            if (label_length > 0) {
                if (label_length > 63) return err.Error.InvalidParameter;
                out.append(allocator, @intCast(label_length)) catch
                    return err.Error.OutOfMemory;
                for (name[label_start..index]) |label_byte| {
                    out.append(
                        allocator,
                        if (label_byte >= 'A' and label_byte <= 'Z')
                            label_byte + 32
                        else
                            label_byte,
                    ) catch return err.Error.OutOfMemory;
                }
                total_len += label_length + 1;
                label_length = 0;
            }
            continue;
        }
        if (label_length == 0) label_start = index;
        label_length += 1;
    }
    if (label_length > 0) {
        if (label_length > 63) return err.Error.InvalidParameter;
        out.append(allocator, @intCast(label_length)) catch
            return err.Error.OutOfMemory;
        for (name[label_start..]) |label_byte| {
            out.append(
                allocator,
                if (label_byte >= 'A' and label_byte <= 'Z')
                    label_byte + 32
                else
                    label_byte,
            ) catch return err.Error.OutOfMemory;
        }
        total_len += label_length + 1;
    }
    out.append(allocator, 0) catch return err.Error.OutOfMemory;
    if (total_len + 1 > 255) return err.Error.InvalidParameter;
}

fn nameWireToDotted(
    allocator: std.mem.Allocator,
    wire: []const u8,
) err.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var cursor: usize = 0;
    while (cursor < wire.len) {
        const length = wire[cursor];
        cursor += 1;
        if (length == 0) break;
        if (cursor + length > wire.len) return err.Error.InvalidParameter;
        out.appendSlice(allocator, wire[cursor .. cursor + length]) catch
            return err.Error.OutOfMemory;
        out.append(allocator, '.') catch return err.Error.OutOfMemory;
        cursor += length;
    }
    if (out.items.len == 0) {
        out.append(allocator, '.') catch return err.Error.OutOfMemory;
    }
    return out.toOwnedSlice(allocator) catch err.Error.OutOfMemory;
}

fn appendU16Big(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: u16,
) err.Error!void {
    var bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &bytes, value, .big);
    out.appendSlice(allocator, &bytes) catch return err.Error.OutOfMemory;
}

fn appendU32Big(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    value: u32,
) err.Error!void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    out.appendSlice(allocator, &bytes) catch return err.Error.OutOfMemory;
}

fn rrsigValidTime(now: u32, inception: u32, expiration: u32) bool {
    return !serialGreater(inception, now) and serialGreater(expiration, now);
}

fn serialGreater(a: u32, b: u32) bool {
    const difference: i32 = @bitCast(a -% b);
    return difference > 0 and difference != std.math.minInt(i32);
}

fn parseRsaPublicKey(public_key: []const u8) err.Error!rsa.PublicKey {
    if (public_key.len < 3) return err.Error.InvalidParameter;
    var cursor: usize = 1;
    var exponent_len: usize = public_key[0];
    if (exponent_len == 0) {
        exponent_len = std.mem.readInt(u16, public_key[1..3], .big);
        cursor = 3;
    }
    if (exponent_len == 0 or cursor + exponent_len >= public_key.len) {
        return err.Error.InvalidParameter;
    }
    const exponent = public_key[cursor .. cursor + exponent_len];
    const modulus = public_key[cursor + exponent_len ..];
    return rsa.PublicKey.fromBytes(exponent, modulus) catch
        err.Error.InvalidParameter;
}

fn verifyRsa(
    comptime Hash: type,
    public_key: []const u8,
    signature: []const u8,
    message: []const u8,
) err.Error!void {
    const key = try parseRsaPublicKey(public_key);
    const modulus_bytes = (key.n.bits() + 7) / 8;
    if (signature.len != modulus_bytes) return err.Error.InvalidParameter;
    switch (modulus_bytes) {
        64 => if (comptime Hash.digest_length <= 32) {
            try verifyRsaLength(Hash, 64, key, signature, message);
        } else {
            return err.Error.InvalidParameter;
        },
        96 => try verifyRsaLength(Hash, 96, key, signature, message),
        128 => try verifyRsaLength(Hash, 128, key, signature, message),
        160 => try verifyRsaLength(Hash, 160, key, signature, message),
        192 => try verifyRsaLength(Hash, 192, key, signature, message),
        256 => try verifyRsaLength(Hash, 256, key, signature, message),
        384 => try verifyRsaLength(Hash, 384, key, signature, message),
        512 => try verifyRsaLength(Hash, 512, key, signature, message),
        else => return err.Error.NotImplemented,
    }
}

fn verifyRsaLength(
    comptime Hash: type,
    comptime length: usize,
    key: rsa.PublicKey,
    signature: []const u8,
    message: []const u8,
) err.Error!void {
    if (signature.len != length) return err.Error.InvalidParameter;
    var sig: [length]u8 = undefined;
    @memcpy(&sig, signature);
    rsa.PKCS1v1_5Signature.verify(
        length,
        &sig,
        message,
        key,
        Hash,
    ) catch return err.Error.InvalidParameter;
}

fn verifyEcdsaP256(
    public_key: []const u8,
    signature: []const u8,
    message: []const u8,
) err.Error!void {
    if (public_key.len != 64 or signature.len != 64) {
        return err.Error.InvalidParameter;
    }
    var sec1: [65]u8 = undefined;
    sec1[0] = 0x04;
    @memcpy(sec1[1..], public_key);
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const pk = Ecdsa.PublicKey.fromSec1(&sec1) catch
        return err.Error.InvalidParameter;
    const sig = Ecdsa.Signature.fromBytes(signature[0..64].*);
    sig.verify(message, pk) catch return err.Error.InvalidParameter;
}

fn verifyEcdsaP384(
    public_key: []const u8,
    signature: []const u8,
    message: []const u8,
) err.Error!void {
    if (public_key.len != 96 or signature.len != 96) {
        return err.Error.InvalidParameter;
    }
    var sec1: [97]u8 = undefined;
    sec1[0] = 0x04;
    @memcpy(sec1[1..], public_key);
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP384Sha384;
    const pk = Ecdsa.PublicKey.fromSec1(&sec1) catch
        return err.Error.InvalidParameter;
    const sig = Ecdsa.Signature.fromBytes(signature[0..96].*);
    sig.verify(message, pk) catch return err.Error.InvalidParameter;
}

fn verifyEd25519(
    public_key: []const u8,
    signature: []const u8,
    message: []const u8,
) err.Error!void {
    if (public_key.len != 32 or signature.len != 64) {
        return err.Error.InvalidParameter;
    }
    const Ed25519 = std.crypto.sign.Ed25519;
    const pk = Ed25519.PublicKey.fromBytes(public_key[0..32].*) catch
        return err.Error.InvalidParameter;
    const sig = Ed25519.Signature.fromBytes(signature[0..64].*);
    sig.verify(message, pk) catch return err.Error.InvalidParameter;
}

test "dnssec_type_bitmap_and_well_known_parsers" {
    try std.testing.expectError(
        err.Error.InvalidParameter,
        TypeBitmap.validate(&.{ 0, 0 }, .{}),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        TypeBitmap.validate(&.{ 1, 1, 0, 0, 1, 1 }, .{}),
    );
    const bitmap = try TypeBitmap.validate(&.{ 0, 4, 0x40, 0, 0, 0x08 }, .{});
    try std.testing.expect(bitmap.contains(1));
    try std.testing.expect(!bitmap.contains(2));
    try std.testing.expect(bitmap.contains(28));

    const dnskey_rdata = [_]u8{
        0x01, 0x01, 3, 15,
    } ++ @as([32]u8, @splat(0x42));
    const dnskey = try decodeDnskey(&dnskey_rdata);
    try std.testing.expect(dnskey.isZoneKey());
    try std.testing.expectEqual(Algorithm.ed25519, dnskey.algorithm);
    const tag = keyTag(&dnskey_rdata);
    const alg1_dnskey = [_]u8{
        0x01, 0x01, 3,    1,
        3,    1,    0,    1,
        0x11, 0x22, 0x33, 0x44,
        0x55, 0x66, 0x77, 0x88,
    };
    try std.testing.expectEqual(@as(u16, 0x5566), keyTag(&alg1_dnskey));
    var ds_rdata: [4 + 32]u8 = undefined;
    std.mem.writeInt(u16, ds_rdata[0..2], tag, .big);
    ds_rdata[2] = 15;
    ds_rdata[3] = 2;
    const digest = try dsDigest(
        std.testing.allocator,
        "example.com.",
        &dnskey_rdata,
        .sha256,
    );
    defer std.testing.allocator.free(digest);
    @memcpy(ds_rdata[4..], digest);
    const ds = try decodeDs(&ds_rdata);
    try std.testing.expect(try dsMatches(
        std.testing.allocator,
        "example.com.",
        &dnskey_rdata,
        ds,
    ));
}

test "dnssec_ed25519_rrsig_verification_positive_and_negative" {
    const allocator = std.testing.allocator;
    const Ed25519 = std.crypto.sign.Ed25519;
    const key_pair = try Ed25519.KeyPair.generateDeterministic(@splat(0x55));
    const public_key = key_pair.public_key.toBytes();
    var dnskey_rdata: [4 + 32]u8 = undefined;
    dnskey_rdata[0] = 0x01;
    dnskey_rdata[1] = 0x01;
    dnskey_rdata[2] = 3;
    dnskey_rdata[3] = 15;
    @memcpy(dnskey_rdata[4..], &public_key);
    const dnskey = try decodeDnskey(&dnskey_rdata);

    const message = try buildDnsTestMessage(allocator);
    defer allocator.free(message);
    var packet = try dns.DecodedPacket.decode(allocator, message);
    defer packet.deinit();
    const records = packet.answers.items;
    const now: u32 = 1_700_000_000;
    var rdata_prefix = [_]u8{
        0, 1, 15, 3,
        0,    0,    1,    0x2C, // TTL
        0x65, 0x53, 0xFF, 0x10,
        0x65, 0x53, 0xE2, 0xF0,
        0, 0, // key tag filled below
    };
    std.mem.writeInt(u16, rdata_prefix[16..18], keyTag(&dnskey_rdata), .big);
    var signer_name: std.ArrayList(u8) = .empty;
    defer signer_name.deinit(allocator);
    try encodeDottedName(allocator, "example.com.", &signer_name);
    var unsigned_rdata: std.ArrayList(u8) = .empty;
    defer unsigned_rdata.deinit(allocator);
    try unsigned_rdata.appendSlice(allocator, &rdata_prefix);
    try unsigned_rdata.appendSlice(allocator, signer_name.items);

    const rrsig_for_sign = Rrsig{
        .type_covered = .a,
        .algorithm = .ed25519,
        .labels = 3,
        .original_ttl = 300,
        .expiration = now + 3_600,
        .inception = now - 3_600,
        .key_tag = keyTag(&dnskey_rdata),
        .signer_name = "",
        .signer_name_wire = signer_name.items,
        .signed_prefix = unsigned_rdata.items,
        .signature = &.{},
    };
    const signed_data = try buildSignedData(allocator, message, records, rrsig_for_sign);
    defer allocator.free(signed_data);
    const signature = try key_pair.sign(signed_data, null);
    const sig_bytes = signature.toBytes();
    var rrsig_rdata: std.ArrayList(u8) = .empty;
    defer rrsig_rdata.deinit(allocator);
    try rrsig_rdata.appendSlice(allocator, unsigned_rdata.items);
    try rrsig_rdata.appendSlice(allocator, &sig_bytes);
    var rrsig = try decodeRrsig(allocator, rrsig_rdata.items, .{});
    defer rrsig.deinit(allocator);
    try verifyRrsig(allocator, message, records, rrsig, &dnskey_rdata, dnskey, now);

    var bad_rdata = try allocator.dupe(u8, rrsig_rdata.items);
    defer allocator.free(bad_rdata);
    bad_rdata[bad_rdata.len - 1] ^= 0x01;
    var bad_rrsig = try decodeRrsig(allocator, bad_rdata, .{});
    defer bad_rrsig.deinit(allocator);
    try std.testing.expectError(
        err.Error.InvalidParameter,
        verifyRrsig(allocator, message, records, bad_rrsig, &dnskey_rdata, dnskey, now),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        verifyRrsig(allocator, message, records, rrsig, &dnskey_rdata, dnskey, now + 4_000),
    );
}

test "dnssec_ecdsa_p256_verification" {
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    var secret_bytes: [32]u8 = @splat(0x23);
    secret_bytes[0] = 1;
    const secret = try Ecdsa.SecretKey.fromBytes(secret_bytes);
    const key_pair = try Ecdsa.KeyPair.fromSecretKey(secret);
    const public_key = key_pair.public_key.toUncompressedSec1();
    const message = "nz-dnssec-ecdsa-test";
    const signature = try key_pair.sign(message, null);
    try verifySignature(.ecdsap256sha256, public_key[1..], &signature.toBytes(), message);
    var tampered = signature.toBytes();
    tampered[0] ^= 1;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        verifySignature(.ecdsap256sha256, public_key[1..], &tampered, message),
    );
}

test "dnssec_rsa_sha256_fixed_vector_positive_and_negative" {
    const modulus_hex =
        "C116F5F728EDC6482105E8773E2EC52692A0919DE7B61B3DD78A291BC47F70E2" ++
        "F764251F52581789E948FFEBD2E4B732DA1AB0E2108F44485847FB232C815D4" ++
        "9FD50524A07B0F828E97084EEE0187667CE1CE8BEA2C05AB5D229C427222B01" ++
        "F1155337220B42048FB00FE7FC0615A6DC7E5D8DA8539792C168F31A58444FA" ++
        "5FB";
    const signature_hex =
        "8134f7e8fe18bb5b357c402bdc720e1105fc3c3f13a7b638794eca2e5dd03c2a" ++
        "9466bb5176faf08213663ad0aeca07bd824707a66359858d7ba90046c2a24295" ++
        "d197bf42bb4b7e9ea4b0cbdd928ab04189fd41ad069e2210a8f67728ac52cec9" ++
        "91d83958319abe1e6839726ad768527faad01c9f5cf5acf2fa096f8b1a8a5b61";
    const signature512_hex =
        "3e8570dc454f6e6e328366c29daa386cea19f641fa688aa5085b64ab22a1a144" ++
        "c27c014c6a15960bdd1b28ce8334ec5867186dc9c1b6862f51468de75f62d708" ++
        "46f92316c9919d70d4ed2d2b92f6eb75c350c77fb48a566a2663dbe00d372b62" ++
        "77b1d4487e9e30afa548072db965eac76111624a92abbcb414eb8429c6b30ed7";
    const signature1_hex =
        "960c1205b806f453972bc082a1e161c4d728ef52b8b38b09bdd8ab3317e22a62" ++
        "00e995ea675bc6cb6317bc594cbc48c7c0e71a47070815454ef8153e35e3780c" ++
        "dd4be3070550b661fd616a0df9bbcabea628a28a6f85de4a35bda74c04b85321" ++
        "4a4e154548a81f8bb16de49443ed0c9e9d9f7bb65cef93fec7096e75db7ea6af";
    var modulus: [128]u8 = undefined;
    _ = try std.fmt.hexToBytes(&modulus, modulus_hex);
    var signature_bytes: [128]u8 = undefined;
    _ = try std.fmt.hexToBytes(&signature_bytes, signature_hex);
    var signature512: [128]u8 = undefined;
    _ = try std.fmt.hexToBytes(&signature512, signature512_hex);
    var signature1: [128]u8 = undefined;
    _ = try std.fmt.hexToBytes(&signature1, signature1_hex);

    var dnskey_rdata: [4 + 132]u8 = undefined;
    dnskey_rdata[0] = 0x01;
    dnskey_rdata[1] = 0x01;
    dnskey_rdata[2] = 3;
    dnskey_rdata[3] = 8;
    dnskey_rdata[4] = 3;
    dnskey_rdata[5] = 1;
    dnskey_rdata[6] = 0;
    dnskey_rdata[7] = 1;
    @memcpy(dnskey_rdata[8..], &modulus);
    const dnskey = try decodeDnskey(&dnskey_rdata);
    const message = "nz-dnssec-rsa-sha256-fixed-vector";

    try verifySignature(.rsasha256, dnskey.public_key, &signature_bytes, message);
    try verifySignature(.rsasha512, dnskey.public_key, &signature512, message);
    try verifySignature(.rsasha1, dnskey.public_key, &signature1, message);

    var tampered = signature_bytes;
    tampered[tampered.len - 1] ^= 0x01;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        verifySignature(.rsasha256, dnskey.public_key, &tampered, message),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        verifySignature(.rsasha256, dnskey.public_key, &signature_bytes, "tampered"),
    );
}

test "dnssec_ecdsa_p384_and_unsupported_algorithm" {
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP384Sha384;
    var secret_bytes: [48]u8 = @splat(0x31);
    secret_bytes[0] = 1;
    const secret = try Ecdsa.SecretKey.fromBytes(secret_bytes);
    const key_pair = try Ecdsa.KeyPair.fromSecretKey(secret);
    const public_key = key_pair.public_key.toUncompressedSec1();
    const message = "nz-dnssec-ecdsa-p384-test";
    const signature = try key_pair.sign(message, null);
    try verifySignature(
        .ecdsap384sha384,
        public_key[1..],
        &signature.toBytes(),
        message,
    );
    var tampered = signature.toBytes();
    tampered[tampered.len - 1] ^= 0x01;
    try std.testing.expectError(
        err.Error.InvalidParameter,
        verifySignature(.ecdsap384sha384, public_key[1..], &tampered, message),
    );
    try std.testing.expectError(
        err.Error.NotImplemented,
        verifySignature(.ed448, public_key[1..], &signature.toBytes(), message),
    );
}

test "dnssec_nsec3_hash_matches_rfc5155_vector" {
    const allocator = std.testing.allocator;
    const salt = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd };
    const digest = try nsec3Hash(allocator, "example.", &salt, 12, .{});
    defer allocator.free(digest);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0x06, 0x53, 0x68, 0xab, 0xee, 0xd7, 0xec, 0x6e, 0x9f, 0xeb,
            0xa9, 0x6b, 0x8c, 0x8b, 0xc3, 0xe8, 0xb7, 0x91, 0xf7, 0x16,
        },
        digest,
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        nsec3Hash(allocator, "example.", &salt, 10_001, .{}),
    );
}

test "dnssec_canonicalizes_embedded_domain_names" {
    const allocator = std.testing.allocator;
    const mx_packet = [_]u8{ 0, 10, 4, 'M', 'A', 'I', 'L', 0 };
    const mx_canonical = try canonicalizeRdata(
        allocator,
        &mx_packet,
        0,
        mx_packet.len,
        .mx,
    );
    defer allocator.free(mx_canonical);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0, 10, 4, 'm', 'a', 'i', 'l', 0 },
        mx_canonical,
    );

    const naptr_packet = [_]u8{
        0,   1,   0,   2,
        1,   'S', 7,   'E',
        '2', 'U', '+', 's',
        'i', 'p', 1,   '!',
        3,   'E', 'X', 'P',
        0,
    };
    const naptr_canonical = try canonicalizeRdata(
        allocator,
        &naptr_packet,
        0,
        naptr_packet.len,
        dns.RecordType.fromU16(35),
    );
    defer allocator.free(naptr_canonical);
    try std.testing.expectEqualSlices(
        u8,
        &.{
            0,   1,   0,   2,
            1,   'S', 7,   'E',
            '2', 'U', '+', 's',
            'i', 'p', 1,   '!',
            3,   'e', 'x', 'p',
            0,
        },
        naptr_canonical,
    );

    const dname_packet = [_]u8{ 3, 'E', 'X', 'P', 0 };
    const dname_canonical = try canonicalizeRdata(
        allocator,
        &dname_packet,
        0,
        dname_packet.len,
        dns.RecordType.fromU16(39),
    );
    defer allocator.free(dname_canonical);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 3, 'e', 'x', 'p', 0 },
        dname_canonical,
    );

    var owner_wire: std.ArrayList(u8) = .empty;
    defer owner_wire.deinit(allocator);
    try encodeDottedName(allocator, "foo.example.com.", &owner_wire);
    var wildcard_wire: std.ArrayList(u8) = .empty;
    defer wildcard_wire.deinit(allocator);
    const signed_owner = try signedOwnerWire(
        allocator,
        owner_wire.items,
        2,
        &wildcard_wire,
    );
    try std.testing.expectEqualSlices(
        u8,
        &.{ 1, '*', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 },
        signed_owner,
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        signedOwnerWire(allocator, owner_wire.items, 4, &wildcard_wire),
    );
}

test "dnssec_deterministic_mutation_fuzz" {
    const valid_rrsig = [_]u8{
        0x00, 0x01, 8,    2,
        0x00, 0x00, 0x01, 0x2C,
        0x65, 0x53, 0xFF, 0x10,
        0x65, 0x53, 0xE2, 0xF0,
        0x12, 0x34, 7,    'e',
        'x',  'a',  'm',  'p',
        'l',  'e',  3,    'c',
        'o',  'm',  0,    0x01,
        0x02, 0x03, 0x04,
    };
    var seed: u32 = 0x4e5a5f44;
    for (0..256) |case_index| {
        var storage: [valid_rrsig.len]u8 = valid_rrsig;
        const length = case_index % (valid_rrsig.len + 1);
        if (length > 0) {
            seed = seed *% 1_664_525 +% 1_013_904_223;
            const position = seed % length;
            storage[position] ^= @truncate((seed >> 16) | 1);
            if (case_index % 7 == 0) storage[position] = 0xFF;
        }
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        _ = decodeDnskey(storage[0..length]) catch {};
        _ = decodeDs(storage[0..length]) catch {};
        if (decodeRrsig(arena, storage[0..length], .{})) |rrsig_value| {
            var rrsig = rrsig_value;
            rrsig.deinit(arena);
        } else |_| {}
        if (decodeNsec(arena, storage[0..length], .{})) |nsec_value| {
            var nsec = nsec_value;
            nsec.deinit(arena);
        } else |_| {}
        _ = decodeNsec3(storage[0..length], .{}) catch {};
        _ = decodeNsec3Param(storage[0..length]) catch {};
    }
}

fn buildDnsTestMessage(allocator: std.mem.Allocator) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, &.{
        0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
    });
    try out.appendSlice(allocator, &.{ 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 });
    try out.appendSlice(allocator, &.{ 0, 1, 0, 1 });
    try out.appendSlice(allocator, &.{ 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 192, 0, 2, 1 });
    return out.toOwnedSlice(allocator);
}
