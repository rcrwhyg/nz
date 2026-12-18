//! 密码学哈希统一入口。
//!
//! 对照 `spec/netwib/hash.md`：MD2、MD4、RIPEMD-128、RIPEMD-160 为零依赖自实现，
//! MD5、SHA-1 与 SHA-2 委托 Zig 标准库；所有摘要按字节或小写十六进制输出。

const std = @import("std");
const err = @import("../err.zig");
const md2 = @import("hash/md2.zig");
const md4 = @import("hash/md4.zig");
const ripemd = @import("hash/ripemd.zig");

/// 最长摘要长度（SHA-512）。
pub const max_digest_len = 64;

/// 工具 22 与原 netwox 支持的哈希算法顺序。
pub const HashAlg = enum {
    md2,
    md4,
    md5,
    ripemd128,
    ripemd160,
    sha1,
    sha224,
    sha256,
    sha384,
    sha512,

    /// 全部算法，顺序对齐 `netwox_cryptohash_type`。
    pub const all = [_]HashAlg{
        .md2,
        .md4,
        .md5,
        .ripemd128,
        .ripemd160,
        .sha1,
        .sha224,
        .sha256,
        .sha384,
        .sha512,
    };

    /// CLI 标题使用的算法名。
    pub fn name(self: HashAlg) []const u8 {
        return switch (self) {
            .md2 => "md2",
            .md4 => "md4",
            .md5 => "md5",
            .ripemd128 => "ripemd128",
            .ripemd160 => "ripemd160",
            .sha1 => "sha1",
            .sha224 => "sha224",
            .sha256 => "sha256",
            .sha384 => "sha384",
            .sha512 => "sha512",
        };
    }

    /// 摘要字节数。
    pub fn digestLength(self: HashAlg) usize {
        return switch (self) {
            .md2, .md4, .md5, .ripemd128 => 16,
            .ripemd160, .sha1 => 20,
            .sha224 => 28,
            .sha256 => 32,
            .sha384 => 48,
            .sha512 => 64,
        };
    }
};

/// 固定容量摘要值，`slice()` 只暴露实际有效字节。
pub const Digest = struct {
    bytes: [max_digest_len]u8 = @splat(0),
    len: usize = 0,

    /// 有效摘要字节。
    pub fn slice(self: *const Digest) []const u8 {
        return self.bytes[0..self.len];
    }
};

/// 统一流式哈希上下文。
pub const Hasher = union(HashAlg) {
    md2: md2.Md2,
    md4: md4.Md4,
    md5: std.crypto.hash.Md5,
    ripemd128: ripemd.Ripemd128,
    ripemd160: ripemd.Ripemd160,
    sha1: std.crypto.hash.Sha1,
    sha224: std.crypto.hash.sha2.Sha224,
    sha256: std.crypto.hash.sha2.Sha256,
    sha384: std.crypto.hash.sha2.Sha384,
    sha512: std.crypto.hash.sha2.Sha512,

    /// 按算法初始化上下文。
    pub fn init(alg: HashAlg) Hasher {
        return switch (alg) {
            .md2 => .{ .md2 = md2.Md2.init() },
            .md4 => .{ .md4 = md4.Md4.init() },
            .md5 => .{ .md5 = std.crypto.hash.Md5.init(.{}) },
            .ripemd128 => .{ .ripemd128 = ripemd.Ripemd128.init() },
            .ripemd160 => .{ .ripemd160 = ripemd.Ripemd160.init() },
            .sha1 => .{ .sha1 = std.crypto.hash.Sha1.init(.{}) },
            .sha224 => .{ .sha224 = std.crypto.hash.sha2.Sha224.init(.{}) },
            .sha256 => .{ .sha256 = std.crypto.hash.sha2.Sha256.init(.{}) },
            .sha384 => .{ .sha384 = std.crypto.hash.sha2.Sha384.init(.{}) },
            .sha512 => .{ .sha512 = std.crypto.hash.sha2.Sha512.init(.{}) },
        };
    }

    /// 追加一段输入。
    pub fn update(self: *Hasher, data: []const u8) void {
        switch (self.*) {
            inline else => |*context| context.update(data),
        }
    }

    /// 完成计算并返回固定容量摘要。
    pub fn final(self: *Hasher) Digest {
        var result: Digest = .{};
        switch (self.*) {
            .md2 => |*context| setDigest(&result, &context.final()),
            .md4 => |*context| setDigest(&result, &context.final()),
            .md5 => |*context| {
                const bytes = context.finalResult();
                setDigest(&result, &bytes);
            },
            .ripemd128 => |*context| setDigest(&result, &context.final()),
            .ripemd160 => |*context| setDigest(&result, &context.final()),
            .sha1 => |*context| {
                const bytes = context.finalResult();
                setDigest(&result, &bytes);
            },
            .sha224 => |*context| {
                const bytes = context.finalResult();
                setDigest(&result, &bytes);
            },
            .sha256 => |*context| {
                const bytes = context.finalResult();
                setDigest(&result, &bytes);
            },
            .sha384 => |*context| {
                const bytes = context.finalResult();
                setDigest(&result, &bytes);
            },
            .sha512 => |*context| {
                const bytes = context.finalResult();
                setDigest(&result, &bytes);
            },
        }
        return result;
    }
};

fn setDigest(result: *Digest, bytes: []const u8) void {
    @memcpy(result.bytes[0..bytes.len], bytes);
    result.len = bytes.len;
}

/// 计算内存字节摘要。
pub fn hash(alg: HashAlg, data: []const u8) Digest {
    var hasher = Hasher.init(alg);
    hasher.update(data);
    return hasher.final();
}

/// 从已打开文件顺序读取并计算摘要。
pub fn hashStream(io: std.Io, alg: HashAlg, file: std.Io.File) err.Error!Digest {
    var hasher = Hasher.init(alg);
    var buffer: [4096]u8 = undefined;
    while (true) {
        const read_len = file.readStreaming(io, &.{&buffer}) catch |read_error|
            switch (read_error) {
                error.EndOfStream => break,
                else => return err.Error.System,
            };
        if (read_len == 0) break;
        hasher.update(buffer[0..read_len]);
    }
    return hasher.final();
}

/// 在指定目录中打开文件并计算摘要。
pub fn hashFileInDir(
    dir: std.Io.Dir,
    io: std.Io,
    alg: HashAlg,
    sub_path: []const u8,
) err.Error!Digest {
    const file = dir.openFile(io, sub_path, .{}) catch return err.Error.System;
    defer file.close(io);
    return hashStream(io, alg, file);
}

/// 在当前工作目录打开文件并计算摘要。
pub fn hashFile(io: std.Io, alg: HashAlg, path: []const u8) err.Error!Digest {
    return hashFileInDir(std.Io.Dir.cwd(), io, alg, path);
}

/// 把摘要编码为小写十六进制。
pub fn hexDigest(
    allocator: std.mem.Allocator,
    digest: *const Digest,
) error{OutOfMemory}![]u8 {
    const bytes = digest.slice();
    const output = try allocator.alloc(u8, bytes.len * 2);
    errdefer allocator.free(output);
    const digits = "0123456789abcdef";
    for (bytes, 0..) |byte, index| {
        output[index * 2] = digits[byte >> 4];
        output[index * 2 + 1] = digits[byte & 0x0F];
    }
    return output;
}

/// 计算内存字节摘要并编码为小写十六进制。
pub fn hashHex(
    allocator: std.mem.Allocator,
    alg: HashAlg,
    data: []const u8,
) error{OutOfMemory}![]u8 {
    const digest = hash(alg, data);
    return hexDigest(allocator, &digest);
}

fn expectHashHex(alg: HashAlg, input: []const u8, expected: []const u8) !void {
    const actual = try hashHex(std.testing.allocator, alg, input);
    defer std.testing.allocator.free(actual);
    try std.testing.expectEqualStrings(expected, actual);
}

// spec `hash_md5_empty`：空输入 MD5 对齐 RFC 1321。
test "hash_md5_empty" {
    try expectHashHex(.md5, "", "d41d8cd98f00b204e9800998ecf8427e");
}

// spec `hash_sha256_abc`：SHA-256 对齐 FIPS 180-4。
test "hash_sha256_abc" {
    try expectHashHex(
        .sha256,
        "abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
}

// spec `hash_md2_and_ripemd_nonempty`：自实现弱摘要得到稳定标准向量。
test "hash_md2_and_ripemd_nonempty" {
    try expectHashHex(.md2, "abc", "da853b0d3f88d99b30283a69e6ded6bb");
    try expectHashHex(.ripemd160, "abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc");
}

test "all hash algorithms have standard abc vectors" {
    const vectors = [_]struct { alg: HashAlg, expected: []const u8 }{
        .{ .alg = .md2, .expected = "da853b0d3f88d99b30283a69e6ded6bb" },
        .{ .alg = .md4, .expected = "a448017aaf21d8525fc10ae87aa6729d" },
        .{ .alg = .md5, .expected = "900150983cd24fb0d6963f7d28e17f72" },
        .{ .alg = .ripemd128, .expected = "c14a12199c66e4ba84636b0f69144c77" },
        .{ .alg = .ripemd160, .expected = "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc" },
        .{ .alg = .sha1, .expected = "a9993e364706816aba3e25717850c26c9cd0d89d" },
        .{ .alg = .sha224, .expected = "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7" },
        .{
            .alg = .sha256,
            .expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        },
        .{
            .alg = .sha384,
            .expected = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed" ++
                "8086072ba1e7cc2358baeca134c825a7",
        },
        .{
            .alg = .sha512,
            .expected = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" ++
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        },
    };
    for (vectors) |vector| {
        try expectHashHex(vector.alg, "abc", vector.expected);
        try std.testing.expectEqual(vector.alg.digestLength(), hash(vector.alg, "abc").len);
    }
}

test "streaming hasher matches one shot for every algorithm" {
    const input = "streaming hash input across multiple chunks";
    for (HashAlg.all) |alg| {
        var hasher = Hasher.init(alg);
        hasher.update(input[0..5]);
        hasher.update(input[5..19]);
        hasher.update(input[19..]);
        const streamed = hasher.final();
        const direct = hash(alg, input);
        try std.testing.expectEqualSlices(u8, direct.slice(), streamed.slice());
    }
}

// spec `hash_file_matches_bytes`：顺序文件流与内存字节一致。
test "hash_file_matches_bytes" {
    const io = std.testing.io;
    var directory = std.testing.tmpDir(.{});
    defer directory.cleanup();

    const payload = "file hash content that crosses the fixed read buffer";
    const file = try directory.dir.createFile(io, "hash-input.txt", .{});
    try file.writeStreamingAll(io, payload);
    file.close(io);

    for (HashAlg.all) |alg| {
        const from_file = try hashFileInDir(directory.dir, io, alg, "hash-input.txt");
        const from_bytes = hash(alg, payload);
        try std.testing.expectEqualSlices(u8, from_bytes.slice(), from_file.slice());
    }
}

test "hasher update accepts empty chunk" {
    var hasher = Hasher.init(.md2);
    hasher.update("");
    const digest = hasher.final();
    const expected = hash(.md2, "");
    try std.testing.expectEqualSlices(u8, expected.slice(), digest.slice());
}

test {
    _ = md2;
    _ = md4;
    _ = ripemd;
}
