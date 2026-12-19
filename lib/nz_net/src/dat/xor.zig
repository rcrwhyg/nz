//! netwox XOR 流辅助（工具 127）。
//!
//! 对齐 `modules/crypto/xor.c`：口令经 MD5 链派生至少 1024 字节密钥，
//! 整段反转后每消耗一个密钥字节按 `key[i] += 2*i + 1` 原地变异。
//! 该算法只作兼容性实现，不提供安全加密保证。

const std = @import("std");
const err = @import("../err.zig");
const hash = @import("hash.zig");

/// 未指定最小长度时使用的默认密钥字节数。
pub const default_key_size: usize = 1024;

const md5_digest_len: usize = 16;

/// 从口令派生并按 C 算法反转的 XOR 密钥。
///
/// `minimum_key_size` 为 0 时取 1024；结果长度向上取整到 16 的倍数。
pub fn deriveKey(
    allocator: std.mem.Allocator,
    password: []const u8,
    minimum_key_size: usize,
) error{OutOfMemory}![]u8 {
    const target_size = if (minimum_key_size == 0) default_key_size else minimum_key_size;
    const digest_count = @divCeil(target_size, md5_digest_len);

    var key: std.ArrayList(u8) = .empty;
    errdefer key.deinit(allocator);
    var previous_digest: [md5_digest_len]u8 = undefined;
    var index: usize = 0;
    while (index < digest_count) : (index += 1) {
        const input: []const u8 = if (index == 0) password else previous_digest[0..];
        const digest = hash.hash(.md5, input);
        const digest_bytes = digest.slice();
        @memcpy(&previous_digest, digest_bytes);
        try key.appendSlice(allocator, digest_bytes);
    }

    std.mem.reverse(u8, key.items);
    return key.toOwnedSlice(allocator);
}

/// 有状态的 XOR 变换器。
///
/// 初始化时复制密钥，因此调用方密钥不会被后续字节消耗变异。
pub const Cipher = struct {
    key: []u8,
    next_offset: usize = 0,

    /// 创建变换器；空密钥返回 `InvalidParameter`。
    pub fn init(
        allocator: std.mem.Allocator,
        key: []const u8,
    ) err.Error!Cipher {
        if (key.len == 0) return err.Error.InvalidParameter;
        const copied_key = allocator.dupe(u8, key) catch
            return err.Error.OutOfMemory;
        return .{
            .key = copied_key,
            .next_offset = 0,
        };
    }

    /// 释放内部密钥副本。
    pub fn deinit(self: *Cipher, allocator: std.mem.Allocator) void {
        allocator.free(self.key);
        self.* = undefined;
    }

    /// 原地变换一段数据；连续调用共享同一个偏移和已变异的密钥。
    pub fn apply(self: *Cipher, data: []u8) void {
        for (data) |*byte| {
            const index = self.next_offset;
            byte.* ^= self.key[index];
            const increment: u8 = @truncate(2 * index + 1);
            self.key[index] +%= increment;
            self.next_offset = index + 1;
            if (self.next_offset == self.key.len) {
                self.next_offset = 0;
            }
        }
    }
};

// spec `t127_key_len_at_least_1024`
test "t127_key_len_at_least_1024" {
    const default_key = try deriveKey(std.testing.allocator, "secret", 0);
    defer std.testing.allocator.free(default_key);
    try std.testing.expectEqual(default_key_size, default_key.len);

    const rounded_key = try deriveKey(std.testing.allocator, "secret", 33);
    defer std.testing.allocator.free(rounded_key);
    try std.testing.expectEqual(@as(usize, 48), rounded_key.len);
    try std.testing.expect(rounded_key.len >= 33);
}

test "xor_matches_c_known_vector" {
    const allocator = std.testing.allocator;
    const key = try deriveKey(allocator, "secret", default_key_size);
    defer allocator.free(key);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0xf7, 0xca, 0x22, 0x73, 0x1d, 0xc0, 0xf9, 0x3a },
        key[0..8],
    );

    var data = [_]u8{ 'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd', 0x00, 0xff };
    var cipher = try Cipher.init(allocator, key);
    defer cipher.deinit(allocator);
    cipher.apply(&data);
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x9f, 0xaf, 0x4e, 0x1f, 0x72, 0xe0, 0x8e, 0x55, 0x44, 0x26, 0xb6, 0xd9, 0x6d },
        &data,
    );
}

test "xor_mutates_key_when_offset_wraps" {
    const allocator = std.testing.allocator;
    const key = try deriveKey(allocator, "secret", default_key_size);
    defer allocator.free(key);
    var data: [1026]u8 = @splat(0);
    var cipher = try Cipher.init(allocator, key);
    defer cipher.deinit(allocator);
    cipher.apply(&data);

    try std.testing.expectEqualSlices(u8, &.{ 0xf7, 0xca, 0x22, 0x73 }, data[0..4]);
    try std.testing.expectEqualSlices(u8, &.{ 0xbe, 0x5e }, data[1022..1024]);
    try std.testing.expectEqualSlices(u8, &.{ 0xf8, 0xcd }, data[1024..1026]);
}

test "xor_chunked_matches_oneshot_and_roundtrips" {
    const allocator = std.testing.allocator;
    const key = try deriveKey(allocator, "secret", default_key_size);
    defer allocator.free(key);

    var plaintext: [2050]u8 = undefined;
    for (&plaintext, 0..) |*byte, index| {
        byte.* = @truncate(index * 37 + 11);
    }
    var oneshot = plaintext;
    var chunked = plaintext;

    var oneshot_cipher = try Cipher.init(allocator, key);
    defer oneshot_cipher.deinit(allocator);
    oneshot_cipher.apply(&oneshot);

    var chunked_cipher = try Cipher.init(allocator, key);
    defer chunked_cipher.deinit(allocator);
    chunked_cipher.apply(chunked[0..1]);
    chunked_cipher.apply(chunked[1..17]);
    chunked_cipher.apply(chunked[17..1024]);
    chunked_cipher.apply(chunked[1024..]);
    try std.testing.expectEqualSlices(u8, &oneshot, &chunked);

    var decrypt_cipher = try Cipher.init(allocator, key);
    defer decrypt_cipher.deinit(allocator);
    decrypt_cipher.apply(&chunked);
    try std.testing.expectEqualSlices(u8, &plaintext, &chunked);
}

test "xor_rejects_empty_key" {
    try std.testing.expectError(
        err.Error.InvalidParameter,
        Cipher.init(std.testing.allocator, ""),
    );
}
