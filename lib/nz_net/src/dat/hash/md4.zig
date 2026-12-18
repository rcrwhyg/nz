//! RFC 1320 MD4 摘要，供 `dat/hash.zig` 统一调度。

const std = @import("std");

/// MD4 流式上下文。
pub const Md4 = struct {
    /// 摘要长度。
    pub const digest_length = 16;

    const block_length = 64;

    state: [4]u32 = .{ 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 },
    buffer: [block_length]u8 = undefined,
    buffer_len: usize = 0,
    total_len: u64 = 0,

    /// 初始化上下文。
    pub fn init() Md4 {
        return .{};
    }

    /// 追加一段输入。
    pub fn update(self: *Md4, data: []const u8) void {
        var offset: usize = 0;
        if (self.buffer_len != 0) {
            const needed = block_length - self.buffer_len;
            const taken = @min(needed, data.len);
            @memcpy(self.buffer[self.buffer_len..][0..taken], data[0..taken]);
            self.buffer_len += taken;
            offset += taken;
            if (self.buffer_len == block_length) {
                self.processBlock(&self.buffer);
                self.buffer_len = 0;
            }
        }

        while (data.len - offset >= block_length) : (offset += block_length) {
            self.processBlock(data[offset..][0..block_length]);
        }
        const remaining = data.len - offset;
        if (remaining != 0) {
            @memcpy(self.buffer[0..remaining], data[offset..]);
            self.buffer_len = remaining;
        }
        self.total_len +%= data.len;
    }

    /// 补齐输入并返回摘要。
    pub fn final(self: *Md4) [digest_length]u8 {
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;
        if (self.buffer_len > 56) {
            @memset(self.buffer[self.buffer_len..], 0);
            self.processBlock(&self.buffer);
            self.buffer_len = 0;
        }
        @memset(self.buffer[self.buffer_len..], 0);
        std.mem.writeInt(u64, self.buffer[56..64], self.total_len *% 8, .little);
        self.processBlock(&self.buffer);

        var result: [digest_length]u8 = undefined;
        for (self.state, 0..) |word, index| {
            std.mem.writeInt(u32, result[index * 4 ..][0..4], word, .little);
        }
        return result;
    }

    fn processBlock(self: *Md4, block: *const [block_length]u8) void {
        var message: [16]u32 = undefined;
        for (0..16) |index| {
            message[index] = std.mem.readInt(u32, block[index * 4 ..][0..4], .little);
        }

        var a = self.state[0];
        var b = self.state[1];
        var c = self.state[2];
        var d = self.state[3];

        round1(&a, b, c, d, message[0], 3);
        round1(&d, a, b, c, message[1], 7);
        round1(&c, d, a, b, message[2], 11);
        round1(&b, c, d, a, message[3], 19);
        round1(&a, b, c, d, message[4], 3);
        round1(&d, a, b, c, message[5], 7);
        round1(&c, d, a, b, message[6], 11);
        round1(&b, c, d, a, message[7], 19);
        round1(&a, b, c, d, message[8], 3);
        round1(&d, a, b, c, message[9], 7);
        round1(&c, d, a, b, message[10], 11);
        round1(&b, c, d, a, message[11], 19);
        round1(&a, b, c, d, message[12], 3);
        round1(&d, a, b, c, message[13], 7);
        round1(&c, d, a, b, message[14], 11);
        round1(&b, c, d, a, message[15], 19);

        round2(&a, b, c, d, message[0], 3);
        round2(&d, a, b, c, message[4], 5);
        round2(&c, d, a, b, message[8], 9);
        round2(&b, c, d, a, message[12], 13);
        round2(&a, b, c, d, message[1], 3);
        round2(&d, a, b, c, message[5], 5);
        round2(&c, d, a, b, message[9], 9);
        round2(&b, c, d, a, message[13], 13);
        round2(&a, b, c, d, message[2], 3);
        round2(&d, a, b, c, message[6], 5);
        round2(&c, d, a, b, message[10], 9);
        round2(&b, c, d, a, message[14], 13);
        round2(&a, b, c, d, message[3], 3);
        round2(&d, a, b, c, message[7], 5);
        round2(&c, d, a, b, message[11], 9);
        round2(&b, c, d, a, message[15], 13);

        round3(&a, b, c, d, message[0], 3);
        round3(&d, a, b, c, message[8], 9);
        round3(&c, d, a, b, message[4], 11);
        round3(&b, c, d, a, message[12], 15);
        round3(&a, b, c, d, message[2], 3);
        round3(&d, a, b, c, message[10], 9);
        round3(&c, d, a, b, message[6], 11);
        round3(&b, c, d, a, message[14], 15);
        round3(&a, b, c, d, message[1], 3);
        round3(&d, a, b, c, message[9], 9);
        round3(&c, d, a, b, message[5], 11);
        round3(&b, c, d, a, message[13], 15);
        round3(&a, b, c, d, message[3], 3);
        round3(&d, a, b, c, message[11], 9);
        round3(&c, d, a, b, message[7], 11);
        round3(&b, c, d, a, message[15], 15);

        self.state[0] +%= a;
        self.state[1] +%= b;
        self.state[2] +%= c;
        self.state[3] +%= d;
    }

    /// 一次计算摘要。
    pub fn hash(data: []const u8) [digest_length]u8 {
        var context = init();
        context.update(data);
        return context.final();
    }
};

fn round1(value: *u32, x: u32, y: u32, z: u32, word: u32, shift: u5) void {
    const function = z ^ (x & (y ^ z));
    value.* = std.math.rotl(u32, value.* +% function +% word, shift);
}

fn round2(value: *u32, x: u32, y: u32, z: u32, word: u32, shift: u5) void {
    const function = (x & y) | (x & z) | (y & z);
    value.* = std.math.rotl(u32, value.* +% function +% word +% 0x5a827999, shift);
}

fn round3(value: *u32, x: u32, y: u32, z: u32, word: u32, shift: u5) void {
    const function = x ^ y ^ z;
    value.* = std.math.rotl(u32, value.* +% function +% word +% 0x6ed9eba1, shift);
}

fn expectDigest(input: []const u8, expected: []const u8) !void {
    var encoded: [Md4.digest_length * 2]u8 = undefined;
    const digest = Md4.hash(input);
    const digits = "0123456789abcdef";
    for (digest, 0..) |byte, index| {
        encoded[index * 2] = digits[byte >> 4];
        encoded[index * 2 + 1] = digits[byte & 0x0F];
    }
    try std.testing.expectEqualStrings(expected, &encoded);
}

test "md4 RFC 1320 vectors" {
    try expectDigest("", "31d6cfe0d16ae931b73c59d7e0c089c0");
    try expectDigest("a", "bde52cb31de33e46245e05fbdbd6fb24");
    try expectDigest("abc", "a448017aaf21d8525fc10ae87aa6729d");
    try expectDigest(
        "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
        "e33b4ddc9c38f2199c3e7b164fcc0536",
    );
}

test "md4 streaming update matches one shot" {
    const input = "abcdefghijklmnopqrstuvwxyz";
    const expected = Md4.hash(input);
    var context = Md4.init();
    context.update(input[0..1]);
    context.update(input[1..17]);
    context.update(input[17..]);
    try std.testing.expectEqualSlices(u8, &expected, &context.final());
}
