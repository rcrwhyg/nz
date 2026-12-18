//! RFC 1319 MD2 摘要，供 `dat/hash.zig` 统一调度。

const std = @import("std");

/// RFC 1319 固定置换表。
const substitution = [_]u8{
    41,  46,  67,  201, 162, 216, 124, 1,   61,  54,  84,  161, 236, 240, 6,   19,
    98,  167, 5,   243, 192, 199, 115, 140, 152, 147, 43,  217, 188, 76,  130, 202,
    30,  155, 87,  60,  253, 212, 224, 22,  103, 66,  111, 24,  138, 23,  229, 18,
    190, 78,  196, 214, 218, 158, 222, 73,  160, 251, 245, 142, 187, 47,  238, 122,
    169, 104, 121, 145, 21,  178, 7,   63,  148, 194, 16,  137, 11,  34,  95,  33,
    128, 127, 93,  154, 90,  144, 50,  39,  53,  62,  204, 231, 191, 247, 151, 3,
    255, 25,  48,  179, 72,  165, 181, 209, 215, 94,  146, 42,  172, 86,  170, 198,
    79,  184, 56,  210, 150, 164, 125, 182, 118, 252, 107, 226, 156, 116, 4,   241,
    69,  157, 112, 89,  100, 113, 135, 32,  134, 91,  207, 101, 230, 45,  168, 2,
    27,  96,  37,  173, 174, 176, 185, 246, 28,  70,  97,  105, 52,  64,  126, 15,
    85,  71,  163, 35,  221, 81,  175, 58,  195, 92,  249, 206, 186, 197, 234, 38,
    44,  83,  13,  110, 133, 40,  132, 9,   211, 223, 205, 244, 65,  129, 77,  82,
    106, 220, 55,  200, 108, 193, 171, 250, 36,  225, 123, 8,   12,  189, 177, 74,
    120, 136, 149, 139, 227, 99,  232, 109, 233, 203, 213, 254, 59,  0,   29,  57,
    242, 239, 183, 14,  102, 88,  208, 228, 166, 119, 114, 248, 235, 117, 75,  10,
    49,  68,  80,  180, 143, 237, 31,  26,  219, 153, 141, 51,  159, 17,  131, 20,
};

/// MD2 流式上下文。
pub const Md2 = struct {
    /// 摘要长度。
    pub const digest_length = 16;

    const block_length = 16;

    state: [block_length]u8 = @splat(0),
    checksum: [block_length]u8 = @splat(0),
    buffer: [block_length]u8 = undefined,
    buffer_len: usize = 0,

    /// 初始化上下文。
    pub fn init() Md2 {
        return .{};
    }

    /// 追加一段输入。
    pub fn update(self: *Md2, data: []const u8) void {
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
    }

    /// 补齐输入并返回摘要。
    pub fn final(self: *Md2) [digest_length]u8 {
        const padding_len = block_length - self.buffer_len;
        var padding: [block_length]u8 = undefined;
        @memset(padding[0..padding_len], @intCast(padding_len));
        self.update(padding[0..padding_len]);

        // 最终块会更新校验和，先复制，避免输入与上下文内部缓冲别名。
        var checksum_block = self.checksum;
        self.update(&checksum_block);
        return self.state;
    }

    fn processBlock(self: *Md2, block: *const [block_length]u8) void {
        var work: [48]u8 = undefined;
        @memcpy(work[0..16], &self.state);
        @memcpy(work[16..32], block);
        for (0..block_length) |index| {
            work[32 + index] = self.state[index] ^ block[index];
        }

        var substitution_index: u8 = 0;
        for (0..18) |round| {
            for (0..48) |index| {
                work[index] ^= substitution[substitution_index];
                substitution_index = work[index];
            }
            substitution_index +%= @intCast(round);
        }
        @memcpy(&self.state, work[0..16]);

        var checksum_byte = self.checksum[15];
        for (0..block_length) |index| {
            self.checksum[index] ^= substitution[block[index] ^ checksum_byte];
            checksum_byte = self.checksum[index];
        }
    }

    /// 一次计算摘要。
    pub fn hash(data: []const u8) [digest_length]u8 {
        var context = init();
        context.update(data);
        return context.final();
    }
};

fn expectDigest(input: []const u8, expected: []const u8) !void {
    var encoded: [Md2.digest_length * 2]u8 = undefined;
    const digest = Md2.hash(input);
    const digits = "0123456789abcdef";
    for (digest, 0..) |byte, index| {
        encoded[index * 2] = digits[byte >> 4];
        encoded[index * 2 + 1] = digits[byte & 0x0F];
    }
    try std.testing.expectEqualStrings(expected, &encoded);
}

test "md2 RFC 1319 vectors" {
    try expectDigest("", "8350e5a3e24c153df2275c9f80692773");
    try expectDigest("a", "32ec01ec4a6dac72c0ab96fb34c0b5d1");
    try expectDigest("abc", "da853b0d3f88d99b30283a69e6ded6bb");
    try expectDigest(
        "message digest",
        "ab4f496bfb2a530b219ff33031fe06b0",
    );
}

test "md2 streaming update matches one shot" {
    const input = "abcdefghijklmnopqrstuvwxyz";
    const expected = Md2.hash(input);
    var context = Md2.init();
    context.update(input[0..7]);
    context.update(input[7..20]);
    context.update(input[20..]);
    try std.testing.expectEqualSlices(u8, &expected, &context.final());
}
