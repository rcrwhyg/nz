//! RIPEMD-128 与 RIPEMD-160 摘要，供 `dat/hash.zig` 统一调度。

const std = @import("std");

const Function = enum { f, g, h, i, j };

const Round = struct {
    function: Function,
    constant: u32,
    words: [16]u8,
    shifts: [16]u5,
};

const left128 = [_]Round{
    .{
        .function = .f,
        .constant = 0,
        .words = .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
        .shifts = .{ 11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8 },
    },
    .{
        .function = .g,
        .constant = 0x5a827999,
        .words = .{ 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8 },
        .shifts = .{ 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12 },
    },
    .{
        .function = .h,
        .constant = 0x6ed9eba1,
        .words = .{ 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12 },
        .shifts = .{ 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5 },
    },
    .{
        .function = .i,
        .constant = 0x8f1bbcdc,
        .words = .{ 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2 },
        .shifts = .{ 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12 },
    },
};

const right128 = [_]Round{
    .{
        .function = .i,
        .constant = 0x50a28be6,
        .words = .{ 5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12 },
        .shifts = .{ 8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6 },
    },
    .{
        .function = .h,
        .constant = 0x5c4dd124,
        .words = .{ 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2 },
        .shifts = .{ 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11 },
    },
    .{
        .function = .g,
        .constant = 0x6d703ef3,
        .words = .{ 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13 },
        .shifts = .{ 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5 },
    },
    .{
        .function = .f,
        .constant = 0,
        .words = .{ 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14 },
        .shifts = .{ 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8 },
    },
};

const left160 = [_]Round{
    left128[0],
    left128[1],
    left128[2],
    left128[3],
    .{
        .function = .j,
        .constant = 0xa953fd4e,
        .words = .{ 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13 },
        .shifts = .{ 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6 },
    },
};

const right160 = [_]Round{
    .{
        .function = .j,
        .constant = 0x50a28be6,
        .words = right128[0].words,
        .shifts = right128[0].shifts,
    },
    .{
        .function = .i,
        .constant = 0x5c4dd124,
        .words = right128[1].words,
        .shifts = right128[1].shifts,
    },
    .{
        .function = .h,
        .constant = 0x6d703ef3,
        .words = right128[2].words,
        .shifts = right128[2].shifts,
    },
    .{
        .function = .g,
        .constant = 0x7a6d76e9,
        .words = right128[3].words,
        .shifts = right128[3].shifts,
    },
    .{
        .function = .f,
        .constant = 0,
        .words = .{ 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11 },
        .shifts = .{ 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11 },
    },
};

const Version = enum { ripemd128, ripemd160 };

fn Ripemd(comptime version: Version) type {
    return struct {
        const Self = @This();
        const block_length = 64;
        const state_len = if (version == .ripemd128) 4 else 5;

        /// 摘要长度。
        pub const digest_length = if (version == .ripemd128) 16 else 20;

        state: [5]u32 = .{
            0x67452301,
            0xefcdab89,
            0x98badcfe,
            0x10325476,
            0xc3d2e1f0,
        },
        buffer: [block_length]u8 = undefined,
        buffer_len: usize = 0,
        total_len: u64 = 0,

        /// 初始化上下文。
        pub fn init() Self {
            return .{};
        }

        /// 追加一段输入。
        pub fn update(self: *Self, data: []const u8) void {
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
        pub fn final(self: *Self) [digest_length]u8 {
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
            for (self.state[0..state_len], 0..) |word, index| {
                std.mem.writeInt(u32, result[index * 4 ..][0..4], word, .little);
            }
            return result;
        }

        fn processBlock(self: *Self, block: *const [block_length]u8) void {
            var message: [16]u32 = undefined;
            for (0..16) |index| {
                message[index] = std.mem.readInt(u32, block[index * 4 ..][0..4], .little);
            }

            const old = self.state;
            if (version == .ripemd128) {
                var left: [4]u32 = old[0..4].*;
                var right: [4]u32 = old[0..4].*;
                run128(&left, &left128, &message);
                run128(&right, &right128, &message);

                self.state[0] = old[1] +% left[2] +% right[3];
                self.state[1] = old[2] +% left[3] +% right[0];
                self.state[2] = old[3] +% left[0] +% right[1];
                self.state[3] = old[0] +% left[1] +% right[2];
            } else {
                var left: [5]u32 = old;
                var right: [5]u32 = old;
                run160(&left, &left160, &message);
                run160(&right, &right160, &message);

                self.state[0] = old[1] +% left[2] +% right[3];
                self.state[1] = old[2] +% left[3] +% right[4];
                self.state[2] = old[3] +% left[4] +% right[0];
                self.state[3] = old[4] +% left[0] +% right[1];
                self.state[4] = old[0] +% left[1] +% right[2];
            }
        }

        /// 一次计算摘要。
        pub fn hash(data: []const u8) [digest_length]u8 {
            var context = init();
            context.update(data);
            return context.final();
        }
    };
}

/// RIPEMD-128 流式上下文。
pub const Ripemd128 = Ripemd(.ripemd128);

/// RIPEMD-160 流式上下文。
pub const Ripemd160 = Ripemd(.ripemd160);

fn run128(state: *[4]u32, rounds: []const Round, message: *const [16]u32) void {
    var step_index: usize = 0;
    for (rounds) |round| {
        for (0..16) |local_index| {
            const position = (4 - (step_index % 4)) % 4;
            const b = (position + 1) % 4;
            const c = (position + 2) % 4;
            const d = (position + 3) % 4;
            const word = message[round.words[local_index]];
            const mixed = combine(round.function, state[b], state[c], state[d]);
            state[position] +%= mixed +% word +% round.constant;
            state[position] = std.math.rotl(u32, state[position], round.shifts[local_index]);
            step_index += 1;
        }
    }
}

fn run160(state: *[5]u32, rounds: []const Round, message: *const [16]u32) void {
    var step_index: usize = 0;
    for (rounds) |round| {
        for (0..16) |local_index| {
            const position = (5 - (step_index % 5)) % 5;
            const b = (position + 1) % 5;
            const c = (position + 2) % 5;
            const d = (position + 3) % 5;
            const e = (position + 4) % 5;
            const word = message[round.words[local_index]];
            const mixed = combine(round.function, state[b], state[c], state[d]);
            state[position] +%= mixed +% word +% round.constant;
            state[position] = std.math.rotl(
                u32,
                state[position],
                round.shifts[local_index],
            ) +% state[e];
            state[c] = std.math.rotl(u32, state[c], 10);
            step_index += 1;
        }
    }
}

fn combine(function: Function, x: u32, y: u32, z: u32) u32 {
    return switch (function) {
        .f => x ^ y ^ z,
        .g => (x & y) | (~x & z),
        .h => (x | ~y) ^ z,
        .i => (x & z) | (y & ~z),
        .j => x ^ (y | ~z),
    };
}

fn expectDigest(
    comptime Context: type,
    input: []const u8,
    expected: []const u8,
) !void {
    var encoded: [Context.digest_length * 2]u8 = undefined;
    const digest = Context.hash(input);
    const digits = "0123456789abcdef";
    for (digest, 0..) |byte, index| {
        encoded[index * 2] = digits[byte >> 4];
        encoded[index * 2 + 1] = digits[byte & 0x0F];
    }
    try std.testing.expectEqualStrings(expected, &encoded);
}

test "ripemd128 official vectors" {
    try expectDigest(Ripemd128, "", "cdf26213a150dc3ecb610f18f6b38b46");
    try expectDigest(Ripemd128, "a", "86be7afa339d0fc7cfc785e72f578d33");
    try expectDigest(Ripemd128, "abc", "c14a12199c66e4ba84636b0f69144c77");
    try expectDigest(
        Ripemd128,
        "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
        "3f45ef194732c2dbb2c4a2c769795fa3",
    );
}

test "ripemd160 official vectors" {
    try expectDigest(Ripemd160, "", "9c1185a5c5e9fc54612808977ee8f548b2258d31");
    try expectDigest(Ripemd160, "a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe");
    try expectDigest(Ripemd160, "abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc");
    try expectDigest(
        Ripemd160,
        "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
        "9b752e45573d4b39f4dbd3323cab82bf63326bfb",
    );
}

test "ripemd streaming update matches one shot" {
    const input = "abcdefghijklmnopqrstuvwxyz";
    const expected128 = Ripemd128.hash(input);
    var context128 = Ripemd128.init();
    context128.update(input[0..5]);
    context128.update(input[5..21]);
    context128.update(input[21..]);
    try std.testing.expectEqualSlices(u8, &expected128, &context128.final());

    const expected160 = Ripemd160.hash(input);
    var context160 = Ripemd160.init();
    context160.update(input[0..5]);
    context160.update(input[5..21]);
    context160.update(input[21..]);
    try std.testing.expectEqualSlices(u8, &expected160, &context160.final());
}
