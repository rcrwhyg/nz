//! 工具 191：从词图生成易记密码（gen-password）。
//!
//! 对照 `spec/netwox/files/191.md`、`tools/000191.c` 与
//! `modules/passwordgene.c`：普通模式拼接词图前两个字母；可发音模式
//! 按元音/辅音表运行三状态机并拒绝不合格候选；variation 受字符集约束。

const std = @import("std");
const nz_arg = @import("nz_arg");
const cli_mod = @import("../../runtime.zig");
const tool_schemas = @import("../../tool_schemas.zig");
const password_words = @import("password_words.zig");

const Fail = cli_mod.Fail;
const RunCtx = cli_mod.RunCtx;

const default_num_passwords: u32 = 1;
const default_num_images: u32 = 5;
// 拒绝采样的安全上限；正常随机源远低于该次数即可命中。
const max_generation_attempts: u32 = 100_000;
// C 只限制替换失败次数；额外限制抽到已改字符，避免固定 RNG 死循环。
const max_variation_selection_slack: u64 = 1_000_000;
const default_allowed_characters =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@|!()[]{}/$+&^*";

/// 工具 191 失败。
pub const GenPasswordError = error{Parse} || error{OutOfMemory};

/// 生产随机源：每个 32 位值来自 `std.Io.random`。
pub const SystemRandom = struct {
    io: std.Io,

    /// 返回一个随机 `u32`。
    pub fn nextU32(self: *SystemRandom) u32 {
        var bytes: [4]u8 = undefined;
        self.io.random(&bytes);
        return std.mem.readInt(u32, &bytes, .little);
    }
};

/// 测试随机源：确定性 LCG，避免依赖真实熵。
pub const FakeRandom = struct {
    state: u32,

    /// 推进并返回下一个伪随机 `u32`。
    pub fn nextU32(self: *FakeRandom) u32 {
        self.state = self.state *% 1_664_525 +% 1_013_904_223;
        return self.state;
    }
};

const GenerateOptions = struct {
    num_passwords: u32,
    num_images: u32,
    pronounceable: bool,
    max_syllables: u32,
    language: *const password_words.Language,
    allowed_characters: []const u8,
};

const PronunciationState = enum {
    boundary,
    consonant,
    vowel,
};

const Pronunciation = struct {
    valid: bool,
    syllables: u64,
};

/// 默认入口。
pub fn runGenPassword(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) GenPasswordError![]u8 {
    var random = SystemRandom{ .io = ctx.io };
    return runGenPasswordWith(ctx, tool_arguments, &random, failure);
}

/// 注入随机源运行（测试/回放）。
pub fn runGenPasswordWith(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    random: anytype,
    failure: ?*Fail,
) GenPasswordError![]u8 {
    const schema = tool_schemas.tool191Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return GenPasswordError.Parse,
    };

    switch (outcome) {
        .help => |help| return formatHelp(ctx.allocator, help.include_advanced),
        .parsed => |*values| {
            const num_passwords = values.getU32('n') orelse default_num_passwords;
            const num_images = values.getU32('i') orelse default_num_images;
            if (num_passwords == 0) {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "numpassword",
                            .value = "0",
                        },
                    };
                }
                return GenPasswordError.Parse;
            }
            if (num_images == 0) {
                if (failure) |f| {
                    f.* = .{
                        .invalid_value = .{
                            .field = "numimages",
                            .value = "0",
                        },
                    };
                }
                return GenPasswordError.Parse;
            }

            const language = selectLanguage(values, failure) orelse return GenPasswordError.Parse;
            const options: GenerateOptions = .{
                .num_passwords = num_passwords,
                .num_images = num_images,
                .pronounceable = values.getBool('p') orelse false,
                .max_syllables = values.getU32('m') orelse 0,
                .language = language,
                .allowed_characters = values.getString('a') orelse default_allowed_characters,
            };
            return generatePasswords(ctx.allocator, options, random, failure);
        },
    }
}

fn selectLanguage(
    values: *const nz_arg.ParsedArgs,
    failure: ?*Fail,
) ?*const password_words.Language {
    const keys = [_]u8{ 'E', 'F', 'S' };
    var chosen_key: ?u8 = null;
    for (keys) |key| {
        if (!values.isset(key)) continue;
        if (!(values.getBool(key) orelse false)) continue;
        if (chosen_key != null) {
            if (failure) |f| f.* = .{ .conflict = "language options" };
            return null;
        }
        chosen_key = key;
    }

    if (chosen_key == null) {
        // E 是 C 中 RADIO1_SET 的默认项；显式 +E 会关闭它且不启用默认。
        if (values.isset('E')) {
            if (failure) |f| {
                f.* = .{
                    .invalid_state = .{
                        .subject = "language options",
                        .detail = "must select one",
                    },
                };
            }
            return null;
        }
        chosen_key = 'E';
    }

    return switch (chosen_key.?) {
        'E' => &password_words.english,
        'F' => &password_words.french,
        'S' => &password_words.spanish,
        else => unreachable,
    };
}

fn generatePasswords(
    allocator: std.mem.Allocator,
    options: GenerateOptions,
    random: anytype,
    failure: ?*Fail,
) GenPasswordError![]u8 {
    var output = memfmt.Buf.init(allocator);
    defer output.deinit();
    var password: std.ArrayList(u8) = .empty;
    defer password.deinit(allocator);
    var images: std.ArrayList(u8) = .empty;
    defer images.deinit(allocator);
    var variation: std.ArrayList(u8) = .empty;
    defer variation.deinit(allocator);

    var password_index: u32 = 0;
    while (password_index < options.num_passwords) : (password_index += 1) {
        try buildCandidate(allocator, options, random, &password, &images);
        if (options.pronounceable) {
            var generation_attempt: u32 = 1;
            while (true) {
                const pronunciation = analyzePronunciation(password.items, options.language);
                const within_limit = options.max_syllables == 0 or
                    pronunciation.syllables <= @as(u64, options.max_syllables);
                if (pronunciation.valid and within_limit) break;
                if (generation_attempt >= max_generation_attempts) {
                    if (failure) |f| {
                        f.* = .{ .operation_failed = "pronounceable generation" };
                    }
                    return GenPasswordError.Parse;
                }
                generation_attempt += 1;
                try buildCandidate(allocator, options, random, &password, &images);
            }
        }

        if (password_index > 0) try output.writeAll("\n\n");
        try output.print(
            "password: {s}\nimages: {s}",
            .{ password.items, images.items },
        );

        const variation_limit: u64 = options.num_images;
        var variation_number: u64 = 1;
        while (variation_number <= variation_limit) : (variation_number += 1) {
            const possible = try buildVariation(
                allocator,
                random,
                password.items,
                @intCast(variation_number),
                options.allowed_characters,
                &variation,
            );
            if (!possible) break;
            try output.print(
                "\nvariation{d}: {s}",
                .{ variation_number, variation.items },
            );
        }
    }
    return output.toOwned();
}

fn buildCandidate(
    allocator: std.mem.Allocator,
    options: GenerateOptions,
    random: anytype,
    password: *std.ArrayList(u8),
    images: *std.ArrayList(u8),
) error{OutOfMemory}!void {
    password.clearRetainingCapacity();
    images.clearRetainingCapacity();
    var image_index: u32 = 0;
    while (image_index < options.num_images) : (image_index += 1) {
        const word_index = randomIndex(random, options.language.words.len);
        const word = options.language.words[word_index];
        try password.appendSlice(allocator, word[0..2]);
        try images.append(allocator, std.ascii.toUpper(word[0]));
        try images.append(allocator, std.ascii.toUpper(word[1]));
        try images.appendSlice(allocator, word[2..]);
        if (image_index + 1 < options.num_images) {
            try images.append(allocator, ' ');
        }
    }
}

fn buildVariation(
    allocator: std.mem.Allocator,
    random: anytype,
    password: []const u8,
    target_variations: u32,
    allowed_characters: []const u8,
    variation: *std.ArrayList(u8),
) error{OutOfMemory}!bool {
    variation.clearRetainingCapacity();
    try variation.appendSlice(allocator, password);
    if (allowed_characters.len == 0) return false;

    const threshold: u64 = 64 * @as(u64, target_variations);
    const selection_limit: u64 = threshold + max_variation_selection_slack;
    var tries: u64 = 0;
    var selections: u64 = 0;
    var remaining: u32 = target_variations;
    while (remaining > 0) {
        selections += 1;
        if (selections > selection_limit) return false;

        const index = randomIndex(random, variation.items.len);
        if (variation.items[index] < 'a' or variation.items[index] > 'z') continue;
        const choices = variationChoices(variation.items[index]) orelse continue;
        const replacement = choices[randomIndex(random, choices.len)];
        if (std.mem.indexOfScalar(u8, allowed_characters, replacement) != null) {
            variation.items[index] = replacement;
        }

        if (variation.items[index] >= 'a' and variation.items[index] <= 'z') {
            tries += 1;
            if (tries > threshold) return false;
            continue;
        }
        remaining -= 1;
    }
    return true;
}

fn variationChoices(character: u8) ?[]const u8 {
    return switch (character) {
        'a' => "A@4",
        'b' => "B68",
        'c' => "C6",
        'd' => "D",
        'e' => "E3",
        'f' => "F",
        'g' => "G9",
        'h' => "Hb",
        'i' => "I1|!)([]{}/",
        'j' => "J",
        'k' => "KX",
        'l' => "L1|!)([]{}/",
        'm' => "MW",
        'n' => "Nr",
        'o' => "O0*",
        'p' => "PR",
        'q' => "Q9",
        'r' => "Rn",
        's' => "S25$&",
        't' => "T7",
        'u' => "UvV",
        'v' => "VuU^",
        'w' => "WM",
        'x' => "X%+",
        'y' => "Y7",
        'z' => "Z7",
        else => null,
    };
}

fn analyzePronunciation(
    password: []const u8,
    language: *const password_words.Language,
) Pronunciation {
    var state: PronunciationState = .boundary;
    var index: usize = 0;
    var syllables: u64 = 0;
    while (index < password.len) {
        const remaining = password[index..];
        switch (state) {
            .boundary => {
                const consonant_length = findPrefixSize(
                    language.consonant_begin,
                    remaining,
                );
                if (consonant_length > 0) {
                    state = .consonant;
                    index += consonant_length;
                    continue;
                }
                const vowel_length = findPrefixSize(language.vowels, remaining);
                if (vowel_length > 0) {
                    state = .vowel;
                    index += vowel_length;
                    syllables += 1;
                    continue;
                }
                return .{ .valid = false, .syllables = syllables };
            },
            .consonant => {
                const vowel_length = findPrefixSize(language.vowels, remaining);
                if (vowel_length == 0) {
                    return .{ .valid = false, .syllables = syllables };
                }
                state = .vowel;
                index += vowel_length;
                syllables += 1;
            },
            .vowel => {
                const consonant_begin_length = findPrefixSize(
                    language.consonant_begin,
                    remaining,
                );
                const consonant_end_length = findPrefixSize(
                    language.consonant_end,
                    remaining,
                );
                if (consonant_begin_length == 0 and consonant_end_length == 0) {
                    return .{ .valid = false, .syllables = syllables };
                }
                if (consonant_begin_length > consonant_end_length) {
                    state = .consonant;
                    index += consonant_begin_length;
                } else {
                    state = .boundary;
                    index += consonant_end_length;
                }
            },
        }
    }
    return .{
        .valid = state != .consonant,
        .syllables = syllables,
    };
}

fn findPrefixSize(entries: []const []const u8, data: []const u8) usize {
    for (entries) |entry| {
        if (entry.len <= data.len and std.mem.startsWith(u8, data, entry)) {
            return entry.len;
        }
    }
    return 0;
}

fn randomIndex(random: anytype, upper: usize) usize {
    return @intCast(@as(u64, random.nextU32()) % upper);
}

fn formatHelp(allocator: std.mem.Allocator, include_advanced: bool) ![]u8 {
    const meta = tool_schemas.textMetaForTool(191).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n{s}\nOptions:", .{ meta.usage, meta.help });
    try buf.writeAll("\n  -n|--numpassword    number of passwords (default 1)");
    try buf.writeAll("\n  -i|--numimages      number of images per password (default 5)");
    try buf.writeAll("\n  -E|--lang-english   use English words (default)");
    try buf.writeAll("\n  -F|--lang-french    use French words");
    try buf.writeAll("\n  -S|--lang-spanish   use Spanish words");
    try buf.writeAll("\n  -p|--pronounceable  generate pronounceable passwords");
    try buf.writeAll("\n  -m|--maxsyllables   max syllables (0=unlimited)");
    try buf.writeAll("\n  -a|--allowedcharvar allowed characters for variations");
    if (include_advanced) {
        try buf.writeAll("\n(no advanced options)");
    }
    try buf.print("\nExample: {s}", .{meta.example});
    return buf.toOwned();
}

const harness = @import("../../test_harness.zig");
const memfmt = @import("../../memfmt.zig");

fn findLineValue(output: []const u8, prefix: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, output, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, prefix)) return line[prefix.len..];
    }
    return null;
}

fn countLinesWithPrefix(output: []const u8, prefix: []const u8) usize {
    var count: usize = 0;
    var lines = std.mem.splitScalar(u8, output, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, prefix)) count += 1;
    }
    return count;
}

// spec `t191_help_parses`
test "t191_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var random = FakeRandom{ .state = 1 };
    const output = try runGenPasswordWith(&t.ctx, &.{"--help"}, &random, null);
    try std.testing.expect(std.mem.indexOf(u8, output, "gen-password") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "--numimages") != null);
}

// spec `t191_image_password_len`
test "t191_image_password_len" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var random = FakeRandom{ .state = 1 };
    const output = try runGenPasswordWith(
        &t.ctx,
        &.{ "-i", "5" },
        &random,
        null,
    );
    const password = findLineValue(output, "password: ").?;
    try std.testing.expectEqual(@as(usize, 10), password.len);
}

// spec `t191_two_variations`
test "t191_two_variations" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var random = FakeRandom{ .state = 1 };
    const output = try runGenPasswordWith(&t.ctx, &.{}, &random, null);
    const password = findLineValue(output, "password: ").?;
    const variation1 = findLineValue(output, "variation1: ").?;
    const variation2 = findLineValue(output, "variation2: ").?;
    try expectVariation(password, variation1, default_allowed_characters, 1);
    try expectVariation(password, variation2, default_allowed_characters, 2);
}

fn expectVariation(
    original: []const u8,
    varied: []const u8,
    allowed: []const u8,
    minimum_changes: usize,
) !void {
    try std.testing.expectEqual(original.len, varied.len);
    var changes: usize = 0;
    for (original, varied) |before, after| {
        if (before == after) continue;
        changes += 1;
        try std.testing.expect(std.mem.indexOfScalar(u8, allowed, after) != null);
    }
    try std.testing.expectEqual(minimum_changes, changes);
}

// spec `t191_numpassword_two`
test "t191_numpassword_two" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var random = FakeRandom{ .state = 1 };
    const output = try runGenPasswordWith(&t.ctx, &.{ "-n", "2" }, &random, null);
    try std.testing.expectEqual(@as(usize, 2), countLinesWithPrefix(output, "password: "));
    try std.testing.expectEqual(@as(usize, 2), countLinesWithPrefix(output, "images: "));
    try std.testing.expectEqual(@as(usize, 2), countLinesWithPrefix(output, "variation1: "));
}

// spec `t191_pronounceable_max3`
test "t191_pronounceable_max3" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var random = FakeRandom{ .state = 1 };
    const output = try runGenPasswordWith(
        &t.ctx,
        &.{ "-p", "-m", "3" },
        &random,
        null,
    );
    const password = findLineValue(output, "password: ").?;
    const pronunciation = analyzePronunciation(password, &password_words.english);
    try std.testing.expect(pronunciation.valid);
    try std.testing.expect(pronunciation.syllables <= 3);
}

test "t191_language_tables_and_radio" {
    const ZeroRandom = struct {
        pub fn nextU32(_: *@This()) u32 {
            return 0;
        }
    };
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var random: ZeroRandom = .{};

    const english = try runGenPasswordWith(
        &t.ctx,
        &.{ "-i", "1", "-a", "" },
        &random,
        null,
    );
    try std.testing.expectEqualStrings("password: ab\nimages: ABove", english);

    const french = try runGenPasswordWith(
        &t.ctx,
        &.{ "-F", "-i", "1", "-a", "" },
        &random,
        null,
    );
    try std.testing.expectEqualStrings("password: ab\nimages: ABricot", french);

    const spanish = try runGenPasswordWith(
        &t.ctx,
        &.{ "-S", "-i", "1", "-a", "" },
        &random,
        null,
    );
    try std.testing.expectEqualStrings("password: ab\nimages: ABeto", spanish);
}

test "t191_language_conflict_and_zero_counts_fail" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    var random = FakeRandom{ .state = 1 };
    var failure: cli_mod.Fail = .none;
    const conflict = runGenPasswordWith(
        &t.ctx,
        &.{ "-E", "-F" },
        &random,
        &failure,
    );
    try std.testing.expectError(GenPasswordError.Parse, conflict);
    const conflict_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, conflict_message, "mutually exclusive") != null);

    const zero_images = runGenPasswordWith(
        &t.ctx,
        &.{ "-i", "0" },
        &random,
        &failure,
    );
    try std.testing.expectError(GenPasswordError.Parse, zero_images);
    const zero_message = try failure.renderAlloc(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, zero_message, "numimages") != null);
}
