//! 字节级正则表达式子集（对照 `spec/netwib/dat.md`，供 record-grep 使用）。
//!
//! 首期使用 Thompson NFA，避免回溯爆炸。支持字面量、`.`、`^`/`$`、
//! `[...]`/`[^...]` 字符类、`*`/`+`/`?`、`|`、分组和转义；不支持
//! `{m,n}`、反向引用、Unicode 属性及 POSIX locale 字符类。

const std = @import("std");
const err = @import("../err.zig");

const Range = struct {
    low: u8,
    high: u8,
};

const CharacterClass = struct {
    negated: bool,
    ranges: []const Range,
};

const Quantifier = enum { star, plus, optional };

const Node = union(enum) {
    empty,
    literal: u8,
    any,
    anchor_start,
    anchor_end,
    character_class: usize,
    concat: struct { left: usize, right: usize },
    alternate: struct { left: usize, right: usize },
    repeat: struct { child: usize, kind: Quantifier },
};

const Op = enum {
    jump,
    split,
    literal,
    any,
    character_class,
    assert_start,
    assert_end,
    match,
};

const PatchField = enum { next, x, y };

const Patch = struct {
    inst: usize,
    field: PatchField,
};

const Inst = struct {
    op: Op,
    byte: u8 = 0,
    class_index: usize = 0,
    next: usize = 0,
    x: usize = 0,
    y: usize = 0,
};

const Frag = struct {
    start: usize,
    outs: std.ArrayList(Patch),
};

const Parser = struct {
    allocator: std.mem.Allocator,
    pattern: []const u8,
    index: usize = 0,
    nodes: std.ArrayList(Node) = .empty,
    classes: std.ArrayList(CharacterClass) = .empty,

    fn parse(self: *Parser) err.Error!usize {
        const root = try self.parseExpression();
        if (self.index != self.pattern.len) return err.Error.InvalidParameter;
        return root;
    }

    fn parseExpression(self: *Parser) err.Error!usize {
        var left = try self.parseConcat();
        while (self.peek() == '|') {
            self.index += 1;
            const right = try self.parseConcat();
            left = try self.addNode(.{ .alternate = .{ .left = left, .right = right } });
        }
        return left;
    }

    fn parseConcat(self: *Parser) err.Error!usize {
        var result: ?usize = null;
        while (self.index < self.pattern.len) {
            const byte = self.pattern[self.index];
            if (byte == ')' or byte == '|') break;
            var atom = try self.parseAtom();
            atom = try self.parseQuantifier(atom);
            if (result) |left| {
                result = try self.addNode(.{ .concat = .{ .left = left, .right = atom } });
            } else {
                result = atom;
            }
        }
        return result orelse try self.addNode(.empty);
    }

    fn parseAtom(self: *Parser) err.Error!usize {
        const byte = self.pattern[self.index];
        self.index += 1;
        return switch (byte) {
            '.' => self.addNode(.any),
            '^' => self.addNode(.anchor_start),
            '$' => self.addNode(.anchor_end),
            '(' => blk: {
                const inner = try self.parseExpression();
                if (self.peek() != ')') return err.Error.InvalidParameter;
                self.index += 1;
                break :blk inner;
            },
            '[' => self.parseClass(),
            '\\' => blk: {
                if (self.index >= self.pattern.len) return err.Error.InvalidParameter;
                const escaped = self.pattern[self.index];
                self.index += 1;
                break :blk self.addNode(.{ .literal = unescapeByte(escaped) });
            },
            ')', '|', '*', '+', '?' => err.Error.InvalidParameter,
            else => self.addNode(.{ .literal = byte }),
        };
    }

    fn parseQuantifier(self: *Parser, atom: usize) err.Error!usize {
        if (self.index >= self.pattern.len) return atom;
        const kind: ?Quantifier = switch (self.pattern[self.index]) {
            '*' => .star,
            '+' => .plus,
            '?' => .optional,
            else => null,
        };
        const quantifier = kind orelse return atom;
        switch (self.nodes.items[atom]) {
            .anchor_start, .anchor_end => return err.Error.InvalidParameter,
            else => {},
        }
        self.index += 1;
        return self.addNode(.{ .repeat = .{ .child = atom, .kind = quantifier } });
    }

    fn parseClass(self: *Parser) err.Error!usize {
        var negated = false;
        if (self.peek() == '^') {
            negated = true;
            self.index += 1;
        }
        var ranges: std.ArrayList(Range) = .empty;
        var first = true;
        while (self.index < self.pattern.len) {
            if (self.pattern[self.index] == ']' and !first) {
                self.index += 1;
                const class_index = self.classes.items.len;
                self.classes.append(self.allocator, .{
                    .negated = negated,
                    .ranges = ranges.items,
                }) catch return err.Error.OutOfMemory;
                return self.addNode(.{ .character_class = class_index });
            }
            const low = try self.parseClassByte();
            if (self.index + 1 < self.pattern.len and
                self.pattern[self.index] == '-' and
                self.pattern[self.index + 1] != ']')
            {
                self.index += 1;
                const high = try self.parseClassByte();
                if (high < low) return err.Error.InvalidParameter;
                ranges.append(self.allocator, .{ .low = low, .high = high }) catch
                    return err.Error.OutOfMemory;
            } else {
                ranges.append(self.allocator, .{ .low = low, .high = low }) catch
                    return err.Error.OutOfMemory;
            }
            first = false;
        }
        return err.Error.InvalidParameter;
    }

    fn parseClassByte(self: *Parser) err.Error!u8 {
        if (self.index >= self.pattern.len) return err.Error.InvalidParameter;
        const byte = self.pattern[self.index];
        self.index += 1;
        if (byte != '\\') return byte;
        if (self.index >= self.pattern.len) return err.Error.InvalidParameter;
        const escaped = self.pattern[self.index];
        self.index += 1;
        return unescapeByte(escaped);
    }

    fn addNode(self: *Parser, node: Node) err.Error!usize {
        self.nodes.append(self.allocator, node) catch return err.Error.OutOfMemory;
        return self.nodes.items.len - 1;
    }

    fn peek(self: *Parser) ?u8 {
        if (self.index >= self.pattern.len) return null;
        return self.pattern[self.index];
    }
};

fn unescapeByte(byte: u8) u8 {
    return switch (byte) {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        else => byte,
    };
}

fn appendInst(
    allocator: std.mem.Allocator,
    program: *std.ArrayList(Inst),
    inst: Inst,
) err.Error!usize {
    program.append(allocator, inst) catch return err.Error.OutOfMemory;
    return program.items.len - 1;
}

fn appendPatch(
    allocator: std.mem.Allocator,
    outs: *std.ArrayList(Patch),
    inst: usize,
    field: PatchField,
) err.Error!void {
    outs.append(allocator, .{ .inst = inst, .field = field }) catch return err.Error.OutOfMemory;
}

fn fragmentWithOut(
    allocator: std.mem.Allocator,
    program: *std.ArrayList(Inst),
    inst: Inst,
) err.Error!Frag {
    const index = try appendInst(allocator, program, inst);
    var outs: std.ArrayList(Patch) = .empty;
    try appendPatch(allocator, &outs, index, .next);
    return .{ .start = index, .outs = outs };
}

fn patchOuts(program: *std.ArrayList(Inst), outs: []const Patch, target: usize) void {
    for (outs) |patch| {
        switch (patch.field) {
            .next => program.items[patch.inst].next = target,
            .x => program.items[patch.inst].x = target,
            .y => program.items[patch.inst].y = target,
        }
    }
}

fn compileNode(
    allocator: std.mem.Allocator,
    program: *std.ArrayList(Inst),
    nodes: []const Node,
    node_index: usize,
) err.Error!Frag {
    return switch (nodes[node_index]) {
        .empty => fragmentWithOut(allocator, program, .{ .op = .jump }),
        .literal => |byte| fragmentWithOut(allocator, program, .{ .op = .literal, .byte = byte }),
        .any => fragmentWithOut(allocator, program, .{ .op = .any }),
        .anchor_start => fragmentWithOut(allocator, program, .{ .op = .assert_start }),
        .anchor_end => fragmentWithOut(allocator, program, .{ .op = .assert_end }),
        .character_class => |class_index| fragmentWithOut(allocator, program, .{
            .op = .character_class,
            .class_index = class_index,
        }),
        .concat => |pair| blk: {
            const left = try compileNode(allocator, program, nodes, pair.left);
            const right = try compileNode(allocator, program, nodes, pair.right);
            patchOuts(program, left.outs.items, right.start);
            break :blk .{ .start = left.start, .outs = right.outs };
        },
        .alternate => |pair| blk: {
            const left = try compileNode(allocator, program, nodes, pair.left);
            const right = try compileNode(allocator, program, nodes, pair.right);
            const split_index = try appendInst(allocator, program, .{
                .op = .split,
                .x = left.start,
                .y = right.start,
            });
            var outs: std.ArrayList(Patch) = .empty;
            outs.appendSlice(allocator, left.outs.items) catch return err.Error.OutOfMemory;
            outs.appendSlice(allocator, right.outs.items) catch return err.Error.OutOfMemory;
            break :blk .{ .start = split_index, .outs = outs };
        },
        .repeat => |repeat| blk: {
            const child = try compileNode(allocator, program, nodes, repeat.child);
            switch (repeat.kind) {
                .star => {
                    const split_index = try appendInst(allocator, program, .{
                        .op = .split,
                        .x = child.start,
                    });
                    patchOuts(program, child.outs.items, split_index);
                    var outs: std.ArrayList(Patch) = .empty;
                    try appendPatch(allocator, &outs, split_index, .y);
                    break :blk .{ .start = split_index, .outs = outs };
                },
                .plus => {
                    const split_index = try appendInst(allocator, program, .{
                        .op = .split,
                        .x = child.start,
                    });
                    patchOuts(program, child.outs.items, split_index);
                    var outs: std.ArrayList(Patch) = .empty;
                    try appendPatch(allocator, &outs, split_index, .y);
                    break :blk .{ .start = child.start, .outs = outs };
                },
                .optional => {
                    const split_index = try appendInst(allocator, program, .{
                        .op = .split,
                        .x = child.start,
                    });
                    var outs: std.ArrayList(Patch) = .empty;
                    outs.appendSlice(allocator, child.outs.items) catch return err.Error.OutOfMemory;
                    try appendPatch(allocator, &outs, split_index, .y);
                    break :blk .{ .start = split_index, .outs = outs };
                },
            }
        },
    };
}

/// 编译后的字节正则。
pub const Regex = struct {
    arena: std.heap.ArenaAllocator,
    allocator: std.mem.Allocator,
    program: []const Inst,
    classes: []const CharacterClass,
    start: usize,
    case_sensitive: bool,

    /// 编译正则；非法语法返回 `InvalidParameter`。
    pub fn compile(
        allocator: std.mem.Allocator,
        pattern: []const u8,
        case_sensitive: bool,
    ) err.Error!Regex {
        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        var parser = Parser{ .allocator = scratch, .pattern = pattern };
        const root = try parser.parse();
        var program: std.ArrayList(Inst) = .empty;
        const root_frag = try compileNode(scratch, &program, parser.nodes.items, root);
        const match_index = try appendInst(scratch, &program, .{ .op = .match });
        patchOuts(&program, root_frag.outs.items, match_index);
        return .{
            .arena = arena,
            .allocator = allocator,
            .program = program.items,
            .classes = parser.classes.items,
            .start = root_frag.start,
            .case_sensitive = case_sensitive,
        };
    }

    /// 释放编译期资源。
    pub fn deinit(self: *Regex) void {
        self.arena.deinit();
    }

    /// 在输入字节串中搜索匹配。
    pub fn search(self: *const Regex, input: []const u8) error{OutOfMemory}!bool {
        const marks = self.allocator.alloc(u32, self.program.len) catch return error.OutOfMemory;
        defer self.allocator.free(marks);
        @memset(marks, 0);
        const list_marks = self.allocator.alloc(u32, self.program.len) catch return error.OutOfMemory;
        defer self.allocator.free(list_marks);
        @memset(list_marks, 0);

        var current: std.ArrayList(usize) = .empty;
        defer current.deinit(self.allocator);
        var next: std.ArrayList(usize) = .empty;
        defer next.deinit(self.allocator);
        var stack: std.ArrayList(usize) = .empty;
        defer stack.deinit(self.allocator);

        var generation: u32 = 0;
        var list_generation: u32 = 0;
        const initial_list_generation = nextGeneration(list_marks, &list_generation);
        try self.addClosure(
            self.start,
            input,
            0,
            marks,
            &generation,
            &current,
            &stack,
            list_marks,
            initial_list_generation,
        );
        if (hasMatch(self.program, current.items)) return true;

        var position: usize = 0;
        while (true) {
            if (hasMatch(self.program, current.items)) return true;
            if (position == input.len) return false;
            next.clearRetainingCapacity();
            const next_list_generation = nextGeneration(list_marks, &list_generation);
            for (current.items) |pc| {
                const inst = self.program[pc];
                const matched = switch (inst.op) {
                    .literal => byteEquals(input[position], inst.byte, self.case_sensitive),
                    .any => true,
                    .character_class => classMatches(
                        self.classes[inst.class_index],
                        input[position],
                        self.case_sensitive,
                    ),
                    else => false,
                };
                if (matched) {
                    try self.addClosure(
                        inst.next,
                        input,
                        position + 1,
                        marks,
                        &generation,
                        &next,
                        &stack,
                        list_marks,
                        next_list_generation,
                    );
                }
            }
            try self.addClosure(
                self.start,
                input,
                position + 1,
                marks,
                &generation,
                &next,
                &stack,
                list_marks,
                next_list_generation,
            );
            const temporary = current;
            current = next;
            next = temporary;
            position += 1;
        }
    }

    fn addClosure(
        self: *const Regex,
        start_pc: usize,
        input: []const u8,
        position: usize,
        marks: []u32,
        generation: *u32,
        list: *std.ArrayList(usize),
        stack: *std.ArrayList(usize),
        list_marks: []u32,
        list_generation: u32,
    ) error{OutOfMemory}!void {
        const current_generation = nextGeneration(marks, generation);
        stack.clearRetainingCapacity();
        stack.append(self.allocator, start_pc) catch return error.OutOfMemory;
        while (stack.pop()) |pc| {
            if (marks[pc] == current_generation) continue;
            marks[pc] = current_generation;
            const inst = self.program[pc];
            switch (inst.op) {
                .jump => stack.append(self.allocator, inst.next) catch return error.OutOfMemory,
                .split => {
                    stack.append(self.allocator, inst.x) catch return error.OutOfMemory;
                    stack.append(self.allocator, inst.y) catch return error.OutOfMemory;
                },
                .assert_start => if (position == 0) {
                    stack.append(self.allocator, inst.next) catch return error.OutOfMemory;
                },
                .assert_end => if (position == input.len) {
                    stack.append(self.allocator, inst.next) catch return error.OutOfMemory;
                },
                .literal, .any, .character_class, .match => {
                    if (list_marks[pc] == list_generation) continue;
                    list_marks[pc] = list_generation;
                    list.append(self.allocator, pc) catch return error.OutOfMemory;
                },
            }
        }
    }
};

fn nextGeneration(marks: []u32, generation: *u32) u32 {
    generation.* +%= 1;
    if (generation.* == 0) {
        @memset(marks, 0);
        generation.* = 1;
    }
    return generation.*;
}

fn hasMatch(program: []const Inst, states: []const usize) bool {
    for (states) |pc| {
        if (program[pc].op == .match) return true;
    }
    return false;
}

fn byteEquals(left: u8, right: u8, case_sensitive: bool) bool {
    if (case_sensitive) return left == right;
    return std.ascii.toLower(left) == std.ascii.toLower(right);
}

fn classMatches(class: CharacterClass, byte: u8, case_sensitive: bool) bool {
    var found = false;
    for (class.ranges) |range| {
        if (byteInRange(byte, range.low, range.high, case_sensitive)) {
            found = true;
            break;
        }
    }
    return if (class.negated) !found else found;
}

fn byteInRange(byte: u8, low: u8, high: u8, case_sensitive: bool) bool {
    if (byte >= low and byte <= high) return true;
    if (case_sensitive) return false;
    const lower = std.ascii.toLower(byte);
    const upper = std.ascii.toUpper(byte);
    return (lower >= low and lower <= high) or (upper >= low and upper <= high);
}

test "regexp_empty_and_literal" {
    const allocator = std.testing.allocator;
    var empty = try Regex.compile(allocator, "", true);
    defer empty.deinit();
    try std.testing.expect(try empty.search("anything"));

    var literal = try Regex.compile(allocator, "HTTP", true);
    defer literal.deinit();
    try std.testing.expect(try literal.search("GET HTTP/1.1"));
    try std.testing.expect(!try literal.search("http"));
}

test "regexp_case_insensitive" {
    const allocator = std.testing.allocator;
    var regex = try Regex.compile(allocator, "http", false);
    defer regex.deinit();
    try std.testing.expect(try regex.search("HTTP/1.1"));
}

test "regexp_class_quantifiers_and_anchors" {
    const allocator = std.testing.allocator;
    var regex = try Regex.compile(allocator, "^[A-Z][a-z]+[0-9]?$", true);
    defer regex.deinit();
    try std.testing.expect(try regex.search("Hello7"));
    try std.testing.expect(!try regex.search("hello7"));
    try std.testing.expect(!try regex.search("Hello7x"));
}

test "regexp_alternation_dot_and_escapes" {
    const allocator = std.testing.allocator;
    var regex = try Regex.compile(allocator, "cat|d.g", true);
    defer regex.deinit();
    try std.testing.expect(try regex.search("cat"));
    try std.testing.expect(try regex.search("dig"));
    try std.testing.expect(!try regex.search("car"));

    var escaped = try Regex.compile(allocator, "\\.\\*", true);
    defer escaped.deinit();
    try std.testing.expect(try escaped.search("a.*b"));
    try std.testing.expect(!try escaped.search("ab"));
}

test "regexp_rejects_invalid_syntax" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(err.Error.InvalidParameter, Regex.compile(allocator, "(", true));
    try std.testing.expectError(err.Error.InvalidParameter, Regex.compile(allocator, "*", true));
    try std.testing.expectError(err.Error.InvalidParameter, Regex.compile(allocator, "[z-a]", true));
}
