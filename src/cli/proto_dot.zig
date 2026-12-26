//! `nz proto dot`：DNS over TLS（RFC 7858）长度前缀消息帧解析与构造。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const contract = @import("contract.zig");
const common = @import("proto_common.zig");
const runtime = @import("runtime.zig");

const Fail = runtime.Fail;
const RunCtx = runtime.RunCtx;
const dns = nz_net.pkt.dns;
const dot = nz_net.pkt.dot;

const command_name = "nz proto dot";
const usage =
    "Usage: nz proto dot <command> [options]\n" ++
    "Commands: parse, build, help\n";
const parse_usage =
    "Usage: nz proto dot parse --input FILE [--json]\n";
const build_usage =
    "Usage: nz proto dot build --input DNSFILE --output FILE [--json]\n";

const parse_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('i', "input", "input DoT length-prefixed stream file"),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.dot.v1 JSON"),
};

const build_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('i', "input", "input raw DNS message file"),
    nz_arg.ArgSpec.requiredString('o', "output", "output DoT length-prefixed frame file"),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.dot.v1 JSON"),
};

const FrameInfo = struct {
    offset: usize,
    length: usize,
    id: u16,
    is_response: bool,
    opcode: u4,
    question_count: u16,
    answer_count: u16,
    authority_count: u16,
    additional_count: u16,
};

/// 执行 `nz proto dot` 子命令。
pub fn run(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    if (arguments.len == 0) {
        try ctx.stderr.writeAll(usage);
        return 2;
    }
    const subcommand = arguments[0];
    const rest = arguments[1..];
    if (std.mem.eql(u8, subcommand, "help") or
        std.mem.eql(u8, subcommand, "--help") or
        std.mem.eql(u8, subcommand, "-h"))
    {
        try ctx.stdout.writeAll(usage);
        return 0;
    }
    if (std.mem.eql(u8, subcommand, "parse")) return commandParse(ctx, rest);
    if (std.mem.eql(u8, subcommand, "build")) return commandBuild(ctx, rest);
    try ctx.stderr.print("{s}: unknown command: {s}\n", .{ command_name, subcommand });
    return 2;
}

fn commandParse(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    const schema = common.schemaFrom(&parse_specs);
    var failure: Fail = .none;
    const outcome = runtime.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        arguments,
        .cli,
        &failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return common.reportParseFailure(
            ctx,
            command_name,
            common.wantsJson(arguments),
            &failure,
        ),
    };
    switch (outcome) {
        .help => {
            const text = try common.renderHelp(ctx.allocator, parse_usage, &schema);
            try ctx.stdout.writeAll(text);
            return 0;
        },
        .parsed => |*values| {
            const json = values.getBool('j') orelse false;
            const input = values.getString('i').?;
            const data = std.Io.Dir.cwd().readFileAlloc(
                ctx.io,
                input,
                ctx.allocator,
                .limited((dot.Limits{}).max_stream_bytes),
            ) catch |read_error| {
                return reportDotReadError(ctx, json, read_error);
            };
            defer ctx.allocator.free(data);
            var arena_state = std.heap.ArenaAllocator.init(ctx.allocator);
            defer arena_state.deinit();
            const arena = arena_state.allocator();
            var decoded = dot.decodeStream(arena, data, .{}) catch |decode_error| {
                return reportDotError(ctx, json, "invalid_dot", decode_error);
            };
            defer decoded.deinit();
            const infos = arena.alloc(FrameInfo, decoded.frames.len) catch
                return error.OutOfMemory;
            for (decoded.frames, 0..) |frame, index| {
                var packet = dns.DecodedPacket.decode(arena, frame.payload) catch
                    return reportDotError(ctx, json, "invalid_dot", error.InvalidParameter);
                defer packet.deinit();
                infos[index] = .{
                    .offset = frame.prefix_offset,
                    .length = frame.payload.len,
                    .id = packet.header.id,
                    .is_response = packet.header.is_response,
                    .opcode = packet.header.opcode,
                    .question_count = packet.header.question_count,
                    .answer_count = packet.header.answer_count,
                    .authority_count = packet.header.authority_count,
                    .additional_count = packet.header.additional_count,
                };
            }
            if (json) {
                const text = try framesJson(ctx, input, data.len, infos);
                try common.writeTextLine(ctx.stdout, text);
            } else {
                try ctx.stdout.print(
                    "dot input={s} bytes={d} frames={d}\n",
                    .{ input, data.len, infos.len },
                );
                for (infos, 0..) |info, index| {
                    try writeFrameHuman(ctx, index, info);
                }
            }
            return 0;
        },
    }
}

fn commandBuild(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    const schema = common.schemaFrom(&build_specs);
    var failure: Fail = .none;
    const outcome = runtime.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        arguments,
        .cli,
        &failure,
    ) catch |parse_error| switch (parse_error) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return common.reportParseFailure(
            ctx,
            command_name,
            common.wantsJson(arguments),
            &failure,
        ),
    };
    switch (outcome) {
        .help => {
            const text = try common.renderHelp(ctx.allocator, build_usage, &schema);
            try ctx.stdout.writeAll(text);
            return 0;
        },
        .parsed => |*values| {
            const json = values.getBool('j') orelse false;
            const input = values.getString('i').?;
            const output = values.getString('o').?;
            const message = std.Io.Dir.cwd().readFileAlloc(
                ctx.io,
                input,
                ctx.allocator,
                .limited(dot.max_message_len),
            ) catch |read_error| {
                return reportDotReadError(ctx, json, read_error);
            };
            defer ctx.allocator.free(message);
            var packet = dns.DecodedPacket.decode(ctx.allocator, message) catch {
                return common.reportError(
                    ctx,
                    command_name,
                    json,
                    "invalid_dot",
                    "invalid DNS message",
                    1,
                );
            };
            defer packet.deinit();

            const frame = dot.encodeFrame(ctx.allocator, message) catch |encode_error| {
                return reportDotError(ctx, json, "invalid_dot", encode_error);
            };
            defer ctx.allocator.free(frame);
            std.Io.Dir.cwd().writeFile(ctx.io, .{
                .sub_path = output,
                .data = frame,
            }) catch |write_error| {
                if (write_error == error.OutOfMemory) return error.OutOfMemory;
                return common.reportError(
                    ctx,
                    command_name,
                    json,
                    "io_error",
                    "cannot write output file",
                    1,
                );
            };

            const info = FrameInfo{
                .offset = 0,
                .length = message.len,
                .id = packet.header.id,
                .is_response = packet.header.is_response,
                .opcode = packet.header.opcode,
                .question_count = packet.header.question_count,
                .answer_count = packet.header.answer_count,
                .authority_count = packet.header.authority_count,
                .additional_count = packet.header.additional_count,
            };
            if (json) {
                const text = try framesJson(ctx, output, frame.len, &.{info});
                try common.writeTextLine(ctx.stdout, text);
            } else {
                try ctx.stdout.print(
                    "dot output={s} bytes={d} frames=1\n",
                    .{ output, frame.len },
                );
                try writeFrameHuman(ctx, 0, info);
            }
            return 0;
        },
    }
}

fn reportDotReadError(
    ctx: *RunCtx,
    json: bool,
    read_error: anyerror,
) error{ OutOfMemory, WriteFailed }!i32 {
    if (read_error == error.OutOfMemory) return error.OutOfMemory;
    return common.reportError(
        ctx,
        command_name,
        json,
        if (read_error == error.StreamTooLong) "invalid_dot" else "io_error",
        if (read_error == error.StreamTooLong)
            "input exceeds DoT message size limit"
        else
            "cannot read input file",
        1,
    );
}

fn framesJson(
    ctx: *RunCtx,
    input: []const u8,
    bytes: usize,
    infos: []const FrameInfo,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.dot_contract);
    try json.objectField("data");
    try json.beginObject();
    try json.objectField("input");
    try json.write(input);
    try json.objectField("bytes");
    try json.write(bytes);
    try json.objectField("frame_count");
    try json.write(infos.len);
    try json.objectField("frames");
    try json.beginArray();
    for (infos) |info| {
        try json.beginObject();
        try json.objectField("offset");
        try json.write(info.offset);
        try json.objectField("length");
        try json.write(info.length);
        try json.objectField("id");
        try json.write(info.id);
        try json.objectField("is_response");
        try json.write(info.is_response);
        try json.objectField("opcode");
        try json.write(info.opcode);
        try json.objectField("question_count");
        try json.write(info.question_count);
        try json.objectField("answer_count");
        try json.write(info.answer_count);
        try json.objectField("authority_count");
        try json.write(info.authority_count);
        try json.objectField("additional_count");
        try json.write(info.additional_count);
        try json.endObject();
    }
    try json.endArray();
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn writeFrameHuman(ctx: *RunCtx, index: usize, info: FrameInfo) !void {
    try ctx.stdout.print(
        "frame #{d} offset={d} length={d} id=0x{x:0>4} response={s} qd={d} an={d} ns={d} ar={d}\n",
        .{
            index,
            info.offset,
            info.length,
            info.id,
            if (info.is_response) "true" else "false",
            info.question_count,
            info.answer_count,
            info.authority_count,
            info.additional_count,
        },
    );
}

fn reportDotError(
    ctx: *RunCtx,
    json: bool,
    code: []const u8,
    e: anyerror,
) error{ OutOfMemory, WriteFailed }!i32 {
    if (e == error.OutOfMemory) {
        return common.reportError(
            ctx,
            command_name,
            json,
            "out_of_memory",
            "out of memory",
            1,
        );
    }
    return common.reportError(
        ctx,
        command_name,
        json,
        code,
        "invalid DoT length-prefixed DNS stream",
        1,
    );
}
