//! `nz proto rtp`：RFC 3550 RTP 数据包与 RFC 8285 头扩展解析/构造命令。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const contract = @import("contract.zig");
const machine_protocol = @import("protocol.zig");
const runtime = @import("runtime.zig");

const Fail = runtime.Fail;
const RunCtx = runtime.RunCtx;
const rtp = nz_net.pkt.rtp;

const usage =
    "Usage: nz proto rtp <command> [options]\n" ++
    "Commands: parse, build, help\n";
const parse_usage =
    "Usage: nz proto rtp parse --input FILE [--json]\n";
const build_usage =
    "Usage: nz proto rtp build --output FILE --payload-type N --ssrc HEX [options] [-- ID=HEX ...]\n";

const parse_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('i', "input", "input raw RTP packet file"),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.rtp.v1 JSON"),
};

const build_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('o', "output", "output raw RTP packet file"),
    nz_arg.ArgSpec.requiredU32('p', "payload-type", "7-bit RTP payload type"),
    nz_arg.ArgSpec.optionalString('q', "sequence", "16-bit sequence number", "0"),
    nz_arg.ArgSpec.optionalString('t', "timestamp", "32-bit RTP timestamp", "0"),
    nz_arg.ArgSpec.requiredString('S', "ssrc", "32-bit synchronization source"),
    nz_arg.ArgSpec.optionalBool('m', "marker", "set marker bit"),
    nz_arg.ArgSpec.optionalString('c', "csrc", "comma-separated 32-bit CSRC values", null),
    nz_arg.ArgSpec.optionalString('x', "extension-format", "one-byte|two-byte RFC 8285 extension", null),
    nz_arg.ArgSpec.optionalString('P', "extension-profile", "opaque extension profile in hex", null),
    nz_arg.ArgSpec.optionalString('E', "extension-data", "opaque extension data in hex", null),
    nz_arg.ArgSpec.optionalU32('a', "extension-appbits", "RFC 8285 two-byte appbits", 0),
    nz_arg.ArgSpec.optionalString('y', "payload-hex", "payload bytes in hex", ""),
    nz_arg.ArgSpec.optionalU32('d', "padding-len", "zero-filled trailing padding length", 0),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.rtp.v1 JSON"),
    nz_arg.ArgSpec.more(
        "extensions",
        "RFC 8285 extension elements as ID=HEX with --extension-format",
    ),
};

fn schemaFrom(specs: []const nz_arg.ArgSpec) nz_arg.ArgSchema {
    return nz_arg.ArgSchema.tryFromSpecs(specs, null) catch unreachable;
}

/// 执行 `nz proto rtp` 子命令。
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
    try ctx.stderr.print("nz proto rtp: unknown command: {s}\n", .{subcommand});
    return 2;
}

fn commandParse(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    const schema = schemaFrom(&parse_specs);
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
        else => return reportParseFailure(ctx, wantsJson(arguments), &failure),
    };
    switch (outcome) {
        .help => {
            const text = try renderHelp(ctx.allocator, parse_usage, &schema);
            try writeText(ctx.stdout, text);
            return 0;
        },
        .parsed => |*values| {
            const json = values.getBool('j') orelse false;
            const input = values.getString('i').?;
            const data = std.Io.Dir.cwd().readFileAlloc(
                ctx.io,
                input,
                ctx.allocator,
                .limited(rtp.max_packet_bytes),
            ) catch |read_error| {
                if (read_error == error.OutOfMemory) return error.OutOfMemory;
                if (read_error == error.StreamTooLong) {
                    return reportError(
                        ctx,
                        json,
                        "invalid_rtp",
                        "input exceeds RTP packet size limit",
                        1,
                    );
                }
                return reportError(ctx, json, "io_error", "cannot read input file", 1);
            };
            defer ctx.allocator.free(data);
            var packet = rtp.decode(ctx.allocator, data, .{}) catch |decode_error| {
                return reportRtpError(ctx, json, "invalid_rtp", decode_error);
            };
            defer packet.deinit();

            var parsed_extension: ?rtp.DecodedExtension = null;
            defer if (parsed_extension) |*value| value.deinit();
            if (packet.extension) |extension| {
                parsed_extension = rtp.parseExtension(
                    ctx.allocator,
                    extension,
                    .{},
                ) catch |extension_error| {
                    return reportRtpError(
                        ctx,
                        json,
                        "invalid_rtp",
                        extension_error,
                    );
                };
            }

            if (json) {
                const text = try packetJson(
                    ctx,
                    "parse",
                    input,
                    data.len,
                    &packet,
                    if (parsed_extension) |*value| value else null,
                );
                try writeTextLine(ctx.stdout, text);
            } else {
                const text = rtp.formatDecodedPacket(ctx.allocator, &packet) catch |format_error| {
                    return reportRtpError(ctx, json, "invalid_rtp", format_error);
                };
                try writeText(ctx.stdout, text);
            }
            return 0;
        },
    }
}

fn commandBuild(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    const schema = schemaFrom(&build_specs);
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
        else => return reportParseFailure(ctx, wantsJson(arguments), &failure),
    };
    switch (outcome) {
        .help => {
            const text = try renderHelp(ctx.allocator, build_usage, &schema);
            try writeText(ctx.stdout, text);
            return 0;
        },
        .parsed => |*values| {
            const json = values.getBool('j') orelse false;
            const output = values.getString('o').?;
            const payload_type_u32 = values.getU32('p').?;
            if (payload_type_u32 > 127) {
                return reportError(
                    ctx,
                    json,
                    "invalid_arguments",
                    "payload type must fit in seven bits",
                    2,
                );
            }
            const sequence = parseU16Text(values.getString('q').?) orelse {
                return reportError(
                    ctx,
                    json,
                    "invalid_arguments",
                    "sequence must be a 16-bit decimal or 0x hex value",
                    2,
                );
            };
            const timestamp = parseU32Text(values.getString('t').?) orelse {
                return reportError(
                    ctx,
                    json,
                    "invalid_arguments",
                    "timestamp must be a 32-bit decimal or 0x hex value",
                    2,
                );
            };
            const ssrc = parseHexU32(values.getString('S').?) orelse {
                return reportError(
                    ctx,
                    json,
                    "invalid_arguments",
                    "ssrc must be a 32-bit hex value",
                    2,
                );
            };

            var csrc: std.ArrayList(u32) = .empty;
            defer csrc.deinit(ctx.allocator);
            if (values.isset('c')) {
                appendCsrcList(
                    ctx.allocator,
                    values.getString('c').?,
                    &csrc,
                ) catch |list_error| {
                    if (list_error == error.OutOfMemory) return error.OutOfMemory;
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "csrc must be comma-separated 32-bit values",
                        2,
                    );
                };
            }

            const payload = decodeHex(
                ctx.allocator,
                values.getString('y').?,
            ) catch |payload_error| {
                if (payload_error == error.OutOfMemory) return error.OutOfMemory;
                return reportError(
                    ctx,
                    json,
                    "invalid_arguments",
                    "payload hex must contain whole bytes",
                    2,
                );
            };
            defer ctx.allocator.free(payload);

            const padding_len = values.getU32('d').?;
            if (padding_len > rtp.max_padding_len) {
                return reportError(
                    ctx,
                    json,
                    "invalid_arguments",
                    "padding length must fit in one byte",
                    2,
                );
            }
            var padding_buffer: [rtp.max_padding_len]u8 = undefined;
            var padding: []const u8 = &.{};
            if (padding_len > 0) {
                const count: usize = @intCast(padding_len);
                @memset(padding_buffer[0..count], 0);
                padding_buffer[count - 1] = @intCast(count);
                padding = padding_buffer[0..count];
            }

            var extension: ?rtp.HeaderExtension = null;
            var generated_extension: ?rtp.EncodedExtension = null;
            defer if (generated_extension) |*value| value.deinit(ctx.allocator);
            var opaque_extension_data: ?[]u8 = null;
            defer if (opaque_extension_data) |value| ctx.allocator.free(value);

            if (values.isset('x')) {
                if (values.isset('P') or values.isset('E')) {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "--extension-format cannot be combined with profile/data",
                        2,
                    );
                }
                const format = parseExtensionFormat(values.getString('x').?) orelse {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "extension format must be one-byte or two-byte",
                        2,
                    );
                };
                const app_bits_u32 = values.getU32('a') orelse 0;
                if (app_bits_u32 > 15) {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "extension appbits must fit in four bits",
                        2,
                    );
                }
                if (format == .one_byte and values.isset('a')) {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "one-byte extensions do not use appbits",
                        2,
                    );
                }

                var elements: std.ArrayList(rtp.ExtensionElement) = .empty;
                defer {
                    for (elements.items) |element| {
                        ctx.allocator.free(element.data);
                    }
                    elements.deinit(ctx.allocator);
                }
                for (values.moreTokens()) |token| {
                    const element = parseExtensionToken(
                        ctx.allocator,
                        token,
                    ) catch |token_error| {
                        if (token_error == error.OutOfMemory) {
                            return error.OutOfMemory;
                        }
                        return reportError(
                            ctx,
                            json,
                            "invalid_arguments",
                            "extension element must be ID=HEX",
                            2,
                        );
                    };
                    elements.append(ctx.allocator, element) catch {
                        ctx.allocator.free(element.data);
                        return error.OutOfMemory;
                    };
                }

                const encoded = rtp.encodeExtensionElements(
                    ctx.allocator,
                    format,
                    @intCast(app_bits_u32),
                    elements.items,
                ) catch |encode_error| {
                    if (encode_error == error.OutOfMemory) return error.OutOfMemory;
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "invalid RFC 8285 extension elements",
                        2,
                    );
                };
                generated_extension = encoded;
                extension = .{
                    .profile = encoded.profile,
                    .data = encoded.data,
                };
            } else {
                if (values.moreTokens().len > 0) {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "extension elements require --extension-format",
                        2,
                    );
                }
                if (values.isset('a')) {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "--extension-appbits requires --extension-format",
                        2,
                    );
                }
                if (values.isset('E') and !values.isset('P')) {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "--extension-data requires --extension-profile",
                        2,
                    );
                }
                if (values.isset('P')) {
                    const profile = parseHexU16(values.getString('P').?) orelse {
                        return reportError(
                            ctx,
                            json,
                            "invalid_arguments",
                            "extension profile must be a 16-bit hex value",
                            2,
                        );
                    };
                    const data_text = if (values.isset('E'))
                        values.getString('E').?
                    else
                        "";
                    opaque_extension_data = decodeHex(
                        ctx.allocator,
                        data_text,
                    ) catch |extension_error| {
                        if (extension_error == error.OutOfMemory) {
                            return error.OutOfMemory;
                        }
                        return reportError(
                            ctx,
                            json,
                            "invalid_arguments",
                            "extension data hex must contain whole bytes",
                            2,
                        );
                    };
                    extension = .{
                        .profile = profile,
                        .data = opaque_extension_data.?,
                    };
                }
            }

            const bytes = rtp.encode(ctx.allocator, .{
                .marker = values.getBool('m') orelse false,
                .payload_type = @intCast(payload_type_u32),
                .sequence_number = sequence,
                .timestamp = timestamp,
                .ssrc = ssrc,
                .csrc = csrc.items,
                .extension = extension,
                .payload = payload,
                .padding = padding,
            }) catch |encode_error| {
                return reportRtpError(ctx, json, "invalid_rtp", encode_error);
            };
            defer ctx.allocator.free(bytes);

            var packet = rtp.decode(ctx.allocator, bytes, .{}) catch |decode_error| {
                return reportRtpError(ctx, json, "invalid_rtp", decode_error);
            };
            defer packet.deinit();
            var parsed_extension: ?rtp.DecodedExtension = null;
            defer if (parsed_extension) |*value| value.deinit();
            if (packet.extension) |packet_extension| {
                parsed_extension = rtp.parseExtension(
                    ctx.allocator,
                    packet_extension,
                    .{},
                ) catch |extension_error| {
                    return reportRtpError(
                        ctx,
                        json,
                        "invalid_rtp",
                        extension_error,
                    );
                };
            }

            std.Io.Dir.cwd().writeFile(ctx.io, .{
                .sub_path = output,
                .data = bytes,
            }) catch |write_error| {
                if (write_error == error.OutOfMemory) return error.OutOfMemory;
                return reportError(ctx, json, "io_error", "cannot write output file", 1);
            };

            if (json) {
                const text = try packetJson(
                    ctx,
                    "build",
                    output,
                    bytes.len,
                    &packet,
                    if (parsed_extension) |*value| value else null,
                );
                try writeTextLine(ctx.stdout, text);
            } else {
                const text = rtp.formatDecodedPacket(ctx.allocator, &packet) catch |format_error| {
                    return reportRtpError(ctx, json, "invalid_rtp", format_error);
                };
                try writeText(ctx.stdout, text);
                try ctx.stdout.print("wrote {d} bytes to {s}\n", .{ bytes.len, output });
            }
            return 0;
        },
    }
}

fn parseExtensionFormat(text: []const u8) ?rtp.ExtensionFormat {
    if (std.mem.eql(u8, text, "one-byte") or
        std.mem.eql(u8, text, "one_byte"))
    {
        return .one_byte;
    }
    if (std.mem.eql(u8, text, "two-byte") or
        std.mem.eql(u8, text, "two_byte"))
    {
        return .two_byte;
    }
    return null;
}

fn parseExtensionToken(
    allocator: std.mem.Allocator,
    token: []const u8,
) error{ InvalidParameter, OutOfMemory }!rtp.ExtensionElement {
    const separator = std.mem.indexOfScalar(u8, token, '=') orelse
        return error.InvalidParameter;
    if (separator == 0) return error.InvalidParameter;
    const id = parseU16Text(token[0..separator]) orelse
        return error.InvalidParameter;
    if (id > 255) return error.InvalidParameter;
    const data = try decodeHex(allocator, token[separator + 1 ..]);
    return .{ .id = @intCast(id), .data = data };
}

fn appendCsrcList(
    allocator: std.mem.Allocator,
    text: []const u8,
    output: *std.ArrayList(u32),
) error{ InvalidParameter, OutOfMemory }!void {
    if (text.len == 0) return error.InvalidParameter;
    var tokens = std.mem.splitScalar(u8, text, ',');
    while (tokens.next()) |token| {
        if (token.len == 0) return error.InvalidParameter;
        const value = parseU32Text(token) orelse return error.InvalidParameter;
        output.append(allocator, value) catch return error.OutOfMemory;
    }
}

fn decodeHex(
    allocator: std.mem.Allocator,
    text: []const u8,
) error{ InvalidParameter, OutOfMemory }![]u8 {
    if (text.len % 2 != 0) return error.InvalidParameter;
    const out = allocator.alloc(u8, text.len / 2) catch
        return error.OutOfMemory;
    errdefer allocator.free(out);
    for (out, 0..) |*byte, index| {
        const high = hexNibble(text[index * 2]) orelse
            return error.InvalidParameter;
        const low = hexNibble(text[index * 2 + 1]) orelse
            return error.InvalidParameter;
        byte.* = (high << 4) | low;
    }
    return out;
}

fn hexNibble(byte: u8) ?u8 {
    return switch (byte) {
        '0'...'9' => byte - '0',
        'a'...'f' => byte - 'a' + 10,
        'A'...'F' => byte - 'A' + 10,
        else => null,
    };
}

fn stripHexPrefix(text: []const u8) []const u8 {
    if (std.mem.startsWith(u8, text, "0x") or
        std.mem.startsWith(u8, text, "0X"))
    {
        return text[2..];
    }
    return text;
}

fn parseU16Text(text: []const u8) ?u16 {
    if (text.len == 0) return null;
    if (std.mem.startsWith(u8, text, "0x") or
        std.mem.startsWith(u8, text, "0X"))
    {
        return std.fmt.parseInt(u16, text[2..], 16) catch null;
    }
    return std.fmt.parseInt(u16, text, 10) catch null;
}

fn parseU32Text(text: []const u8) ?u32 {
    if (text.len == 0) return null;
    if (std.mem.startsWith(u8, text, "0x") or
        std.mem.startsWith(u8, text, "0X"))
    {
        return std.fmt.parseInt(u32, text[2..], 16) catch null;
    }
    return std.fmt.parseInt(u32, text, 10) catch null;
}

fn parseHexU16(text: []const u8) ?u16 {
    const value = stripHexPrefix(text);
    if (value.len == 0) return null;
    return std.fmt.parseInt(u16, value, 16) catch null;
}

fn parseHexU32(text: []const u8) ?u32 {
    const value = stripHexPrefix(text);
    if (value.len == 0) return null;
    return std.fmt.parseInt(u32, value, 16) catch null;
}

fn packetJson(
    ctx: *RunCtx,
    action: []const u8,
    path: []const u8,
    wire_length: usize,
    packet: *const rtp.DecodedPacket,
    extension: ?*const rtp.DecodedExtension,
) error{ OutOfMemory, WriteFailed }![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.rtp_contract);
    try json.objectField("data");
    try json.beginObject();
    try json.objectField("action");
    try json.write(action);
    try json.objectField(if (std.mem.eql(u8, action, "build")) "output" else "input");
    try json.write(path);
    try json.objectField("bytes");
    try json.write(wire_length);
    try writePacketFields(&json, ctx.allocator, packet, extension);
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn writePacketFields(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    packet: *const rtp.DecodedPacket,
    extension: ?*const rtp.DecodedExtension,
) error{ OutOfMemory, WriteFailed }!void {
    try json.objectField("version");
    try json.write(2);
    try json.objectField("padding");
    try json.write(packet.padding.len > 0);
    try json.objectField("padding_length");
    try json.write(packet.padding.len);
    try json.objectField("padding_hex");
    try writeHexHex(json, allocator, packet.padding);
    try json.objectField("marker");
    try json.write(packet.marker);
    try json.objectField("payload_type");
    try json.write(packet.payload_type);
    try json.objectField("sequence_number");
    try json.write(packet.sequence_number);
    try json.objectField("timestamp");
    try json.write(packet.timestamp);
    try json.objectField("ssrc");
    try json.write(packet.ssrc);
    try json.objectField("csrc");
    try json.beginArray();
    for (packet.csrc) |value| try json.write(value);
    try json.endArray();
    try json.objectField("extension");
    if (extension) |parsed| {
        try writeExtensionJson(json, allocator, parsed);
    } else {
        try json.write(null);
    }
    try json.objectField("payload_length");
    try json.write(packet.payload.len);
    try json.objectField("payload_hex");
    try writeHexHex(json, allocator, packet.payload);
}

fn writeExtensionJson(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    extension: *const rtp.DecodedExtension,
) error{ OutOfMemory, WriteFailed }!void {
    try json.beginObject();
    try json.objectField("profile");
    try json.write(extension.profile);
    try json.objectField("profile_hex");
    var profile_buffer: [6]u8 = undefined;
    const profile_text = std.fmt.bufPrint(
        &profile_buffer,
        "0x{x:0>4}",
        .{extension.profile},
    ) catch return error.OutOfMemory;
    try json.write(profile_text);
    try json.objectField("kind");
    try json.write(rtp.extensionKindName(extension.kind));
    try json.objectField("app_bits");
    if (extension.app_bits) |app_bits| {
        try json.write(app_bits);
    } else {
        try json.write(null);
    }
    try json.objectField("raw_hex");
    try writeHexHex(json, allocator, extension.raw_data);
    try json.objectField("elements");
    try json.beginArray();
    for (extension.elements) |element| {
        try json.beginObject();
        try json.objectField("id");
        try json.write(element.id);
        try json.objectField("length");
        try json.write(element.data.len);
        try json.objectField("data_hex");
        try writeHexHex(json, allocator, element.data);
        try json.endObject();
    }
    try json.endArray();
    try json.objectField("stop_reason");
    if (extension.stop_reason) |reason| {
        try json.write(rtp.stopReasonName(reason));
    } else {
        try json.write(null);
    }
    try json.objectField("stop_offset");
    if (extension.stop_offset) |offset| {
        try json.write(offset);
    } else {
        try json.write(null);
    }
    try json.endObject();
}

fn writeHexHex(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    bytes: []const u8,
) error{ OutOfMemory, WriteFailed }!void {
    const text = try hexData(allocator, bytes);
    try json.write(text);
}

fn hexData(
    allocator: std.mem.Allocator,
    bytes: []const u8,
) error{OutOfMemory}![]u8 {
    const digits = "0123456789abcdef";
    const out = try allocator.alloc(u8, bytes.len * 2);
    for (bytes, 0..) |byte, index| {
        out[index * 2] = digits[byte >> 4];
        out[index * 2 + 1] = digits[byte & 0x0f];
    }
    return out;
}

fn renderHelp(
    allocator: std.mem.Allocator,
    usage_text: []const u8,
    schema: *const nz_arg.ArgSchema,
) error{ OutOfMemory, WriteFailed }![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    try out.writer.print("{s}\nOptions:\n", .{usage_text});
    for (schema.specs) |spec| {
        if (spec.class == .more) {
            try out.writer.print("  --  {s}\n", .{spec.help});
            continue;
        }
        try out.writer.print("  -{c}, --{s}", .{ spec.key, spec.long_name });
        if (spec.value_kind != .boolean) try out.writer.writeAll(" <value>");
        try out.writer.print("  {s}", .{spec.help});
        if (spec.default) |default| {
            try out.writer.print(" (default: {s})", .{default});
        } else if (spec.default_u32) |default| {
            try out.writer.print(" (default: {d})", .{default});
        }
        try out.writer.writeByte('\n');
    }
    return out.toOwnedSlice();
}

fn wantsJson(arguments: []const []const u8) bool {
    for (arguments) |argument| {
        if (std.mem.eql(u8, argument, "--json") or
            std.mem.eql(u8, argument, "-j"))
        {
            return true;
        }
    }
    return false;
}

fn reportParseFailure(
    ctx: *RunCtx,
    json: bool,
    failure: *const Fail,
) error{ OutOfMemory, WriteFailed }!i32 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    failure.write(&out.writer) catch return error.OutOfMemory;
    return reportError(ctx, json, "invalid_arguments", out.written(), 2);
}

fn reportRtpError(
    ctx: *RunCtx,
    json: bool,
    code: []const u8,
    e: anyerror,
) error{ OutOfMemory, WriteFailed }!i32 {
    if (e == error.OutOfMemory) {
        return reportError(ctx, json, "out_of_memory", "out of memory", 1);
    }
    if (e == error.System) {
        return reportError(ctx, json, "io_error", "file I/O failed", 1);
    }
    return reportError(
        ctx,
        json,
        code,
        "invalid RTP wire data or resource limit exceeded",
        1,
    );
}

fn reportError(
    ctx: *RunCtx,
    json: bool,
    code: []const u8,
    message: []const u8,
    exit_code: i32,
) error{ OutOfMemory, WriteFailed }!i32 {
    if (json) {
        const rendered = try machine_protocol.renderStandaloneError(
            ctx.allocator,
            null,
            "nz proto rtp",
            code,
            message,
            .json,
        );
        try ctx.stderr.writeAll(rendered);
        try ctx.stderr.writeByte('\n');
    } else {
        try ctx.stderr.print("nz proto rtp: {s}: {s}\n", .{ code, message });
    }
    return exit_code;
}

fn writeText(writer: *std.Io.Writer, text: []const u8) error{WriteFailed}!void {
    try writer.writeAll(text);
}

fn writeTextLine(writer: *std.Io.Writer, text: []const u8) error{WriteFailed}!void {
    try writeText(writer, text);
    if (!std.mem.endsWith(u8, text, "\n")) try writer.writeByte('\n');
}
