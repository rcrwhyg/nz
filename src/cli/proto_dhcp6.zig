//! `nz proto dhcp6`：RFC 9915 DHCPv6 线格式解析、构造与角色化语义校验。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const contract = @import("contract.zig");
const machine_protocol = @import("protocol.zig");
const runtime = @import("runtime.zig");

const Fail = runtime.Fail;
const RunCtx = runtime.RunCtx;
const dhcp6 = nz_net.pkt.dhcp6;
const validation = nz_net.pkt.dhcp6_validation;
const Ipv6Address = nz_net.net.ip.Ipv6Address;

const usage =
    "Usage: nz proto dhcp6 <command> [options]\n" ++
    "Commands: parse, build, validate, help\n";
const parse_usage =
    "Usage: nz proto dhcp6 parse --input FILE [--json]\n";
const build_usage =
    "Usage: nz proto dhcp6 build --output FILE --type TYPE [options] [-- CODE=HEX ...]\n";
const validate_usage =
    "Usage: nz proto dhcp6 validate --input FILE --role client|server|relay [options]\n";

const parse_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('i', "input", "input raw DHCPv6 message file"),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.dhcp6.v1 JSON"),
};

const build_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('o', "output", "output raw DHCPv6 message file"),
    nz_arg.ArgSpec.requiredString('t', "type", "message type name or number"),
    nz_arg.ArgSpec.optionalString('x', "transaction-id", "24-bit transaction id in hex", "000000"),
    nz_arg.ArgSpec.optionalU32('H', "hop-count", "relay hop count", 0),
    nz_arg.ArgSpec.optionalString('l', "link-address", "relay link-address IPv6", null),
    nz_arg.ArgSpec.optionalString('p', "peer-address", "relay peer-address IPv6", null),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.dhcp6.v1 JSON"),
    nz_arg.ArgSpec.more("options", "DHCPv6 options as CODE=HEX, optionally after --"),
};

const validate_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('i', "input", "input raw DHCPv6 message file"),
    nz_arg.ArgSpec.requiredString('r', "role", "receiver role: client|server|relay"),
    nz_arg.ArgSpec.optionalString('C', "client-duid", "expected client DUID in hex", null),
    nz_arg.ArgSpec.optionalString('S', "server-duid", "expected server DUID in hex", null),
    nz_arg.ArgSpec.optionalString('x', "transaction-id", "expected 24-bit transaction id in hex", null),
    nz_arg.ArgSpec.optionalString('c', "client-id-expected", "Reply Client-ID expectation: true|false", null),
    nz_arg.ArgSpec.optionalString('u', "received-unicast", "Reconfigure transport context: true|false", null),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.dhcp6.v1 JSON"),
};

fn schemaFrom(specs: []const nz_arg.ArgSpec) nz_arg.ArgSchema {
    return nz_arg.ArgSchema.tryFromSpecs(specs, null) catch unreachable;
}

/// 执行 `nz proto dhcp6` 子命令。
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
    if (std.mem.eql(u8, subcommand, "validate")) return commandValidate(ctx, rest);
    try ctx.stderr.print("nz proto dhcp6: unknown command: {s}\n", .{subcommand});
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
                .limited(dhcp6.max_message_wire_len),
            ) catch |read_error| {
                if (read_error == error.OutOfMemory) return error.OutOfMemory;
                if (read_error == error.StreamTooLong) {
                    return reportError(
                        ctx,
                        json,
                        "invalid_dhcp6",
                        "input exceeds DHCPv6 maximum message size",
                        1,
                    );
                }
                return reportError(ctx, json, "io_error", "cannot read input file", 1);
            };
            defer ctx.allocator.free(data);
            var packet = dhcp6.decode(ctx.allocator, data, .{}) catch |decode_error| {
                return reportDhcp6Error(ctx, json, "invalid_dhcp6", decode_error);
            };
            defer packet.deinit();

            if (json) {
                const text = try parseJson(ctx, input, &packet);
                try writeTextLine(ctx.stdout, text);
            } else {
                const text = dhcp6.formatDecodedPacket(ctx.allocator, &packet) catch |format_error| {
                    return reportDhcp6Error(ctx, json, "invalid_dhcp6", format_error);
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
            const message_type = dhcp6.MessageType.parse(
                values.getString('t').?,
            ) orelse {
                return reportError(
                    ctx,
                    json,
                    "invalid_arguments",
                    "invalid DHCPv6 message type",
                    2,
                );
            };
            if (message_type.asU8() == 0) {
                return reportError(
                    ctx,
                    json,
                    "invalid_arguments",
                    "DHCPv6 message type 0 is reserved",
                    2,
                );
            }
            const is_relay = message_type.isRelay();
            const transaction_id = if (is_relay) 0 else parseTransactionId(
                values.getString('x').?,
            ) orelse {
                return reportError(
                    ctx,
                    json,
                    "invalid_arguments",
                    "transaction id must be a 24-bit hex value",
                    2,
                );
            };
            if (is_relay and values.isset('x')) {
                return reportError(
                    ctx,
                    json,
                    "invalid_arguments",
                    "transaction id requires a client/server message type",
                    2,
                );
            }
            const hop_count_u32 = values.getU32('H') orelse 0;
            if (hop_count_u32 > 255) {
                return reportError(
                    ctx,
                    json,
                    "invalid_arguments",
                    "hop count must fit in one byte",
                    2,
                );
            }
            var link_address: ?Ipv6Address = null;
            if (values.isset('l')) {
                link_address = Ipv6Address.parse(values.getString('l').?) catch {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "invalid relay link-address",
                        2,
                    );
                };
            }
            var peer_address: ?Ipv6Address = null;
            if (values.isset('p')) {
                peer_address = Ipv6Address.parse(values.getString('p').?) catch {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "invalid relay peer-address",
                        2,
                    );
                };
            }

            var options: std.ArrayList(dhcp6.Option) = .empty;
            defer {
                for (options.items) |option| ctx.allocator.free(option.data);
                options.deinit(ctx.allocator);
            }
            for (values.moreTokens()) |token| {
                const option = parseOptionToken(ctx.allocator, token) catch |parse_error| {
                    if (parse_error == error.OutOfMemory) return error.OutOfMemory;
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "option must be CODE=HEX",
                        2,
                    );
                };
                options.append(ctx.allocator, option) catch {
                    ctx.allocator.free(option.data);
                    return error.OutOfMemory;
                };
            }

            const input: dhcp6.MessageInput = if (is_relay) blk: {
                if (link_address == null or peer_address == null) {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "relay message requires --link-address and --peer-address",
                        2,
                    );
                }
                break :blk .{ .relay = .{
                    .message_type = message_type,
                    .hop_count = @intCast(hop_count_u32),
                    .link_address = link_address.?,
                    .peer_address = peer_address.?,
                    .options = options.items,
                } };
            } else blk: {
                if (link_address != null or peer_address != null or values.isset('H')) {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "relay addresses/hop-count require a relay message type",
                        2,
                    );
                }
                break :blk .{ .client_server = .{
                    .message_type = message_type,
                    .transaction_id = transaction_id,
                    .options = options.items,
                } };
            };
            const bytes = dhcp6.encode(ctx.allocator, input) catch |encode_error| {
                return reportDhcp6Error(ctx, json, "invalid_dhcp6", encode_error);
            };
            defer ctx.allocator.free(bytes);
            var packet = dhcp6.decode(ctx.allocator, bytes, .{}) catch |decode_error| {
                return reportDhcp6Error(ctx, json, "invalid_dhcp6", decode_error);
            };
            defer packet.deinit();

            std.Io.Dir.cwd().writeFile(ctx.io, .{
                .sub_path = output,
                .data = bytes,
            }) catch |write_error| {
                if (write_error == error.OutOfMemory) return error.OutOfMemory;
                return reportError(ctx, json, "io_error", "cannot write output file", 1);
            };

            if (json) {
                const text = try buildJson(ctx, output, bytes.len, &packet);
                try writeTextLine(ctx.stdout, text);
            } else {
                const text = dhcp6.formatDecodedPacket(ctx.allocator, &packet) catch |format_error| {
                    return reportDhcp6Error(ctx, json, "invalid_dhcp6", format_error);
                };
                try writeText(ctx.stdout, text);
                try ctx.stdout.print("wrote {d} bytes to {s}\n", .{ bytes.len, output });
            }
            return 0;
        },
    }
}

fn commandValidate(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    const schema = schemaFrom(&validate_specs);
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
            const text = try renderHelp(ctx.allocator, validate_usage, &schema);
            try writeText(ctx.stdout, text);
            return 0;
        },
        .parsed => |*values| {
            const json = values.getBool('j') orelse false;
            const input = values.getString('i').?;
            const role = validation.Role.parse(values.getString('r').?) orelse {
                return reportError(
                    ctx,
                    json,
                    "invalid_arguments",
                    "role must be client, server, or relay",
                    2,
                );
            };

            var expected_client_duid: ?[]u8 = null;
            defer if (expected_client_duid) |bytes| ctx.allocator.free(bytes);
            if (values.isset('C')) {
                expected_client_duid = decodeHex(
                    ctx.allocator,
                    values.getString('C').?,
                ) catch |duid_error| {
                    if (duid_error == error.OutOfMemory) return error.OutOfMemory;
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "client DUID must be whole-byte hex",
                        2,
                    );
                };
                _ = dhcp6.decodeDuid(expected_client_duid.?) catch {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "client DUID is not a valid DHCPv6 DUID",
                        2,
                    );
                };
            }

            var expected_server_duid: ?[]u8 = null;
            defer if (expected_server_duid) |bytes| ctx.allocator.free(bytes);
            if (values.isset('S')) {
                expected_server_duid = decodeHex(
                    ctx.allocator,
                    values.getString('S').?,
                ) catch |duid_error| {
                    if (duid_error == error.OutOfMemory) return error.OutOfMemory;
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "server DUID must be whole-byte hex",
                        2,
                    );
                };
                _ = dhcp6.decodeDuid(expected_server_duid.?) catch {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "server DUID is not a valid DHCPv6 DUID",
                        2,
                    );
                };
            }

            var expected_transaction_id: ?u32 = null;
            if (values.isset('x')) {
                expected_transaction_id = parseTransactionId(
                    values.getString('x').?,
                ) orelse {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "transaction id must be a 24-bit hex value",
                        2,
                    );
                };
            }

            var client_id_expected: ?bool = null;
            if (values.isset('c')) {
                client_id_expected = parseOptionalBoolText(
                    values.getString('c').?,
                ) orelse {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "client-id-expected must be true or false",
                        2,
                    );
                };
            }

            var received_unicast: ?bool = null;
            if (values.isset('u')) {
                received_unicast = parseOptionalBoolText(
                    values.getString('u').?,
                ) orelse {
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "received-unicast must be true or false",
                        2,
                    );
                };
            }

            const data = std.Io.Dir.cwd().readFileAlloc(
                ctx.io,
                input,
                ctx.allocator,
                .limited(dhcp6.max_message_wire_len),
            ) catch |read_error| {
                if (read_error == error.OutOfMemory) return error.OutOfMemory;
                if (read_error == error.StreamTooLong) {
                    return reportError(
                        ctx,
                        json,
                        "invalid_dhcp6",
                        "input exceeds DHCPv6 maximum message size",
                        1,
                    );
                }
                return reportError(ctx, json, "io_error", "cannot read input file", 1);
            };
            defer ctx.allocator.free(data);
            var packet = dhcp6.decode(ctx.allocator, data, .{}) catch |decode_error| {
                return reportDhcp6Error(ctx, json, "invalid_dhcp6", decode_error);
            };
            defer packet.deinit();

            var result = validation.validate(
                ctx.allocator,
                &packet,
                role,
                .{
                    .expected_client_duid = expected_client_duid,
                    .expected_server_duid = expected_server_duid,
                    .expected_transaction_id = expected_transaction_id,
                    .client_id_expected = client_id_expected,
                    .received_unicast = received_unicast,
                },
            ) catch |validate_error| {
                return reportDhcp6Error(
                    ctx,
                    json,
                    "invalid_dhcp6",
                    validate_error,
                );
            };
            defer result.deinit();

            if (json) {
                const text = try validationJson(
                    ctx,
                    input,
                    &packet,
                    &result,
                );
                try writeTextLine(ctx.stdout, text);
            } else {
                const text = validation.formatResult(
                    ctx.allocator,
                    &result,
                ) catch |format_error| {
                    return reportDhcp6Error(
                        ctx,
                        json,
                        "invalid_dhcp6",
                        format_error,
                    );
                };
                try writeText(ctx.stdout, text);
            }
            return if (result.valid()) 0 else 1;
        },
    }
}

fn parseOptionToken(
    allocator: std.mem.Allocator,
    token: []const u8,
) error{ InvalidParameter, OutOfMemory }!dhcp6.Option {
    const separator = std.mem.indexOfScalar(u8, token, '=') orelse
        return error.InvalidParameter;
    if (separator == 0) return error.InvalidParameter;
    const code_text = token[0..separator];
    const data_text = token[separator + 1 ..];
    const code = parseU16Text(code_text) orelse return error.InvalidParameter;
    const data = try decodeHex(allocator, data_text);
    return .{ .code = code, .data = data };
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

fn parseU16Text(text: []const u8) ?u16 {
    if (text.len == 0) return null;
    if (std.mem.startsWith(u8, text, "0x") or
        std.mem.startsWith(u8, text, "0X"))
    {
        return std.fmt.parseInt(u16, text[2..], 16) catch null;
    }
    return std.fmt.parseInt(u16, text, 10) catch null;
}

fn parseTransactionId(text: []const u8) ?u32 {
    const value_text = if (std.mem.startsWith(u8, text, "0x") or
        std.mem.startsWith(u8, text, "0X"))
        text[2..]
    else
        text;
    if (value_text.len == 0) return null;
    const value = std.fmt.parseInt(u32, value_text, 16) catch return null;
    if (value > 0x00ff_ffff) return null;
    return value;
}

fn parseOptionalBoolText(text: []const u8) ?bool {
    if (std.mem.eql(u8, text, "1") or
        std.mem.eql(u8, text, "true") or
        std.mem.eql(u8, text, "yes") or
        std.mem.eql(u8, text, "on"))
    {
        return true;
    }
    if (std.mem.eql(u8, text, "0") or
        std.mem.eql(u8, text, "false") or
        std.mem.eql(u8, text, "no") or
        std.mem.eql(u8, text, "off"))
    {
        return false;
    }
    return null;
}

fn parseJson(
    ctx: *RunCtx,
    input: []const u8,
    packet: *const dhcp6.DecodedPacket,
) error{ OutOfMemory, WriteFailed }![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.dhcp6_contract);
    try json.objectField("data");
    try json.beginObject();
    try json.objectField("action");
    try json.write("parse");
    try json.objectField("input");
    try json.write(input);
    try writeMessageFields(&json, ctx.allocator, packet, 0);
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn buildJson(
    ctx: *RunCtx,
    output: []const u8,
    byte_count: usize,
    packet: *const dhcp6.DecodedPacket,
) error{ OutOfMemory, WriteFailed }![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.dhcp6_contract);
    try json.objectField("data");
    try json.beginObject();
    try json.objectField("action");
    try json.write("build");
    try json.objectField("output");
    try json.write(output);
    try json.objectField("bytes");
    try json.write(byte_count);
    try writeMessageFields(&json, ctx.allocator, packet, 0);
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn validationJson(
    ctx: *RunCtx,
    input: []const u8,
    packet: *const dhcp6.DecodedPacket,
    result: *const validation.ValidationResult,
) error{ OutOfMemory, WriteFailed }![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.dhcp6_contract);
    try json.objectField("data");
    try json.beginObject();
    try json.objectField("action");
    try json.write("validate");
    try json.objectField("input");
    try json.write(input);
    try json.objectField("role");
    try json.write(result.role.text());
    try json.objectField("valid");
    try json.write(result.valid());
    try json.objectField("error_count");
    try json.write(result.error_count);
    try json.objectField("warning_count");
    try json.write(result.warning_count);
    try json.objectField("truncated");
    try json.write(result.truncated);
    try json.objectField("message_type");
    try json.beginObject();
    try json.objectField("code");
    try json.write(packet.message_type.asU8());
    try json.objectField("name");
    if (packet.message_type.knownName()) |name| {
        try json.write(name);
    } else {
        try json.write("other");
    }
    try json.endObject();
    try json.objectField("issues");
    try json.beginArray();
    for (result.issues) |issue| {
        try writeIssueJson(&json, issue);
    }
    try json.endArray();
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn writeIssueJson(
    json: *std.json.Stringify,
    issue: validation.Issue,
) error{ OutOfMemory, WriteFailed }!void {
    try json.beginObject();
    try json.objectField("severity");
    try json.write(issue.severity.text());
    try json.objectField("code");
    try json.write(validation.issueCode(issue.detail));
    try json.objectField("depth");
    try json.write(issue.depth);
    try json.objectField("message");
    try json.write(validation.issueMessage(issue.detail));
    switch (issue.detail) {
        .message_not_allowed => |value| {
            try json.objectField("message_type");
            try json.write(value.message_type);
        },
        .unknown_message_type => |value| {
            try json.objectField("message_type");
            try json.write(value.message_type);
        },
        .missing_option => |value| {
            try json.objectField("option_code");
            try json.write(value.option_code);
        },
        .forbidden_option => |value| {
            try json.objectField("option_code");
            try json.write(value.option_code);
            try json.objectField("option_index");
            try json.write(value.option_index);
        },
        .duplicate_singleton => |value| {
            try json.objectField("option_code");
            try json.write(value.option_code);
            try json.objectField("first_index");
            try json.write(value.first_index);
            try json.objectField("duplicate_index");
            try json.write(value.duplicate_index);
        },
        .invalid_option_scope => |value| {
            try json.objectField("option_code");
            try json.write(value.option_code);
            try json.objectField("option_index");
            try json.write(value.option_index);
            try json.objectField("parent_code");
            if (value.parent_code) |code| {
                try json.write(code);
            } else {
                try json.write(null);
            }
        },
        .duplicate_iaid => |value| {
            try json.objectField("option_code");
            try json.write(value.option_code);
            try json.objectField("iaid");
            try json.write(value.iaid);
            try json.objectField("first_index");
            try json.write(value.first_index);
            try json.objectField("duplicate_index");
            try json.write(value.duplicate_index);
        },
        .duplicate_enterprise => |value| {
            try json.objectField("option_code");
            try json.write(value.option_code);
            try json.objectField("enterprise_number");
            try json.write(value.enterprise_number);
            try json.objectField("first_index");
            try json.write(value.first_index);
            try json.objectField("duplicate_index");
            try json.write(value.duplicate_index);
        },
        .oro_forbidden_code => |value| {
            try json.objectField("requested_code");
            try json.write(value.requested_code);
            try json.objectField("option_index");
            try json.write(value.option_index);
        },
        .invalid_ia_timers => |value| {
            try json.objectField("option_code");
            try json.write(value.option_code);
            try json.objectField("iaid");
            try json.write(value.iaid);
            try json.objectField("t1");
            try json.write(value.t1);
            try json.objectField("t2");
            try json.write(value.t2);
            try json.objectField("option_index");
            try json.write(value.option_index);
        },
        .invalid_lifetime_order => |value| {
            try json.objectField("option_code");
            try json.write(value.option_code);
            try json.objectField("preferred");
            try json.write(value.preferred);
            try json.objectField("valid");
            try json.write(value.valid);
            try json.objectField("option_index");
            try json.write(value.option_index);
        },
        .obsolete_option => |value| {
            try json.objectField("option_code");
            try json.write(value.option_code);
            try json.objectField("option_index");
            try json.write(value.option_index);
        },
        .obsolete_status_code => |value| {
            try json.objectField("status_code");
            try json.write(value.status_code);
            try json.objectField("option_index");
            try json.write(value.option_index);
        },
        .missing_authentication => |value| {
            try json.objectField("message_type");
            try json.write(value.message_type);
        },
        .reconfigure_not_unicast => |value| {
            try json.objectField("message_type");
            try json.write(value.message_type);
        },
        .relay_hop_count_limit => |value| {
            try json.objectField("hop_count");
            try json.write(value.hop_count);
            try json.objectField("limit");
            try json.write(value.limit);
        },
        .duid_mismatch => |value| {
            try json.objectField("option_code");
            try json.write(value.option_code);
            try json.objectField("option_index");
            try json.write(value.option_index);
        },
        .transaction_id_mismatch => |value| {
            try json.objectField("expected");
            try json.write(value.expected);
            try json.objectField("actual");
            try json.write(value.actual);
        },
        .invalid_relay_message => |value| {
            try json.objectField("option_index");
            try json.write(value.option_index);
        },
        .relay_nesting_limit => {},
        .invalid_option_value => |value| {
            try json.objectField("option_code");
            try json.write(value.option_code);
            try json.objectField("option_index");
            try json.write(value.option_index);
        },
    }
    try json.endObject();
}

fn writeMessageFields(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    packet: *const dhcp6.DecodedPacket,
    depth: u8,
) error{ OutOfMemory, WriteFailed }!void {
    try json.objectField("kind");
    try json.write(if (packet.kind == .relay) "relay" else "client_server");
    try json.objectField("message_type");
    try json.beginObject();
    try json.objectField("code");
    try json.write(packet.message_type.asU8());
    try json.objectField("name");
    if (packet.message_type.knownName()) |name| {
        try json.write(name);
    } else {
        try json.write("other");
    }
    try json.endObject();
    try json.objectField("transaction_id");
    if (packet.kind == .relay) {
        try json.write(null);
    } else {
        var buffer: [8]u8 = undefined;
        const text = std.fmt.bufPrint(&buffer, "0x{x:0>6}", .{
            packet.transaction_id,
        }) catch return error.OutOfMemory;
        try json.write(text);
    }
    try json.objectField("relay");
    if (packet.kind == .relay) {
        try json.beginObject();
        try json.objectField("hop_count");
        try json.write(packet.hop_count);
        try json.objectField("link_address");
        try writeIpv6(json, allocator, packet.link_address.?);
        try json.objectField("peer_address");
        try writeIpv6(json, allocator, packet.peer_address.?);
        try json.endObject();
    } else {
        try json.write(null);
    }
    try json.objectField("options");
    try writeOptionsJson(json, allocator, packet.options, depth);
}

fn writeOptionsJson(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    options: []const dhcp6.Option,
    depth: u8,
) error{ OutOfMemory, WriteFailed }!void {
    try json.beginArray();
    for (options) |option| {
        try json.beginObject();
        try json.objectField("code");
        try json.write(option.code);
        try json.objectField("name");
        if (dhcp6.optionName(option.code)) |name| {
            try json.write(name);
        } else {
            try json.write("unknown");
        }
        try json.objectField("length");
        try json.write(option.data.len);
        try json.objectField("obsolete");
        try json.write(dhcp6.optionIsObsolete(option.code));
        try json.objectField("raw_hex");
        try writeHexHex(json, allocator, option.data);
        try json.objectField("decoded");
        try writeDecodedOptionJson(json, allocator, option, depth);
        try json.endObject();
    }
    try json.endArray();
}

fn writeDecodedOptionJson(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    option: dhcp6.Option,
    depth: u8,
) error{ OutOfMemory, WriteFailed }!void {
    switch (option.code) {
        dhcp6.option_code.client_id, dhcp6.option_code.server_id => {
            const duid = dhcp6.decodeDuid(option.data) catch |e| {
                if (e == error.OutOfMemory) return error.OutOfMemory;
                try json.write(null);
                return;
            };
            try writeDuidJson(json, allocator, duid);
        },
        dhcp6.option_code.ia_na, dhcp6.option_code.ia_pd => {
            var ia = dhcp6.decodeIa(allocator, option.data) catch |e| {
                if (e == error.OutOfMemory) return error.OutOfMemory;
                try json.write(null);
                return;
            };
            defer ia.deinit();
            try json.beginObject();
            try json.objectField("iaid");
            try json.write(ia.iaid);
            try json.objectField("t1");
            try json.write(ia.t1);
            try json.objectField("t2");
            try json.write(ia.t2);
            try json.objectField("options");
            try writeOptionsJson(json, allocator, ia.options, depth);
            try json.endObject();
        },
        dhcp6.option_code.iaaddr => {
            var address = dhcp6.decodeIaAddress(allocator, option.data) catch |e| {
                if (e == error.OutOfMemory) return error.OutOfMemory;
                try json.write(null);
                return;
            };
            defer address.deinit();
            try json.beginObject();
            try json.objectField("address");
            try writeIpv6(json, allocator, address.address);
            try json.objectField("preferred_lifetime");
            try json.write(address.preferred_lifetime);
            try json.objectField("valid_lifetime");
            try json.write(address.valid_lifetime);
            try json.objectField("options");
            try writeOptionsJson(json, allocator, address.options, depth);
            try json.endObject();
        },
        dhcp6.option_code.iaprefix => {
            var prefix = dhcp6.decodeIaPrefix(allocator, option.data) catch |e| {
                if (e == error.OutOfMemory) return error.OutOfMemory;
                try json.write(null);
                return;
            };
            defer prefix.deinit();
            try json.beginObject();
            try json.objectField("preferred_lifetime");
            try json.write(prefix.preferred_lifetime);
            try json.objectField("valid_lifetime");
            try json.write(prefix.valid_lifetime);
            try json.objectField("prefix_length");
            try json.write(prefix.prefix_length);
            try json.objectField("prefix");
            try writeIpv6(json, allocator, prefix.prefix);
            try json.objectField("options");
            try writeOptionsJson(json, allocator, prefix.options, depth);
            try json.endObject();
        },
        dhcp6.option_code.oro => {
            const codes = dhcp6.decodeOro(allocator, option.data) catch |e| {
                if (e == error.OutOfMemory) return error.OutOfMemory;
                try json.write(null);
                return;
            };
            defer allocator.free(codes);
            try json.beginArray();
            for (codes) |code| try json.write(code);
            try json.endArray();
        },
        dhcp6.option_code.preference => {
            try json.beginObject();
            try json.objectField("value");
            try json.write(option.data[0]);
            try json.endObject();
        },
        dhcp6.option_code.elapsed_time => {
            try json.beginObject();
            try json.objectField("centiseconds");
            try json.write(std.mem.readInt(u16, option.data[0..2], .big));
            try json.endObject();
        },
        dhcp6.option_code.relay_msg => {
            if (depth >= 8) {
                try json.write(null);
                return;
            }
            var nested = dhcp6.decode(allocator, option.data, .{}) catch |e| {
                if (e == error.OutOfMemory) return error.OutOfMemory;
                try json.write(null);
                return;
            };
            defer nested.deinit();
            try json.beginObject();
            try json.objectField("nested_hex");
            try writeHexHex(json, allocator, option.data);
            try json.objectField("message");
            try json.beginObject();
            try writeMessageFields(json, allocator, &nested, depth + 1);
            try json.endObject();
            try json.endObject();
        },
        dhcp6.option_code.auth => {
            try json.beginObject();
            try json.objectField("protocol");
            try json.write(option.data[0]);
            try json.objectField("algorithm");
            try json.write(option.data[1]);
            try json.objectField("rdm");
            try json.write(option.data[2]);
            try json.objectField("replay_detection");
            try writeHexHex(json, allocator, option.data[3..11]);
            try json.objectField("authentication_information");
            try writeHexHex(json, allocator, option.data[11..]);
            try json.endObject();
        },
        dhcp6.option_code.status_code => {
            const status = dhcp6.decodeStatus(option.data) catch |e| {
                if (e == error.OutOfMemory) return error.OutOfMemory;
                try json.write(null);
                return;
            };
            try json.beginObject();
            try json.objectField("status_code");
            try json.write(status.code);
            try json.objectField("status_name");
            if (dhcp6.statusName(status.code)) |name| {
                try json.write(name);
            } else {
                try json.write("unknown");
            }
            try json.objectField("obsolete");
            try json.write(dhcp6.statusIsObsolete(status.code));
            try json.objectField("message");
            try json.write(status.message);
            try json.endObject();
        },
        dhcp6.option_code.rapid_commit, dhcp6.option_code.reconf_accept => {
            try json.beginObject();
            try json.endObject();
        },
        dhcp6.option_code.user_class => {
            try json.beginObject();
            try json.objectField("classes");
            try writeLengthPrefixedHexArray(
                json,
                allocator,
                option.data,
            );
            try json.endObject();
        },
        dhcp6.option_code.vendor_class => {
            try json.beginObject();
            try json.objectField("enterprise_number");
            try json.write(std.mem.readInt(u32, option.data[0..4], .big));
            try json.objectField("classes");
            try writeLengthPrefixedHexArray(
                json,
                allocator,
                option.data[4..],
            );
            try json.endObject();
        },
        dhcp6.option_code.vendor_opts => {
            try json.beginObject();
            try json.objectField("enterprise_number");
            try json.write(std.mem.readInt(u32, option.data[0..4], .big));
            try json.objectField("suboptions");
            try json.beginArray();
            var cursor: usize = 4;
            while (cursor + 4 <= option.data.len) {
                const code = std.mem.readInt(u16, option.data[cursor..][0..2], .big);
                const length: usize = std.mem.readInt(
                    u16,
                    option.data[cursor + 2 ..][0..2],
                    .big,
                );
                if (length > option.data.len - cursor - 4) break;
                try json.beginObject();
                try json.objectField("code");
                try json.write(code);
                try json.objectField("length");
                try json.write(length);
                try json.objectField("raw_hex");
                try writeHexHex(
                    json,
                    allocator,
                    option.data[cursor + 4 .. cursor + 4 + length],
                );
                try json.endObject();
                cursor += 4 + length;
            }
            try json.endArray();
            try json.endObject();
        },
        dhcp6.option_code.interface_id => {
            try json.beginObject();
            try json.objectField("hex");
            try writeHexHex(json, allocator, option.data);
            try json.endObject();
        },
        dhcp6.option_code.reconf_msg => {
            try json.beginObject();
            try json.objectField("message_type");
            try json.beginObject();
            try json.objectField("code");
            try json.write(option.data[0]);
            try json.objectField("name");
            const message_type = dhcp6.MessageType.fromU8(option.data[0]);
            if (message_type.knownName()) |name| {
                try json.write(name);
            } else {
                try json.write("other");
            }
            try json.endObject();
            try json.endObject();
        },
        dhcp6.option_code.info_refresh_time,
        dhcp6.option_code.sol_max_rt,
        dhcp6.option_code.inf_max_rt,
        => {
            try json.beginObject();
            try json.objectField("seconds");
            try json.write(std.mem.readInt(u32, option.data[0..4], .big));
            try json.endObject();
        },
        else => try json.write(null),
    }
}

fn writeDuidJson(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    duid: dhcp6.Duid,
) error{ OutOfMemory, WriteFailed }!void {
    try json.beginObject();
    try json.objectField("kind");
    try json.write(dhcp6.duidTypeName(duid.duidType()));
    switch (duid) {
        .llt => |value| {
            try json.objectField("hardware_type");
            try json.write(value.hardware_type);
            try json.objectField("time");
            try json.write(value.time);
            try json.objectField("address");
            try writeHexHex(json, allocator, value.address);
        },
        .en => |value| {
            try json.objectField("enterprise_number");
            try json.write(value.enterprise_number);
            try json.objectField("identifier");
            try writeHexHex(json, allocator, value.identifier);
        },
        .ll => |value| {
            try json.objectField("hardware_type");
            try json.write(value.hardware_type);
            try json.objectField("address");
            try writeHexHex(json, allocator, value.address);
        },
        .uuid => |value| {
            try json.objectField("uuid");
            try writeHexHex(json, allocator, &value);
        },
        .raw => |value| {
            try json.objectField("duid_type");
            try json.write(value.duid_type);
            try json.objectField("data");
            try writeHexHex(json, allocator, value.data);
        },
    }
    try json.endObject();
}

fn writeLengthPrefixedHexArray(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    data: []const u8,
) error{ OutOfMemory, WriteFailed }!void {
    try json.beginArray();
    var cursor: usize = 0;
    while (cursor + 2 <= data.len) {
        const length: usize = std.mem.readInt(u16, data[cursor..][0..2], .big);
        if (length > data.len - cursor - 2) break;
        try writeHexHex(
            json,
            allocator,
            data[cursor + 2 .. cursor + 2 + length],
        );
        cursor += 2 + length;
    }
    try json.endArray();
}

fn writeIpv6(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    address: Ipv6Address,
) error{ OutOfMemory, WriteFailed }!void {
    const text = try address.textAlloc(allocator);
    try json.write(text);
}

fn writeHexHex(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    bytes: []const u8,
) error{ OutOfMemory, WriteFailed }!void {
    const text = try hexData(allocator, bytes);
    try json.write(text);
}

fn hexData(allocator: std.mem.Allocator, bytes: []const u8) error{OutOfMemory}![]u8 {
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

fn reportDhcp6Error(
    ctx: *RunCtx,
    json: bool,
    code: []const u8,
    e: anyerror,
) error{ OutOfMemory, WriteFailed }!i32 {
    if (e == error.OutOfMemory) return reportError(ctx, json, "out_of_memory", "out of memory", 1);
    if (e == error.System) return reportError(ctx, json, "io_error", "file I/O failed", 1);
    return reportError(
        ctx,
        json,
        code,
        "invalid DHCPv6 wire data or resource limit exceeded",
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
            "nz proto dhcp6",
            code,
            message,
            .json,
        );
        try ctx.stderr.writeAll(rendered);
        try ctx.stderr.writeByte('\n');
    } else {
        try ctx.stderr.print("nz proto dhcp6: {s}: {s}\n", .{ code, message });
    }
    return exit_code;
}

fn writeText(writer: *std.Io.Writer, text: []const u8) error{WriteFailed}!void {
    try writer.writeAll(text);
}

fn writeTextLine(writer: *std.Io.Writer, text: []const u8) error{WriteFailed}!void {
    try writeText(writer, text);
    if (!std.mem.endsWith(u8, text, "\n")) {
        try writer.writeByte('\n');
    }
}
