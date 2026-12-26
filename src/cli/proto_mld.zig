//! `nz proto mld`：STD 101 / RFC 9777 MLDv2 线格式解析与构造。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const contract = @import("contract.zig");
const common = @import("proto_common.zig");
const runtime = @import("runtime.zig");

const Fail = runtime.Fail;
const RunCtx = runtime.RunCtx;
const mld = nz_net.pkt.mld;
const membership = nz_net.pkt.multicast_membership;
const Ipv6Address = nz_net.net.ip.Ipv6Address;
const RecordType = mld.RecordType;
const default_limits: mld.Limits = .{};

const command_name = "nz proto mld";
const usage =
    "Usage: nz proto mld <command> [options]\n" ++
    "Commands: parse, build, help\n";
const parse_usage =
    "Usage: nz proto mld parse --input FILE [--source IPv6 --destination IPv6] [--json]\n";
const build_usage =
    "Usage: nz proto mld build --output FILE --type TYPE --source IPv6 --destination IPv6 [options] [-- items ...]\n";

const parse_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('i', "input", "input raw MLD message file"),
    nz_arg.ArgSpec.optionalString('S', "source", "IPv6 source for ICMPv6 checksum", null),
    nz_arg.ArgSpec.optionalString('D', "destination", "IPv6 destination for ICMPv6 checksum", null),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.mld.v1 JSON"),
};

const build_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('o', "output", "output raw MLD message file"),
    nz_arg.ArgSpec.requiredString(
        't',
        "type",
        "query|query-v1|query-v2|report|report-v1|report-v2|done|done-v1",
    ),
    nz_arg.ArgSpec.requiredString('S', "source", "IPv6 source for ICMPv6 checksum"),
    nz_arg.ArgSpec.requiredString('D', "destination", "IPv6 destination for ICMPv6 checksum"),
    nz_arg.ArgSpec.optionalU32('r', "max-response-code", "query response code/delay", 0),
    nz_arg.ArgSpec.optionalString(
        'g',
        "multicast-address",
        "query/legacy report multicast IPv6",
        "::",
    ),
    nz_arg.ArgSpec.optionalBool(
        'p',
        "suppress-router-processing",
        "set Suppress Router-Side Processing (v2 query)",
    ),
    nz_arg.ArgSpec.optionalU32('q', "qrv", "Querier Robustness Variable 0-7 (v2 query)", 0),
    nz_arg.ArgSpec.optionalU32('i', "qqic", "Querier Query Interval Code 0-255 (v2 query)", 0),
    nz_arg.ArgSpec.optionalU32('f', "flags", "reserved query Flags bits 0-7", 0),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.mld.v1 JSON"),
    nz_arg.ArgSpec.more(
        "items",
        "query-v2: source IPv6 list; report-v2: TYPE|MULTICAST|SOURCE;SOURCE",
    ),
};

const MessageChoice = enum {
    query_v1,
    query_v2,
    report_v1,
    report_v2,
    done_v1,
};

/// 执行 `nz proto mld` 子命令。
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
            const pseudo = parseOptionalPseudo(ctx, json, values) catch |pseudo_error| switch (pseudo_error) {
                error.OutOfMemory => return error.OutOfMemory,
                error.WriteFailed => return error.WriteFailed,
                error.InvalidArguments => return 2,
            };
            const data = std.Io.Dir.cwd().readFileAlloc(
                ctx.io,
                input,
                ctx.allocator,
                .limited(mld.max_message_wire_len),
            ) catch |read_error| {
                if (read_error == error.OutOfMemory) return error.OutOfMemory;
                if (read_error == error.StreamTooLong) {
                    return common.reportError(
                        ctx,
                        command_name,
                        json,
                        "invalid_mld",
                        "input exceeds MLD message size limit",
                        1,
                    );
                }
                return common.reportError(
                    ctx,
                    command_name,
                    json,
                    "io_error",
                    "cannot read input file",
                    1,
                );
            };
            defer ctx.allocator.free(data);

            var message = mld.decode(ctx.allocator, data, .{}) catch |decode_error| {
                return reportMldError(ctx, json, "invalid_mld", decode_error);
            };
            defer message.deinit(ctx.allocator);
            const checksum_valid: ?bool = if (pseudo) |context|
                mld.checksumValid(ctx.allocator, data, context) catch |checksum_error| {
                    return reportMldError(
                        ctx,
                        json,
                        "invalid_mld",
                        checksum_error,
                    );
                }
            else
                null;

            if (json) {
                const text = try messageJson(
                    ctx,
                    "parse",
                    input,
                    data.len,
                    message,
                    checksum_valid,
                    pseudo,
                );
                try common.writeTextLine(ctx.stdout, text);
            } else {
                const text = mld.formatMessage(ctx.allocator, message) catch |format_error| {
                    return reportMldError(ctx, json, "invalid_mld", format_error);
                };
                try ctx.stdout.writeAll(text);
                try ctx.stdout.print("checksum_valid={s}\n", .{
                    optionalBoolText(checksum_valid),
                });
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
            const output = values.getString('o').?;
            const choice = parseMessageChoice(values.getString('t').?) orelse {
                return invalidArguments(ctx, json, "unknown MLD message type");
            };
            const source = Ipv6Address.parse(values.getString('S').?) catch {
                return invalidArguments(ctx, json, "invalid IPv6 source address");
            };
            const destination = Ipv6Address.parse(values.getString('D').?) catch {
                return invalidArguments(ctx, json, "invalid IPv6 destination address");
            };
            const pseudo: mld.PseudoHeader = .{
                .source = source,
                .destination = destination,
            };
            const max_response_u32 = values.getU32('r') orelse 0;
            if (max_response_u32 > 65_535) {
                return invalidArguments(
                    ctx,
                    json,
                    "max-response-code must fit in 16 bits",
                );
            }
            const multicast = Ipv6Address.parse(values.getString('g').?) catch {
                return invalidArguments(ctx, json, "invalid multicast IPv6 address");
            };
            const flags_u32 = values.getU32('f') orelse 0;
            const qrv_u32 = values.getU32('q') orelse 0;
            const qqic_u32 = values.getU32('i') orelse 0;
            if (flags_u32 > 7) {
                return invalidArguments(ctx, json, "reserved query flags must be 0-7");
            }
            if (qrv_u32 > 7) {
                return invalidArguments(ctx, json, "qrv must be 0-7");
            }
            if (qqic_u32 > 255) {
                return invalidArguments(ctx, json, "qqic must fit in one byte");
            }
            if (values.isset('p') and choice != .query_v2) {
                return invalidArguments(
                    ctx,
                    json,
                    "--suppress-router-processing requires query-v2",
                );
            }

            var source_storage: ?[]Ipv6Address = null;
            defer if (source_storage) |sources| ctx.allocator.free(sources);
            var record_storage: ?[]mld.AddressRecord = null;
            defer if (record_storage) |records| freeRecords(
                ctx.allocator,
                records,
                records.len,
            );

            const message: mld.Message = switch (choice) {
                .query_v1 => blk: {
                    if (values.moreTokens().len != 0 or
                        hasV2QueryOptions(values))
                    {
                        return invalidArguments(
                            ctx,
                            json,
                            "MLDv1 query accepts only --multicast-address and --max-response-code",
                        );
                    }
                    if (!validQueryMulticast(multicast)) {
                        return invalidArguments(
                            ctx,
                            json,
                            "query multicast address must be :: or multicast",
                        );
                    }
                    break :blk .{ .query_v1 = .{
                        .maximum_response_delay = @intCast(max_response_u32),
                        .multicast_address = multicast,
                    } };
                },
                .query_v2 => blk: {
                    if (!validQueryMulticast(multicast)) {
                        return invalidArguments(
                            ctx,
                            json,
                            "query multicast address must be :: or multicast",
                        );
                    }
                    const sources = parseIpv6Sources(
                        ctx,
                        json,
                        values.moreTokens(),
                    ) catch |source_error| switch (source_error) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.WriteFailed => return error.WriteFailed,
                        error.InvalidArguments => return 2,
                    };
                    source_storage = sources;
                    if (multicast.eql(Ipv6Address.zero()) and sources.len != 0) {
                        return invalidArguments(
                            ctx,
                            json,
                            "general query cannot contain source addresses",
                        );
                    }
                    break :blk .{ .query_v2 = .{
                        .maximum_response_code = @intCast(max_response_u32),
                        .multicast_address = multicast,
                        .control = .{
                            .reserved_flags = @intCast(flags_u32),
                            .suppress_router_processing = values.getBool('p') orelse false,
                            .qrv = @intCast(qrv_u32),
                        },
                        .qqic = @intCast(qqic_u32),
                        .sources = sources,
                    } };
                },
                .report_v2 => blk: {
                    if (hasAnyQueryOnlyOption(values)) {
                        return invalidArguments(
                            ctx,
                            json,
                            "query options are not valid for report-v2",
                        );
                    }
                    const records = parseRecords(
                        ctx,
                        json,
                        values.moreTokens(),
                    ) catch |record_error| switch (record_error) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.WriteFailed => return error.WriteFailed,
                        error.InvalidArguments => return 2,
                    };
                    record_storage = records;
                    break :blk .{ .report_v2 = .{ .records = records } };
                },
                .report_v1, .done_v1 => blk: {
                    if (hasNonGroupQueryOption(values)) {
                        return invalidArguments(
                            ctx,
                            json,
                            "query-only options are not valid for MLDv1 report/done",
                        );
                    }
                    if (values.moreTokens().len != 0) {
                        return invalidArguments(
                            ctx,
                            json,
                            "MLDv1 report/done does not accept trailing items",
                        );
                    }
                    if (!isIpv6Multicast(multicast)) {
                        return invalidArguments(
                            ctx,
                            json,
                            "MLDv1 report/done multicast address must be multicast",
                        );
                    }
                    const value: mld.LegacyMessage = .{
                        .multicast_address = multicast,
                    };
                    break :blk if (choice == .report_v1)
                        .{ .report_v1 = value }
                    else
                        .{ .done_v1 = value };
                },
            };

            const bytes = mld.encodeWithIpv6Pseudo(
                ctx.allocator,
                message,
                pseudo,
                .{},
            ) catch |encode_error| {
                return reportBuildError(ctx, json, encode_error);
            };
            defer ctx.allocator.free(bytes);
            var decoded = mld.decode(ctx.allocator, bytes, .{}) catch |decode_error| {
                return reportMldError(ctx, json, "invalid_mld", decode_error);
            };
            defer decoded.deinit(ctx.allocator);
            const checksum_valid = mld.checksumValid(
                ctx.allocator,
                bytes,
                pseudo,
            ) catch |checksum_error| {
                return reportMldError(ctx, json, "invalid_mld", checksum_error);
            };

            std.Io.Dir.cwd().writeFile(ctx.io, .{
                .sub_path = output,
                .data = bytes,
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

            if (json) {
                const text = try messageJson(
                    ctx,
                    "build",
                    output,
                    bytes.len,
                    decoded,
                    checksum_valid,
                    pseudo,
                );
                try common.writeTextLine(ctx.stdout, text);
            } else {
                const text = mld.formatMessage(ctx.allocator, decoded) catch |format_error| {
                    return reportMldError(ctx, json, "invalid_mld", format_error);
                };
                try ctx.stdout.writeAll(text);
                try ctx.stdout.print("wrote {d} bytes to {s}\n", .{ bytes.len, output });
            }
            return 0;
        },
    }
}

fn parseOptionalPseudo(
    ctx: *RunCtx,
    json: bool,
    values: *const nz_arg.ParsedArgs,
) error{ OutOfMemory, WriteFailed, InvalidArguments }!?mld.PseudoHeader {
    const has_source = values.isset('S');
    const has_destination = values.isset('D');
    if (!has_source and !has_destination) return null;
    if (!has_source or !has_destination) {
        _ = try invalidArguments(
            ctx,
            json,
            "--source and --destination must be provided together",
        );
        return error.InvalidArguments;
    }
    const source = Ipv6Address.parse(values.getString('S').?) catch {
        _ = try invalidArguments(ctx, json, "invalid IPv6 source address");
        return error.InvalidArguments;
    };
    const destination = Ipv6Address.parse(values.getString('D').?) catch {
        _ = try invalidArguments(ctx, json, "invalid IPv6 destination address");
        return error.InvalidArguments;
    };
    return .{ .source = source, .destination = destination };
}

fn hasAnyQueryOnlyOption(values: *const nz_arg.ParsedArgs) bool {
    return values.isset('r') or values.isset('g') or values.isset('p') or
        values.isset('q') or values.isset('i') or values.isset('f');
}

fn hasV2QueryOptions(values: *const nz_arg.ParsedArgs) bool {
    return values.isset('p') or values.isset('q') or
        values.isset('i') or values.isset('f');
}

fn hasNonGroupQueryOption(values: *const nz_arg.ParsedArgs) bool {
    return values.isset('r') or values.isset('p') or
        values.isset('q') or values.isset('i') or values.isset('f');
}

fn parseMessageChoice(text: []const u8) ?MessageChoice {
    if (std.mem.startsWith(u8, text, "0x") or
        std.mem.startsWith(u8, text, "0X"))
    {
        const number = std.fmt.parseInt(u8, text[2..], 16) catch return null;
        return switch (number) {
            130 => .query_v2,
            131 => .report_v1,
            132 => .done_v1,
            143 => .report_v2,
            else => null,
        };
    }
    if (std.fmt.parseInt(u8, text, 10)) |number| {
        return switch (number) {
            130 => .query_v2,
            131 => .report_v1,
            132 => .done_v1,
            143 => .report_v2,
            else => null,
        };
    } else |_| {}

    if (equalsAny(text, &.{ "query", "query-v2", "query_v2", "v2-query" })) {
        return .query_v2;
    }
    if (equalsAny(text, &.{ "query-v1", "query_v1", "v1-query" })) return .query_v1;
    if (equalsAny(text, &.{ "report", "report-v2", "report_v2", "v2-report" })) {
        return .report_v2;
    }
    if (equalsAny(text, &.{ "report-v1", "report_v1", "v1-report" })) {
        return .report_v1;
    }
    if (equalsAny(text, &.{ "done", "done-v1", "done_v1", "v1-done" })) {
        return .done_v1;
    }
    return null;
}

fn equalsAny(text: []const u8, choices: []const []const u8) bool {
    for (choices) |choice| {
        if (std.ascii.eqlIgnoreCase(text, choice)) return true;
    }
    return false;
}

fn validQueryMulticast(address: Ipv6Address) bool {
    return address.eql(Ipv6Address.zero()) or isIpv6Multicast(address);
}

fn isIpv6Multicast(address: Ipv6Address) bool {
    return address.octets[0] == 0xFF;
}

fn isValidSource(address: Ipv6Address) bool {
    return !address.eql(Ipv6Address.zero()) and !isIpv6Multicast(address);
}

fn parseIpv6Sources(
    ctx: *RunCtx,
    json: bool,
    tokens: []const []const u8,
) error{ OutOfMemory, WriteFailed, InvalidArguments }![]Ipv6Address {
    if (tokens.len > default_limits.max_sources_per_message) {
        _ = try invalidArguments(ctx, json, "source list exceeds resource limit");
        return error.InvalidArguments;
    }
    const sources = ctx.allocator.alloc(Ipv6Address, tokens.len) catch {
        return error.OutOfMemory;
    };
    var keep = false;
    defer if (!keep) ctx.allocator.free(sources);
    for (tokens, 0..) |token, index| {
        const address = Ipv6Address.parse(token) catch {
            _ = try invalidArguments(ctx, json, "query sources must be IPv6 addresses");
            return error.InvalidArguments;
        };
        if (!isValidSource(address)) {
            _ = try invalidArguments(ctx, json, "query source must be unicast IPv6");
            return error.InvalidArguments;
        }
        sources[index] = address;
    }
    keep = true;
    return sources;
}

fn parseRecords(
    ctx: *RunCtx,
    json: bool,
    tokens: []const []const u8,
) error{ OutOfMemory, WriteFailed, InvalidArguments }![]mld.AddressRecord {
    if (tokens.len > default_limits.max_records) {
        _ = try invalidArguments(ctx, json, "record count exceeds resource limit");
        return error.InvalidArguments;
    }
    const records = ctx.allocator.alloc(mld.AddressRecord, tokens.len) catch {
        return error.OutOfMemory;
    };
    var parsed_count: usize = 0;
    var keep = false;
    defer if (!keep) freeRecords(ctx.allocator, records, parsed_count);
    for (tokens, 0..) |token, index| {
        records[index] = parseRecordSpec(ctx.allocator, token) catch |record_error| {
            if (record_error == error.OutOfMemory) return error.OutOfMemory;
            _ = try invalidArguments(
                ctx,
                json,
                "record must be TYPE|MULTICAST|SOURCE;SOURCE",
            );
            return error.InvalidArguments;
        };
        parsed_count += 1;
        if (!isIpv6Multicast(records[index].multicast_address)) {
            _ = try invalidArguments(
                ctx,
                json,
                "record multicast address must be multicast",
            );
            return error.InvalidArguments;
        }
    }
    keep = true;
    return records;
}

fn parseRecordSpec(
    allocator: std.mem.Allocator,
    text: []const u8,
) error{ InvalidParameter, OutOfMemory }!mld.AddressRecord {
    var fields = std.mem.splitScalar(u8, text, '|');
    const type_text = fields.next() orelse return error.InvalidParameter;
    const group_text = fields.next() orelse return error.InvalidParameter;
    const sources_text = fields.next() orelse return error.InvalidParameter;
    if (fields.next() != null or type_text.len == 0 or group_text.len == 0) {
        return error.InvalidParameter;
    }
    const record_type = RecordType.parse(type_text) orelse return error.InvalidParameter;
    const group = Ipv6Address.parse(group_text) catch return error.InvalidParameter;
    if (!isIpv6Multicast(group)) return error.InvalidParameter;

    var sources: std.ArrayList(Ipv6Address) = .empty;
    errdefer sources.deinit(allocator);
    if (sources_text.len != 0) {
        var iterator = std.mem.splitScalar(u8, sources_text, ';');
        while (iterator.next()) |source_text| {
            if (source_text.len == 0) return error.InvalidParameter;
            const source = Ipv6Address.parse(source_text) catch return error.InvalidParameter;
            if (!isValidSource(source)) return error.InvalidParameter;
            sources.append(allocator, source) catch return error.OutOfMemory;
        }
    }
    if (sources.items.len > default_limits.max_sources_per_record) {
        return error.InvalidParameter;
    }
    const owned_sources = sources.toOwnedSlice(allocator) catch return error.OutOfMemory;
    return .{
        .record_type = record_type,
        .multicast_address = group,
        .sources = owned_sources,
    };
}

fn freeRecords(
    allocator: std.mem.Allocator,
    storage: []mld.AddressRecord,
    parsed_count: usize,
) void {
    for (storage[0..parsed_count]) |record| allocator.free(record.sources);
    allocator.free(storage);
}

fn messageJson(
    ctx: *RunCtx,
    action: []const u8,
    path: []const u8,
    wire_length: usize,
    message: mld.Message,
    checksum_valid: ?bool,
    pseudo: ?mld.PseudoHeader,
) error{ OutOfMemory, WriteFailed }![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.mld_contract);
    try json.objectField("data");
    try json.beginObject();
    try json.objectField("action");
    try json.write(action);
    try json.objectField(if (std.mem.eql(u8, action, "build")) "output" else "input");
    try json.write(path);
    try json.objectField("bytes");
    try json.write(wire_length);
    try json.objectField("message_type");
    try json.write(message.typeName());
    try json.objectField("wire_type");
    try json.write(message.wireType());
    try json.objectField("version");
    if (message.version()) |version| {
        try json.write(version);
    } else {
        try json.write(null);
    }
    try writeChecksumFields(
        &json,
        ctx.allocator,
        message.storedChecksum(),
        checksum_valid,
        pseudo,
    );
    try writeMessageFields(&json, ctx.allocator, message);
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn writeChecksumFields(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    value: ?u16,
    valid: ?bool,
    pseudo: ?mld.PseudoHeader,
) error{ OutOfMemory, WriteFailed }!void {
    try json.objectField("checksum");
    if (value) |checksum| {
        try json.write(checksum);
    } else {
        try json.write(null);
    }
    try json.objectField("checksum_hex");
    if (value) |checksum| {
        var buffer: [8]u8 = undefined;
        const text = std.fmt.bufPrint(&buffer, "0x{x:0>4}", .{checksum}) catch {
            return error.OutOfMemory;
        };
        try json.write(text);
    } else {
        try json.write(null);
    }
    try json.objectField("checksum_valid");
    if (valid) |is_valid| {
        try json.write(is_valid);
    } else {
        try json.write(null);
    }
    try json.objectField("checksum_context");
    if (pseudo) |context| {
        try json.beginObject();
        try writeIpv6Field(json, allocator, "source", context.source);
        try writeIpv6Field(json, allocator, "destination", context.destination);
        try json.endObject();
    } else {
        try json.write(null);
    }
}

fn writeMessageFields(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    message: mld.Message,
) error{ OutOfMemory, WriteFailed }!void {
    switch (message) {
        .query_v1 => |query| {
            try json.objectField("query");
            try json.beginObject();
            try json.objectField("code");
            try json.write(query.code);
            try json.objectField("maximum_response_delay");
            try json.write(query.maximum_response_delay);
            try json.objectField("reserved");
            try json.write(query.reserved);
            try writeIpv6Field(
                json,
                allocator,
                "multicast_address",
                query.multicast_address,
            );
            try json.objectField("additional_data_hex");
            try common.writeHex(json, allocator, query.additional_data);
            try json.endObject();
        },
        .query_v2 => |query| {
            try json.objectField("query");
            try json.beginObject();
            try json.objectField("code");
            try json.write(query.code);
            try json.objectField("maximum_response_code");
            try json.write(query.maximum_response_code);
            try json.objectField("maximum_response_delay_ms");
            try json.write(membership.decodeCode16(query.maximum_response_code));
            try json.objectField("reserved");
            try json.write(query.reserved);
            try writeIpv6Field(
                json,
                allocator,
                "multicast_address",
                query.multicast_address,
            );
            try json.objectField("flags");
            try json.beginObject();
            try json.objectField("extension");
            try json.write(query.control.extension);
            try json.objectField("reserved");
            try json.write(query.control.reserved_flags);
            try json.objectField("s");
            try json.write(query.control.suppress_router_processing);
            try json.objectField("qrv");
            try json.write(query.control.qrv);
            try json.endObject();
            try json.objectField("qqic");
            try json.write(query.qqic);
            try json.objectField("qqi_seconds");
            try json.write(membership.decodeCode8(query.qqic));
            try writeIpv6ArrayField(json, allocator, "sources", query.sources);
            try json.objectField("additional_data_hex");
            try common.writeHex(json, allocator, query.additional_data);
            try writeExtensionsFields(
                json,
                allocator,
                query.control.extension,
                query.additional_data,
            );
            try json.endObject();
        },
        .report_v1, .done_v1 => |report| {
            try json.objectField("report");
            try json.beginObject();
            try json.objectField("code");
            try json.write(report.code);
            try json.objectField("maximum_response_delay");
            try json.write(report.maximum_response_delay);
            try json.objectField("reserved");
            try json.write(report.reserved);
            try writeIpv6Field(
                json,
                allocator,
                "multicast_address",
                report.multicast_address,
            );
            try json.objectField("additional_data_hex");
            try common.writeHex(json, allocator, report.additional_data);
            try json.endObject();
        },
        .report_v2 => |report| {
            try json.objectField("report");
            try json.beginObject();
            try json.objectField("reserved_byte");
            try json.write(report.reserved_byte);
            try json.objectField("flags");
            try json.beginObject();
            try json.objectField("extension");
            try json.write(report.flags.extension);
            try json.objectField("reserved");
            try json.write(report.flags.reserved);
            try json.endObject();
            try json.objectField("records");
            try json.beginArray();
            for (report.records) |record| {
                try json.beginObject();
                try json.objectField("record_type");
                try json.beginObject();
                try json.objectField("name");
                if (record.record_type.knownName()) |name| {
                    try json.write(name);
                } else {
                    try json.write(null);
                }
                try json.objectField("value");
                try json.write(record.record_type.asU8());
                try json.endObject();
                try writeIpv6Field(
                    json,
                    allocator,
                    "multicast_address",
                    record.multicast_address,
                );
                try writeIpv6ArrayField(json, allocator, "sources", record.sources);
                try json.objectField("auxiliary_data_hex");
                try common.writeHex(json, allocator, record.auxiliary_data);
                try json.endObject();
            }
            try json.endArray();
            try json.objectField("additional_data_hex");
            try common.writeHex(json, allocator, report.additional_data);
            try writeExtensionsFields(
                json,
                allocator,
                report.flags.extension,
                report.additional_data,
            );
            try json.endObject();
        },
        .other => |raw| {
            try json.objectField("raw");
            try json.beginObject();
            try json.objectField("code");
            try json.write(raw.code);
            try json.objectField("payload_hex");
            try common.writeHex(json, allocator, raw.payload);
            try json.endObject();
        },
    }
}

fn writeIpv6Field(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    field: []const u8,
    address: Ipv6Address,
) error{ OutOfMemory, WriteFailed }!void {
    try json.objectField(field);
    const text = try address.textAlloc(allocator);
    defer allocator.free(text);
    try json.write(text);
}

fn writeIpv6ArrayField(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    field: []const u8,
    addresses: []const Ipv6Address,
) error{ OutOfMemory, WriteFailed }!void {
    try json.objectField(field);
    try json.beginArray();
    for (addresses) |address| {
        const text = try address.textAlloc(allocator);
        defer allocator.free(text);
        try json.write(text);
    }
    try json.endArray();
}

fn writeExtensionsFields(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    extension_flag: bool,
    data: []const u8,
) error{ OutOfMemory, WriteFailed }!void {
    try json.objectField("extensions_valid");
    if (!extension_flag) {
        try json.write(null);
    } else {
        try json.write(membership.validateExtensions(data, .{}) != null);
    }
    try json.objectField("extensions");
    try json.beginArray();
    if (extension_flag) {
        if (membership.parseExtensions(allocator, data, .{})) |items| {
            defer allocator.free(items);
            for (items) |item| {
                try json.beginObject();
                try json.objectField("type");
                try json.write(item.extension_type);
                try json.objectField("length");
                try json.write(item.value.len);
                try json.objectField("value_hex");
                try common.writeHex(json, allocator, item.value);
                try json.endObject();
            }
        } else |_| {}
    }
    try json.endArray();
}

fn invalidArguments(
    ctx: *RunCtx,
    json: bool,
    message: []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    return common.reportError(
        ctx,
        command_name,
        json,
        "invalid_arguments",
        message,
        2,
    );
}

fn reportMldError(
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
    if (e == error.System) {
        return common.reportError(
            ctx,
            command_name,
            json,
            "io_error",
            "file I/O failed",
            1,
        );
    }
    return common.reportError(
        ctx,
        command_name,
        json,
        code,
        "invalid MLD wire data or resource limit exceeded",
        1,
    );
}

fn reportBuildError(
    ctx: *RunCtx,
    json: bool,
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
    return invalidArguments(ctx, json, "MLD message fields violate wire constraints");
}

fn optionalBoolText(value: ?bool) []const u8 {
    if (value) |present| return if (present) "true" else "false";
    return "unverified";
}
