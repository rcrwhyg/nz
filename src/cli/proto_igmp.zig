//! `nz proto igmp`：STD 100 / RFC 9776 IGMPv3 线格式解析与构造。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const contract = @import("contract.zig");
const common = @import("proto_common.zig");
const runtime = @import("runtime.zig");

const Fail = runtime.Fail;
const RunCtx = runtime.RunCtx;
const igmp = nz_net.pkt.igmp;
const membership = nz_net.pkt.multicast_membership;
const Ipv4Address = nz_net.net.ip.Ipv4Address;
const RecordType = igmp.RecordType;
const default_limits: igmp.Limits = .{};

const command_name = "nz proto igmp";
const usage =
    "Usage: nz proto igmp <command> [options]\n" ++
    "Commands: parse, build, help\n";
const parse_usage =
    "Usage: nz proto igmp parse --input FILE [--json]\n";
const build_usage =
    "Usage: nz proto igmp build --output FILE --type TYPE [options] [-- items ...]\n";

const parse_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('i', "input", "input raw IGMP message file"),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.igmp.v1 JSON"),
};

const build_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('o', "output", "output raw IGMP message file"),
    nz_arg.ArgSpec.requiredString(
        't',
        "type",
        "query|query-v1|query-v2|query-v3|report|report-v1|report-v2|report-v3|leave-v2",
    ),
    nz_arg.ArgSpec.optionalU32('r', "max-response-code", "query Max Resp Code", 0),
    nz_arg.ArgSpec.optionalString('g', "group", "query or legacy report group IPv4", "0.0.0.0"),
    nz_arg.ArgSpec.optionalBool('s', "s", "set Suppress Router-Side Processing (v3 query)"),
    nz_arg.ArgSpec.optionalU32('q', "qrv", "Querier Robustness Variable 0-7 (v3 query)", 0),
    nz_arg.ArgSpec.optionalU32('i', "qqic", "Querier Query Interval Code 0-255 (v3 query)", 0),
    nz_arg.ArgSpec.optionalU32('f', "flags", "reserved query Flags bits 0-7", 0),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.igmp.v1 JSON"),
    nz_arg.ArgSpec.more(
        "items",
        "query-v3: source IPv4 list; report-v3: TYPE|MULTICAST|SOURCE;SOURCE",
    ),
};

const MessageChoice = enum {
    query_v1,
    query_v2,
    query_v3,
    report_v1,
    report_v2,
    report_v3,
    leave_v2,
};

/// 执行 `nz proto igmp` 子命令。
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
                .limited(igmp.max_message_wire_len),
            ) catch |read_error| {
                if (read_error == error.OutOfMemory) return error.OutOfMemory;
                if (read_error == error.StreamTooLong) {
                    return common.reportError(
                        ctx,
                        command_name,
                        json,
                        "invalid_igmp",
                        "input exceeds IGMP message size limit",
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

            var message = igmp.decode(ctx.allocator, data, .{}) catch |decode_error| {
                return reportIgmpError(ctx, json, "invalid_igmp", decode_error);
            };
            defer message.deinit(ctx.allocator);

            if (json) {
                const text = try messageJson(ctx, "parse", input, data.len, message, igmp.checksumValid(data));
                try common.writeTextLine(ctx.stdout, text);
            } else {
                const text = igmp.formatMessage(ctx.allocator, message) catch |format_error| {
                    return reportIgmpError(ctx, json, "invalid_igmp", format_error);
                };
                try ctx.stdout.writeAll(text);
                try ctx.stdout.print("checksum_valid={s}\n", .{
                    boolText(igmp.checksumValid(data)),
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
                return invalidArguments(ctx, json, "unknown IGMP message type");
            };
            const max_response_u32 = values.getU32('r') orelse 0;
            if (max_response_u32 > 255) {
                return invalidArguments(ctx, json, "max-response-code must fit in one byte");
            }
            const group = Ipv4Address.parse(values.getString('g').?) catch {
                return invalidArguments(ctx, json, "invalid group IPv4 address");
            };
            const qrv_u32 = values.getU32('q') orelse 0;
            const qqic_u32 = values.getU32('i') orelse 0;
            const flags_u32 = values.getU32('f') orelse 0;
            if (qrv_u32 > 7) {
                return invalidArguments(ctx, json, "qrv must be between 0 and 7");
            }
            if (qqic_u32 > 255) {
                return invalidArguments(ctx, json, "qqic must fit in one byte");
            }
            if (flags_u32 > 7) {
                return invalidArguments(ctx, json, "reserved query flags must be between 0 and 7");
            }
            if (values.isset('s') and (choice != .query_v3)) {
                return invalidArguments(ctx, json, "--s requires query-v3");
            }

            const suppress = values.getBool('s') orelse false;
            var source_storage: ?[]Ipv4Address = null;
            defer if (source_storage) |sources| ctx.allocator.free(sources);
            var record_storage: ?[]igmp.GroupRecord = null;
            defer if (record_storage) |records| freeRecords(
                ctx.allocator,
                records,
                records.len,
            );

            const message: igmp.Message = switch (choice) {
                .query_v1, .query_v2 => blk: {
                    if (values.moreTokens().len != 0 or
                        values.isset('s') or values.isset('q') or
                        values.isset('i') or values.isset('f'))
                    {
                        return invalidArguments(
                            ctx,
                            json,
                            "legacy query accepts only --group and --max-response-code",
                        );
                    }
                    if (!validQueryGroup(group)) {
                        return invalidArguments(
                            ctx,
                            json,
                            "query group must be 0.0.0.0 or multicast",
                        );
                    }
                    if (choice == .query_v1 and max_response_u32 != 0) {
                        return invalidArguments(
                            ctx,
                            json,
                            "IGMPv1 query requires max-response-code 0",
                        );
                    }
                    if (choice == .query_v2 and max_response_u32 == 0) {
                        return invalidArguments(
                            ctx,
                            json,
                            "IGMPv2 query requires a non-zero max-response-code",
                        );
                    }
                    const value: igmp.LegacyMessage = .{
                        .code = @intCast(max_response_u32),
                        .group_address = group,
                    };
                    break :blk if (choice == .query_v1)
                        .{ .query_v1 = value }
                    else
                        .{ .query_v2 = value };
                },
                .query_v3 => blk: {
                    if (!validQueryGroup(group)) {
                        return invalidArguments(
                            ctx,
                            json,
                            "query group must be 0.0.0.0 or multicast",
                        );
                    }
                    const sources = parseIpv4Sources(
                        ctx,
                        json,
                        values.moreTokens(),
                    ) catch |source_error| switch (source_error) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.WriteFailed => return error.WriteFailed,
                        error.InvalidArguments => return 2,
                    };
                    source_storage = sources;
                    if (group.eql(Ipv4Address.unspecified()) and sources.len != 0) {
                        return invalidArguments(
                            ctx,
                            json,
                            "general query cannot contain source addresses",
                        );
                    }
                    break :blk .{ .query_v3 = .{
                        .max_response_code = @intCast(max_response_u32),
                        .group_address = group,
                        .control = .{
                            .reserved_flags = @intCast(flags_u32),
                            .suppress_router_processing = suppress,
                            .qrv = @intCast(qrv_u32),
                        },
                        .qqic = @intCast(qqic_u32),
                        .sources = sources,
                    } };
                },
                .report_v3 => blk: {
                    if (hasAnyQueryOnlyOption(values)) {
                        return invalidArguments(
                            ctx,
                            json,
                            "query options are not valid for report-v3",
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
                    break :blk .{ .report_v3 = .{
                        .records = records,
                    } };
                },
                .report_v1, .report_v2, .leave_v2 => blk: {
                    if (hasNonGroupQueryOption(values)) {
                        return invalidArguments(
                            ctx,
                            json,
                            "query-only options are not valid for legacy report/leave",
                        );
                    }
                    if (values.moreTokens().len != 0) {
                        return invalidArguments(
                            ctx,
                            json,
                            "legacy report/leave does not accept trailing items",
                        );
                    }
                    if (!isIpv4Multicast(group)) {
                        return invalidArguments(
                            ctx,
                            json,
                            "legacy report/leave group must be multicast",
                        );
                    }
                    const value: igmp.LegacyMessage = .{ .group_address = group };
                    break :blk if (choice == .report_v1)
                        igmp.Message{ .report_v1 = value }
                    else if (choice == .report_v2)
                        igmp.Message{ .report_v2 = value }
                    else
                        igmp.Message{ .leave_v2 = value };
                },
            };

            const bytes = igmp.encode(ctx.allocator, message, .{}) catch |encode_error| {
                return reportBuildError(ctx, json, encode_error);
            };
            defer ctx.allocator.free(bytes);
            var decoded = igmp.decode(ctx.allocator, bytes, .{}) catch |decode_error| {
                return reportIgmpError(ctx, json, "invalid_igmp", decode_error);
            };
            defer decoded.deinit(ctx.allocator);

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
                    igmp.checksumValid(bytes),
                );
                try common.writeTextLine(ctx.stdout, text);
            } else {
                const text = igmp.formatMessage(ctx.allocator, decoded) catch |format_error| {
                    return reportIgmpError(ctx, json, "invalid_igmp", format_error);
                };
                try ctx.stdout.writeAll(text);
                try ctx.stdout.print("wrote {d} bytes to {s}\n", .{ bytes.len, output });
            }
            return 0;
        },
    }
}

fn hasAnyQueryOnlyOption(values: *const nz_arg.ParsedArgs) bool {
    if (values.isset('r') or values.isset('g') or values.isset('s') or
        values.isset('q') or values.isset('i') or values.isset('f'))
    {
        return true;
    }
    return false;
}

fn hasNonGroupQueryOption(values: *const nz_arg.ParsedArgs) bool {
    return values.isset('r') or values.isset('s') or
        values.isset('q') or values.isset('i') or values.isset('f');
}

fn parseMessageChoice(text: []const u8) ?MessageChoice {
    if (std.mem.startsWith(u8, text, "0x") or
        std.mem.startsWith(u8, text, "0X"))
    {
        const number = std.fmt.parseInt(u8, text[2..], 16) catch return null;
        return switch (number) {
            0x11 => .query_v3,
            0x12 => .report_v1,
            0x16 => .report_v2,
            0x17 => .leave_v2,
            0x22 => .report_v3,
            else => null,
        };
    }
    if (std.fmt.parseInt(u8, text, 10)) |number| {
        return switch (number) {
            17 => .query_v3,
            18 => .report_v1,
            22 => .report_v2,
            23 => .leave_v2,
            34 => .report_v3,
            else => null,
        };
    } else |_| {}

    if (equalsAny(text, &.{ "query", "query-v3", "query_v3", "v3-query" })) {
        return .query_v3;
    }
    if (equalsAny(text, &.{ "query-v1", "query_v1", "v1-query" })) return .query_v1;
    if (equalsAny(text, &.{ "query-v2", "query_v2", "v2-query" })) return .query_v2;
    if (equalsAny(text, &.{ "report", "report-v3", "report_v3", "v3-report" })) {
        return .report_v3;
    }
    if (equalsAny(text, &.{ "report-v1", "report_v1", "v1-report" })) {
        return .report_v1;
    }
    if (equalsAny(text, &.{ "report-v2", "report_v2", "v2-report" })) {
        return .report_v2;
    }
    if (equalsAny(text, &.{ "leave", "leave-v2", "leave_v2", "v2-leave" })) {
        return .leave_v2;
    }
    return null;
}

fn equalsAny(text: []const u8, choices: []const []const u8) bool {
    for (choices) |choice| {
        if (std.ascii.eqlIgnoreCase(text, choice)) return true;
    }
    return false;
}

fn validQueryGroup(group: Ipv4Address) bool {
    return group.eql(Ipv4Address.unspecified()) or isIpv4Multicast(group);
}

fn isIpv4Multicast(address: Ipv4Address) bool {
    return (address.octets[0] & 0xF0) == 0xE0;
}

fn isValidSource(address: Ipv4Address) bool {
    return !address.eql(Ipv4Address.unspecified()) and !isIpv4Multicast(address);
}

fn parseIpv4Sources(
    ctx: *RunCtx,
    json: bool,
    tokens: []const []const u8,
) error{ OutOfMemory, WriteFailed, InvalidArguments }![]Ipv4Address {
    if (tokens.len > default_limits.max_sources_per_message) {
        _ = try invalidArguments(ctx, json, "source list exceeds resource limit");
        return error.InvalidArguments;
    }
    const sources = ctx.allocator.alloc(Ipv4Address, tokens.len) catch {
        return error.OutOfMemory;
    };
    var keep = false;
    defer if (!keep) ctx.allocator.free(sources);
    for (tokens, 0..) |token, index| {
        const address = Ipv4Address.parse(token) catch {
            _ = try invalidArguments(ctx, json, "query sources must be IPv4 addresses");
            return error.InvalidArguments;
        };
        if (!isValidSource(address)) {
            _ = try invalidArguments(ctx, json, "query source must be unicast IPv4");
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
) error{ OutOfMemory, WriteFailed, InvalidArguments }![]igmp.GroupRecord {
    if (tokens.len > default_limits.max_records) {
        _ = try invalidArguments(ctx, json, "record count exceeds resource limit");
        return error.InvalidArguments;
    }
    const records = ctx.allocator.alloc(igmp.GroupRecord, tokens.len) catch {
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
        if (!isIpv4Multicast(records[index].multicast_address)) {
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
) error{ InvalidParameter, OutOfMemory }!igmp.GroupRecord {
    var fields = std.mem.splitScalar(u8, text, '|');
    const type_text = fields.next() orelse return error.InvalidParameter;
    const group_text = fields.next() orelse return error.InvalidParameter;
    const sources_text = fields.next() orelse return error.InvalidParameter;
    if (fields.next() != null or type_text.len == 0 or group_text.len == 0) {
        return error.InvalidParameter;
    }
    const record_type = RecordType.parse(type_text) orelse return error.InvalidParameter;
    const group = Ipv4Address.parse(group_text) catch return error.InvalidParameter;

    var sources: std.ArrayList(Ipv4Address) = .empty;
    errdefer sources.deinit(allocator);
    if (sources_text.len != 0) {
        var iterator = std.mem.splitScalar(u8, sources_text, ';');
        while (iterator.next()) |source_text| {
            if (source_text.len == 0) return error.InvalidParameter;
            const source = Ipv4Address.parse(source_text) catch return error.InvalidParameter;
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
    storage: []igmp.GroupRecord,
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
    message: igmp.Message,
    checksum_valid: bool,
) error{ OutOfMemory, WriteFailed }![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.igmp_contract);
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
    try writeChecksumFields(&json, message.storedChecksum(), checksum_valid);
    try writeMessageFields(&json, ctx.allocator, message);
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn writeChecksumFields(
    json: *std.json.Stringify,
    value: ?u16,
    valid: bool,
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
    try json.write(valid);
}

fn writeMessageFields(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    message: igmp.Message,
) error{ OutOfMemory, WriteFailed }!void {
    switch (message) {
        .query_v1, .query_v2 => |query| {
            try json.objectField("query");
            try json.beginObject();
            try json.objectField("max_response_code");
            try json.write(query.code);
            try writeIpv4Field(json, allocator, "group_address", query.group_address);
            if (message == .query_v2) {
                try json.objectField("max_response_time_tenths");
                try json.write(membership.decodeCode8(query.code));
            }
            try json.objectField("additional_data_hex");
            try common.writeHex(json, allocator, query.additional_data);
            try json.endObject();
        },
        .query_v3 => |query| {
            try json.objectField("query");
            try json.beginObject();
            try json.objectField("max_response_code");
            try json.write(query.max_response_code);
            try json.objectField("max_response_time_tenths");
            try json.write(membership.decodeCode8(
                query.max_response_code,
            ));
            try writeIpv4Field(json, allocator, "group_address", query.group_address);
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
            try writeIpv4ArrayField(json, allocator, "sources", query.sources);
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
        .report_v1, .report_v2, .leave_v2 => |report| {
            try json.objectField("report");
            try json.beginObject();
            try json.objectField("code");
            try json.write(report.code);
            try writeIpv4Field(json, allocator, "group_address", report.group_address);
            try json.objectField("additional_data_hex");
            try common.writeHex(json, allocator, report.additional_data);
            try json.endObject();
        },
        .report_v3 => |report| {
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
                try writeIpv4Field(
                    json,
                    allocator,
                    "multicast_address",
                    record.multicast_address,
                );
                try writeIpv4ArrayField(json, allocator, "sources", record.sources);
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

fn writeIpv4Field(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    field: []const u8,
    address: Ipv4Address,
) error{ OutOfMemory, WriteFailed }!void {
    try json.objectField(field);
    const text = try std.fmt.allocPrint(allocator, "{d}.{d}.{d}.{d}", .{
        address.octets[0],
        address.octets[1],
        address.octets[2],
        address.octets[3],
    });
    defer allocator.free(text);
    try json.write(text);
}

fn writeIpv4ArrayField(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    field: []const u8,
    addresses: []const Ipv4Address,
) error{ OutOfMemory, WriteFailed }!void {
    try json.objectField(field);
    try json.beginArray();
    for (addresses) |address| {
        const text = try std.fmt.allocPrint(allocator, "{d}.{d}.{d}.{d}", .{
            address.octets[0],
            address.octets[1],
            address.octets[2],
            address.octets[3],
        });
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
        try json.write(membership.validateExtensions(
            data,
            .{},
        ) != null);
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

fn reportIgmpError(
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
        "invalid IGMP wire data or resource limit exceeded",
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
    return invalidArguments(ctx, json, "IGMP message fields violate wire constraints");
}

fn boolText(value: bool) []const u8 {
    return if (value) "true" else "false";
}
