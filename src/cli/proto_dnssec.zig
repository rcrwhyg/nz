//! `nz proto dnssec`：DNS/DNSSEC 记录解析与验证元数据展示。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const contract = @import("contract.zig");
const common = @import("proto_common.zig");
const runtime = @import("runtime.zig");

const Fail = runtime.Fail;
const RunCtx = runtime.RunCtx;
const dns = nz_net.pkt.dns;
const dnssec = nz_net.pkt.dnssec;

const command_name = "nz proto dnssec";
const usage =
    "Usage: nz proto dnssec <command> [options]\n" ++
    "Commands: parse, help\n";
const parse_usage =
    "Usage: nz proto dnssec parse --input FILE [--json]\n";
const max_message_bytes: usize = std.math.maxInt(u16);

const parse_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('i', "input", "input raw DNS message file"),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.dnssec.v1 JSON"),
};

const Entry = struct {
    section: []const u8,
    record: dns.ResourceRecord,
};

const Counts = struct {
    dnskey: usize = 0,
    ds: usize = 0,
    rrsig: usize = 0,
    nsec: usize = 0,
    nsec3: usize = 0,
    nsec3param: usize = 0,
};

/// 执行 `nz proto dnssec` 子命令。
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
                .limited(max_message_bytes),
            ) catch |read_error| {
                if (read_error == error.OutOfMemory) return error.OutOfMemory;
                return common.reportError(
                    ctx,
                    command_name,
                    json,
                    if (read_error == error.StreamTooLong) "invalid_dnssec" else "io_error",
                    if (read_error == error.StreamTooLong)
                        "input exceeds DNS message size limit"
                    else
                        "cannot read input file",
                    1,
                );
            };
            defer ctx.allocator.free(data);

            var arena_state = std.heap.ArenaAllocator.init(ctx.allocator);
            defer arena_state.deinit();
            const arena = arena_state.allocator();
            var packet = dns.DecodedPacket.decode(arena, data) catch |decode_error| {
                return reportDnssecError(ctx, json, decode_error);
            };
            defer packet.deinit();

            var entries: std.ArrayList(Entry) = .empty;
            defer entries.deinit(arena);
            var counts: Counts = .{};
            collectEntries(
                arena,
                &entries,
                "answer",
                packet.answers.items,
                &counts,
            ) catch |collect_error| return reportDnssecError(ctx, json, collect_error);
            collectEntries(
                arena,
                &entries,
                "authority",
                packet.authorities.items,
                &counts,
            ) catch |collect_error| return reportDnssecError(ctx, json, collect_error);
            collectEntries(
                arena,
                &entries,
                "additional",
                packet.additionals.items,
                &counts,
            ) catch |collect_error| return reportDnssecError(ctx, json, collect_error);

            if (json) {
                const text = decodeJson(
                    ctx,
                    arena,
                    input,
                    data.len,
                    &packet,
                    entries.items,
                    counts,
                ) catch |json_error| return reportDnssecError(ctx, json, json_error);
                try common.writeTextLine(ctx.stdout, text);
            } else {
                writeHuman(
                    ctx,
                    arena,
                    input,
                    data.len,
                    &packet,
                    entries.items,
                    counts,
                ) catch |human_error| return reportDnssecError(ctx, json, human_error);
            }
            return 0;
        },
    }
}

fn collectEntries(
    allocator: std.mem.Allocator,
    entries: *std.ArrayList(Entry),
    section: []const u8,
    records: []const dns.ResourceRecord,
    counts: *Counts,
) error{ OutOfMemory, InvalidParameter, NotImplemented, NotAvailable, RouteNotFound, NotInitialized, System, UserDefined, DataEnded }!void {
    for (records) |record| {
        switch (record.record_type) {
            .dnskey => counts.dnskey += 1,
            .ds => counts.ds += 1,
            .rrsig => counts.rrsig += 1,
            .nsec => counts.nsec += 1,
            .nsec3 => counts.nsec3 += 1,
            .nsec3param => counts.nsec3param += 1,
            else => continue,
        }
        entries.append(allocator, .{
            .section = section,
            .record = record,
        }) catch return error.OutOfMemory;
    }
}

fn decodeJson(
    ctx: *RunCtx,
    allocator: std.mem.Allocator,
    input: []const u8,
    message_bytes: usize,
    packet: *const dns.DecodedPacket,
    entries: []const Entry,
    counts: Counts,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.dnssec_contract);
    try json.objectField("data");
    try json.beginObject();
    try json.objectField("input");
    try json.write(input);
    try json.objectField("message_bytes");
    try json.write(message_bytes);
    try json.objectField("id");
    try json.write(packet.header.id);
    try json.objectField("is_response");
    try json.write(packet.header.is_response);
    try json.objectField("record_count");
    try json.write(entries.len);
    try json.objectField("counts");
    try json.beginObject();
    try json.objectField("dnskey");
    try json.write(counts.dnskey);
    try json.objectField("ds");
    try json.write(counts.ds);
    try json.objectField("rrsig");
    try json.write(counts.rrsig);
    try json.objectField("nsec");
    try json.write(counts.nsec);
    try json.objectField("nsec3");
    try json.write(counts.nsec3);
    try json.objectField("nsec3param");
    try json.write(counts.nsec3param);
    try json.endObject();
    try json.objectField("records");
    try json.beginArray();
    for (entries) |entry| {
        try writeRecordJson(
            &json,
            allocator,
            packet,
            entry,
        );
    }
    try json.endArray();
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn writeRecordJson(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    packet: *const dns.DecodedPacket,
    entry: Entry,
) !void {
    const rdata = packet.rdata(entry.record);
    try json.beginObject();
    try json.objectField("section");
    try json.write(entry.section);
    try json.objectField("owner");
    try json.write(entry.record.name);
    try json.objectField("ttl");
    try json.write(entry.record.ttl);
    try json.objectField("type");
    try json.write(recordTypeName(entry.record.record_type));
    try writeSpecificRecordJson(json, allocator, entry.record.record_type, rdata);
    try json.endObject();
}

fn writeSpecificRecordJson(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    record_type: dns.RecordType,
    rdata: []const u8,
) !void {
    switch (record_type) {
        .dnskey => {
            const value = try dnssec.decodeDnskey(rdata);
            try json.objectField("flags");
            try json.write(value.flags);
            try json.objectField("protocol");
            try json.write(value.protocol);
            try json.objectField("algorithm");
            try json.write(value.algorithm.asU8());
            try json.objectField("algorithm_name");
            try json.write(value.algorithm.name());
            try json.objectField("algorithm_supported");
            try json.write(value.algorithm.validationSupported());
            try json.objectField("key_tag");
            try json.write(dnssec.keyTag(rdata));
            try json.objectField("public_key_hex");
            try common.writeHex(json, allocator, value.public_key);
        },
        .ds => {
            const value = try dnssec.decodeDs(rdata);
            try json.objectField("key_tag");
            try json.write(value.key_tag);
            try json.objectField("algorithm");
            try json.write(value.algorithm.asU8());
            try json.objectField("algorithm_name");
            try json.write(value.algorithm.name());
            try json.objectField("algorithm_supported");
            try json.write(value.algorithm.validationSupported());
            try json.objectField("digest_type");
            try json.write(value.digest_type.asU8());
            try json.objectField("digest_name");
            try json.write(value.digest_type.name());
            try json.objectField("digest_supported");
            try json.write(value.digest_type.validationSupported());
            try json.objectField("digest_hex");
            try common.writeHex(json, allocator, value.digest);
        },
        .rrsig => {
            var value = try dnssec.decodeRrsig(allocator, rdata, .{});
            defer value.deinit(allocator);
            try json.objectField("type_covered");
            try json.write(value.type_covered.asU16());
            try json.objectField("type_covered_name");
            try json.write(recordTypeName(value.type_covered));
            try json.objectField("algorithm");
            try json.write(value.algorithm.asU8());
            try json.objectField("algorithm_name");
            try json.write(value.algorithm.name());
            try json.objectField("algorithm_supported");
            try json.write(value.algorithm.validationSupported());
            try json.objectField("labels");
            try json.write(value.labels);
            try json.objectField("original_ttl");
            try json.write(value.original_ttl);
            try json.objectField("expiration");
            try json.write(value.expiration);
            try json.objectField("inception");
            try json.write(value.inception);
            try json.objectField("key_tag");
            try json.write(value.key_tag);
            try json.objectField("signer_name");
            try json.write(value.signer_name);
            try json.objectField("signature_bytes");
            try json.write(value.signature.len);
            try json.objectField("signature_hex");
            try common.writeHex(json, allocator, value.signature);
        },
        .nsec => {
            var value = try dnssec.decodeNsec(allocator, rdata, .{});
            defer value.deinit(allocator);
            try json.objectField("next_domain");
            try json.write(value.next_domain_name);
            try json.objectField("bitmap_hex");
            try common.writeHex(json, allocator, value.bitmap.bytes);
            try json.objectField("types");
            try writeBitmapTypesJson(json, value.bitmap);
        },
        .nsec3 => {
            const value = try dnssec.decodeNsec3(rdata, .{});
            try json.objectField("hash_algorithm");
            try json.write(value.hash_algorithm);
            try json.objectField("flags");
            try json.write(value.flags);
            try json.objectField("iterations");
            try json.write(value.iterations);
            try json.objectField("salt_hex");
            try common.writeHex(json, allocator, value.salt);
            try json.objectField("next_hashed_owner_hex");
            try common.writeHex(json, allocator, value.next_hashed_owner);
            try json.objectField("bitmap_hex");
            try common.writeHex(json, allocator, value.bitmap.bytes);
            try json.objectField("types");
            try writeBitmapTypesJson(json, value.bitmap);
        },
        .nsec3param => {
            const value = try dnssec.decodeNsec3Param(rdata);
            try json.objectField("hash_algorithm");
            try json.write(value.hash_algorithm);
            try json.objectField("flags");
            try json.write(value.flags);
            try json.objectField("iterations");
            try json.write(value.iterations);
            try json.objectField("salt_hex");
            try common.writeHex(json, allocator, value.salt);
        },
        else => return error.InvalidParameter,
    }
}

fn writeBitmapTypesJson(json: *std.json.Stringify, bitmap: dnssec.TypeBitmap) !void {
    try json.beginArray();
    for (knownTypes) |item| {
        if (bitmap.contains(item.value)) try json.write(item.name);
    }
    try json.endArray();
}

fn writeHuman(
    ctx: *RunCtx,
    allocator: std.mem.Allocator,
    input: []const u8,
    message_bytes: usize,
    packet: *const dns.DecodedPacket,
    entries: []const Entry,
    counts: Counts,
) !void {
    try ctx.stdout.print(
        "dnssec input={s} bytes={d} records={d} dnskey={d} ds={d} rrsig={d} nsec={d} nsec3={d} nsec3param={d}\n",
        .{
            input,
            message_bytes,
            entries.len,
            counts.dnskey,
            counts.ds,
            counts.rrsig,
            counts.nsec,
            counts.nsec3,
            counts.nsec3param,
        },
    );
    for (entries) |entry| {
        const rdata = packet.rdata(entry.record);
        switch (entry.record.record_type) {
            .dnskey => {
                const value = try dnssec.decodeDnskey(rdata);
                try ctx.stdout.print(
                    "dnskey owner={s} key_tag={d} flags={d} protocol={d} algorithm={s}({d}) supported={s} key_bytes={d}\n",
                    .{
                        entry.record.name,
                        dnssec.keyTag(rdata),
                        value.flags,
                        value.protocol,
                        value.algorithm.name(),
                        value.algorithm.asU8(),
                        boolText(value.algorithm.validationSupported()),
                        value.public_key.len,
                    },
                );
            },
            .ds => {
                const value = try dnssec.decodeDs(rdata);
                try ctx.stdout.print(
                    "ds owner={s} key_tag={d} algorithm={s}({d}) digest={s}({d}) supported={s} digest_bytes={d}\n",
                    .{
                        entry.record.name,
                        value.key_tag,
                        value.algorithm.name(),
                        value.algorithm.asU8(),
                        value.digest_type.name(),
                        value.digest_type.asU8(),
                        boolText(value.digest_type.validationSupported()),
                        value.digest.len,
                    },
                );
            },
            .rrsig => {
                var value = try dnssec.decodeRrsig(allocator, rdata, .{});
                defer value.deinit(allocator);
                try ctx.stdout.print(
                    "rrsig owner={s} covers={s}({d}) algorithm={s}({d}) key_tag={d} signer={s} labels={d} inception={d} expiration={d} signature_bytes={d}\n",
                    .{
                        entry.record.name,
                        recordTypeName(value.type_covered),
                        value.type_covered.asU16(),
                        value.algorithm.name(),
                        value.algorithm.asU8(),
                        value.key_tag,
                        value.signer_name,
                        value.labels,
                        value.inception,
                        value.expiration,
                        value.signature.len,
                    },
                );
            },
            .nsec => {
                var value = try dnssec.decodeNsec(allocator, rdata, .{});
                defer value.deinit(allocator);
                try ctx.stdout.print(
                    "nsec owner={s} next={s} types=",
                    .{ entry.record.name, value.next_domain_name },
                );
                try writeBitmapTypesHuman(ctx.stdout, value.bitmap);
                try ctx.stdout.writeByte('\n');
            },
            .nsec3 => {
                const value = try dnssec.decodeNsec3(rdata, .{});
                try ctx.stdout.print(
                    "nsec3 owner={s} hash={d} flags={d} iterations={d} salt_bytes={d} next_bytes={d} types=",
                    .{
                        entry.record.name,
                        value.hash_algorithm,
                        value.flags,
                        value.iterations,
                        value.salt.len,
                        value.next_hashed_owner.len,
                    },
                );
                try writeBitmapTypesHuman(ctx.stdout, value.bitmap);
                try ctx.stdout.writeByte('\n');
            },
            .nsec3param => {
                const value = try dnssec.decodeNsec3Param(rdata);
                try ctx.stdout.print(
                    "nsec3param owner={s} hash={d} flags={d} iterations={d} salt_bytes={d}\n",
                    .{
                        entry.record.name,
                        value.hash_algorithm,
                        value.flags,
                        value.iterations,
                        value.salt.len,
                    },
                );
            },
            else => {},
        }
    }
}

fn writeBitmapTypesHuman(writer: *std.Io.Writer, bitmap: dnssec.TypeBitmap) !void {
    var first = true;
    for (knownTypes) |item| {
        if (!bitmap.contains(item.value)) continue;
        if (!first) try writer.writeByte(',');
        first = false;
        try writer.writeAll(item.name);
    }
    if (first) try writer.writeByte('-');
}

const KnownType = struct {
    value: u16,
    name: []const u8,
};

const knownTypes = [_]KnownType{
    .{ .value = 1, .name = "A" },
    .{ .value = 2, .name = "NS" },
    .{ .value = 5, .name = "CNAME" },
    .{ .value = 6, .name = "SOA" },
    .{ .value = 12, .name = "PTR" },
    .{ .value = 15, .name = "MX" },
    .{ .value = 16, .name = "TXT" },
    .{ .value = 28, .name = "AAAA" },
    .{ .value = 33, .name = "SRV" },
    .{ .value = 43, .name = "DS" },
    .{ .value = 46, .name = "RRSIG" },
    .{ .value = 47, .name = "NSEC" },
    .{ .value = 48, .name = "DNSKEY" },
    .{ .value = 50, .name = "NSEC3" },
    .{ .value = 51, .name = "NSEC3PARAM" },
};

fn recordTypeName(record_type: dns.RecordType) []const u8 {
    const value = record_type.asU16();
    for (knownTypes) |item| {
        if (item.value == value) return item.name;
    }
    return "UNKNOWN";
}

fn boolText(value: bool) []const u8 {
    return if (value) "true" else "false";
}

fn reportDnssecError(
    ctx: *RunCtx,
    json: bool,
    e: anyerror,
) error{ OutOfMemory, WriteFailed }!i32 {
    if (e == error.WriteFailed) return error.WriteFailed;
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
        "invalid_dnssec",
        "invalid DNS or DNSSEC record",
        1,
    );
}
