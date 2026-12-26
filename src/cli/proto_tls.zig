//! `nz proto tls`：明文 TLS 握手元数据解析。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const contract = @import("contract.zig");
const common = @import("proto_common.zig");
const runtime = @import("runtime.zig");

const Fail = runtime.Fail;
const RunCtx = runtime.RunCtx;
const tls = nz_net.pkt.tls;

const command_name = "nz proto tls";
const usage =
    "Usage: nz proto tls <command> [options]\n" ++
    "Commands: parse, help\n";
const parse_usage =
    "Usage: nz proto tls parse --input FILE [--json]\n";

const parse_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('i', "input", "input TLS record stream file"),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.tls.v1 JSON"),
};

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
                .limited((tls.Limits{}).max_input_bytes),
            ) catch |read_error| {
                if (read_error == error.OutOfMemory) return error.OutOfMemory;
                return common.reportError(
                    ctx,
                    command_name,
                    json,
                    if (read_error == error.StreamTooLong) "invalid_tls" else "io_error",
                    if (read_error == error.StreamTooLong)
                        "input exceeds TLS metadata size limit"
                    else
                        "cannot read input file",
                    1,
                );
            };
            defer ctx.allocator.free(data);
            var decoded = tls.decode(ctx.allocator, data, .{}) catch |decode_error| {
                return reportTlsError(ctx, json, decode_error);
            };
            defer decoded.deinit();

            if (json) {
                const text = try decodeJson(ctx, input, &decoded);
                try common.writeTextLine(ctx.stdout, text);
            } else {
                try writeHuman(ctx, input, &decoded);
            }
            return 0;
        },
    }
}

fn writeHuman(
    ctx: *RunCtx,
    input: []const u8,
    decoded: *const tls.Decoded,
) error{ OutOfMemory, WriteFailed }!void {
    try ctx.stdout.print(
        "tls input={s} records={d} handshakes={d} alerts={d}\n",
        .{ input, decoded.records.len, decoded.messages.len, decoded.alerts.len },
    );
    for (decoded.records, 0..) |record, index| {
        const version: tls.ProtocolVersion = @fromBackingInt(record.legacy_version);
        try ctx.stdout.print(
            "record #{d} type={s} legacy_version={s} (0x{x:0>4}) len={d}\n",
            .{
                index,
                record.content_type.name(),
                version.name(),
                record.legacy_version,
                record.length,
            },
        );
    }
    for (decoded.messages) |message| {
        switch (message) {
            .client_hello => |hello| {
                const alpn_text = try joinedStrings(ctx.allocator, hello.alpn_protocols);
                defer if (hello.alpn_protocols.len != 0) ctx.allocator.free(alpn_text);
                const version: tls.ProtocolVersion = @fromBackingInt(hello.legacy_version);
                try ctx.stdout.print(
                    "client-hello legacy_version={s} sni={s} alpn={s} ciphers={d} extensions={d}\n",
                    .{
                        version.name(),
                        if (hello.server_name) |name| name else "-",
                        alpn_text,
                        hello.cipher_suites.len,
                        hello.extensions.len,
                    },
                );
            },
            .server_hello => |hello| {
                const version: tls.ProtocolVersion = @fromBackingInt(
                    hello.supported_version orelse hello.legacy_version,
                );
                try ctx.stdout.print(
                    "server-hello version={s} cipher=0x{x:0>4} alpn={s} extensions={d}\n",
                    .{
                        version.name(),
                        hello.cipher_suite,
                        hello.alpn_protocol orelse "-",
                        hello.extensions.len,
                    },
                );
            },
            .certificates => |certificates| {
                try ctx.stdout.print("certificate-chain count={d}\n", .{certificates.len});
                for (certificates) |certificate| {
                    const digest = std.fmt.bytesToHex(
                        certificate.der_sha256,
                        .lower,
                    );
                    try ctx.stdout.print(
                        "  cert cn={s} key={s} sha256={s}\n",
                        .{
                            certificate.common_name orelse "-",
                            certificate.public_key_algorithm orelse "unknown",
                            &digest,
                        },
                    );
                }
            },
            .other => |other| {
                const kind: tls.HandshakeType = @fromBackingInt(other.kind);
                try ctx.stdout.print(
                    "handshake kind={s} len={d}\n",
                    .{ kind.name(), other.length },
                );
            },
        }
    }
    for (decoded.alerts) |alert| {
        try ctx.stdout.print(
            "alert level={d} description={d}\n",
            .{ alert.level, alert.description },
        );
    }
}

fn decodeJson(
    ctx: *RunCtx,
    input: []const u8,
    decoded: *const tls.Decoded,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.tls_contract);
    try json.objectField("data");
    try json.beginObject();
    try json.objectField("input");
    try json.write(input);
    try json.objectField("record_count");
    try json.write(decoded.records.len);
    try json.objectField("handshake_count");
    try json.write(decoded.messages.len);
    try json.objectField("alert_count");
    try json.write(decoded.alerts.len);
    try json.objectField("records");
    try json.beginArray();
    for (decoded.records) |record| {
        try json.beginObject();
        try json.objectField("offset");
        try json.write(record.offset);
        try json.objectField("content_type");
        try json.write(record.content_type.name());
        try json.objectField("legacy_version");
        try json.write(record.legacy_version);
        try json.objectField("length");
        try json.write(record.length);
        try json.endObject();
    }
    try json.endArray();
    try json.objectField("handshakes");
    try json.beginArray();
    for (decoded.messages) |message| {
        try writeHandshakeJson(&json, ctx.allocator, message);
    }
    try json.endArray();
    try json.objectField("alerts");
    try json.beginArray();
    for (decoded.alerts) |alert| {
        try json.beginObject();
        try json.objectField("level");
        try json.write(alert.level);
        try json.objectField("description");
        try json.write(alert.description);
        try json.endObject();
    }
    try json.endArray();
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn writeHandshakeJson(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    message: tls.Handshake,
) !void {
    try json.beginObject();
    switch (message) {
        .client_hello => |hello| {
            try json.objectField("kind");
            try json.write("client_hello");
            try json.objectField("legacy_version");
            try json.write(hello.legacy_version);
            try json.objectField("random_hex");
            try common.writeHex(json, allocator, &hello.random);
            try json.objectField("session_id_len");
            try json.write(hello.session_id.len);
            try json.objectField("cipher_suites");
            try writeU16Array(json, hello.cipher_suites);
            try json.objectField("supported_versions");
            try writeU16Array(json, hello.supported_versions);
            try json.objectField("server_name");
            if (hello.server_name) |name| try json.write(name) else try json.write(null);
            try json.objectField("alpn");
            try writeStringArray(json, hello.alpn_protocols);
            try json.objectField("supported_groups");
            try writeU16Array(json, hello.supported_groups);
            try json.objectField("signature_algorithms");
            try writeU16Array(json, hello.signature_algorithms);
            try json.objectField("key_share_groups");
            try writeU16Array(json, hello.key_share_groups);
            try json.objectField("extensions");
            try writeExtensionsJson(json, hello.extensions);
        },
        .server_hello => |hello| {
            try json.objectField("kind");
            try json.write("server_hello");
            try json.objectField("legacy_version");
            try json.write(hello.legacy_version);
            try json.objectField("supported_version");
            if (hello.supported_version) |value| try json.write(value) else try json.write(null);
            try json.objectField("random_hex");
            try common.writeHex(json, allocator, &hello.random);
            try json.objectField("session_id_len");
            try json.write(hello.session_id.len);
            try json.objectField("cipher_suite");
            try json.write(hello.cipher_suite);
            try json.objectField("compression_method");
            try json.write(hello.compression_method);
            try json.objectField("key_share_group");
            if (hello.key_share_group) |group| try json.write(group) else try json.write(null);
            try json.objectField("alpn_protocol");
            if (hello.alpn_protocol) |protocol| try json.write(protocol) else try json.write(null);
            try json.objectField("pre_shared_key_selected");
            try json.write(hello.pre_shared_key_selected);
            try json.objectField("extensions");
            try writeExtensionsJson(json, hello.extensions);
        },
        .certificates => |certificates| {
            try json.objectField("kind");
            try json.write("certificate");
            try json.objectField("certificates");
            try json.beginArray();
            for (certificates) |certificate| {
                try json.beginObject();
                try json.objectField("sha256");
                const digest = std.fmt.bytesToHex(certificate.der_sha256, .lower);
                try json.write(&digest);
                try json.objectField("common_name");
                if (certificate.common_name) |name| try json.write(name) else try json.write(null);
                try json.objectField("not_before");
                if (certificate.not_before) |value| try json.write(value) else try json.write(null);
                try json.objectField("not_after");
                if (certificate.not_after) |value| try json.write(value) else try json.write(null);
                try json.objectField("public_key_algorithm");
                if (certificate.public_key_algorithm) |algorithm|
                    try json.write(algorithm)
                else
                    try json.write(null);
                try json.endObject();
            }
            try json.endArray();
        },
        .other => |other| {
            try json.objectField("kind");
            try json.write("other");
            try json.objectField("type");
            try json.write(other.kind);
            try json.objectField("length");
            try json.write(other.length);
        },
    }
    try json.endObject();
}

fn writeExtensionsJson(
    json: *std.json.Stringify,
    extensions: []const tls.Extension,
) !void {
    try json.beginArray();
    for (extensions) |extension| {
        try json.beginObject();
        try json.objectField("type");
        try json.write(extension.kind);
        try json.objectField("name");
        try json.write(extension.name);
        try json.objectField("length");
        try json.write(extension.length);
        try json.endObject();
    }
    try json.endArray();
}

fn writeU16Array(json: *std.json.Stringify, values: []const u16) !void {
    try json.beginArray();
    for (values) |value| try json.write(value);
    try json.endArray();
}

fn writeStringArray(json: *std.json.Stringify, values: []const []const u8) !void {
    try json.beginArray();
    for (values) |value| try json.write(value);
    try json.endArray();
}

fn joinedStrings(
    allocator: std.mem.Allocator,
    values: []const []const u8,
) error{ OutOfMemory, WriteFailed }![]const u8 {
    if (values.len == 0) return "-";
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    for (values, 0..) |value, index| {
        if (index != 0) try out.writer.writeByte(',');
        try out.writer.writeAll(value);
    }
    return out.toOwnedSlice();
}

fn reportTlsError(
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
    return common.reportError(
        ctx,
        command_name,
        json,
        "invalid_tls",
        "invalid TLS record or handshake metadata",
        1,
    );
}
