//! `nz proto doh`：DNS over HTTPS（RFC 8484）HTTP/1.1 消息解析与构造。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const contract = @import("contract.zig");
const common = @import("proto_common.zig");
const runtime = @import("runtime.zig");

const Fail = runtime.Fail;
const RunCtx = runtime.RunCtx;
const dns = nz_net.pkt.dns;
const doh = nz_net.pkt.doh;

const command_name = "nz proto doh";
const usage =
    "Usage: nz proto doh <command> [options]\n" ++
    "Commands: parse, build, help\n";
const parse_usage =
    "Usage: nz proto doh parse --input HTTPFILE [--json]\n";
const build_usage =
    "Usage: nz proto doh build --method get|post --host HOST --input DNSFILE --output HTTPFILE [--path PATH] [--json]\n";

const parse_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('i', "input", "input HTTP/1.1 DoH request or response file"),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.doh.v1 JSON"),
};

const build_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('m', "method", "DoH method: get or post"),
    nz_arg.ArgSpec.requiredString('H', "host", "HTTP Host header value"),
    nz_arg.ArgSpec.requiredString('i', "input", "input raw DNS message file"),
    nz_arg.ArgSpec.requiredString('o', "output", "output HTTP/1.1 DoH request file"),
    nz_arg.ArgSpec.optionalString('p', "path", "DoH endpoint path", doh.default_path),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.doh.v1 JSON"),
};

/// 执行 `nz proto doh` 子命令。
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
            const limits: doh.Limits = .{};
            const data = std.Io.Dir.cwd().readFileAlloc(
                ctx.io,
                input,
                ctx.allocator,
                .limited(limits.max_header_bytes + limits.max_body_bytes + 4),
            ) catch |read_error| {
                return reportDohReadError(ctx, json, read_error);
            };
            defer ctx.allocator.free(data);

            var decoded = doh.decodeMessage(ctx.allocator, data, limits) catch |decode_error| {
                return reportDohError(ctx, json, decode_error);
            };
            defer decoded.deinit();
            const dns_message = switch (decoded) {
                .request => |value| value.dns_message,
                .response => |value| value.dns_message,
            };
            const header = dns.DnsHeader.decode(dns_message) catch {
                return reportDohError(ctx, json, error.InvalidParameter);
            };

            if (json) {
                const text = try messageJson(
                    ctx,
                    input,
                    data.len,
                    &decoded,
                    header,
                );
                try common.writeTextLine(ctx.stdout, text);
            } else {
                try writeHuman(ctx, input, data.len, &decoded, header);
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
            const method = parseMethod(values.getString('m').?) orelse {
                return common.reportError(
                    ctx,
                    command_name,
                    json,
                    "invalid_arguments",
                    "method must be get or post",
                    2,
                );
            };
            const host = values.getString('H').?;
            const input = values.getString('i').?;
            const output = values.getString('o').?;
            const path = values.getString('p').?;
            const message = std.Io.Dir.cwd().readFileAlloc(
                ctx.io,
                input,
                ctx.allocator,
                .limited(doh.max_dns_message_len),
            ) catch |read_error| {
                return reportDohReadError(ctx, json, read_error);
            };
            defer ctx.allocator.free(message);

            var packet = dns.DecodedPacket.decode(ctx.allocator, message) catch {
                return common.reportError(
                    ctx,
                    command_name,
                    json,
                    "invalid_doh",
                    "invalid DNS message",
                    1,
                );
            };
            defer packet.deinit();

            const request = doh.encodeRequest(ctx.allocator, .{
                .method = method,
                .host = host,
                .path = path,
                .dns_message = message,
            }) catch |encode_error| {
                return reportDohError(ctx, json, encode_error);
            };
            defer ctx.allocator.free(request);
            std.Io.Dir.cwd().writeFile(ctx.io, .{
                .sub_path = output,
                .data = request,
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
                const text = try buildJson(
                    ctx,
                    output,
                    request.len,
                    method,
                    packet.header,
                    message.len,
                );
                try common.writeTextLine(ctx.stdout, text);
            } else {
                try ctx.stdout.print(
                    "doh output={s} method={s} bytes={d} dns_bytes={d} id=0x{x:0>4}\n",
                    .{
                        output,
                        method.text(),
                        request.len,
                        message.len,
                        packet.header.id,
                    },
                );
            }
            return 0;
        },
    }
}

fn parseMethod(text: []const u8) ?doh.Method {
    if (std.ascii.eqlIgnoreCase(text, "get")) return .get;
    if (std.ascii.eqlIgnoreCase(text, "post")) return .post;
    return null;
}

fn messageJson(
    ctx: *RunCtx,
    input: []const u8,
    bytes: usize,
    decoded: *const doh.DecodedMessage,
    header: dns.DnsHeader,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.doh_contract);
    try json.objectField("data");
    try json.beginObject();
    try json.objectField("input");
    try json.write(input);
    try json.objectField("bytes");
    try json.write(bytes);
    switch (decoded.*) {
        .request => |value| {
            try json.objectField("kind");
            try json.write("request");
            try json.objectField("method");
            try json.write(value.method.text());
            try json.objectField("target");
            try json.write(value.target);
            try json.objectField("dns_message_bytes");
            try json.write(value.dns_message.len);
        },
        .response => |value| {
            try json.objectField("kind");
            try json.write("response");
            try json.objectField("status_code");
            try json.write(value.status_code);
            try json.objectField("dns_message_bytes");
            try json.write(value.dns_message.len);
        },
    }
    try writeDnsHeaderJson(&json, header);
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn buildJson(
    ctx: *RunCtx,
    output: []const u8,
    bytes: usize,
    method: doh.Method,
    header: dns.DnsHeader,
    dns_message_bytes: usize,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.doh_contract);
    try json.objectField("data");
    try json.beginObject();
    try json.objectField("output");
    try json.write(output);
    try json.objectField("bytes");
    try json.write(bytes);
    try json.objectField("kind");
    try json.write("request");
    try json.objectField("method");
    try json.write(method.text());
    try json.objectField("dns_message_bytes");
    try json.write(dns_message_bytes);
    try writeDnsHeaderJson(&json, header);
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn writeDnsHeaderJson(json: *std.json.Stringify, header: dns.DnsHeader) !void {
    try json.objectField("dns_id");
    try json.write(header.id);
    try json.objectField("dns_is_response");
    try json.write(header.is_response);
    try json.objectField("dns_opcode");
    try json.write(header.opcode);
    try json.objectField("question_count");
    try json.write(header.question_count);
    try json.objectField("answer_count");
    try json.write(header.answer_count);
    try json.objectField("authority_count");
    try json.write(header.authority_count);
    try json.objectField("additional_count");
    try json.write(header.additional_count);
}

fn writeHuman(
    ctx: *RunCtx,
    input: []const u8,
    bytes: usize,
    decoded: *const doh.DecodedMessage,
    header: dns.DnsHeader,
) !void {
    switch (decoded.*) {
        .request => |value| {
            try ctx.stdout.print(
                "doh input={s} bytes={d} kind=request method={s} target={s} dns_bytes={d} id=0x{x:0>4} qd={d} an={d} ns={d} ar={d}\n",
                .{
                    input,
                    bytes,
                    value.method.text(),
                    value.target,
                    value.dns_message.len,
                    header.id,
                    header.question_count,
                    header.answer_count,
                    header.authority_count,
                    header.additional_count,
                },
            );
        },
        .response => |value| {
            try ctx.stdout.print(
                "doh input={s} bytes={d} kind=response status={d} dns_bytes={d} id=0x{x:0>4} qd={d} an={d} ns={d} ar={d}\n",
                .{
                    input,
                    bytes,
                    value.status_code,
                    value.dns_message.len,
                    header.id,
                    header.question_count,
                    header.answer_count,
                    header.authority_count,
                    header.additional_count,
                },
            );
        },
    }
}

fn reportDohReadError(
    ctx: *RunCtx,
    json: bool,
    read_error: anyerror,
) error{ OutOfMemory, WriteFailed }!i32 {
    if (read_error == error.OutOfMemory) return error.OutOfMemory;
    return common.reportError(
        ctx,
        command_name,
        json,
        if (read_error == error.StreamTooLong) "invalid_doh" else "io_error",
        if (read_error == error.StreamTooLong)
            "input exceeds DoH message size limit"
        else
            "cannot read input file",
        1,
    );
}

fn reportDohError(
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
        "invalid_doh",
        "invalid DoH HTTP/1.1 message or DNS payload",
        1,
    );
}
