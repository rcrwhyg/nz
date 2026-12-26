//! M4 现代化 `nz lab` 子命令：确定性场景、分析、过滤导出与时间轴回放。
//!
//! 参数统一走 `nz-arg` schema，执行与库测试共享 `nz_net.lab` 实现。

const std = @import("std");
const nz_arg = @import("nz_arg");
const nz_net = @import("nz_net");
const contract = @import("contract.zig");
const protocol = @import("protocol.zig");
const runtime = @import("runtime.zig");

const Fail = runtime.Fail;
const RunCtx = runtime.RunCtx;
const Limits = nz_net.lab.Limits;

const top_usage =
    "Usage: nz lab <command> [options]\n" ++
    "Commands: scenario, analyze, filter, replay, help\n";

const scenario_usage =
    "Usage: nz lab scenario --output FILE [options]\n";
const analyze_usage =
    "Usage: nz lab analyze --input FILE [options]\n";
const filter_usage =
    "Usage: nz lab filter --input FILE --output FILE [options]\n";
const replay_usage =
    "Usage: nz lab replay --input FILE [options]\n";

const scenario_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('o', "output", "output PCAPNG file"),
    nz_arg.ArgSpec.optionalString('s', "seed", "deterministic random seed", "1"),
    nz_arg.ArgSpec.optionalString(
        'P',
        "profile",
        "tcp-http|multicast|multicast-boundary|multicast-lmq",
        "tcp-http",
    ),
    nz_arg.ArgSpec.optionalU32('d', "drop", "droppable frames to drop", 1),
    nz_arg.ArgSpec.optionalU32('D', "delay-ms", "delay injected into one frame", 25),
    nz_arg.ArgSpec.optionalU32('u', "duplicate", "selected frame copies to duplicate", 1),
    nz_arg.ArgSpec.optionalU32('r', "reorder", "file-order swap operations", 1),
    nz_arg.ArgSpec.optionalU32('t', "truncate", "truncated capture copies", 1),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.lab.scenario.v1 JSON"),
    nz_arg.ArgSpec.optionalU32('F', "max-frames", "maximum frame count", 1_000_000),
    nz_arg.ArgSpec.optionalU32('B', "max-frame-bytes", "maximum frame size", 16 << 20),
    nz_arg.ArgSpec.optionalU32('L', "max-flows", "maximum analyzed flows", 1024),
    nz_arg.ArgSpec.optionalU32('S', "max-flow-bytes", "maximum TCP stream bytes", 4 << 20),
    nz_arg.ArgSpec.optionalU32('C', "max-cache-bytes", "maximum IP reassembly cache", 16 << 20),
    nz_arg.ArgSpec.optionalU32('M', "max-bytes", "maximum total capture bytes", 64 << 20),
};

const analyze_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('i', "input", "input PCAPNG file"),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.lab.analysis.v1 JSON"),
    nz_arg.ArgSpec.optionalU32('F', "max-frames", "maximum frame count", 1_000_000),
    nz_arg.ArgSpec.optionalU32('B', "max-frame-bytes", "maximum frame size", 16 << 20),
    nz_arg.ArgSpec.optionalU32('L', "max-flows", "maximum analyzed flows", 1024),
    nz_arg.ArgSpec.optionalU32('S', "max-flow-bytes", "maximum TCP stream bytes", 4 << 20),
    nz_arg.ArgSpec.optionalU32('C', "max-cache-bytes", "maximum IP reassembly cache", 16 << 20),
    nz_arg.ArgSpec.optionalU32('M', "max-bytes", "maximum total capture bytes", 64 << 20),
};

const filter_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('i', "input", "input PCAPNG file"),
    nz_arg.ArgSpec.requiredString('o', "output", "output PCAPNG file"),
    nz_arg.ArgSpec.optionalString('H', "host", "match client or server IP", null),
    nz_arg.ArgSpec.optionalU32('p', "port", "match client or server port", null),
    nz_arg.ArgSpec.optionalString('m', "method", "match HTTP request method", null),
    nz_arg.ArgSpec.optionalU32('c', "status", "match HTTP response status", null),
    nz_arg.ArgSpec.optionalString('P', "multicast-protocol", "match igmp|mld", null),
    nz_arg.ArgSpec.optionalString('G', "multicast-group", "match IGMP/MLD group IP", null),
    nz_arg.ArgSpec.optionalU32('T', "set-ttl", "rewrite IPv4 TTL / IPv6 hop-limit", null),
    nz_arg.ArgSpec.optionalU32('w', "set-window", "rewrite unfragmented TCP window", null),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit nz.lab.filter.v1 JSON"),
    nz_arg.ArgSpec.optionalU32('F', "max-frames", "maximum frame count", 1_000_000),
    nz_arg.ArgSpec.optionalU32('B', "max-frame-bytes", "maximum frame size", 16 << 20),
    nz_arg.ArgSpec.optionalU32('L', "max-flows", "maximum analyzed flows", 1024),
    nz_arg.ArgSpec.optionalU32('S', "max-flow-bytes", "maximum TCP stream bytes", 4 << 20),
    nz_arg.ArgSpec.optionalU32('C', "max-cache-bytes", "maximum IP reassembly cache", 16 << 20),
    nz_arg.ArgSpec.optionalU32('M', "max-bytes", "maximum total capture bytes", 64 << 20),
};

const replay_specs = [_]nz_arg.ArgSpec{
    nz_arg.ArgSpec.requiredString('i', "input", "input PCAPNG file"),
    nz_arg.ArgSpec.optionalBool('j', "json", "emit one nz.lab.replay.v1 JSON object"),
    nz_arg.ArgSpec.optionalBool('n', "ndjson", "emit one packet event per line"),
    nz_arg.ArgSpec.optionalU32('F', "max-frames", "maximum frame count", 1_000_000),
    nz_arg.ArgSpec.optionalU32('B', "max-frame-bytes", "maximum frame size", 16 << 20),
    nz_arg.ArgSpec.optionalU32('L', "max-flows", "maximum analyzed flows", 1024),
    nz_arg.ArgSpec.optionalU32('S', "max-flow-bytes", "maximum TCP stream bytes", 4 << 20),
    nz_arg.ArgSpec.optionalU32('C', "max-cache-bytes", "maximum IP reassembly cache", 16 << 20),
    nz_arg.ArgSpec.optionalU32('M', "max-bytes", "maximum total capture bytes", 64 << 20),
};

fn schemaFrom(specs: []const nz_arg.ArgSpec) nz_arg.ArgSchema {
    return nz_arg.ArgSchema.tryFromSpecs(specs, null) catch unreachable;
}

/// 执行 `nz lab` 子命令。
pub fn run(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    if (arguments.len == 0) {
        try ctx.stderr.writeAll(top_usage);
        return 2;
    }
    const subcommand = arguments[0];
    const rest = arguments[1..];
    if (std.mem.eql(u8, subcommand, "help") or
        std.mem.eql(u8, subcommand, "--help") or
        std.mem.eql(u8, subcommand, "-h"))
    {
        try ctx.stdout.writeAll(top_usage);
        return 0;
    }
    if (std.mem.eql(u8, subcommand, "scenario")) return commandScenario(ctx, rest);
    if (std.mem.eql(u8, subcommand, "analyze")) return commandAnalyze(ctx, rest);
    if (std.mem.eql(u8, subcommand, "filter")) return commandFilter(ctx, rest);
    if (std.mem.eql(u8, subcommand, "replay")) return commandReplay(ctx, rest);
    try ctx.stderr.print("nz lab: unknown subcommand: {s}\n", .{subcommand});
    return 2;
}

fn commandScenario(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    const schema = schemaFrom(&scenario_specs);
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
            const text = try renderHelp(ctx.allocator, scenario_usage, &schema);
            try ctx.stdout.writeAll(text);
            return 0;
        },
        .parsed => |*values| {
            const json = values.getBool('j') orelse false;
            const output = values.getString('o').?;
            const seed_text = values.getString('s').?;
            const seed = std.fmt.parseInt(u64, seed_text, 10) catch {
                return reportError(
                    ctx,
                    json,
                    "invalid_arguments",
                    "invalid decimal seed",
                    2,
                );
            };
            const profile = parseScenarioProfile(
                values.getString('P') orelse "tcp-http",
            ) orelse return reportError(
                ctx,
                json,
                "invalid_arguments",
                "scenario profile must be tcp-http, multicast, multicast-boundary or multicast-lmq",
                2,
            );
            const options = nz_net.lab.ScenarioOptions{
                .seed = seed,
                .profile = profile,
                .drop = values.getU32('d') orelse 1,
                .delay_ms = values.getU32('D') orelse 25,
                .duplicate = values.getU32('u') orelse 1,
                .reorder = values.getU32('r') orelse 1,
                .truncate = values.getU32('t') orelse 1,
                .limits = limitsFrom(values),
            };
            var scenario = nz_net.lab.generateScenario(ctx.allocator, options) catch |e| {
                return reportLabError(ctx, json, "generate_scenario", e);
            };
            defer scenario.deinit(ctx.allocator);
            nz_net.sys.pcapng.writeFile(ctx.io, output, scenario.bytes) catch |e| {
                return reportLabError(ctx, json, "write_capture", e);
            };
            if (json) {
                const text = try scenarioJson(ctx, output, &scenario);
                try writeLine(ctx.stdout, text);
            } else {
                const digest = std.fmt.bytesToHex(scenario.sha256, .lower);
                try ctx.stdout.print(
                    "nz lab scenario: profile={s} output={s} seed={d} frames={d} bytes={d}\n" ++
                        "sha256={s}\n",
                    .{
                        scenarioProfileName(scenario.profile),
                        output,
                        scenario.seed,
                        scenario.frames,
                        scenario.bytes.len,
                        &digest,
                    },
                );
                switch (scenario.profile) {
                    .tcp_http => {
                        var client_buffer: [15]u8 = undefined;
                        var server_buffer: [15]u8 = undefined;
                        const client_text = formatIpv4(
                            &client_buffer,
                            scenario.client_ip,
                        );
                        const server_text = formatIpv4(
                            &server_buffer,
                            scenario.server_ip,
                        );
                        try ctx.stdout.print(
                            "tcp client={s}:{d} server={s}:{d}\n",
                            .{
                                client_text,
                                scenario.client_port,
                                server_text,
                                scenario.server_port,
                            },
                        );
                    },
                    .multicast, .multicast_boundary, .multicast_lmq => {
                        if (scenario.multicast) |summary| {
                            if (scenario.profile == .multicast_boundary) {
                                try ctx.stdout.print(
                                    "multicast-boundary paths={d} igmp_groups={d} mld_groups={d}\n",
                                    .{
                                        summary.boundary_paths,
                                        summary.igmp_groups,
                                        summary.mld_groups,
                                    },
                                );
                            } else if (scenario.profile == .multicast_lmq) {
                                try ctx.stdout.print(
                                    "multicast-lmq specific_queries={d} igmp_groups={d} mld_groups={d}\n",
                                    .{
                                        summary.specific_queries,
                                        summary.igmp_groups,
                                        summary.mld_groups,
                                    },
                                );
                            } else {
                                try ctx.stdout.print(
                                    "multicast igmp_groups={d} mld_groups={d}\n",
                                    .{ summary.igmp_groups, summary.mld_groups },
                                );
                            }
                        }
                    },
                }
                try ctx.stdout.print(
                    "faults drop={d} delay={d} duplicate={d} reorder={d} truncate={d} retransmit={d}\n",
                    .{
                        scenario.faults.dropped,
                        scenario.faults.delayed,
                        scenario.faults.duplicated,
                        scenario.faults.reordered,
                        scenario.faults.truncated,
                        scenario.faults.retransmitted,
                    },
                );
            }
            return 0;
        },
    }
}

fn commandAnalyze(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    const schema = schemaFrom(&analyze_specs);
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
            const text = try renderHelp(ctx.allocator, analyze_usage, &schema);
            try ctx.stdout.writeAll(text);
            return 0;
        },
        .parsed => |*values| {
            const json = values.getBool('j') orelse false;
            const input = values.getString('i').?;
            var analysis = nz_net.lab.analyzeFile(
                ctx.io,
                ctx.allocator,
                input,
                limitsFrom(values),
            ) catch |e| return reportLabError(ctx, json, "analyze_capture", e);
            defer analysis.deinit();
            if (json) {
                const text = try analysisJson(ctx, &analysis);
                try writeLine(ctx.stdout, text);
            } else {
                try ctx.stdout.print(
                    "frames={d} truncated={d} ip_fragments={d} reassembled={d} pending_groups={d} flows={d}\n",
                    .{
                        analysis.metrics.total_frames,
                        analysis.metrics.truncated_frames,
                        analysis.metrics.ip_fragments,
                        analysis.metrics.reassembled_ip_packets,
                        analysis.metrics.pending_ip_groups,
                        analysis.flows.len,
                    },
                );
                try ctx.stdout.print(
                    "dhcp6 messages={d} valid={d} invalid={d} relay={d} exchanges={d} retransmissions={d}\n",
                    .{
                        analysis.metrics.dhcp6_messages,
                        analysis.metrics.dhcp6_valid_messages,
                        analysis.metrics.dhcp6_invalid_messages,
                        analysis.metrics.dhcp6_relay_messages,
                        analysis.metrics.dhcp6_exchange_count,
                        analysis.metrics.dhcp6_retransmissions,
                    },
                );
                try ctx.stdout.print(
                    "igmp messages={d} queries={d} reports={d} legacy={d} invalid={d} retransmissions={d}\n",
                    .{
                        analysis.metrics.igmp_messages,
                        analysis.metrics.igmp_queries,
                        analysis.metrics.igmp_reports,
                        analysis.metrics.igmp_legacy_messages,
                        analysis.metrics.igmp_invalid_messages,
                        analysis.metrics.igmp_retransmissions,
                    },
                );
                try ctx.stdout.print(
                    "mld messages={d} queries={d} reports={d} legacy={d} invalid={d} retransmissions={d}\n",
                    .{
                        analysis.metrics.mld_messages,
                        analysis.metrics.mld_queries,
                        analysis.metrics.mld_reports,
                        analysis.metrics.mld_legacy_messages,
                        analysis.metrics.mld_invalid_messages,
                        analysis.metrics.mld_retransmissions,
                    },
                );
                for (analysis.multicast_groups) |group_summary| {
                    const group_text = try group_summary.group.textAlloc(ctx.allocator);
                    const querier_text = if (group_summary.last_querier) |querier|
                        try querier.textAlloc(ctx.allocator)
                    else
                        "-";
                    try ctx.stdout.print(
                        "multicast protocol={s} group={s} queries={d} general={d} reports={d} legacy={d} current={d} change={d} sources={d} invalid={d} retransmissions={d} versions={s}{s}{s} querier={s}\n",
                        .{
                            if (group_summary.protocol == .igmp) "igmp" else "mld",
                            group_text,
                            group_summary.queries,
                            group_summary.general_queries,
                            group_summary.report_records,
                            group_summary.legacy_messages,
                            group_summary.current_state_records,
                            group_summary.change_records,
                            group_summary.source_records,
                            group_summary.invalid_messages,
                            group_summary.retransmissions,
                            if (group_summary.saw_v1) "1" else "",
                            if (group_summary.saw_v2) "2" else "",
                            if (group_summary.saw_v3) "3" else "",
                            querier_text,
                        },
                    );
                }
                for (analysis.multicast_paths) |path| {
                    const source_text = try path.source.textAlloc(ctx.allocator);
                    const group_text = try path.group.textAlloc(ctx.allocator);
                    var routed: usize = 0;
                    var bridged: usize = 0;
                    var inconsistent: usize = 0;
                    for (path.transitions) |transition| {
                        switch (transition.kind) {
                            .routed => routed += 1,
                            .bridged => bridged += 1,
                            .inconsistent => inconsistent += 1,
                        }
                    }
                    try ctx.stdout.print(
                        "multicast-path source={s} group={s} protocol={d} hops={d} boundaries={d} routed={d} bridged={d} inconsistent={d} missing_membership={d}\n",
                        .{
                            source_text,
                            group_text,
                            path.transport_protocol,
                            path.hops.len,
                            path.transitions.len,
                            routed,
                            bridged,
                            inconsistent,
                            path.missing_membership_hops,
                        },
                    );
                }
                for (analysis.flows) |flow| {
                    const client_text = try flow.client_ip.textAlloc(ctx.allocator);
                    const server_text = try flow.server_ip.textAlloc(ctx.allocator);
                    try ctx.stdout.print(
                        "flow {s}:{d} -> {s}:{d} segments={d} retransmissions={d} out_of_order={d} missing={d} handshake={s} bidirectional={s}\n",
                        .{
                            client_text,
                            flow.client_port,
                            server_text,
                            flow.server_port,
                            flow.tcp_segments,
                            flow.retransmissions,
                            flow.out_of_order_segments,
                            flow.missing_bytes,
                            if (flow.handshake_complete) "complete" else "partial",
                            if (flow.bidirectional) "yes" else "no",
                        },
                    );
                    if (flow.http) |http| {
                        try ctx.stdout.print(
                            "http {s} {s} {s} -> {d} {s} request_body={d} response_body={d} complete={s}/{s}\n",
                            .{
                                http.method,
                                http.path,
                                http.version,
                                http.status_code,
                                http.reason,
                                http.request_body_bytes,
                                http.response_body_bytes,
                                if (http.request_complete) "yes" else "no",
                                if (http.response_complete) "yes" else "no",
                            },
                        );
                    }
                }
                for (analysis.dhcp6_exchanges) |exchange| {
                    const client_text = try exchange.client_ip.textAlloc(ctx.allocator);
                    const server_text = if (exchange.server_ip) |server_ip|
                        try server_ip.textAlloc(ctx.allocator)
                    else
                        "-";
                    try ctx.stdout.print(
                        "dhcp6 xid=0x{x:0>6} client={s} server={s} request={d} response={d} messages={d} invalid={d} retransmissions={d} advertise={s} reply={s} rapid={s}\n",
                        .{
                            exchange.transaction_id,
                            client_text,
                            server_text,
                            exchange.request_type orelse 0,
                            exchange.last_response_type orelse 0,
                            exchange.messages,
                            exchange.invalid_messages,
                            exchange.retransmissions,
                            if (exchange.saw_advertise) "yes" else "no",
                            if (exchange.saw_reply) "yes" else "no",
                            if (exchange.rapid_commit) "yes" else "no",
                        },
                    );
                }
            }
            return 0;
        },
    }
}

fn commandFilter(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    const schema = schemaFrom(&filter_specs);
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
            const text = try renderHelp(ctx.allocator, filter_usage, &schema);
            try ctx.stdout.writeAll(text);
            return 0;
        },
        .parsed => |*values| {
            const json = values.getBool('j') orelse false;
            const input = values.getString('i').?;
            const output = values.getString('o').?;
            var port: ?u16 = null;
            if (values.isset('p')) {
                const value = values.getU32('p').?;
                port = std.math.cast(u16, value) orelse
                    return reportError(ctx, json, "invalid_arguments", "port out of range", 2);
            }
            var status: ?u16 = null;
            if (values.isset('c')) {
                const value = values.getU32('c').?;
                status = std.math.cast(u16, value) orelse
                    return reportError(ctx, json, "invalid_arguments", "status out of range", 2);
            }
            var ttl: ?u8 = null;
            if (values.isset('T')) {
                const value = values.getU32('T').?;
                ttl = std.math.cast(u8, value) orelse
                    return reportError(ctx, json, "invalid_arguments", "ttl out of range", 2);
            }
            var window: ?u16 = null;
            if (values.isset('w')) {
                const value = values.getU32('w').?;
                window = std.math.cast(u16, value) orelse
                    return reportError(ctx, json, "invalid_arguments", "tcp window out of range", 2);
            }
            const multicast_protocol = if (values.isset('P'))
                parseMulticastProtocol(values.getString('P').?) orelse
                    return reportError(
                        ctx,
                        json,
                        "invalid_arguments",
                        "multicast protocol must be igmp or mld",
                        2,
                    )
            else
                null;
            const options = nz_net.lab.FilterOptions{
                .limits = limitsFrom(values),
                .host = if (values.isset('H')) values.getString('H') else null,
                .port = port,
                .method = if (values.isset('m')) values.getString('m') else null,
                .status = status,
                .multicast_protocol = multicast_protocol,
                .multicast_group = if (values.isset('G')) values.getString('G') else null,
                .rewrite = .{ .ttl = ttl, .tcp_window = window },
            };
            var result = nz_net.lab.filterFile(
                ctx.io,
                ctx.allocator,
                input,
                options,
            ) catch |e| return reportLabError(ctx, json, "filter_capture", e);
            defer result.deinit(ctx.allocator);
            nz_net.sys.pcapng.writeFile(ctx.io, output, result.bytes) catch |e| {
                return reportLabError(ctx, json, "write_capture", e);
            };
            if (json) {
                const text = try filterJson(ctx, input, output, &result);
                try writeLine(ctx.stdout, text);
            } else {
                try ctx.stdout.print(
                    "nz lab filter: input={s} output={s} matched_flows={d} matched_groups={d} written_frames={d}/{d} bytes={d}\n",
                    .{
                        input,
                        output,
                        result.matched_flows,
                        result.matched_groups,
                        result.written_frames,
                        result.total_frames,
                        result.bytes.len,
                    },
                );
            }
            return 0;
        },
    }
}

fn commandReplay(
    ctx: *RunCtx,
    arguments: []const []const u8,
) error{ OutOfMemory, WriteFailed }!i32 {
    const schema = schemaFrom(&replay_specs);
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
            const text = try renderHelp(ctx.allocator, replay_usage, &schema);
            try ctx.stdout.writeAll(text);
            return 0;
        },
        .parsed => |*values| {
            const json = values.getBool('j') orelse false;
            const ndjson = values.getBool('n') orelse false;
            if (json and ndjson) {
                return reportError(
                    ctx,
                    true,
                    "invalid_arguments",
                    "--json and --ndjson are mutually exclusive",
                    2,
                );
            }
            const input = values.getString('i').?;
            const limits = limitsFrom(values);
            var capture = nz_net.lab.readCaptureFile(
                ctx.io,
                ctx.allocator,
                input,
                limits,
            ) catch |e| return reportLabError(ctx, json or ndjson, "read_capture", e);
            defer capture.deinit();
            const frames = nz_net.lab.timeline(
                ctx.allocator,
                &capture,
                limits,
            ) catch |e| return reportLabError(ctx, json or ndjson, "replay_capture", e);
            if (json) {
                const text = try replayJson(ctx, frames);
                try writeLine(ctx.stdout, text);
            } else if (ndjson) {
                for (frames) |*frame| {
                    const text = try replayEventJson(ctx, frame, true);
                    try writeLine(ctx.stdout, text);
                }
            } else {
                for (frames) |*frame| {
                    try writeReplayHuman(ctx, frame);
                }
            }
            return 0;
        },
    }
}

fn limitsFrom(values: *const nz_arg.ParsedArgs) Limits {
    return .{
        .max_frames = values.getU32('F') orelse 1_000_000,
        .max_frame_bytes = values.getU32('B') orelse 16 << 20,
        .max_flows = values.getU32('L') orelse 1024,
        .max_stream_bytes = values.getU32('S') orelse 4 << 20,
        .max_ip_cache_bytes = values.getU32('C') orelse 16 << 20,
        .max_total_bytes = values.getU32('M') orelse 64 << 20,
    };
}

fn wantsJson(arguments: []const []const u8) bool {
    for (arguments) |argument| {
        if (std.mem.eql(u8, argument, "--json") or std.mem.eql(u8, argument, "-j")) {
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

fn reportLabError(
    ctx: *RunCtx,
    json: bool,
    operation: []const u8,
    e: anyerror,
) error{ OutOfMemory, WriteFailed }!i32 {
    const code: []const u8 = switch (e) {
        error.OutOfMemory => "out_of_memory",
        error.System => "io_error",
        error.InvalidParameter => if (std.mem.startsWith(u8, operation, "read") or
            std.mem.startsWith(u8, operation, "analyze") or
            std.mem.startsWith(u8, operation, "filter") or
            std.mem.startsWith(u8, operation, "replay"))
            "invalid_pcapng"
        else
            "invalid_arguments",
        else => "lab_error",
    };
    const message = switch (e) {
        error.OutOfMemory => "out of memory",
        error.System => "file I/O failed",
        error.InvalidParameter => if (std.mem.eql(u8, code, "invalid_arguments"))
            "scenario options or resource limits are invalid"
        else
            "capture is malformed or exceeds configured resource limits",
        else => @errorName(e),
    };
    return reportError(ctx, json, code, message, 1);
}

fn reportError(
    ctx: *RunCtx,
    json: bool,
    code: []const u8,
    message: []const u8,
    exit_code: i32,
) error{ OutOfMemory, WriteFailed }!i32 {
    if (json) {
        const rendered = try protocol.renderStandaloneError(
            ctx.allocator,
            null,
            "nz lab",
            code,
            message,
            .json,
        );
        try ctx.stderr.writeAll(rendered);
        try ctx.stderr.writeByte('\n');
    } else {
        try ctx.stderr.print("nz lab: {s}: {s}\n", .{ code, message });
    }
    return exit_code;
}

fn renderHelp(
    allocator: std.mem.Allocator,
    usage: []const u8,
    schema: *const nz_arg.ArgSchema,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    try out.writer.print("{s}\nOptions:\n", .{usage});
    for (schema.specs) |spec| {
        if (spec.class == .more) continue;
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

fn writeLine(writer: *std.Io.Writer, text: []const u8) error{OutOfMemory}!void {
    writer.writeAll(text) catch return error.OutOfMemory;
    if (!std.mem.endsWith(u8, text, "\n")) {
        writer.writeByte('\n') catch return error.OutOfMemory;
    }
}

fn formatIpv4(buffer: *[15]u8, address: nz_net.net.ip.Ipv4Address) []const u8 {
    return std.fmt.bufPrint(buffer, "{d}.{d}.{d}.{d}", .{
        address.octets[0],
        address.octets[1],
        address.octets[2],
        address.octets[3],
    }) catch unreachable;
}

fn scenarioJson(
    ctx: *RunCtx,
    output: []const u8,
    scenario: *const nz_net.lab.Scenario,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.lab_scenario_contract);
    try json.objectField("data");
    try json.beginObject();
    try json.objectField("output");
    try json.write(output);
    try json.objectField("seed");
    try json.write(scenario.seed);
    try json.objectField("profile");
    try json.write(scenarioProfileName(scenario.profile));
    try json.objectField("frames");
    try json.write(scenario.frames);
    try json.objectField("bytes");
    try json.write(scenario.bytes.len);
    try json.objectField("sha256");
    try writeDigest(&json, scenario.sha256);
    switch (scenario.profile) {
        .tcp_http => {
            try json.objectField("client_ip");
            try writeIp(&json, .{ .v4 = scenario.client_ip }, ctx.allocator);
            try json.objectField("client_port");
            try json.write(scenario.client_port);
            try json.objectField("server_ip");
            try writeIp(&json, .{ .v4 = scenario.server_ip }, ctx.allocator);
            try json.objectField("server_port");
            try json.write(scenario.server_port);
        },
        .multicast, .multicast_boundary, .multicast_lmq => {
            try json.objectField("multicast");
            if (scenario.multicast) |summary| {
                try json.beginObject();
                try json.objectField("ipv4_host");
                try writeIp(&json, .{ .v4 = summary.ipv4_host }, ctx.allocator);
                try json.objectField("ipv4_querier");
                try writeIp(&json, .{ .v4 = summary.ipv4_querier }, ctx.allocator);
                try json.objectField("ipv6_host");
                try writeIp(&json, .{ .v6 = summary.ipv6_host }, ctx.allocator);
                try json.objectField("ipv6_querier");
                try writeIp(&json, .{ .v6 = summary.ipv6_querier }, ctx.allocator);
                try json.objectField("igmp_groups");
                try json.write(summary.igmp_groups);
                try json.objectField("mld_groups");
                try json.write(summary.mld_groups);
                try json.objectField("boundary_paths");
                try json.write(summary.boundary_paths);
                try json.objectField("specific_queries");
                try json.write(summary.specific_queries);
                try json.endObject();
            } else {
                try json.write(null);
            }
        },
    }
    try json.objectField("faults");
    try json.beginObject();
    try json.objectField("dropped");
    try json.write(scenario.faults.dropped);
    try json.objectField("delayed");
    try json.write(scenario.faults.delayed);
    try json.objectField("duplicated");
    try json.write(scenario.faults.duplicated);
    try json.objectField("reordered");
    try json.write(scenario.faults.reordered);
    try json.objectField("truncated");
    try json.write(scenario.faults.truncated);
    try json.objectField("retransmitted");
    try json.write(scenario.faults.retransmitted);
    try json.endObject();
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn analysisJson(
    ctx: *RunCtx,
    analysis: *const nz_net.lab.Analysis,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.lab_analysis_contract);
    try json.objectField("data");
    try json.beginObject();
    try writeAnalysisMetrics(&json, analysis.metrics);
    try json.objectField("flows");
    try json.beginArray();
    for (analysis.flows) |flow| {
        try json.beginObject();
        try json.objectField("client_ip");
        try writeIp(&json, flow.client_ip, ctx.allocator);
        try json.objectField("client_port");
        try json.write(flow.client_port);
        try json.objectField("server_ip");
        try writeIp(&json, flow.server_ip, ctx.allocator);
        try json.objectField("server_port");
        try json.write(flow.server_port);
        try json.objectField("ip_packets");
        try json.write(flow.ip_packets);
        try json.objectField("tcp_segments");
        try json.write(flow.tcp_segments);
        try json.objectField("retransmissions");
        try json.write(flow.retransmissions);
        try json.objectField("out_of_order_segments");
        try json.write(flow.out_of_order_segments);
        try json.objectField("overlaps");
        try json.write(flow.overlaps);
        try json.objectField("missing_bytes");
        try json.write(flow.missing_bytes);
        try json.objectField("request_bytes");
        try json.write(flow.request_bytes);
        try json.objectField("response_bytes");
        try json.write(flow.response_bytes);
        try json.objectField("request_sha256");
        try writeDigest(&json, flow.request_sha256);
        try json.objectField("response_sha256");
        try writeDigest(&json, flow.response_sha256);
        try json.objectField("handshake_complete");
        try json.write(flow.handshake_complete);
        try json.objectField("bidirectional");
        try json.write(flow.bidirectional);
        try json.objectField("http");
        if (flow.http) |http| {
            try json.beginObject();
            try json.objectField("method");
            try json.write(http.method);
            try json.objectField("path");
            try json.write(http.path);
            try json.objectField("version");
            try json.write(http.version);
            try json.objectField("host");
            try writeOptionalString(&json, http.host);
            try json.objectField("request_body_bytes");
            try json.write(http.request_body_bytes);
            try json.objectField("request_declared_body");
            try writeOptionalU64(&json, http.request_declared_body);
            try json.objectField("request_complete");
            try json.write(http.request_complete);
            try json.objectField("response_version");
            try json.write(http.response_version);
            try json.objectField("status_code");
            try json.write(http.status_code);
            try json.objectField("reason");
            try json.write(http.reason);
            try json.objectField("content_type");
            try writeOptionalString(&json, http.content_type);
            try json.objectField("response_body_bytes");
            try json.write(http.response_body_bytes);
            try json.objectField("response_declared_body");
            try writeOptionalU64(&json, http.response_declared_body);
            try json.objectField("response_complete");
            try json.write(http.response_complete);
            try json.endObject();
        } else {
            try json.write(null);
        }
        try json.endObject();
    }
    try json.endArray();
    try json.objectField("dhcp6_exchanges");
    try json.beginArray();
    for (analysis.dhcp6_exchanges) |exchange| {
        try json.beginObject();
        try json.objectField("transaction_id");
        try json.write(exchange.transaction_id);
        try json.objectField("client_ip");
        try writeIp(&json, .{ .v6 = exchange.client_ip }, ctx.allocator);
        try json.objectField("server_ip");
        if (exchange.server_ip) |server_ip| {
            try writeIp(&json, .{ .v6 = server_ip }, ctx.allocator);
        } else {
            try json.write(null);
        }
        try json.objectField("request_type");
        try writeOptionalU8(&json, exchange.request_type);
        try json.objectField("last_response_type");
        try writeOptionalU8(&json, exchange.last_response_type);
        try json.objectField("messages");
        try json.write(exchange.messages);
        try json.objectField("valid_messages");
        try json.write(exchange.valid_messages);
        try json.objectField("invalid_messages");
        try json.write(exchange.invalid_messages);
        try json.objectField("client_messages");
        try json.write(exchange.client_messages);
        try json.objectField("server_messages");
        try json.write(exchange.server_messages);
        try json.objectField("retransmissions");
        try json.write(exchange.retransmissions);
        try json.objectField("saw_advertise");
        try json.write(exchange.saw_advertise);
        try json.objectField("saw_reply");
        try json.write(exchange.saw_reply);
        try json.objectField("rapid_commit");
        try json.write(exchange.rapid_commit);
        try json.objectField("status_code");
        if (exchange.status_code) |status_code| {
            try json.write(status_code);
        } else {
            try json.write(null);
        }
        try json.objectField("first_frame");
        try json.write(exchange.first_frame);
        try json.objectField("last_frame");
        try json.write(exchange.last_frame);
        try json.objectField("started_timestamp_ns");
        try json.write(exchange.started_timestamp_ns);
        try json.objectField("last_timestamp_ns");
        try json.write(exchange.last_timestamp_ns);
        try json.endObject();
    }
    try json.endArray();
    try json.objectField("multicast_groups");
    try json.beginArray();
    for (analysis.multicast_groups) |group| {
        try json.beginObject();
        try json.objectField("protocol");
        try json.write(if (group.protocol == .igmp) "igmp" else "mld");
        try json.objectField("group");
        try writeIp(&json, group.group, ctx.allocator);
        try json.objectField("queries");
        try json.write(group.queries);
        try json.objectField("general_queries");
        try json.write(group.general_queries);
        try json.objectField("report_records");
        try json.write(group.report_records);
        try json.objectField("legacy_messages");
        try json.write(group.legacy_messages);
        try json.objectField("current_state_records");
        try json.write(group.current_state_records);
        try json.objectField("change_records");
        try json.write(group.change_records);
        try json.objectField("source_records");
        try json.write(group.source_records);
        try json.objectField("invalid_messages");
        try json.write(group.invalid_messages);
        try json.objectField("retransmissions");
        try json.write(group.retransmissions);
        try json.objectField("saw_v1");
        try json.write(group.saw_v1);
        try json.objectField("saw_v2");
        try json.write(group.saw_v2);
        try json.objectField("saw_v3");
        try json.write(group.saw_v3);
        try json.objectField("last_querier");
        if (group.last_querier) |querier| {
            try writeIp(&json, querier, ctx.allocator);
        } else {
            try json.write(null);
        }
        try json.objectField("first_frame");
        try json.write(group.first_frame);
        try json.objectField("last_frame");
        try json.write(group.last_frame);
        try json.objectField("started_timestamp_ns");
        try json.write(group.started_timestamp_ns);
        try json.objectField("last_timestamp_ns");
        try json.write(group.last_timestamp_ns);
        try json.endObject();
    }
    try json.endArray();
    try json.objectField("multicast_paths");
    try json.beginArray();
    for (analysis.multicast_paths) |path| {
        try json.beginObject();
        try json.objectField("source");
        try writeIp(&json, path.source, ctx.allocator);
        try json.objectField("group");
        try writeIp(&json, path.group, ctx.allocator);
        try json.objectField("transport_protocol");
        try json.write(path.transport_protocol);
        try json.objectField("missing_membership_hops");
        try json.write(path.missing_membership_hops);
        try json.objectField("hops");
        try json.beginArray();
        for (path.hops) |hop| {
            try json.beginObject();
            try json.objectField("interface_index");
            try json.write(hop.interface_index);
            try json.objectField("interface_name");
            try writeOptionalString(&json, hop.interface_name);
            try json.objectField("frame");
            try json.write(hop.frame_index);
            try json.objectField("timestamp_ns");
            try json.write(hop.timestamp_ns);
            try json.objectField("ttl");
            try json.write(hop.ttl);
            try json.objectField("source_mac");
            try writeOptionalMac(&json, hop.source_mac);
            try json.objectField("destination_mac");
            try writeOptionalMac(&json, hop.destination_mac);
            try json.objectField("membership_observed");
            try json.write(hop.membership_observed);
            try json.endObject();
        }
        try json.endArray();
        try json.objectField("transitions");
        try json.beginArray();
        for (path.transitions) |transition| {
            try json.beginObject();
            try json.objectField("from_hop");
            try json.write(transition.from_hop);
            try json.objectField("to_hop");
            try json.write(transition.to_hop);
            try json.objectField("kind");
            try json.write(multicastPathTransitionName(transition.kind));
            try json.objectField("ttl_before");
            try json.write(transition.ttl_before);
            try json.objectField("ttl_after");
            try json.write(transition.ttl_after);
            try json.objectField("source_mac_changed");
            try writeOptionalBool(&json, transition.source_mac_changed);
            try json.objectField("timestamp_delta_ns");
            try json.write(transition.timestamp_delta_ns);
            try json.endObject();
        }
        try json.endArray();
        try json.endObject();
    }
    try json.endArray();
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn writeAnalysisMetrics(json: *std.json.Stringify, metrics: nz_net.lab.Metrics) !void {
    try json.objectField("total_frames");
    try json.write(metrics.total_frames);
    try json.objectField("truncated_frames");
    try json.write(metrics.truncated_frames);
    try json.objectField("unsupported_frames");
    try json.write(metrics.unsupported_frames);
    try json.objectField("ip_fragments");
    try json.write(metrics.ip_fragments);
    try json.objectField("reassembled_ip_packets");
    try json.write(metrics.reassembled_ip_packets);
    try json.objectField("pending_ip_groups");
    try json.write(metrics.pending_ip_groups);
    try json.objectField("rejected_ip_fragments");
    try json.write(metrics.rejected_ip_fragments);
    try json.objectField("tcp_segments");
    try json.write(metrics.tcp_segments);
    try json.objectField("retransmissions");
    try json.write(metrics.retransmissions);
    try json.objectField("out_of_order_segments");
    try json.write(metrics.out_of_order_segments);
    try json.objectField("missing_bytes");
    try json.write(metrics.missing_bytes);
    try json.objectField("timeline_disorder");
    try json.write(metrics.timeline_disorder);
    try json.objectField("dhcp6_messages");
    try json.write(metrics.dhcp6_messages);
    try json.objectField("dhcp6_valid_messages");
    try json.write(metrics.dhcp6_valid_messages);
    try json.objectField("dhcp6_invalid_messages");
    try json.write(metrics.dhcp6_invalid_messages);
    try json.objectField("dhcp6_relay_messages");
    try json.write(metrics.dhcp6_relay_messages);
    try json.objectField("dhcp6_exchange_count");
    try json.write(metrics.dhcp6_exchange_count);
    try json.objectField("dhcp6_retransmissions");
    try json.write(metrics.dhcp6_retransmissions);
    try json.objectField("igmp_messages");
    try json.write(metrics.igmp_messages);
    try json.objectField("igmp_queries");
    try json.write(metrics.igmp_queries);
    try json.objectField("igmp_reports");
    try json.write(metrics.igmp_reports);
    try json.objectField("igmp_legacy_messages");
    try json.write(metrics.igmp_legacy_messages);
    try json.objectField("igmp_invalid_messages");
    try json.write(metrics.igmp_invalid_messages);
    try json.objectField("igmp_retransmissions");
    try json.write(metrics.igmp_retransmissions);
    try json.objectField("mld_messages");
    try json.write(metrics.mld_messages);
    try json.objectField("mld_queries");
    try json.write(metrics.mld_queries);
    try json.objectField("mld_reports");
    try json.write(metrics.mld_reports);
    try json.objectField("mld_legacy_messages");
    try json.write(metrics.mld_legacy_messages);
    try json.objectField("mld_invalid_messages");
    try json.write(metrics.mld_invalid_messages);
    try json.objectField("mld_retransmissions");
    try json.write(metrics.mld_retransmissions);
    try json.objectField("multicast_group_count");
    try json.write(metrics.multicast_group_count);
    try json.objectField("multicast_path_count");
    try json.write(metrics.multicast_path_count);
    try json.objectField("multicast_boundary_count");
    try json.write(metrics.multicast_boundary_count);
    try json.objectField("multicast_routed_boundaries");
    try json.write(metrics.multicast_routed_boundaries);
    try json.objectField("multicast_bridged_boundaries");
    try json.write(metrics.multicast_bridged_boundaries);
    try json.objectField("multicast_inconsistent_boundaries");
    try json.write(metrics.multicast_inconsistent_boundaries);
    try json.objectField("multicast_missing_membership_hops");
    try json.write(metrics.multicast_missing_membership_hops);
}

fn filterJson(
    ctx: *RunCtx,
    input: []const u8,
    output: []const u8,
    result: *const nz_net.lab.FilterResult,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.lab_filter_contract);
    try json.objectField("data");
    try json.beginObject();
    try json.objectField("input");
    try json.write(input);
    try json.objectField("output");
    try json.write(output);
    try json.objectField("matched_flows");
    try json.write(result.matched_flows);
    try json.objectField("matched_groups");
    try json.write(result.matched_groups);
    try json.objectField("written_frames");
    try json.write(result.written_frames);
    try json.objectField("total_frames");
    try json.write(result.total_frames);
    try json.objectField("output_bytes");
    try json.write(result.bytes.len);
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn replayJson(
    ctx: *RunCtx,
    frames: []const nz_net.lab.FrameSummary,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.lab_replay_contract);
    try json.objectField("data");
    try json.beginObject();
    try json.objectField("packets");
    try json.beginArray();
    for (frames) |*frame| {
        try json.beginObject();
        try writeFrameFields(&json, ctx.allocator, frame);
        try json.endObject();
    }
    try json.endArray();
    try json.endObject();
    try json.endObject();
    return out.toOwnedSlice();
}

fn replayEventJson(
    ctx: *RunCtx,
    frame: *const nz_net.lab.FrameSummary,
    line: bool,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    var json: std.json.Stringify = .{ .writer = &out.writer };
    try json.beginObject();
    try json.objectField("schema_version");
    try json.write(contract.schema_version);
    try json.objectField("contract");
    try json.write(contract.lab_replay_contract);
    if (line) {
        try json.objectField("type");
        try json.write("packet");
    }
    try writeFrameFields(&json, ctx.allocator, frame);
    try json.endObject();
    return out.toOwnedSlice();
}

fn writeFrameFields(
    json: *std.json.Stringify,
    allocator: std.mem.Allocator,
    frame: *const nz_net.lab.FrameSummary,
) !void {
    try json.objectField("index");
    try json.write(frame.index);
    try json.objectField("timestamp_ns");
    try json.write(frame.timestamp_ns);
    try json.objectField("captured_length");
    try json.write(frame.captured_length);
    try json.objectField("original_length");
    try json.write(frame.original_length);
    try json.objectField("truncated");
    try json.write(frame.truncated);
    try json.objectField("interface_id");
    try json.write(frame.interface_id);
    try json.objectField("link_type");
    try json.write(frame.link_type.code());
    try json.objectField("ip_version");
    try writeOptionalU8(json, frame.ip_version);
    try json.objectField("source_ip");
    if (frame.source_ip) |address| {
        try writeIp(json, address, allocator);
    } else {
        try json.write(null);
    }
    try json.objectField("destination_ip");
    if (frame.destination_ip) |address| {
        try writeIp(json, address, allocator);
    } else {
        try json.write(null);
    }
    try json.objectField("protocol");
    try writeOptionalU8(json, frame.protocol);
    try json.objectField("source_port");
    if (frame.source_port) |value| try json.write(value) else try json.write(null);
    try json.objectField("destination_port");
    if (frame.destination_port) |value| try json.write(value) else try json.write(null);
    try json.objectField("tcp_sequence");
    if (frame.tcp_sequence) |value| try json.write(value) else try json.write(null);
    try json.objectField("tcp_acknowledgement");
    if (frame.tcp_acknowledgement) |value| try json.write(value) else try json.write(null);
    try json.objectField("tcp_flags");
    try writeOptionalU8(json, frame.tcp_flags);
    try json.objectField("payload_length");
    if (frame.payload_length) |value| try json.write(value) else try json.write(null);
    try json.objectField("dhcp6");
    if (frame.dhcp6) |summary| {
        try json.beginObject();
        try json.objectField("message_type");
        try json.write(summary.message_type);
        try json.objectField("transaction_id");
        if (summary.transaction_id) |value| try json.write(value) else try json.write(null);
        try json.objectField("valid");
        try json.write(summary.valid);
        try json.objectField("error_count");
        try json.write(summary.error_count);
        try json.objectField("warning_count");
        try json.write(summary.warning_count);
        try json.endObject();
    } else {
        try json.write(null);
    }
    try json.objectField("multicast");
    if (frame.multicast) |summary| {
        try json.beginObject();
        try json.objectField("protocol");
        try json.write(if (summary.protocol == .igmp) "igmp" else "mld");
        try json.objectField("message_type");
        try json.write(summary.message_type);
        try json.objectField("version");
        try writeOptionalU8(json, summary.version);
        try json.objectField("type_name");
        try json.write(summary.type_name);
        try json.objectField("query");
        try json.write(summary.query);
        try json.objectField("specific");
        try json.write(summary.specific);
        try json.objectField("legacy");
        try json.write(summary.legacy);
        try json.objectField("checksum_valid");
        try json.write(summary.checksum_valid);
        try json.objectField("group");
        if (summary.group) |group| {
            try writeIp(json, group, allocator);
        } else {
            try json.write(null);
        }
        try json.objectField("record_count");
        try json.write(summary.record_count);
        try json.objectField("source_count");
        try json.write(summary.source_count);
        try json.objectField("max_response_delay_ms");
        try writeOptionalU64(json, summary.max_response_delay_ms);
        try json.objectField("suppress_router_processing");
        try json.write(summary.suppress_router_processing);
        try json.endObject();
    } else {
        try json.write(null);
    }
}

fn writeReplayHuman(
    ctx: *RunCtx,
    frame: *const nz_net.lab.FrameSummary,
) error{ OutOfMemory, WriteFailed }!void {
    const source_text = if (frame.source_ip) |address|
        try address.textAlloc(ctx.allocator)
    else
        null;
    const destination_text = if (frame.destination_ip) |address|
        try address.textAlloc(ctx.allocator)
    else
        null;
    try ctx.stdout.print(
        "#{d:0>4} ts={d}ns len={d}/{d} link={d} ipv={s}",
        .{
            frame.index,
            frame.timestamp_ns,
            frame.captured_length,
            frame.original_length,
            frame.link_type.code(),
            if (frame.ip_version) |version|
                if (version == 4) "4" else "6"
            else
                "-",
        },
    );
    if (source_text) |source_text_value| {
        try ctx.stdout.print(" {s}", .{source_text_value});
        if (frame.source_port) |port| try ctx.stdout.print(":{d}", .{port});
        try ctx.stdout.writeAll(" -> ");
        try ctx.stdout.print("{s}", .{destination_text.?});
        if (frame.destination_port) |port| try ctx.stdout.print(":{d}", .{port});
    }
    if (frame.protocol) |protocol_number| {
        try ctx.stdout.print(" proto={d}", .{protocol_number});
    }
    if (frame.tcp_sequence) |sequence| {
        try ctx.stdout.print(
            " seq={d} ack={d} flags=0x{x:0>2} payload={d}",
            .{
                sequence,
                frame.tcp_acknowledgement orelse 0,
                frame.tcp_flags orelse 0,
                frame.payload_length orelse 0,
            },
        );
    }
    if (frame.dhcp6) |dhcp6_summary| {
        try ctx.stdout.print(
            " dhcp6={d}",
            .{dhcp6_summary.message_type},
        );
        if (dhcp6_summary.transaction_id) |xid| {
            try ctx.stdout.print(" xid=0x{x:0>6}", .{xid});
        }
        try ctx.stdout.print(" valid={s}", .{
            if (dhcp6_summary.valid) "yes" else "no",
        });
    }
    if (frame.multicast) |multicast| {
        try ctx.stdout.print(" {s}={d} type={s}", .{
            if (multicast.protocol == .igmp) "igmp" else "mld",
            multicast.message_type,
            multicast.type_name,
        });
        if (multicast.version) |version| {
            try ctx.stdout.print(" v={d}", .{version});
        }
        if (multicast.query) {
            try ctx.stdout.writeAll(" query");
            if (multicast.specific) try ctx.stdout.writeAll(" specific");
            if (multicast.max_response_delay_ms) |delay_ms| {
                try ctx.stdout.print(" max-response={d}ms", .{delay_ms});
            }
            if (multicast.suppress_router_processing) {
                try ctx.stdout.writeAll(" s-flag");
            }
        } else {
            try ctx.stdout.writeAll(" report");
        }
        if (multicast.group) |group| {
            const group_text = try group.textAlloc(ctx.allocator);
            try ctx.stdout.print(" group={s}", .{group_text});
        }
        if (multicast.record_count != 0) {
            try ctx.stdout.print(" records={d}", .{multicast.record_count});
        }
        if (multicast.source_count != 0) {
            try ctx.stdout.print(" sources={d}", .{multicast.source_count});
        }
        if (multicast.legacy) try ctx.stdout.writeAll(" legacy");
        try ctx.stdout.print(" checksum={s}", .{
            if (multicast.checksum_valid) "ok" else "bad",
        });
    }
    if (frame.truncated) try ctx.stdout.writeAll(" truncated");
    try ctx.stdout.writeByte('\n');
}

fn writeIp(
    json: *std.json.Stringify,
    address: nz_net.net.ip.IpAddress,
    allocator: std.mem.Allocator,
) !void {
    const text = try address.textAlloc(allocator);
    try json.write(text);
}

fn parseMulticastProtocol(
    text: []const u8,
) ?nz_net.lab.MulticastProtocol {
    if (std.ascii.eqlIgnoreCase(text, "igmp")) return .igmp;
    if (std.ascii.eqlIgnoreCase(text, "mld")) return .mld;
    return null;
}

fn parseScenarioProfile(
    text: []const u8,
) ?nz_net.lab.ScenarioProfile {
    if (std.ascii.eqlIgnoreCase(text, "tcp-http")) return .tcp_http;
    if (std.ascii.eqlIgnoreCase(text, "multicast")) return .multicast;
    if (std.ascii.eqlIgnoreCase(text, "multicast-boundary")) {
        return .multicast_boundary;
    }
    if (std.ascii.eqlIgnoreCase(text, "multicast-lmq")) {
        return .multicast_lmq;
    }
    return null;
}

fn scenarioProfileName(profile: nz_net.lab.ScenarioProfile) []const u8 {
    return switch (profile) {
        .tcp_http => "tcp-http",
        .multicast => "multicast",
        .multicast_boundary => "multicast-boundary",
        .multicast_lmq => "multicast-lmq",
    };
}

fn writeDigest(json: *std.json.Stringify, digest: [32]u8) !void {
    const hex = std.fmt.bytesToHex(digest, .lower);
    try json.write(&hex);
}

fn writeOptionalString(
    json: *std.json.Stringify,
    value: ?[]const u8,
) !void {
    if (value) |text| {
        try json.write(text);
    } else {
        try json.write(null);
    }
}

fn writeOptionalU64(json: *std.json.Stringify, value: ?u64) !void {
    if (value) |number| {
        try json.write(number);
    } else {
        try json.write(null);
    }
}

fn writeOptionalU8(json: *std.json.Stringify, value: ?u8) !void {
    if (value) |number| {
        try json.write(number);
    } else {
        try json.write(null);
    }
}

fn writeOptionalBool(json: *std.json.Stringify, value: ?bool) !void {
    if (value) |present| {
        try json.write(present);
    } else {
        try json.write(null);
    }
}

fn writeOptionalMac(
    json: *std.json.Stringify,
    mac: ?nz_net.net.ethernet.EthernetAddress,
) !void {
    if (mac) |address| {
        var buffer: [17]u8 = undefined;
        const text = std.fmt.bufPrint(
            &buffer,
            "{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}:{x:0>2}",
            .{
                address.octets[0],
                address.octets[1],
                address.octets[2],
                address.octets[3],
                address.octets[4],
                address.octets[5],
            },
        ) catch unreachable;
        try json.write(text);
    } else {
        try json.write(null);
    }
}

fn multicastPathTransitionName(
    kind: nz_net.lab.MulticastPathTransitionKind,
) []const u8 {
    return switch (kind) {
        .routed => "routed",
        .bridged => "bridged",
        .inconsistent => "inconsistent",
    };
}
