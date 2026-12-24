//! 工具 218：原版 netwox 内部自测套件的信息型入口。
//!
//! 对照 `spec/netwox/info/218.md` 与 `tools/000218.c`。nz 不移植原 C
//! 测试执行器；本入口只报告 Zig 验证方式、24 组原版自测及当前覆盖状态。

const std = @import("std");
const cli_mod = @import("runtime.zig");
const tool_schemas = @import("tool_schemas.zig");
const memfmt = @import("memfmt.zig");

const RunCtx = cli_mod.RunCtx;
const Fail = cli_mod.Fail;

/// 工具 218 信息型入口错误。
pub const Tool218Error = error{
    /// 参数解析失败。
    Parse,
} || error{OutOfMemory};

/// 原版自测组在 nz 中的覆盖分类。
const Coverage = enum {
    direct,
    related,
    gap,
};

const LegacyGroup = struct {
    name: []const u8,
    coverage: Coverage,
    evidence: []const u8,
};

const LEGACY_GROUPS = [_]LegacyGroup{
    .{
        .name = "asn1/asn1pktber",
        .coverage = .related,
        .evidence = "ASN.1 tests present; full BER static sample set pending",
    },
    .{
        .name = "crypto/des",
        .coverage = .direct,
        .evidence = "DES fixed vector in SMB crypto tests",
    },
    .{
        .name = "crypto/hmac",
        .coverage = .related,
        .evidence = "HMAC-MD5 via NTLMv2 vectors; generic HMAC matrix pending",
    },
    .{
        .name = "crypto/md",
        .coverage = .direct,
        .evidence = "MD4 RFC vectors plus MD5 standard and streaming vectors",
    },
    .{
        .name = "crypto/md2",
        .coverage = .direct,
        .evidence = "MD2 RFC vectors plus streaming",
    },
    .{
        .name = "crypto/ripemd",
        .coverage = .direct,
        .evidence = "RIPEMD-128/160 official vectors plus streaming",
    },
    .{
        .name = "crypto/sha1",
        .coverage = .direct,
        .evidence = "SHA-1 standard vectors plus streaming",
    },
    .{
        .name = "crypto/sha224256",
        .coverage = .direct,
        .evidence = "SHA-224/SHA-256 standard vectors plus streaming",
    },
    .{
        .name = "crypto/sha384512",
        .coverage = .direct,
        .evidence = "SHA-384/SHA-512 standard vectors plus streaming",
    },
    .{
        .name = "dhcp4/dhcp4hdr",
        .coverage = .related,
        .evidence = "DHCPv4 flow tests; legacy header static vectors pending",
    },
    .{
        .name = "mimetypes/mimetypes",
        .coverage = .gap,
        .evidence = "No MIME type mapping or tests found",
    },
    .{
        .name = "ntp/ntphdr",
        .coverage = .direct,
        .evidence = "NTP header round-trip and all-fields tests",
    },
    .{
        .name = "rules/rulesfile",
        .coverage = .gap,
        .evidence = "No rules-file parser or tests found",
    },
    .{
        .name = "rules/rules",
        .coverage = .gap,
        .evidence = "No rules-expression implementation or tests found",
    },
    .{
        .name = "smb/smbser83",
        .coverage = .gap,
        .evidence = "No 8.3 long-to-short tests found",
    },
    .{
        .name = "smb/smbsercase",
        .coverage = .gap,
        .evidence = "No SMB case-fold table tests found",
    },
    .{
        .name = "smb/smbserglob",
        .coverage = .related,
        .evidence = "SMB glob tests present; full legacy matrix pending",
    },
    .{
        .name = "smb/winauthlm",
        .coverage = .direct,
        .evidence = "LM hash and challenge-response vectors",
    },
    .{
        .name = "smb/winauthntlmv1",
        .coverage = .direct,
        .evidence = "NTLMv1 hash vector",
    },
    .{
        .name = "smb/winauthntlmv2",
        .coverage = .direct,
        .evidence = "NTLMv2 response vectors",
    },
    .{
        .name = "snmp/snmppkt",
        .coverage = .related,
        .evidence = "SNMP packet/protocol tests; static sample matrix pending",
    },
    .{
        .name = "time",
        .coverage = .related,
        .evidence = "Time conversion tests; dedicated legacy boundaries pending",
    },
    .{
        .name = "tracertdisc",
        .coverage = .related,
        .evidence = "Trace graph tests; full legacy path matrix pending",
    },
    .{
        .name = "url/urllocal",
        .coverage = .related,
        .evidence = "Spider URL/local round-trip; encoding boundaries pending",
    },
};

/// 解析空参数表并返回稳定信息文本。
pub fn runTool218(
    ctx: *RunCtx,
    tool_arguments: []const []const u8,
    failure: ?*Fail,
) Tool218Error![]u8 {
    const schema = tool_schemas.tool218Schema();
    const outcome = cli_mod.parseArgs(
        ctx.allocator,
        ctx.io,
        &schema,
        tool_arguments,
        .cli,
        failure,
    ) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Parse,
    };
    return switch (outcome) {
        .help => formatInfo(ctx.allocator),
        .parsed => formatInfo(ctx.allocator),
    };
}

fn formatInfo(allocator: std.mem.Allocator) error{OutOfMemory}![]u8 {
    const meta = tool_schemas.textMetaForTool(218).?;
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.print("{s}\n\n{s}\n", .{ meta.usage, meta.help });
    try buf.writeAll("\nNo tests were executed.\n\n");
    try buf.writeAll("Run the Zig validation suite instead:\n");
    try buf.writeAll("  zig build test\n");
    try buf.writeAll("  zig build test --summary all\n");
    try buf.writeAll("  pre-commit run --all-files\n\n");
    try buf.print(
        "Legacy 24-group coverage map ({d} direct, {d} related, {d} gaps):\n",
        .{
            countCoverage(.direct),
            countCoverage(.related),
            countCoverage(.gap),
        },
    );
    for (LEGACY_GROUPS, 1..) |group, index| {
        try buf.print(
            "  {d:>2}. {s} [{s}] - {s}\n",
            .{ index, group.name, @tagName(group.coverage), group.evidence },
        );
    }
    try buf.writeAll(
        "\nLegend:\n" ++
            "  direct  - current Zig tests cover the principal legacy vectors\n" ++
            "  related - protocol path is covered; full legacy vectors remain unverified\n" ++
            "  gap     - no direct Zig implementation or test found yet\n" ++
            "\nEvidence and remaining gaps:\n" ++
            "  spec/netwox/info/218.md\n" ++
            "  doc/alignment-matrix.md\n" ++
            "  doc/alignment-report.json\n" ++
            "\nThis information-only command never runs tests or touches the network.\n",
    );
    return buf.toOwned();
}

fn countCoverage(wanted: Coverage) usize {
    var count: usize = 0;
    for (LEGACY_GROUPS) |group| {
        if (group.coverage == wanted) count += 1;
    }
    return count;
}
