//! 默认 `.zig_std` 密码学 provider。
//!
//! 提供 Zig 0.17.1 标准库实际具备的能力，并显式暴露局限：没有 TLS 服务端、
//! 客户端不发送 ALPN，Ed448 原语未实现。能力声明与实际实现保持一一对应。

const std = @import("std");

pub const ProviderId = enum {
    zig_std,
};

pub const TlsVersion = enum {
    tls_1_2,
    tls_1_3,
};

pub const DnssecAlgorithm = enum(u8) {
    rsasha1 = 5,
    rsasha1_nsec3_sha1 = 7,
    rsasha256 = 8,
    rsasha512 = 10,
    ecdsap256sha256 = 13,
    ecdsap384sha384 = 14,
    ed25519 = 15,
};

pub const DsDigestAlgorithm = enum(u8) {
    sha1 = 1,
    sha256 = 2,
    sha384 = 4,
};

pub const TlsCapabilities = struct {
    client: bool,
    server: bool,
    client_alpn: bool,
    versions: []const TlsVersion,
};

pub const Capabilities = struct {
    tls: TlsCapabilities,
    dnssec_validation_algorithms: []const DnssecAlgorithm,
    ds_digest_algorithms: []const DsDigestAlgorithm,
};

pub const Provider = struct {
    id: ProviderId,
    capabilities: Capabilities,
};

const supported_tls_versions = [_]TlsVersion{ .tls_1_2, .tls_1_3 };
const supported_dnssec_algorithms = [_]DnssecAlgorithm{
    .rsasha1,
    .rsasha1_nsec3_sha1,
    .rsasha256,
    .rsasha512,
    .ecdsap256sha256,
    .ecdsap384sha384,
    .ed25519,
};
const supported_ds_digests = [_]DsDigestAlgorithm{
    .sha1,
    .sha256,
    .sha384,
};

pub const zig_std = Provider{
    .id = .zig_std,
    .capabilities = .{
        .tls = .{
            .client = true,
            .server = false,
            .client_alpn = false,
            .versions = &supported_tls_versions,
        },
        .dnssec_validation_algorithms = &supported_dnssec_algorithms,
        .ds_digest_algorithms = &supported_ds_digests,
    },
};

pub fn defaultProvider() Provider {
    return zig_std;
}

pub fn dnssecAlgorithmSupported(value: u8) bool {
    return switch (value) {
        5, 7, 8, 10, 13, 14, 15 => true,
        else => false,
    };
}

pub fn dsDigestSupported(value: u8) bool {
    return switch (value) {
        1, 2, 4 => true,
        else => false,
    };
}

pub const TlsClient = std.crypto.tls.Client;
pub const TlsAlert = std.crypto.tls.Alert;
pub const Entropy = [TlsClient.Options.entropy_len]u8;

/// 与标准库 TLS 客户端一一对应的显式 provider 选项。
pub const TlsClientOptions = struct {
    host: @FieldType(TlsClient.Options, "host"),
    ca: @FieldType(TlsClient.Options, "ca"),
    write_buffer: []u8,
    read_buffer: []u8,
    entropy: *const Entropy,
    realtime_now: std.Io.Timestamp,
    ssl_key_log: ?*TlsClient.SslKeyLog = null,
    allow_truncation_attacks: bool = false,
    alert: ?*TlsAlert = null,
};

pub fn initTlsClient(
    input: *std.Io.Reader,
    output: *std.Io.Writer,
    options: TlsClientOptions,
) TlsClient.InitError!TlsClient {
    return TlsClient.init(input, output, .{
        .host = options.host,
        .ca = options.ca,
        .write_buffer = options.write_buffer,
        .read_buffer = options.read_buffer,
        .entropy = options.entropy,
        .realtime_now = options.realtime_now,
        .ssl_key_log = options.ssl_key_log,
        .allow_truncation_attacks = options.allow_truncation_attacks,
        .alert = options.alert,
    });
}

test "crypto_provider_capabilities_match_stdlib_policy" {
    const provider = defaultProvider();
    try std.testing.expectEqual(ProviderId.zig_std, provider.id);
    try std.testing.expect(provider.capabilities.tls.client);
    try std.testing.expect(!provider.capabilities.tls.server);
    try std.testing.expect(!provider.capabilities.tls.client_alpn);
    try std.testing.expectEqual(@as(usize, 2), provider.capabilities.tls.versions.len);
    try std.testing.expectEqual(TlsVersion.tls_1_2, provider.capabilities.tls.versions[0]);
    try std.testing.expectEqual(TlsVersion.tls_1_3, provider.capabilities.tls.versions[1]);
    try std.testing.expectEqual(@as(usize, 7), provider.capabilities.dnssec_validation_algorithms.len);
    try std.testing.expect(dnssecAlgorithmSupported(5));
    try std.testing.expect(dnssecAlgorithmSupported(7));
    try std.testing.expect(dnssecAlgorithmSupported(8));
    try std.testing.expect(dnssecAlgorithmSupported(10));
    try std.testing.expect(dnssecAlgorithmSupported(13));
    try std.testing.expect(dnssecAlgorithmSupported(14));
    try std.testing.expect(dnssecAlgorithmSupported(15));
    try std.testing.expect(!dnssecAlgorithmSupported(16));
    try std.testing.expect(dsDigestSupported(1));
    try std.testing.expect(dsDigestSupported(2));
    try std.testing.expect(dsDigestSupported(4));
    try std.testing.expectEqual(@as(usize, 240), TlsClient.Options.entropy_len);
    const init_tls = initTlsClient;
    try std.testing.expect(@typeInfo(@TypeOf(init_tls)).@"fn".param_types.len == 3);
}
