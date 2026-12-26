//! `nz` 密码学 provider 边界。
//!
//! 默认实现完全来自 Zig 标准库；协议模块通过 provider 描述能力并显式注入
//! 熵、时间和缓冲，不自行获取系统熵或读取墙钟。

pub const provider = @import("crypto/provider.zig");
pub const Provider = provider.Provider;
pub const ProviderId = provider.ProviderId;
pub const Capabilities = provider.Capabilities;
pub const TlsCapabilities = provider.TlsCapabilities;
pub const TlsVersion = provider.TlsVersion;
pub const DnssecAlgorithm = provider.DnssecAlgorithm;
pub const DsDigestAlgorithm = provider.DsDigestAlgorithm;
pub const TlsClient = provider.TlsClient;
pub const TlsAlert = provider.TlsAlert;
pub const TlsClientOptions = provider.TlsClientOptions;
pub const Entropy = provider.Entropy;
pub const zig_std = provider.zig_std;
pub const defaultProvider = provider.defaultProvider;
pub const initTlsClient = provider.initTlsClient;
pub const dnssecAlgorithmSupported = provider.dnssecAlgorithmSupported;
pub const dsDigestSupported = provider.dsDigestSupported;

test {
    _ = provider;
}
