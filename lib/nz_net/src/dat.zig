//! `dat` 子集：缓冲、编解码、Internet 校验和。
//!
//! 对照 `spec/netwib/dat.md` 与 netwib `dat/{buf,bufenc,bufdec,checksum}.h`。
//! 不引入额外运行时依赖（Base64 等为自研实现）。

const std = @import("std");

pub const buffer = @import("dat/buffer.zig");
pub const asn1 = @import("dat/asn1.zig");
pub const checksum = @import("dat/checksum.zig");
pub const decode = @import("dat/decode.zig");
pub const encode = @import("dat/encode.zig");
pub const hash = @import("dat/hash.zig");
pub const html = @import("dat/html.zig");
pub const regexp = @import("dat/regexp.zig");
pub const time = @import("dat/time.zig");
pub const url = @import("dat/url.zig");
pub const syslog = @import("dat/syslog.zig");
pub const xor = @import("dat/xor.zig");

pub const ByteBuffer = buffer.ByteBuffer;
pub const InternetChecksum = checksum.InternetChecksum;
pub const checksumBytes = checksum.checksumBytes;
pub const DecodeFormat = decode.DecodeFormat;
pub const decodeInput = decode.decodeInput;
pub const EncodeFormat = encode.EncodeFormat;
pub const encodeBytes = encode.encodeBytes;
pub const HashAlg = hash.HashAlg;
pub const Digest = hash.Digest;
pub const Hasher = hash.Hasher;
pub const hashBytes = hash.hash;
pub const hashHex = hash.hashHex;
pub const hashFile = hash.hashFile;
pub const hexDigest = hash.hexDigest;
pub const HtmlElementAttr = html.ElementAttr;
pub const HtmlUrlItem = html.UrlItem;
pub const HtmlExtractedUrls = html.ExtractedUrls;
pub const decodeHtmlData = html.decodeData;
pub const extractHtmlUrls = html.extractUrls;
pub const htmlMakeAbsolute = html.makeAbsolute;
pub const htmlUnlinkLocal = html.unlinkLocal;
pub const DateTime = time.DateTime;
pub const fromUnixSeconds = time.fromUnixSeconds;
pub const Regex = regexp.Regex;
pub const UrlScheme = url.Scheme;
pub const UrlSchemeInfo = url.SchemeInfo;
pub const decodeUrlScheme = url.decodeScheme;
pub const canonicalizeUrl = url.canonicalize;
pub const resolveUrl = url.resolve;
pub const formatSyslogMessage = syslog.formatMessage;
pub const formatSyslogServerLine = syslog.formatServerLine;

test {
    std.testing.refAllDecls(@This());
    _ = @import("dat/buffer.zig");
    _ = @import("dat/asn1.zig");
    _ = @import("dat/checksum.zig");
    _ = @import("dat/decode.zig");
    _ = @import("dat/encode.zig");
    _ = @import("dat/hash.zig");
    _ = @import("dat/html.zig");
    _ = @import("dat/regexp.zig");
    _ = @import("dat/time.zig");
    _ = @import("dat/url.zig");
    _ = @import("dat/syslog.zig");
    _ = @import("dat/xor.zig");
}
