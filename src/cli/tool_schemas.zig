//! 工具参数 schema 与 help 元数据（按工具号按需挂载）。

const std = @import("std");
const nz_arg = @import("nz_arg");

const ArgSpec = nz_arg.ArgSpec;
const ArgSchema = nz_arg.ArgSchema;

/// Advanced 标记（ArgSpec 字段为布尔；Rust 期是 builder 方法）。
fn adv(base: ArgSpec) ArgSpec {
    var copy = base;
    copy.advanced = true;
    return copy;
}

/// 默认开启的布尔（对照 C 的 `"1"` 默认值）。
fn boolWithDefault(key: u8, long_name: []const u8, help: []const u8, enabled: bool) ArgSpec {
    var spec = ArgSpec.optionalBool(key, long_name, help);
    spec.default = if (enabled) "1" else "0";
    return spec;
}

/// 某工具的静态说明（toolhelp 用）。
pub const ToolTextMeta = struct {
    /// 帮助正文。
    help: []const u8,
    /// 示例命令行。
    example: []const u8,
    /// Usage 行。
    usage: []const u8,
};

/// 工具 0 完整开关表（对照 `doc/netwox/tool0.md`）。
///
/// 静态描述表非法时 panic（构建期即暴露）。
const tool0_specs = [_]ArgSpec{
    ArgSpec.optionalBool('t', "tools", "list tools for GUI"),
    ArgSpec.optionalBool('h', "toolhelp", "tool help for GUI"),
    ArgSpec.optionalBool('f', "formupdate", "form update"),
    ArgSpec.optionalBool('r', "run", "run from file"),
    ArgSpec.optionalBool('R', "run-key", "run with key handling"),
    ArgSpec.optionalBool('k', "kill", "kill tool"),
    ArgSpec.optionalBool('e', "error", "format error"),
    ArgSpec.optionalBool('c', "conf", "export conf"),
    ArgSpec.optionalBool('v', "version", "version"),
    ArgSpec.optionalString('b', "buf", "buffer or path", null),
    ArgSpec.optionalU32('u', "uint", "tool id or error code", 0),
};

pub fn tool0Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool0_specs, null) catch unreachable;
}

/// 工具 1 参数表（对照 `000001.c` / `spec/netwox/info/001.md`）。
const tool1_specs = [_]ArgSpec{
    ArgSpec.optionalBool('d', "devices", "display devices"),
    ArgSpec.optionalBool('i', "ip", "display ip addresses"),
    ArgSpec.optionalBool('a', "arpcache", "display arp cache and neighbors"),
    ArgSpec.optionalBool('r', "routes", "display routes"),
};

pub fn tool1Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool1_specs, null) catch unreachable;
}

/// 工具 2 参数表（无参数；对照 `000002.c`）。
const tool2_specs = [_]ArgSpec{};

pub fn tool2Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool2_specs, null) catch unreachable;
}

/// 工具 3 参数表（对照 `000003.c` / `spec/netwox/info/003.md`）。
const tool3_specs = [_]ArgSpec{
    adv(ArgSpec.optionalBool('t', "title", "display titles")),
    adv(ArgSpec.optionalBool('i', "ip", "obtain IP address")),
    adv(ArgSpec.optionalBool('h', "host", "obtain hostname")),
    adv(ArgSpec.optionalBool('H', "hosts", "obtain hostnames")),
    adv(ArgSpec.optionalBool('e', "eth", "obtain Ethernet address")),
    adv(ArgSpec.optionalBool('a', "all", "display all IP addresses")),
    ArgSpec.requiredString('q', "query", "IP address or hostname"),
};

pub fn tool3Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool3_specs, null) catch unreachable;
}

/// 工具 4 参数表（对照 `000004.c` / `spec/netwox/info/004.md`）。
const tool4_specs = [_]ArgSpec{
    adv(ArgSpec.optionalBool('t', "title", "display titles")),
    adv(ArgSpec.optionalBool('i', "ip", "obtain IP address")),
    adv(ArgSpec.optionalBool('h', "host", "obtain hostname")),
    adv(ArgSpec.optionalBool('H', "hosts", "obtain hostnames")),
    ArgSpec.requiredString('e', "eth", "Ethernet address"),
};

const tool5_specs = [_]ArgSpec{
    ArgSpec.optionalBool('u', "unresolved", "display unresolved items"),
    ArgSpec.requiredString('i', "ips", "list/range of IPs (e.g. 192.168.1.0/24)"),
};

pub fn tool5Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool5_specs, null) catch unreachable;
}

/// 工具 6 参数表（对照 `000006.c` / `spec/netwox/info/006.md`）。
const tool6_specs = [_]ArgSpec{
    ArgSpec.optionalBool('t', "title", "display titles"),
    ArgSpec.optionalBool('d', "device", "obtain device"),
    ArgSpec.optionalBool('i', "src-ip", "obtain source IP"),
    ArgSpec.optionalBool('I', "dst-ip", "display destination IP"),
    ArgSpec.optionalBool('e', "src-eth", "obtain source Eth"),
    ArgSpec.optionalBool('E', "dst-eth", "obtain destination Eth"),
    ArgSpec.requiredString('q', "ip", "destination IP"),
};

pub fn tool6Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool6_specs, null) catch unreachable;
}

/// 工具 7 参数表（对照 `000007.c` / `spec/netwox/sniff/007.md`）。
const tool7_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device to sniff", null),
    ArgSpec.optionalString('f', "filter", "pcap filter", null),
    adv(ArgSpec.optionalBool('r', "rawip", "sniff at IP level")),
    ArgSpec.optionalBool('p', "pause", "can pause"),
    adv(boolWithDefault('x', "extended", "display other protocols", true)),
    adv(ArgSpec.optionalBool('i', "ipreas", "reassemble IP packets")),
    adv(ArgSpec.optionalBool('t', "tcpreord", "reorder TCP packets")),
    adv(boolWithDefault('s', "screen", "display to screen", true)),
    ArgSpec.optionalString('H', "hdrencode", "header encoding type for screen", "array"),
    ArgSpec.optionalString('D', "dataencode", "data encoding type for screen", "dump"),
    adv(ArgSpec.optionalString('o', "outfile", "save in record file", "dstfile.txt")),
    adv(ArgSpec.optionalString('R', "recordencode", "encoding type for record file", "bin")),
    adv(ArgSpec.optionalU32('c', "split-size", "maximum size of record in bytes", 0)),
    adv(ArgSpec.optionalU32('C', "split-age", "maximum age of record in seconds", 0)),
    adv(ArgSpec.optionalBool('Q', "losepriv", "drop privileges on Linux")),
};

pub fn tool7Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool7_specs, null) catch unreachable;
}

/// 工具 8 参数表（对照 `000008.c` / `spec/netwox/sniff/008.md`）。
const tool8_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device to sniff", null),
    ArgSpec.optionalString('f', "filter", "pcap filter", null),
};

pub fn tool8Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool8_specs, null) catch unreachable;
}

/// 工具 9 参数表（对照 `000009.c` / `spec/netwox/sniff/009.md`）。
const tool9_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device to sniff", null),
    ArgSpec.optionalString('f', "filter", "pcap filter", null),
};

pub fn tool9Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool9_specs, null) catch unreachable;
}

/// 工具 10 参数表（对照 `000010.c` / `spec/netwox/sniff/010.md`）。
const tool10_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device to sniff", null),
    ArgSpec.optionalString('f', "filter", "pcap filter", null),
};

pub fn tool10Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool10_specs, null) catch unreachable;
}

/// 工具 11 参数表（对照 `000011.c` / `spec/netwox/sniff/011.md`）。
const tool11_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device to sniff", null),
    ArgSpec.optionalString('f', "filter", "pcap filter", null),
    adv(ArgSpec.optionalBool('r', "rawip", "sniff at IP level")),
    adv(ArgSpec.optionalBool('i', "ipreas", "reassemble IP packets")),
};

pub fn tool11Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool11_specs, null) catch unreachable;
}

/// 工具 102 参数表（对照 `000102.c` / `spec/netwox/dns/102.md`）。
const tool102_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 53)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('n', "name", "name to query"),
    ArgSpec.requiredString('y', "type", "type (a, ptr, ns, etc.)"),
    adv(ArgSpec.optionalString('c', "class", "class (in, ch, etc.)", "in")),
    adv(ArgSpec.optionalBool('u', "recurdesired", "recursion desired")),
    adv(ArgSpec.optionalBool('C', "tcp", "use TCP instead of UDP")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool102Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool102_specs, null) catch unreachable;
}

/// 工具 103 参数表（对照 `000103.c` / `spec/netwox/dns/103.md`）。
const tool103_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 53)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.optionalBool('C', "tcp", "use TCP instead of UDP"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool103Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool103_specs, null) catch unreachable;
}

/// 工具 104 参数表（对照 `000104.c` / `spec/netwox/dns/104.md`）。
const tool104_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 53)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "IP type when src-ip is unset", "ip4")),
    ArgSpec.requiredString('h', "hostname", "hostname used for PTR/MX answers"),
    ArgSpec.requiredString('H', "hostnameip", "IP address returned for A queries"),
    ArgSpec.requiredString('a', "authns", "authoritative name server"),
    ArgSpec.requiredString('A', "authnsip", "authoritative name server IP"),
    adv(ArgSpec.optionalU32('T', "ttl", "ttl in seconds", 10)),
};

pub fn tool104Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool104_specs, null) catch unreachable;
}

/// 工具 105 参数表（对照 `000105.c` / `spec/netwox/dns/105.md`）。
const tool105_specs = [_]ArgSpec{
    ArgSpec.requiredString('h', "hostname", "hostname used for PTR/MX answers"),
    ArgSpec.requiredString('H', "hostnameip", "IP address returned for A queries"),
    ArgSpec.requiredString('a', "authns", "authoritative name server"),
    ArgSpec.requiredString('A', "authnsip", "authoritative name server IP"),
    adv(ArgSpec.optionalU32('T', "ttl", "ttl in seconds", 10)),
    ArgSpec.optionalString('d', "device", "device to sniff", null),
    adv(ArgSpec.optionalString('f', "filter", "pcap filter", null)),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "best")),
};

pub fn tool105Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool105_specs, null) catch unreachable;
}

/// 工具 106 参数表（对照 `000106.c` / `spec/netwox/smtp/106.md`）。
const tool106_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 25)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('F', "mail-from", "MAIL FROM address", "me@example.com")),
    adv(ArgSpec.optionalString('R', "rcpt-to", "RCPT TO address", "you@example.fr")),
    ArgSpec.requiredString('f', "from", "From header address"),
    adv(ArgSpec.optionalString('n', "from-name", "From display name", null)),
    ArgSpec.requiredString('r', "to", "To header address"),
    ArgSpec.requiredString('S', "subject", "mail subject"),
    ArgSpec.optionalString('B', "file-body", "file containing email body", "file-body.txt"),
    adv(ArgSpec.optionalString('A', "file-att", "file containing email attachment", "file-att.tgz")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 180000)),
};

pub fn tool106Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool106_specs, null) catch unreachable;
}

/// 工具 107 参数表（对照 `000107.c` / `spec/netwox/nntp/107.md`）。
const tool107_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 119)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('f', "from", "sender email address"),
    adv(ArgSpec.optionalString('n', "from-name", "sender display name", null)),
    ArgSpec.requiredString('g', "newsgroup", "newsgroup name"),
    ArgSpec.requiredString('S', "subject", "article subject"),
    ArgSpec.optionalString('B', "file-body", "file containing article body", "file-body.txt"),
    adv(ArgSpec.optionalString('A', "file-att", "file containing article attachment", "file-att.tgz")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
    ArgSpec.optionalString('u', "user", "username", null),
    ArgSpec.optionalString('a', "pass", "password", null),
};

pub fn tool107Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool107_specs, null) catch unreachable;
}

/// 工具 108 参数表（对照 `000108.c` / `spec/netwox/nntp/108.md`）。
const tool108_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 119)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.optionalString('u', "user", "username", null),
    ArgSpec.optionalString('a', "pass", "password", null),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool108Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool108_specs, null) catch unreachable;
}

/// 工具 109 参数表（对照 `000109.c` / `spec/netwox/nntp/109.md`）。
const tool109_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 119)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('g', "newsgroup", "newsgroup name"),
    ArgSpec.requiredU32('n', "firstartnum", "first article number"),
    ArgSpec.optionalU32('N', "lastartnum", "last article number", 4294967295),
    ArgSpec.optionalString('u', "user", "username", null),
    ArgSpec.optionalString('a', "pass", "password", null),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool109Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool109_specs, null) catch unreachable;
}

/// 工具 12 参数表（无参数；对照 `000012.c` / `spec/netwox/info/012.md`）。
const tool12_specs = [_]ArgSpec{};

pub fn tool12Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool12_specs, null) catch unreachable;
}

/// 工具 13 参数表（无参数；对照 `000013.c` / `spec/netwox/info/013.md`）。
const tool13_specs = [_]ArgSpec{};

pub fn tool13Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool13_specs, null) catch unreachable;
}

/// 工具 14 参数表（对照 `000014.c` / `spec/netwox/record/014.md`）。
const tool14_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "file", "read from record file"),
    ArgSpec.optionalString('t', "dlt", "dlt type of data stored in record", "ether"),
    adv(ArgSpec.optionalString('d', "device", "device for spoof if dlt!=raw", null)),
    adv(ArgSpec.optionalString('i', "spoofip", "ip spoof type if dlt==raw", "best")),
    ArgSpec.optionalBool('s', "screen", "display packets before sending them"),
    ArgSpec.optionalBool('k', "keypress", "press a key for each packet"),
};

pub fn tool14Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool14_specs, null) catch unreachable;
}

/// 工具 15 参数表（对照 `000015.c` / `spec/netwox/record/015.md`）。
const tool15_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "file", "read from record file"),
    ArgSpec.optionalString('t', "dlt", "dlt type of data stored in record", "ether"),
    ArgSpec.optionalString('H', "hdrencode", "header encoding type", "array"),
    ArgSpec.optionalString('D', "dataencode", "data encoding type", "dump"),
    boolWithDefault('x', "extended", "display other protocols", true),
};

pub fn tool15Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool15_specs, null) catch unreachable;
}

/// 工具 16 参数表（对照 `000016.c` / `spec/netwox/record/016.md`）。
const tool16_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "src-file", "input record file"),
    ArgSpec.optionalString('t', "input-dlt", "dlt type of input record", "ether"),
    ArgSpec.requiredString('F', "dst-file", "output record file"),
    ArgSpec.optionalString('T', "output-dlt", "dlt type of output record", "ether"),
    ArgSpec.optionalString('r', "recordencode", "encoding type for output record", "bin"),
};

pub fn tool16Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool16_specs, null) catch unreachable;
}

/// 工具 17 参数表（对照 `000017.c` / `spec/netwox/record/017.md`）。
const tool17_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "src-file", "input record file"),
    ArgSpec.optionalString('t', "input-dlt", "dlt type of input record", "ether"),
    ArgSpec.requiredString('F', "dst-file", "output record file"),
    ArgSpec.optionalString('r', "recordencode", "encoding type for output record", "bin"),
};

pub fn tool17Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool17_specs, null) catch unreachable;
}

/// 工具 18 参数表（对照 `000018.c` / `spec/netwox/record/018.md`）。
const tool18_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "src-file", "input record file"),
    ArgSpec.optionalString('t', "input-dlt", "dlt type of input record", "ether"),
    ArgSpec.requiredString('F', "dst-file", "output record file"),
    ArgSpec.optionalString('r', "recordencode", "encoding type for output record", "bin"),
    ArgSpec.optionalBool('o', "tcpreord", "reorder TCP packets"),
};

pub fn tool18Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool18_specs, null) catch unreachable;
}

/// 工具 20 参数表（对照 `000020.c` / `spec/netwox/record/020.md`）。
const tool20_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "src-file", "input record file"),
    ArgSpec.requiredString('F', "dst-file", "output record file"),
    ArgSpec.optionalString('r', "recordencode", "encoding type for output record", "bin"),
    ArgSpec.requiredString('p', "pattern", "searched pattern"),
    ArgSpec.optionalBool('c', "case", "case sensitive"),
    boolWithDefault('S', "string", "search string", true),
    ArgSpec.optionalBool('M', "mixed", "search mixed string"),
    ArgSpec.optionalBool('R', "regexp", "search regular expression"),
};

pub fn tool20Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool20_specs, null) catch unreachable;
}

/// 工具 21 参数表（对照 `000021.c` / `spec/netwox/files/021.md`）。
const tool21_specs = [_]ArgSpec{
    ArgSpec.requiredString('n', "number", "number to convert"),
    boolWithDefault('d', "decimal", "number is decimal", true),
    ArgSpec.optionalBool('b', "binary", "number is binary"),
    ArgSpec.optionalBool('o', "octal", "number is octal"),
    ArgSpec.optionalBool('x', "hexadecimal", "number is hexadecimal"),
    ArgSpec.optionalBool('c', "char", "number is a character"),
    ArgSpec.optionalBool('t', "title", "display titles"),
    ArgSpec.optionalBool('D', "disp-decimal", "display decimal"),
    ArgSpec.optionalBool('B', "disp-binary", "display binary"),
    ArgSpec.optionalBool('O', "disp-octal", "display octal"),
    ArgSpec.optionalBool('X', "disp-hexadecimal", "display hexadecimal"),
    ArgSpec.optionalBool('C', "disp-char", "display character"),
};

pub fn tool21Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool21_specs, null) catch unreachable;
}

/// 工具 22 参数表（对照 `000022.c` / `spec/netwox/files/022.md`）。
const tool22_specs = [_]ArgSpec{
    ArgSpec.requiredString('d', "data", "data to convert"),
    boolWithDefault('s', "string", "data is string", true),
    ArgSpec.optionalBool('h', "hexa", "data is hexa"),
    ArgSpec.optionalBool('m', "mixed", "data is mixed"),
    ArgSpec.optionalBool('b', "base64", "data is base64"),
    ArgSpec.optionalBool('t', "title", "display titles"),
    ArgSpec.optionalBool('S', "disp-string", "display string"),
    ArgSpec.optionalBool('H', "disp-hexa", "display hexa"),
    ArgSpec.optionalBool('M', "disp-mixed", "display mixed"),
    ArgSpec.optionalBool('B', "disp-base64", "display base64"),
    ArgSpec.optionalBool('2', "disp-md2", "display md2"),
    ArgSpec.optionalBool('4', "disp-md4", "display md4"),
    ArgSpec.optionalBool('5', "disp-md5", "display md5"),
    ArgSpec.optionalBool('C', "disp-ripemd128", "display ripemd128"),
    ArgSpec.optionalBool('D', "disp-ripemd160", "display ripemd160"),
    ArgSpec.optionalBool('E', "disp-sha1", "display sha1"),
    ArgSpec.optionalBool('F', "disp-sha224", "display sha224"),
    ArgSpec.optionalBool('G', "disp-sha256", "display sha256"),
    ArgSpec.optionalBool('J', "disp-sha384", "display sha384"),
    ArgSpec.optionalBool('K', "disp-sha512", "display sha512"),
};

pub fn tool22Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool22_specs, null) catch unreachable;
}

/// 工具 23 参数表（对照 `000023.c` / `spec/netwox/files/023.md`）。
const tool23_specs = [_]ArgSpec{
    ArgSpec.optionalBool('e', "extended", "also display extended chars"),
    ArgSpec.optionalBool('E', "all", "display all extended chars"),
};

pub fn tool23Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool23_specs, null) catch unreachable;
}

/// 工具 24 参数表（对照 `000024.c` / `spec/netwox/files/024.md`）。
const tool24_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "list/range of IPs (e.g. 192.168.1.0/24)"),
    adv(ArgSpec.optionalBool('h', "hnrange", "display hostnames")),
    adv(ArgSpec.optionalBool('r', "iprange", "display ip-ip")),
    adv(ArgSpec.optionalBool('n', "ipnumber", "display ip/num")),
    adv(ArgSpec.optionalBool('m', "ipmask", "display ip/mask")),
};

pub fn tool24Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool24_specs, null) catch unreachable;
}

/// 工具 25 参数表（对照 `000025.c` / `spec/netwox/files/025.md`）。
const tool25_specs = [_]ArgSpec{
    ArgSpec.requiredString('d', "dir", "directory to test"),
};

pub fn tool25Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool25_specs, null) catch unreachable;
}

/// 工具 26 参数表（对照 `000026.c` / `spec/netwox/files/026.md`）。
const tool26_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "src-file", "source filename"),
    ArgSpec.optionalString('e', "encode", "encoding type", "dump"),
};

pub fn tool26Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool26_specs, null) catch unreachable;
}

/// 工具 27 参数表（对照 `000027.c` / `spec/netwox/files/027.md`）。
const tool27_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "src-file", "source filename"),
};

pub fn tool27Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool27_specs, null) catch unreachable;
}

/// 工具 28 参数表（对照 `000028.c` / `spec/netwox/files/028.md`）。
const tool28_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "src-file", "source binary file"),
    ArgSpec.requiredString('o', "dst-file", "destination dump file"),
};

pub fn tool28Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool28_specs, null) catch unreachable;
}

/// 工具 29 参数表（对照 `000029.c` / `spec/netwox/files/029.md`）。
const tool29_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "src-file", "source text file"),
    ArgSpec.requiredString('o', "dst-file", "destination binary file"),
};

pub fn tool29Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool29_specs, null) catch unreachable;
}

/// 工具 30 参数表（对照 `000030.c` / `spec/netwox/files/030.md`）。
const tool30_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "src-file", "source filename"),
    ArgSpec.requiredString('o', "dst-file", "destination filename"),
};

pub fn tool30Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool30_specs, null) catch unreachable;
}

/// 工具 31 参数表（对照 `000031.c` / `spec/netwox/files/031.md`）。
const tool31_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "src-file", "source filename"),
    ArgSpec.requiredString('o', "dst-file", "destination filename"),
};

pub fn tool31Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool31_specs, null) catch unreachable;
}

/// 工具 32 参数表（对照 `000032.c` / `spec/netwox/spoof/032.md`）。
const tool32_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device for spoof", null),
    ArgSpec.optionalString('a', "eth-src", "Ethernet src", null),
    ArgSpec.optionalString('b', "eth-dst", "Ethernet dst", "0:8:9:a:b:c"),
    ArgSpec.optionalU32('c', "eth-type", "Ethernet type", 0),
    ArgSpec.optionalString('e', "eth-data", "Ethernet data in mixed syntax", null),
};

pub fn tool32Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool32_specs, null) catch unreachable;
}

/// 工具 33 参数表（对照 `000033.c` / `spec/netwox/spoof/033.md`）。
const tool33_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device for spoof", null),
    ArgSpec.optionalString('a', "eth-src", "Ethernet src", null),
    ArgSpec.optionalString('b', "eth-dst", "Ethernet dst", "0:8:9:a:b:c"),
    ArgSpec.optionalU32('c', "eth-type", "Ethernet type", 2054),
    ArgSpec.optionalU32('e', "arp-op", "ARP op: 1=ARPREQ, 2=ARPREP, 3=RARPREQ, 4=RARPREP", 1),
    ArgSpec.optionalString('f', "arp-ethsrc", "ARP ethsrc", null),
    ArgSpec.optionalString('g', "arp-ipsrc", "ARP ipsrc", "0.0.0.0"),
    ArgSpec.optionalString('h', "arp-ethdst", "ARP ethdst", "0:0:0:0:0:0"),
    ArgSpec.optionalString('i', "arp-ipdst", "ARP ipdst", "0.0.0.0"),
};

pub fn tool33Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool33_specs, null) catch unreachable;
}

/// 工具 34 参数表（对照 `000034.c` / `spec/netwox/spoof/034.md`）。
const tool34_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device for spoof", null),
    ArgSpec.optionalString('a', "eth-src", "Ethernet src", null),
    ArgSpec.optionalString('b', "eth-dst", "Ethernet dst", "0:8:9:a:b:c"),
    ArgSpec.optionalU32('c', "ip4-tos", "IP4 tos", 0),
    ArgSpec.optionalU32('e', "ip4-id", "IP4 id (rand if unset)", 0),
    ArgSpec.optionalBool('f', "ip4-reserved", "IP4 reserved"),
    ArgSpec.optionalBool('g', "ip4-dontfrag", "IP4 dontfrag"),
    ArgSpec.optionalBool('h', "ip4-morefrag", "IP4 morefrag"),
    ArgSpec.optionalU32('i', "ip4-offsetfrag", "IP4 offsetfrag", 0),
    ArgSpec.optionalU32('j', "ip4-ttl", "IP4 ttl", 0),
    ArgSpec.optionalU32('k', "ip4-protocol", "IP4 protocol", 0),
    ArgSpec.optionalString('l', "ip4-src", "IP4 src", null),
    ArgSpec.optionalString('m', "ip4-dst", "IP4 dst", "5.6.7.8"),
    ArgSpec.optionalString('n', "ip4-opt", "IPv4 options", null),
    ArgSpec.optionalString('o', "ip4-data", "mixed data", null),
    adv(ArgSpec.optionalU32('p', "eth-type", "Ethernet type", 2048)),
    adv(ArgSpec.optionalU32('q', "ip4-ihl", "IP4 ihl", 5)),
    adv(ArgSpec.optionalU32('r', "ip4-totlen", "IP4 totlen", 0)),
    adv(ArgSpec.optionalU32('s', "ip4-checksum", "IP4 checksum", 0)),
};

pub fn tool34Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool34_specs, null) catch unreachable;
}

/// 工具 35 参数表（对照 `000035.c` / `spec/netwox/spoof/035.md`）。
const tool35_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device for spoof", null),
    ArgSpec.optionalString('a', "eth-src", "Ethernet src", null),
    ArgSpec.optionalString('b', "eth-dst", "Ethernet dst", "0:8:9:a:b:c"),
    ArgSpec.optionalU32('c', "ip4-tos", "IP4 tos", 0),
    ArgSpec.optionalU32('e', "ip4-id", "IP4 id (rand if unset)", 0),
    ArgSpec.optionalBool('f', "ip4-reserved", "IP4 reserved"),
    ArgSpec.optionalBool('g', "ip4-dontfrag", "IP4 dontfrag"),
    ArgSpec.optionalBool('h', "ip4-morefrag", "IP4 morefrag"),
    ArgSpec.optionalU32('i', "ip4-offsetfrag", "IP4 offsetfrag", 0),
    ArgSpec.optionalU32('j', "ip4-ttl", "IP4 ttl", 0),
    ArgSpec.optionalU32('k', "ip4-protocol", "IP4 protocol", 0),
    ArgSpec.optionalString('l', "ip4-src", "IP4 src", null),
    ArgSpec.optionalString('m', "ip4-dst", "IP4 dst", "5.6.7.8"),
    ArgSpec.optionalString('n', "ip4-opt", "IPv4 options", null),
    ArgSpec.optionalU32('o', "udp-src", "UDP src", 1234),
    ArgSpec.optionalU32('p', "udp-dst", "UDP dst", 80),
    ArgSpec.optionalString('q', "udp-data", "mixed data", null),
    adv(ArgSpec.optionalU32('r', "eth-type", "Ethernet type", 2048)),
    adv(ArgSpec.optionalU32('s', "ip4-ihl", "IP4 ihl", 5)),
    adv(ArgSpec.optionalU32('t', "ip4-totlen", "IP4 totlen", 0)),
    adv(ArgSpec.optionalU32('u', "ip4-checksum", "IP4 checksum", 0)),
    adv(ArgSpec.optionalU32('v', "udp-len", "UDP length", 0)),
    adv(ArgSpec.optionalU32('w', "udp-checksum", "UDP checksum", 0)),
};

pub fn tool35Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool35_specs, null) catch unreachable;
}

/// 工具 36 参数表（对照 `000036.c` / `spec/netwox/spoof/036.md`）。
const tool36_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device for spoof", null),
    ArgSpec.optionalString('a', "eth-src", "Ethernet src", null),
    ArgSpec.optionalString('b', "eth-dst", "Ethernet dst", "0:8:9:a:b:c"),
    ArgSpec.optionalU32('c', "ip4-tos", "IP4 tos", 0),
    ArgSpec.optionalU32('e', "ip4-id", "IP4 id (rand if unset)", 0),
    ArgSpec.optionalBool('f', "ip4-reserved", "IP4 reserved"),
    ArgSpec.optionalBool('g', "ip4-dontfrag", "IP4 dontfrag"),
    ArgSpec.optionalBool('h', "ip4-morefrag", "IP4 morefrag"),
    ArgSpec.optionalU32('i', "ip4-offsetfrag", "IP4 offsetfrag", 0),
    ArgSpec.optionalU32('j', "ip4-ttl", "IP4 ttl", 0),
    ArgSpec.optionalU32('k', "ip4-protocol", "IP4 protocol", 0),
    ArgSpec.optionalString('l', "ip4-src", "IP4 src", null),
    ArgSpec.optionalString('m', "ip4-dst", "IP4 dst", "5.6.7.8"),
    ArgSpec.optionalString('n', "ip4-opt", "IPv4 options", null),
    ArgSpec.optionalU32('o', "tcp-src", "TCP src", 1234),
    ArgSpec.optionalU32('p', "tcp-dst", "TCP dst", 80),
    ArgSpec.optionalU32('q', "tcp-seqnum", "TCP seqnum (rand if unset)", 0),
    ArgSpec.optionalU32('r', "tcp-acknum", "TCP acknum", 0),
    ArgSpec.optionalBool('s', "tcp-reserved1", "TCP reserved1"),
    ArgSpec.optionalBool('t', "tcp-reserved2", "TCP reserved2"),
    ArgSpec.optionalBool('u', "tcp-reserved3", "TCP reserved3"),
    ArgSpec.optionalBool('v', "tcp-reserved4", "TCP reserved4"),
    ArgSpec.optionalBool('w', "tcp-cwr", "TCP cwr"),
    ArgSpec.optionalBool('x', "tcp-ece", "TCP ece"),
    ArgSpec.optionalBool('y', "tcp-urg", "TCP urg"),
    ArgSpec.optionalBool('z', "tcp-ack", "TCP ack"),
    ArgSpec.optionalBool('A', "tcp-psh", "TCP psh"),
    ArgSpec.optionalBool('B', "tcp-rst", "TCP rst"),
    ArgSpec.optionalBool('C', "tcp-syn", "TCP syn"),
    ArgSpec.optionalBool('D', "tcp-fin", "TCP fin"),
    ArgSpec.optionalU32('E', "tcp-window", "TCP window", 0),
    ArgSpec.optionalU32('F', "tcp-urgptr", "TCP urgptr", 0),
    ArgSpec.optionalString('G', "tcp-opt", "TCP options", null),
    ArgSpec.optionalString('H', "tcp-data", "mixed data", null),
    adv(ArgSpec.optionalU32('I', "eth-type", "Ethernet type", 2048)),
    adv(ArgSpec.optionalU32('J', "ip4-ihl", "IP4 ihl", 5)),
    adv(ArgSpec.optionalU32('K', "ip4-totlen", "IP4 totlen", 0)),
    adv(ArgSpec.optionalU32('L', "ip4-checksum", "IP4 checksum", 0)),
    adv(ArgSpec.optionalU32('M', "tcp-doff", "TCP data offset", 0)),
    adv(ArgSpec.optionalU32('N', "tcp-checksum", "TCP checksum", 0)),
};

pub fn tool36Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool36_specs, null) catch unreachable;
}

/// 工具 37 参数表（对照 `000037.c` / `spec/netwox/spoof/037.md`）。
const tool37_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device for spoof", null),
    ArgSpec.optionalString('a', "eth-src", "Ethernet src", null),
    ArgSpec.optionalString('b', "eth-dst", "Ethernet dst", "0:8:9:a:b:c"),
    ArgSpec.optionalU32('c', "ip4-tos", "IP4 tos", 0),
    ArgSpec.optionalU32('e', "ip4-id", "IP4 id (rand if unset)", 0),
    ArgSpec.optionalBool('f', "ip4-reserved", "IP4 reserved"),
    ArgSpec.optionalBool('g', "ip4-dontfrag", "IP4 dontfrag"),
    ArgSpec.optionalBool('h', "ip4-morefrag", "IP4 morefrag"),
    ArgSpec.optionalU32('i', "ip4-offsetfrag", "IP4 offsetfrag", 0),
    ArgSpec.optionalU32('j', "ip4-ttl", "IP4 ttl", 0),
    ArgSpec.optionalU32('k', "ip4-protocol", "IP4 protocol", 0),
    ArgSpec.optionalString('l', "ip4-src", "IP4 src", null),
    ArgSpec.optionalString('m', "ip4-dst", "IP4 dst", "5.6.7.8"),
    ArgSpec.optionalString('n', "ip4-opt", "IPv4 options", null),
    ArgSpec.optionalU32('o', "icmp-type", "ICMP type", 0),
    ArgSpec.optionalU32('p', "icmp-code", "ICMP code", 0),
    adv(ArgSpec.optionalU32('q', "eth-type", "Ethernet type", 2048)),
    adv(ArgSpec.optionalU32('r', "ip4-ihl", "IP4 ihl", 5)),
    adv(ArgSpec.optionalU32('s', "ip4-totlen", "IP4 totlen", 0)),
    adv(ArgSpec.optionalU32('t', "ip4-checksum", "IP4 checksum", 0)),
    adv(ArgSpec.optionalU32('u', "icmp-checksum", "ICMP checksum", 0)),
};

pub fn tool37Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool37_specs, null) catch unreachable;
}

/// 工具 38 参数表（对照 `000038.c` / `spec/netwox/spoof/038.md`）。
const tool38_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('a', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('p', "ip4-ihl", "IP4 ihl", 5)),
    ArgSpec.optionalU32('c', "ip4-tos", "IP4 tos", 0),
    adv(ArgSpec.optionalU32('q', "ip4-totlen", "IP4 totlen", 0)),
    ArgSpec.optionalU32('e', "ip4-id", "IP4 id (rand if unset)", 0),
    ArgSpec.optionalBool('f', "ip4-reserved", "IP4 reserved"),
    ArgSpec.optionalBool('g', "ip4-dontfrag", "IP4 dontfrag"),
    ArgSpec.optionalBool('h', "ip4-morefrag", "IP4 morefrag"),
    ArgSpec.optionalU32('i', "ip4-offsetfrag", "IP4 offsetfrag", 0),
    ArgSpec.optionalU32('j', "ip4-ttl", "IP4 ttl", 0),
    ArgSpec.optionalU32('k', "ip4-protocol", "IP4 protocol", 0),
    adv(ArgSpec.optionalU32('r', "ip4-checksum", "IP4 checksum", 0)),
    ArgSpec.optionalString('l', "ip4-src", "IP4 src", null),
    ArgSpec.optionalString('m', "ip4-dst", "IP4 dst", "5.6.7.8"),
    ArgSpec.optionalString('n', "ip4-opt", "IPv4 options", null),
    ArgSpec.optionalString('o', "ip4-data", "mixed data", null),
};

pub fn tool38Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool38_specs, null) catch unreachable;
}

/// 工具 39 参数表（对照 `000039.c` / `spec/netwox/spoof/039.md`）。
const tool39_specs = [_]ArgSpec{
    ArgSpec.optionalU32('c', "ip4-tos", "IP4 tos", 0),
    ArgSpec.optionalU32('e', "ip4-id", "IP4 id (rand if unset)", 0),
    ArgSpec.optionalBool('f', "ip4-reserved", "IP4 reserved"),
    ArgSpec.optionalBool('g', "ip4-dontfrag", "IP4 dontfrag"),
    ArgSpec.optionalBool('h', "ip4-morefrag", "IP4 morefrag"),
    ArgSpec.optionalU32('i', "ip4-offsetfrag", "IP4 offsetfrag", 0),
    ArgSpec.optionalU32('j', "ip4-ttl", "IP4 ttl", 0),
    ArgSpec.optionalU32('k', "ip4-protocol", "IP4 protocol", 0),
    ArgSpec.optionalString('l', "ip4-src", "IP4 src", null),
    ArgSpec.optionalString('m', "ip4-dst", "IP4 dst", "5.6.7.8"),
    ArgSpec.optionalString('n', "ip4-opt", "IPv4 options", null),
    ArgSpec.optionalU32('o', "udp-src", "UDP src", 1234),
    ArgSpec.optionalU32('p', "udp-dst", "UDP dst", 80),
    ArgSpec.optionalString('q', "udp-data", "mixed data", null),
    adv(ArgSpec.optionalString('a', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('s', "ip4-ihl", "IP4 ihl", 5)),
    adv(ArgSpec.optionalU32('t', "ip4-totlen", "IP4 totlen", 0)),
    adv(ArgSpec.optionalU32('u', "ip4-checksum", "IP4 checksum", 0)),
    adv(ArgSpec.optionalU32('v', "udp-len", "UDP length", 0)),
    adv(ArgSpec.optionalU32('w', "udp-checksum", "UDP checksum", 0)),
};

pub fn tool39Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool39_specs, null) catch unreachable;
}

/// 工具 40 参数表（对照 `000040.c` / `spec/netwox/spoof/040.md`）。
const tool40_specs = [_]ArgSpec{
    ArgSpec.optionalU32('c', "ip4-tos", "IP4 tos", 0),
    ArgSpec.optionalU32('e', "ip4-id", "IP4 id (rand if unset)", 0),
    ArgSpec.optionalBool('f', "ip4-reserved", "IP4 reserved"),
    ArgSpec.optionalBool('g', "ip4-dontfrag", "IP4 dontfrag"),
    ArgSpec.optionalBool('h', "ip4-morefrag", "IP4 morefrag"),
    ArgSpec.optionalU32('i', "ip4-offsetfrag", "IP4 offsetfrag", 0),
    ArgSpec.optionalU32('j', "ip4-ttl", "IP4 ttl", 0),
    ArgSpec.optionalU32('k', "ip4-protocol", "IP4 protocol", 0),
    ArgSpec.optionalString('l', "ip4-src", "IP4 src", null),
    ArgSpec.optionalString('m', "ip4-dst", "IP4 dst", "5.6.7.8"),
    ArgSpec.optionalString('n', "ip4-opt", "IPv4 options", null),
    ArgSpec.optionalU32('o', "tcp-src", "TCP src", 1234),
    ArgSpec.optionalU32('p', "tcp-dst", "TCP dst", 80),
    ArgSpec.optionalU32('q', "tcp-seqnum", "TCP seqnum (rand if unset)", 0),
    ArgSpec.optionalU32('r', "tcp-acknum", "TCP acknum", 0),
    ArgSpec.optionalBool('s', "tcp-reserved1", "TCP reserved1"),
    ArgSpec.optionalBool('t', "tcp-reserved2", "TCP reserved2"),
    ArgSpec.optionalBool('u', "tcp-reserved3", "TCP reserved3"),
    ArgSpec.optionalBool('v', "tcp-reserved4", "TCP reserved4"),
    ArgSpec.optionalBool('w', "tcp-cwr", "TCP cwr"),
    ArgSpec.optionalBool('x', "tcp-ece", "TCP ece"),
    ArgSpec.optionalBool('y', "tcp-urg", "TCP urg"),
    ArgSpec.optionalBool('z', "tcp-ack", "TCP ack"),
    ArgSpec.optionalBool('A', "tcp-psh", "TCP psh"),
    ArgSpec.optionalBool('B', "tcp-rst", "TCP rst"),
    ArgSpec.optionalBool('C', "tcp-syn", "TCP syn"),
    ArgSpec.optionalBool('D', "tcp-fin", "TCP fin"),
    ArgSpec.optionalU32('E', "tcp-window", "TCP window", 0),
    ArgSpec.optionalU32('F', "tcp-urgptr", "TCP urgptr", 0),
    ArgSpec.optionalString('G', "tcp-opt", "TCP options", null),
    ArgSpec.optionalString('H', "tcp-data", "mixed data", null),
    adv(ArgSpec.optionalString('a', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('J', "ip4-ihl", "IP4 ihl", 5)),
    adv(ArgSpec.optionalU32('K', "ip4-totlen", "IP4 totlen", 0)),
    adv(ArgSpec.optionalU32('L', "ip4-checksum", "IP4 checksum", 0)),
    adv(ArgSpec.optionalU32('M', "tcp-doff", "TCP data offset", 0)),
    adv(ArgSpec.optionalU32('N', "tcp-checksum", "TCP checksum", 0)),
};

pub fn tool40Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool40_specs, null) catch unreachable;
}

/// 工具 41 参数表（对照 `000041.c` / `spec/netwox/spoof/041.md`）。
const tool41_specs = [_]ArgSpec{
    ArgSpec.optionalU32('c', "ip4-tos", "IP4 tos", 0),
    ArgSpec.optionalU32('e', "ip4-id", "IP4 id (rand if unset)", 0),
    ArgSpec.optionalBool('f', "ip4-reserved", "IP4 reserved"),
    ArgSpec.optionalBool('g', "ip4-dontfrag", "IP4 dontfrag"),
    ArgSpec.optionalBool('h', "ip4-morefrag", "IP4 morefrag"),
    ArgSpec.optionalU32('i', "ip4-offsetfrag", "IP4 offsetfrag", 0),
    ArgSpec.optionalU32('j', "ip4-ttl", "IP4 ttl", 0),
    ArgSpec.optionalU32('k', "ip4-protocol", "IP4 protocol", 0),
    ArgSpec.optionalString('l', "ip4-src", "IP4 src", null),
    ArgSpec.optionalString('m', "ip4-dst", "IP4 dst", "5.6.7.8"),
    ArgSpec.optionalString('n', "ip4-opt", "IPv4 options", null),
    ArgSpec.optionalU32('o', "icmp-type", "ICMP type", 0),
    ArgSpec.optionalU32('p', "icmp-code", "ICMP code", 0),
    adv(ArgSpec.optionalString('a', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('r', "ip4-ihl", "IP4 ihl", 5)),
    adv(ArgSpec.optionalU32('s', "ip4-totlen", "IP4 totlen", 0)),
    adv(ArgSpec.optionalU32('t', "ip4-checksum", "IP4 checksum", 0)),
    adv(ArgSpec.optionalU32('u', "icmp-checksum", "ICMP checksum", 0)),
};

pub fn tool41Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool41_specs, null) catch unreachable;
}

/// 工具 42–48/192 共用的样本参数表。
const sample_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('a', "spoofip", "IP spoof type", "best")),
    ArgSpec.optionalString('s', "ip4-src", "IP4 src", null),
    ArgSpec.optionalString('d', "ip4-dst", "IP4 dst", "5.6.7.8"),
    ArgSpec.optionalU32('S', "tcp-src", "TCP port src", 80),
    ArgSpec.optionalU32('D', "tcp-dst", "TCP port dst", 80),
    ArgSpec.optionalU32('n', "sample", "number of sample (1 to 5)", 1),
    ArgSpec.optionalU32('f', "fragsize", "fragment size (0=nofrag)", 0),
    ArgSpec.optionalBool('x', "display", "display"),
};

pub fn tool42Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&sample_specs, null) catch unreachable;
}

/// 工具 43 参数表；与工具 42 共用全部参数，仅固定附加 IPv4 NOOP options。
pub fn tool43Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&sample_specs, null) catch unreachable;
}

/// 工具 44 参数表；与工具 42/43 共用全部参数，固定附加 Record Route options。
pub fn tool44Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&sample_specs, null) catch unreachable;
}

/// 工具 45/192 参数表；在样本公共参数上增加 IPv4 源路由地址列表。
const sample_source_route_specs = sample_specs ++ [_]ArgSpec{
    ArgSpec.optionalString('i', "ip4opt-ips", "IP addresses for LSRR", "1.2.3.4,5.6.7.8"),
};

pub fn tool45Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&sample_source_route_specs, null) catch unreachable;
}

/// 工具 46 参数表；与工具 42 共用全部参数，固定附加 Timestamp options。
pub fn tool46Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&sample_specs, null) catch unreachable;
}

/// 工具 47 参数表；与工具 42 共用全部参数，固定附加 IP Timestamp options。
pub fn tool47Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&sample_specs, null) catch unreachable;
}

/// 工具 48 参数表；在样本公共参数上增加 IPPTS 目标 IPv4。
const sample_ippts_specs = sample_specs ++ [_]ArgSpec{
    ArgSpec.optionalString('i', "ip4opt-ip", "IP for IPPTS", null),
};

pub fn tool48Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&sample_ippts_specs, null) catch unreachable;
}

/// 工具 192 参数表：在样本公共参数上增加 SSRR 地址列表。
const sample_ssrr_specs = sample_specs ++ [_]ArgSpec{
    ArgSpec.optionalString('i', "ip4opt-ips", "IP addresses for SSRR", "1.2.3.4,5.6.7.8"),
};

pub fn tool192Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&sample_ssrr_specs, null) catch unreachable;
}

/// 工具 193 参数表（对照 `000193.c` / `spec/netwox/ident/193.md`）。
const tool193_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 113)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredU32('L', "localport", "local port of session to query"),
    ArgSpec.requiredU32('R', "remoteport", "remote port of session to query"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool193Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool193_specs, null) catch unreachable;
}

/// 工具 194 参数表（对照 `000194.c` / `spec/netwox/ident/194.md`）。
const tool194_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "IDENT destination port number", 113)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredU32('R', "remoteport", "remote port to probe"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool194Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool194_specs, null) catch unreachable;
}

/// 工具 195 参数表（对照 `000195.c` / `spec/netwox/ident/195.md`）。
const tool195_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 113)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "IP type when src-ip is unset", "ip4")),
    ArgSpec.optionalString('u', "username", "username to reply", null),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
    adv(ArgSpec.optionalString('c', "allowed-clients", "clients allowed to connect", "all")),
};

pub fn tool195Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool195_specs, null) catch unreachable;
}

const smb_client_socket_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString(
        'E',
        "src-eth",
        "source Ethernet address",
        "0:2:3:4:5:6",
    )),
    adv(ArgSpec.optionalString(
        'e',
        "dst-eth",
        "destination Ethernet address",
        "0:8:9:a:b:c",
    )),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 139)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString(
        'O',
        "ip6exts",
        "IPv6 extensions (mixed)",
        null,
    )),
};

const smb_client_common_specs = [_]ArgSpec{
    ArgSpec.optionalString('u', "user", "username", null),
    ArgSpec.optionalString('w', "password", "password", null),
    adv(ArgSpec.optionalU32(
        'v',
        "authversion",
        "0=Lanman, 1=NTLMv1, 2=NTLMv2, unset=best",
        2,
    )),
    adv(ArgSpec.optionalU32(
        'T',
        "timeout",
        "timeout in milliseconds",
        60000,
    )),
    adv(ArgSpec.optionalBool('V', "verbose", "display SMB trace")),
    adv(ArgSpec.optionalBool('D', "debug", "display SMB packets")),
    ArgSpec.optionalString(
        'N',
        "netbiosname",
        "server NetBIOS NAME",
        null,
    ),
};

/// 工具 198 参数表（对照 `000198.c` / `spec/netwox/smb/198.md`）。
const tool198_specs = smb_client_socket_specs ++ smb_client_common_specs;

pub fn tool198Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool198_specs, null) catch unreachable;
}

const smb_share_client_specs = smb_client_socket_specs ++ [_]ArgSpec{
    ArgSpec.requiredString('s', "share", "share name"),
} ++ smb_client_common_specs;

/// 工具 199 参数表（对照 `000199.c` / `spec/netwox/smb/199.md`）。
const tool199_specs = smb_share_client_specs ++ [_]ArgSpec{
    ArgSpec.requiredString('f', "dirname", "directory name"),
};

pub fn tool199Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool199_specs, null) catch unreachable;
}

/// 工具 200 参数表（对照 `000200.c` / `spec/netwox/smb/200.md`）。
const tool200_specs = tool199_specs;

pub fn tool200Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool200_specs, null) catch unreachable;
}

/// 工具 201 参数表（对照 `000201.c` / `spec/netwox/smb/201.md`）。
const tool201_specs = smb_share_client_specs ++ [_]ArgSpec{
    ArgSpec.requiredString('f', "olddirname", "old directory name"),
    ArgSpec.requiredString('F', "newdirname", "new directory name"),
};

pub fn tool201Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool201_specs, null) catch unreachable;
}

/// 工具 202 参数表（对照 `000202.c` / `spec/netwox/smb/202.md`）。
const tool202_specs = tool199_specs;

pub fn tool202Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool202_specs, null) catch unreachable;
}

/// 工具 203 参数表（对照 `000203.c` / `spec/netwox/smb/203.md`）。
const tool203_specs = smb_share_client_specs ++ [_]ArgSpec{
    ArgSpec.requiredString('f', "filename", "file name"),
};

pub fn tool203Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool203_specs, null) catch unreachable;
}

/// 工具 204 参数表（对照 `000204.c` / `spec/netwox/smb/204.md`）。
const tool204_specs = smb_share_client_specs ++ [_]ArgSpec{
    ArgSpec.requiredString('f', "oldfilename", "old file name"),
    ArgSpec.requiredString('F', "newfilename", "new file name"),
};

pub fn tool204Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool204_specs, null) catch unreachable;
}

/// 工具 205 参数表（对照 `000205.c` / `spec/netwox/smb/205.md`）。
const tool205_specs = smb_share_client_specs ++ [_]ArgSpec{
    ArgSpec.requiredString('F', "remotefilename", "remote file name"),
    ArgSpec.requiredString('f', "localfilename", "local file name"),
};

pub fn tool205Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool205_specs, null) catch unreachable;
}

/// 工具 206 参数表（对照 `000206.c` / `spec/netwox/smb/206.md`）。
const tool206_specs = smb_share_client_specs ++ [_]ArgSpec{
    ArgSpec.requiredString('f', "localfilename", "local file name"),
    ArgSpec.requiredString('F', "remotefilename", "remote file name"),
};

pub fn tool206Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool206_specs, null) catch unreachable;
}

/// 工具 207 参数表（对照 `000207.c` / `spec/netwox/smb/207.md`）。
const tool207_specs = smb_share_client_specs ++ [_]ArgSpec{
    ArgSpec.requiredString('F', "remotedirname", "remote directory name"),
    ArgSpec.requiredString('f', "localdirname", "local directory name"),
};

pub fn tool207Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool207_specs, null) catch unreachable;
}

/// 工具 208 参数表（对照 `000208.c` / `spec/netwox/smb/208.md`）。
const tool208_specs = smb_share_client_specs ++ [_]ArgSpec{
    ArgSpec.requiredString('f', "localdirname", "local directory name"),
    ArgSpec.requiredString('F', "remotedirname", "remote directory name"),
};

pub fn tool208Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool208_specs, null) catch unreachable;
}

/// 工具 209 参数表（对照 `000209.c` / `spec/netwox/smb/209.md`）。
const tool209_specs = tool199_specs;

pub fn tool209Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool209_specs, null) catch unreachable;
}

/// 工具 217 参数表（对照 `000217.c` / `spec/netwox/smb/217.md`）。
const tool217_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 139)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "IP type when src-ip is unset", "ip4")),
    ArgSpec.optionalString('s', "share", "share name", "share"),
    ArgSpec.optionalString('r', "rootdir", "root directory", "/tmp"),
    ArgSpec.optionalString('u', "user", "username needed to access", null),
    ArgSpec.optionalString('w', "password", "password needed to access", null),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 600000)),
    adv(ArgSpec.optionalString('c', "allowed-clients", "clients allowed to connect", "all")),
    adv(boolWithDefault('U', "allow-put", "allow put/write on server", true)),
    adv(ArgSpec.optionalBool('V', "verbose", "display SMB trace")),
    adv(ArgSpec.optionalBool('D', "debug", "display SMB packets")),
};

pub fn tool217Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool217_specs, null) catch unreachable;
}

/// 工具 49 参数表（对照 `000049.c` / `spec/netwox/diagnose/049.md`）。
const tool49_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('c', "max-count", "max requests", 4294967295)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('b', "beep", "beep if reached")),
    adv(ArgSpec.optionalBool('1', "display01", "display only 0 or 1")),
};

pub fn tool49Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool49_specs, null) catch unreachable;
}

/// 工具 50 参数表（对照 `000050.c` / `spec/netwox/diagnose/050.md`）。
const tool50_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('e', "dst-eth", "Ethernet dst", "0:b:b:b:b:b"),
    ArgSpec.optionalString('I', "src-ip", "IP src", "1.2.3.4"),
    adv(ArgSpec.optionalU32('c', "max-count", "max requests", 4294967295)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('b', "beep", "beep if reached")),
    adv(ArgSpec.optionalBool('1', "display01", "display only 0 or 1")),
};

pub fn tool50Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool50_specs, null) catch unreachable;
}

/// 工具 51 参数表（对照 `000051.c` / `spec/netwox/diagnose/051.md`）。
const tool51_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    ArgSpec.optionalU32('p', "dst-port", "TCP destination port", 80),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('c', "max-count", "max requests", 4294967295)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('b', "beep", "beep if reached")),
    adv(ArgSpec.optionalBool('1', "display01", "display only 0 or 1")),
};

pub fn tool51Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool51_specs, null) catch unreachable;
}

/// 工具 52 参数表（对照 `000052.c` / `spec/netwox/diagnose/052.md`）。
const tool52_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('e', "dst-eth", "Ethernet dst", "0:b:b:b:b:b"),
    ArgSpec.optionalString('I', "src-ip", "IP src", "1.2.3.4"),
    ArgSpec.optionalU32('p', "dst-port", "TCP destination port", 80),
    adv(ArgSpec.optionalU32('c', "max-count", "max requests", 4294967295)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('b', "beep", "beep if reached")),
    adv(ArgSpec.optionalBool('1', "display01", "display only 0 or 1")),
};

pub fn tool52Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool52_specs, null) catch unreachable;
}

/// 工具 53 参数表（对照 `000053.c` / `spec/netwox/diagnose/053.md`）。
const tool53_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    ArgSpec.optionalU32('p', "dst-port", "UDP destination port", 80),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('c', "max-count", "max requests", 4294967295)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('b', "beep", "beep if reached")),
    adv(ArgSpec.optionalBool('1', "display01", "display only 0 or 1")),
};

pub fn tool53Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool53_specs, null) catch unreachable;
}

/// 工具 54 参数表（对照 `000054.c` / `spec/netwox/diagnose/054.md`）。
const tool54_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('e', "dst-eth", "Ethernet dst", "0:b:b:b:b:b"),
    ArgSpec.optionalString('I', "src-ip", "IP src", "1.2.3.4"),
    ArgSpec.optionalU32('p', "dst-port", "UDP destination port", 80),
    adv(ArgSpec.optionalU32('c', "max-count", "max requests", 4294967295)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('b', "beep", "beep if reached")),
    adv(ArgSpec.optionalBool('1', "display01", "display only 0 or 1")),
};

pub fn tool54Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool54_specs, null) catch unreachable;
}

/// 工具 55 参数表（对照 `000055.c` / `spec/netwox/diagnose/055.md`）。
const tool55_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    ArgSpec.optionalU32('c', "max-count", "max requests", 4294967295),
    ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000),
    ArgSpec.optionalBool('b', "beep", "beep if reached"),
    ArgSpec.optionalBool('1', "display01", "display only 0 or 1"),
};

pub fn tool55Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool55_specs, null) catch unreachable;
}

/// 工具 56 参数表（对照 `000056.c` / `spec/netwox/diagnose/056.md`）。
const tool56_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('e', "dst-eth", "Ethernet dst", "0:b:b:b:b:b"),
    ArgSpec.optionalString('I', "src-ip", "IP src", "1.2.3.4"),
    adv(ArgSpec.optionalU32('c', "max-count", "max requests", 4294967295)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('b', "beep", "beep if reached")),
    adv(ArgSpec.optionalBool('1', "display01", "display only 0 or 1")),
};

pub fn tool56Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool56_specs, null) catch unreachable;
}

/// 工具 57 参数表（对照 `000057.c` / `spec/netwox/diagnose/057.md`）。
const tool57_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('T', "min-ttl", "min ttl", 1)),
    adv(ArgSpec.optionalU32('t', "max-ttl", "max ttl", 30)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('r', "resolve", "resolve hostname")),
};

pub fn tool57Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool57_specs, null) catch unreachable;
}

/// 工具 58 参数表（对照 `000058.c` / `spec/netwox/diagnose/058.md`）。
const tool58_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('e', "dst-eth", "Ethernet dst", "0:b:b:b:b:b"),
    ArgSpec.optionalString('I', "src-ip", "IP src", "1.2.3.4"),
    adv(ArgSpec.optionalU32('T', "min-ttl", "min ttl", 1)),
    adv(ArgSpec.optionalU32('t', "max-ttl", "max ttl", 30)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('r', "resolve", "resolve hostname")),
};

pub fn tool58Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool58_specs, null) catch unreachable;
}

/// 工具 59 参数表（对照 `000059.c` / `spec/netwox/diagnose/059.md`）。
const tool59_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    ArgSpec.optionalU32('p', "dst-port", "TCP destination port", 80),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('T', "min-ttl", "min ttl", 1)),
    adv(ArgSpec.optionalU32('t', "max-ttl", "max ttl", 30)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('r', "resolve", "resolve hostname")),
};

pub fn tool59Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool59_specs, null) catch unreachable;
}

/// 工具 60 参数表（对照 `000060.c` / `spec/netwox/diagnose/060.md`）。
const tool60_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('e', "dst-eth", "Ethernet dst", "0:b:b:b:b:b"),
    ArgSpec.optionalString('I', "src-ip", "IP src", "1.2.3.4"),
    ArgSpec.optionalU32('p', "dst-port", "TCP destination port", 80),
    adv(ArgSpec.optionalU32('T', "min-ttl", "min ttl", 1)),
    adv(ArgSpec.optionalU32('t', "max-ttl", "max ttl", 30)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('r', "resolve", "resolve hostname")),
};

pub fn tool60Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool60_specs, null) catch unreachable;
}

/// 工具 61 参数表（对照 `000061.c` / `spec/netwox/diagnose/061.md`）。
const tool61_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    ArgSpec.optionalU32('p', "dst-port", "UDP destination port", 80),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('T', "min-ttl", "min ttl", 1)),
    adv(ArgSpec.optionalU32('t', "max-ttl", "max ttl", 30)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('r', "resolve", "resolve hostname")),
};

pub fn tool61Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool61_specs, null) catch unreachable;
}

/// 工具 62 参数表（对照 `000062.c` / `spec/netwox/diagnose/062.md`）。
const tool62_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('e', "dst-eth", "Ethernet dst", "0:b:b:b:b:b"),
    ArgSpec.optionalString('I', "src-ip", "IP src", "1.2.3.4"),
    ArgSpec.optionalU32('p', "dst-port", "UDP destination port", 80),
    adv(ArgSpec.optionalU32('T', "min-ttl", "min ttl", 1)),
    adv(ArgSpec.optionalU32('t', "max-ttl", "max ttl", 30)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('r', "resolve", "resolve hostname")),
};

pub fn tool62Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool62_specs, null) catch unreachable;
}

/// 工具 63 参数表（对照 `000063.c` / `spec/netwox/diagnose/063.md`）。
const tool63_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    ArgSpec.optionalU32('p', "protocol", "IP protocol number", 1),
    ArgSpec.optionalString('D', "ip4-data", "IP payload in mixed syntax", null),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('T', "min-ttl", "min ttl", 1)),
    adv(ArgSpec.optionalU32('t', "max-ttl", "max ttl", 30)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('r', "resolve", "resolve hostname")),
};

pub fn tool63Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool63_specs, null) catch unreachable;
}

/// 工具 64 参数表（对照 `000064.c` / `spec/netwox/diagnose/064.md`）。
const tool64_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP"),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('e', "dst-eth", "Ethernet dst", "0:b:b:b:b:b"),
    ArgSpec.optionalString('I', "src-ip", "IP src", "1.2.3.4"),
    ArgSpec.optionalU32('p', "protocol", "IP protocol number", 1),
    ArgSpec.optionalString('D', "ip4-data", "IP payload in mixed syntax", null),
    adv(ArgSpec.optionalU32('T', "min-ttl", "min ttl", 1)),
    adv(ArgSpec.optionalU32('t', "max-ttl", "max ttl", 30)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('r', "resolve", "resolve hostname")),
};

pub fn tool64Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool64_specs, null) catch unreachable;
}

/// 工具 65 参数表（对照 `000065.c` / `spec/netwox/diagnose/065.md`）。
const tool65_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "list/range of IPs"),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('m', "min-ms", "min delay between packets", 0)),
    adv(ArgSpec.optionalU32('M', "max-ms", "max millisecond wait for answers", 5000)),
    adv(ArgSpec.optionalBool('u', "disp-useful", "only display useful info")),
    adv(ArgSpec.optionalU32('n', "numtargets", "number of simultaneous targets", 20)),
};

pub fn tool65Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool65_specs, null) catch unreachable;
}

/// 工具 66 参数表（对照 `000066.c` / `spec/netwox/diagnose/066.md`）。
const tool66_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "list/range of IPs"),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('I', "src-ip", "IP src", "1.2.3.4"),
    adv(ArgSpec.optionalU32('m', "min-ms", "min delay between packets", 0)),
    adv(ArgSpec.optionalU32('M', "max-ms", "max millisecond wait for answers", 5000)),
    adv(ArgSpec.optionalBool('u', "disp-useful", "only display useful info")),
    adv(ArgSpec.optionalU32('n', "numtargets", "number of simultaneous targets", 20)),
};

pub fn tool66Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool66_specs, null) catch unreachable;
}

/// 工具 67 参数表（对照 `000067.c` / `spec/netwox/diagnose/067.md`）。
const tool67_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "list/range of IPs"),
    ArgSpec.requiredString('p', "ports", "list/range of ports"),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('m', "min-ms", "min delay between packets", 0)),
    adv(ArgSpec.optionalU32('M', "max-ms", "max millisecond wait for answers", 5000)),
    adv(ArgSpec.optionalBool('u', "disp-useful", "only display useful info")),
    adv(ArgSpec.optionalU32('n', "numtargets", "number of simultaneous targets", 20)),
};

pub fn tool67Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool67_specs, null) catch unreachable;
}

/// 工具 68 参数表（对照 `000068.c` / `spec/netwox/diagnose/068.md`）。
const tool68_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "list/range of IPs"),
    ArgSpec.requiredString('p', "ports", "list/range of ports"),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('I', "src-ip", "IP src", "1.2.3.4"),
    adv(ArgSpec.optionalU32('m', "min-ms", "min delay between packets", 0)),
    adv(ArgSpec.optionalU32('M', "max-ms", "max millisecond wait for answers", 5000)),
    adv(ArgSpec.optionalBool('u', "disp-useful", "only display useful info")),
    adv(ArgSpec.optionalU32('n', "numtargets", "number of simultaneous targets", 20)),
};

pub fn tool68Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool68_specs, null) catch unreachable;
}

/// 工具 69 参数表（对照 `000069.c` / `spec/netwox/diagnose/069.md`）。
const tool69_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "list/range of IPs"),
    ArgSpec.requiredString('p', "ports", "list/range of ports"),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('m', "min-ms", "min delay between packets", 0)),
    adv(ArgSpec.optionalU32('M', "max-ms", "max millisecond wait for answers", 5000)),
    adv(ArgSpec.optionalBool('u', "disp-useful", "only display useful info")),
    adv(ArgSpec.optionalU32('n', "numtargets", "number of simultaneous targets", 20)),
};

pub fn tool69Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool69_specs, null) catch unreachable;
}

/// 工具 70 参数表（对照 `000070.c` / `spec/netwox/diagnose/070.md`）。
const tool70_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "list/range of IPs"),
    ArgSpec.requiredString('p', "ports", "list/range of ports"),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('I', "src-ip", "IP src", "1.2.3.4"),
    adv(ArgSpec.optionalU32('m', "min-ms", "min delay between packets", 0)),
    adv(ArgSpec.optionalU32('M', "max-ms", "max millisecond wait for answers", 5000)),
    adv(ArgSpec.optionalBool('u', "disp-useful", "only display useful info")),
    adv(ArgSpec.optionalU32('n', "numtargets", "number of simultaneous targets", 20)),
};

pub fn tool70Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool70_specs, null) catch unreachable;
}

/// 工具 71 参数表（对照 `000071.c` / `spec/netwox/diagnose/071.md`）。
const tool71_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "list/range of IPv4 addresses"),
    adv(ArgSpec.optionalU32('m', "min-ms", "min delay between packets", 0)),
    adv(ArgSpec.optionalU32('M', "max-ms", "max millisecond wait for answers", 5000)),
    adv(ArgSpec.optionalBool('u', "disp-useful", "only display useful info")),
    adv(ArgSpec.optionalU32('n', "numtargets", "number of simultaneous targets", 20)),
};

pub fn tool71Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool71_specs, null) catch unreachable;
}

/// 工具 72 参数表（对照 `000072.c` / `spec/netwox/diagnose/072.md`）。
/// 本工具无 `--numtargets`；内部并发槽固定为 20。
const tool72_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "list/range of IPv4 addresses"),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('I', "src-ip", "source IPv4", "1.2.3.4"),
    adv(ArgSpec.optionalU32('m', "min-ms", "min delay between packets", 0)),
    adv(ArgSpec.optionalU32('M', "max-ms", "max millisecond wait for answers", 5000)),
    adv(ArgSpec.optionalBool('u', "disp-useful", "only display useful info")),
};

pub fn tool72Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool72_specs, null) catch unreachable;
}

/// 工具 87 参数表（对照 `000087.c` / `spec/netwox/transport/087.md`）。
const tool87_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    ArgSpec.requiredU32('p', "dst-port", "destination port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('k', "decode", "keyboard input encoding", "data")),
    adv(ArgSpec.optionalString('n', "encode", "network output encoding", "data")),
};

pub fn tool87Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool87_specs, null) catch unreachable;
}

/// 工具 88 参数表（对照 `000088.c` / `spec/netwox/transport/088.md`）。
const tool88_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    ArgSpec.requiredU32('p', "dst-port", "destination port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('k', "decode", "keyboard input encoding", "data")),
    adv(ArgSpec.optionalString('n', "encode", "network output encoding", "data")),
};

pub fn tool88Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool88_specs, null) catch unreachable;
}

/// 工具 89 参数表（对照 `000089.c` / `spec/netwox/transport/089.md`）。
const tool89_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredU32('P', "src-port", "source port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "IP type when src-ip is unset", "ip4")),
    adv(ArgSpec.optionalString('k', "decode", "keyboard input encoding", "data")),
    adv(ArgSpec.optionalString('n', "encode", "network output encoding", "data")),
};

pub fn tool89Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool89_specs, null) catch unreachable;
}

/// 工具 90 参数表；与工具 89 相同，仅套接字类型和运行循环不同。
pub fn tool90Schema() ArgSchema {
    return tool89Schema();
}

/// 工具 91 参数表（对照 `000091.c` / `spec/netwox/transport/091.md`）。
const tool91_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredU32('P', "src-port", "source port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "IP type when src-ip is unset", "ip4")),
    ArgSpec.optionalBool('s', "showscreen", "show data to screen"),
    boolWithDefault('b', "echoback", "echo data back to client", true),
};

pub fn tool91Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool91_specs, null) catch unreachable;
}

/// 工具 92 参数表；与工具 91 相同，仅套接字类型和回显循环不同。
pub fn tool92Schema() ArgSchema {
    return tool91Schema();
}

/// 工具 93 参数表（对照 `000093.c` / `spec/netwox/remadm/093.md`）。
const tool93_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredU32('P', "src-port", "source port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "IP type when src-ip is unset", "ip4")),
    ArgSpec.optionalString('w', "password", "session password", "netwox"),
    adv(ArgSpec.optionalString('c', "allowed-clients", "clients allowed to connect", "all")),
    adv(ArgSpec.optionalString('r', "rootdir", "root directory for files", "/tmp")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in seconds", 60)),
    adv(boolWithDefault('X', "allow-exec", "allow remote exec", true)),
    adv(boolWithDefault('G', "allow-get", "allow remote get", true)),
    adv(boolWithDefault('U', "allow-put", "allow remote put", true)),
};

pub fn tool93Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool93_specs, null) catch unreachable;
}

/// 工具 94 参数表（对照 `000094.c` / `spec/netwox/remadm/094.md`）。
const tool94_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    ArgSpec.requiredU32('p', "dst-port", "destination port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('c', "command", "command to execute"),
    ArgSpec.optionalString('F', "dst-file", "local file for output", "dstfile.txt"),
    ArgSpec.optionalString('w', "password", "remadm password", "netwox"),
    adv(ArgSpec.optionalBool('x', "cypher", "enable weak stream encryption")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in seconds", 100)),
};

pub fn tool94Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool94_specs, null) catch unreachable;
}

/// 工具 95 参数表（对照 `000095.c` / `spec/netwox/remadm/095.md`）。
const tool95_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    ArgSpec.requiredU32('p', "dst-port", "destination port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('f', "file", "remote filename"),
    ArgSpec.optionalString('F', "dst-file", "local file for output", "dstfile.txt"),
    ArgSpec.optionalString('w', "password", "remadm password", "netwox"),
    adv(ArgSpec.optionalBool('x', "cypher", "enable weak stream encryption")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in seconds", 100)),
};

pub fn tool95Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool95_specs, null) catch unreachable;
}

/// 工具 96 参数表（对照 `000096.c` / `spec/netwox/remadm/096.md`）。
const tool96_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    ArgSpec.requiredU32('p', "dst-port", "destination port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('f', "src-file", "local source file"),
    ArgSpec.requiredString('F', "file", "remote destination file"),
    ArgSpec.optionalString('w', "password", "remadm password", "netwox"),
    adv(ArgSpec.optionalBool('x', "cypher", "enable weak stream encryption")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in seconds", 100)),
};

pub fn tool96Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool96_specs, null) catch unreachable;
}

/// 工具 97 参数表（对照 `000097.c` / `spec/netwox/syslog/097.md`）。
const tool97_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 514)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.optionalU32('y', "priority", "message priority", 0),
    ArgSpec.optionalString('m', "message", "message", "hello"),
};

pub fn tool97Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool97_specs, null) catch unreachable;
}

/// 工具 110 参数表（对照 `000110.c` / `spec/netwox/transport/110.md`）。
const tool110_specs = [_]ArgSpec{
    ArgSpec.requiredString('d', "device1", "first device"),
    ArgSpec.requiredString('D', "device2", "second device"),
    ArgSpec.optionalU32('m', "max12", "max byte/sec from 1 to 2", 0),
    ArgSpec.optionalU32('M', "max21", "max byte/sec from 2 to 1", 0),
    boolWithDefault('v', "verbose", "display SNIFF/SPOOF lines", true),
};

pub fn tool110Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool110_specs, null) catch unreachable;
}

/// 工具 111 参数表（对照 `000111.c` / `spec/netwox/ftp/111.md`）。
const tool111_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 21)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.optionalString('u', "user", "username", "anonymous"),
    ArgSpec.optionalString('a', "pass", "password", "user@"),
    ArgSpec.optionalBool('V', "passive", "passive"),
    ArgSpec.requiredString('D', "dir", "directory name"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool111Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool111_specs, null) catch unreachable;
}

/// 工具 112 参数表（对照 `000112.c` / `spec/netwox/ftp/112.md`）。
const tool112_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 21)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.optionalString('u', "user", "username", "anonymous"),
    ArgSpec.optionalString('a', "pass", "password", "user@"),
    ArgSpec.optionalBool('V', "passive", "passive"),
    ArgSpec.requiredString('F', "remote-file", "remote file name"),
    ArgSpec.requiredString('f', "local-file", "local file name"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool112Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool112_specs, null) catch unreachable;
}

/// 工具 113 参数表（对照 `000113.c` / `spec/netwox/ftp/113.md`）。
const tool113_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 21)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.optionalString('u', "user", "username", "anonymous"),
    ArgSpec.optionalString('a', "pass", "password", "user@"),
    ArgSpec.optionalBool('V', "passive", "passive"),
    ArgSpec.requiredString('f', "local-file", "local file name"),
    ArgSpec.requiredString('F', "remote-file", "remote file name"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool113Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool113_specs, null) catch unreachable;
}

/// 工具 114 参数表（对照 `000114.c` / `spec/netwox/ftp/114.md`）。
const tool114_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 21)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.optionalString('u', "user", "username", "anonymous"),
    ArgSpec.optionalString('a', "pass", "password", "user@"),
    ArgSpec.optionalBool('V', "passive", "passive"),
    ArgSpec.requiredString('F', "remote-file", "remote file to delete"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool114Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool114_specs, null) catch unreachable;
}

/// 工具 115 参数表（对照 `000115.c` / `spec/netwox/ftp/115.md`）。
const tool115_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 21)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.optionalString('u', "user", "username", "anonymous"),
    ArgSpec.optionalString('a', "pass", "password", "user@"),
    ArgSpec.optionalBool('V', "passive", "passive"),
    ArgSpec.requiredString('F', "remote-dir", "remote directory"),
    ArgSpec.requiredString('f', "local-dir", "local directory"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool115Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool115_specs, null) catch unreachable;
}

/// 工具 116 参数表（对照 `000116.c` / `spec/netwox/ftp/116.md`）。
const tool116_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 21)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.optionalString('u', "user", "username", "anonymous"),
    ArgSpec.optionalString('a', "pass", "password", "user@"),
    ArgSpec.optionalBool('V', "passive", "passive"),
    ArgSpec.requiredString('f', "local-dir", "local directory"),
    ArgSpec.requiredString('F', "remote-dir", "remote directory"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool116Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool116_specs, null) catch unreachable;
}

/// 工具 117 参数表（对照 `000117.c` / `spec/netwox/ftp/117.md`）。
const tool117_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 21)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.optionalString('u', "user", "username", "anonymous"),
    ArgSpec.optionalString('a', "pass", "password", "user@"),
    ArgSpec.optionalBool('V', "passive", "passive"),
    ArgSpec.requiredString('F', "remote-dir", "remote directory"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool117Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool117_specs, null) catch unreachable;
}

/// 工具 118 参数表（对照 `000118.c` / `spec/netwox/http/118.md`）。
const tool118_specs = [_]ArgSpec{
    ArgSpec.requiredString('u', "uri", "url/uri to download"),
    adv(ArgSpec.optionalString('p', "proxy-ip", "IP address of proxy", "5.6.7.8")),
    adv(ArgSpec.optionalU32('P', "proxy-port", "port of proxy", 3128)),
    adv(ArgSpec.optionalString('l', "proxy-login", "login of proxy", null)),
    adv(ArgSpec.optionalString('L', "proxy-password", "password of proxy", null)),
    adv(ArgSpec.optionalString('U', "user-agent", "user agent", "Mozilla/5.0")),
    ArgSpec.optionalBool('s', "display-status", "display status code to screen"),
    ArgSpec.optionalBool('h', "display-headers", "display headers to screen"),
    adv(ArgSpec.optionalString('H', "file-headers", "file receiving headers", "filehdr.txt")),
    ArgSpec.optionalBool('b', "display-body", "display body to screen"),
    adv(ArgSpec.optionalString('B', "file-body", "file receiving body", "filebody.txt")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in ms", 60000)),
};

pub fn tool118Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool118_specs, null) catch unreachable;
}

/// 工具 119 参数表（对照 `000119.c` / `spec/netwox/http/119.md`）。
const tool119_specs = [_]ArgSpec{
    ArgSpec.requiredString('u', "uri", "url/uri to download"),
    adv(ArgSpec.optionalString('p', "proxy-ip", "IP address of proxy", "5.6.7.8")),
    adv(ArgSpec.optionalU32('P', "proxy-port", "port of proxy", 3128)),
    adv(ArgSpec.optionalString('l', "proxy-login", "login of proxy", null)),
    adv(ArgSpec.optionalString('L', "proxy-password", "password of proxy", null)),
    adv(ArgSpec.optionalString('U', "user-agent", "user agent", "Mozilla/5.0")),
    ArgSpec.optionalBool('s', "display-status", "display status code to screen"),
    ArgSpec.optionalBool('h', "display-headers", "display headers to screen"),
    adv(ArgSpec.optionalString('H', "file-headers", "file receiving headers", "filehdr.txt")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in ms", 60000)),
};

pub fn tool119Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool119_specs, null) catch unreachable;
}

/// 工具 120 参数表（对照 `000120.c` / `spec/netwox/http/120.md`）。
const tool120_specs = [_]ArgSpec{
    ArgSpec.requiredString('u', "uri", "url/uri to download"),
    ArgSpec.optionalString('a', "parameters", "parameters", null),
    adv(ArgSpec.optionalString('p', "proxy-ip", "IP address of proxy", "5.6.7.8")),
    adv(ArgSpec.optionalU32('P', "proxy-port", "port of proxy", 3128)),
    adv(ArgSpec.optionalString('l', "proxy-login", "login of proxy", null)),
    adv(ArgSpec.optionalString('L', "proxy-password", "password of proxy", null)),
    adv(ArgSpec.optionalString('U', "user-agent", "user agent", "Mozilla/5.0")),
    ArgSpec.optionalBool('s', "display-status", "display status code to screen"),
    ArgSpec.optionalBool('h', "display-headers", "display headers to screen"),
    adv(ArgSpec.optionalString('H', "file-headers", "file receiving headers", "filehdr.txt")),
    ArgSpec.optionalBool('b', "display-body", "display body to screen"),
    adv(ArgSpec.optionalString('B', "file-body", "file receiving body", "filebody.txt")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in ms", 60000)),
};

pub fn tool120Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool120_specs, null) catch unreachable;
}

/// 工具 121 参数表（对照 `000121.c` / `spec/netwox/http/121.md`）。
const tool121_specs = [_]ArgSpec{
    ArgSpec.requiredString('u', "uri", "url/uri to download"),
    ArgSpec.requiredString('B', "file-body", "file containing body"),
    adv(ArgSpec.optionalString('p', "proxy-ip", "IP address of proxy", "5.6.7.8")),
    adv(ArgSpec.optionalU32('P', "proxy-port", "port of proxy", 3128)),
    adv(ArgSpec.optionalString('l', "proxy-login", "login of proxy", null)),
    adv(ArgSpec.optionalString('L', "proxy-password", "password of proxy", null)),
    adv(ArgSpec.optionalString('U', "user-agent", "user agent", "Mozilla/5.0")),
    ArgSpec.optionalBool('s', "display-status", "display status code to screen"),
    ArgSpec.optionalBool('h', "display-headers", "display headers to screen"),
    adv(ArgSpec.optionalString('H', "file-headers", "file receiving headers", "filehdr.txt")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in ms", 60000)),
};

pub fn tool121Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool121_specs, null) catch unreachable;
}

/// 工具 122 参数表（对照 `000122.c` / `spec/netwox/http/122.md`）。
const tool122_specs = [_]ArgSpec{
    ArgSpec.requiredString('u', "uri", "url/uri to download"),
    adv(ArgSpec.optionalString('p', "proxy-ip", "IP address of proxy", "5.6.7.8")),
    adv(ArgSpec.optionalU32('P', "proxy-port", "port of proxy", 3128)),
    adv(ArgSpec.optionalString('l', "proxy-login", "login of proxy", null)),
    adv(ArgSpec.optionalString('L', "proxy-password", "password of proxy", null)),
    adv(ArgSpec.optionalString('U', "user-agent", "user agent", "Mozilla/5.0")),
    ArgSpec.optionalBool('s', "display-status", "display status code to screen"),
    ArgSpec.optionalBool('h', "display-headers", "display headers to screen"),
    adv(ArgSpec.optionalString('H', "file-headers", "file receiving headers", "filehdr.txt")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in ms", 60000)),
};

pub fn tool122Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool122_specs, null) catch unreachable;
}

/// 工具 123 参数表（对照 `000123.c` / `spec/netwox/http/123.md`）。
const tool123_specs = [_]ArgSpec{
    ArgSpec.requiredString('u', "uri", "url/uri to download"),
    adv(ArgSpec.optionalString('p', "proxy-ip", "IP address of proxy", "5.6.7.8")),
    adv(ArgSpec.optionalU32('P', "proxy-port", "port of proxy", 3128)),
    adv(ArgSpec.optionalString('l', "proxy-login", "login of proxy", null)),
    adv(ArgSpec.optionalString('L', "proxy-password", "password of proxy", null)),
    adv(ArgSpec.optionalString('U', "user-agent", "user agent", "Mozilla/5.0")),
    ArgSpec.optionalBool('s', "display-status", "display status code to screen"),
    ArgSpec.optionalBool('h', "display-headers", "display headers to screen"),
    adv(ArgSpec.optionalString('H', "file-headers", "file receiving headers", "filehdr.txt")),
    ArgSpec.optionalBool('b', "display-body", "display body to screen"),
    adv(ArgSpec.optionalString('B', "file-body", "file receiving body", "filebody.txt")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in ms", 60000)),
};

pub fn tool123Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool123_specs, null) catch unreachable;
}

/// 工具 124 参数表（对照 `000124.c` / `spec/netwox/http/124.md`）。
const tool124_specs = [_]ArgSpec{
    ArgSpec.requiredString('u', "uri", "url/uri to download"),
    adv(ArgSpec.optionalString('p', "proxy-ip", "IP address of proxy", "5.6.7.8")),
    adv(ArgSpec.optionalU32('P', "proxy-port", "port of proxy", 3128)),
    adv(ArgSpec.optionalString('l', "proxy-login", "login of proxy", null)),
    adv(ArgSpec.optionalString('L', "proxy-password", "password of proxy", null)),
    adv(ArgSpec.optionalString('U', "user-agent", "user agent", "Mozilla/5.0")),
    ArgSpec.optionalBool('s', "display-status", "display status code to screen"),
    ArgSpec.optionalBool('h', "display-headers", "display headers to screen"),
    adv(ArgSpec.optionalString('H', "file-headers", "file receiving headers", "filehdr.txt")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in ms", 60000)),
};

pub fn tool124Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool124_specs, null) catch unreachable;
}

/// 工具 125 参数表（对照 `000125.c` / `spec/netwox/http/125.md`）。
const tool125_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 80)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "IP type when src-ip is unset", "ip4")),
    ArgSpec.optionalString('r', "rootdir", "root directory", "/tmp"),
    ArgSpec.optionalString('l', "login", "login needed to access", null),
    ArgSpec.optionalString('L', "password", "password needed to access", null),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
    adv(ArgSpec.optionalString('c', "allowed-clients", "clients allowed to connect", "all")),
};

pub fn tool125Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool125_specs, null) catch unreachable;
}

/// 工具 126 参数表（对照 `000126.c` / `spec/netwox/remadm/126.md`）。
const tool126_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 80)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "IP type when src-ip is unset", "ip4")),
    ArgSpec.optionalString('l', "login", "login needed to access", null),
    ArgSpec.optionalString('L', "password", "password needed to access", null),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
    adv(ArgSpec.optionalString('c', "allowed-clients", "clients allowed to connect", "all")),
};

pub fn tool126Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool126_specs, null) catch unreachable;
}

/// 工具 136 参数表（对照 `000136.c` / `spec/netwox/http/136.md`）。
const tool136_specs = [_]ArgSpec{
    ArgSpec.requiredString('u', "uri", "url/uri to download"),
    ArgSpec.requiredString('f', "dst-file", "file to write to"),
    adv(ArgSpec.optionalString('p', "proxy-ip", "IP address of proxy", "5.6.7.8")),
    adv(ArgSpec.optionalU32('P', "proxy-port", "port of proxy", 3128)),
    adv(ArgSpec.optionalString('l', "proxy-login", "login of proxy", null)),
    adv(ArgSpec.optionalString('L', "proxy-password", "password of proxy", null)),
    adv(ArgSpec.optionalString('U', "user-agent", "user agent", "Mozilla/5.0")),
    adv(ArgSpec.optionalBool('F', "ftp-passive", "use passive FTP")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in ms", 60000)),
    adv(ArgSpec.optionalBool('s', "display-status", "display status code to screen")),
};

pub fn tool136Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool136_specs, null) catch unreachable;
}

/// 工具 174 参数表（对照 `000174.c` / `spec/netwox/ftp/174.md`）。
const tool174_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 21)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.optionalString('u', "user", "username", "anonymous"),
    ArgSpec.optionalString('a', "pass", "password", "user@"),
    ArgSpec.optionalBool('V', "passive", "passive"),
    ArgSpec.requiredString('F', "remote-file", "remote file name"),
    ArgSpec.requiredString('m', "md5", "expected MD5 digest"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool174Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool174_specs, null) catch unreachable;
}

/// 工具 175 参数表（对照 `000175.c` / `spec/netwox/http/175.md`）。
const tool175_specs = [_]ArgSpec{
    ArgSpec.requiredString('u', "uri", "url/uri to download"),
    ArgSpec.requiredString('m', "md5", "expected MD5 digest"),
    adv(ArgSpec.optionalString('p', "proxy-ip", "IP address of proxy", "5.6.7.8")),
    adv(ArgSpec.optionalU32('P', "proxy-port", "port of proxy", 3128)),
    adv(ArgSpec.optionalString('l', "proxy-login", "login of proxy", null)),
    adv(ArgSpec.optionalString('L', "proxy-password", "password of proxy", null)),
    adv(ArgSpec.optionalString('U', "user-agent", "user agent", "Mozilla/5.0")),
    adv(ArgSpec.optionalBool('f', "ftp-passive", "use passive FTP")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in ms", 60000)),
};

pub fn tool175Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool175_specs, null) catch unreachable;
}

/// 工具 168 参数表（对照 `000168.c` / `spec/netwox/ftp/168.md`）。
const tool168_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 21)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "IP type when src-ip is unset", "ip4")),
    ArgSpec.optionalString('r', "rootdir", "root directory", "/tmp"),
    ArgSpec.optionalString('l', "login", "login needed to access", null),
    ArgSpec.optionalString('L', "password", "password needed to access", null),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 180000)),
    adv(ArgSpec.optionalString('c', "allowed-clients", "clients allowed to connect", "all")),
    adv(boolWithDefault('U', "allow-put", "allow put/write on server", true)),
};

pub fn tool168Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool168_specs, null) catch unreachable;
}

/// 工具 165 参数表（对照 `000165.c` / `spec/netwox/ftp/165.md`）。
const tool165_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 69)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('F', "remote-file", "remote file name"),
    ArgSpec.requiredString('f', "local-file", "local file name"),
    adv(ArgSpec.optionalString('m', "mode", "octet or netascii", "octet")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 10000)),
    adv(ArgSpec.optionalU32('R', "retry", "number of retry", 3)),
};

pub fn tool165Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool165_specs, null) catch unreachable;
}

/// 工具 166 参数表（对照 `000166.c` / `spec/netwox/ftp/166.md`）。
const tool166_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 69)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('f', "local-file", "local file name"),
    ArgSpec.requiredString('F', "remote-file", "remote file name"),
    adv(ArgSpec.optionalString('m', "mode", "octet or netascii", "octet")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 10000)),
    adv(ArgSpec.optionalU32('R', "retry", "number of retry", 3)),
};

pub fn tool166Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool166_specs, null) catch unreachable;
}

/// 工具 167 参数表（对照 `000167.c` / `spec/netwox/ftp/167.md`）。
const tool167_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 69)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "IP type when src-ip is unset", "ip4")),
    adv(ArgSpec.optionalString('c', "allowed-clients", "clients allowed to connect", "all")),
    adv(ArgSpec.optionalString('r', "rootdir", "root directory", "/tmp")),
    adv(boolWithDefault('G', "allow-get", "allow get", true)),
    adv(boolWithDefault('U', "allow-put", "allow put", true)),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 10000)),
    adv(ArgSpec.optionalU32('R', "retry", "number of retry", 3)),
};

pub fn tool167Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool167_specs, null) catch unreachable;
}

/// 工具 176 参数表（对照 `000176.c` / `spec/netwox/ftp/176.md`）。
const tool176_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 69)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('F', "remote-file", "remote file name"),
    ArgSpec.requiredString('s', "md5", "expected MD5 digest"),
    adv(ArgSpec.optionalString('m', "mode", "octet or netascii", "octet")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
    adv(ArgSpec.optionalU32('R', "retry", "number of retry", 3)),
};

pub fn tool176Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool176_specs, null) catch unreachable;
}

/// 工具 177 参数表（对照 `000177.c` / `spec/netwox/smtp/177.md`）。
const tool177_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 25)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool177Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool177_specs, null) catch unreachable;
}

/// 工具 178 参数表（对照 `000178.c` / `spec/netwox/irc/178.md`）。
const tool178_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 6667)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('n', "nickname", "IRC nickname"),
    ArgSpec.optionalString('w', "password", "IRC server password", null),
};

pub fn tool178Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool178_specs, null) catch unreachable;
}

/// 工具 150 参数表（对照 `000150.c` / `spec/netwox/diagnose/150.md`）。
const tool150_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "list/range of IPv6 addresses"),
    adv(ArgSpec.optionalU32('m', "min-ms", "min delay between packets", 0)),
    adv(ArgSpec.optionalU32('M', "max-ms", "max millisecond wait for answers", 5000)),
    ArgSpec.optionalBool('u', "disp-useful", "only display useful info"),
    adv(ArgSpec.optionalU32('n', "numtargets", "number of simultaneous targets", 20)),
};

pub fn tool150Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool150_specs, null) catch unreachable;
}

/// 工具 151 参数表（对照 `000151.c` / `spec/netwox/diagnose/151.md`）。
/// 本工具无 `--numtargets`；内部并发槽固定为 20。
const tool151_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "list/range of IPv6 addresses"),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('I', "src-ip", "source IPv6", "1.2.3.4"),
    ArgSpec.optionalBool('u', "disp-useful", "only display useful info"),
    adv(ArgSpec.optionalU32('m', "min-ms", "min delay between packets", 0)),
    adv(ArgSpec.optionalU32('M', "max-ms", "max millisecond wait for answers", 5000)),
};

pub fn tool151Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool151_specs, null) catch unreachable;
}

/// 工具 148 参数表（对照 `000148.c` / `spec/netwox/diagnose/148.md`）。
const tool148_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IPv6"),
    ArgSpec.optionalU32('c', "max-count", "max requests", 4294967295),
    ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000),
    ArgSpec.optionalBool('b', "beep", "beep if reached"),
    ArgSpec.optionalBool('1', "display01", "display only 0 or 1"),
};

pub fn tool148Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool148_specs, null) catch unreachable;
}

/// 工具 149 参数表（对照 `000149.c` / `spec/netwox/diagnose/149.md`）。
const tool149_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IPv6"),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('e', "dst-eth", "Ethernet dst", "0:b:b:b:b:b"),
    ArgSpec.optionalString('I', "src-ip", "source IPv6", "1.2.3.4"),
    adv(ArgSpec.optionalU32('c', "max-count", "max requests", 4294967295)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('b', "beep", "beep if reached")),
    adv(ArgSpec.optionalBool('1', "display01", "display only 0 or 1")),
};

pub fn tool149Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool149_specs, null) catch unreachable;
}

/// 工具 140 参数表（对照 `000140.c` / `spec/netwox/spoof/140.md`）。
const tool140_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device for spoof", null),
    ArgSpec.optionalString('a', "eth-src", "Ethernet src", null),
    ArgSpec.optionalString('b', "eth-dst", "Ethernet dst", "0:8:9:a:b:c"),
    adv(ArgSpec.optionalU32('m', "eth-type", "Ethernet type", 2048)),
    ArgSpec.optionalU32('c', "ip6-trafficclass", "IP6 traffic class", 0),
    ArgSpec.optionalU32('l', "ip6-flowlabel", "IP6 flow label", 0),
    adv(ArgSpec.optionalU32('e', "ip6-payloadlength", "IP6 payload length", 0)),
    ArgSpec.optionalU32('f', "ip6-protocol", "IP6 next_header/protocol", 0),
    ArgSpec.optionalU32('g', "ip6-ttl", "IP6 hop_limit/ttl", 0),
    ArgSpec.optionalString('h', "ip6-src", "IP6 src", null),
    ArgSpec.optionalString('i', "ip6-dst", "IP6 dst", "fec0:0:0:1::2"),
    ArgSpec.optionalString('j', "ip6-exts", "IP6 extensions", null),
    ArgSpec.optionalString('k', "ip6-data", "mixed data", null),
};

pub fn tool140Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool140_specs, null) catch unreachable;
}

/// 工具 141 参数表（对照 `000141.c` / `spec/netwox/spoof/141.md`）。
const tool141_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device for spoof", null),
    ArgSpec.optionalString('a', "eth-src", "Ethernet src", null),
    ArgSpec.optionalString('b', "eth-dst", "Ethernet dst", "0:8:9:a:b:c"),
    adv(ArgSpec.optionalU32('r', "eth-type", "Ethernet type", 2048)),
    ArgSpec.optionalU32('c', "ip6-trafficclass", "IP6 traffic class", 0),
    ArgSpec.optionalU32('l', "ip6-flowlabel", "IP6 flow label", 0),
    adv(ArgSpec.optionalU32('e', "ip6-payloadlength", "IP6 payload length", 0)),
    ArgSpec.optionalU32('f', "ip6-protocol", "IP6 next_header/protocol", 0),
    ArgSpec.optionalU32('g', "ip6-ttl", "IP6 hop_limit/ttl", 0),
    ArgSpec.optionalString('h', "ip6-src", "IP6 src", null),
    ArgSpec.optionalString('i', "ip6-dst", "IP6 dst", "fec0:0:0:1::2"),
    ArgSpec.optionalString('j', "ip6-exts", "IP6 extensions", null),
    ArgSpec.optionalU32('o', "udp-src", "UDP src", 1234),
    ArgSpec.optionalU32('p', "udp-dst", "UDP dst", 80),
    adv(ArgSpec.optionalU32('s', "udp-len", "UDP length", 0)),
    adv(ArgSpec.optionalU32('t', "udp-checksum", "UDP checksum", 0)),
    ArgSpec.optionalString('q', "udp-data", "mixed data", null),
};

pub fn tool141Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool141_specs, null) catch unreachable;
}

/// 工具 142 参数表（对照 `000142.c` / `spec/netwox/spoof/142.md`）。
const tool142_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device for spoof", null),
    ArgSpec.optionalString('a', "eth-src", "Ethernet src", null),
    ArgSpec.optionalString('b', "eth-dst", "Ethernet dst", "0:8:9:a:b:c"),
    adv(ArgSpec.optionalU32('I', "eth-type", "Ethernet type", 2048)),
    ArgSpec.optionalU32('c', "ip6-trafficclass", "IP6 traffic class", 0),
    ArgSpec.optionalU32('l', "ip6-flowlabel", "IP6 flow label", 0),
    adv(ArgSpec.optionalU32('e', "ip6-payloadlength", "IP6 payload length", 0)),
    ArgSpec.optionalU32('f', "ip6-protocol", "IP6 next_header/protocol", 0),
    ArgSpec.optionalU32('g', "ip6-ttl", "IP6 hop_limit/ttl", 0),
    ArgSpec.optionalString('h', "ip6-src", "IP6 src", null),
    ArgSpec.optionalString('i', "ip6-dst", "IP6 dst", "fec0:0:0:1::2"),
    ArgSpec.optionalString('j', "ip6-exts", "IP6 extensions", null),
    ArgSpec.optionalU32('o', "tcp-src", "TCP src", 1234),
    ArgSpec.optionalU32('p', "tcp-dst", "TCP dst", 80),
    ArgSpec.optionalU32('q', "tcp-seqnum", "TCP seqnum (rand if unset)", 0),
    ArgSpec.optionalU32('r', "tcp-acknum", "TCP acknum", 0),
    ArgSpec.optionalBool('s', "tcp-reserved1", "TCP reserved1"),
    ArgSpec.optionalBool('t', "tcp-reserved2", "TCP reserved2"),
    ArgSpec.optionalBool('u', "tcp-reserved3", "TCP reserved3"),
    ArgSpec.optionalBool('v', "tcp-reserved4", "TCP reserved4"),
    ArgSpec.optionalBool('w', "tcp-cwr", "TCP cwr"),
    ArgSpec.optionalBool('x', "tcp-ece", "TCP ece"),
    ArgSpec.optionalBool('y', "tcp-urg", "TCP urg"),
    ArgSpec.optionalBool('z', "tcp-ack", "TCP ack"),
    ArgSpec.optionalBool('A', "tcp-psh", "TCP psh"),
    ArgSpec.optionalBool('B', "tcp-rst", "TCP rst"),
    ArgSpec.optionalBool('C', "tcp-syn", "TCP syn"),
    ArgSpec.optionalBool('D', "tcp-fin", "TCP fin"),
    ArgSpec.optionalU32('E', "tcp-window", "TCP window", 0),
    adv(ArgSpec.optionalU32('J', "tcp-doff", "TCP data offset", 0)),
    adv(ArgSpec.optionalU32('K', "tcp-checksum", "TCP checksum", 0)),
    ArgSpec.optionalU32('F', "tcp-urgptr", "TCP urgptr", 0),
    ArgSpec.optionalString('G', "tcp-opt", "TCP options", null),
    ArgSpec.optionalString('H', "tcp-data", "mixed data", null),
};

pub fn tool142Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool142_specs, null) catch unreachable;
}

/// 工具 143 参数表（对照 `000143.c` / `spec/netwox/spoof/143.md`）。
const tool143_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device for spoof", null),
    ArgSpec.optionalString('a', "eth-src", "Ethernet src", null),
    ArgSpec.optionalString('b', "eth-dst", "Ethernet dst", "0:8:9:a:b:c"),
    adv(ArgSpec.optionalU32('q', "eth-type", "Ethernet type", 2048)),
    ArgSpec.optionalU32('c', "ip6-trafficclass", "IP6 traffic class", 0),
    ArgSpec.optionalU32('l', "ip6-flowlabel", "IP6 flow label", 0),
    adv(ArgSpec.optionalU32('e', "ip6-payloadlength", "IP6 payload length", 0)),
    ArgSpec.optionalU32('f', "ip6-protocol", "IP6 next_header/protocol", 0),
    ArgSpec.optionalU32('g', "ip6-ttl", "IP6 hop_limit/ttl", 0),
    ArgSpec.optionalString('h', "ip6-src", "IP6 src", null),
    ArgSpec.optionalString('i', "ip6-dst", "IP6 dst", "fec0:0:0:1::2"),
    ArgSpec.optionalString('j', "ip6-exts", "IP6 extensions", null),
    ArgSpec.optionalU32('o', "icmp-type", "ICMP type", 0),
    ArgSpec.optionalU32('p', "icmp-code", "ICMP code", 0),
    adv(ArgSpec.optionalU32('r', "icmp-checksum", "ICMP checksum", 0)),
};

pub fn tool143Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool143_specs, null) catch unreachable;
}

/// 工具 144 参数表（对照 `000144.c` / `spec/netwox/spoof/144.md`）。
const tool144_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('a', "spoofip", "IP spoof type", "best")),
    ArgSpec.optionalU32('c', "ip6-trafficclass", "IP6 traffic class", 0),
    ArgSpec.optionalU32('l', "ip6-flowlabel", "IP6 flow label", 0),
    adv(ArgSpec.optionalU32('e', "ip6-payloadlength", "IP6 payload length", 0)),
    ArgSpec.optionalU32('f', "ip6-protocol", "IP6 next_header/protocol", 0),
    ArgSpec.optionalU32('g', "ip6-ttl", "IP6 hop_limit/ttl", 0),
    ArgSpec.optionalString('h', "ip6-src", "IP6 src", null),
    ArgSpec.optionalString('i', "ip6-dst", "IP6 dst", "fec0:0:0:1::2"),
    ArgSpec.optionalString('j', "ip6-exts", "IP6 extensions", null),
    ArgSpec.optionalString('k', "ip6-data", "mixed data", null),
};

pub fn tool144Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool144_specs, null) catch unreachable;
}

/// 工具 145 参数表（对照 `000145.c` / `spec/netwox/spoof/145.md`）。
const tool145_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('a', "spoofip", "IP spoof type", "best")),
    ArgSpec.optionalU32('c', "ip6-trafficclass", "IP6 traffic class", 0),
    ArgSpec.optionalU32('l', "ip6-flowlabel", "IP6 flow label", 0),
    adv(ArgSpec.optionalU32('e', "ip6-payloadlength", "IP6 payload length", 0)),
    ArgSpec.optionalU32('f', "ip6-protocol", "IP6 next_header/protocol", 0),
    ArgSpec.optionalU32('g', "ip6-ttl", "IP6 hop_limit/ttl", 0),
    ArgSpec.optionalString('h', "ip6-src", "IP6 src", null),
    ArgSpec.optionalString('i', "ip6-dst", "IP6 dst", "fec0:0:0:1::2"),
    ArgSpec.optionalString('j', "ip6-exts", "IP6 extensions", null),
    ArgSpec.optionalU32('o', "udp-src", "UDP src", 1234),
    ArgSpec.optionalU32('p', "udp-dst", "UDP dst", 80),
    adv(ArgSpec.optionalU32('s', "udp-len", "UDP length", 0)),
    adv(ArgSpec.optionalU32('t', "udp-checksum", "UDP checksum", 0)),
    ArgSpec.optionalString('q', "udp-data", "mixed data", null),
};

pub fn tool145Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool145_specs, null) catch unreachable;
}

/// 工具 146 参数表（对照 `000146.c` / `spec/netwox/spoof/146.md`）。
const tool146_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('a', "spoofip", "IP spoof type", "best")),
    ArgSpec.optionalU32('c', "ip6-trafficclass", "IP6 traffic class", 0),
    ArgSpec.optionalU32('l', "ip6-flowlabel", "IP6 flow label", 0),
    adv(ArgSpec.optionalU32('e', "ip6-payloadlength", "IP6 payload length", 0)),
    ArgSpec.optionalU32('f', "ip6-protocol", "IP6 next_header/protocol", 0),
    ArgSpec.optionalU32('g', "ip6-ttl", "IP6 hop_limit/ttl", 0),
    ArgSpec.optionalString('h', "ip6-src", "IP6 src", null),
    ArgSpec.optionalString('i', "ip6-dst", "IP6 dst", "fec0:0:0:1::2"),
    ArgSpec.optionalString('j', "ip6-exts", "IP6 extensions", null),
    ArgSpec.optionalU32('o', "tcp-src", "TCP src", 1234),
    ArgSpec.optionalU32('p', "tcp-dst", "TCP dst", 80),
    ArgSpec.optionalU32('q', "tcp-seqnum", "TCP seqnum (rand if unset)", 0),
    ArgSpec.optionalU32('r', "tcp-acknum", "TCP acknum", 0),
    adv(ArgSpec.optionalU32('J', "tcp-doff", "TCP data offset", 0)),
    ArgSpec.optionalBool('s', "tcp-reserved1", "TCP reserved1"),
    ArgSpec.optionalBool('t', "tcp-reserved2", "TCP reserved2"),
    ArgSpec.optionalBool('u', "tcp-reserved3", "TCP reserved3"),
    ArgSpec.optionalBool('v', "tcp-reserved4", "TCP reserved4"),
    ArgSpec.optionalBool('w', "tcp-cwr", "TCP cwr"),
    ArgSpec.optionalBool('x', "tcp-ece", "TCP ece"),
    ArgSpec.optionalBool('y', "tcp-urg", "TCP urg"),
    ArgSpec.optionalBool('z', "tcp-ack", "TCP ack"),
    ArgSpec.optionalBool('A', "tcp-psh", "TCP psh"),
    ArgSpec.optionalBool('B', "tcp-rst", "TCP rst"),
    ArgSpec.optionalBool('C', "tcp-syn", "TCP syn"),
    ArgSpec.optionalBool('D', "tcp-fin", "TCP fin"),
    ArgSpec.optionalU32('E', "tcp-window", "TCP window", 0),
    adv(ArgSpec.optionalU32('K', "tcp-checksum", "TCP checksum", 0)),
    ArgSpec.optionalU32('F', "tcp-urgptr", "TCP urgptr", 0),
    ArgSpec.optionalString('G', "tcp-opt", "TCP options", null),
    ArgSpec.optionalString('H', "tcp-data", "mixed data", null),
};

pub fn tool146Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool146_specs, null) catch unreachable;
}

/// 工具 147 参数表（对照 `000147.c` / `spec/netwox/spoof/147.md`）。
const tool147_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('a', "spoofip", "IP spoof type", "best")),
    ArgSpec.optionalU32('c', "ip6-trafficclass", "IP6 traffic class", 0),
    ArgSpec.optionalU32('l', "ip6-flowlabel", "IP6 flow label", 0),
    adv(ArgSpec.optionalU32('e', "ip6-payloadlength", "IP6 payload length", 0)),
    ArgSpec.optionalU32('f', "ip6-protocol", "IP6 next_header/protocol", 0),
    ArgSpec.optionalU32('g', "ip6-ttl", "IP6 hop_limit/ttl", 0),
    ArgSpec.optionalString('h', "ip6-src", "IP6 src", null),
    ArgSpec.optionalString('i', "ip6-dst", "IP6 dst", "fec0:0:0:1::2"),
    ArgSpec.optionalString('j', "ip6-exts", "IP6 extensions", null),
    ArgSpec.optionalU32('o', "icmp-type", "ICMP type", 0),
    ArgSpec.optionalU32('p', "icmp-code", "ICMP code", 0),
    adv(ArgSpec.optionalU32('r', "icmp-checksum", "ICMP checksum", 0)),
};

pub fn tool147Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool147_specs, null) catch unreachable;
}

/// 工具 127 参数表（对照 `000127.c` / `spec/netwox/files/127.md`）。
const tool127_specs = [_]ArgSpec{
    ArgSpec.requiredString('p', "password", "password"),
    ArgSpec.requiredString('i', "src-file", "source filename"),
    ArgSpec.requiredString('o', "dst-file", "destination filename"),
};

pub fn tool127Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool127_specs, null) catch unreachable;
}

/// 工具 128 参数表（对照 `000128.c` / `spec/netwox/files/128.md`）。
const tool128_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "file", "source filename"),
    ArgSpec.optionalU32('s', "chunk-size", "max chunk size in bytes", 1400000),
};

pub fn tool128Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool128_specs, null) catch unreachable;
}

/// 工具 129 参数表（对照 `000129.c` / `spec/netwox/files/129.md`）。
const tool129_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "file", "filename without .1/.2 extension"),
};

pub fn tool129Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool129_specs, null) catch unreachable;
}

/// 工具 133 参数表（对照 `000133.c` / `spec/netwox/http/133.md`）。
const tool133_specs = [_]ArgSpec{
    ArgSpec.requiredString('u', "uri", "uri to convert"),
};

pub fn tool133Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool133_specs, null) catch unreachable;
}

/// 工具 134 参数表（对照 `000134.c` / `spec/netwox/http/134.md`）。
const tool134_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "filename", "HTML file"),
    adv(ArgSpec.optionalBool('h', "display-http", "display http:// uris")),
    adv(ArgSpec.optionalBool('s', "display-https", "display https:// uris")),
    adv(ArgSpec.optionalBool('t', "display-ftp", "display ftp:// uris")),
    adv(ArgSpec.optionalBool('n', "display-none", "display local uris")),
    adv(ArgSpec.optionalBool('u', "display-unknown", "display unknown uris")),
};

pub fn tool134Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool134_specs, null) catch unreachable;
}

/// 工具 135 参数表（对照 `000135.c` / `spec/netwox/http/135.md`）。
const tool135_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "src-file", "input HTML file"),
    ArgSpec.requiredString('o', "dst-file", "output HTML file"),
    ArgSpec.requiredString('u', "url", "absolute URL of file"),
};

pub fn tool135Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool135_specs, null) catch unreachable;
}

/// 工具 137 参数表（对照 `000137.c` / `spec/netwox/http/137.md`）。
const tool137_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "conffile", "configuration file"),
};

pub fn tool137Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool137_specs, null) catch unreachable;
}

/// 工具 138 参数表（对照 `000138.c` / `spec/netwox/http/138.md`）。
const tool138_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "conffile", "configuration file"),
};

pub fn tool138Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool138_specs, null) catch unreachable;
}

/// 工具 139 参数表（对照 `000139.c` / `spec/netwox/http/139.md`）。
const tool139_specs = [_]ArgSpec{
    ArgSpec.requiredString('u', "url", "url to download"),
    ArgSpec.optionalString('r', "rootdir", "local root directory", "./spider"),
    ArgSpec.optionalBool('v', "verbose", "be verbose"),
};

pub fn tool139Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool139_specs, null) catch unreachable;
}

/// 工具 210 参数表（与 139 相同，对照 `000210.c` / `spec/netwox/http/210.md`）。
pub fn tool210Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool139_specs, null) catch unreachable;
}

/// 工具 211 参数表（对照 `000211.c` / `spec/netwox/http/211.md`）。
const tool211_specs = [_]ArgSpec{
    ArgSpec.requiredString('c', "conffile", "configuration file"),
    ArgSpec.requiredString('f', "filename", "filename to convert"),
};

pub fn tool211Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool211_specs, null) catch unreachable;
}

/// 工具 212 参数表（对照 `000212.c` / `spec/netwox/http/212.md`）。
const tool212_specs = [_]ArgSpec{
    ArgSpec.requiredString('c', "conffile", "configuration file"),
    ArgSpec.requiredString('u', "url", "url to check"),
};

pub fn tool212Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool212_specs, null) catch unreachable;
}

/// 工具 19 参数表（对照 `000019.c` / `spec/netwox/record/019.md`）。
const tool19_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "src-file", "input record file"),
    ArgSpec.requiredString('F', "dst-file", "output record file"),
    ArgSpec.optionalString('r', "recordencode", "encoding type for output record", "bin"),
    ArgSpec.optionalU32('s', "start", "start packet (from 1)", 0),
    ArgSpec.optionalU32('e', "end", "end packet (0=nolimit)", 0),
};

pub fn tool19Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool19_specs, null) catch unreachable;
}

/// 工具 152 参数表（对照 `000152.c` / `spec/netwox/irc/152.md`）。
const tool152_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 6667)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('n', "nickname", "IRC nickname"),
    ArgSpec.requiredString('u', "username", "IRC username"),
    ArgSpec.optionalString('w', "password", "IRC server password", null),
    ArgSpec.optionalString('r', "realname", "real name", null),
};

pub fn tool152Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool152_specs, null) catch unreachable;
}

/// 工具 153 参数表（对照 `000153.c` / `spec/netwox/irc/153.md`）。
const tool153_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 6667)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('n', "nickname", "IRC nickname"),
    ArgSpec.optionalString('w', "password", "IRC server password", null),
};

pub fn tool153Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool153_specs, null) catch unreachable;
}

/// 工具 154 参数表（对照 `000154.c` / `spec/netwox/irc/154.md`）。
const tool154_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 6667)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('n', "nickname", "IRC nickname"),
    ArgSpec.requiredString('c', "channel", "IRC channel"),
    ArgSpec.optionalString('w', "password", "IRC server password", null),
};

pub fn tool154Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool154_specs, null) catch unreachable;
}

/// 工具 155 参数表（对照 `000155.c` / `spec/netwox/transport/155.md`）。
const tool155_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredU32('P', "src-port", "source port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "type when src-ip unset", "ip4")),
};

pub fn tool155Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool155_specs, null) catch unreachable;
}

/// 工具 156 参数表（对照 `000156.c` / `spec/netwox/transport/156.md`）。
const tool156_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    ArgSpec.requiredU32('p', "dst-port", "destination port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalU32('s', "chunksize", "DATA chunk size", 500)),
    adv(ArgSpec.optionalU32('u', "duration", "test duration in ms", 5000)),
};

pub fn tool156Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool156_specs, null) catch unreachable;
}

/// 工具 157 参数表（对照 `000157.c` / `spec/netwox/transport/157.md`）。
const tool157_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredU32('P', "src-port", "source port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "type when src-ip unset", "ip4")),
};

pub fn tool157Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool157_specs, null) catch unreachable;
}

/// 工具 158 参数表（对照 `000158.c` / `spec/netwox/transport/158.md`）。
const tool158_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    ArgSpec.requiredU32('p', "dst-port", "destination port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalU32('s', "chunksize", "DATA chunk size", 500)),
    adv(ArgSpec.optionalU32('u', "duration", "test duration in ms", 5000)),
};

pub fn tool158Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool158_specs, null) catch unreachable;
}

/// 工具 183 参数表（对照 `000183.c` / `spec/netwox/transport/183.md`）。
const tool183_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredU32('P', "src-port", "source port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "type when src-ip unset", "ip4")),
    ArgSpec.requiredString('x', "server-ip", "backend IP address"),
    ArgSpec.requiredU32('X', "server-port", "backend port number"),
    adv(ArgSpec.optionalString('c', "allowed-clients", "clients allowed to connect", "all")),
};

pub fn tool183Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool183_specs, null) catch unreachable;
}

/// 工具 184 参数表（对照 `000184.c` / `spec/netwox/transport/184.md`）。
const tool184_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredU32('P', "src-port", "source port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "type when src-ip unset", "ip4")),
    ArgSpec.requiredString('x', "server-ip", "backend IP address"),
    ArgSpec.requiredU32('X', "server-port", "backend port number"),
    adv(ArgSpec.optionalString('c', "allowed-clients", "clients allowed to connect", "all")),
};

pub fn tool184Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool184_specs, null) catch unreachable;
}

/// 工具 185 参数表（对照 `000185.c` / `spec/netwox/transport/185.md`）。
const tool185_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredU32('P', "src-port", "source port number"),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "type when src-ip unset", "ip4")),
    ArgSpec.requiredString('x', "server-ip", "list of backend IP addresses"),
    ArgSpec.requiredU32('X', "server-port", "backend port number"),
    adv(ArgSpec.optionalString('c', "allowed-clients", "clients allowed to connect", "all")),
};

pub fn tool185Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool185_specs, null) catch unreachable;
}

/// 工具 169 参数表（无参数；对照 `000169.c` / `spec/netwox/info/169.md`）。
const tool169_specs = [_]ArgSpec{};

pub fn tool169Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool169_specs, null) catch unreachable;
}

/// 工具 171 参数表（对照 `000171.c` / `spec/netwox/dhcp/171.md`）。
const tool171_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device for spoof", null),
    ArgSpec.optionalString('e', "eth-src", "Ethernet src", null),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in ms", 30000)),
};

pub fn tool171Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool171_specs, null) catch unreachable;
}

/// 工具 172 参数表（对照 `000172.c` / `spec/netwox/nntp/172.md`）。
const tool172_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 119)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('g', "newsgroup", "newsgroup name"),
    ArgSpec.optionalString('u', "user", "username", null),
    ArgSpec.optionalString('a', "pass", "password", null),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool172Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool172_specs, null) catch unreachable;
}

/// 工具 173 参数表（对照 `000173.c` / `spec/netwox/nntp/173.md`）。
const tool173_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 119)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('g', "newsgroup", "newsgroup name"),
    ArgSpec.requiredU32('n', "firstartnum", "first article number"),
    ArgSpec.optionalU32('N', "lastartnum", "last article number", 1),
    ArgSpec.optionalString('u', "user", "username", null),
    ArgSpec.optionalString('a', "pass", "password", null),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool173Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool173_specs, null) catch unreachable;
}

/// 工具 179 参数表（对照 `000179.c` / `spec/netwox/dhcp/179.md`）。
const tool179_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device for spoof", null),
    ArgSpec.optionalString('e', "eth-src", "Ethernet src", null),
    ArgSpec.optionalString('i', "ip-src", "IP src", null),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in ms", 30000)),
};

pub fn tool179Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool179_specs, null) catch unreachable;
}

/// 工具 187 参数表（对照 `000187.c` / `spec/netwox/info/187.md`）。
const tool187_specs = [_]ArgSpec{
    ArgSpec.optionalU32('t', "time", "time in seconds since epoch", 0),
    boolWithDefault('r', "disp-rfc822", "RFC 822 format", true),
    ArgSpec.optionalBool('u', "disp-unixdate", "date(1) format"),
    ArgSpec.optionalBool('h', "disp-human", "human readable format"),
    ArgSpec.optionalBool('s', "disp-sec", "seconds"),
    ArgSpec.optionalBool('n', "disp-secnsec", "seconds + nanoseconds"),
};

pub fn tool187Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool187_specs, null) catch unreachable;
}

/// 工具 180 参数表（对照 `000180.c` / `spec/netwox/sntp/180.md`）。
const tool180_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 123)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalU32('V', "version", "protocol version", 3)),
    boolWithDefault('r', "disp-rfc822", "display rfc822 date", true),
    ArgSpec.optionalBool('u', "disp-unixdate", "display unix date(1) format"),
    ArgSpec.optionalBool('h', "disp-human", "display human readable time"),
    ArgSpec.optionalBool('s', "disp-sec", "display seconds"),
    ArgSpec.optionalBool('n', "disp-secnsec", "display seconds and nanoseconds"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 2000)),
};

pub fn tool180Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool180_specs, null) catch unreachable;
}

/// 工具 159 参数表（对照 `000159.c` / `spec/netwox/snmp/159.md`）。
const tool159_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 161)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalU32('v', "version", "SNMP version (1, 2 or 3)", 1)),
    ArgSpec.optionalString('c', "community", "SNMPv1/v2 community", "public"),
    adv(boolWithDefault('m', "md5auth", "SNMPv3 authentication using MD5", true)),
    adv(ArgSpec.optionalString('u', "username", "SNMPv3 username", null)),
    adv(ArgSpec.optionalString('w', "password", "SNMPv3 password", null)),
    adv(ArgSpec.optionalString('A', "authoritativeengineid", "SNMPv3 authoritative engine ID", null)),
    adv(ArgSpec.optionalU32('B', "authoritativeengineboots", "SNMPv3 authoritative engine boots", 0)),
    adv(ArgSpec.optionalU32('M', "authoritativeenginetime", "SNMPv3 authoritative engine time", 0)),
    adv(ArgSpec.optionalString('C', "contextengineid", "SNMPv3 context engine ID", null)),
    adv(ArgSpec.optionalString('N', "contextname", "SNMPv3 context name", null)),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 10000)),
    adv(ArgSpec.optionalBool('y', "display", "display packets")),
    ArgSpec.requiredString('q', "oid", "OID to query"),
};

pub fn tool159Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool159_specs, null) catch unreachable;
}

pub fn tool160Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool159_specs, null) catch unreachable;
}

/// 工具 161 参数表（对照 `000161.c` / `spec/netwox/snmp/161.md`）。
const tool161_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 162)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalU32('v', "version", "SNMP version (1, 2 or 3)", 1)),
    ArgSpec.optionalString('c', "community", "SNMPv1/v2 community", "public"),
    adv(boolWithDefault('m', "md5auth", "SNMPv3 authentication using MD5", true)),
    adv(ArgSpec.optionalString('u', "username", "SNMPv3 username", null)),
    adv(ArgSpec.optionalString('w', "password", "SNMPv3 password", null)),
    adv(ArgSpec.optionalString('A', "authoritativeengineid", "SNMPv3 authoritative engine ID", null)),
    adv(ArgSpec.optionalU32('B', "authoritativeengineboots", "SNMPv3 authoritative engine boots", 0)),
    adv(ArgSpec.optionalU32('M', "authoritativeenginetime", "SNMPv3 authoritative engine time", 0)),
    adv(ArgSpec.optionalString('C', "contextengineid", "SNMPv3 context engine ID", null)),
    adv(ArgSpec.optionalString('N', "contextname", "SNMPv3 context name", null)),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 10000)),
    adv(ArgSpec.optionalBool('y', "display", "display packets")),
    ArgSpec.requiredString('r', "enterprise", "enterprise OID"),
    ArgSpec.requiredString('a', "agent", "agent IPv4 address"),
    ArgSpec.requiredU32('s', "traptype", "generic trap type"),
    ArgSpec.optionalU32('S', "specifictrap", "specific trap number", 0),
    ArgSpec.requiredU32('z', "timestamp", "sysUpTime timestamp in ticks"),
    ArgSpec.requiredString('n', "oidname", "varbind OID"),
    ArgSpec.requiredString('t', "oidtype", "varbind type (i,s,m,n,o,a,c,g,t,M,u,U)"),
    ArgSpec.requiredString('V', "oidvalue", "varbind value"),
};

pub fn tool161Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool161_specs, null) catch unreachable;
}

/// 工具 162 参数表（对照 `000162.c` / `spec/netwox/snmp/162.md`）。
const tool162_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 162)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalU32('v', "version", "SNMP version (1, 2 or 3)", 1)),
    ArgSpec.optionalString('c', "community", "SNMPv1/v2 community", "public"),
    adv(boolWithDefault('m', "md5auth", "SNMPv3 authentication using MD5", true)),
    adv(ArgSpec.optionalString('u', "username", "SNMPv3 username", null)),
    adv(ArgSpec.optionalString('w', "password", "SNMPv3 password", null)),
    adv(ArgSpec.optionalString('A', "authoritativeengineid", "SNMPv3 authoritative engine ID", null)),
    adv(ArgSpec.optionalU32('B', "authoritativeengineboots", "SNMPv3 authoritative engine boots", 0)),
    adv(ArgSpec.optionalU32('M', "authoritativeenginetime", "SNMPv3 authoritative engine time", 0)),
    adv(ArgSpec.optionalString('C', "contextengineid", "SNMPv3 context engine ID", null)),
    adv(ArgSpec.optionalString('N', "contextname", "SNMPv3 context name", null)),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 10000)),
    adv(ArgSpec.optionalBool('y', "display", "display packets")),
    ArgSpec.requiredString('r', "enterprise", "snmpTrapOID value"),
    ArgSpec.requiredU32('z', "timestamp", "sysUpTime timestamp in ticks"),
    ArgSpec.requiredString('n', "oidname", "third varbind OID"),
    ArgSpec.requiredString('t', "oidtype", "varbind type (i,s,m,n,o,a,c,g,t,M,u,U)"),
    ArgSpec.requiredString('V', "oidvalue", "varbind value"),
};

pub fn tool162Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool162_specs, null) catch unreachable;
}

pub fn tool163Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool162_specs, null) catch unreachable;
}

/// 工具 164 参数表（对照 `000164.c` / `spec/netwox/snmp/164.md`）。
const tool164_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 161)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalU32('v', "version", "SNMP version (1, 2 or 3)", 1)),
    ArgSpec.optionalString('c', "community", "SNMPv1/v2 community", "public"),
    adv(boolWithDefault('m', "md5auth", "SNMPv3 authentication using MD5", true)),
    adv(ArgSpec.optionalString('u', "username", "SNMPv3 username", null)),
    adv(ArgSpec.optionalString('w', "password", "SNMPv3 password", null)),
    adv(ArgSpec.optionalString('A', "authoritativeengineid", "SNMPv3 authoritative engine ID", null)),
    adv(ArgSpec.optionalU32('B', "authoritativeengineboots", "SNMPv3 authoritative engine boots", 0)),
    adv(ArgSpec.optionalU32('M', "authoritativeenginetime", "SNMPv3 authoritative engine time", 0)),
    adv(ArgSpec.optionalString('C', "contextengineid", "SNMPv3 context engine ID", null)),
    adv(ArgSpec.optionalString('N', "contextname", "SNMPv3 context name", null)),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 10000)),
    adv(ArgSpec.optionalBool('y', "display", "display packets")),
    ArgSpec.requiredString('n', "name", "OID to set"),
    ArgSpec.requiredString('t', "type", "varbind type (i,s,m,n,o,a,c,g,t,M,u,U)"),
    ArgSpec.requiredString('V', "value", "new varbind value"),
};

pub fn tool164Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool164_specs, null) catch unreachable;
}

/// 工具 99 参数表（对照 `000099.c` / `spec/netwox/telnet/099.md`）。
const tool99_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 23)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalBool('L', "line-by-line", "line by line mode")),
};

pub fn tool99Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool99_specs, null) catch unreachable;
}

/// 工具 100 参数表（对照 `000100.c` / `spec/netwox/telnet/100.md`）。
const tool100_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 23)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('l', "login", "login name"),
    ArgSpec.requiredString('w', "password", "password"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
    ArgSpec.more("cmd1 cmd2 ...", "command list"),
};

pub fn tool100Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool100_specs, null) catch unreachable;
}

/// 工具 170 参数表（对照 `000170.c` / `spec/netwox/telnet/170.md`）。
const tool170_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 23)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "IP type when src-ip is unset", "ip4")),
    ArgSpec.optionalString('l', "login", "login needed to access", null),
    ArgSpec.optionalString('w', "password", "password needed to access", null),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 180000)),
    adv(ArgSpec.optionalString('c', "allowed-clients", "clients allowed to connect", "all")),
    adv(ArgSpec.optionalBool('L', "line-by-line", "line by line mode")),
};

pub fn tool170Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool170_specs, null) catch unreachable;
}

/// 工具 181 参数表（对照 `000181.c` / `spec/netwox/sntp/181.md`）。
const tool181_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 123)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "IP type when src-ip is unset", "ip4")),
};

pub fn tool181Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool181_specs, null) catch unreachable;
}

/// 工具 182 参数表（对照 `000182.c` / `spec/netwox/http/182.md`）。
const tool182_specs = [_]ArgSpec{
    ArgSpec.requiredString('u', "uri", "url/uri"),
    adv(ArgSpec.optionalString('p', "proxy-ip", "IP address of proxy", "5.6.7.8")),
    adv(ArgSpec.optionalU32('P', "proxy-port", "port of proxy", 3128)),
    adv(ArgSpec.optionalString('l', "proxy-login", "login of proxy", null)),
    adv(ArgSpec.optionalString('L', "proxy-password", "password of proxy", null)),
    adv(ArgSpec.optionalString('U', "user-agent", "user agent", "Mozilla/5.0")),
    adv(ArgSpec.optionalBool('f', "ftp-passive", "use passive FTP")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in ms", 60000)),
};

pub fn tool182Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool182_specs, null) catch unreachable;
}

/// 工具 188 参数表（对照 `000188.c` / `spec/netwox/syslog/188.md`）。
const tool188_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 514)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "IP type when src-ip is unset", "ip4")),
    boolWithDefault('s', "showscreen", "show data to screen", true),
    ArgSpec.optionalString('l', "logfile", "log file", "dstfile.txt"),
    adv(ArgSpec.optionalString('c', "allowed-clients", "clients allowed to connect", "all")),
};

pub fn tool188Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool188_specs, null) catch unreachable;
}

/// 工具 189 参数表（对照 `000189.c` / `spec/netwox/smtp/189.md`）。
const tool189_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 25)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('t', "iptype", "IP type when src-ip is unset", "ip4")),
    ArgSpec.requiredString('m', "maildir", "mail directory"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 180000)),
    adv(ArgSpec.optionalString('c', "allowed-clients", "clients allowed to connect", "all")),
};

pub fn tool189Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool189_specs, null) catch unreachable;
}

/// 工具 196 参数表（对照 `000196.c` / `spec/netwox/whois/196.md`）。
const tool196_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 43)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    ArgSpec.requiredString('q', "query", "information to query"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool196Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool196_specs, null) catch unreachable;
}

/// 工具 197 参数表（对照 `000197.c` / `spec/netwox/whois/197.md`）。
const tool197_specs = [_]ArgSpec{
    ArgSpec.requiredString('q', "query", "information to query"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
};

pub fn tool197Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool197_specs, null) catch unreachable;
}

/// 工具 186 参数表（对照 `000186.c` / `spec/netwox/files/186.md`）。
const tool186_specs = [_]ArgSpec{
    ArgSpec.requiredU32('m', "millisecond", "number of milliseconds"),
};

pub fn tool186Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool186_specs, null) catch unreachable;
}

/// 工具 190 参数表（对照 `000190.c` / `spec/netwox/files/190.md`）。
const tool190_specs = [_]ArgSpec{
    ArgSpec.optionalU32('n', "numcups", "number of cups", 1),
};

pub fn tool190Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool190_specs, null) catch unreachable;
}

/// 工具 191 参数表（对照 `000191.c` / `spec/netwox/files/191.md`）。
const tool191_specs = [_]ArgSpec{
    ArgSpec.optionalU32('n', "numpassword", "number of passwords to generate", 1),
    ArgSpec.optionalU32('i', "numimages", "number of images in passwords", 5),
    boolWithDefault('E', "lang-english", "use English words", true),
    ArgSpec.optionalBool('F', "lang-french", "use French words"),
    ArgSpec.optionalBool('S', "lang-spanish", "use Spanish words"),
    ArgSpec.optionalBool('p', "pronounceable", "generate pronounceable passwords"),
    ArgSpec.optionalU32('m', "maxsyllables", "max syllables in pronounceable passwords", 0),
    ArgSpec.optionalString('a', "allowedcharvar", "allowed characters for variations", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@|!()[]{}/$+&^*"),
};

pub fn tool191Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool191_specs, null) catch unreachable;
}

/// 工具 213 参数表（对照 `000213.c` / `spec/netwox/info/213.md`）。
const tool213_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "list of addresses to display"),
    adv(ArgSpec.optionalString('s', "separator", "separator to use", null)),
};

pub fn tool213Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool213_specs, null) catch unreachable;
}

/// 工具 214 参数表（对照 `000214.c` / `spec/netwox/diagnose/214.md`）。
const tool214_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "list/range of IPs (example: all)"),
    ArgSpec.optionalString('p', "tcpports", "list of open tcp ports to scan", "21,22,23,25,53,79,80,88,110,113,119,139,143,389,443,445,1080,2401,6000"),
    ArgSpec.optionalString('P', "udpports", "list of closed udp ports to scan", "1,53,67,68,123,137,138,161,162,177,514"),
    boolWithDefault('c', "icmp", "if icmp is also scanned", true),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "best")),
    adv(ArgSpec.optionalU32('T', "min-ttl", "min ttl", 1)),
    adv(ArgSpec.optionalU32('t', "max-ttl", "max ttl", 30)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('r', "resolve", "resolve hostname")),
    adv(ArgSpec.optionalBool('v', "verbose", "display intermediary results")),
};

pub fn tool214Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool214_specs, null) catch unreachable;
}

/// 工具 215 参数表（对照 `000215.c` / `spec/netwox/diagnose/215.md`）。
const tool215_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "list/range of IPs (example: all)"),
    ArgSpec.optionalString('p', "tcpports", "list of open tcp ports to scan", "21,22,23,25,53,79,80,88,110,113,119,139,143,389,443,445,1080,2401,6000"),
    ArgSpec.optionalString('P', "udpports", "list of closed udp ports to scan", "1,53,67,68,123,137,138,161,162,177,514"),
    boolWithDefault('c', "icmp", "if icmp is also scanned", true),
    ArgSpec.optionalString('d', "device", "spoof device", null),
    ArgSpec.optionalString('E', "src-eth", "Ethernet src", "0:a:a:a:a:a"),
    ArgSpec.optionalString('e', "dst-eth", "Ethernet dst", "0:b:b:b:b:b"),
    ArgSpec.optionalString('I', "src-ip", "source IP", "1.2.3.4"),
    adv(ArgSpec.optionalU32('T', "min-ttl", "min ttl", 1)),
    adv(ArgSpec.optionalU32('t', "max-ttl", "max ttl", 30)),
    adv(ArgSpec.optionalU32('m', "max-ms", "max millisecond wait", 1000)),
    adv(ArgSpec.optionalBool('r', "resolve", "resolve hostname")),
    adv(ArgSpec.optionalBool('v', "verbose", "display intermediary results")),
};

pub fn tool215Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool215_specs, null) catch unreachable;
}

/// 工具 216 参数表（对照 `000216.c` / `spec/netwox/files/216.md`）。
const tool216_specs = [_]ArgSpec{
    ArgSpec.optionalBool('a', "alarm", "use several beeps"),
};

pub fn tool216Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool216_specs, null) catch unreachable;
}

/// 工具 218 参数表（信息型入口，无业务参数）。
const tool218_specs = [_]ArgSpec{};

pub fn tool218Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool218_specs, null) catch unreachable;
}

/// 工具 219 参数表（对照 `000219.c` / `spec/netwox/files/219.md`）。
const tool219_specs = [_]ArgSpec{
    ArgSpec.requiredString('f', "src-file", "source filename"),
    ArgSpec.optionalBool('t', "title", "display titles"),
    ArgSpec.optionalBool('2', "disp-md2", "display md2"),
    ArgSpec.optionalBool('4', "disp-md4", "display md4"),
    ArgSpec.optionalBool('5', "disp-md5", "display md5"),
    ArgSpec.optionalBool('C', "disp-ripemd128", "display ripemd128"),
    ArgSpec.optionalBool('D', "disp-ripemd160", "display ripemd160"),
    ArgSpec.optionalBool('E', "disp-sha1", "display sha1"),
    ArgSpec.optionalBool('F', "disp-sha224", "display sha224"),
    ArgSpec.optionalBool('G', "disp-sha256", "display sha256"),
    ArgSpec.optionalBool('J', "disp-sha384", "display sha384"),
    ArgSpec.optionalBool('K', "disp-sha512", "display sha512"),
};

pub fn tool219Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool219_specs, null) catch unreachable;
}

/// 工具 220 参数表（对照 `000220.c` / `spec/netwox/files/220.md`）。
const tool220_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "src-file", "source binary file"),
    ArgSpec.requiredString('o', "dst-file", "destination Base64 file"),
};

pub fn tool220Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool220_specs, null) catch unreachable;
}

/// 工具 221 参数表（对照 `000221.c` / `spec/netwox/files/221.md`）。
const tool221_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "src-file", "source Base64 file"),
    ArgSpec.requiredString('o', "dst-file", "destination binary file"),
};

pub fn tool221Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool221_specs, null) catch unreachable;
}

/// 工具 222 参数表（对照 `000222.c` / `spec/netwox/http/222.md`）。
const tool222_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "src-file", "input HTML file"),
    ArgSpec.requiredString('o', "dst-file", "output HTML file"),
};

pub fn tool222Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool222_specs, null) catch unreachable;
}

/// 工具 223 参数表（对照 `000223.c` / `spec/netwox/smtp/223.md`）。
const tool223_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 25)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", null)),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", null)),
    adv(ArgSpec.optionalString('F', "mail-from", "MAIL FROM address", "me@example.com")),
    adv(ArgSpec.optionalString('R', "rcpt-to", "RCPT TO address", "you@example.fr")),
    ArgSpec.requiredString('f', "from", "From header address"),
    adv(ArgSpec.optionalString('n', "from-name", "From display name", null)),
    ArgSpec.requiredString('r', "to", "To header address"),
    ArgSpec.requiredString('S', "subject", "mail subject"),
    ArgSpec.optionalString('B', "file-body", "file containing email body", "file-body.txt"),
    ArgSpec.requiredString('A', "file-fwd", "file containing email to forward"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 180000)),
};

pub fn tool223Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool223_specs, null) catch unreachable;
}

const tool73_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device to use", null),
    ArgSpec.requiredString('i', "ips", "simulated IP address(es)"),
    ArgSpec.requiredString('e', "eths", "simulated Ethernet address(es)"),
    boolWithDefault('a', "answer-arp", "answer ARP/ND", true),
    boolWithDefault('p', "answer-ping", "answer ICMP Echo Request", true),
};

pub fn tool73Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool73_specs, null) catch unreachable;
}

const tool74_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    ArgSpec.optionalU32('p', "protocol", "protocol (0=random)", 0),
};

pub fn tool74Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool74_specs, null) catch unreachable;
}

const tool75_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device to use", null),
};

pub fn tool75Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool75_specs, null) catch unreachable;
}

const tool76_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    ArgSpec.requiredU32('p', "dst-port", "destination port"),
    ArgSpec.optionalString('s', "spoofip", "IP spoof type", "linkbraw"),
};

pub fn tool76Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool76_specs, null) catch unreachable;
}

const tool77_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    ArgSpec.requiredU32('p', "dst-port", "destination port"),
    ArgSpec.optionalString('s', "spoofip", "IP spoof type", "linkbraw"),
    ArgSpec.optionalU32('w', "max-wait", "maximum wait in milliseconds", 1000),
};

pub fn tool77Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool77_specs, null) catch unreachable;
}

const tool78_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device to sniff", null),
    ArgSpec.optionalString('f', "filter", "pcap filter", ""),
    ArgSpec.optionalString('s', "spoofip", "IP spoof type", "linkbraw"),
    adv(ArgSpec.optionalString('i', "ips", "IP addresses to reset", "all")),
};

pub fn tool78Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool78_specs, null) catch unreachable;
}

const tool79_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "ips", "IP addresses to answer"),
    ArgSpec.requiredString('p', "ports", "ports to answer"),
    ArgSpec.optionalString('d', "device", "device to sniff", null),
    ArgSpec.optionalString('f', "filter", "pcap filter", ""),
    ArgSpec.optionalString('s', "spoofip", "IP spoof type", "linkbraw"),
};

pub fn tool79Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool79_specs, null) catch unreachable;
}

const tool80_specs = [_]ArgSpec{
    ArgSpec.requiredString('e', "eth", "source Ethernet address"),
    ArgSpec.requiredString('i', "ip", "source IPv4 address"),
    ArgSpec.optionalString('d', "device", "device to use", null),
    ArgSpec.optionalString('E', "eth-dst", "destination Ethernet address", "0:8:9:a:b:c"),
    ArgSpec.optionalString('I', "ip-dst", "destination IPv4 address", "5.6.7.8"),
    ArgSpec.optionalU32('s', "sleep", "sleep delay in milliseconds", 1000),
};

pub fn tool80Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool80_specs, null) catch unreachable;
}

const tool81_specs = [_]ArgSpec{
    ArgSpec.requiredString('i', "dst-ip", "destination IPv4 address"),
    ArgSpec.optionalString('s', "spoofip", "IP spoof type", "best"),
};

pub fn tool81Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool81_specs, null) catch unreachable;
}

const tool82_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device to sniff", null),
    ArgSpec.optionalString('f', "filter", "pcap filter", ""),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "linkbraw")),
    ArgSpec.optionalU32('c', "code", "ICMP code", 0),
    ArgSpec.optionalString('i', "src-ip", "source IP address", null),
};

pub fn tool82Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool82_specs, null) catch unreachable;
}

const tool83_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device to sniff", null),
    ArgSpec.optionalString('f', "filter", "pcap filter", ""),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "linkbraw")),
    ArgSpec.optionalU32('c', "code", "ICMP code", 0),
    ArgSpec.optionalString('i', "src-ip", "source IP address", null),
};

pub fn tool83Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool83_specs, null) catch unreachable;
}

const tool84_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device to sniff", null),
    ArgSpec.optionalString('f', "filter", "pcap filter", ""),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "linkbraw")),
    ArgSpec.optionalU32('c', "code", "ICMP code", 0),
    ArgSpec.optionalU32('p', "pointer", "ICMP pointer", 0),
    ArgSpec.optionalString('i', "src-ip", "source IP address", null),
};

pub fn tool84Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool84_specs, null) catch unreachable;
}

const tool85_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device to sniff", null),
    ArgSpec.optionalString('f', "filter", "pcap filter", ""),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "linkbraw")),
    ArgSpec.optionalString('i', "src-ip", "source IP address", null),
};

pub fn tool85Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool85_specs, null) catch unreachable;
}

const tool86_specs = [_]ArgSpec{
    ArgSpec.optionalString('d', "device", "device to sniff", null),
    ArgSpec.optionalString('f', "filter", "pcap filter", ""),
    adv(ArgSpec.optionalString('s', "spoofip", "IP spoof type", "linkbraw")),
    adv(ArgSpec.optionalU32('c', "code", "ICMP code", 0)),
    adv(ArgSpec.optionalString('i', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('g', "gw", "new gateway"),
};

pub fn tool86Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool86_specs, null) catch unreachable;
}

const tool98_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 514)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", "")),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", "")),
    ArgSpec.optionalU32('y', "priority", "message priority", 0),
    ArgSpec.optionalString('m', "message", "message root part", "hello"),
};

pub fn tool98Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool98_specs, null) catch unreachable;
}

const tool101_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 23)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", "")),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", "")),
    ArgSpec.optionalString('L', "login", "single login", null),
    adv(ArgSpec.optionalString('l', "login-file", "login file", "loginfile.txt")),
    ArgSpec.requiredString('w', "password-file", "password file"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
    adv(ArgSpec.optionalBool('s', "stopatfirst", "stop at first valid login found")),
    adv(ArgSpec.optionalU32('n', "numthread", "number of threads to launch", 5)),
    adv(boolWithDefault('v', "verbose", "be verbose", true)),
};

pub fn tool101Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool101_specs, null) catch unreachable;
}

const tool130_specs = [_]ArgSpec{
    adv(ArgSpec.optionalString('d', "device", "device name", null)),
    adv(ArgSpec.optionalString('E', "src-eth", "source Ethernet address", "0:2:3:4:5:6")),
    adv(ArgSpec.optionalString('e', "dst-eth", "destination Ethernet address", "0:8:9:a:b:c")),
    adv(ArgSpec.optionalString('I', "src-ip", "source IP address", null)),
    ArgSpec.requiredString('i', "dst-ip", "destination IP address"),
    adv(ArgSpec.optionalU32('P', "src-port", "source port number", 0)),
    adv(ArgSpec.optionalU32('p', "dst-port", "destination port number", 21)),
    adv(ArgSpec.optionalString('o', "ip4opts", "IPv4 options (mixed)", "")),
    adv(ArgSpec.optionalString('O', "ip6exts", "IPv6 extensions (mixed)", "")),
    ArgSpec.optionalString('L', "login", "single login", null),
    adv(ArgSpec.optionalString('l', "login-file", "login file", "loginfile.txt")),
    ArgSpec.requiredString('w', "password-file", "password file"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
    adv(ArgSpec.optionalBool('s', "stopatfirst", "stop at first valid login found")),
    adv(ArgSpec.optionalU32('n', "numthread", "number of threads to launch", 5)),
    adv(boolWithDefault('v', "verbose", "be verbose", true)),
};

pub fn tool130Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool130_specs, null) catch unreachable;
}

const tool131_specs = [_]ArgSpec{
    ArgSpec.requiredString('u', "uri", "URL/URI to download"),
    adv(ArgSpec.optionalString('p', "proxy-ip", "proxy IP address", "5.6.7.8")),
    adv(ArgSpec.optionalU32('P', "proxy-port", "proxy port", 3128)),
    adv(ArgSpec.optionalString('g', "proxy-login", "proxy login", null)),
    adv(ArgSpec.optionalString('o', "proxy-password", "proxy password", null)),
    adv(ArgSpec.optionalString('U', "user-agent", "User-Agent", "Mozilla/5.0")),
    ArgSpec.optionalString('L', "login", "single login", null),
    adv(ArgSpec.optionalString('l', "login-file", "login file", "loginfile.txt")),
    ArgSpec.requiredString('w', "password-file", "password file"),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
    adv(ArgSpec.optionalBool('s', "stopatfirst", "stop at first valid login found")),
    adv(ArgSpec.optionalU32('n', "numthread", "number of threads to launch", 5)),
    adv(boolWithDefault('v', "verbose", "be verbose", true)),
};

pub fn tool131Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool131_specs, null) catch unreachable;
}

const tool132_specs = [_]ArgSpec{
    ArgSpec.requiredString('u', "uri", "URL/URI to download"),
    ArgSpec.requiredString('p', "proxy-ip", "proxy IP address"),
    ArgSpec.optionalU32('P', "proxy-port", "proxy port", 3128),
    ArgSpec.optionalString('L', "login", "single login", null),
    adv(ArgSpec.optionalString('l', "login-file", "login file", "loginfile.txt")),
    ArgSpec.requiredString('w', "password-file", "password file"),
    adv(ArgSpec.optionalString('U', "user-agent", "User-Agent", "Mozilla/5.0")),
    adv(ArgSpec.optionalU32('T', "timeout", "timeout in milliseconds", 60000)),
    adv(ArgSpec.optionalBool('s', "stopatfirst", "stop at first valid login found")),
    adv(ArgSpec.optionalU32('n', "numthread", "number of threads to launch", 5)),
    adv(boolWithDefault('v', "verbose", "be verbose", true)),
};

pub fn tool132Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool132_specs, null) catch unreachable;
}

pub fn tool4Schema() ArgSchema {
    return ArgSchema.tryFromSpecs(&tool4_specs, null) catch unreachable;
}

/// 按工具号取参数表；未挂载则 `null`。
pub fn schemaForTool(tool_id: u32) ?ArgSchema {
    return switch (tool_id) {
        0 => tool0Schema(),
        1 => tool1Schema(),
        2 => tool2Schema(),
        3 => tool3Schema(),
        4 => tool4Schema(),
        5 => tool5Schema(),
        6 => tool6Schema(),
        7 => tool7Schema(),
        8 => tool8Schema(),
        9 => tool9Schema(),
        10 => tool10Schema(),
        11 => tool11Schema(),
        102 => tool102Schema(),
        103 => tool103Schema(),
        104 => tool104Schema(),
        105 => tool105Schema(),
        106 => tool106Schema(),
        107 => tool107Schema(),
        108 => tool108Schema(),
        109 => tool109Schema(),
        12 => tool12Schema(),
        13 => tool13Schema(),
        14 => tool14Schema(),
        15 => tool15Schema(),
        16 => tool16Schema(),
        17 => tool17Schema(),
        18 => tool18Schema(),
        19 => tool19Schema(),
        20 => tool20Schema(),
        21 => tool21Schema(),
        22 => tool22Schema(),
        23 => tool23Schema(),
        24 => tool24Schema(),
        25 => tool25Schema(),
        26 => tool26Schema(),
        27 => tool27Schema(),
        28 => tool28Schema(),
        29 => tool29Schema(),
        30 => tool30Schema(),
        31 => tool31Schema(),
        32 => tool32Schema(),
        33 => tool33Schema(),
        34 => tool34Schema(),
        35 => tool35Schema(),
        36 => tool36Schema(),
        37 => tool37Schema(),
        38 => tool38Schema(),
        39 => tool39Schema(),
        40 => tool40Schema(),
        41 => tool41Schema(),
        42 => tool42Schema(),
        43 => tool43Schema(),
        44 => tool44Schema(),
        45 => tool45Schema(),
        46 => tool46Schema(),
        47 => tool47Schema(),
        48 => tool48Schema(),
        49 => tool49Schema(),
        50 => tool50Schema(),
        51 => tool51Schema(),
        52 => tool52Schema(),
        53 => tool53Schema(),
        54 => tool54Schema(),
        55 => tool55Schema(),
        56 => tool56Schema(),
        57 => tool57Schema(),
        58 => tool58Schema(),
        59 => tool59Schema(),
        60 => tool60Schema(),
        61 => tool61Schema(),
        62 => tool62Schema(),
        63 => tool63Schema(),
        64 => tool64Schema(),
        65 => tool65Schema(),
        66 => tool66Schema(),
        67 => tool67Schema(),
        68 => tool68Schema(),
        69 => tool69Schema(),
        70 => tool70Schema(),
        71 => tool71Schema(),
        72 => tool72Schema(),
        73 => tool73Schema(),
        74 => tool74Schema(),
        75 => tool75Schema(),
        76 => tool76Schema(),
        77 => tool77Schema(),
        78 => tool78Schema(),
        79 => tool79Schema(),
        80 => tool80Schema(),
        81 => tool81Schema(),
        82 => tool82Schema(),
        83 => tool83Schema(),
        84 => tool84Schema(),
        85 => tool85Schema(),
        86 => tool86Schema(),
        87 => tool87Schema(),
        88 => tool88Schema(),
        89 => tool89Schema(),
        90 => tool90Schema(),
        91 => tool91Schema(),
        92 => tool92Schema(),
        93 => tool93Schema(),
        94 => tool94Schema(),
        95 => tool95Schema(),
        96 => tool96Schema(),
        97 => tool97Schema(),
        98 => tool98Schema(),
        99 => tool99Schema(),
        100 => tool100Schema(),
        101 => tool101Schema(),
        170 => tool170Schema(),
        110 => tool110Schema(),
        111 => tool111Schema(),
        112 => tool112Schema(),
        113 => tool113Schema(),
        114 => tool114Schema(),
        115 => tool115Schema(),
        116 => tool116Schema(),
        117 => tool117Schema(),
        118 => tool118Schema(),
        119 => tool119Schema(),
        120 => tool120Schema(),
        121 => tool121Schema(),
        122 => tool122Schema(),
        123 => tool123Schema(),
        124 => tool124Schema(),
        125 => tool125Schema(),
        126 => tool126Schema(),
        136 => tool136Schema(),
        148 => tool148Schema(),
        149 => tool149Schema(),
        150 => tool150Schema(),
        151 => tool151Schema(),
        152 => tool152Schema(),
        153 => tool153Schema(),
        154 => tool154Schema(),
        155 => tool155Schema(),
        156 => tool156Schema(),
        157 => tool157Schema(),
        158 => tool158Schema(),
        192 => tool192Schema(),
        193 => tool193Schema(),
        194 => tool194Schema(),
        195 => tool195Schema(),
        198 => tool198Schema(),
        199 => tool199Schema(),
        200 => tool200Schema(),
        201 => tool201Schema(),
        202 => tool202Schema(),
        203 => tool203Schema(),
        204 => tool204Schema(),
        205 => tool205Schema(),
        206 => tool206Schema(),
        207 => tool207Schema(),
        208 => tool208Schema(),
        209 => tool209Schema(),
        217 => tool217Schema(),
        218 => tool218Schema(),
        140 => tool140Schema(),
        141 => tool141Schema(),
        142 => tool142Schema(),
        143 => tool143Schema(),
        144 => tool144Schema(),
        145 => tool145Schema(),
        146 => tool146Schema(),
        147 => tool147Schema(),
        127 => tool127Schema(),
        128 => tool128Schema(),
        129 => tool129Schema(),
        130 => tool130Schema(),
        131 => tool131Schema(),
        132 => tool132Schema(),
        133 => tool133Schema(),
        134 => tool134Schema(),
        135 => tool135Schema(),
        137 => tool137Schema(),
        138 => tool138Schema(),
        139 => tool139Schema(),
        210 => tool210Schema(),
        211 => tool211Schema(),
        212 => tool212Schema(),
        169 => tool169Schema(),
        171 => tool171Schema(),
        172 => tool172Schema(),
        173 => tool173Schema(),
        174 => tool174Schema(),
        175 => tool175Schema(),
        168 => tool168Schema(),
        165 => tool165Schema(),
        166 => tool166Schema(),
        167 => tool167Schema(),
        176 => tool176Schema(),
        177 => tool177Schema(),
        178 => tool178Schema(),
        179 => tool179Schema(),
        186 => tool186Schema(),
        187 => tool187Schema(),
        180 => tool180Schema(),
        159 => tool159Schema(),
        160 => tool160Schema(),
        161 => tool161Schema(),
        162 => tool162Schema(),
        163 => tool163Schema(),
        164 => tool164Schema(),
        181 => tool181Schema(),
        182 => tool182Schema(),
        183 => tool183Schema(),
        184 => tool184Schema(),
        185 => tool185Schema(),
        188 => tool188Schema(),
        189 => tool189Schema(),
        196 => tool196Schema(),
        197 => tool197Schema(),
        190 => tool190Schema(),
        191 => tool191Schema(),
        213 => tool213Schema(),
        214 => tool214Schema(),
        215 => tool215Schema(),
        216 => tool216Schema(),
        219 => tool219Schema(),
        220 => tool220Schema(),
        221 => tool221Schema(),
        222 => tool222Schema(),
        223 => tool223Schema(),
        else => null,
    };
}

/// 按工具号取文案；无专用文案时由调用方用登记标题兜底。
pub fn textMetaForTool(tool_id: u32) ?ToolTextMeta {
    return switch (tool_id) {
        0 => .{
            .help = "Obtain information needed by the GUI (Search/Form/Run).",
            .example = "nz 0 --tools",
            .usage = "nz 0|-|gui-info [options]",
        },
        1 => .{
            .help = "Display network configuration (devices, ip, arpcache, routes).",
            .example = "nz 1 -d",
            .usage = "nz 1|-|net-conf [-d|+d] [-i|+i] [-a|+a] [-r|+r]",
        },
        2 => .{
            .help = "Display debugging information (versions, platform, how conf is retrieved). No parameters.",
            .example = "nz 2",
            .usage = "nz 2|-|debug-info",
        },
        3 => .{
            .help = "Display information about an IP address or a hostname (ip/host/hosts/eth).",
            .example = "nz 3 -q 127.0.0.1",
            .usage = "nz 3|-|host-info -q hostname [advanced options]",
        },
        4 => .{
            .help = "Display information about an Ethernet address (ip/host/hosts).",
            .example = "nz 4 -e aa:bb:cc:dd:ee:01",
            .usage = "nz 4|-|eth-info -e eth [advanced options]",
        },
        5 => .{
            .help = "Obtain Ethernet addresses of computers in an IP list (ARP/ND).",
            .example = "nz 5 -i 127.0.0.1",
            .usage = "nz 5|-|arp-scan -i ips [-u|+u]",
        },
        6 => .{
            .help = "Display how to reach an IP address (device, IPs, Eths).",
            .example = "nz 6 -q 127.0.0.1",
            .usage = "nz 6|-|route-to [-t|+t] [-d|+d] [-i|+i] [-I|+I] [-e|+e] [-E|+E] -q ip",
        },
        7 => .{
            .help = "Sniff packets and display or record them.",
            .example = "nz 7",
            .usage = "nz 7|-|sniff [-d device] [-f filter] [-p|+p] [-H encode] [-D encode] [-o file] [advanced]",
        },
        8 => .{
            .help = "Sniff and display open ports (UDP destination, TCP SYN-ACK source).",
            .example = "nz 8",
            .usage = "nz 8|-|sniff-ports [-d device] [-f filter]",
        },
        9 => .{
            .help = "Sniff and display Ethernet addresses (ARP and IPv4).",
            .example = "nz 9",
            .usage = "nz 9|-|sniff-eth [-d device] [-f filter]",
        },
        10 => .{
            .help = "Sniff and display network statistics.",
            .example = "nz 10",
            .usage = "nz 10|-|sniff-stats [-d device] [-f filter]",
        },
        11 => .{
            .help = "Sniff and verify IP/UDP/TCP/ICMP checksums.",
            .example = "nz 11",
            .usage = "nz 11|-|sniff-csum [-d device] [-f filter] [advanced]",
        },
        102 => .{
            .help = "Query a DNS server over UDP or TCP.",
            .example = "nz 102 --dst-ip 192.0.2.1 --name www.example.com --type a",
            .usage = "nz 102|-|dns-query [-d device] [-E eth] [-e eth] [-I ip] -i ip [-P port] [-p port] [-o mixed] [-O mixed] -n hostname [-y type] [-c class] [-u|+u] [-C|+C] [-T uint32]",
        },
        103 => .{
            .help = "Obtain the version of a Bind DNS server.",
            .example = "nz 103 --dst-ip 192.0.2.1",
            .usage = "nz 103|-|dns-bind-version [-d device] [-E eth] [-e eth] [-I ip] -i ip [-P port] [-p port] [-o mixed] [-O mixed] [-C|+C] [-T uint32]",
        },
        104 => .{
            .help = "Run a simple DNS server with fixed answers.",
            .example = "nz 104 --hostname www.example.com --hostnameip 192.0.2.10 --authns ns.example.com --authnsip 192.0.2.11",
            .usage = "nz 104|-|dns-fixed -h hostname -H ip -a hostname -A ip [-P port] [-T uint32] [advanced]",
        },
        105 => .{
            .help = "Sniff and reply to DNS requests with fixed answers.",
            .example = "nz 105 --hostname www.example.com --hostnameip 192.0.2.10 --authns ns.example.com --authnsip 192.0.2.11 --device eth0",
            .usage = "nz 105|-|dns-answer -h hostname -H ip -a hostname -A ip [-T uint32] [-d device] [-f data] [-s spoofip]",
        },
        106 => .{
            .help = "Send an email through an SMTP server.",
            .example = "nz 106 --dst-ip 192.0.2.1 --from me@lab --to you@lab --subject test",
            .usage = "nz 106|-|smtp-send -i ip [-p port] -f from [-n name] -r to -S subject [-F mail-from] [-R rcpt-to] [-B body-file] [-A att-file] [-T ms] [advanced]",
        },
        107 => .{
            .help = "Post an article to an NNTP server.",
            .example = "nz 107 --dst-ip 192.0.2.1 --from me@lab --newsgroup comp.test --subject test",
            .usage = "nz 107|-|nntp-post -i ip [-p port] -f from [-n name] -g newsgroup -S subject [-B body-file] [-A att-file] [-T ms] [-u user] [-a pass] [advanced]",
        },
        108 => .{
            .help = "List newsgroups available on an NNTP server.",
            .example = "nz 108 --dst-ip 192.0.2.1",
            .usage = "nz 108|-|nntp-list -i ip [-p port] [-u user] [-a pass] [-T ms] [advanced]",
        },
        109 => .{
            .help = "Download one or more newsgroup messages.",
            .example = "nz 109 --dst-ip 192.0.2.1 --newsgroup comp.test --firstartnum 1 --lastartnum 2",
            .usage = "nz 109|-|nntp-get -i ip [-p port] -g newsgroup -n first [-N last] [-u user] [-a pass] [-T ms] [advanced]",
        },
        12 => .{
            .help = "Display which values to use for netwox parameters.",
            .example = "nz 12",
            .usage = "nz 12|-|param-values",
        },
        13 => .{
            .help = "Obtain DLT type for sniff and spoof for each device.",
            .example = "nz 13",
            .usage = "nz 13|-|dlt-info",
        },
        14 => .{
            .help = "Spoof a record.",
            .example = "nz 14 -f capture.pcap",
            .usage = "nz 14|-|record-spoof -f file [-t dlt] [-s|+s] [-k|+k] [-d device] [-i spoofip]",
        },
        15 => .{
            .help = "Display content of a record.",
            .example = "nz 15 -f capture.pcap",
            .usage = "nz 15|-|record-show -f file [-t dlt] [-H encode] [-D encode] [-x|+x]",
        },
        16 => .{
            .help = "Convert a record format or DLT.",
            .example = "nz 16 -f in.pcap -F out.mixed --recordencode mixed_wrap",
            .usage = "nz 16|-|record-convert -f file [-t dlt] -F file [-T dlt] [-r recordencode]",
        },
        17 => .{
            .help = "Recompute checksums of packets in a record.",
            .example = "nz 17 -f in.pcap -F out.pcap",
            .usage = "nz 17|-|record-csum -f file [-t dlt] -F file [-r recordencode]",
        },
        18 => .{
            .help = "Reassemble IP packets and optionally reorder TCP flows.",
            .example = "nz 18 -f in.pcap -F out.pcap --tcpreord",
            .usage = "nz 18|-|record-reasm -f file [-t dlt] -F file [-r recordencode] [-o|+o]",
        },
        19 => .{
            .help = "Extract a range of packets from a record.",
            .example = "nz 19 -f in.pcap -F out.pcap --start 2 --end 5",
            .usage = "nz 19|-|record-slice -f file -F file [-r recordencode] [-s uint32] [-e uint32]",
        },
        20 => .{
            .help = "Search for strings or regexps in packets from a record.",
            .example = "nz 20 -f in.pcap -F out.pcap -p HTTP",
            .usage = "nz 20|-|record-grep -f file -F file [-r recordencode] -p data [-c|+c] [-S|+S] [-M|+M] [-R|+R]",
        },
        21 => .{
            .help = "Convert a number between decimal, binary, octal, hexadecimal and char.",
            .example = "nz 21 --hexa 3D4B --disp-decimal",
            .usage = "nz 21|-|conv-num -n data [-d|+d] [-b|+b] [-o|+o] [-x|+x] [-c|+c] [-t|+t] [-D|+D] [-B|+B] [-O|+O] [-X|+X] [-C|+C]",
        },
        22 => .{
            .help = "Convert a string between string, hexa, mixed, base64 and hashes.",
            .example = "nz 22 --hexa 4142 --disp-mixed",
            .usage = "nz 22|-|conv-str -d data [-s|+s] [-h|+h] [-m|+m] [-b|+b] " ++
                "[-t|+t] [-S|+S] [-H|+H] [-M|+M] [-B|+B] [-2|+2] [-4|+4] " ++
                "[-5|+5] [-C|+C] [-D|+D] [-E|+E] [-F|+F] [-G|+G] [-J|+J] [-K|+K]",
        },
        23 => .{
            .help = "Display an ASCII table from 0 to 127 or 255.",
            .example = "nz 23",
            .usage = "nz 23|-|ascii-table [-e|+e] [-E|+E]",
        },
        24 => .{
            .help = "Convert IP address ranges to range, prefix, mask and hostname forms.",
            .example = "nz 24 --ips 192.168.1.128/27 --iprange --ipnumber --ipmask",
            .usage = "nz 24|-|ip-calc -i ips [-h|+h] [-r|+r] [-n|+n] [-m|+m]",
        },
        25 => .{
            .help = "Test if a directory is secure (not publicly writable).",
            .example = "nz 25 -d /tmp",
            .usage = "nz 25|-|dir-secure -d dir",
        },
        26 => .{
            .help = "Dump a file using dump, base64, hexa, mixed and other encodings.",
            .example = "nz 26 -f t.bin --encode dump",
            .usage = "nz 26|-|file-dump -f file [-e encode]",
        },
        27 => .{
            .help = "Compute the MD5 checksum of a file.",
            .example = "nz 27 -f empty",
            .usage = "nz 27|-|file-md5 -f file",
        },
        28 => .{
            .help = "Convert a binary file to a readable and editable dump file.",
            .example = "nz 28 -i a.bin -o a.txt",
            .usage = "nz 28|-|bin-to-mixed -i file -o file",
        },
        29 => .{
            .help = "Convert a readable and editable text file back to binary.",
            .example = "nz 29 -i a.txt -o a.bin",
            .usage = "nz 29|-|mixed-to-bin -i file -o file",
        },
        30 => .{
            .help = "Convert a text file from Unix (LF) to DOS (CRLF) line endings.",
            .example = "nz 30 -i unix.txt -o dos.txt",
            .usage = "nz 30|-|unix2dos -i file -o file",
        },
        31 => .{
            .help = "Convert a text file from DOS (CRLF) to Unix (LF) line endings.",
            .example = "nz 31 -i dos.txt -o unix.txt",
            .usage = "nz 31|-|dos2unix -i file -o file",
        },
        32 => .{
            .help = "Send a raw Ethernet frame through a link-layer spoof channel.",
            .example = "nz 32 --eth-dst 0:8:9:a:b:c --eth-data 'hello'",
            .usage = "nz 32|-|spoof-eth [-d device] [-a eth] [-b eth] [-c uint32] [-e mixed_data]",
        },
        33 => .{
            .help = "Send an Ethernet ARP or RARP packet through a link-layer spoof channel.",
            .example = "nz 33 --arp-op 1 --arp-ipdst 192.0.2.1",
            .usage = "nz 33|-|spoof-eth-arp [-d device] [-a eth] [-b eth] [-c uint32] [-e uint32] [-f eth] [-g ip] [-h eth] [-i ip]",
        },
        34 => .{
            .help = "Send an Ethernet/IPv4 packet through a link-layer spoof channel.",
            .example = "nz 34 --ip4-dst 192.0.2.1",
            .usage = "nz 34|-|spoof-eth-ip4 [-d device] [-a eth] [-b eth] [-c uint32] [-e uint32] [-f|+f] [-g|+g] [-h|+h] [-i uint32] [-j uint32] [-k uint32] [-l ip] [-m ip] [-n ip4opts] [-o mixed_data] [-p uint32] [-q uint32] [-r uint32] [-s uint32]",
        },
        35 => .{
            .help = "Send an Ethernet/IPv4/UDP packet through a link-layer spoof channel.",
            .example = "nz 35 --ip4-dst 192.0.2.1 --udp-dst 53",
            .usage = "nz 35|-|spoof-eth-ip4-udp [-d device] [-a eth] [-b eth] [-c uint32] [-e uint32] [-f|+f] [-g|+g] [-h|+h] [-i uint32] [-j uint32] [-k uint32] [-l ip] [-m ip] [-n ip4opts] [-o port] [-p port] [-q mixed_data] [-r uint32] [-s uint32] [-t uint32] [-u uint32] [-v uint32] [-w uint32]",
        },
        36 => .{
            .help = "Send an Ethernet/IPv4/TCP packet through a link-layer spoof channel.",
            .example = "nz 36 --ip4-dst 192.0.2.1 --tcp-dst 80 --tcp-syn",
            .usage = "nz 36|-|spoof-eth-ip4-tcp [-d device] [-a eth] [-b eth] [-c uint32] [-e uint32] [-f|+f] [-g|+g] [-h|+h] [-i uint32] [-j uint32] [-k uint32] [-l ip] [-m ip] [-n ip4opts] [-o port] [-p port] [-q uint32] [-r uint32] [-s|+s] [-t|+t] [-u|+u] [-v|+v] [-w|+w] [-x|+x] [-y|+y] [-z|+z] [-A|+A] [-B|+B] [-C|+C] [-D|+D] [-E uint32] [-F uint32] [-G tcpopts] [-H mixed_data] [-I uint32] [-J uint32] [-K uint32] [-L uint32] [-M uint32] [-N uint32]",
        },
        37 => .{
            .help = "Send an Ethernet/IPv4/ICMPv4 packet through a link-layer spoof channel.",
            .example = "nz 37 --ip4-dst 192.0.2.1 --icmp-type 8",
            .usage = "nz 37|-|spoof-eth-ip4-icmp4 [-d device] [-a eth] [-b eth] [-c uint32] [-e uint32] [-f|+f] [-g|+g] [-h|+h] [-i uint32] [-j uint32] [-k uint32] [-l ip] [-m ip] [-n ip4opts] [-o uint32] [-p uint32] [-q uint32] [-r uint32] [-s uint32] [-t uint32] [-u uint32]",
        },
        38 => .{
            .help = "Send an IPv4 packet through a raw or link-layer spoof channel.",
            .example = "nz 38 --ip4-dst 192.0.2.1",
            .usage = "nz 38|-|spoof-ip4 [-c uint32] [-e uint32] [-f|+f] [-g|+g] [-h|+h] [-i uint32] [-j uint32] [-k uint32] [-l ip] [-m ip] [-n ip4opts] [-o mixed_data] [-a spoofip] [-p uint32] [-q uint32] [-r uint32]",
        },
        39 => .{
            .help = "Send an IPv4/UDP packet through a raw or link-layer spoof channel.",
            .example = "nz 39 --ip4-dst 192.0.2.1 --udp-dst 53",
            .usage = "nz 39|-|spoof-ip4-udp [-c uint32] [-e uint32] [-f|+f] [-g|+g] [-h|+h] [-i uint32] [-j uint32] [-k uint32] [-l ip] [-m ip] [-n ip4opts] [-o port] [-p port] [-q mixed_data] [-a spoofip] [-s uint32] [-t uint32] [-u uint32] [-v uint32] [-w uint32]",
        },
        40 => .{
            .help = "Send an IPv4/TCP packet through a raw or link-layer spoof channel.",
            .example = "nz 40 --ip4-dst 192.0.2.1 --tcp-syn",
            .usage = "nz 40|-|spoof-ip4-tcp [-c uint32] [-e uint32] [-f|+f] [-g|+g] [-h|+h] [-i uint32] [-j uint32] [-k uint32] [-l ip] [-m ip] [-n ip4opts] [-o port] [-p port] [-q uint32] [-r uint32] [-s|+s] [-t|+t] [-u|+u] [-v|+v] [-w|+w] [-x|+x] [-y|+y] [-z|+z] [-A|+A] [-B|+B] [-C|+C] [-D|+D] [-E uint32] [-F uint32] [-G tcpopts] [-H mixed_data] [-a spoofip] [-J uint32] [-K uint32] [-L uint32] [-M uint32] [-N uint32]",
        },
        41 => .{
            .help = "Send an IPv4/ICMPv4 packet through a raw or link-layer spoof channel.",
            .example = "nz 41 --ip4-dst 192.0.2.1 --icmp-type 8",
            .usage = "nz 41|-|spoof-ip4-icmp4 [-c uint32] [-e uint32] [-f|+f] [-g|+g] [-h|+h] [-i uint32] [-j uint32] [-k uint32] [-l ip] [-m ip] [-n ip4opts] [-o uint32] [-p uint32] [-a spoofip] [-r uint32] [-s uint32] [-t uint32] [-u uint32]",
        },
        42 => .{
            .help = "Send hardcoded packet samples, optionally fragmented, through a raw or link-layer spoof channel.",
            .example = "nz 42 --sample 2 --fragsize 8",
            .usage = "nz 42|-|spoof-sample [-s ip] [-d ip] [-S port] [-D port] [-n uint32] [-f uint32] [-x|+x] [-a spoofip]",
        },
        43 => .{
            .help = "Send hardcoded packet samples with IPv4 NoOperation options, optionally fragmented.",
            .example = "nz 43 --sample 2 --fragsize 8",
            .usage = "nz 43|-|spoof-sample-noop [-s ip] [-d ip] [-S port] [-D port] [-n uint32] [-f uint32] [-x|+x] [-a spoofip]",
        },
        44 => .{
            .help = "Send hardcoded packet samples with an IPv4 Record Route option, optionally fragmented.",
            .example = "nz 44 --sample 2 --fragsize 8",
            .usage = "nz 44|-|spoof-sample-rr [-s ip] [-d ip] [-S port] [-D port] [-n uint32] [-f uint32] [-x|+x] [-a spoofip]",
        },
        45 => .{
            .help = "Send hardcoded packet samples with an IPv4 Loose Source Route option.",
            .example = "nz 45 --sample 2 --ip4opt-ips 1.2.3.4,5.6.7.8",
            .usage = "nz 45|-|spoof-sample-lsrr [-s ip] [-d ip] [-S port] [-D port] [-n uint32] [-f uint32] [-x|+x] [-i ips] [-a spoofip]",
        },
        46 => .{
            .help = "Send hardcoded packet samples with an IPv4 Timestamp option, optionally fragmented.",
            .example = "nz 46 --sample 2 --fragsize 8",
            .usage = "nz 46|-|spoof-sample-ts [-s ip] [-d ip] [-S port] [-D port] [-n uint32] [-f uint32] [-x|+x] [-a spoofip]",
        },
        47 => .{
            .help = "Send hardcoded packet samples with an IPv4 IP Timestamp option, optionally fragmented.",
            .example = "nz 47 --sample 2 --fragsize 8",
            .usage = "nz 47|-|spoof-sample-ipts [-s ip] [-d ip] [-S port] [-D port] [-n uint32] [-f uint32] [-x|+x] [-a spoofip]",
        },
        48 => .{
            .help = "Send hardcoded packet samples with an IPv4 IP Prespecified Timestamp option.",
            .example = "nz 48 --sample 2 --ip4opt-ip 192.0.2.55",
            .usage = "nz 48|-|spoof-sample-ippts [-s ip] [-d ip] [-S port] [-D port] [-n uint32] [-f uint32] [-x|+x] [-i ip] [-a spoofip]",
        },
        49 => .{
            .help = "Ping a host using ICMP Echo.",
            .example = "nz 49 --dst-ip 192.0.2.1",
            .usage = "nz 49|-|ping-icmp -i ip [-s spoofip] [-c uint32] [-m uint32] [-b|+b] [-1|+1]",
        },
        50 => .{
            .help = "Ping a host using ICMP Echo with explicit Ethernet/IP fields.",
            .example = "nz 50 --dst-ip 192.0.2.1 --device eth0 --src-eth 0:a:a:a:a:a --dst-eth 0:b:b:b:b:b --src-ip 192.0.2.8",
            .usage = "nz 50|-|ping-icmp-eth -i ip [-d device] [-E eth] [-e eth] [-I ip] [-c uint32] [-m uint32] [-b|+b] [-1|+1]",
        },
        51 => .{
            .help = "Ping a TCP port using a SYN probe.",
            .example = "nz 51 --dst-ip 192.0.2.1 --dst-port 80",
            .usage = "nz 51|-|ping-tcp -i ip [-p port] [-s spoofip] [-c uint32] [-m uint32] [-b|+b] [-1|+1]",
        },
        52 => .{
            .help = "Ping a TCP port using a SYN probe with explicit Ethernet/IP fields.",
            .example = "nz 52 --dst-ip 192.0.2.1 --device eth0 --src-eth 0:a:a:a:a:a --dst-eth 0:b:b:b:b:b --src-ip 192.0.2.8",
            .usage = "nz 52|-|ping-tcp-eth -i ip [-d device] [-E eth] [-e eth] [-I ip] [-p port] [-c uint32] [-m uint32] [-b|+b] [-1|+1]",
        },
        53 => .{
            .help = "Ping a UDP port and match ICMP port unreachable.",
            .example = "nz 53 --dst-ip 192.0.2.1 --dst-port 1",
            .usage = "nz 53|-|ping-udp -i ip [-p port] [-s spoofip] [-c uint32] [-m uint32] [-b|+b] [-1|+1]",
        },
        54 => .{
            .help = "Ping a UDP port using an Ethernet/IP spoof channel and match ICMP port unreachable.",
            .example = "nz 54 --dst-ip 192.0.2.1 --device eth0 --src-eth 0:a:a:a:a:a --dst-eth 0:b:b:b:b:b --src-ip 192.0.2.8",
            .usage = "nz 54|-|ping-udp-eth -i ip [-d device] [-E eth] [-e eth] [-I ip] [-p port] [-c uint32] [-m uint32] [-b|+b] [-1|+1]",
        },
        55 => .{
            .help = "Ping an IPv4 host using an ARP request.",
            .example = "nz 55 --dst-ip 192.0.2.1",
            .usage = "nz 55|-|ping-arp -i ip [-c uint32] [-m uint32] [-b|+b] [-1|+1]",
        },
        56 => .{
            .help = "Ping an IPv4 host using ARP with explicit Ethernet/IP fields.",
            .example = "nz 56 --dst-ip 192.0.2.1 --device eth0 --src-eth 0:a:a:a:a:a --src-ip 192.0.2.8",
            .usage = "nz 56|-|ping-arp-eth -i ip [-d device] [-E eth] [-e eth] [-I ip] [-c uint32] [-m uint32] [-b|+b] [-1|+1]",
        },
        57 => .{
            .help = "List routers on the path to a host using ICMP Echo.",
            .example = "nz 57 --dst-ip 192.0.2.1",
            .usage = "nz 57|-|trace-icmp -i ip [-s spoofip] [-T uint32] [-t uint32] [-m uint32] [-r|+r]",
        },
        58 => .{
            .help = "List routers on the path using ICMP Echo with explicit Ethernet/IP fields.",
            .example = "nz 58 --dst-ip 192.0.2.1 --device eth0 --src-eth 0:a:a:a:a:a --dst-eth 0:b:b:b:b:b --src-ip 192.0.2.8",
            .usage = "nz 58|-|trace-icmp-eth -i ip [-d device] [-E eth] [-e eth] [-I ip] [-T uint32] [-t uint32] [-m uint32] [-r|+r]",
        },
        59 => .{
            .help = "List routers on the path to a TCP port using SYN probes.",
            .example = "nz 59 --dst-ip 192.0.2.1 --dst-port 80",
            .usage = "nz 59|-|trace-tcp -i ip [-p port] [-s spoofip] [-T uint32] [-t uint32] [-m uint32] [-r|+r]",
        },
        60 => .{
            .help = "List routers on the path to a TCP port using explicit Ethernet/IP fields.",
            .example = "nz 60 --dst-ip 192.0.2.1 --device eth0 --src-eth 0:a:a:a:a:a --dst-eth 0:b:b:b:b:b --src-ip 192.0.2.8",
            .usage = "nz 60|-|trace-tcp-eth -i ip [-d device] [-E eth] [-e eth] [-I ip] [-p port] [-T uint32] [-t uint32] [-m uint32] [-r|+r]",
        },
        61 => .{
            .help = "List routers on the path to a UDP port.",
            .example = "nz 61 --dst-ip 192.0.2.1",
            .usage = "nz 61|-|trace-udp -i ip [-p port] [-s spoofip] [-T uint32] [-t uint32] [-m uint32] [-r|+r]",
        },
        62 => .{
            .help = "List routers on the path to a UDP port using explicit Ethernet/IP fields.",
            .example = "nz 62 --dst-ip 192.0.2.1 --device eth0 --src-eth 0:a:a:a:a:a --dst-eth 0:b:b:b:b:b --src-ip 192.0.2.8",
            .usage = "nz 62|-|trace-udp-eth -i ip [-d device] [-E eth] [-e eth] [-I ip] [-p port] [-T uint32] [-t uint32] [-m uint32] [-r|+r]",
        },
        63 => .{
            .help = "List routers on the path on a specified IP protocol.",
            .example = "nz 63 --dst-ip 192.0.2.1 --protocol 1",
            .usage = "nz 63|-|trace-ipproto -i ip [-p uint32] [-D mixed_data] [-s spoofip] [-T uint32] [-t uint32] [-m uint32] [-r|+r]",
        },
        64 => .{
            .help = "List routers on a specified IP protocol using explicit Ethernet/IP fields.",
            .example = "nz 64 --dst-ip 192.0.2.1 --device eth0 --src-eth 0:a:a:a:a:a --dst-eth 0:b:b:b:b:b --src-ip 192.0.2.8",
            .usage = "nz 64|-|trace-ipproto-eth -i ip [-d device] [-E eth] [-e eth] [-I ip] [-p uint32] [-D mixed_data] [-T uint32] [-t uint32] [-m uint32] [-r|+r]",
        },
        65 => .{
            .help = "Scan several hosts using ICMP Echo.",
            .example = "nz 65 --ips 192.0.2.0/24",
            .usage = "nz 65|-|scan-icmp -i ips [-s spoofip] [-m uint32] [-M uint32] [-u|+u] [-n uint32]",
        },
        66 => .{
            .help = "Scan several hosts using ICMP Echo with explicit Ethernet/IP fields.",
            .example = "nz 66 --ips 192.0.2.1 --device eth0 --src-eth 0:a:a:a:a:a --src-ip 192.0.2.8",
            .usage = "nz 66|-|scan-icmp-eth -i ips [-d device] [-E eth] [-I ip] [-m uint32] [-M uint32] [-u|+u] [-n uint32]",
        },
        67 => .{
            .help = "Scan TCP ports on several hosts using SYN probes.",
            .example = "nz 67 --ips 192.0.2.1 --ports 80,443",
            .usage = "nz 67|-|scan-tcp -i ips -p ports [-s spoofip] [-m uint32] [-M uint32] [-u|+u] [-n uint32]",
        },
        68 => .{
            .help = "Scan TCP ports using explicit Ethernet/IP fields.",
            .example = "nz 68 --ips 192.0.2.1 --ports 80 --device eth0 --src-eth 0:a:a:a:a:a --src-ip 192.0.2.8",
            .usage = "nz 68|-|scan-tcp-eth -i ips -p ports [-d device] [-E eth] [-I ip] [-m uint32] [-M uint32] [-u|+u] [-n uint32]",
        },
        69 => .{
            .help = "Scan UDP ports on several hosts.",
            .example = "nz 69 --ips 192.0.2.1 --ports 53",
            .usage = "nz 69|-|scan-udp -i ips -p ports [-s spoofip] [-m uint32] [-M uint32] [-u|+u] [-n uint32]",
        },
        70 => .{
            .help = "Scan UDP ports using explicit Ethernet/IP fields.",
            .example = "nz 70 --ips 192.0.2.1 --ports 53 --device eth0 --src-eth 0:a:a:a:a:a --src-ip 192.0.2.8",
            .usage = "nz 70|-|scan-udp-eth -i ips -p ports [-d device] [-E eth] [-I ip] [-m uint32] [-M uint32] [-u|+u] [-n uint32]",
        },
        71 => .{
            .help = "Scan IPv4 hosts using ARP requests.",
            .example = "nz 71 --ips 192.0.2.0/24",
            .usage = "nz 71|-|scan-arp -i ips [-m uint32] [-M uint32] [-u|+u] [-n uint32]",
        },
        72 => .{
            .help = "Scan IPv4 hosts using ARP requests with explicit Ethernet/IP fields.",
            .example = "nz 72 --ips 192.0.2.1 --device eth0 --src-eth 0:a:a:a:a:a --src-ip 192.0.2.8",
            .usage = "nz 72|-|scan-arp-eth -i ips [-d device] [-E eth] [-I ip] [-m uint32] [-M uint32] [-u|+u]",
        },
        87 => .{
            .help = "Connect to a TCP server and exchange keyboard and network data.",
            .example = "nz 87 --dst-ip 192.0.2.1 --dst-port 80",
            .usage = "nz 87|-|tcp-client -i ip -p port [-P port] [-k decode] [-n encode] [advanced]",
        },
        88 => .{
            .help = "Send UDP datagrams and display replies from a remote endpoint.",
            .example = "nz 88 --dst-ip 192.0.2.1 --dst-port 53",
            .usage = "nz 88|-|udp-client -i ip -p port [-P port] [-k decode] [-n encode] [advanced]",
        },
        89 => .{
            .help = "Listen for one TCP client and exchange keyboard and network data.",
            .example = "nz 89 --src-port 8080",
            .usage = "nz 89|-|tcp-server -P port [-k decode] [-n encode] [advanced]",
        },
        90 => .{
            .help = "Listen for UDP datagrams and reply to the first sender.",
            .example = "nz 90 --src-port 9999",
            .usage = "nz 90|-|udp-server -P port [-k decode] [-n encode] [advanced]",
        },
        91 => .{
            .help = "Listen for TCP clients and optionally display or echo received data.",
            .example = "nz 91 --src-port 8080",
            .usage = "nz 91|-|tcp-mulser -P port [-s|+s] [-b|+b] [advanced]",
        },
        92 => .{
            .help = "Listen for UDP datagrams and optionally display or echo them.",
            .example = "nz 92 --src-port 9999",
            .usage = "nz 92|-|udp-mulser -P port [-s|+s] [-b|+b] [advanced]",
        },
        93 => .{
            .help = "Serve authenticated remote command and file operations.",
            .example = "nz 93 --src-port 1234 --rootdir /tmp",
            .usage = "nz 93|-|remadm-server -P port [-w pass] [-c ips] [-r dir] [-T sec] [-X|+X] [-G|+G] [-U|+U]",
        },
        94 => .{
            .help = "Execute a command on a remadm server and capture its output.",
            .example = "nz 94 --dst-ip 192.0.2.1 --dst-port 1234 --command \"/bin/sh -c ls\"",
            .usage = "nz 94|-|remadm-exec -i ip -p port -c command [-F outfile] [-w pass] [-x|+x] [-T sec]",
        },
        95 => .{
            .help = "Download a file from a remadm server.",
            .example = "nz 95 --dst-ip 192.0.2.1 --dst-port 1234 --file /tmp/remote.txt",
            .usage = "nz 95|-|remadm-get -i ip -p port -f file [-F localfile] [-w pass] [-x|+x] [-T sec]",
        },
        96 => .{
            .help = "Upload a local file to a remadm server.",
            .example = "nz 96 --dst-ip 192.0.2.1 --dst-port 1234 --src-file local.txt --dst-file /tmp/remote.txt",
            .usage = "nz 96|-|remadm-put -i ip -p port -f localfile -F remotefile [-w pass] [-x|+x] [-T sec]",
        },
        97 => .{
            .help = "Send a message to a SYSLOG server over UDP.",
            .example = "nz 97 --dst-ip 192.0.2.1 --message \"test alert\"",
            .usage = "nz 97|-|syslog-client -i ip [-p port] [-y uint32] [-m message] [advanced]",
        },
        99 => .{
            .help = "Open an interactive TELNET client session.",
            .example = "nz 99 --dst-ip 192.0.2.1",
            .usage = "nz 99|-|telnet-client -i ip [-p port] [-L|+L] [advanced]",
        },
        100 => .{
            .help = "Log in to a TELNET server, execute commands, then logout.",
            .example = "nz 100 --dst-ip 192.0.2.1 --login root --password pass -- whoami",
            .usage = "nz 100|-|telnet-exec -i ip -l login -w password [-T uint32] [cmd1 cmd2 ...]",
        },
        170 => .{
            .help = "Serve simplified login shells over TCP TELNET.",
            .example = "nz 170 --src-port 2323",
            .usage = "nz 170|-|telnet-server [-P port] [-l login] [-w password] [-T uint32] [-c ips] [-L|+L]",
        },
        110 => .{
            .help = "Bridge Ethernet traffic between two devices with optional rate limiting.",
            .example = "nz 110 --device1 eth0 --device2 eth1 --max12 10000",
            .usage = "nz 110|-|eth-bridge -d device -D device [-m uint32] [-M uint32] [-v|+v]",
        },
        111 => .{
            .help = "List the contents of a remote FTP directory.",
            .example = "nz 111 --dst-ip 192.0.2.1 --dir /pub",
            .usage = "nz 111|-|ftp-ls -i ip -D dir [-u login] [-a pass] [-V|+V] [-p port] [-T uint32] [advanced]",
        },
        112 => .{
            .help = "Download a file from an FTP server.",
            .example = "nz 112 --dst-ip 192.0.2.1 --remote-file /pub/readme.txt --local-file readme.txt",
            .usage = "nz 112|-|ftp-get -i ip -F remote -f local [-u login] [-a pass] [-V|+V] [-p port] [-T uint32] [advanced]",
        },
        113 => .{
            .help = "Upload a file to an FTP server.",
            .example = "nz 113 --dst-ip 192.0.2.1 --local-file data.bin --remote-file upload/data.bin",
            .usage = "nz 113|-|ftp-put -i ip -f local -F remote [-u login] [-a pass] [-V|+V] [-p port] [-T uint32] [advanced]",
        },
        114 => .{
            .help = "Delete a file on an FTP server.",
            .example = "nz 114 --dst-ip 192.0.2.1 --remote-file /tmp/old.txt",
            .usage = "nz 114|-|ftp-rm -i ip -F remote [-u login] [-a pass] [-V|+V] [-p port] [-T uint32] [advanced]",
        },
        115 => .{
            .help = "Recursively download a directory from an FTP server.",
            .example = "nz 115 --dst-ip 192.0.2.1 --remote-dir /pub --local-dir ./mirror",
            .usage = "nz 115|-|ftp-get-dir -i ip -F remote-dir -f local-dir [-u login] [-a pass] [-V|+V] [-p port] [-T uint32] [advanced]",
        },
        116 => .{
            .help = "Recursively upload a local directory to an FTP server.",
            .example = "nz 116 --dst-ip 192.0.2.1 --local-dir ./data --remote-dir /incoming",
            .usage = "nz 116|-|ftp-put-dir -i ip -f local-dir -F remote-dir [-u login] [-a pass] [-V|+V] [-p port] [-T uint32] [advanced]",
        },
        117 => .{
            .help = "Recursively delete a remote FTP directory.",
            .example = "nz 117 --dst-ip 192.0.2.1 --remote-dir /tmp/stale",
            .usage = "nz 117|-|ftp-rm-dir -i ip -F remote-dir [-u login] [-a pass] [-V|+V] [-p port] [-T uint32] [advanced]",
        },
        118 => .{
            .help = "Send an HTTP GET request.",
            .example = "nz 118 --uri http://192.0.2.1/",
            .usage = "nz 118|-|http-get -u uri [-p ip] [-P port] [-l login] [-L password] [-U useragent] [-s|+s] [-h|+h] [-H file] [-b|+b] [-B file] [-T ms]",
        },
        119 => .{
            .help = "Send an HTTP HEAD request.",
            .example = "nz 119 --uri http://192.0.2.1/",
            .usage = "nz 119|-|http-head -u uri [-p ip] [-P port] [-l login] [-L password] [-U useragent] [-s|+s] [-h|+h] [-H file] [-T ms]",
        },
        120 => .{
            .help = "Send an HTTP POST request.",
            .example = "nz 120 --uri http://192.0.2.1/form --parameters \"k=v\"",
            .usage = "nz 120|-|http-post -u uri [-a parameters] [-p ip] [-P port] [-l login] [-L password] [-U useragent] [-s|+s] [-h|+h] [-H file] [-b|+b] [-B file] [-T ms]",
        },
        121 => .{
            .help = "Send an HTTP PUT request with a local file body.",
            .example = "nz 121 --uri http://192.0.2.1/upload --file-body payload.bin",
            .usage = "nz 121|-|http-put -u uri -B file [-p ip] [-P port] [-l login] [-L password] [-U useragent] [-s|+s] [-h|+h] [-H file] [-T ms]",
        },
        122 => .{
            .help = "Send an HTTP DELETE request.",
            .example = "nz 122 --uri http://192.0.2.1/old",
            .usage = "nz 122|-|http-delete -u uri [-p ip] [-P port] [-l login] [-L password] [-U useragent] [-s|+s] [-h|+h] [-H file] [-T ms]",
        },
        123 => .{
            .help = "Send an HTTP TRACE request and optionally read the response body.",
            .example = "nz 123 --uri http://192.0.2.1/trace",
            .usage = "nz 123|-|http-trace -u uri [-p ip] [-P port] [-l login] [-L password] [-U useragent] [-s|+s] [-h|+h] [-H file] [-b|+b] [-B file] [-T ms]",
        },
        124 => .{
            .help = "Send an HTTP OPTIONS request.",
            .example = "nz 124 --uri http://192.0.2.1/resource",
            .usage = "nz 124|-|http-options -u uri [-p ip] [-P port] [-l login] [-L password] [-U useragent] [-s|+s] [-h|+h] [-H file] [-T ms]",
        },
        125 => .{
            .help = "Serve static files and directory listings over HTTP.",
            .example = "nz 125 --src-port 8080 --rootdir ./www",
            .usage = "nz 125|-|http-server [-d device] [-E eth] [-I ip] [-P port] [-r rootdir] [-l login] [-L password] [-T ms] [-c ips] [advanced]",
        },
        126 => .{
            .help = "Serve a web form that executes commands with optional HTTP Basic authentication.",
            .example = "nz 126 --src-port 8080 --login user --password pass",
            .usage = "nz 126|-|remadm-http [-P port] [-l login] [-L password] [-T ms] [-c ips] [advanced]",
        },
        136 => .{
            .help = "Download an HTTP or FTP URL to a local file.",
            .example = "nz 136 --uri http://192.0.2.1/file --dst-file out.bin",
            .usage = "nz 136|-|web-get -u uri -f file [-p ip] [-P port] [-l login] [-L password] [-U useragent] [-F|+F] [-T ms] [-s|+s]",
        },
        148 => .{
            .help = "Ping an IPv6 host using ICMPv6 Neighbor Discovery.",
            .example = "nz 148 --dst-ip 2001:db8::1",
            .usage = "nz 148|-|ping-nsolic -i ip [-c uint32] [-m uint32] [-b|+b] [-1|+1]",
        },
        149 => .{
            .help = "Ping an IPv6 host using ICMPv6 Neighbor Discovery with explicit Ethernet/IP fields.",
            .example = "nz 149 --dst-ip 2001:db8::1 --device eth0 --src-eth 0:a:a:a:a:a --src-ip 2001:db8::8",
            .usage = "nz 149|-|ping-nsolic-eth -i ip [-d device] [-E eth] [-e eth] [-I ip] [-c uint32] [-m uint32] [-b|+b] [-1|+1]",
        },
        150 => .{
            .help = "Scan IPv6 hosts using ICMPv6 Neighbor Discovery.",
            .example = "nz 150 --ips 2001:db8::1,2001:db8::2",
            .usage = "nz 150|-|scan-nsolic -i ips [-u|+u] [-m uint32] [-M uint32] [-n uint32]",
        },
        151 => .{
            .help = "Scan IPv6 hosts using ICMPv6 Neighbor Discovery with explicit Ethernet/IP fields.",
            .example = "nz 151 --ips 2001:db8::1 --device eth0 --src-eth 0:a:a:a:a:a --src-ip 2001:db8::8",
            .usage = "nz 151|-|scan-nsolic-eth -i ips [-d device] [-E eth] [-I ip] [-u|+u] [-m uint32] [-M uint32]",
        },
        152 => .{
            .help = "Interactive IRC client.",
            .example = "nz 152 --dst-ip 192.0.2.1 --nickname alice --username user",
            .usage = "nz 152|-|irc-client -i ip [-p port] -n nick -u user [-w pass] [-r realname] [advanced]",
        },
        153 => .{
            .help = "List channels provided by an IRC server.",
            .example = "nz 153 --dst-ip 192.0.2.1 --nickname alice",
            .usage = "nz 153|-|irc-list -i ip [-p port] -n nick [-w pass] [advanced]",
        },
        154 => .{
            .help = "Listen on an IRC channel.",
            .example = "nz 154 --dst-ip 192.0.2.1 --nickname alice --channel '#chan'",
            .usage = "nz 154|-|irc-listen -i ip [-p port] -n nick -c channel [-w pass] [advanced]",
        },
        155 => .{
            .help = "Run the TCP server side of the network performance measurement.",
            .example = "nz 155 --src-port 5001",
            .usage = "nz 155|-|perf-tcp-server [-d device] [-E eth] [-I ip] -P port [-o mixed] [-O mixed] [-t iptype] [advanced]",
        },
        156 => .{
            .help = "Run the TCP client side of the network performance measurement.",
            .example = "nz 156 --dst-ip 192.0.2.1 --dst-port 5001 --duration 100",
            .usage = "nz 156|-|perf-tcp-client [-d device] [-E eth] [-e eth] [-I ip] -i ip [-P port] -p port [-o mixed] [-O mixed] [-s uint32] [-u uint32] [advanced]",
        },
        157 => .{
            .help = "Run the UDP server side of the network performance measurement.",
            .example = "nz 157 --src-port 5001",
            .usage = "nz 157|-|perf-udp-server [-d device] [-E eth] [-I ip] -P port [-o mixed] [-O mixed] [-t iptype]",
        },
        158 => .{
            .help = "Run the UDP client side of the network performance measurement.",
            .example = "nz 158 --dst-ip 192.0.2.1 --dst-port 5001 --duration 100",
            .usage = "nz 158|-|perf-udp-client [-d device] [-E eth] [-e eth] [-I ip] -i ip [-P port] -p port [-o mixed] [-O mixed] [-s uint32] [-u uint32] [advanced]",
        },
        214 => .{
            .help = "Discover a graph of network topology using ICMP, TCP and UDP traceroutes.",
            .example = "nz 214 --ips all",
            .usage = "nz 214|-|trace-map -i ips [-p ports] [-P ports] [-c|+c] [-s spoofip] [-T uint32] [-t uint32] [-m uint32] [-r|+r] [-v|+v]",
        },
        215 => .{
            .help = "Discover a graph of network topology using explicit Ethernet/IP traceroutes.",
            .example = "nz 215 --ips 192.0.2.1 --device eth0 --src-eth 0:a:a:a:a:a --dst-eth 0:b:b:b:b:b --src-ip 192.0.2.8",
            .usage = "nz 215|-|trace-map-eth -i ips [-p ports] [-P ports] [-c|+c] [-d device] [-E eth] [-e eth] [-I ip] [-T uint32] [-t uint32] [-m uint32] [-r|+r] [-v|+v]",
        },
        192 => .{
            .help = "Send hardcoded packet samples with an IPv4 Strict Source Route option.",
            .example = "nz 192 --sample 2 --ip4opt-ips 192.0.2.1,192.0.2.2",
            .usage = "nz 192|-|spoof-sample-ssrr [-s ip] [-d ip] [-S port] [-D port] [-n uint32] [-f uint32] [-x|+x] [-i ips] [-a spoofip]",
        },
        193 => .{
            .help = "Query an IDENT server about an existing TCP session.",
            .example = "nz 193 --dst-ip 192.0.2.113 --localport 40000 --remoteport 80",
            .usage = "nz 193|-|ident-query -i ip -L port -R port [-p 113] [-T uint32] [advanced]",
        },
        194 => .{
            .help = "Create a TCP session and query its IDENT information.",
            .example = "nz 194 --dst-ip 192.0.2.113 --remoteport 80",
            .usage = "nz 194|-|ident-probe -i ip -R port [-p 113] [-T uint32] [advanced]",
        },
        195 => .{
            .help = "Act as an IDENT server and reply with a fixed username or hidden-user error.",
            .example = "nz 195 --src-port 1113 --username alice",
            .usage = "nz 195|-|ident-server [-P 113] [-u username] [-T uint32] [-c ips] [advanced]",
        },
        140 => .{
            .help = "Send an Ethernet/IPv6 packet through a link-layer spoof channel.",
            .example = "nz 140 --ip6-dst 2001:db8::1",
            .usage = "nz 140|-|spoof-eth-ip6 [-d device] [-a eth] [-b eth] [-c uint32] [-l uint32] [-f uint32] [-g uint32] [-h ip] [-i ip] [-j ip6exts] [-k mixed_data] [-m uint32] [-e uint32]",
        },
        141 => .{
            .help = "Send an Ethernet/IPv6/UDP packet through a link-layer spoof channel.",
            .example = "nz 141 --ip6-dst 2001:db8::1 --udp-dst 53",
            .usage = "nz 141|-|spoof-eth-ip6-udp [-d device] [-a eth] [-b eth] [-c uint32] [-l uint32] [-f uint32] [-g uint32] [-h ip] [-i ip] [-j ip6exts] [-o port] [-p port] [-q mixed_data] [-r uint32] [-e uint32] [-s uint32] [-t uint32]",
        },
        142 => .{
            .help = "Send an Ethernet/IPv6/TCP packet through a link-layer spoof channel.",
            .example = "nz 142 --ip6-dst 2001:db8::1 --tcp-syn",
            .usage = "nz 142|-|spoof-eth-ip6-tcp [-d device] [-a eth] [-b eth] [-c uint32] [-l uint32] [-f uint32] [-g uint32] [-h ip] [-i ip] [-j ip6exts] [-o port] [-p port] [-q uint32] [-r uint32] [-s|+s] [-t|+t] [-u|+u] [-v|+v] [-w|+w] [-x|+x] [-y|+y] [-z|+z] [-A|+A] [-B|+B] [-C|+C] [-D|+D] [-E uint32] [-F uint32] [-G tcpopts] [-H mixed_data] [-I uint32] [-e uint32] [-J uint32] [-K uint32]",
        },
        143 => .{
            .help = "Send an Ethernet/IPv6/ICMPv6 packet through a link-layer spoof channel.",
            .example = "nz 143 --ip6-dst 2001:db8::1 --icmp-type 128",
            .usage = "nz 143|-|spoof-eth-ip6-icmp6 [-d device] [-a eth] [-b eth] [-c uint32] [-l uint32] [-f uint32] [-g uint32] [-h ip] [-i ip] [-j ip6exts] [-o uint32] [-p uint32] [-q uint32] [-e uint32] [-r uint32]",
        },
        144 => .{
            .help = "Send an IPv6 packet through a raw or link-layer spoof channel.",
            .example = "nz 144 --ip6-dst 2001:db8::1",
            .usage = "nz 144|-|spoof-ip6 [-c uint32] [-l uint32] [-f uint32] [-g uint32] [-h ip] [-i ip] [-j ip6exts] [-k mixed_data] [-a spoofip] [-e uint32]",
        },
        145 => .{
            .help = "Send an IPv6/UDP packet through a raw or link-layer spoof channel.",
            .example = "nz 145 --ip6-dst 2001:db8::1 --udp-dst 53",
            .usage = "nz 145|-|spoof-ip6-udp [-c uint32] [-l uint32] [-f uint32] [-g uint32] [-h ip] [-i ip] [-j ip6exts] [-o port] [-p port] [-q mixed_data] [-a spoofip] [-e uint32] [-s uint32] [-t uint32]",
        },
        146 => .{
            .help = "Send an IPv6/TCP packet through a raw or link-layer spoof channel.",
            .example = "nz 146 --ip6-dst 2001:db8::1 --tcp-syn",
            .usage = "nz 146|-|spoof-ip6-tcp [-c uint32] [-l uint32] [-f uint32] [-g uint32] [-h ip] [-i ip] [-j ip6exts] [-o port] [-p port] [-q uint32] [-r uint32] [-s|+s] [-t|+t] [-u|+u] [-v|+v] [-w|+w] [-x|+x] [-y|+y] [-z|+z] [-A|+A] [-B|+B] [-C|+C] [-D|+D] [-E uint32] [-F uint32] [-G tcpopts] [-H mixed_data] [-a spoofip] [-e uint32] [-J uint32] [-K uint32]",
        },
        147 => .{
            .help = "Send an IPv6/ICMPv6 packet through a raw or link-layer spoof channel.",
            .example = "nz 147 --ip6-dst 2001:db8::1 --icmp-type 128",
            .usage = "nz 147|-|spoof-ip6-icmp6 [-c uint32] [-l uint32] [-f uint32] [-g uint32] [-h ip] [-i ip] [-j ip6exts] [-o uint32] [-p uint32] [-a spoofip] [-e uint32] [-r uint32]",
        },
        127 => .{
            .help = "XOR a file with a password-derived key stream; repeat to restore.",
            .example = "nz 127 -p secret -i a.bin -o a.xor",
            .usage = "nz 127|-|file-xor -p password -i file -o file",
        },
        128 => .{
            .help = "Split a file into numbered chunks (.1, .2, ...).",
            .example = "nz 128 -f big.bin -s 10",
            .usage = "nz 128|-|file-split -f file [-s uint32]",
        },
        129 => .{
            .help = "Reassemble numbered chunks (.1, .2, ...) into the original file.",
            .example = "nz 129 -f big.bin",
            .usage = "nz 129|-|file-join -f file",
        },
        133 => .{
            .help = "Normalize an URL/URI.",
            .example = "nz 133 --uri \"http://server/path/../foo\"",
            .usage = "nz 133|-|url-convert -u uri",
        },
        134 => .{
            .help = "Obtain URLs/URIs in an HTML file.",
            .example = "nz 134 --filename file.html",
            .usage = "nz 134|-|html-urls -f filename [-h|+h] [-s|+s] [-t|+t] [-n|+n] [-u|+u]",
        },
        135 => .{
            .help = "Convert URLs/URIs in an HTML file to absolute URLs.",
            .example = "nz 135 --src-file index.html --dst-file index2.html --url http://example.com/R/",
            .usage = "nz 135|-|html-abs -i file -o file -u uri",
        },
        137 => .{
            .help = "Create a sample configuration file for tool 138.",
            .example = "nz 137 --conffile spider.conf",
            .usage = "nz 137|-|spider-conf-sample -f file",
        },
        138 => .{
            .help = "Run the web spider using a tool 137 configuration file.",
            .example = "nz 138 --conffile spider.conf",
            .usage = "nz 138|-|spider-conf -f file",
        },
        139 => .{
            .help = "Recursively mirror a web site starting from a URL.",
            .example = "nz 139 --url http://192.0.2.1/site/",
            .usage = "nz 139|-|spider-full -u url [-r rootdir] [-v|+v]",
        },
        210 => .{
            .help = "Recursively mirror only the starting URL directory.",
            .example = "nz 210 --url http://192.0.2.1/dir/page.html",
            .usage = "nz 210|-|spider-dir -u url [-r rootdir] [-v|+v]",
        },
        211 => .{
            .help = "Convert a local downloaded filename to its original URL.",
            .example = "nz 211 --conffile spider.conf --filename files/02/f.html",
            .usage = "nz 211|-|spider-file-to-url -c conffile -f filename",
        },
        212 => .{
            .help = "Convert a URL to its local downloaded filename.",
            .example = "nz 212 --conffile spider.conf --url http://s/f.php",
            .usage = "nz 212|-|spider-url-to-file -c conffile -u uri",
        },
        186 => .{
            .help = "Sleep for a requested number of milliseconds.",
            .example = "nz 186 -m 1000",
            .usage = "nz 186|-|sleep-ms -m uint32",
        },
        190 => .{
            .help = "Make the requested number of ASCII coffee cups (a joke tool).",
            .example = "nz 190 -n 2",
            .usage = "nz 190|-|coffee [-n uint32]",
        },
        191 => .{
            .help = "Generate memorable passwords from English, French or Spanish images.",
            .example = "nz 191 --numimages 5 --lang-english",
            .usage = "nz 191|-|gen-password [-n uint32] [-i uint32] [-E|+E] [-F|+F] [-S|+S] [-p|+p] [-m uint32] [-a data]",
        },
        216 => .{
            .help = "Beep once, or use an alarm sequence of five beeps.",
            .example = "nz 216 -a",
            .usage = "nz 216|-|beep [-a|+a]",
        },
        219 => .{
            .help = "Compute MD2, MD4, MD5, RIPEMD and SHA hashes of a file.",
            .example = "nz 219 -f empty",
            .usage = "nz 219|-|file-hash -f file [-t|+t] [-2|+2] [-4|+4] [-5|+5] [-C|+C] [-D|+D] [-E|+E] [-F|+F] [-G|+G] [-J|+J] [-K|+K]",
        },
        220 => .{
            .help = "Encode a binary file as wrapped Base64 text.",
            .example = "nz 220 -i a.bin -o a.b64",
            .usage = "nz 220|-|file-b64-enc -i file -o file",
        },
        221 => .{
            .help = "Decode a Base64 text file back to binary.",
            .example = "nz 221 -i a.b64 -o a.bin",
            .usage = "nz 221|-|file-b64-dec -i file -o file",
        },
        222 => .{
            .help = "Suppress links pointing to local URLs in an HTML file.",
            .example = "nz 222 --src-file in.htm --dst-file out.htm",
            .usage = "nz 222|-|html-unlink-local -i file -o file",
        },
        223 => .{
            .help = "Forward an email through an SMTP server.",
            .example = "nz 223 --dst-ip 192.0.2.1 --file-fwd saved.eml --from fwd@lab --to rcpt@lab --subject Fwd",
            .usage = "nz 223|-|smtp-fwd -i ip [-p port] -f from [-n name] -r to -S subject -A file-fwd [-F mail-from] [-R rcpt-to] [-B body-file] [-T ms] [advanced]",
        },
        169 => .{
            .help = "Display simple network configuration easy to parse.",
            .example = "nz 169",
            .usage = "nz 169|-|net-conf-simple",
        },
        171 => .{
            .help = "Obtain an IPv4 address from a DHCP server.",
            .example = "nz 171 --device eth0",
            .usage = "nz 171|-|dhcp-client [-d device] [-e eth] [-T uint32]",
        },
        172 => .{
            .help = "List the article number range of a newsgroup.",
            .example = "nz 172 --dst-ip 192.0.2.1 --newsgroup comp.test",
            .usage = "nz 172|-|nntp-range -i ip [-p port] -g newsgroup [-u user] [-a pass] [-T ms] [advanced]",
        },
        173 => .{
            .help = "Download overview of one or more newsgroup messages.",
            .example = "nz 173 --dst-ip 192.0.2.1 --newsgroup comp.test --firstartnum 1 --lastartnum 2",
            .usage = "nz 173|-|nntp-over -i ip [-p port] -g newsgroup -n first [-N last] [-u user] [-a pass] [-T ms] [advanced]",
        },
        174 => .{
            .help = "Download a remote FTP file and verify its MD5.",
            .example = "nz 174 --dst-ip 192.0.2.1 --remote-file /pub/file --md5 d41d8cd98f00b204e9800998ecf8427e",
            .usage = "nz 174|-|ftp-get-md5 -i ip -F remote -m md5 [-u login] [-a pass] [-V|+V] [-p port] [-T uint32] [advanced]",
        },
        175 => .{
            .help = "Download an HTTP or FTP URL and verify its MD5 digest.",
            .example = "nz 175 --uri http://192.0.2.1/file --md5 d41d8cd98f00b204e9800998ecf8427e",
            .usage = "nz 175|-|web-get-md5 -u uri -m md5 [-p ip] [-P port] [-l login] [-L password] [-U useragent] [-f|+f] [-T ms]",
        },
        168 => .{
            .help = "Serve an FTP root directory.",
            .example = "nz 168 --src-port 2121 --rootdir ./ftp-root",
            .usage = "nz 168|-|ftp-server [-P port] [-r rootdir] [-l login] [-L password] [-c ips] [-U|+U] [-T uint32] [advanced]",
        },
        165 => .{
            .help = "Download a file from a TFTP server.",
            .example = "nz 165 --dst-ip 192.0.2.1 --remote-file boot.bin --local-file boot.bin",
            .usage = "nz 165|-|tftp-get -i ip -F remote-file -f local-file [-m mode] [-p port] [-T uint32] [-R uint32] [advanced]",
        },
        166 => .{
            .help = "Upload a file to a TFTP server.",
            .example = "nz 166 --dst-ip 192.0.2.1 --local-file boot.bin --remote-file boot.bin",
            .usage = "nz 166|-|tftp-put -i ip -f local-file -F remote-file [-m mode] [-p port] [-T uint32] [-R uint32] [advanced]",
        },
        167 => .{
            .help = "Serve TFTP read and write requests in a root directory.",
            .example = "nz 167 --src-port 6969 --rootdir ./tftp",
            .usage = "nz 167|-|tftp-server [-P port] [-r rootdir] [-c ips] [-G|+G] [-U|+U] [-T uint32] [-R uint32] [advanced]",
        },
        176 => .{
            .help = "Download a TFTP file and verify its MD5.",
            .example = "nz 176 --dst-ip 192.0.2.1 --remote-file file --md5 d41d8cd98f00b204e9800998ecf8427e",
            .usage = "nz 176|-|tftp-get-md5 -i ip -F remote -s md5 [-m mode] [-p port] [-T uint32] [-R uint32] [advanced]",
        },
        177 => .{
            .help = "Check if an SMTP server is up.",
            .example = "nz 177 --dst-ip 192.0.2.1",
            .usage = "nz 177|-|smtp-probe [-d device] [-E eth] [-e eth] [-I ip] -i ip [-P port] [-p port] [-o mixed] [-O mixed] [-T uint32]",
        },
        178 => .{
            .help = "Check if an IRC server is up.",
            .example = "nz 178 --dst-ip 192.0.2.1 --nickname alice",
            .usage = "nz 178|-|irc-probe -i ip [-p port] -n nick [-w pass] [advanced]",
        },
        179 => .{
            .help = "Request DHCP parameters with an INFORM message.",
            .example = "nz 179 --ip-src 192.0.2.10 --device eth0",
            .usage = "nz 179|-|dhcp-inform [-d device] [-e eth] [-i ip] [-T uint32]",
        },
        187 => .{
            .help = "Display date and time.",
            .example = "nz 187",
            .usage = "nz 187|-|datetime [-t uint32] [-r|+r] [-u|+u] [-h|+h] [-s|+s] [-n|+n]",
        },
        180 => .{
            .help = "Query an SNTP server and display its transmit timestamp.",
            .example = "nz 180 --dst-ip 192.0.2.123",
            .usage = "nz 180|-|sntp-client -i ip [-p port] [-P port] [-I ip] [-V uint32] [-r|-u|-h|-s|-n] [-T uint32] [advanced]",
        },
        159 => .{
            .help = "Request one object identifier from an SNMP agent.",
            .example = "nz 159 --dst-ip 192.0.2.1 --oid .1.3.6.1.2.1.1.4.0",
            .usage = "nz 159|-|snmp-get -i ip -q oid [-p port] [advanced]",
        },
        160 => .{
            .help = "Walk an SNMP subtree using successive GETNEXT requests.",
            .example = "nz 160 --dst-ip 192.0.2.1 --oid .1.3.6.1.2.1.1",
            .usage = "nz 160|-|snmp-walk -i ip -q oid [-p port] [advanced]",
        },
        161 => .{
            .help = "Send an SNMPv1 Trap to a manager.",
            .example = "nz 161 --dst-ip 192.0.2.1 --enterprise .1.1 --agent 192.0.2.10 --timestamp 12345 --oidname .1.2 --oidtype s --oidvalue hello",
            .usage = "nz 161|-|snmp-trap -i ip -r oid -a ip [-s uint32] [-S uint32] -z uint32 -n oid -t type -V value [-p port] [advanced]",
        },
        162 => .{
            .help = "Send an SNMPv2 Trap2 with sysUpTime, snmpTrapOID and one user varbind.",
            .example = "nz 162 --version 2 --dst-ip 192.0.2.1 --enterprise .1.3.6.1.4.1.9 --timestamp 100 --oidname .1.3.6.1.4.1.9.1.1 --oidtype s --oidvalue alert",
            .usage = "nz 162|-|snmp-trap2 -i ip -r oid -z uint32 -n oid -t type -V value [-p port] [advanced]",
        },
        163 => .{
            .help = "Send a request and wait for an SNMP Inform response.",
            .example = "nz 163 --version 2 --dst-ip 192.0.2.1 --enterprise .1.3.6.1.4.1.9 --timestamp 200 --oidname .1.3.6.1.4.1.9.1.1 --oidtype s --oidvalue info",
            .usage = "nz 163|-|snmp-inform -i ip -r oid -z uint32 -n oid -t oidtype -V value [-p port] [advanced]",
        },
        164 => .{
            .help = "Set one SNMP object and display the returned value.",
            .example = "nz 164 --dst-ip 192.0.2.1 --name .1.3.6.1.2.1.1.4.0 --type s --value admin@lab",
            .usage = "nz 164|-|snmp-set -i ip -n oid -t oidtype -V value [-p port] [advanced]",
        },
        181 => .{
            .help = "Act as an SNTP server using the local clock.",
            .example = "nz 181 --src-port 123",
            .usage = "nz 181|-|sntp-server [-P port] [advanced]",
        },
        182 => .{
            .help = "Obtain the size of an HTTP or FTP file without downloading it.",
            .example = "nz 182 --uri http://192.0.2.1/big.bin",
            .usage = "nz 182|-|web-size -u uri [-p ip] [-P port] [-l login] [-L password] [-U useragent] [-f|+f] [-T ms]",
        },
        183 => .{
            .help = "Relay one TCP client to a configured backend server.",
            .example = "nz 183 --src-port 8080 --server-ip 192.0.2.2 --server-port 80",
            .usage = "nz 183|-|tcp-relay [-d device] [-E eth] [-I ip] -P port [-o mixed] [-O mixed] [-t iptype] -x ip -X port [-c ips]",
        },
        184 => .{
            .help = "Relay one fixed UDP client to a configured backend server.",
            .example = "nz 184 --src-port 5353 --server-ip 192.0.2.2 --server-port 53",
            .usage = "nz 184|-|udp-relay [-d device] [-E eth] [-I ip] -P port [-o mixed] [-O mixed] [-t iptype] -x ip -X port [-c ips]",
        },
        185 => .{
            .help = "Relay multiple concurrent TCP clients to randomly selected backend servers.",
            .example = "nz 185 --src-port 8080 --server-ip 192.0.2.2,192.0.2.3 --server-port 80",
            .usage = "nz 185|-|tcp-mulrelay [-d device] [-E eth] [-I ip] -P port [-o mixed] [-O mixed] [-t iptype] -x ips -X port [-c ips]",
        },
        188 => .{
            .help = "Receive SYSLOG messages, optionally displaying and logging them.",
            .example = "nz 188 --logfile /tmp/syslog.log --src-port 1514",
            .usage = "nz 188|-|syslog-server [-P port] [-s|+s] [-l file] [-c ips] [advanced]",
        },
        189 => .{
            .help = "Store SMTP sessions and messages in a local maildir.",
            .example = "nz 189 --maildir /tmp/mail --src-port 2525",
            .usage = "nz 189|-|smtp-server [-d device] [-E eth] [-I ip] [-P port] [-o mixed] [-O mixed] [-t iptype] -m maildir [-T uint32] [-c ips]",
        },
        196 => .{
            .help = "Query a WHOIS server and display its raw response.",
            .example = "nz 196 --dst-ip whois.internic.net --query example.org",
            .usage = "nz 196|-|whois -i ip -q query [-p port] [-T uint32] [advanced]",
        },
        197 => .{
            .help = "Guess a WHOIS server from the query and display its raw response.",
            .example = "nz 197 --query enterprise.fr",
            .usage = "nz 197|-|whois-guess -q query [-T uint32]",
        },
        198 => .{
            .help = "List SMB/CIFS shares through the IPC$ share.",
            .example = "nz 198 --dst-ip 192.0.2.1",
            .usage = "nz 198|-|smb-shares -i ip [-p port] [-u username] [-w password] [-v uint32] [-T uint32] [-V|+V] [-D|+D] [-N name] [advanced]",
        },
        199 => .{
            .help = "Create a directory on an SMB/CIFS share.",
            .example = "nz 199 --dst-ip 192.0.2.1 --share public --dirname newdir",
            .usage = "nz 199|-|smb-mkdir -i ip -s share -f dirname [-p port] [-u username] [-w password] [-v uint32] [-T uint32] [-V|+V] [-D|+D] [-N name] [advanced]",
        },
        200 => .{
            .help = "Delete an empty directory on an SMB/CIFS share.",
            .example = "nz 200 --dst-ip 192.0.2.1 --share public --dirname olddir",
            .usage = "nz 200|-|smb-rmdir -i ip -s share -f dirname [-p port] [-u username] [-w password] [-v uint32] [-T uint32] [-V|+V] [-D|+D] [-N name] [advanced]",
        },
        201 => .{
            .help = "Rename a directory on an SMB/CIFS share.",
            .example = "nz 201 --dst-ip 192.0.2.1 --share public --olddirname a --newdirname b",
            .usage = "nz 201|-|smb-mv-dir -i ip -s share -f old -F new [-p port] [-u username] [-w password] [-v uint32] [-T uint32] [-V|+V] [-D|+D] [-N name] [advanced]",
        },
        202 => .{
            .help = "List the contents of a directory on an SMB/CIFS share.",
            .example = "nz 202 --dst-ip 192.0.2.1 --share public --dirname /",
            .usage = "nz 202|-|smb-ls -i ip -s share -f dirname [-p port] [-u username] [-w password] [-v uint32] [-T uint32] [-V|+V] [-D|+D] [-N name] [advanced]",
        },
        203 => .{
            .help = "Delete a file on an SMB/CIFS share.",
            .example = "nz 203 --dst-ip 192.0.2.1 --share public --filename todo.txt",
            .usage = "nz 203|-|smb-rm -i ip -s share -f filename [-p port] [-u username] [-w password] [-v uint32] [-T uint32] [-V|+V] [-D|+D] [-N name] [advanced]",
        },
        204 => .{
            .help = "Rename a file on an SMB/CIFS share.",
            .example = "nz 204 --dst-ip 192.0.2.1 --share public --oldfilename a.txt --newfilename b.txt",
            .usage = "nz 204|-|smb-mv -i ip -s share -f old -F new [-p port] [-u username] [-w password] [-v uint32] [-T uint32] [-V|+V] [-D|+D] [-N name] [advanced]",
        },
        205 => .{
            .help = "Get a file from an SMB/CIFS share.",
            .example = "nz 205 --dst-ip 192.0.2.1 --share public --remotefilename a.txt --localfilename a.txt",
            .usage = "nz 205|-|smb-get -i ip -s share -F remote -f local [-p port] [-u username] [-w password] [-v uint32] [-T uint32] [-V|+V] [-D|+D] [-N name] [advanced]",
        },
        206 => .{
            .help = "Put a file on an SMB/CIFS share.",
            .example = "nz 206 --dst-ip 192.0.2.1 --share public --localfilename data.bin --remotefilename upload/data.bin",
            .usage = "nz 206|-|smb-put -i ip -s share -f local -F remote [-p port] [-u username] [-w password] [-v uint32] [-T uint32] [-V|+V] [-D|+D] [-N name] [advanced]",
        },
        207 => .{
            .help = "Recursively get a directory from an SMB/CIFS share.",
            .example = "nz 207 --dst-ip 192.0.2.1 --share public --remotedirname /pub --localdirname ./pub",
            .usage = "nz 207|-|smb-get-dir -i ip -s share -F remote -f local [-p port] [-u username] [-w password] [-v uint32] [-T uint32] [-V|+V] [-D|+D] [-N name] [advanced]",
        },
        208 => .{
            .help = "Recursively put a directory on an SMB/CIFS share.",
            .example = "nz 208 --dst-ip 192.0.2.1 --share public --localdirname ./out --remotedirname /backup",
            .usage = "nz 208|-|smb-put-dir -i ip -s share -f local -F remote [-p port] [-u username] [-w password] [-v uint32] [-T uint32] [-V|+V] [-D|+D] [-N name] [advanced]",
        },
        209 => .{
            .help = "Recursively delete a directory on an SMB/CIFS share.",
            .example = "nz 209 --dst-ip 192.0.2.1 --share public --dirname /tmp/tree",
            .usage = "nz 209|-|smb-rm-dir -i ip -s share -f dirname [-p port] [-u username] [-w password] [-v uint32] [-T uint32] [-V|+V] [-D|+D] [-N name] [advanced]",
        },
        217 => .{
            .help = "Serve SMB/CIFS v1 shares from a local root directory.",
            .example = "nz 217 --rootdir /tmp/smbroot --share lab",
            .usage = "nz 217|-|smb-server [-P 139] [-s share] [-r rootdir] [-u user] [-w pass] [-T uint32] [-c ips] [-U|+U] [-V|+V] [-D|+D]",
        },
        218 => .{
            .help = "Information-only entry for the legacy netwox internal validation suite. nz does not port or run the C test runner; this command prints the validation commands and 24-group coverage map without executing tests.",
            .example = "nz 218",
            .usage = "nz 218|-|internal-validation [--help]",
        },
        213 => .{
            .help = "Display a list of IP addresses.",
            .example = "nz 213 -i 1.2.3.4-1.2.3.5",
            .usage = "nz 213|-|ip-list -i ips [-s data]",
        },
        73 => .{
            .help = "Simulate authorized lab hosts by answering ARP/ND and ICMP Echo requests.",
            .example = "nz 73 --ips 192.0.2.10 --eths 02:00:00:00:00:10",
            .usage = "nz 73|-|simulate-presence [-d device] -i ips -e eths [-a|+a] [-p|+p]",
        },
        74 => .{
            .help = "Flood an authorized lab target with random IPv4/IPv6 fragments.",
            .example = "nz 74 --dst-ip 192.0.2.10 --protocol 17",
            .usage = "nz 74|-|flood-ipfrag -i ip [-p uint32]",
        },
        75 => .{
            .help = "Flood a lab switch with synthetic Ethernet frames.",
            .example = "nz 75 --device eth0",
            .usage = "nz 75|-|flood-eth [-d device]",
        },
        76 => .{
            .help = "Flood an authorized lab target with spoofed TCP SYN packets.",
            .example = "nz 76 --dst-ip 192.0.2.10 --dst-port 80",
            .usage = "nz 76|-|synflood -i ip -p port [-s spoofip]",
        },
        77 => .{
            .help = "Probe TCP SYN-ACK sequence numbers for predictability.",
            .example = "nz 77 --dst-ip 192.0.2.10 --dst-port 80",
            .usage = "nz 77|-|seqnum-check -i ip -p port [-s spoofip] [-w uint32]",
        },
        78 => .{
            .help = "Sniff lab TCP packets and send RST+ACK responses.",
            .example = "nz 78 --device eth0 --ips 192.0.2.10",
            .usage = "nz 78|-|tcp-reset [-d device] [-f filter] [-s spoofip] [advanced]",
        },
        79 => .{
            .help = "Answer matching TCP SYN packets with SYN+ACK on an authorized lab segment.",
            .example = "nz 79 --ips 192.0.2.10 --ports 1-79,81-65535",
            .usage = "nz 79|-|tcp-ack-syn -i ips -p ports [-d device] [-f filter] [-s spoofip]",
        },
        80 => .{
            .help = "Periodically send ARP replies on an authorized lab segment.",
            .example = "nz 80 --eth 02:00:00:00:00:10 --ip 192.0.2.10",
            .usage = "nz 80|-|arp-reply-loop -e eth -i ip [-d device] [-E eth-dst] [-I ip-dst] [-s uint32]",
        },
        81 => .{
            .help = "Send an ICMPv4 timestamp request and display the reply timestamps.",
            .example = "nz 81 --dst-ip 192.0.2.10",
            .usage = "nz 81|-|icmp4-timestamp -i ip [-s spoofip]",
        },
        82 => .{
            .help = "Sniff IP packets and send ICMPv4/v6 destination-unreachable errors.",
            .example = "nz 82 --device eth0 --src-ip 192.0.2.1",
            .usage = "nz 82|-|icmp4-dst-unreach [-d device] [-f filter] [advanced] [-c uint32] [-i ip]",
        },
        83 => .{
            .help = "Sniff IP packets and send ICMPv4/v6 time-exceeded errors.",
            .example = "nz 83 --device eth0 --src-ip 192.0.2.1",
            .usage = "nz 83|-|icmp4-time-exceed [-d device] [-f filter] [advanced] [-c uint32] [-i ip]",
        },
        84 => .{
            .help = "Sniff IP packets and send ICMPv4/v6 parameter-problem errors.",
            .example = "nz 84 --device eth0 --src-ip 192.0.2.1 --pointer 20",
            .usage = "nz 84|-|icmp4-param-prob [-d device] [-f filter] [advanced] [-c uint32] [-p uint32] [-i ip]",
        },
        85 => .{
            .help = "Sniff IPv4 packets and send ICMPv4 source-quench errors.",
            .example = "nz 85 --device eth0 --src-ip 192.0.2.1",
            .usage = "nz 85|-|icmp4-src-quench [-d device] [-f filter] [advanced] [-i ip]",
        },
        86 => .{
            .help = "Sniff IP packets and send ICMPv4/v6 redirect errors.",
            .example = "nz 86 --device eth0 --src-ip 192.0.2.1 --gw 192.0.2.254",
            .usage = "nz 86|-|icmp4-redirect [-d device] [-f filter] [advanced] -g ip",
        },
        98 => .{
            .help = "Flood an authorized lab syslog server with random UDP messages.",
            .example = "nz 98 --dst-ip 192.0.2.10 --message lab",
            .usage = "nz 98|-|syslog-flood -i ip [-p 514] [-y uint32] [-m message] [advanced]",
        },
        101 => .{
            .help = "Try login/password pairs against an authorized lab TELNET service.",
            .example = "nz 101 --dst-ip 192.0.2.10 --login root --password-file words.txt",
            .usage = "nz 101|-|telnet-brute -i ip -w password-file [-L login | -l login-file] [advanced]",
        },
        130 => .{
            .help = "Try login/password pairs against an authorized lab FTP service.",
            .example = "nz 130 --dst-ip 192.0.2.10 --login anonymous --password-file words.txt",
            .usage = "nz 130|-|ftp-brute -i ip -w password-file [-L login | -l login-file] [advanced]",
        },
        131 => .{
            .help = "Try Basic-auth login/password pairs against an authorized lab HTTP site.",
            .example = "nz 131 --uri http://192.0.2.10/private/ --login admin --password-file words.txt",
            .usage = "nz 131|-|http-brute -u uri -w password-file [-L login | -l login-file] [advanced]",
        },
        132 => .{
            .help = "Try Basic-auth login/password pairs against an authorized lab HTTP proxy.",
            .example = "nz 132 --uri http://192.0.2.20/ --proxy-ip 192.0.2.10 --login admin --password-file words.txt",
            .usage = "nz 132|-|http-proxy-brute -u uri -p ip -w password-file [-L login | -l login-file] [advanced]",
        },
        else => null,
    };
}

// checkparams.sh 等价（C）：每个已挂载工具的短键与长名各自唯一。
test "tool_schemas_have_unique_keys" {
    var tool_id: u32 = 0;
    while (tool_id <= 223) : (tool_id += 1) {
        const schema = schemaForTool(tool_id) orelse continue;
        var short_seen: [256]bool = @splat(false);
        var long_names: [64][]const u8 = undefined;
        var long_count: usize = 0;
        for (schema.specs) |spec| {
            if (spec.class == .more) continue;
            try std.testing.expect(!short_seen[spec.key]);
            short_seen[spec.key] = true;
            for (long_names[0..long_count]) |seen| {
                try std.testing.expect(!std.mem.eql(u8, seen, spec.long_name));
            }
            long_names[long_count] = spec.long_name;
            long_count += 1;
        }
    }
}
