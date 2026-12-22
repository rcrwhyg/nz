//! Web spider 配置能力（工具 137，以及后续 138/211/212）。
//!
//! 对照 netwox `modules/webspider/webspidercf.c` 与 `modules/conffile.c`：
//! 样例配置逐字包含帮助头、基础变量、ACL 示例块与 MIME 映射表。

const std = @import("std");
const err = @import("../err.zig");
const url_mod = @import("../dat/url.zig");
const pipeline = @import("spider_pipeline.zig");

/// 抓取流水线配置。
pub const PipelineConfig = pipeline.Config;
/// 单次抓取结果。
pub const Fetched = pipeline.Fetched;
/// 运行抓取流水线。
pub const runPipeline = pipeline.run;

/// spider 配置。
pub const SpiderConfig = struct {
    /// 本地镜像根目录；默认 `./spider`。
    localrootdir: []u8,
    /// 配置中的起始下载 URL 列表。
    urls_to_download: std.ArrayList([]u8) = .empty,
    /// 可选 HTTP 代理主机。
    proxy_host: ?[]u8 = null,
    /// HTTP 代理端口。
    proxy_port: u16 = 3128,
    /// 可选 HTTP 代理用户名。
    proxy_user: ?[]u8 = null,
    /// 可选 HTTP 代理密码。
    proxy_password: ?[]u8 = null,
    /// 可选 HTTP User-Agent。
    user_agent: ?[]u8 = null,
    /// 最大递归深度；0 表示不限。
    max_recursion: u32 = 0,
    /// 是否下载图片链接。
    get_image: bool = true,
    /// 是否下载多媒体链接。
    get_multimedia: bool = true,
    /// 是否下载代码链接。
    get_code: bool = true,
    /// 链接转换模式（0=none, 1=web）。
    link_conversion: u32 = 1,
    /// 日志级别（0=none, 1=normal）。
    log_level: u32 = 0,
    /// 是否使用 passive FTP。
    ftp_passive: bool = false,
    /// HTTP 超时毫秒数。
    timeout_ms: u32 = 60_000,

    /// 构造缺省配置。
    pub fn initDefault(allocator: std.mem.Allocator) error{OutOfMemory}!SpiderConfig {
        return .{ .localrootdir = try allocator.dupe(u8, "./spider") };
    }

    /// 解析 conffile 文本；`localrootdir` 会按 netwib path_canon 规则折叠。
    pub fn parse(
        allocator: std.mem.Allocator,
        input: []const u8,
    ) err.Error!SpiderConfig {
        var config = try initDefault(allocator);
        errdefer config.deinit(allocator);

        var arena_state = std.heap.ArenaAllocator.init(allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var in_acl = false;
        var in_mimetypes = false;
        var lines = LineIterator{ .input = input };
        while (lines.next()) |line| {
            if (isConfigCommentOrEmpty(line)) continue;
            const equals = std.mem.indexOfScalar(u8, line, '=') orelse
                return err.Error.InvalidParameter;
            const variable = try decodeConfigToken(arena, line[0..equals], true);
            const value = try decodeConfigToken(arena, line[equals + 1 ..], false);

            if (std.mem.eql(u8, variable, "acl")) {
                in_acl = !in_acl;
                continue;
            }
            if (std.mem.eql(u8, variable, "mimetypes")) {
                in_mimetypes = !in_mimetypes;
                continue;
            }
            if (in_acl or in_mimetypes) continue;

            if (std.mem.eql(u8, variable, "localrootdir")) {
                const canonical = try canonicalizeRootDir(arena, value);
                const owned = try allocator.dupe(u8, canonical);
                allocator.free(config.localrootdir);
                config.localrootdir = owned;
            } else if (std.mem.eql(u8, variable, "urltodownload")) {
                const canonical = try url_mod.canonicalize(arena, value);
                const owned = try allocator.dupe(u8, canonical);
                config.urls_to_download.append(allocator, owned) catch |append_error|
                    {
                        allocator.free(owned);
                        return append_error;
                    };
            } else if (std.mem.eql(u8, variable, "proxyhost")) {
                try setOptionalString(allocator, &config.proxy_host, value);
            } else if (std.mem.eql(u8, variable, "proxyuser")) {
                try setOptionalString(allocator, &config.proxy_user, value);
            } else if (std.mem.eql(u8, variable, "proxypass")) {
                try setOptionalString(allocator, &config.proxy_password, value);
            } else if (std.mem.eql(u8, variable, "useragent")) {
                try setOptionalString(allocator, &config.user_agent, value);
            } else if (isIntegerConfigVariable(variable)) {
                const parsed = try parseConfigU32(value);
                if (std.mem.eql(u8, variable, "proxyport")) {
                    if (parsed > std.math.maxInt(u16)) {
                        return err.Error.InvalidParameter;
                    }
                    config.proxy_port = @intCast(parsed);
                } else if (std.mem.eql(u8, variable, "maxrecursion")) {
                    config.max_recursion = parsed;
                } else if (std.mem.eql(u8, variable, "getimage")) {
                    config.get_image = parsed != 0;
                } else if (std.mem.eql(u8, variable, "getmultimedia")) {
                    config.get_multimedia = parsed != 0;
                } else if (std.mem.eql(u8, variable, "getcode")) {
                    config.get_code = parsed != 0;
                } else if (std.mem.eql(u8, variable, "linkconversion")) {
                    config.link_conversion = parsed;
                } else if (std.mem.eql(u8, variable, "loglevel")) {
                    config.log_level = parsed;
                } else if (std.mem.eql(u8, variable, "ftppassive")) {
                    config.ftp_passive = parsed != 0;
                } else if (std.mem.eql(u8, variable, "timeoutms")) {
                    config.timeout_ms = parsed;
                }
            } else if (isStringConfigVariable(variable)) {
                continue;
            } else {
                return err.Error.InvalidParameter;
            }
        }
        return config;
    }

    /// 释放配置拥有的内存。
    pub fn deinit(self: *SpiderConfig, allocator: std.mem.Allocator) void {
        allocator.free(self.localrootdir);
        for (self.urls_to_download.items) |url| allocator.free(url);
        self.urls_to_download.deinit(allocator);
        if (self.proxy_host) |value| allocator.free(value);
        if (self.proxy_user) |value| allocator.free(value);
        if (self.proxy_password) |value| allocator.free(value);
        if (self.user_agent) |value| allocator.free(value);
        self.* = undefined;
    }

    /// 返回本地根目录下的 `urllist.txt` 路径；调用方负责释放。
    pub fn urllistPath(
        self: *const SpiderConfig,
        allocator: std.mem.Allocator,
    ) error{OutOfMemory}![]u8 {
        return std.fs.path.join(allocator, &.{ self.localrootdir, "urllist.txt" });
    }

    /// 生成工具 138 使用的样例配置文本；调用方负责释放返回值。
    pub fn writeSample(allocator: std.mem.Allocator) error{OutOfMemory}![]u8 {
        return allocator.dupe(u8, sample_text);
    }
};

fn setOptionalString(
    allocator: std.mem.Allocator,
    target: *?[]u8,
    value: []const u8,
) err.Error!void {
    const replacement = if (value.len == 0)
        null
    else
        try allocator.dupe(u8, value);
    if (target.*) |old| allocator.free(old);
    target.* = replacement;
}

/// 在 `urllist.txt` 文本中按本地相对文件名查找原始 URL。
///
/// 返回的切片借用 `urllist`。每行必须包含一个 TAB 分隔符；无匹配返回
/// `null`，格式错误返回 `InvalidParameter`。
pub fn localToUrl(
    urllist: []const u8,
    local_filename: []const u8,
) err.Error!?[]const u8 {
    return lookupUrlList(urllist, local_filename, false);
}

/// 在 `urllist.txt` 文本中按原始 URL 查找本地相对文件名。
pub fn urlToLocal(
    urllist: []const u8,
    url: []const u8,
) err.Error!?[]const u8 {
    return lookupUrlList(urllist, url, true);
}

fn lookupUrlList(
    urllist: []const u8,
    searched: []const u8,
    search_first: bool,
) err.Error!?[]const u8 {
    var lines = LineIterator{ .input = urllist };
    while (lines.next()) |line| {
        const tab = std.mem.indexOfScalar(u8, line, '\t') orelse
            return err.Error.InvalidParameter;
        const field1 = line[0..tab];
        const field2 = line[tab + 1 ..];
        if (std.mem.eql(u8, searched, if (search_first) field1 else field2)) {
            return if (search_first) field2 else field1;
        }
    }
    return null;
}

const LineIterator = struct {
    input: []const u8,
    cursor: usize = 0,

    fn next(self: *LineIterator) ?[]const u8 {
        if (self.cursor >= self.input.len) return null;
        const start = self.cursor;
        var index = start;
        while (index < self.input.len and
            self.input[index] != '\n' and
            self.input[index] != '\r') : (index += 1)
        {}
        const line = self.input[start..index];
        if (index < self.input.len) {
            if (self.input[index] == '\r' and
                index + 1 < self.input.len and
                self.input[index + 1] == '\n')
            {
                self.cursor = index + 2;
            } else {
                self.cursor = index + 1;
            }
        } else {
            self.cursor = self.input.len;
        }
        return line;
    }
};

fn isConfigCommentOrEmpty(line: []const u8) bool {
    var index: usize = 0;
    while (index < line.len and (line[index] == ' ' or line[index] == '\t')) : (index += 1) {}
    return index == line.len or line[index] == '#';
}

fn decodeConfigToken(
    allocator: std.mem.Allocator,
    raw: []const u8,
    require_end: bool,
) err.Error![]const u8 {
    var index: usize = 0;
    while (index < raw.len and (raw[index] == ' ' or raw[index] == '\t')) : (index += 1) {}
    if (index == raw.len) return err.Error.InvalidParameter;

    if (raw[index] == '"') {
        index += 1;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var closed = false;
        while (index < raw.len) {
            const byte = raw[index];
            index += 1;
            if (byte == '"') {
                closed = true;
                break;
            }
            if (byte != '\\') {
                try out.append(allocator, byte);
                continue;
            }
            if (index >= raw.len) return err.Error.InvalidParameter;
            const escaped = raw[index];
            index += 1;
            switch (escaped) {
                'a' => try out.append(allocator, 0x07),
                'b' => try out.append(allocator, 0x08),
                't' => try out.append(allocator, '\t'),
                'n' => try out.append(allocator, '\n'),
                'r' => try out.append(allocator, '\r'),
                'x' => {
                    if (raw.len - index < 2) return err.Error.InvalidParameter;
                    const high = hexNibble(raw[index]) orelse
                        return err.Error.InvalidParameter;
                    const low = hexNibble(raw[index + 1]) orelse
                        return err.Error.InvalidParameter;
                    try out.append(allocator, (high << 4) | low);
                    index += 2;
                },
                else => try out.append(allocator, escaped),
            }
        }
        if (!closed) return err.Error.InvalidParameter;
        while (index < raw.len and (raw[index] == ' ' or raw[index] == '\t')) : (index += 1) {}
        if (require_end and index != raw.len) return err.Error.InvalidParameter;
        return out.toOwnedSlice(allocator);
    }

    const start = index;
    while (index < raw.len and raw[index] != ' ' and raw[index] != '\t') : (index += 1) {}
    const token = raw[start..index];
    while (index < raw.len and (raw[index] == ' ' or raw[index] == '\t')) : (index += 1) {}
    if (require_end and index != raw.len) return err.Error.InvalidParameter;
    return allocator.dupe(u8, token);
}

fn hexNibble(byte: u8) ?u8 {
    return switch (byte) {
        '0'...'9' => byte - '0',
        'a'...'f' => byte - 'a' + 10,
        'A'...'F' => byte - 'A' + 10,
        else => null,
    };
}

fn parseConfigU32(value: []const u8) err.Error!u32 {
    var index: usize = 0;
    if (index < value.len and value[index] == '+') index += 1;
    if (index == value.len) return err.Error.InvalidParameter;
    var parsed: u64 = 0;
    while (index < value.len) : (index += 1) {
        const byte = value[index];
        if (byte < '0' or byte > '9') return err.Error.InvalidParameter;
        parsed = parsed * 10 + (byte - '0');
        if (parsed > std.math.maxInt(u32)) return err.Error.InvalidParameter;
    }
    return @intCast(parsed);
}

fn isIntegerConfigVariable(variable: []const u8) bool {
    const names = [_][]const u8{
        "proxyport",
        "maxrecursion",
        "maxthreads",
        "millisleep",
        "getimage",
        "getmultimedia",
        "getcode",
        "linkconversion",
        "loglevel",
        "ftppassive",
        "timeoutms",
        "mimetypeswarn",
    };
    for (names) |name| {
        if (std.mem.eql(u8, variable, name)) return true;
    }
    return false;
}

fn isStringConfigVariable(variable: []const u8) bool {
    const names = [_][]const u8{
        "urltodownload",
        "proxyhost",
        "proxyuser",
        "proxypass",
        "useragent",
        "deletedextensions",
    };
    for (names) |name| {
        if (std.mem.eql(u8, variable, name)) return true;
    }
    return false;
}

fn canonicalizeRootDir(
    allocator: std.mem.Allocator,
    input: []const u8,
) err.Error![]const u8 {
    if (input.len == 0) return err.Error.InvalidParameter;
    const absolute = isPathSeparator(input[0]);
    var segments: std.ArrayList([]const u8) = .empty;
    defer segments.deinit(allocator);

    var cursor: usize = 0;
    while (cursor < input.len) {
        while (cursor < input.len and isPathSeparator(input[cursor])) : (cursor += 1) {}
        if (cursor == input.len) break;
        const start = cursor;
        while (cursor < input.len and !isPathSeparator(input[cursor])) : (cursor += 1) {}
        const segment = input[start..cursor];
        if (std.mem.eql(u8, segment, ".")) continue;
        if (std.mem.eql(u8, segment, "..")) {
            if (segments.items.len > 0 and
                !std.mem.eql(u8, segments.items[segments.items.len - 1], ".."))
            {
                _ = segments.pop();
            } else if (absolute) {
                return err.Error.InvalidParameter;
            } else {
                try segments.append(allocator, segment);
            }
            continue;
        }
        try segments.append(allocator, segment);
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    if (absolute) try out.append(allocator, '/');
    for (segments.items, 0..) |segment, index| {
        if (index > 0) try out.append(allocator, '/');
        try out.appendSlice(allocator, segment);
    }
    if (!absolute and segments.items.len == 0) try out.append(allocator, '.');
    return out.toOwnedSlice(allocator);
}

fn isPathSeparator(byte: u8) bool {
    return byte == '/' or byte == '\\';
}

const sample_text =
    \\#The format of this file is :
    \\# # comment
    \\# variablename=value
    \\# variablename="value"
    \\# variablename=" \\ \""
    \\
    \\# Variable localrootdir contains directory name where files have to be saved
    \\localrootdir = "mydir"
    \\
    \\# Variable urltodownload contains url to download
    \\urltodownload = "http://www.example.com/dir/page.html"
    \\
    \\# Variables proxyuser, proxypass, proxyhost, proxyport contains proxy
    \\# information (comment it if you do not have a proxy)
    \\#proxyhost = "proxy.example.com"
    \\#proxyport = 8080
    \\#proxyuser = "joe"
    \\#proxypass = "mypwd"
    \\
    \\# Variable maxrecursion contains maximum recursion level
    \\# (0 means no limit)
    \\maxrecursion = 0
    \\
    \\# Variable maxthreads contains maximum number of threads to use
    \\# (recommended : forlocalsite=1, forremotesite=5)
    \\maxthreads = 5
    \\
    \\# Variable millisleep contains time to wait between each download
    \\# (recommended : 1000)
    \\millisleep = 0
    \\
    \\# This block defines ACL for urls, expressed as regular expressions. Syntax
    \\# can be very complex (read rulesfile.h). Starting chain is 1. Comment this
    \\# part to allow everything. ACL definition is enclosed between acl=begin
    \\# and acl=end
    \\acl = "begin"
    \\# First example (only accept /dir subdirectory):
    \\#  defaulttarget = "reject"
    \\#  chainnumber = 1
    \\#  chaindefaulttarget = "reject"
    \\#  ruletarget = "accept"
    \\#  rule = "^http://www\\.example\\.com/dir/"
    \\# Second example (only accept /dir and /mydir subdirectories):
    \\#  defaulttarget = "reject"
    \\#  chainnumber = 1
    \\#  chaindefaulttarget = "reject"
    \\#  ruletarget = "accept"
    \\#  rule = "^http://www\\.example\\.com/dir/"
    \\#  ruletarget = "accept"
    \\#  rule = "^http://www\\.example\\.com/mydir/"
    \\# Third example (subdirectory /dir except privatedir and mp3):
    \\#  defaulttarget = "reject"
    \\#  chainnumber = 1
    \\#  chaindefaulttarget = "return"
    \\#  ruletarget = "jump 2"
    \\#  rule = "^http://www\\.example\\.com/dir/"
    \\#  ruletarget = "jump 2"
    \\#  rule = "^http://1.2.3.4/dir/"
    \\#  chainnumber = 2
    \\#  chaindefaulttarget = "accept"
    \\#  ruletarget = "reject"
    \\#  rule = "/privatedir/"
    \\#  ruletarget = "reject"
    \\#  rule = "\\.mp3$"
    \\acl = "end"
    \\
    \\# Variable getimage indicates if we want to download
    \\# images (0=no, 1=yes)
    \\getimage = 1
    \\
    \\# Variable getmultimedia indicates if we want to download
    \\# multimedia documents (0=no, 1=yes)
    \\getmultimedia = 1
    \\
    \\# Variable getcode indicates if we want to download
    \\# script code (0=no, 1=yes)
    \\getcode = 1
    \\
    \\# Variable linkconversion indicates how to convert links in files after
    \\# downloading (0: no conversion, 1: point links not downloaded to the
    \\# web location)
    \\linkconversion = 1
    \\
    \\# Variable useragent contains the name of User-Agent
    \\useragent = "Mozilla/4.79"
    \\
    \\# Variable loglevel indicates how to log events on
    \\# stdout (0:none ; 1:normal ; 2:'...' ; 3:threadnumber%10 ; 4:scale ;
    \\# 5:fraction)
    \\loglevel = 1
    \\
    \\# Variable ftppassive indicates if use passive FTP (instead of active FTP)
    \\ftppassive = 1
    \\
    \\# Variable timeoutms indicates timeout in milli-seconds
    \\timeoutms = 30000
    \\
    \\# This block, between begin and end, defines MIME types and their
    \\# allowed extensions.
    \\mimetypes = "begin"
    \\  application/mac-binhex40 = "hqx"
    \\  application/macbinary = "bin"
    \\  application/msexcel = "xls"
    \\  application/msword = "doc"
    \\  application/octet-stream = "dat,bin,cab,core,class,com,dll,dms,exe,jar,lha,lzh,o,rar,so,z,gz"
    \\  application/ogg = "ogg"
    \\  application/pdf = "pdf"
    \\  application/postscript = "ai,eps,ps"
    \\  application/rdf+xml = "rdf"
    \\  application/rtf = "rtf"
    \\  application/stuffit = "sit"
    \\  application/vnd.mozilla.xul+xml = "xul"
    \\  application/vnd.ms-excel = "xls"
    \\  application/vnd.ms-powerpoint = "ppt"
    \\  application/x-arj-compressed = "arj"
    \\  application/x-compress = "z"
    \\  application/x-csh = "csh"
    \\  application/x-deflate = "zlib"
    \\  application/x-dvi = "dvi"
    \\  application/x-hdf = "hdf"
    \\  application/x-gzip = "gz,tgz,tar.gz"
    \\  application/x-javascript = "js"
    \\  application/x-latex = "latex"
    \\  application/x-lha-compressed = "lha,lzh"
    \\  application/x-mif = "mif"
    \\  application/x-rpm = "rpm"
    \\  application/x-rtf = "rtf"
    \\  application/x-sh = "sh"
    \\  application/x-shar = "shar"
    \\  application/x-shockwave-flash = "swf"
    \\  application/x-tar = "tar,tgz"
    \\  application/x-tcl = "tcl"
    \\  application/x-tex = "tex"
    \\  application/x-texinfo = "texinfo,texi"
    \\  application/x-troff = "t,tr,roff"
    \\  application/x-troff-man = "man"
    \\  application/x-troff-me = "me"
    \\  application/x-troff-ms = "ms"
    \\  application/x-ustar = "ustar"
    \\  application/x-zip-compressed = "zip"
    \\  application/xhtml+xml = "xhtml,xht"
    \\  application/xml = "xml,xsl"
    \\  application/xml-dtd = "dtd"
    \\  application/xslt+xml = "xslt"
    \\  application/zip = "zip"
    \\  audio/basic = "au,snd,mp2,mp3"
    \\  audio/midi = "mid,midi,kar"
    \\  audio/mpeg = "mpga,mp2,mp3"
    \\  audio/x-aiff = "aif,aiff,aifc"
    \\  audio/x-mpegurl = "m3u"
    \\  audio/x-pn-realaudio = "ram,rm"
    \\  audio/x-pn-realaudio-plugin = "rpm"
    \\  audio/x-realaudio = "ra"
    \\  audio/x-wav = "wav"
    \\  image/bmp = "bmp"
    \\  image/cmu-raster = "ras"
    \\  image/gif = "gif"
    \\  image/jpeg = "jpeg,jpg,jpe"
    \\  image/png = "png"
    \\  image/svg+xml = "svg"
    \\  image/tiff = "tiff,tif"
    \\  image/x-icon = "ico"
    \\  image/x-portable-anymap = "pnm"
    \\  image/x-portable-bitmap = "pbm"
    \\  image/x-portable-graymap = "pgm"
    \\  image/x-portable-pixmap = "ppm"
    \\  image/x-rgb = "rgb"
    \\  image/x-xbitmap = "xbm"
    \\  image/x-xpixmap = "xpm"
    \\  image/x-xwindowdump = "xwd"
    \\  model/vrml = "wrl,vrml"
    \\  text/css = "css"
    \\  text/html = "html,htm"
    \\  text/plain = "txt,asc,asm,bas,bat,c,cc,conf,cpp,diff,eml,expect,f90,h,hh,java,log,make,nasl,patch,pas,pl,pm,py,ruby,s,sql,vb,vbs"
    \\  text/rtf = "rtf"
    \\  text/sgml = "sgml,sgm"
    \\  text/tab-separated-values = "tsv"
    \\  text/xml = "xml"
    \\  video/mpeg = "mpeg,mpg,mpe"
    \\  video/quicktime = "qt,mov"
    \\  video/x-msvideo = "avi"
    \\  video/x-sgi-movie = "movie"
    \\  www/mime = "mime"
    \\# The 'none' value is special: it defines a list of allowed extensions if
    \\# the HTTP server does not set a Content-Type header.
    \\  none = "dat,zip,tar.gz"
    \\mimetypes = "end"
    \\
    \\# Variable mimetypeswarn indicates if a warning is displayed when a
    \\# MIME type error occurs.
    \\mimetypeswarn = 1
    \\
    \\# Variable deletedextensions contains a list a extensions without a real
    \\# meaning. They are suggested when mimetypeswarn is on.
    \\deletedextensions = "asp,cgi,php,php3,phtml"
    \\
    \\
;

// spec `spider_cf_write_sample`
test "spider_cf_write_sample" {
    const allocator = std.testing.allocator;
    const sample = try SpiderConfig.writeSample(allocator);
    defer allocator.free(sample);

    try std.testing.expect(std.mem.startsWith(u8, sample, "#The format of this file is :\n"));
    try std.testing.expect(std.mem.indexOf(u8, sample, "localrootdir = \"mydir\"\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, sample, "#proxyport = 8080\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, sample, "acl = \"begin\"\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, sample, "acl = \"end\"\n") != null);
    try std.testing.expect(
        std.mem.indexOf(u8, sample, "#  rule = \"^http://www\\\\.example\\\\.com/dir/\"") != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, sample, "  text/html = \"html,htm\"\n") != null);
    try std.testing.expectEqual(@as(usize, 84), std.mem.count(u8, sample, "\n  "));
    try std.testing.expect(std.mem.endsWith(
        u8,
        sample,
        "deletedextensions = \"asp,cgi,php,php3,phtml\"\n\n",
    ));

    var config = try SpiderConfig.parse(allocator, sample);
    defer config.deinit(allocator);
    try std.testing.expectEqualStrings("mydir", config.localrootdir);
}

test "spider_config_parse_defaults_comments_and_quoted_values" {
    const allocator = std.testing.allocator;

    var default_config = try SpiderConfig.parse(
        allocator,
        "# comment only\n\n   # indented comment\n",
    );
    defer default_config.deinit(allocator);
    try std.testing.expectEqualStrings("./spider", default_config.localrootdir);

    var config = try SpiderConfig.parse(
        allocator,
        "  localrootdir = \".\\x2froot\\x2f\"  \r\n" ++
            "maxthreads = +5\r" ++
            "useragent = \"a\\tb\"\n" ++
            "mimetypes = \"begin\"\n" ++
            "  text/plain = \"txt\"\n" ++
            "mimetypes = \"end\"\n",
    );
    defer config.deinit(allocator);
    try std.testing.expectEqualStrings("root", config.localrootdir);

    try std.testing.expectError(
        err.Error.InvalidParameter,
        SpiderConfig.parse(allocator, "unknown = \"value\"\n"),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        SpiderConfig.parse(allocator, "maxthreads = \"not-a-number\"\n"),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        SpiderConfig.parse(allocator, "localrootdir = \"\"\n"),
    );
}

test "spider_config_parse_url_list_and_http_fields" {
    const allocator = std.testing.allocator;
    var config = try SpiderConfig.parse(
        allocator,
        "localrootdir = \"mirror\"\n" ++
            "urltodownload = \"http://example.test/one.html\"\n" ++
            "urltodownload = \"http://example.test/dir/two.html\"\n" ++
            "proxyhost = \"proxy.test\"\n" ++
            "proxyport = 8080\n" ++
            "proxyuser = \"alice\"\n" ++
            "proxypass = \"secret\"\n" ++
            "useragent = \"nz-spider\"\n" ++
            "maxrecursion = 3\n" ++
            "loglevel = 1\n" ++
            "ftppassive = 1\n" ++
            "timeoutms = 1234\n",
    );
    defer config.deinit(allocator);

    try std.testing.expectEqualStrings("mirror", config.localrootdir);
    try std.testing.expectEqual(@as(usize, 2), config.urls_to_download.items.len);
    try std.testing.expectEqualStrings(
        "http://example.test/one.html",
        config.urls_to_download.items[0],
    );
    try std.testing.expectEqualStrings(
        "http://example.test/dir/two.html",
        config.urls_to_download.items[1],
    );
    try std.testing.expectEqualStrings("proxy.test", config.proxy_host.?);
    try std.testing.expectEqual(@as(u16, 8080), config.proxy_port);
    try std.testing.expectEqualStrings("alice", config.proxy_user.?);
    try std.testing.expectEqualStrings("secret", config.proxy_password.?);
    try std.testing.expectEqualStrings("nz-spider", config.user_agent.?);
    try std.testing.expectEqual(@as(u32, 3), config.max_recursion);
    try std.testing.expectEqual(@as(u32, 1), config.log_level);
    try std.testing.expect(config.ftp_passive);
    try std.testing.expectEqual(@as(u32, 1234), config.timeout_ms);
}

// spec `spider_url_local_roundtrip`
test "spider_url_local_roundtrip" {
    const urllist =
        "http://s/f.php\tfiles/02/f.html\r\n" ++
        "http://s/x.html\tfiles/03/x.html\r" ++
        "http://s/last\tfiles/04/last.html";

    try std.testing.expectEqualStrings(
        "http://s/f.php",
        (try localToUrl(urllist, "files/02/f.html")).?,
    );
    try std.testing.expectEqualStrings(
        "files/04/last.html",
        (try urlToLocal(urllist, "http://s/last")).?,
    );
    try std.testing.expectEqual(
        @as(?[]const u8, null),
        try localToUrl(urllist, "files/missing"),
    );
    try std.testing.expectError(
        err.Error.InvalidParameter,
        localToUrl("malformed-line\n", "anything"),
    );
}
