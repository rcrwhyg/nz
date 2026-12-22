//! Web spider 抓取、重链、索引与 URL 表流水线。
//!
//! 对照 `modules/webspider/webspider*.c` 与 `modules/url/urllocal.c`：
//! 抓取 HTTP HTML、映射到 `rootdir/files` 镜像、把已下载链接重写为本地
//! 相对路径，最后生成 `index.html` / `urllist.txt` 并删除 `tmp`。

const std = @import("std");
const err = @import("../err.zig");
const html = @import("../dat/html.zig");
const url_mod = @import("../dat/url.zig");

/// 抓取流水线配置。
pub const Config = struct {
    /// 本地镜像根目录。
    localrootdir: []const u8 = "./spider",
    /// 最大递归深度；0 表示不限。
    max_recursion: u32 = 0,
    /// 是否限制在起始 URL 的同目录。
    stay_in_start_dir: bool = false,
    /// 逐请求输出跟踪。
    trace: ?*std.Io.Writer = null,
};

/// 单次 HTTP 抓取结果；字符串由 fetch 使用请求 allocator 分配。
pub const Fetched = struct {
    status_code: u16 = 200,
    content_type: []u8,
    body: []u8,

    /// 释放内容类型与正文。
    pub fn deinit(self: *Fetched, allocator: std.mem.Allocator) void {
        allocator.free(self.content_type);
        allocator.free(self.body);
        self.* = undefined;
    }
};

/// 抓取器需提供：`fetch(allocator, url) !Fetched`。
pub const FetchError = err.Error;

const QueueItem = struct {
    url: []u8,
    depth: u32,
};

const Downloaded = struct {
    url: []u8,
    local_relative: []u8,
    parse_html: bool,
    body: ?[]u8 = null,
};

const State = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    config: Config,
    queue: std.ArrayList(QueueItem) = .empty,
    starts: std.ArrayList([]u8) = .empty,
    downloaded: std.ArrayList(Downloaded) = .empty,
    visited: std.StringHashMapUnmanaged(void) = .empty,
    start_dir: ?[]u8 = null,

    fn deinit(self: *State) void {
        for (self.queue.items) |item|
            self.allocator.free(item.url);
        self.queue.deinit(self.allocator);
        for (self.starts.items) |item|
            self.allocator.free(item);
        self.starts.deinit(self.allocator);
        for (self.downloaded.items) |item| {
            self.allocator.free(item.url);
            self.allocator.free(item.local_relative);
            if (item.body) |body| self.allocator.free(body);
        }
        self.downloaded.deinit(self.allocator);
        self.visited.deinit(self.allocator);
        if (self.start_dir) |dir| self.allocator.free(dir);
    }

    fn enqueueStart(self: *State, raw_url: []const u8) err.Error!void {
        const canonical = try canonicalHttpUrl(self.allocator, raw_url);
        var canonical_owned = true;
        defer if (canonical_owned) self.allocator.free(canonical);
        if (self.starts.items.len == 0 and self.config.stay_in_start_dir) {
            self.start_dir = try startDirectory(self.allocator, canonical);
        }
        const start_copy = try self.allocator.dupe(u8, canonical);
        self.starts.append(self.allocator, start_copy) catch |append_error| {
            self.allocator.free(start_copy);
            return append_error;
        };
        canonical_owned = false;
        try self.enqueueOwned(canonical, 1);
    }

    fn enqueueOwned(
        self: *State,
        canonical: []u8,
        depth: u32,
    ) err.Error!void {
        if (self.config.max_recursion != 0 and
            depth > self.config.max_recursion)
        {
            self.allocator.free(canonical);
            return;
        }
        if (self.config.stay_in_start_dir) {
            if (self.start_dir) |dir| {
                if (!std.mem.startsWith(u8, canonical, dir)) {
                    self.allocator.free(canonical);
                    return;
                }
            }
        }
        if (self.visited.contains(canonical)) {
            self.allocator.free(canonical);
            return;
        }
        self.queue.append(self.allocator, .{
            .url = canonical,
            .depth = depth,
        }) catch |append_error| {
            self.allocator.free(canonical);
            return append_error;
        };
        self.visited.put(self.allocator, canonical, {}) catch |put_error|
            {
                _ = self.queue.pop();
                self.allocator.free(canonical);
                return put_error;
            };
    }

    fn traceLine(self: *State, comptime fmt: []const u8, args: anytype) void {
        const writer = self.config.trace orelse return;
        writer.print(fmt, args) catch {};
    }

    fn run(self: *State, fetcher: anytype) err.Error!void {
        try ensureDirectory(self.io, self.config.localrootdir);
        const tmp_dir = try std.fs.path.join(
            self.allocator,
            &.{ self.config.localrootdir, "tmp" },
        );
        defer self.allocator.free(tmp_dir);
        try ensureDirectory(self.io, tmp_dir);

        var cursor: usize = 0;
        while (cursor < self.queue.items.len) : (cursor += 1) {
            const item = self.queue.items[cursor];
            self.traceLine("GET {s}\n", .{item.url});
            var fetched = try fetcher.fetch(self.allocator, item.url);
            defer fetched.deinit(self.allocator);

            const file_number: u32 = @intCast(
                self.downloaded.items.len + 1,
            );
            const mapped = try encodeLocalPath(
                self.allocator,
                file_number,
                item.url,
                fetched.content_type,
            );
            var mapped_owned = true;
            defer if (mapped_owned) self.allocator.free(mapped.local_relative);
            const full_path = try std.fs.path.join(
                self.allocator,
                &.{ self.config.localrootdir, mapped.local_relative },
            );
            defer self.allocator.free(full_path);
            try writeFileEnsuringParent(
                self.io,
                full_path,
                fetched.body,
            );
            self.traceLine("STORE {s}\n", .{mapped.local_relative});

            const parse_html = fetched.status_code == 200 and mapped.is_html;
            const stored_body = if (parse_html)
                try self.allocator.dupe(u8, fetched.body)
            else
                null;
            const url_copy = self.allocator.dupe(u8, item.url) catch |copy_error| {
                if (stored_body) |body| self.allocator.free(body);
                return copy_error;
            };
            self.downloaded.append(self.allocator, .{
                .url = url_copy,
                .local_relative = mapped.local_relative,
                .parse_html = parse_html,
                .body = stored_body,
            }) catch |append_error| {
                self.allocator.free(url_copy);
                if (stored_body) |body| self.allocator.free(body);
                return append_error;
            };
            mapped_owned = false;

            if (parse_html) {
                try self.enqueuePageLinks(item.url, fetched.body, item.depth);
            }
        }

        var lookup: std.StringHashMapUnmanaged([]const u8) = .empty;
        defer lookup.deinit(self.allocator);
        for (self.downloaded.items) |item| {
            try lookup.put(self.allocator, item.url, item.local_relative);
        }
        try self.relinkHtml(&lookup);
        try self.writeIndex(&lookup);
        try self.writeUrlList();

        std.Io.Dir.cwd().deleteTree(self.io, tmp_dir) catch {};
    }

    fn enqueuePageLinks(
        self: *State,
        page_url: []const u8,
        body: []const u8,
        depth: u32,
    ) err.Error!void {
        const absolute = try html.makeAbsolute(
            self.allocator,
            body,
            page_url,
        );
        defer self.allocator.free(absolute);
        var urls = try html.extractUrls(self.allocator, absolute);
        defer urls.deinit(self.allocator);

        for (urls.items) |item| {
            const candidate = switch (item.kind.urlFormat()) {
                .one => item.value,
                .refresh => refreshTarget(item.value) orelse continue,
                else => continue,
            };
            const canonical = canonicalHttpUrl(
                self.allocator,
                candidate,
            ) catch |canonical_error| switch (canonical_error) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
            try self.enqueueOwned(canonical, depth + 1);
        }
    }

    fn relinkHtml(
        self: *State,
        lookup: *const std.StringHashMapUnmanaged([]const u8),
    ) err.Error!void {
        for (self.downloaded.items) |entry| {
            const body = entry.body orelse continue;
            const absolute = try html.makeAbsolute(
                self.allocator,
                body,
                entry.url,
            );
            defer self.allocator.free(absolute);
            var urls = try html.extractUrls(self.allocator, absolute);
            defer urls.deinit(self.allocator);

            var output: std.ArrayList(u8) = .empty;
            defer output.deinit(self.allocator);
            var cursor: usize = 0;
            for (urls.items) |item| {
                if (item.kind.urlFormat() != .one) continue;
                const base = stripFragment(item.value);
                const target_local = lookup.get(base) orelse continue;
                const current_dir = std.fs.path.dirname(
                    entry.local_relative,
                ) orelse ".";
                const relative = try relativePath(
                    self.allocator,
                    current_dir,
                    target_local,
                );
                defer self.allocator.free(relative);
                const fragment = item.value[base.len..];
                const replacement = if (fragment.len == 0)
                    try self.allocator.dupe(u8, relative)
                else
                    try self.allocator.print("{s}{s}", .{
                        relative,
                        fragment,
                    });
                defer self.allocator.free(replacement);
                try output.appendSlice(
                    self.allocator,
                    absolute[cursor..item.value_begin],
                );
                try output.append(self.allocator, '"');
                try encodeHtmlData(self.allocator, &output, replacement);
                try output.append(self.allocator, '"');
                cursor = item.value_end;
            }
            try output.appendSlice(self.allocator, absolute[cursor..]);
            const full_path = try std.fs.path.join(
                self.allocator,
                &.{ self.config.localrootdir, entry.local_relative },
            );
            defer self.allocator.free(full_path);
            try writeFileEnsuringParent(self.io, full_path, output.items);
            self.traceLine("RELINK {s}\n", .{entry.url});
        }
    }

    fn writeIndex(
        self: *State,
        lookup: *const std.StringHashMapUnmanaged([]const u8),
    ) err.Error!void {
        var output: std.ArrayList(u8) = .empty;
        defer output.deinit(self.allocator);
        try output.appendSlice(
            self.allocator,
            "<HTML><BODY> downloaded urls :<BR>\n",
        );
        for (self.starts.items) |start| {
            const local = lookup.get(start) orelse continue;
            try output.appendSlice(self.allocator, "&nbsp;<A HREF=\"");
            try encodeHtmlData(self.allocator, &output, local);
            try output.appendSlice(self.allocator, "\">");
            try encodeHtmlData(self.allocator, &output, start);
            try output.appendSlice(self.allocator, "</A><BR>\n");
        }
        try output.appendSlice(self.allocator, "</BODY></HTML>\n");
        const path = try std.fs.path.join(
            self.allocator,
            &.{ self.config.localrootdir, "index.html" },
        );
        defer self.allocator.free(path);
        try writeFileEnsuringParent(self.io, path, output.items);
    }

    fn writeUrlList(self: *State) err.Error!void {
        std.mem.sort(
            Downloaded,
            self.downloaded.items,
            {},
            struct {
                fn lessThan(_: void, left: Downloaded, right: Downloaded) bool {
                    return std.mem.lessThan(u8, left.url, right.url);
                }
            }.lessThan,
        );
        var output: std.ArrayList(u8) = .empty;
        defer output.deinit(self.allocator);
        for (self.downloaded.items) |item| {
            try output.appendSlice(self.allocator, item.url);
            try output.append(self.allocator, '\t');
            try output.appendSlice(self.allocator, item.local_relative);
            try output.append(self.allocator, '\n');
        }
        const path = try std.fs.path.join(
            self.allocator,
            &.{ self.config.localrootdir, "urllist.txt" },
        );
        defer self.allocator.free(path);
        try writeFileEnsuringParent(self.io, path, output.items);
    }
};

/// 运行一次完整抓取流水线。
pub fn run(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: Config,
    start_urls: []const []const u8,
    fetcher: anytype,
) err.Error!void {
    if (start_urls.len == 0) return error.InvalidParameter;
    var state = State{
        .allocator = allocator,
        .io = io,
        .config = config,
    };
    defer state.deinit();
    for (start_urls) |start| try state.enqueueStart(start);
    try state.run(fetcher);
}

const EncodedPath = struct {
    local_relative: []u8,
    is_html: bool,
};

fn encodeLocalPath(
    allocator: std.mem.Allocator,
    file_number: u32,
    url_text: []const u8,
    content_type: []const u8,
) err.Error!EncodedPath {
    var parsed = url_mod.parseUri(allocator, url_text) catch |parse_error|
        return switch (parse_error) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidParameter,
        };
    defer parsed.deinit(allocator);
    const decoded_path = url_mod.decodeRequestTargetPath(
        allocator,
        parsed.path_query,
    ) catch |decode_error| return switch (decode_error) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidParameter,
    };
    defer allocator.free(decoded_path);

    const basename_source = basename(decoded_path);
    var is_directory = decoded_path.len == 0 or
        decoded_path[decoded_path.len - 1] == '/';
    const raw_name = if (is_directory or basename_source.len == 0)
        try allocator.dupe(u8, "index")
    else
        try allocator.dupe(u8, basename_source);
    defer allocator.free(raw_name);
    for (raw_name) |*byte| byte.* = std.ascii.toLower(byte.*);

    var cleaned: std.ArrayList(u8) = .empty;
    defer cleaned.deinit(allocator);
    for (raw_name) |byte| {
        const valid = std.ascii.isAlphanumeric(byte) or
            byte == '_' or byte == '-' or byte == '.';
        const output = if (valid) byte else '_';
        if (output == '.' and cleaned.items.len != 0 and
            cleaned.items[cleaned.items.len - 1] == '.')
        {
            continue;
        }
        try cleaned.append(allocator, output);
    }
    if (cleaned.items.len != 0 and
        cleaned.items[cleaned.items.len - 1] == '.')
    {
        _ = cleaned.pop();
    }
    if (cleaned.items.len != 0 and cleaned.items[0] == '.') {
        cleaned.items[0] = '_';
    }
    if (cleaned.items.len == 0) {
        try cleaned.appendSlice(allocator, "index");
        is_directory = true;
    }

    var name: []const u8 = cleaned.items;
    var ext: []const u8 = "";
    if (!is_directory) {
        if (std.mem.lastIndexOfScalar(u8, cleaned.items, '.')) |index| {
            if (index > 0 and
                cleaned.items.len - index - 1 <= 12 and
                index + 1 < cleaned.items.len)
            {
                name = cleaned.items[0..index];
                ext = cleaned.items[index + 1 ..];
            }
        }
    }
    const is_html_extension = std.mem.eql(u8, ext, "html") or
        std.mem.eql(u8, ext, "htm");
    if (ext.len == 0 and content_typeContainsHtml(content_type)) {
        ext = "html";
    }
    if (name.len == 0) name = "index";
    const max_total = 30;
    if (ext.len != 0 and name.len + 1 + ext.len > max_total) {
        const max_name = if (max_total > ext.len + 1)
            max_total - ext.len - 1
        else
            1;
        name = name[0..@min(name.len, max_name)];
    }

    var relative: std.ArrayList(u8) = .empty;
    errdefer relative.deinit(allocator);
    try relative.appendSlice(allocator, "files");
    const group = file_number >> 6;
    if (group != 0) {
        var onedisplayed = false;
        var shift: i32 = 60;
        while (shift >= 6) : (shift -= 6) {
            const chunk: u8 = @intCast(
                (file_number >> @intCast(shift)) & 0x3F,
            );
            if (chunk != 0 or onedisplayed) {
                try relative.append(allocator, '/');
                try relative.append(
                    allocator,
                    "0123456789abcdef"[chunk >> 4],
                );
                try relative.append(
                    allocator,
                    "0123456789abcdef"[chunk & 0x0f],
                );
                onedisplayed = true;
            }
        }
    }
    try relative.append(allocator, '/');
    try relative.appendSlice(allocator, name);
    if (ext.len != 0) {
        try relative.append(allocator, '.');
        try relative.appendSlice(allocator, ext);
    }
    const local_relative = try relative.toOwnedSlice(allocator);
    return .{
        .local_relative = local_relative,
        .is_html = is_html_extension or
            content_typeContainsHtml(content_type),
    };
}

fn canonicalHttpUrl(
    allocator: std.mem.Allocator,
    raw: []const u8,
) err.Error![]u8 {
    const canonical = try url_mod.canonicalize(allocator, raw);
    defer allocator.free(canonical);
    const no_fragment = stripFragment(canonical);
    if (url_mod.decodeScheme(no_fragment).scheme != .http) {
        return error.NotImplemented;
    }
    return allocator.dupe(u8, no_fragment) catch error.OutOfMemory;
}

fn startDirectory(
    allocator: std.mem.Allocator,
    canonical_url: []const u8,
) err.Error![]u8 {
    const scheme_sep = std.mem.indexOf(u8, canonical_url, "://") orelse
        return error.InvalidParameter;
    const slash = std.mem.lastIndexOfScalar(
        u8,
        canonical_url,
        '/',
    ) orelse return error.InvalidParameter;
    if (slash < scheme_sep + 3) return error.InvalidParameter;
    return allocator.dupe(u8, canonical_url[0 .. slash + 1]) catch
        error.OutOfMemory;
}

fn stripFragment(text: []const u8) []const u8 {
    const hash = std.mem.indexOfScalar(u8, text, '#') orelse return text;
    return text[0..hash];
}

fn basename(path: []const u8) []const u8 {
    if (path.len == 0) return "";
    var end = path.len;
    while (end > 0 and path[end - 1] == '/') end -= 1;
    if (end == 0) return "";
    const slash = std.mem.lastIndexOfScalar(u8, path[0..end], '/') orelse
        return path[0..end];
    return path[slash + 1 .. end];
}

fn refreshTarget(value: []const u8) ?[]const u8 {
    const marker = std.ascii.findIgnoreCase(value, "url=") orelse return null;
    const start = marker + 4;
    if (start >= value.len) return null;
    return value[start..];
}

fn content_typeContainsHtml(content_type: []const u8) bool {
    if (content_type.len < 9) return false;
    var index: usize = 0;
    while (index + 9 <= content_type.len) : (index += 1) {
        if (std.ascii.eqlIgnoreCase(
            content_type[index .. index + 9],
            "text/html",
        )) return true;
    }
    return false;
}

fn ensureDirectory(io: std.Io, path: []const u8) err.Error!void {
    std.Io.Dir.cwd().createDirPath(io, path) catch return error.System;
}

fn writeFileEnsuringParent(
    io: std.Io,
    path: []const u8,
    data: []const u8,
) err.Error!void {
    if (std.fs.path.dirname(path)) |parent| {
        try ensureDirectory(io, parent);
    }
    std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = path,
        .data = data,
    }) catch return error.System;
}

fn encodeHtmlData(
    allocator: std.mem.Allocator,
    output: *std.ArrayList(u8),
    input: []const u8,
) err.Error!void {
    for (input) |byte| {
        if (byte == '"' or byte == '&' or byte == '<' or byte == '>' or
            byte < 0x20 or byte > 0x7E)
        {
            output.print(allocator, "&#{d};", .{byte}) catch
                return error.OutOfMemory;
        } else {
            output.append(allocator, byte) catch return error.OutOfMemory;
        }
    }
}

fn relativePath(
    allocator: std.mem.Allocator,
    from_dir: []const u8,
    to_path: []const u8,
) err.Error![]u8 {
    var from_parts: std.ArrayList([]const u8) = .empty;
    defer from_parts.deinit(allocator);
    var from_iter = std.mem.splitScalar(u8, from_dir, '/');
    while (from_iter.next()) |part| {
        if (part.len != 0 and !std.mem.eql(u8, part, ".")) {
            try from_parts.append(allocator, part);
        }
    }
    var to_parts: std.ArrayList([]const u8) = .empty;
    defer to_parts.deinit(allocator);
    var to_iter = std.mem.splitScalar(u8, to_path, '/');
    while (to_iter.next()) |part| {
        if (part.len != 0 and !std.mem.eql(u8, part, ".")) {
            try to_parts.append(allocator, part);
        }
    }
    var common: usize = 0;
    while (common < from_parts.items.len and
        common < to_parts.items.len and
        std.mem.eql(
            u8,
            from_parts.items[common],
            to_parts.items[common],
        ))
    {
        common += 1;
    }
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var index = common;
    while (index < from_parts.items.len) : (index += 1) {
        if (out.items.len != 0) try out.append(allocator, '/');
        try out.appendSlice(allocator, "..");
    }
    index = common;
    while (index < to_parts.items.len) : (index += 1) {
        if (out.items.len != 0) try out.append(allocator, '/');
        try out.appendSlice(allocator, to_parts.items[index]);
    }
    if (out.items.len == 0) try out.appendSlice(allocator, ".");
    return out.toOwnedSlice(allocator);
}

test "spider_pipeline_local_filename_basic" {
    const allocator = std.testing.allocator;
    const mapped = try encodeLocalPath(
        allocator,
        1,
        "http://example.test/dir/Page.HTML?x=1",
        "text/html",
    );
    defer allocator.free(mapped.local_relative);
    try std.testing.expectEqualStrings("files/page.html", mapped.local_relative);
    try std.testing.expect(mapped.is_html);
}
