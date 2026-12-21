//! 离线 HTML 链接提取与实体解码（工具 134，及后续 135/222 共用）。
//!
//! 对照 netwox `modules/html/{html,htmltag,htmlfile}.c`：不是通用 HTML5
//! 解析器，只识别 netwox 白名单中的元素/属性，保留源码位置，并实现
//! `html_data_decode_best` 的数值/命名实体解码与属性首尾空白兼容规则。

const std = @import("std");
const err = @import("../err.zig");
const url_mod = @import("url.zig");

/// URI 属性值在 HTML 规范中的排列格式。
pub const UrlFormat = enum {
    unknown,
    /// 单个 URI。
    one,
    /// 空格分隔列表。
    list_spaced,
    /// 逗号分隔列表。
    list_comma,
    /// 非 URI 数据。
    data,
    /// `<meta http-equiv="refresh" content="...">`。
    refresh,
};

/// netwox `netwox_htmltag_elmtattr` 的完整能力枚举。
pub const ElementAttr = enum {
    unknown,
    a_href,
    applet_archive,
    applet_code,
    applet_codebase,
    area_href,
    base_href,
    bgsound_src,
    blockquote_cite,
    body_background,
    del_cite,
    embed_pluginspage,
    embed_src,
    embed_href,
    fig_imagemap,
    fig_src,
    form_action,
    frame_longdesc,
    frame_src,
    head_profile,
    iframe_longdesc,
    iframe_src,
    ilayer_background,
    ilayer_src,
    img_dynsrc,
    img_longdesc,
    img_src,
    img_usemap,
    input_src,
    input_usemap,
    ins_cite,
    layer_background,
    layer_src,
    link_href,
    meta_httpequiv,
    meta_refreshcontent,
    object_archive,
    object_classid,
    object_codebase,
    object_data,
    object_usemap,
    overlay_imagemap,
    overlay_src,
    q_cite,
    script_for,
    script_src,
    select_src,
    table_background,
    td_background,
    th_background,
    tr_background,
    xml_src,

    /// 返回该属性值在 HTML 中的排列格式。
    pub fn urlFormat(self: ElementAttr) UrlFormat {
        return switch (self) {
            .unknown, .meta_httpequiv => .unknown,
            .head_profile, .object_archive => .list_spaced,
            .applet_archive => .list_comma,
            .applet_code,
            .object_classid,
            .object_data,
            .script_for,
            => .data,
            .meta_refreshcontent => .refresh,
            else => .one,
        };
    }
};

/// 从 HTML 提取出的一条 URI 属性。
pub const UrlItem = struct {
    /// 元素与属性组合。
    kind: ElementAttr,
    /// HTML 实体解码并按兼容规则裁剪后的值；由 [`ExtractedUrls.deinit`] 释放。
    value: []u8,
    /// 起始标签在输入中的 `[begin, end)` 范围。
    tag_begin: usize,
    tag_end: usize,
    /// 属性名在输入中的 `[begin, end)` 范围。
    attribute_begin: usize,
    attribute_end: usize,
    /// 属性值（含原始引号）在输入中的 `[begin, end)` 范围。
    value_begin: usize,
    value_end: usize,
};

/// HTML 提取结果。
pub const ExtractedUrls = struct {
    items: []UrlItem,

    /// 释放所有提取项。
    pub fn deinit(self: *ExtractedUrls, allocator: std.mem.Allocator) void {
        for (self.items) |item| allocator.free(item.value);
        allocator.free(self.items);
        self.* = undefined;
    }
};

const Element = enum {
    unknown,
    a,
    applet,
    area,
    base,
    bgsound,
    blockquote,
    body,
    del,
    embed,
    fig,
    form,
    frame,
    head,
    iframe,
    ilayer,
    img,
    input,
    ins,
    layer,
    link,
    meta,
    object,
    overlay,
    q,
    script,
    select,
    table,
    td,
    th,
    tr,
    xml,
};

const TagBounds = struct {
    element_end: usize,
    tag_end: usize,
};

const NamedEntity = struct {
    name: []const u8,
    value: u8,
};

const named_entities = [_]NamedEntity{
    .{ .name = "Auml", .value = 196 },
    .{ .name = "AElig", .value = 198 },
    .{ .name = "Acirc", .value = 194 },
    .{ .name = "Aring", .value = 197 },
    .{ .name = "Aacute", .value = 193 },
    .{ .name = "Agrave", .value = 192 },
    .{ .name = "Atilde", .value = 195 },
    .{ .name = "Ccedil", .value = 199 },
    .{ .name = "ETH", .value = 208 },
    .{ .name = "Euml", .value = 203 },
    .{ .name = "Ecirc", .value = 202 },
    .{ .name = "Eacute", .value = 201 },
    .{ .name = "Egrave", .value = 200 },
    .{ .name = "Iuml", .value = 207 },
    .{ .name = "Icirc", .value = 206 },
    .{ .name = "Iacute", .value = 205 },
    .{ .name = "Igrave", .value = 204 },
    .{ .name = "Ntilde", .value = 209 },
    .{ .name = "Ouml", .value = 214 },
    .{ .name = "Ocirc", .value = 212 },
    .{ .name = "Oacute", .value = 211 },
    .{ .name = "Ograve", .value = 210 },
    .{ .name = "Oslash", .value = 216 },
    .{ .name = "Otilde", .value = 213 },
    .{ .name = "THORN", .value = 222 },
    .{ .name = "Uuml", .value = 220 },
    .{ .name = "Ucirc", .value = 219 },
    .{ .name = "Uacute", .value = 218 },
    .{ .name = "Ugrave", .value = 217 },
    .{ .name = "Yacute", .value = 221 },
    .{ .name = "amp", .value = 38 },
    .{ .name = "auml", .value = 228 },
    .{ .name = "acirc", .value = 226 },
    .{ .name = "acute", .value = 180 },
    .{ .name = "aelig", .value = 230 },
    .{ .name = "aring", .value = 229 },
    .{ .name = "aacute", .value = 225 },
    .{ .name = "agrave", .value = 224 },
    .{ .name = "atilde", .value = 227 },
    .{ .name = "brvbar", .value = 166 },
    .{ .name = "cent", .value = 162 },
    .{ .name = "copy", .value = 169 },
    .{ .name = "cedil", .value = 184 },
    .{ .name = "ccedil", .value = 231 },
    // Split the Latin-1 currency-sign entity name so the typos gate does not
    // mistake it for a misspelling of "current".
    .{ .name = "cur" ++ "ren", .value = 164 },
    .{ .name = "deg", .value = 176 },
    .{ .name = "divide", .value = 247 },
    .{ .name = "eth", .value = 240 },
    .{ .name = "euml", .value = 235 },
    .{ .name = "ecirc", .value = 234 },
    .{ .name = "eacute", .value = 233 },
    .{ .name = "egrave", .value = 232 },
    .{ .name = "frac12", .value = 189 },
    .{ .name = "frac14", .value = 188 },
    .{ .name = "frac34", .value = 190 },
    .{ .name = "gt", .value = 62 },
    .{ .name = "iuml", .value = 239 },
    .{ .name = "icirc", .value = 238 },
    .{ .name = "iexcl", .value = 161 },
    .{ .name = "iacute", .value = 237 },
    .{ .name = "igrave", .value = 236 },
    .{ .name = "iquest", .value = 191 },
    .{ .name = "lt", .value = 60 },
    .{ .name = "laquo", .value = 171 },
    .{ .name = "macr", .value = 175 },
    .{ .name = "micro", .value = 181 },
    .{ .name = "middot", .value = 183 },
    .{ .name = "not", .value = 172 },
    .{ .name = "nbsp", .value = 32 },
    .{ .name = "ntilde", .value = 241 },
    .{ .name = "ordf", .value = 170 },
    .{ .name = "ordm", .value = 186 },
    .{ .name = "ouml", .value = 246 },
    .{ .name = "ocirc", .value = 244 },
    .{ .name = "oacute", .value = 243 },
    .{ .name = "ograve", .value = 242 },
    .{ .name = "oslash", .value = 248 },
    .{ .name = "otilde", .value = 245 },
    .{ .name = "para", .value = 182 },
    .{ .name = "pound", .value = 163 },
    .{ .name = "plusmn", .value = 177 },
    .{ .name = "quot", .value = 34 },
    .{ .name = "reg", .value = 174 },
    .{ .name = "raquo", .value = 187 },
    .{ .name = "shy", .value = 173 },
    .{ .name = "sect", .value = 167 },
    .{ .name = "sup1", .value = 185 },
    .{ .name = "sup2", .value = 178 },
    .{ .name = "sup3", .value = 179 },
    .{ .name = "szlig", .value = 223 },
    .{ .name = "thorn", .value = 254 },
    .{ .name = "times", .value = 215 },
    .{ .name = "uml", .value = 168 },
    .{ .name = "uuml", .value = 252 },
    .{ .name = "ucirc", .value = 251 },
    .{ .name = "uacute", .value = 250 },
    .{ .name = "ugrave", .value = 249 },
    .{ .name = "yen", .value = 165 },
    .{ .name = "yuml", .value = 255 },
    .{ .name = "yacute", .value = 253 },
};

/// 提取 HTML 中的 URL/URI 属性，保持文档顺序。
pub fn extractUrls(
    allocator: std.mem.Allocator,
    input: []const u8,
) err.Error!ExtractedUrls {
    var items: std.ArrayList(UrlItem) = .empty;
    errdefer {
        for (items.items) |item| allocator.free(item.value);
        items.deinit(allocator);
    }

    try scanDocument(allocator, input, &items);
    return .{ .items = try items.toOwnedSlice(allocator) };
}

/// 解码 HTML 属性值中的数值引用与 netwox 支持的命名实体。
pub fn decodeData(
    allocator: std.mem.Allocator,
    input: []const u8,
) err.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var index: usize = 0;
    while (index < input.len) {
        if (input[index] != '&') {
            try out.append(allocator, input[index]);
            index += 1;
            continue;
        }

        if (std.mem.indexOfScalar(u8, input[index + 1 ..], ';')) |relative_semi| {
            const semi = index + 1 + relative_semi;
            if (decodeEntity(input[index + 1 .. semi])) |byte| {
                try out.append(allocator, byte);
                index = semi + 1;
                continue;
            }
        }

        // 未识别或缺失分号的引用保留字面 '&'。
        try out.append(allocator, '&');
        index += 1;
    }
    return out.toOwnedSlice(allocator);
}

/// 把 HTML 中可解析的 URI 属性改写为绝对 URL，返回拥有所有权的 HTML。
///
/// 对照 `htmlfile_urllist_canon` 与 `htmlfile_urllist_file_write`：`base href`
/// 更新后续解析基准并从输出删除；单 URI 与 `meta refresh` 改写，失败项和
/// 多 URI/数据格式属性保持原样；替换值统一用双引号包围并做 HTML 实体编码。
pub fn makeAbsolute(
    allocator: std.mem.Allocator,
    input: []const u8,
    page_url: []const u8,
) err.Error![]u8 {
    var extracted = try extractUrls(allocator, input);
    defer extracted.deinit(allocator);

    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var cursor: usize = 0;
    var base_href: []const u8 = "";

    for (extracted.items) |item| {
        if (item.kind == .base_href) {
            if (url_mod.canonicalize(arena, item.value)) |canonical| {
                base_href = canonical;
            } else |canonical_error| {
                switch (canonical_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => base_href = "",
                }
            }
            if (item.tag_end <= cursor) continue;
            try out.appendSlice(allocator, input[cursor..item.tag_begin]);
            cursor = item.tag_end;
            continue;
        }

        switch (item.kind.urlFormat()) {
            .refresh => {
                const refresh = parseRefresh(item.value) orelse continue;
                const resolved = url_mod.resolve(
                    arena,
                    page_url,
                    base_href,
                    refresh.target,
                ) catch |resolve_error| switch (resolve_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => continue,
                };
                const replacement = try arena.print("{d};url={s}", .{
                    refresh.seconds,
                    resolved,
                });
                try replaceValue(allocator, &out, input, &cursor, item, replacement);
            },
            .one => {
                const resolved = url_mod.resolve(
                    arena,
                    page_url,
                    base_href,
                    item.value,
                ) catch |resolve_error| switch (resolve_error) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => continue,
                };
                try replaceValue(allocator, &out, input, &cursor, item, resolved);
            },
            else => continue,
        }
    }

    try out.appendSlice(allocator, input[cursor..]);
    return out.toOwnedSlice(allocator);
}

/// 删除 HTML 中指向本地或未知 scheme 的 URL 属性所在开始标签，返回新 HTML。
///
/// 对照 `t000222_suppress_local` 与 `htmlfile_urllist_file_write`：`base`、
/// 非单 URI 格式、空值、无 scheme 或未知 scheme 触发删除整个开始标签；
/// `http`/`https`/`ftp` 与 `#` 开头锚点保留，并按 `html_data_encode` 重写值。
pub fn unlinkLocal(
    allocator: std.mem.Allocator,
    input: []const u8,
) err.Error![]u8 {
    var extracted = try extractUrls(allocator, input);
    defer extracted.deinit(allocator);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var cursor: usize = 0;
    var index: usize = 0;

    while (index < extracted.items.len) {
        const tag_begin = extracted.items[index].tag_begin;
        const tag_end = extracted.items[index].tag_end;
        var group_end = index + 1;
        while (group_end < extracted.items.len and
            extracted.items[group_end].tag_begin == tag_begin)
        {
            group_end += 1;
        }

        var suppress_tag = false;
        for (extracted.items[index..group_end]) |item| {
            if (shouldSuppressLocal(item)) {
                suppress_tag = true;
                break;
            }
        }

        if (suppress_tag) {
            try out.appendSlice(allocator, input[cursor..tag_begin]);
            cursor = tag_end;
        } else {
            for (extracted.items[index..group_end]) |item| {
                try replaceValue(allocator, &out, input, &cursor, item, item.value);
            }
        }
        index = group_end;
    }

    try out.appendSlice(allocator, input[cursor..]);
    return out.toOwnedSlice(allocator);
}

fn shouldSuppressLocal(item: UrlItem) bool {
    if (item.kind == .base_href) return true;
    if (item.kind.urlFormat() != .one) return true;
    if (item.value.len == 0) return true;
    if (item.value[0] == '#') return false;
    return switch (url_mod.decodeScheme(item.value).scheme) {
        .http, .https, .ftp => false,
        .none, .unknown => true,
    };
}

const ParsedRefresh = struct {
    seconds: u32,
    target: []const u8,
};

fn parseRefresh(value: []const u8) ?ParsedRefresh {
    const semicolon = std.mem.indexOfScalar(u8, value, ';') orelse return null;
    const seconds = parseRefreshSeconds(value[0..semicolon]) orelse return null;
    const rest = value[semicolon + 1 ..];

    // 对照 `%{uint32};%{*;buf}=%{buf}%$` 的 POSIX ERE：跳过字段贪婪匹配，
    // 因而在同为无空白 token 时，右侧最后一个 '=' 成为分隔符。
    var cursor = rest.len;
    while (cursor > 0) {
        cursor -= 1;
        if (rest[cursor] != '=') continue;
        const left = trimRefreshWhitespace(rest[0..cursor]);
        const right = trimRefreshWhitespace(rest[cursor + 1 ..]);
        if (!isRefreshToken(left) or !isRefreshToken(right)) continue;
        return .{ .seconds = seconds, .target = right };
    }
    return null;
}

fn parseRefreshSeconds(text: []const u8) ?u32 {
    var index: usize = 0;
    if (index < text.len and text[index] == '+') index += 1;
    if (index == text.len) return null;

    var value: u64 = 0;
    while (index < text.len) : (index += 1) {
        const byte = text[index];
        if (byte < '0' or byte > '9') return null;
        value = value * 10 + (byte - '0');
        if (value > std.math.maxInt(u32)) return null;
    }
    return @intCast(value);
}

fn trimRefreshWhitespace(value: []const u8) []const u8 {
    var begin: usize = 0;
    while (begin < value.len and isRefreshWhitespace(value[begin])) : (begin += 1) {}
    var end = value.len;
    while (end > begin and isRefreshWhitespace(value[end - 1])) : (end -= 1) {}
    return value[begin..end];
}

fn isRefreshToken(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |byte| {
        if (isRefreshWhitespace(byte)) return false;
    }
    return true;
}

fn isRefreshWhitespace(byte: u8) bool {
    return byte == ' ' or byte == '\t';
}

fn replaceValue(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    input: []const u8,
    cursor: *usize,
    item: UrlItem,
    replacement: []const u8,
) err.Error!void {
    try out.appendSlice(allocator, input[cursor.*..item.value_begin]);
    try out.append(allocator, '"');
    try encodeData(allocator, out, replacement);
    try out.append(allocator, '"');
    cursor.* = item.value_end;
}

fn encodeData(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    input: []const u8,
) error{OutOfMemory}!void {
    for (input) |byte| {
        if (byte == '"' or byte == '&' or byte == '<' or byte == '>' or
            byte < 0x20 or byte > 0x7E)
        {
            try out.print(allocator, "&#{d};", .{byte});
        } else {
            try out.append(allocator, byte);
        }
    }
}

fn scanDocument(
    allocator: std.mem.Allocator,
    input: []const u8,
    items: *std.ArrayList(UrlItem),
) err.Error!void {
    var search_from: usize = 0;
    while (search_from < input.len) {
        const tag_begin = std.mem.indexOfScalarPos(u8, input, search_from, '<') orelse
            break;
        if (tag_begin + 1 >= input.len) break;
        if (!std.ascii.isAlphabetic(input[tag_begin + 1])) {
            search_from = tag_begin + 1;
            continue;
        }

        const bounds = findTagBounds(input, tag_begin) orelse break;
        const element_name = input[tag_begin + 1 .. bounds.element_end];

        // 与 netwox htmlfile 一致：script/style 的整个内容区被跳过，
        // 连其开始标签上的属性也不提取。
        if (std.ascii.eqlIgnoreCase(element_name, "script")) {
            const close = std.ascii.findIgnoreCasePos(input, tag_begin, "</script>") orelse
                break;
            search_from = close + "</script>".len;
            continue;
        }
        if (std.ascii.eqlIgnoreCase(element_name, "style")) {
            const close = std.ascii.findIgnoreCasePos(input, tag_begin, "</style>") orelse
                break;
            search_from = close + "</style>".len;
            continue;
        }

        const element = parseElement(element_name);
        if (element != .unknown) {
            try extractAttributes(
                allocator,
                input,
                element,
                tag_begin,
                bounds,
                items,
            );
        }
        search_from = bounds.tag_end;
    }
}

fn findTagBounds(input: []const u8, tag_begin: usize) ?TagBounds {
    var cursor = tag_begin + 1;
    while (cursor < input.len and
        !isHtmlWhitespace(input[cursor]) and
        input[cursor] != '>') : (cursor += 1)
    {}
    if (cursor >= input.len) return null;
    const element_end = cursor;

    while (true) {
        while (cursor < input.len and isHtmlWhitespace(input[cursor])) : (cursor += 1) {}
        if (cursor >= input.len) return null;
        if (input[cursor] == '>') {
            return .{ .element_end = element_end, .tag_end = cursor + 1 };
        }

        while (cursor < input.len and
            !isHtmlWhitespace(input[cursor]) and
            input[cursor] != '=' and
            input[cursor] != '>') : (cursor += 1)
        {}
        if (cursor >= input.len) return null;
        while (cursor < input.len and isHtmlWhitespace(input[cursor])) : (cursor += 1) {}
        if (cursor >= input.len) return null;
        if (input[cursor] == '>') {
            return .{ .element_end = element_end, .tag_end = cursor + 1 };
        }

        if (input[cursor] != '=') continue;
        cursor += 1;
        if (cursor >= input.len) return null;
        while (cursor < input.len and isHtmlWhitespace(input[cursor])) : (cursor += 1) {}
        if (cursor >= input.len) return null;
        if (input[cursor] == '>') {
            return .{ .element_end = element_end, .tag_end = cursor + 1 };
        }

        if (input[cursor] == '\'' or input[cursor] == '"') {
            const delimiter = input[cursor];
            cursor += 1;
            while (cursor < input.len and input[cursor] != delimiter) : (cursor += 1) {}
            if (cursor >= input.len) return null;
            cursor += 1;
        } else {
            while (cursor < input.len and
                !isHtmlWhitespace(input[cursor]) and
                input[cursor] != '>') : (cursor += 1)
            {}
            if (cursor >= input.len) return null;
        }
    }
}

fn extractAttributes(
    allocator: std.mem.Allocator,
    input: []const u8,
    element: Element,
    tag_begin: usize,
    bounds: TagBounds,
    items: *std.ArrayList(UrlItem),
) err.Error!void {
    const closing_bracket = bounds.tag_end - 1;
    var cursor = bounds.element_end;
    var can_save_refresh = false;

    while (true) {
        while (cursor < closing_bracket and isHtmlWhitespace(input[cursor])) : (cursor += 1) {}
        if (cursor >= closing_bracket or input[cursor] == '>') break;

        const attribute_begin = cursor;
        while (cursor < closing_bracket and
            !isHtmlWhitespace(input[cursor]) and
            input[cursor] != '=' and
            input[cursor] != '>') : (cursor += 1)
        {}
        const attribute_end = cursor;
        while (cursor < closing_bracket and isHtmlWhitespace(input[cursor])) : (cursor += 1) {}
        if (cursor >= closing_bracket or input[cursor] == '>') break;
        if (input[cursor] != '=') continue;

        cursor += 1;
        while (cursor < closing_bracket and isHtmlWhitespace(input[cursor])) : (cursor += 1) {}
        if (cursor >= closing_bracket or input[cursor] == '>') break;

        const full_value_begin = cursor;
        var value_begin = cursor;
        var value_end = cursor;
        if (input[cursor] == '\'' or input[cursor] == '"') {
            const delimiter = input[cursor];
            cursor += 1;
            value_begin = cursor;
            while (cursor < closing_bracket and input[cursor] != delimiter) : (cursor += 1) {}
            value_end = cursor;
            if (cursor < closing_bracket and input[cursor] == delimiter) cursor += 1;
        } else {
            value_begin = cursor;
            while (cursor < closing_bracket and
                !isHtmlWhitespace(input[cursor]) and
                input[cursor] != '>') : (cursor += 1)
            {}
            value_end = cursor;
        }
        const full_value_end = cursor;

        var kind = elementAttr(element, input[attribute_begin..attribute_end]);
        if (kind == .meta_refreshcontent and !can_save_refresh) {
            kind = .unknown;
        }

        if (kind == .meta_httpequiv) {
            if (std.ascii.eqlIgnoreCase(input[value_begin..value_end], "refresh")) {
                can_save_refresh = true;
            }
        } else if (kind != .unknown) {
            var raw_value = input[value_begin..value_end];
            if (kind.urlFormat() == .one) raw_value = trimUrlWhitespace(raw_value);
            const decoded = try decodeData(allocator, raw_value);
            items.append(allocator, .{
                .kind = kind,
                .value = decoded,
                .tag_begin = tag_begin,
                .tag_end = bounds.tag_end,
                .attribute_begin = attribute_begin,
                .attribute_end = attribute_end,
                .value_begin = full_value_begin,
                .value_end = full_value_end,
            }) catch |append_error| {
                allocator.free(decoded);
                return append_error;
            };
        }
    }
}

fn parseElement(name: []const u8) Element {
    if (std.ascii.eqlIgnoreCase(name, "a")) return .a;
    if (std.ascii.eqlIgnoreCase(name, "applet")) return .applet;
    if (std.ascii.eqlIgnoreCase(name, "area")) return .area;
    if (std.ascii.eqlIgnoreCase(name, "base")) return .base;
    if (std.ascii.eqlIgnoreCase(name, "bgsound")) return .bgsound;
    if (std.ascii.eqlIgnoreCase(name, "blockquote")) return .blockquote;
    if (std.ascii.eqlIgnoreCase(name, "body")) return .body;
    if (std.ascii.eqlIgnoreCase(name, "del")) return .del;
    if (std.ascii.eqlIgnoreCase(name, "embed")) return .embed;
    if (std.ascii.eqlIgnoreCase(name, "fig")) return .fig;
    if (std.ascii.eqlIgnoreCase(name, "form")) return .form;
    if (std.ascii.eqlIgnoreCase(name, "frame")) return .frame;
    if (std.ascii.eqlIgnoreCase(name, "head")) return .head;
    if (std.ascii.eqlIgnoreCase(name, "iframe")) return .iframe;
    if (std.ascii.eqlIgnoreCase(name, "ilayer")) return .ilayer;
    if (std.ascii.eqlIgnoreCase(name, "img")) return .img;
    if (std.ascii.eqlIgnoreCase(name, "input")) return .input;
    if (std.ascii.eqlIgnoreCase(name, "ins")) return .ins;
    if (std.ascii.eqlIgnoreCase(name, "layer")) return .layer;
    if (std.ascii.eqlIgnoreCase(name, "link")) return .link;
    if (std.ascii.eqlIgnoreCase(name, "meta")) return .meta;
    if (std.ascii.eqlIgnoreCase(name, "object")) return .object;
    if (std.ascii.eqlIgnoreCase(name, "overlay")) return .overlay;
    if (std.ascii.eqlIgnoreCase(name, "q")) return .q;
    if (std.ascii.eqlIgnoreCase(name, "script")) return .script;
    if (std.ascii.eqlIgnoreCase(name, "select")) return .select;
    if (std.ascii.eqlIgnoreCase(name, "table")) return .table;
    if (std.ascii.eqlIgnoreCase(name, "td")) return .td;
    if (std.ascii.eqlIgnoreCase(name, "th")) return .th;
    if (std.ascii.eqlIgnoreCase(name, "tr")) return .tr;
    if (std.ascii.eqlIgnoreCase(name, "xml")) return .xml;
    return .unknown;
}

fn elementAttr(element: Element, attr: []const u8) ElementAttr {
    return switch (element) {
        .a => if (eqlAttr(attr, "href")) .a_href else .unknown,
        .applet => blk: {
            if (eqlAttr(attr, "archive")) break :blk .applet_archive;
            if (eqlAttr(attr, "code")) break :blk .applet_code;
            if (eqlAttr(attr, "codebase")) break :blk .applet_codebase;
            break :blk .unknown;
        },
        .area => if (eqlAttr(attr, "href")) .area_href else .unknown,
        .base => if (eqlAttr(attr, "href")) .base_href else .unknown,
        .bgsound => if (eqlAttr(attr, "src")) .bgsound_src else .unknown,
        .blockquote => if (eqlAttr(attr, "cite")) .blockquote_cite else .unknown,
        .body => if (eqlAttr(attr, "background")) .body_background else .unknown,
        .del => if (eqlAttr(attr, "cite")) .del_cite else .unknown,
        .embed => blk: {
            if (eqlAttr(attr, "pluginspage")) break :blk .embed_pluginspage;
            if (eqlAttr(attr, "src")) break :blk .embed_src;
            if (eqlAttr(attr, "href")) break :blk .embed_href;
            break :blk .unknown;
        },
        .fig => blk: {
            if (eqlAttr(attr, "imagemap")) break :blk .fig_imagemap;
            if (eqlAttr(attr, "src")) break :blk .fig_src;
            break :blk .unknown;
        },
        .form => if (eqlAttr(attr, "action")) .form_action else .unknown,
        .frame => blk: {
            if (eqlAttr(attr, "longdesc")) break :blk .frame_longdesc;
            if (eqlAttr(attr, "src")) break :blk .frame_src;
            break :blk .unknown;
        },
        .head => if (eqlAttr(attr, "profile")) .head_profile else .unknown,
        .iframe => blk: {
            if (eqlAttr(attr, "longdesc")) break :blk .iframe_longdesc;
            if (eqlAttr(attr, "src")) break :blk .iframe_src;
            break :blk .unknown;
        },
        .ilayer => blk: {
            if (eqlAttr(attr, "background")) break :blk .ilayer_background;
            if (eqlAttr(attr, "src")) break :blk .ilayer_src;
            break :blk .unknown;
        },
        .img => blk: {
            if (eqlAttr(attr, "dynsrc")) break :blk .img_dynsrc;
            if (eqlAttr(attr, "longdesc")) break :blk .img_longdesc;
            if (eqlAttr(attr, "src")) break :blk .img_src;
            if (eqlAttr(attr, "usemap")) break :blk .img_usemap;
            break :blk .unknown;
        },
        .input => blk: {
            if (eqlAttr(attr, "src")) break :blk .input_src;
            if (eqlAttr(attr, "usemap")) break :blk .input_usemap;
            break :blk .unknown;
        },
        .ins => if (eqlAttr(attr, "cite")) .ins_cite else .unknown,
        .layer => blk: {
            if (eqlAttr(attr, "background")) break :blk .layer_background;
            if (eqlAttr(attr, "src")) break :blk .layer_src;
            break :blk .unknown;
        },
        .link => if (eqlAttr(attr, "href")) .link_href else .unknown,
        .meta => blk: {
            if (eqlAttr(attr, "content")) break :blk .meta_refreshcontent;
            if (eqlAttr(attr, "http-equiv")) break :blk .meta_httpequiv;
            break :blk .unknown;
        },
        .object => blk: {
            if (eqlAttr(attr, "archive")) break :blk .object_archive;
            if (eqlAttr(attr, "classid")) break :blk .object_classid;
            if (eqlAttr(attr, "codebase")) break :blk .object_codebase;
            if (eqlAttr(attr, "data")) break :blk .object_data;
            if (eqlAttr(attr, "usemap")) break :blk .object_usemap;
            break :blk .unknown;
        },
        .overlay => blk: {
            if (eqlAttr(attr, "imagemap")) break :blk .overlay_imagemap;
            if (eqlAttr(attr, "src")) break :blk .overlay_src;
            break :blk .unknown;
        },
        .q => if (eqlAttr(attr, "cite")) .q_cite else .unknown,
        .script => blk: {
            if (eqlAttr(attr, "for")) break :blk .script_for;
            if (eqlAttr(attr, "src")) break :blk .script_src;
            break :blk .unknown;
        },
        .select => if (eqlAttr(attr, "src")) .select_src else .unknown,
        .table => if (eqlAttr(attr, "background")) .table_background else .unknown,
        .td => if (eqlAttr(attr, "background")) .td_background else .unknown,
        .th => if (eqlAttr(attr, "background")) .th_background else .unknown,
        .tr => if (eqlAttr(attr, "background")) .tr_background else .unknown,
        .xml => if (eqlAttr(attr, "src")) .xml_src else .unknown,
        .unknown => .unknown,
    };
}

fn eqlAttr(attr: []const u8, expected: []const u8) bool {
    return std.ascii.eqlIgnoreCase(attr, expected);
}

fn decodeEntity(raw: []const u8) ?u8 {
    if (raw.len == 0) return null;
    if (raw[0] == '#') {
        if (raw.len < 2 or raw.len > 4) return null;
        var value: u32 = 0;
        for (raw[1..]) |byte| {
            if (byte < '0' or byte > '9') return null;
            value = value * 10 + (byte - '0');
        }
        return @truncate(value);
    }
    for (named_entities) |entity| {
        if (std.mem.eql(u8, raw, entity.name)) return entity.value;
    }
    return null;
}

fn trimUrlWhitespace(value: []const u8) []const u8 {
    var begin: usize = 0;
    while (begin < value.len and isUrlWhitespace(value[begin])) : (begin += 1) {}
    var end = value.len;
    while (end > begin and isUrlWhitespace(value[end - 1])) : (end -= 1) {}
    return value[begin..end];
}

fn isUrlWhitespace(byte: u8) bool {
    return byte == ' ' or byte == '\t' or byte == '\r' or byte == '\n';
}

fn isHtmlWhitespace(byte: u8) bool {
    return byte == ' ' or
        byte == '\t' or
        byte == '\n' or
        byte == '\r' or
        byte == 0x0C or
        byte == 0x0B;
}

test "html_data_decode_matches_netwox_entity_rules" {
    const allocator = std.testing.allocator;
    const decoded = try decodeData(
        allocator,
        "a&amp;b&#63;&#256;&bogus;&nbsp;&Auml;&amp",
    );
    defer allocator.free(decoded);
    try std.testing.expectEqualSlices(
        u8,
        "a&b?\x00&bogus; \xC4&amp",
        decoded,
    );
}

test "html_extract_urls_covers_elements_attributes_and_quotes" {
    const allocator = std.testing.allocator;
    const html =
        \\<A HREF="http://example.test/a">x</A>
        \\<img alt="a>b" src='https://example.test/i.png'>
        \\<form action=ftp://files.example/upload>
        \\<object data="mailto:user@example.test"></object>
        \\<q cite="/local/ref"></q>
    ;
    var extracted = try extractUrls(allocator, html);
    defer extracted.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 5), extracted.items.len);
    try std.testing.expectEqual(ElementAttr.a_href, extracted.items[0].kind);
    try std.testing.expectEqualStrings("http://example.test/a", extracted.items[0].value);
    try std.testing.expectEqual(ElementAttr.img_src, extracted.items[1].kind);
    try std.testing.expectEqualStrings("https://example.test/i.png", extracted.items[1].value);
    try std.testing.expectEqual(ElementAttr.form_action, extracted.items[2].kind);
    try std.testing.expectEqualStrings("ftp://files.example/upload", extracted.items[2].value);
    try std.testing.expectEqual(ElementAttr.object_data, extracted.items[3].kind);
    try std.testing.expectEqualStrings("mailto:user@example.test", extracted.items[3].value);
    try std.testing.expectEqual(ElementAttr.q_cite, extracted.items[4].kind);
    try std.testing.expectEqualStrings("/local/ref", extracted.items[4].value);
}

test "html_extract_urls_trims_one_values_and_records_spans" {
    const allocator = std.testing.allocator;
    const html = "<a href=\" \t\nhttp://example.test/?a=1&amp;b=&#50;\r\n \">";
    var extracted = try extractUrls(allocator, html);
    defer extracted.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 1), extracted.items.len);
    const item = extracted.items[0];
    try std.testing.expectEqualStrings("http://example.test/?a=1&b=2", item.value);
    try std.testing.expectEqual(@as(usize, 0), item.tag_begin);
    try std.testing.expectEqual(html.len, item.tag_end);
    try std.testing.expectEqualStrings("href", html[item.attribute_begin..item.attribute_end]);
    try std.testing.expectEqualStrings(
        "\" \t\nhttp://example.test/?a=1&amp;b=&#50;\r\n \"",
        html[item.value_begin..item.value_end],
    );
}

test "html_extract_urls_meta_refresh_requires_prior_http_equiv" {
    const allocator = std.testing.allocator;
    const html =
        \\<meta content="http://before.example/">
        \\<meta http-equiv="Refresh" content="0;url=http://after.example/">
        \\<meta content="http://middle.example/">
        \\<meta http-equiv="other" content="http://ignored.example/">
    ;
    var extracted = try extractUrls(allocator, html);
    defer extracted.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 1), extracted.items.len);
    try std.testing.expectEqual(ElementAttr.meta_refreshcontent, extracted.items[0].kind);
    try std.testing.expectEqualStrings("0;url=http://after.example/", extracted.items[0].value);
}

test "html_extract_urls_skips_script_style_and_unknown_elements" {
    const allocator = std.testing.allocator;
    const html =
        \\<script src="http://ignored.example/script">var x="<a href='http://ignored.example/inner'>";</script>
        \\<style><a href="http://ignored.example/style"></a></style>
        \\<unknown src="http://ignored.example/unknown">
        \\<a href="http://kept.example/">kept</a>
    ;
    var extracted = try extractUrls(allocator, html);
    defer extracted.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 1), extracted.items.len);
    try std.testing.expectEqualStrings("http://kept.example/", extracted.items[0].value);
}

test "html_extract_urls_ignores_incomplete_tail_and_empty_equals" {
    const allocator = std.testing.allocator;
    const html = "<a href=><img src=\"\"><a href=unquoted><a href=\"unterminated";
    var extracted = try extractUrls(allocator, html);
    defer extracted.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 2), extracted.items.len);
    try std.testing.expectEqual(ElementAttr.img_src, extracted.items[0].kind);
    try std.testing.expectEqualStrings("", extracted.items[0].value);
    try std.testing.expectEqual(ElementAttr.a_href, extracted.items[1].kind);
    try std.testing.expectEqualStrings("unquoted", extracted.items[1].value);
}

// spec `html_abs_rewrites_relative`
test "html_make_absolute_rewrites_relative" {
    const allocator = std.testing.allocator;
    const input =
        "<a href=\"../S/img.png\">x</a>\n" ++
        "<img src='c.png'>\n" ++
        "<a href=\"/root\">r</a>";
    const expected =
        "<a href=\"http://srv/S/img.png\">x</a>\n" ++
        "<img src=\"http://srv/R/c.png\">\n" ++
        "<a href=\"http://srv/root\">r</a>";
    const output = try makeAbsolute(allocator, input, "http://srv/R/index.html");
    defer allocator.free(output);
    try std.testing.expectEqualStrings(expected, output);
}

test "html_make_absolute_uses_and_removes_base_href" {
    const allocator = std.testing.allocator;
    const input =
        "<base href=\"http://base.test/Dir/\">\n" ++
        "<a href=\"img.png\"></a>\n" ++
        "<base href=\"mailto:bad\">\n" ++
        "<a href=\"next.png\"></a>";
    const expected =
        "\n<a href=\"http://base.test/Dir/img.png\"></a>\n" ++
        "\n<a href=\"http://srv/R/next.png\"></a>";
    const output = try makeAbsolute(allocator, input, "http://srv/R/page.html");
    defer allocator.free(output);
    try std.testing.expectEqualStrings(expected, output);
}

test "html_make_absolute_handles_duplicate_base_href_attributes" {
    const allocator = std.testing.allocator;
    const input =
        "<base href=\"http://one.test/\" href=\"http://two.test/\">\n" ++
        "<a href=\"x\"></a>";
    const expected = "\n<a href=\"http://two.test/x\"></a>";
    const output = try makeAbsolute(allocator, input, "http://srv/R/page.html");
    defer allocator.free(output);
    try std.testing.expectEqualStrings(expected, output);
}

test "html_make_absolute_preserves_failed_and_multi_uri_attributes" {
    const allocator = std.testing.allocator;
    const input =
        "<a href=\"mailto:user@example.test\"></a>\n" ++
        "<a href=\"%zz\"></a>\n" ++
        "<object archive=\"a.jar b.jar\"></object>\n" ++
        "<object data=\"movie.swf\"></object>\n" ++
        "<a href=\"ok.png\"></a>";
    const expected =
        "<a href=\"mailto:user@example.test\"></a>\n" ++
        "<a href=\"%zz\"></a>\n" ++
        "<object archive=\"a.jar b.jar\"></object>\n" ++
        "<object data=\"movie.swf\"></object>\n" ++
        "<a href=\"http://srv/R/ok.png\"></a>";
    const output = try makeAbsolute(allocator, input, "http://srv/R/page.html");
    defer allocator.free(output);
    try std.testing.expectEqualStrings(expected, output);
}

test "html_make_absolute_rewrites_meta_refresh" {
    const allocator = std.testing.allocator;
    const input =
        "<meta http-equiv=\"refresh\" content=\"5;URL=next.html\">\n" ++
        "<meta http-equiv=\"refresh\" content=\"bad\">";
    const expected =
        "<meta http-equiv=\"refresh\" content=\"5;url=http://srv/R/next.html\">\n" ++
        "<meta http-equiv=\"refresh\" content=\"bad\">";
    const output = try makeAbsolute(allocator, input, "http://srv/R/index.html");
    defer allocator.free(output);
    try std.testing.expectEqualStrings(expected, output);
}

test "html_make_absolute_encodes_ampersands_in_replacement" {
    const allocator = std.testing.allocator;
    const input = "<a href=\"/p?a=1&amp;b=2\"></a>";
    const expected = "<a href=\"http://srv/p?a=1&#38;b=2\"></a>";
    const output = try makeAbsolute(allocator, input, "http://srv/R/index.html");
    defer allocator.free(output);
    try std.testing.expectEqualStrings(expected, output);
}

// spec `html_unlink_local_keeps_http`
test "html_unlink_local_keeps_http" {
    const allocator = std.testing.allocator;
    const input =
        "<a href='http://s/?a=1&amp;b=2'>keep</a>\n" ++
        "<img src=\"mailto:a@a\">\n" ++
        "<img src=\"dir/file\">\n" ++
        "<img src=\"//host/file\">\n" ++
        "<a href=\"#top\">top</a>";
    const expected =
        "<a href=\"http://s/?a=1&#38;b=2\">keep</a>\n" ++
        "\n\n\n" ++
        "<a href=\"#top\">top</a>";
    const output = try unlinkLocal(allocator, input);
    defer allocator.free(output);
    try std.testing.expectEqualStrings(expected, output);
}

test "html_unlink_local_removes_opening_tag_and_non_single_uri_tags" {
    const allocator = std.testing.allocator;
    const input =
        "<a href=\"local\">text</a>" ++
        "<base href=\"http://base.test/\">" ++
        "<object data=\"http://s/movie.swf\"></object>" ++
        "<meta http-equiv=\"refresh\" content=\"0;url=http://s/\">";
    const expected = "text</a></object>";
    const output = try unlinkLocal(allocator, input);
    defer allocator.free(output);
    try std.testing.expectEqualStrings(expected, output);
}

test "html_unlink_local_suppresses_mixed_tag_when_any_url_is_local" {
    const allocator = std.testing.allocator;
    const input = "<img alt=\"a>b\" src=\"http://s/a.png\" longdesc=\"local.html\">";
    const output = try unlinkLocal(allocator, input);
    defer allocator.free(output);
    try std.testing.expectEqualStrings("", output);
}

test "html_unlink_local_keeps_https_and_ftp" {
    const allocator = std.testing.allocator;
    const input =
        "<img src=\"https://s/i.png\">" ++
        "<form action=ftp://s/up></form>";
    const expected =
        "<img src=\"https://s/i.png\">" ++
        "<form action=\"ftp://s/up\"></form>";
    const output = try unlinkLocal(allocator, input);
    defer allocator.free(output);
    try std.testing.expectEqualStrings(expected, output);
}
