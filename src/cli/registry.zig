//! CLI 工具登记与双模式分发。
//!
//! 对照 `spec/netwox/registry.md`：静态表 + 数字/建议名等价；不含工具体实现。

const std = @import("std");
const build_options = @import("build_options");
const registry_entries = @import("registry_entries.zig");
const tooltree_data = @import("tooltree_data.zig");
const cli_mod = @import("../cli.zig");

pub const TOOL_ENTRIES = registry_entries.TOOL_ENTRIES;
pub const DEFERRED_TOOL_IDS = registry_entries.DEFERRED_TOOL_IDS;
const deferred_entries = registry_entries.DEFERRED_TOOL_ENTRIES;

const all_tool_entries = blk: {
    var entries: [TOOL_ENTRIES.len + deferred_entries.len]ToolEntry = undefined;
    var release_index: usize = 0;
    var deferred_index: usize = 0;
    var output_index: usize = 0;
    while (release_index < TOOL_ENTRIES.len or deferred_index < deferred_entries.len) {
        const take_release = if (deferred_index >= deferred_entries.len)
            true
        else if (release_index >= TOOL_ENTRIES.len)
            false
        else
            TOOL_ENTRIES[release_index].id <= deferred_entries[deferred_index].id;
        if (take_release) {
            entries[output_index] = TOOL_ENTRIES[release_index];
            release_index += 1;
        } else {
            entries[output_index] = deferred_entries[deferred_index];
            deferred_index += 1;
        }
        output_index += 1;
    }
    break :blk entries;
};

/// 发布条目与 deferred 条目的按号合并视图。
pub const ALL_TOOL_ENTRIES: []const ToolEntry = &all_tool_entries;
const TREE_CATEGORIES = tooltree_data.TREE_CATEGORIES;
const TOOL_TREE_PLACEMENTS = tooltree_data.TOOL_TREE_PLACEMENTS;

/// 工具号（0–223）。
pub const ToolId = u32;

/// 发布分类。
pub const PublishKind = enum {
    /// 默认编进二进制，出现在 `nz 0 --tools`。
    release,
    /// 后置审计；默认不编进表。
    deferred,
    /// 可调用但不进 Search / `--tools`（工具 0）。
    hidden,
};

/// 一条工具登记。
pub const ToolEntry = struct {
    /// 工具号。
    id: u32,
    /// 原 toollist 标题。
    title: []const u8,
    /// 具名子命令。
    suggested_name: []const u8,
    /// 发布规则。
    publish: PublishKind,
    /// 是否需要 stdin（工具 0 `--tools` 标记）。
    needs_stdin: bool,
    /// 是否按退格擦除输出。
    needs_backspace: bool,
};

/// 分发解析结果。
pub const DispatchRequest = union(enum) {
    /// 打印总目录。
    catalog,
    /// 调用已登记工具。
    run: struct {
        /// 工具登记。
        entry: ToolEntry,
        /// 跳过程序名与工具选择后的参数。
        tool_arguments: []const []const u8,
    },
};

fn visibleInCurrentBuild(entry: ToolEntry) bool {
    return entry.publish != .deferred or build_options.enable_deferred_tools;
}

fn listedInCurrentBuild(entry: ToolEntry) bool {
    return entry.publish == .release or
        (entry.publish == .deferred and build_options.enable_deferred_tools);
}

/// 按工具号查找（含 hidden；deferred 仅在显式开启构建选项时可见）。
pub fn lookupById(id: u32) ?ToolEntry {
    for (ALL_TOOL_ENTRIES) |entry| {
        if (entry.id == id) return if (visibleInCurrentBuild(entry)) entry else null;
    }
    return null;
}

/// 按建议名查找（大小写敏感，与表一致；deferred 受构建选项控制）。
pub fn lookupByName(name: []const u8) ?ToolEntry {
    for (ALL_TOOL_ENTRIES) |entry| {
        if (std.mem.eql(u8, entry.suggested_name, name)) {
            return if (visibleInCurrentBuild(entry)) entry else null;
        }
    }
    return null;
}

/// 需要 stdin 的工具号（升序；表按 id 升序，收集即有序）。
pub fn stdinToolIds() []const u32 {
    return comptime blk: {
        var ids: []const u32 = &.{};
        for (ALL_TOOL_ENTRIES) |entry| {
            if (!visibleInCurrentBuild(entry)) continue;
            if (entry.needs_stdin) ids = ids ++ &[_]u32{entry.id};
        }
        break :blk ids;
    };
}

/// 需要 backspace 的工具号（升序）。
pub fn backspaceToolIds() []const u32 {
    return comptime blk: {
        var ids: []const u32 = &.{};
        for (ALL_TOOL_ENTRIES) |entry| {
            if (!visibleInCurrentBuild(entry)) continue;
            if (entry.needs_backspace) ids = ids ++ &[_]u32{entry.id};
        }
        break :blk ids;
    };
}

/// Search 树中的一个分类节点（已按发布工具剪枝）。
pub const SearchTreeNode = struct {
    /// 稳定 id（如 `info-local`）。
    id: []const u8,
    /// 显示标签。
    label: []const u8,
    /// 子分类 id。
    child_categories: []const []const u8,
    /// 直接挂接的已发布工具号（升序）。
    child_tools: []const u32,
};

/// 判断分类子树是否含已发布工具（直接或间接）。
fn subtreeRelevant(
    allocator: std.mem.Allocator,
    category_id: []const u8,
    categories: *const std.StringHashMapUnmanaged(*const tooltree_data.TreeCategory),
    tools_by_category: *const std.StringHashMapUnmanaged(std.ArrayList(u32)),
    memo: *std.StringHashMapUnmanaged(bool),
) error{OutOfMemory}!bool {
    if (memo.get(category_id)) |cached| return cached;
    const has_direct = if (tools_by_category.get(category_id)) |tools| tools.items.len > 0 else false;
    const category = categories.get(category_id) orelse {
        try memo.put(allocator, category_id, false);
        return false;
    };
    var has_child = false;
    for (category.child_categories) |child| {
        if (try subtreeRelevant(allocator, child, categories, tools_by_category, memo)) {
            has_child = true;
        }
    }
    const relevant = has_direct or has_child;
    try memo.put(allocator, category_id, relevant);
    return relevant;
}

/// 构建供 `--tools` 使用的分类树（根为 `main`；后置/未登记工具不入树）。
///
/// 全部产物在 `allocator` 上分配；**必须传 arena**——中间容器不做释放，
/// 树节点持有其内部切片。
pub fn buildSearchTree(allocator: std.mem.Allocator) error{OutOfMemory}![]SearchTreeNode {
    var release_ids: std.AutoHashMapUnmanaged(u32, void) = .empty;
    for (ALL_TOOL_ENTRIES) |entry| {
        if (listedInCurrentBuild(entry)) {
            try release_ids.put(allocator, entry.id, {});
        }
    }

    var categories: std.StringHashMapUnmanaged(*const tooltree_data.TreeCategory) = .empty;
    for (TREE_CATEGORIES) |*category| {
        try categories.put(allocator, category.id, category);
    }

    var tools_by_category: std.StringHashMapUnmanaged(std.ArrayList(u32)) = .empty;
    for (TOOL_TREE_PLACEMENTS) |placement| {
        if (!release_ids.contains(placement.tool_id)) continue;
        for (placement.category_ids) |category_id| {
            const gop = try tools_by_category.getOrPut(allocator, category_id);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            try gop.value_ptr.append(allocator, placement.tool_id);
        }
    }
    var by_cat_it = tools_by_category.iterator();
    while (by_cat_it.next()) |item| {
        std.mem.sort(u32, item.value_ptr.items, {}, std.sort.asc(u32));
    }

    var memo: std.StringHashMapUnmanaged(bool) = .empty;
    var kept: std.ArrayList(SearchTreeNode) = .empty;
    var stack: std.ArrayList([]const u8) = .empty;
    try stack.append(allocator, "main");
    var seen: std.StringHashMapUnmanaged(void) = .empty;

    while (stack.pop()) |category_id| {
        const seen_gop = try seen.getOrPut(allocator, category_id);
        if (seen_gop.found_existing) continue;
        if (!try subtreeRelevant(allocator, category_id, &categories, &tools_by_category, &memo)) continue;
        const category = categories.get(category_id) orelse continue;

        var child_categories: std.ArrayList([]const u8) = .empty;
        for (category.child_categories) |child| {
            if (try subtreeRelevant(allocator, child, &categories, &tools_by_category, &memo)) {
                try child_categories.append(allocator, child);
            }
        }
        try stack.appendSlice(allocator, child_categories.items);

        const child_tools: []const u32 = if (tools_by_category.get(category_id)) |tools| tools.items else &.{};
        try kept.append(allocator, .{
            .id = category_id,
            .label = category.label,
            .child_categories = child_categories.items,
            .child_tools = child_tools,
        });
    }
    std.mem.sort(SearchTreeNode, kept.items, {}, struct {
        fn lessThan(_: void, left: SearchTreeNode, right: SearchTreeNode) bool {
            return std.mem.order(u8, left.id, right.id) == .lt;
        }
    }.lessThan);
    for (kept.items, 0..) |node, index| {
        if (std.mem.eql(u8, node.id, "main")) {
            const tmp = kept.items[0];
            kept.items[0] = kept.items[index];
            kept.items[index] = tmp;
            break;
        }
    }
    return kept.toOwnedSlice(allocator);
}

/// 分发错误。
pub const DispatchError = error{
    /// 未登记的号或名。
    UnknownTool,
};

/// 解析 `argv`（含程序名）为分发请求。
///
/// 规则：无参数或首个业务参数为 `--help` → 目录；否则数字优先，否则建议名。
pub fn dispatch(argv: []const []const u8, failure: ?*cli_mod.Fail) DispatchError!DispatchRequest {
    const rest = if (argv.len > 1) argv[1..] else &[_][]const u8{};
    if (rest.len == 0 or std.mem.eql(u8, rest[0], "--help")) {
        return .catalog;
    }
    const selector = rest[0];
    const id: ?u32 = std.fmt.parseInt(u32, selector, 10) catch null;
    const entry = if (id) |parsed|
        lookupById(parsed) orelse return failUnknown(failure, selector)
    else
        lookupByName(selector) orelse return failUnknown(failure, selector);
    return .{ .run = .{ .entry = entry, .tool_arguments = rest[1..] } };
}

fn failUnknown(failure: ?*cli_mod.Fail, selector: []const u8) DispatchError {
    if (failure) |f| f.* = .{ .unknown_tool = selector };
    return DispatchError.UnknownTool;
}

/// 格式化总目录文本（号 + 标题 + 建议名）；行间 `\n` 连接，无尾随换行。
pub fn formatCatalog(allocator: std.mem.Allocator) ![]u8 {
    var buf = memfmt.Buf.init(allocator);
    defer buf.deinit();
    try buf.writeAll("nz tools:");
    for (ALL_TOOL_ENTRIES) |entry| {
        if (!listedInCurrentBuild(entry)) continue;
        try buf.print("\n  {d:>3}  {s}  ({s})", .{ entry.id, entry.title, entry.suggested_name });
    }
    return buf.toOwned();
}

/// 已实现工具编号（与 `invokeTool` 的 dispatch 分支一一对应）。
/// 能力对账（`scripts/gen_capability_ledger.py`）以此与
/// `registry_entries.zig` 求差，得出已实现/已登记未实现/deferred 三态。
pub const IMPLEMENTED_TOOL_IDS: []const u32 = &.{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223 };

/// 工具入口：已实现工具走业务；其余打印未实现。
pub fn invokeTool(
    ctx: *cli_mod.RunCtx,
    entry: ToolEntry,
    tool_arguments: []const []const u8,
    failure: *cli_mod.Fail,
) error{ OutOfMemory, WriteFailed }!i32 {
    switch (entry.id) {
        0 => return @import("tool0.zig").invokeTool0(ctx, tool_arguments, failure),
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223 => {
            var tool_failure: cli_mod.Fail = .none;
            const result = switch (entry.id) {
                1 => @import("tools/tools.zig").runNetConf(ctx, tool_arguments, &tool_failure),
                2 => @import("tools/tools.zig").runDebugInfo(ctx, tool_arguments, &tool_failure),
                3 => @import("tools/tools.zig").runHostInfo(ctx, tool_arguments, &tool_failure),
                4 => @import("tools/tools.zig").runEthInfo(ctx, tool_arguments, &tool_failure),
                5 => @import("tools/tools.zig").runArpScan(ctx, tool_arguments, &tool_failure),
                6 => @import("tools/tools.zig").runRouteTo(ctx, tool_arguments, &tool_failure),
                7 => @import("tools/tools.zig").runSniff(ctx, tool_arguments, &tool_failure),
                8 => @import("tools/tools.zig").runSniffPorts(ctx, tool_arguments, &tool_failure),
                9 => @import("tools/tools.zig").runSniffEth(ctx, tool_arguments, &tool_failure),
                10 => @import("tools/tools.zig").runSniffStats(ctx, tool_arguments, &tool_failure),
                11 => @import("tools/tools.zig").runSniffCsum(ctx, tool_arguments, &tool_failure),
                12 => @import("tools/tools.zig").runParamValues(ctx, tool_arguments, &tool_failure),
                13 => @import("tools/tools.zig").runDltInfo(ctx, tool_arguments, &tool_failure),
                14 => @import("tools/tools.zig").runRecordSpoof(ctx, tool_arguments, &tool_failure),
                15 => @import("tools/tools.zig").runRecordShow(ctx, tool_arguments, &tool_failure),
                16 => @import("tools/tools.zig").runRecordConvert(ctx, tool_arguments, &tool_failure),
                17 => @import("tools/tools.zig").runRecordCsum(ctx, tool_arguments, &tool_failure),
                18 => @import("tools/tools.zig").runRecordReasm(ctx, tool_arguments, &tool_failure),
                19 => @import("tools/tools.zig").runRecordSlice(ctx, tool_arguments, &tool_failure),
                20 => @import("tools/tools.zig").runRecordGrep(ctx, tool_arguments, &tool_failure),
                21 => @import("tools/tools.zig").runConvNum(ctx, tool_arguments, &tool_failure),
                22 => @import("tools/tools.zig").runConvStr(ctx, tool_arguments, &tool_failure),
                23 => @import("tools/tools.zig").runAsciiTable(ctx, tool_arguments, &tool_failure),
                24 => @import("tools/tools.zig").runIpCalc(ctx, tool_arguments, &tool_failure),
                25 => @import("tools/tools.zig").runDirSecure(ctx, tool_arguments, &tool_failure),
                26 => @import("tools/tools.zig").runFileDump(ctx, tool_arguments, &tool_failure),
                27 => @import("tools/tools.zig").runFileMd5(ctx, tool_arguments, &tool_failure),
                28 => @import("tools/tools.zig").runBinToMixed(ctx, tool_arguments, &tool_failure),
                29 => @import("tools/tools.zig").runMixedToBin(ctx, tool_arguments, &tool_failure),
                30 => @import("tools/tools.zig").runUnixToDos(ctx, tool_arguments, &tool_failure),
                31 => @import("tools/tools.zig").runDosToUnix(ctx, tool_arguments, &tool_failure),
                32 => @import("tools/tools.zig").runSpoofEth(ctx, tool_arguments, &tool_failure),
                33 => @import("tools/tools.zig").runSpoofEthArp(ctx, tool_arguments, &tool_failure),
                34 => @import("tools/tools.zig").runSpoofEthIp4(ctx, tool_arguments, &tool_failure),
                35 => @import("tools/tools.zig").runSpoofEthIp4Udp(ctx, tool_arguments, &tool_failure),
                36 => @import("tools/tools.zig").runSpoofEthIp4Tcp(ctx, tool_arguments, &tool_failure),
                37 => @import("tools/tools.zig").runSpoofEthIp4Icmp4(ctx, tool_arguments, &tool_failure),
                38 => @import("tools/tools.zig").runSpoofIp4(ctx, tool_arguments, &tool_failure),
                39 => @import("tools/tools.zig").runSpoofIp4Udp(ctx, tool_arguments, &tool_failure),
                40 => @import("tools/tools.zig").runSpoofIp4Tcp(ctx, tool_arguments, &tool_failure),
                41 => @import("tools/tools.zig").runSpoofIp4Icmp4(ctx, tool_arguments, &tool_failure),
                42 => @import("tools/tools.zig").runSpoofSample(ctx, tool_arguments, &tool_failure),
                43 => @import("tools/tools.zig").runSpoofSampleNoop(ctx, tool_arguments, &tool_failure),
                44 => @import("tools/tools.zig").runSpoofSampleRr(ctx, tool_arguments, &tool_failure),
                45 => @import("tools/tools.zig").runSpoofSampleLsrr(ctx, tool_arguments, &tool_failure),
                46 => @import("tools/tools.zig").runSpoofSampleTs(ctx, tool_arguments, &tool_failure),
                47 => @import("tools/tools.zig").runSpoofSampleIpts(ctx, tool_arguments, &tool_failure),
                48 => @import("tools/tools.zig").runSpoofSampleIppts(ctx, tool_arguments, &tool_failure),
                49 => @import("tools/tools.zig").runPingIcmp(ctx, tool_arguments, &tool_failure),
                50 => @import("tools/tools.zig").runPingIcmpEth(ctx, tool_arguments, &tool_failure),
                51 => @import("tools/tools.zig").runPingTcp(ctx, tool_arguments, &tool_failure),
                52 => @import("tools/tools.zig").runPingTcpEth(ctx, tool_arguments, &tool_failure),
                53 => @import("tools/tools.zig").runPingUdp(ctx, tool_arguments, &tool_failure),
                54 => @import("tools/tools.zig").runPingUdpEth(ctx, tool_arguments, &tool_failure),
                55 => @import("tools/tools.zig").runPingArp(ctx, tool_arguments, &tool_failure),
                56 => @import("tools/tools.zig").runPingArpEth(ctx, tool_arguments, &tool_failure),
                57 => @import("tools/tools.zig").runTraceIcmp(ctx, tool_arguments, &tool_failure),
                58 => @import("tools/tools.zig").runTraceIcmpEth(ctx, tool_arguments, &tool_failure),
                59 => @import("tools/tools.zig").runTraceTcp(ctx, tool_arguments, &tool_failure),
                60 => @import("tools/tools.zig").runTraceTcpEth(ctx, tool_arguments, &tool_failure),
                61 => @import("tools/tools.zig").runTraceUdp(ctx, tool_arguments, &tool_failure),
                62 => @import("tools/tools.zig").runTraceUdpEth(ctx, tool_arguments, &tool_failure),
                63 => @import("tools/tools.zig").runTraceIpproto(ctx, tool_arguments, &tool_failure),
                64 => @import("tools/tools.zig").runTraceIpprotoEth(ctx, tool_arguments, &tool_failure),
                65 => @import("tools/tools.zig").runScanIcmp(ctx, tool_arguments, &tool_failure),
                66 => @import("tools/tools.zig").runScanIcmpEth(ctx, tool_arguments, &tool_failure),
                67 => @import("tools/tools.zig").runScanTcp(ctx, tool_arguments, &tool_failure),
                68 => @import("tools/tools.zig").runScanTcpEth(ctx, tool_arguments, &tool_failure),
                69 => @import("tools/tools.zig").runScanUdp(ctx, tool_arguments, &tool_failure),
                70 => @import("tools/tools.zig").runScanUdpEth(ctx, tool_arguments, &tool_failure),
                71 => @import("tools/tools.zig").runScanArp(ctx, tool_arguments, &tool_failure),
                72 => @import("tools/tools.zig").runScanArpEth(ctx, tool_arguments, &tool_failure),
                73 => @import("tools/tools.zig").runSimulatePresence(ctx, tool_arguments, &tool_failure),
                74 => @import("tools/tools.zig").runFloodIpFrag(ctx, tool_arguments, &tool_failure),
                75 => @import("tools/tools.zig").runFloodEth(ctx, tool_arguments, &tool_failure),
                76 => @import("tools/tools.zig").runSynFlood(ctx, tool_arguments, &tool_failure),
                77 => @import("tools/tools.zig").runSeqnumCheck(ctx, tool_arguments, &tool_failure),
                78 => @import("tools/tools.zig").runTcpReset(ctx, tool_arguments, &tool_failure),
                79 => @import("tools/tools.zig").runTcpAckSyn(ctx, tool_arguments, &tool_failure),
                80 => @import("tools/tools.zig").runArpReplyLoop(ctx, tool_arguments, &tool_failure),
                81 => @import("tools/tools.zig").runIcmp4Timestamp(ctx, tool_arguments, &tool_failure),
                82 => @import("tools/tools.zig").runIcmp4DstUnreach(ctx, tool_arguments, &tool_failure),
                83 => @import("tools/tools.zig").runIcmp4TimeExceeded(ctx, tool_arguments, &tool_failure),
                84 => @import("tools/tools.zig").runIcmp4ParamProblem(ctx, tool_arguments, &tool_failure),
                85 => @import("tools/tools.zig").runIcmp4SourceQuench(ctx, tool_arguments, &tool_failure),
                86 => @import("tools/tools.zig").runIcmp4Redirect(ctx, tool_arguments, &tool_failure),
                87 => @import("tools/tools.zig").runTcpClient(ctx, tool_arguments, &tool_failure),
                88 => @import("tools/tools.zig").runUdpClient(ctx, tool_arguments, &tool_failure),
                89 => @import("tools/tools.zig").runTcpServer(ctx, tool_arguments, &tool_failure),
                90 => @import("tools/tools.zig").runUdpServer(ctx, tool_arguments, &tool_failure),
                91 => @import("tools/tools.zig").runTcpMulser(ctx, tool_arguments, &tool_failure),
                92 => @import("tools/tools.zig").runUdpMulser(ctx, tool_arguments, &tool_failure),
                93 => @import("tools/tools.zig").runRemadmServer(ctx, tool_arguments, &tool_failure),
                94 => @import("tools/tools.zig").runRemadmExec(ctx, tool_arguments, &tool_failure),
                95 => @import("tools/tools.zig").runRemadmGet(ctx, tool_arguments, &tool_failure),
                96 => @import("tools/tools.zig").runRemadmPut(ctx, tool_arguments, &tool_failure),
                97 => @import("tools/tools.zig").runSyslogClient(ctx, tool_arguments, &tool_failure),
                98 => @import("tools/tools.zig").runSyslogFlood(ctx, tool_arguments, &tool_failure),
                99 => @import("tools/tools.zig").runTelnetClient(ctx, tool_arguments, &tool_failure),
                100 => @import("tools/tools.zig").runTelnetExec(ctx, tool_arguments, &tool_failure),
                101 => @import("tools/tools.zig").runTelnetBrute(ctx, tool_arguments, &tool_failure),
                102 => @import("tools/tools.zig").runDnsQuery(ctx, tool_arguments, &tool_failure),
                103 => @import("tools/tools.zig").runDnsBindVersion(ctx, tool_arguments, &tool_failure),
                104 => @import("tools/tools.zig").runDnsFixed(ctx, tool_arguments, &tool_failure),
                105 => @import("tools/tools.zig").runDnsAnswer(ctx, tool_arguments, &tool_failure),
                106 => @import("tools/tools.zig").runSmtpSend(ctx, tool_arguments, &tool_failure),
                107 => @import("tools/tools.zig").runNntpPost(ctx, tool_arguments, &tool_failure),
                108 => @import("tools/tools.zig").runNntpList(ctx, tool_arguments, &tool_failure),
                109 => @import("tools/tools.zig").runNntpGet(ctx, tool_arguments, &tool_failure),
                110 => @import("tools/tools.zig").runEthBridge(ctx, tool_arguments, &tool_failure),
                111 => @import("tools/tools.zig").runFtpLs(ctx, tool_arguments, &tool_failure),
                112 => @import("tools/tools.zig").runFtpGet(ctx, tool_arguments, &tool_failure),
                113 => @import("tools/tools.zig").runFtpPut(ctx, tool_arguments, &tool_failure),
                114 => @import("tools/tools.zig").runFtpRm(ctx, tool_arguments, &tool_failure),
                115 => @import("tools/tools.zig").runFtpGetDir(ctx, tool_arguments, &tool_failure),
                116 => @import("tools/tools.zig").runFtpPutDir(ctx, tool_arguments, &tool_failure),
                117 => @import("tools/tools.zig").runFtpRmDir(ctx, tool_arguments, &tool_failure),
                118 => @import("tools/tools.zig").runHttpGet(ctx, tool_arguments, &tool_failure),
                119 => @import("tools/tools.zig").runHttpHead(ctx, tool_arguments, &tool_failure),
                120 => @import("tools/tools.zig").runHttpPost(ctx, tool_arguments, &tool_failure),
                121 => @import("tools/tools.zig").runHttpPut(ctx, tool_arguments, &tool_failure),
                122 => @import("tools/tools.zig").runHttpDelete(ctx, tool_arguments, &tool_failure),
                123 => @import("tools/tools.zig").runHttpTrace(ctx, tool_arguments, &tool_failure),
                124 => @import("tools/tools.zig").runHttpOptions(ctx, tool_arguments, &tool_failure),
                125 => @import("tools/tools.zig").runHttpServer(ctx, tool_arguments, &tool_failure),
                126 => @import("tools/tools.zig").runRemadmHttp(ctx, tool_arguments, &tool_failure),
                136 => @import("tools/tools.zig").runWebGet(ctx, tool_arguments, &tool_failure),
                148 => @import("tools/tools.zig").runPingNsolic(ctx, tool_arguments, &tool_failure),
                149 => @import("tools/tools.zig").runPingNsolicEth(ctx, tool_arguments, &tool_failure),
                150 => @import("tools/tools.zig").runScanNsolic(ctx, tool_arguments, &tool_failure),
                151 => @import("tools/tools.zig").runScanNsolicEth(ctx, tool_arguments, &tool_failure),
                152 => @import("tools/tools.zig").runIrcClient(ctx, tool_arguments, &tool_failure),
                153 => @import("tools/tools.zig").runIrcList(ctx, tool_arguments, &tool_failure),
                154 => @import("tools/tools.zig").runIrcListen(ctx, tool_arguments, &tool_failure),
                155 => @import("tools/tools.zig").runPerfTcpServer(ctx, tool_arguments, &tool_failure),
                156 => @import("tools/tools.zig").runPerfTcpClient(ctx, tool_arguments, &tool_failure),
                157 => @import("tools/tools.zig").runPerfUdpServer(ctx, tool_arguments, &tool_failure),
                158 => @import("tools/tools.zig").runPerfUdpClient(ctx, tool_arguments, &tool_failure),
                183 => @import("tools/tools.zig").runTcpRelay(ctx, tool_arguments, &tool_failure),
                184 => @import("tools/tools.zig").runUdpRelay(ctx, tool_arguments, &tool_failure),
                185 => @import("tools/tools.zig").runTcpMulRelay(ctx, tool_arguments, &tool_failure),
                159 => @import("tools/tools.zig").runSnmpGet(ctx, tool_arguments, &tool_failure),
                160 => @import("tools/tools.zig").runSnmpWalk(ctx, tool_arguments, &tool_failure),
                161 => @import("tools/tools.zig").runSnmpTrap(ctx, tool_arguments, &tool_failure),
                162 => @import("tools/tools.zig").runSnmpTrap2(ctx, tool_arguments, &tool_failure),
                163 => @import("tools/tools.zig").runSnmpInform(ctx, tool_arguments, &tool_failure),
                164 => @import("tools/tools.zig").runSnmpSet(ctx, tool_arguments, &tool_failure),
                140 => @import("tools/tools.zig").runSpoofEthIp6(ctx, tool_arguments, &tool_failure),
                141 => @import("tools/tools.zig").runSpoofEthIp6Udp(ctx, tool_arguments, &tool_failure),
                142 => @import("tools/tools.zig").runSpoofEthIp6Tcp(ctx, tool_arguments, &tool_failure),
                143 => @import("tools/tools.zig").runSpoofEthIp6Icmp6(ctx, tool_arguments, &tool_failure),
                144 => @import("tools/tools.zig").runSpoofIp6(ctx, tool_arguments, &tool_failure),
                145 => @import("tools/tools.zig").runSpoofIp6Udp(ctx, tool_arguments, &tool_failure),
                146 => @import("tools/tools.zig").runSpoofIp6Tcp(ctx, tool_arguments, &tool_failure),
                147 => @import("tools/tools.zig").runSpoofIp6Icmp6(ctx, tool_arguments, &tool_failure),
                127 => @import("tools/tools.zig").runFileXor(ctx, tool_arguments, &tool_failure),
                128 => @import("tools/tools.zig").runFileSplit(ctx, tool_arguments, &tool_failure),
                129 => @import("tools/tools.zig").runFileJoin(ctx, tool_arguments, &tool_failure),
                130 => @import("tools/tools.zig").runFtpBrute(ctx, tool_arguments, &tool_failure),
                131 => @import("tools/tools.zig").runHttpBrute(ctx, tool_arguments, &tool_failure),
                132 => @import("tools/tools.zig").runHttpProxyBrute(ctx, tool_arguments, &tool_failure),
                133 => @import("tools/tools.zig").runUrlConvert(ctx, tool_arguments, &tool_failure),
                134 => @import("tools/tools.zig").runHtmlUrls(ctx, tool_arguments, &tool_failure),
                135 => @import("tools/tools.zig").runHtmlAbs(ctx, tool_arguments, &tool_failure),
                137 => @import("tools/tools.zig").runSpiderConfSample(ctx, tool_arguments, &tool_failure),
                138 => @import("tools/tools.zig").runSpiderConf(ctx, tool_arguments, &tool_failure),
                139 => @import("tools/tools.zig").runSpiderFull(ctx, tool_arguments, &tool_failure),
                165 => @import("tools/tools.zig").runTftpGet(ctx, tool_arguments, &tool_failure),
                166 => @import("tools/tools.zig").runTftpPut(ctx, tool_arguments, &tool_failure),
                167 => @import("tools/tools.zig").runTftpServer(ctx, tool_arguments, &tool_failure),
                168 => @import("tools/tools.zig").runFtpServer(ctx, tool_arguments, &tool_failure),
                169 => @import("tools/tools.zig").runNetConfSimple(ctx, tool_arguments, &tool_failure),
                170 => @import("tools/tools.zig").runTelnetServer(ctx, tool_arguments, &tool_failure),
                171 => @import("tools/tools.zig").runDhcpClient(ctx, tool_arguments, &tool_failure),
                172 => @import("tools/tools.zig").runNntpRange(ctx, tool_arguments, &tool_failure),
                173 => @import("tools/tools.zig").runNntpOver(ctx, tool_arguments, &tool_failure),
                174 => @import("tools/tools.zig").runFtpGetMd5(ctx, tool_arguments, &tool_failure),
                175 => @import("tools/tools.zig").runWebGetMd5(ctx, tool_arguments, &tool_failure),
                176 => @import("tools/tools.zig").runTftpGetMd5(ctx, tool_arguments, &tool_failure),
                177 => @import("tools/tools.zig").runSmtpProbe(ctx, tool_arguments, &tool_failure),
                178 => @import("tools/tools.zig").runIrcProbe(ctx, tool_arguments, &tool_failure),
                179 => @import("tools/tools.zig").runDhcpInform(ctx, tool_arguments, &tool_failure),
                180 => @import("tools/tools.zig").runSntpClient(ctx, tool_arguments, &tool_failure),
                181 => @import("tools/tools.zig").runSntpServer(ctx, tool_arguments, &tool_failure),
                182 => @import("tools/tools.zig").runWebSize(ctx, tool_arguments, &tool_failure),
                186 => @import("tools/tools.zig").runSleepMs(ctx, tool_arguments, &tool_failure),
                187 => @import("tools/tools.zig").runDatetime(ctx, tool_arguments, &tool_failure),
                188 => @import("tools/tools.zig").runSyslogServer(ctx, tool_arguments, &tool_failure),
                189 => @import("tools/tools.zig").runSmtpServer(ctx, tool_arguments, &tool_failure),
                190 => @import("tools/tools.zig").runCoffee(ctx, tool_arguments, &tool_failure),
                191 => @import("tools/tools.zig").runGenPassword(ctx, tool_arguments, &tool_failure),
                192 => @import("tools/tools.zig").runSpoofSampleSsrr(ctx, tool_arguments, &tool_failure),
                193 => @import("tools/tools.zig").runIdentQuery(ctx, tool_arguments, &tool_failure),
                194 => @import("tools/tools.zig").runIdentProbe(ctx, tool_arguments, &tool_failure),
                195 => @import("tools/tools.zig").runIdentServer(ctx, tool_arguments, &tool_failure),
                196 => @import("tools/tools.zig").runWhois(ctx, tool_arguments, &tool_failure),
                197 => @import("tools/tools.zig").runWhoisGuess(ctx, tool_arguments, &tool_failure),
                198 => @import("tools/tools.zig").runSmbShares(ctx, tool_arguments, &tool_failure),
                199 => @import("tools/tools.zig").runSmbMkdir(ctx, tool_arguments, &tool_failure),
                200 => @import("tools/tools.zig").runSmbRmdir(ctx, tool_arguments, &tool_failure),
                201 => @import("tools/tools.zig").runSmbMvDir(ctx, tool_arguments, &tool_failure),
                202 => @import("tools/tools.zig").runSmbLs(ctx, tool_arguments, &tool_failure),
                203 => @import("tools/tools.zig").runSmbRm(ctx, tool_arguments, &tool_failure),
                204 => @import("tools/tools.zig").runSmbMv(ctx, tool_arguments, &tool_failure),
                205 => @import("tools/tools.zig").runSmbGet(ctx, tool_arguments, &tool_failure),
                206 => @import("tools/tools.zig").runSmbPut(ctx, tool_arguments, &tool_failure),
                207 => @import("tools/tools.zig").runSmbGetDir(ctx, tool_arguments, &tool_failure),
                208 => @import("tools/tools.zig").runSmbPutDir(ctx, tool_arguments, &tool_failure),
                209 => @import("tools/tools.zig").runSmbRmDir(ctx, tool_arguments, &tool_failure),
                210 => @import("tools/tools.zig").runSpiderDir(ctx, tool_arguments, &tool_failure),
                211 => @import("tools/tools.zig").runSpiderFileToUrl(ctx, tool_arguments, &tool_failure),
                212 => @import("tools/tools.zig").runSpiderUrlToFile(ctx, tool_arguments, &tool_failure),
                214 => @import("tools/tools.zig").runTraceMap(ctx, tool_arguments, &tool_failure),
                215 => @import("tools/tools.zig").runTraceMapEth(ctx, tool_arguments, &tool_failure),
                216 => @import("tools/tools.zig").runBeep(ctx, tool_arguments, &tool_failure),
                217 => @import("tools/tools.zig").runSmbServer(ctx, tool_arguments, &tool_failure),
                218 => @import("tool218.zig").runTool218(ctx, tool_arguments, &tool_failure),
                219 => @import("tools/tools.zig").runFileHash(ctx, tool_arguments, &tool_failure),
                220 => @import("tools/tools.zig").runFileB64Enc(ctx, tool_arguments, &tool_failure),
                221 => @import("tools/tools.zig").runFileB64Dec(ctx, tool_arguments, &tool_failure),
                222 => @import("tools/tools.zig").runHtmlUnlinkLocal(ctx, tool_arguments, &tool_failure),
                223 => @import("tools/tools.zig").runSmtpFwd(ctx, tool_arguments, &tool_failure),
                else => @import("tools/tools.zig").runIpList(ctx, tool_arguments, &tool_failure),
            };
            const text = result catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    try ctx.stderr.writeAll("nz: ");
                    try tool_failure.write(ctx.stderr);
                    try ctx.stderr.writeByte('\n');
                    return 1;
                },
            };
            if (text.len > 0) {
                try ctx.stdout.print("{s}\n", .{text});
            }
            return 0;
        },
        else => {
            try ctx.stderr.print("nz: tool {d} ({s}) is registered but not implemented yet\n", .{ entry.id, entry.suggested_name });
            return 2;
        },
    }
}

fn argvOf(comptime parts: []const []const u8) []const []const u8 {
    return comptime blk: {
        var result: []const []const u8 = &.{"nz"};
        for (parts) |part| result = result ++ &[_][]const u8{part};
        break :blk result;
    };
}

const harness = @import("test_harness.zig");
const nz_arg = @import("nz_arg");
const memfmt = @import("memfmt.zig");

// spec `dispatch_numeric_eq_named`
test "dispatch_numeric_eq_named" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const by_id = try dispatch(argvOf(&.{"0"}), null);
    const by_name = try dispatch(argvOf(&.{"gui-info"}), null);
    try std.testing.expect(by_id == .run);
    try std.testing.expect(by_name == .run);
    try std.testing.expectEqual(by_id.run.entry.id, by_name.run.entry.id);
    try std.testing.expectEqualStrings("gui-info", by_id.run.entry.suggested_name);
    try std.testing.expectEqual(by_id.run.tool_arguments.len, by_name.run.tool_arguments.len);
}

// spec `dispatch_unknown_id_fails`
test "dispatch_unknown_id_fails" {
    var failure: cli_mod.Fail = .none;
    try std.testing.expectError(DispatchError.UnknownTool, dispatch(argvOf(&.{"224"}), &failure));
    const id_text = try failure.renderAlloc(std.testing.allocator);
    defer std.testing.allocator.free(id_text);
    try std.testing.expectEqualStrings("unknown tool: 224", id_text);
    try std.testing.expectError(DispatchError.UnknownTool, dispatch(argvOf(&.{"no-such-tool"}), &failure));
}

// spec `registry_stdin_backspace_lists`
test "registry_stdin_backspace_lists" {
    try std.testing.expectEqualSlices(u32, &.{ 7, 14, 87, 88, 89, 90, 99, 152, 171 }, stdinToolIds());
    try std.testing.expectEqualSlices(u32, &.{ 138, 139, 210 }, backspaceToolIds());
}

// spec `registry_visibility_zero_and_218`
test "registry_visibility_zero_and_218" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const catalog = try formatCatalog(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(u8, catalog, "gui-info") == null);
    try std.testing.expect(std.mem.indexOf(u8, catalog, "internal-validation") != null);
    for (TOOL_ENTRIES) |entry| {
        if (entry.id == 0) {
            try std.testing.expectEqual(PublishKind.hidden, entry.publish);
        }
        if (entry.id == 218) {
            try std.testing.expectEqual(PublishKind.release, entry.publish);
        }
    }
}

// spec `t218_informational_entry`
test "t218_informational_entry" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const by_id = try dispatch(argvOf(&.{"218"}), null);
    const by_name = try dispatch(argvOf(&.{"internal-validation"}), null);
    try std.testing.expect(by_id == .run);
    try std.testing.expect(by_name == .run);
    try std.testing.expectEqual(@as(u32, 218), by_id.run.entry.id);
    try std.testing.expectEqual(by_id.run.entry.id, by_name.run.entry.id);

    var failure: cli_mod.Fail = .none;
    const code = try invokeTool(&t.ctx, by_id.run.entry, &.{}, &failure);
    try std.testing.expectEqual(@as(i32, 0), code);
    const output = t.stdoutText();
    try std.testing.expect(std.mem.indexOf(u8, output, "No tests were executed.") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "24-group coverage map (11 direct, 8 related, 5 gaps)") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "smb/winauthntlmv2 [direct]") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "mimetypes/mimetypes [gap]") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "spec/netwox/info/218.md") != null);
}

// spec `t218_help_parses`
test "t218_help_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const entry = lookupById(218).?;
    var failure: cli_mod.Fail = .none;
    const code = try invokeTool(&t.ctx, entry, &.{"--help"}, &failure);
    try std.testing.expectEqual(@as(i32, 0), code);
    const output = t.stdoutText();
    try std.testing.expect(std.mem.startsWith(u8, output, "nz 218|-|internal-validation [--help]"));
    try std.testing.expect(std.mem.indexOf(u8, output, "No tests were executed.") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "url/urllocal [related]") != null);

    const t_help2 = try harness.TestHarness.init();
    defer t_help2.deinit();
    const help2_code = try invokeTool(&t_help2.ctx, entry, &.{"--help2"}, &failure);
    try std.testing.expectEqual(@as(i32, 0), help2_code);
    try std.testing.expect(std.mem.startsWith(u8, t_help2.stdoutText(), "nz 218|-|internal-validation [--help]"));
}

// spec `t218_listed_in_tools`
test "t218_listed_in_tools" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const catalog = try formatCatalog(t.ctx.allocator);
    try std.testing.expect(std.mem.indexOf(
        u8,
        catalog,
        "\n  218  Netwox internal validation suite  (internal-validation)",
    ) != null);

    const tree = try buildSearchTree(t.ctx.allocator);
    var found = false;
    for (tree) |node| {
        if (std.mem.eql(u8, node.id, "info-netw")) {
            found = containsTool(node.child_tools, 218);
        }
    }
    try std.testing.expect(found);
}

// spec `t218_schema_present`
test "t218_schema_present" {
    const tool_schemas = @import("tool_schemas.zig");
    const schema = tool_schemas.schemaForTool(218) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 0), schema.specs.len);
}

// Search 树含分类与交叉挂载（非 main 平铺）
test "registry_search_tree_has_categories" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const tree = try buildSearchTree(t.ctx.allocator);
    try std.testing.expectEqualStrings("main", tree[0].id);
    var info_local_hit = false;
    var ping_hit = false;
    var main_info_hit = false;
    for (tree) |node| {
        if (std.mem.eql(u8, node.id, "info-local")) {
            info_local_hit = containsTool(node.child_tools, 1);
        }
        if (std.mem.eql(u8, node.id, "ping")) {
            ping_hit = containsTool(node.child_tools, 49);
        }
        if (std.mem.eql(u8, node.id, "main")) {
            for (node.child_categories) |child| {
                if (std.mem.eql(u8, child, "info")) main_info_hit = true;
            }
        }
    }
    for (DEFERRED_TOOL_IDS) |deferred| {
        var found = false;
        for (tree) |node| {
            if (containsTool(node.child_tools, deferred)) {
                found = true;
                break;
            }
        }
        try std.testing.expectEqual(
            build_options.enable_deferred_tools,
            found,
        );
    }
    try std.testing.expect(info_local_hit);
    try std.testing.expect(ping_hit);
    try std.testing.expect(main_info_hit);
}

fn containsTool(tools_list: []const u32, id: u32) bool {
    for (tools_list) |item| {
        if (item == id) return true;
    }
    return false;
}

// spec `registry_omits_deferred_by_default`
test "registry_omits_deferred_by_default" {
    for (DEFERRED_TOOL_IDS) |id| {
        try std.testing.expectEqual(
            build_options.enable_deferred_tools,
            lookupById(id) != null,
        );
    }
    for (TOOL_ENTRIES) |entry| {
        try std.testing.expect(entry.publish != .deferred);
    }
    try std.testing.expect(lookupByName("gui-info") != null);
}

test "catalog_request_on_empty_or_help" {
    const only_program = try dispatch(&.{"nz"}, null);
    try std.testing.expect(only_program == .catalog);
    const with_help = try dispatch(argvOf(&.{"--help"}), null);
    try std.testing.expect(with_help == .catalog);
}

// spec `bool_triple_parses`
test "bool_triple_parses" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const schema = @import("tool_schemas.zig").tool0Schema();
    const on = try nz_arg.parse(t.ctx.allocator, t.ctx.io, &schema, &.{"-t"}, .cli, null);
    try std.testing.expect(on.parsed.getBool('t') == true);
    try std.testing.expect(on.parsed.isset('t'));

    const off = try nz_arg.parse(t.ctx.allocator, t.ctx.io, &schema, &.{"+t"}, .cli, null);
    try std.testing.expect(off.parsed.getBool('t') == false);
    try std.testing.expect(off.parsed.isset('t'));

    const no = try nz_arg.parse(t.ctx.allocator, t.ctx.io, &schema, &.{"--no-tools"}, .cli, null);
    try std.testing.expect(no.parsed.getBool('t') == false);
    try std.testing.expect(no.parsed.isset('t'));
}

// spec `help_and_help2_flags_exist`
test "help_and_help2_flags_exist" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    const schema = @import("tool_schemas.zig").tool0Schema();
    const help = try nz_arg.parse(t.ctx.allocator, t.ctx.io, &schema, &.{"--help"}, .cli, null);
    try std.testing.expectEqual(false, help.help.include_advanced);
    const help2 = try nz_arg.parse(t.ctx.allocator, t.ctx.io, &schema, &.{"--help2"}, .cli, null);
    try std.testing.expectEqual(true, help2.help.include_advanced);
}

// 已实现编号不得命中「registered but not implemented」桩路径。
test "implemented_tool_ids_do_not_hit_stub" {
    const t = try harness.TestHarness.init();
    defer t.deinit();
    for (IMPLEMENTED_TOOL_IDS) |id| {
        const entry = lookupById(id) orelse {
            if (!build_options.enable_deferred_tools and
                containsTool(DEFERRED_TOOL_IDS, id))
            {
                continue;
            }
            return error.TestUnexpectedResult;
        };
        var failure: cli_mod.Fail = .none;
        // 工具 0/7–11/125/126/167/168/181/188/195/217 传 --help（无参会开真实通道）。
        const would_block = (id >= 7 and id <= 11) or id == 181 or
            id == 125 or id == 126 or id == 167 or id == 168 or id == 188 or id == 195 or
            id == 217 or id == 170 or containsTool(DEFERRED_TOOL_IDS, id);
        const args: []const []const u8 = if (id == 0 or would_block) &.{"--help"} else &.{};
        const code = try invokeTool(&t.ctx, entry, args, &failure);
        // 桩路径的特征码是 2；非 2 即接通了真实工具（退出码语义归各工具测试）。
        try std.testing.expect(code != 2);
    }
}

// 每个已实现工具必须已挂载参数 schema。
test "implemented_tools_have_schemas" {
    const tool_schemas = @import("tool_schemas.zig");
    for (IMPLEMENTED_TOOL_IDS) |id| {
        try std.testing.expect(tool_schemas.schemaForTool(id) != null);
    }
}

// spec `t007_stdin_flag_in_tool0`：登记 stdin 含 7
test "t007_stdin_flag_in_tool0" {
    try std.testing.expect(std.mem.indexOfScalar(u32, stdinToolIds(), 7) != null);
}
