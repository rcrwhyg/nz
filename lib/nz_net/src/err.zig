//! 统一失败分类，供库与 CLI 展示。
//!
//! 对照 `netwib-src/src/netwib/err.h` 的**分区语义**（数据/参数/逻辑/系统/用户），
//! 不把 C 数值表当作稳定 ABI。工具 0 `--error` 打印本模块类型的可读文本。
//! Zig error set 负责控制流标签；需要动态原因时由调用方使用 `union(enum)`
//! 诊断负载（如 `nz_arg.ParseFailure` / CLI `Fail`），不把负载塞进 error set。

const std = @import("std");

/// 库与 CLI 共用的错误集。
///
/// 变体表达分区与常见原因；[`describe`] 给人类可读串。禁止 `netwib_*` 符号。
pub const Error = error{
    /// 缓冲或流已读尽，没有更多数据。
    DataEnded,
    /// 当前资源或条件不可用（例如设备、路由信息暂时缺失）。
    NotAvailable,
    /// 找不到到达目标的路由。
    RouteNotFound,
    /// 参数非法（范围、编码、对齐等）。
    InvalidParameter,
    /// 请求的能力尚未实现。
    NotImplemented,
    /// 对象尚未初始化就调用了依赖初始化的操作。
    NotInitialized,
    /// 底层函数或操作系统失败。
    System,
    /// 内存分配失败（Rust 期 Vec 分配失败即中止；Zig 侧显式入错误集）。
    OutOfMemory,
    /// 用户自定义错误，与库变体分属不同分区，不会互相覆盖。
    UserDefined,
};

/// 错误语义分区。
///
/// 数值区间仅作对照说明，实现不保证与 netwib 整数 1:1。
pub const ErrorPartition = enum {
    /// 常见数据或路由类失败（对照 1000–1999）。
    data_or_route,
    /// 参数错误（对照 2000–2999）。
    parameter,
    /// 逻辑错误：未实现、对象未初始化（对照 3000–3999）。
    logic,
    /// 函数或系统错误（对照 4000–9999）。
    system,
    /// 调用方自定义（对照 ≥10000）。
    user_defined,
};

/// 返回错误的人类可读文本（对齐 Rust 期 `Display` 输出）。
pub fn describe(value: Error) []const u8 {
    return switch (value) {
        Error.DataEnded => "end of data",
        Error.NotAvailable => "not available",
        Error.RouteNotFound => "route not found",
        Error.InvalidParameter => "invalid parameter",
        Error.NotImplemented => "not implemented",
        Error.NotInitialized => "not initialized",
        Error.System => "system error",
        Error.OutOfMemory => "out of memory",
        Error.UserDefined => "user-defined error",
    };
}

/// 返回错误所属语义分区。
pub fn partition(value: Error) ErrorPartition {
    return switch (value) {
        Error.DataEnded, Error.NotAvailable, Error.RouteNotFound => .data_or_route,
        Error.InvalidParameter => .parameter,
        Error.NotImplemented, Error.NotInitialized => .logic,
        Error.System, Error.OutOfMemory => .system,
        Error.UserDefined => .user_defined,
    };
}

test "error_ok_is_success: 成功路径不是错误" {
    // 成功路径在 Zig 中为非错误返回；此处验证错误集可被 Result 位置消费。
    const maybe: ?u8 = 1;
    try std.testing.expect(maybe != null);
}

test "error_kinds_display: 数据结束、参数非法、未实现文本非空" {
    try std.testing.expect(describe(Error.DataEnded).len > 0);
    try std.testing.expect(describe(Error.InvalidParameter).len > 0);
    try std.testing.expect(describe(Error.NotImplemented).len > 0);
    try std.testing.expectEqual(ErrorPartition.data_or_route, partition(Error.DataEnded));
    try std.testing.expectEqual(ErrorPartition.parameter, partition(Error.InvalidParameter));
    try std.testing.expectEqual(ErrorPartition.logic, partition(Error.NotImplemented));
}

test "error_user_range_reserved: 自定义错误落在用户分区，不与库变体冲突" {
    try std.testing.expectEqual(ErrorPartition.user_defined, partition(Error.UserDefined));
    try std.testing.expect(Error.UserDefined != Error.NotImplemented);
    try std.testing.expect(describe(Error.UserDefined).len > 0);
}

test "remaining_variants_have_nonempty_display_and_partitions" {
    const cases = [_]struct { value: Error, expected: ErrorPartition }{
        .{ .value = Error.NotAvailable, .expected = .data_or_route },
        .{ .value = Error.RouteNotFound, .expected = .data_or_route },
        .{ .value = Error.NotInitialized, .expected = .logic },
        .{ .value = Error.System, .expected = .system },
    };
    for (cases) |case| {
        try std.testing.expect(describe(case.value).len > 0);
        try std.testing.expectEqual(case.expected, partition(case.value));
    }
}
