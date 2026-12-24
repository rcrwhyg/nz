//! 224 个第一阶段工具的现代安全与执行元数据。
//!
//! 表项逐工具固定；模型登记新工具时若未补表项，结构测试会失败。

const std = @import("std");
const contract = @import("contract.zig");
const tool_schemas = @import("tool_schemas.zig");

const ToolSafety = contract.ToolSafety;

const legacy_control = ToolSafety{
    .effects = .{ .filesystem_write = true, .process_control = true, .terminal = true, .waits = true },
    .risk = .medium,
    .target_scopes = .{ .local = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .credential,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const pure = ToolSafety{
    .effects = .{},
    .risk = .low,
    .target_scopes = .{},
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .none,
    .cancellation = .none,
    .requires_explicit_enable = false,
};

const local_read = ToolSafety{
    .effects = .{ .filesystem_read = true },
    .risk = .low,
    .target_scopes = .{ .local = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .metadata,
    .cancellation = .immediate,
    .requires_explicit_enable = false,
};

const net_query = ToolSafety{
    .effects = .{ .network_read = true, .network_write = true },
    .risk = .low,
    .target_scopes = .{ .host = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .metadata,
    .cancellation = .immediate,
    .requires_explicit_enable = false,
};

const file_read = ToolSafety{
    .effects = .{ .filesystem_read = true },
    .risk = .low,
    .target_scopes = .{ .local = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .immediate,
    .requires_explicit_enable = false,
};

const file_write = ToolSafety{
    .effects = .{ .filesystem_read = true, .filesystem_write = true },
    .risk = .low,
    .target_scopes = .{ .local = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .immediate,
    .requires_explicit_enable = false,
};

const secret_output = ToolSafety{
    .effects = .{},
    .risk = .low,
    .target_scopes = .{ .local = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .credential,
    .cancellation = .immediate,
    .requires_explicit_enable = false,
};

const delay = ToolSafety{
    .effects = .{ .waits = true },
    .risk = .low,
    .target_scopes = .{},
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .none,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const sniff = ToolSafety{
    .effects = .{ .network_read = true },
    .risk = .medium,
    .target_scopes = .{ .device = true, .network = true },
    .requires_privileged = true,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const spoof = ToolSafety{
    .effects = .{ .network_write = true },
    .risk = .high,
    .target_scopes = .{ .device = true, .network = true },
    .requires_privileged = true,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const bridge = ToolSafety{
    .effects = .{ .network_read = true, .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .device = true, .network = true },
    .requires_privileged = true,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const probe = ToolSafety{
    .effects = .{ .network_read = true, .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .host = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .metadata,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const probe_raw = ToolSafety{
    .effects = .{ .network_read = true, .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .device = true, .network = true },
    .requires_privileged = true,
    .secrets = &.{},
    .data_sensitivity = .metadata,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const offensive_raw = ToolSafety{
    .effects = .{ .network_read = true, .network_write = true },
    .risk = .critical,
    .target_scopes = .{ .device = true, .network = true },
    .requires_privileged = true,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .cooperative,
    .requires_explicit_enable = true,
};

const net_session = ToolSafety{
    .effects = .{ .network_read = true, .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .host = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const net_auth = ToolSafety{
    .effects = .{ .network_read = true, .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .host = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .credential,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const net_auth_send = ToolSafety{
    .effects = .{ .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .host = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .credential,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const net_server = ToolSafety{
    .effects = .{ .network_read = true, .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .local = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const net_server_file = ToolSafety{
    .effects = .{ .filesystem_write = true, .network_read = true, .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .local = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const net_perf = ToolSafety{
    .effects = .{ .network_read = true, .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .host = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const net_relay = ToolSafety{
    .effects = .{ .network_read = true, .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .local = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const net_down = ToolSafety{
    .effects = .{ .filesystem_write = true, .network_read = true, .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .host = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const net_down_auth = ToolSafety{
    .effects = .{ .filesystem_write = true, .network_read = true, .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .host = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .credential,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const net_up = ToolSafety{
    .effects = .{ .filesystem_read = true, .network_read = true, .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .host = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const net_up_auth = ToolSafety{
    .effects = .{ .filesystem_read = true, .network_read = true, .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .host = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .credential,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const file_server = ToolSafety{
    .effects = .{ .filesystem_read = true, .filesystem_write = true, .network_read = true, .network_write = true },
    .risk = .medium,
    .target_scopes = .{ .local = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const file_server_auth = ToolSafety{
    .effects = .{ .filesystem_read = true, .filesystem_write = true, .network_read = true, .network_write = true },
    .risk = .high,
    .target_scopes = .{ .local = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .credential,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const remadm_server = ToolSafety{
    .effects = .{ .filesystem_write = true, .network_read = true, .network_write = true, .process_control = true },
    .risk = .critical,
    .target_scopes = .{ .local = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .credential,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const remadm_http = ToolSafety{
    .effects = .{ .filesystem_write = true, .network_read = true, .network_write = true, .process_control = true },
    .risk = .high,
    .target_scopes = .{ .local = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .credential,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const remadm_exec = ToolSafety{
    .effects = .{ .network_read = true, .network_write = true, .process_control = true },
    .risk = .high,
    .target_scopes = .{ .host = true, .network = true },
    .requires_privileged = false,
    .secrets = &.{},
    .data_sensitivity = .credential,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const record_spoof = ToolSafety{
    .effects = .{ .filesystem_read = true, .network_write = true },
    .risk = .high,
    .target_scopes = .{ .device = true, .network = true },
    .requires_privileged = true,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

const raw_reply = ToolSafety{
    .effects = .{ .network_read = true, .network_write = true },
    .risk = .high,
    .target_scopes = .{ .device = true, .network = true },
    .requires_privileged = true,
    .secrets = &.{},
    .data_sensitivity = .payload,
    .cancellation = .cooperative,
    .requires_explicit_enable = false,
};

fn withSecrets(base: ToolSafety, secrets: []const []const u8) ToolSafety {
    var copy = base;
    copy.secrets = secrets;
    if (secrets.len > 0) copy.data_sensitivity = .credential;
    return copy;
}

/// 一个工具号及其固定安全元数据。
pub const Entry = struct {
    /// 第一阶段工具号。
    id: u32,
    /// 固定安全与执行元数据。
    safety: ToolSafety,
};

/// 224 项按工具号排列的完整安全元数据表。
pub const entries = [_]Entry{
    .{ .id = 0, .safety = legacy_control },
    .{ .id = 1, .safety = local_read },
    .{ .id = 2, .safety = local_read },
    .{ .id = 3, .safety = net_query },
    .{ .id = 4, .safety = net_query },
    .{ .id = 5, .safety = probe_raw },
    .{ .id = 6, .safety = local_read },
    .{ .id = 7, .safety = sniff },
    .{ .id = 8, .safety = sniff },
    .{ .id = 9, .safety = sniff },
    .{ .id = 10, .safety = sniff },
    .{ .id = 11, .safety = sniff },
    .{ .id = 12, .safety = pure },
    .{ .id = 13, .safety = local_read },
    .{ .id = 14, .safety = record_spoof },
    .{ .id = 15, .safety = file_read },
    .{ .id = 16, .safety = file_write },
    .{ .id = 17, .safety = file_write },
    .{ .id = 18, .safety = file_write },
    .{ .id = 19, .safety = file_write },
    .{ .id = 20, .safety = file_read },
    .{ .id = 21, .safety = pure },
    .{ .id = 22, .safety = pure },
    .{ .id = 23, .safety = pure },
    .{ .id = 24, .safety = local_read },
    .{ .id = 25, .safety = local_read },
    .{ .id = 26, .safety = file_read },
    .{ .id = 27, .safety = file_read },
    .{ .id = 28, .safety = file_write },
    .{ .id = 29, .safety = file_write },
    .{ .id = 30, .safety = file_write },
    .{ .id = 31, .safety = file_write },
    .{ .id = 32, .safety = spoof },
    .{ .id = 33, .safety = spoof },
    .{ .id = 34, .safety = spoof },
    .{ .id = 35, .safety = spoof },
    .{ .id = 36, .safety = spoof },
    .{ .id = 37, .safety = spoof },
    .{ .id = 38, .safety = spoof },
    .{ .id = 39, .safety = spoof },
    .{ .id = 40, .safety = spoof },
    .{ .id = 41, .safety = spoof },
    .{ .id = 42, .safety = spoof },
    .{ .id = 43, .safety = spoof },
    .{ .id = 44, .safety = spoof },
    .{ .id = 45, .safety = spoof },
    .{ .id = 46, .safety = spoof },
    .{ .id = 47, .safety = spoof },
    .{ .id = 48, .safety = spoof },
    .{ .id = 49, .safety = probe },
    .{ .id = 50, .safety = probe_raw },
    .{ .id = 51, .safety = probe },
    .{ .id = 52, .safety = probe_raw },
    .{ .id = 53, .safety = probe },
    .{ .id = 54, .safety = probe_raw },
    .{ .id = 55, .safety = probe },
    .{ .id = 56, .safety = probe_raw },
    .{ .id = 57, .safety = probe },
    .{ .id = 58, .safety = probe_raw },
    .{ .id = 59, .safety = probe },
    .{ .id = 60, .safety = probe_raw },
    .{ .id = 61, .safety = probe },
    .{ .id = 62, .safety = probe_raw },
    .{ .id = 63, .safety = probe },
    .{ .id = 64, .safety = probe_raw },
    .{ .id = 65, .safety = probe },
    .{ .id = 66, .safety = probe_raw },
    .{ .id = 67, .safety = probe },
    .{ .id = 68, .safety = probe_raw },
    .{ .id = 69, .safety = probe },
    .{ .id = 70, .safety = probe_raw },
    .{ .id = 71, .safety = probe_raw },
    .{ .id = 72, .safety = probe_raw },
    .{ .id = 73, .safety = offensive_raw },
    .{ .id = 74, .safety = offensive_raw },
    .{ .id = 75, .safety = offensive_raw },
    .{ .id = 76, .safety = offensive_raw },
    .{ .id = 77, .safety = offensive_raw },
    .{ .id = 78, .safety = offensive_raw },
    .{ .id = 79, .safety = offensive_raw },
    .{ .id = 80, .safety = offensive_raw },
    .{ .id = 81, .safety = offensive_raw },
    .{ .id = 82, .safety = offensive_raw },
    .{ .id = 83, .safety = offensive_raw },
    .{ .id = 84, .safety = offensive_raw },
    .{ .id = 85, .safety = offensive_raw },
    .{ .id = 86, .safety = offensive_raw },
    .{ .id = 87, .safety = net_session },
    .{ .id = 88, .safety = net_session },
    .{ .id = 89, .safety = net_server },
    .{ .id = 90, .safety = net_server },
    .{ .id = 91, .safety = net_server },
    .{ .id = 92, .safety = net_server },
    .{ .id = 93, .safety = withSecrets(remadm_server, &.{"password"}) },
    .{ .id = 94, .safety = withSecrets(remadm_exec, &.{"password"}) },
    .{ .id = 95, .safety = withSecrets(net_down_auth, &.{"password"}) },
    .{ .id = 96, .safety = withSecrets(net_up_auth, &.{"password"}) },
    .{ .id = 97, .safety = net_query },
    .{ .id = 98, .safety = offensive_raw },
    .{ .id = 99, .safety = net_auth },
    .{ .id = 100, .safety = withSecrets(net_auth, &.{"password"}) },
    .{ .id = 101, .safety = withSecrets(offensive_raw, &.{"password-file"}) },
    .{ .id = 102, .safety = net_query },
    .{ .id = 103, .safety = net_query },
    .{ .id = 104, .safety = net_server },
    .{ .id = 105, .safety = raw_reply },
    .{ .id = 106, .safety = net_auth_send },
    .{ .id = 107, .safety = withSecrets(net_auth_send, &.{"pass"}) },
    .{ .id = 108, .safety = withSecrets(net_query, &.{"pass"}) },
    .{ .id = 109, .safety = withSecrets(net_down_auth, &.{"pass"}) },
    .{ .id = 110, .safety = bridge },
    .{ .id = 111, .safety = withSecrets(net_auth, &.{"pass"}) },
    .{ .id = 112, .safety = withSecrets(net_down_auth, &.{"pass"}) },
    .{ .id = 113, .safety = withSecrets(net_up_auth, &.{"pass"}) },
    .{ .id = 114, .safety = withSecrets(net_auth, &.{"pass"}) },
    .{ .id = 115, .safety = withSecrets(net_up_auth, &.{"pass"}) },
    .{ .id = 116, .safety = withSecrets(net_up_auth, &.{"pass"}) },
    .{ .id = 117, .safety = withSecrets(net_auth, &.{"pass"}) },
    .{ .id = 118, .safety = withSecrets(net_session, &.{"proxy-password"}) },
    .{ .id = 119, .safety = withSecrets(net_session, &.{"proxy-password"}) },
    .{ .id = 120, .safety = withSecrets(net_session, &.{"proxy-password"}) },
    .{ .id = 121, .safety = withSecrets(net_session, &.{"proxy-password"}) },
    .{ .id = 122, .safety = withSecrets(net_session, &.{"proxy-password"}) },
    .{ .id = 123, .safety = withSecrets(net_session, &.{"proxy-password"}) },
    .{ .id = 124, .safety = withSecrets(net_session, &.{"proxy-password"}) },
    .{ .id = 125, .safety = withSecrets(file_server_auth, &.{"password"}) },
    .{ .id = 126, .safety = withSecrets(remadm_http, &.{"password"}) },
    .{ .id = 127, .safety = withSecrets(file_write, &.{"password"}) },
    .{ .id = 128, .safety = file_write },
    .{ .id = 129, .safety = file_write },
    .{ .id = 130, .safety = withSecrets(offensive_raw, &.{"password-file"}) },
    .{ .id = 131, .safety = withSecrets(offensive_raw, &.{ "proxy-password", "password-file" }) },
    .{ .id = 132, .safety = withSecrets(offensive_raw, &.{"password-file"}) },
    .{ .id = 133, .safety = pure },
    .{ .id = 134, .safety = file_read },
    .{ .id = 135, .safety = file_read },
    .{ .id = 136, .safety = withSecrets(net_down_auth, &.{"proxy-password"}) },
    .{ .id = 137, .safety = file_write },
    .{ .id = 138, .safety = net_down },
    .{ .id = 139, .safety = net_down },
    .{ .id = 140, .safety = spoof },
    .{ .id = 141, .safety = spoof },
    .{ .id = 142, .safety = spoof },
    .{ .id = 143, .safety = spoof },
    .{ .id = 144, .safety = spoof },
    .{ .id = 145, .safety = spoof },
    .{ .id = 146, .safety = spoof },
    .{ .id = 147, .safety = spoof },
    .{ .id = 148, .safety = probe },
    .{ .id = 149, .safety = probe_raw },
    .{ .id = 150, .safety = probe },
    .{ .id = 151, .safety = probe_raw },
    .{ .id = 152, .safety = withSecrets(net_auth, &.{"password"}) },
    .{ .id = 153, .safety = withSecrets(net_auth, &.{"password"}) },
    .{ .id = 154, .safety = withSecrets(net_auth, &.{"password"}) },
    .{ .id = 155, .safety = net_perf },
    .{ .id = 156, .safety = net_perf },
    .{ .id = 157, .safety = net_perf },
    .{ .id = 158, .safety = net_perf },
    .{ .id = 159, .safety = withSecrets(net_auth, &.{ "community", "password" }) },
    .{ .id = 160, .safety = withSecrets(net_auth, &.{ "community", "password" }) },
    .{ .id = 161, .safety = withSecrets(net_auth, &.{ "community", "password" }) },
    .{ .id = 162, .safety = withSecrets(net_auth, &.{ "community", "password" }) },
    .{ .id = 163, .safety = withSecrets(net_auth, &.{ "community", "password" }) },
    .{ .id = 164, .safety = withSecrets(net_auth, &.{ "community", "password" }) },
    .{ .id = 165, .safety = net_down },
    .{ .id = 166, .safety = net_up },
    .{ .id = 167, .safety = file_server },
    .{ .id = 168, .safety = withSecrets(file_server_auth, &.{"password"}) },
    .{ .id = 169, .safety = local_read },
    .{ .id = 170, .safety = withSecrets(net_auth, &.{"password"}) },
    .{ .id = 171, .safety = net_session },
    .{ .id = 172, .safety = withSecrets(net_query, &.{"pass"}) },
    .{ .id = 173, .safety = withSecrets(net_query, &.{"pass"}) },
    .{ .id = 174, .safety = withSecrets(net_down_auth, &.{"pass"}) },
    .{ .id = 175, .safety = withSecrets(net_down_auth, &.{"proxy-password"}) },
    .{ .id = 176, .safety = net_down },
    .{ .id = 177, .safety = net_query },
    .{ .id = 178, .safety = withSecrets(net_query, &.{"password"}) },
    .{ .id = 179, .safety = net_session },
    .{ .id = 180, .safety = net_query },
    .{ .id = 181, .safety = net_server },
    .{ .id = 182, .safety = withSecrets(net_query, &.{"proxy-password"}) },
    .{ .id = 183, .safety = net_relay },
    .{ .id = 184, .safety = net_relay },
    .{ .id = 185, .safety = net_relay },
    .{ .id = 186, .safety = delay },
    .{ .id = 187, .safety = pure },
    .{ .id = 188, .safety = net_server_file },
    .{ .id = 189, .safety = file_server_auth },
    .{ .id = 190, .safety = delay },
    .{ .id = 191, .safety = secret_output },
    .{ .id = 192, .safety = spoof },
    .{ .id = 193, .safety = net_query },
    .{ .id = 194, .safety = probe },
    .{ .id = 195, .safety = net_server },
    .{ .id = 196, .safety = net_query },
    .{ .id = 197, .safety = net_query },
    .{ .id = 198, .safety = withSecrets(net_auth, &.{"password"}) },
    .{ .id = 199, .safety = withSecrets(net_auth, &.{"password"}) },
    .{ .id = 200, .safety = withSecrets(net_auth, &.{"password"}) },
    .{ .id = 201, .safety = withSecrets(net_auth, &.{"password"}) },
    .{ .id = 202, .safety = withSecrets(net_auth, &.{"password"}) },
    .{ .id = 203, .safety = withSecrets(net_auth, &.{"password"}) },
    .{ .id = 204, .safety = withSecrets(net_auth, &.{"password"}) },
    .{ .id = 205, .safety = withSecrets(net_down_auth, &.{"password"}) },
    .{ .id = 206, .safety = withSecrets(net_up_auth, &.{"password"}) },
    .{ .id = 207, .safety = withSecrets(net_down_auth, &.{"password"}) },
    .{ .id = 208, .safety = withSecrets(net_up_auth, &.{"password"}) },
    .{ .id = 209, .safety = withSecrets(net_auth, &.{"password"}) },
    .{ .id = 210, .safety = net_down },
    .{ .id = 211, .safety = file_read },
    .{ .id = 212, .safety = net_down },
    .{ .id = 213, .safety = local_read },
    .{ .id = 214, .safety = probe },
    .{ .id = 215, .safety = probe_raw },
    .{ .id = 216, .safety = pure },
    .{ .id = 217, .safety = withSecrets(file_server, &.{"password"}) },
    .{ .id = 218, .safety = pure },
    .{ .id = 219, .safety = file_read },
    .{ .id = 220, .safety = file_write },
    .{ .id = 221, .safety = file_write },
    .{ .id = 222, .safety = file_write },
    .{ .id = 223, .safety = net_auth_send },
};

/// 按第一阶段工具号取固定安全元数据。
pub fn forTool(tool_id: u32) ?ToolSafety {
    for (entries) |entry| {
        if (entry.id == tool_id) return entry.safety;
    }
    return null;
}

test "m1_all_tools_have_security_metadata" {
    try std.testing.expectEqual(@as(usize, 224), entries.len);
    for (0..224) |raw_id| {
        const tool_id: u32 = @intCast(raw_id);
        const safety = forTool(tool_id) orelse {
            std.debug.print("missing safety metadata for tool {d}\n", .{tool_id});
            return error.TestUnexpectedResult;
        };
        try std.testing.expect(safety.risk.text().len > 0);
        try std.testing.expect(safety.data_sensitivity.text().len > 0);
        try std.testing.expect(safety.cancellation.text().len > 0);
        if (safety.secrets.len > 0) {
            try std.testing.expectEqual(contract.DataSensitivity.credential, safety.data_sensitivity);
            const schema = tool_schemas.schemaForTool(tool_id) orelse return error.TestUnexpectedResult;
            for (safety.secrets) |secret_name| {
                var found = false;
                for (schema.specs) |spec| {
                    if (std.mem.eql(u8, spec.long_name, secret_name)) {
                        found = true;
                        break;
                    }
                }
                try std.testing.expect(found);
            }
        }
    }
}
