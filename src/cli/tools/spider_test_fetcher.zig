//! Spider CLI 回放测试用的固定响应 fetcher。

const std = @import("std");
const nz_net = @import("nz_net");
const spider = nz_net.net.spider;

/// 预置的单 URL 抓取响应。
pub const FakeResponse = struct {
    url: []const u8,
    content_type: []const u8 = "text/html",
    body: []const u8,
    status_code: u16 = 200,
};

/// 按 URL 返回预置响应并记录请求顺序。
pub const FakeFetcher = struct {
    record_allocator: std.mem.Allocator,
    responses: []const FakeResponse,
    requested: std.ArrayList([]const u8) = .empty,

    /// 释放请求记录。
    pub fn deinit(self: *FakeFetcher) void {
        for (self.requested.items) |url|
            self.record_allocator.free(url);
        self.requested.deinit(self.record_allocator);
    }

    /// 返回匹配 URL 的响应；未配置时返回不可用。
    pub fn fetch(
        self: *FakeFetcher,
        request_allocator: std.mem.Allocator,
        url_text: []const u8,
    ) nz_net.err.Error!spider.Fetched {
        const recorded = self.record_allocator.dupe(
            u8,
            url_text,
        ) catch return error.OutOfMemory;
        self.requested.append(
            self.record_allocator,
            recorded,
        ) catch {
            self.record_allocator.free(recorded);
            return error.OutOfMemory;
        };
        for (self.responses) |response| {
            if (!std.mem.eql(u8, response.url, url_text)) continue;
            const content_type = request_allocator.dupe(
                u8,
                response.content_type,
            ) catch return error.OutOfMemory;
            errdefer request_allocator.free(content_type);
            const body = request_allocator.dupe(
                u8,
                response.body,
            ) catch return error.OutOfMemory;
            return .{
                .status_code = response.status_code,
                .content_type = content_type,
                .body = body,
            };
        }
        return error.NotAvailable;
    }
};
