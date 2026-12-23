const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const require_privileged_tests = b.option(
        bool,
        "require-privileged-tests",
        "Fail instead of skipping privileged real-path tests",
    ) orelse false;

    const mod = b.addModule("nz_net", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        // system_inventory 走 libc getifaddrs。
        .link_libc = target.result.os.tag == .macos,
    });
    const build_options = b.addOptions();
    build_options.addOption(
        bool,
        "require_privileged_tests",
        require_privileged_tests,
    );
    mod.addOptions("build_options", build_options);

    const mod_tests = b.addTest(.{
        .root_module = mod,
    });
    const run_mod_tests = b.addRunArtifact(mod_tests);

    const test_step = b.step("test", "Run nz_net tests");
    test_step.dependOn(&run_mod_tests.step);
}
