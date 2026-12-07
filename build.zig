const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const nz_net_mod = b.dependency("nz_net", .{
        .target = target,
        .optimize = optimize,
    }).module("nz_net");
    const nz_arg_mod = b.dependency("nz_arg", .{
        .target = target,
        .optimize = optimize,
    }).module("nz_arg");

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    exe_mod.addImport("nz_net", nz_net_mod);
    exe_mod.addImport("nz_arg", nz_arg_mod);

    const exe = b.addExecutable(.{
        .name = "nz",
        .root_module = exe_mod,
    });
    b.installArtifact(exe);

    const lib_mod = b.createModule(.{
        .root_source_file = b.path("src/cli.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    lib_mod.addImport("nz_net", nz_net_mod);
    lib_mod.addImport("nz_arg", nz_arg_mod);

    const lib_tests = b.addTest(.{ .root_module = lib_mod });
    const run_lib_tests = b.addRunArtifact(lib_tests);

    const exe_tests = b.addTest(.{ .root_module = exe_mod });
    const run_exe_tests = b.addRunArtifact(exe_tests);

    const test_step = b.step("test", "Run nz CLI tests");
    test_step.dependOn(&run_lib_tests.step);
    test_step.dependOn(&run_exe_tests.step);
}
