const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const enable_deferred_tools = b.option(
        bool,
        "enable-deferred-tools",
        "Expose explicitly authorized netaudit/bruteforce tools (default: false)",
    ) orelse false;
    const enable_compat_profile = b.option(
        bool,
        "enable-compat-profile",
        "Compile the explicit phase-1 compatibility profile (default: true; exits after M3)",
    ) orelse true;
    const build_options = b.addOptions();
    build_options.addOption(bool, "enable_deferred_tools", enable_deferred_tools);
    build_options.addOption(bool, "enable_compat_profile", enable_compat_profile);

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
        .link_libc = target.result.os.tag == .macos,
    });
    exe_mod.addImport("nz_net", nz_net_mod);
    exe_mod.addImport("nz_arg", nz_arg_mod);
    exe_mod.addOptions("build_options", build_options);

    const exe = b.addExecutable(.{
        .name = "nz",
        .root_module = exe_mod,
    });
    b.installArtifact(exe);

    const lib_mod = b.addModule("nz", .{
        .root_source_file = b.path("src/cli.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = target.result.os.tag == .macos,
    });
    lib_mod.addImport("nz_net", nz_net_mod);
    lib_mod.addImport("nz_arg", nz_arg_mod);
    lib_mod.addOptions("build_options", build_options);

    const lib_tests = b.addTest(.{ .root_module = lib_mod });
    const run_lib_tests = b.addRunArtifact(lib_tests);

    const exe_tests = b.addTest(.{ .root_module = exe_mod });
    const run_exe_tests = b.addRunArtifact(exe_tests);

    const test_step = b.step("test", "Run nz CLI tests");
    test_step.dependOn(&run_lib_tests.step);
    test_step.dependOn(&run_exe_tests.step);

    // 基准：默认 ReleaseFast（计时无意义于 Debug）；harness 自检归入 test。
    // 基准的依赖单独按 fast 实例化——复用上面 Debug 的 nz_net_mod 会测到
    // Debug 库代码，数字失真。
    const bench_optimize = b.option(
        std.builtin.Optimize,
        "bench-optimize",
        "Optimization mode for the bench executable (default ReleaseFast)",
    ) orelse .fast;
    const bench_nz_net_mod = b.dependency("nz_net", .{
        .target = target,
        .optimize = bench_optimize,
    }).module("nz_net");
    const bench_nz_arg_mod = b.dependency("nz_arg", .{
        .target = target,
        .optimize = bench_optimize,
    }).module("nz_arg");
    const bench_mod = b.createModule(.{
        .root_source_file = b.path("bench/main.zig"),
        .target = target,
        .optimize = bench_optimize,
        .link_libc = target.result.os.tag == .macos,
    });
    bench_mod.addImport("nz_net", bench_nz_net_mod);
    bench_mod.addImport("nz_arg", bench_nz_arg_mod);
    const bench_tests = b.addTest(.{ .root_module = bench_mod });
    const run_bench_tests = b.addRunArtifact(bench_tests);
    test_step.dependOn(&run_bench_tests.step);

    const bench_exe = b.addExecutable(.{
        .name = "nz-bench",
        .root_module = bench_mod,
    });
    const run_bench = b.addRunArtifact(bench_exe);
    const bench_step = b.step("bench", "Run benchmarks (ReleaseFast by default)");
    bench_step.dependOn(&run_bench.step);
}
