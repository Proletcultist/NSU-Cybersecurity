const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const ssl_translate_c = b.addTranslateC(.{
        .root_source_file = b.path("src/ssl/c.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    ssl_translate_c.linkSystemLibrary("ssl", .{});
    ssl_translate_c.linkSystemLibrary("crypto", .{});

    const ssl_mod = b.addModule("ssl", .{
        .root_source_file = b.path("src/ssl/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{
                .name = "c",
                .module = ssl_translate_c.createModule(),
            },
        },
    });

    const mod = b.addModule("iot_server", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{
                .name = "ssl",
                .module = ssl_mod,
            },
        },
    });

    const exe = b.addExecutable(.{
        .name = "iot_server",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ 
                    .name = "iot_server", 
                    .module = mod, 
                },
            },
        }),
    });

    b.installArtifact(exe);

    const run_step = b.step("run", "Run the app");

    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);

    run_cmd.step.dependOn(b.getInstallStep());

    run_cmd.addPassthruArgs();

    const mod_tests = b.addTest(.{
        .root_module = mod,
    });

    const run_mod_tests = b.addRunArtifact(mod_tests);

    const exe_tests = b.addTest(.{
        .root_module = exe.root_module,
    });

    const run_exe_tests = b.addRunArtifact(exe_tests);

    const test_step = b.step("test", "Run tests");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_exe_tests.step);
}
