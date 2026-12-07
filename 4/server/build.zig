const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const ztls = b.dependency("ztls", .{ 
            .target = target,
            .optimize = optimize,
    });

    const zig_time = b.dependency("zig-time", .{});

    const iot_server = b.addModule("iot_server", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{
                .name = "ztls",
                .module = ztls.module("ztls"),
            },
            .{
                .name = "zig-time",
                .module = zig_time.module("zig-time"),
            },
        },
    });

    const zio = b.dependency("zio", .{
        .target = target,
        .optimize = optimize,
    });

    const exe = b.addExecutable(.{
        .name = "iot_server",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{
                    .name = "zio",
                    .module = zio.module("zio"),
                },
                .{ 
                    .name = "iot_server", 
                    .module = iot_server, 
                },
            },
        }),
    });
    exe.root_module.addAnonymousImport("root_certificate.der", .{
        .root_source_file = b.path("resources/cert.der"),
    });

    b.installArtifact(exe);

    const run_step = b.step("run", "Run the app");

    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);

    run_cmd.step.dependOn(b.getInstallStep());

    run_cmd.addPassthruArgs();

    const mod_tests = b.addTest(.{
        .root_module = iot_server,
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
