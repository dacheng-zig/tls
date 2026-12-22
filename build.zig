const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const test_filters = b.option(
        []const []const u8,
        "test-filter",
        "Skip tests that do not match any filter",
    ) orelse &.{};

    const tls_mod = b.addModule("tls", .{
        .root_source_file = b.path("src/tls.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Offline unit tests (module internals + RFC 8448 vectors + loopback suite).
    const mod_tests = b.addTest(.{
        .root_module = tls_mod,
        .filters = test_filters,
    });
    const run_mod_tests = b.addRunArtifact(mod_tests);

    const rfc8448_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/rfc8448_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "tls", .module = tls_mod },
            },
        }),
        .filters = test_filters,
    });
    const run_rfc8448_tests = b.addRunArtifact(rfc8448_tests);

    const loopback_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/loopback_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "tls", .module = tls_mod },
            },
        }),
        .filters = test_filters,
    });
    const run_loopback_tests = b.addRunArtifact(loopback_tests);

    const test_step = b.step("test", "Run offline unit, RFC 8448, and loopback tests");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_rfc8448_tests.step);
    test_step.dependOn(&run_loopback_tests.step);

    // Real-world interop tests against local OpenSSL and Go crypto/tls.
    const interop_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/interop_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "tls", .module = tls_mod },
            },
        }),
        .filters = test_filters,
    });
    const run_interop_tests = b.addRunArtifact(interop_tests);
    const interop_step = b.step("interop_test", "Run interop tests against local OpenSSL and Go");
    interop_step.dependOn(&run_interop_tests.step);

    const fmt_step = b.step("fmt", "Check source formatting");
    const fmt = b.addFmt(.{
        .paths = b.pathList(&.{ "build.zig", "build.zig.zon", "src", "tests" }),
        .check = true,
    });
    fmt_step.dependOn(&fmt.step);
}
