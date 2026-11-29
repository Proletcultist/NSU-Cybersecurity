const std = @import("std");
const ssl = @import("ssl.zig");

const Bundle = std.crypto.Certificate.Bundle;

const SslClientContext = ssl.SslClientContext;
const SslDiagnostic = ssl.SslDiagnostic;
const TlsVersion = ssl.TlsVersion;

fn printAllSslDiagnostics() void {
    var buf: [256]u8 = undefined;

    while (SslDiagnostic.getNext()) |diag| {
        const msg = diag.getMessage(&buf);
        std.debug.print("{s}\n", .{msg});
    }
}

pub fn test_ssl(allocator: std.mem.Allocator, io: std.Io) !void {
    // Get system certificates
    var bundle: Bundle = .empty;
    try bundle.rescan(allocator, io, std.Io.Clock.real.now(io));
    defer bundle.deinit(allocator);

    const ctx = SslClientContext.init(.{
        .method = .{
            .TLS = TlsVersion.v1_3,
        },
        .verification = .{
            .bundle = bundle,
        },
    }) catch |err| {
        printAllSslDiagnostics();
        return err;
    };
    defer ctx.deinit();

    std.debug.print("Inited!!\n", .{});
}
