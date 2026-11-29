const std = @import("std");
const ssl = @import("ssl.zig");

const SslClientContext = ssl.SslClientContext;
const SslDiagnostic = ssl.SslDiagnostic;

fn printAllSslDiagnostics() void {
    var buf: [256]u8 = undefined;

    while (SslDiagnostic.getNext()) |diag| {
        const msg = diag.getMessage(&buf);
        std.debug.print("{s}\n", .{msg});
    }
}

pub fn test_ssl() !void {
    const ctx = SslClientContext.init(.{
        .method = SslClientContext.Method.TLS,
        .verification = .{},
    }) catch |err| {
        printAllSslDiagnostics();
        return err;
    };
    defer ctx.deinit();
    std.debug.print("Inited!!\n", .{});
}
