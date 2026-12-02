const std = @import("std");
const ssl = @import("ssl");

const Bundle = std.crypto.Certificate.Bundle;

const SslClientContext = ssl.SslClientContext;
const SslDiagnostic = ssl.Diagnostic;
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

    const ctx = ssl.client.ClientContext.init(.{
        .method = .{
            .TLS = TlsVersion.v1_3,
        },
        .cert_verification = .{
            .bundle = bundle,
        },
        .certificate = null,
        .extra_certificates = null,
    }) catch |err| {
        printAllSslDiagnostics();
        return err;
    };
    defer ctx.deinit();

    std.debug.print("Inited!!\n", .{});

    const host = "www.google.com";
    const port: u16 = 443;
    const host_name = try std.Io.net.HostName.init(host);
    var tcp = try host_name.connect(io, port, .{ .mode = .stream });
    defer tcp.close(io);

    var conn = try ssl.client.ClientStream.init(io, tcp, &ctx, .{
       .sni = host_name,
       .host_verification = .{
           .hostname = host_name,
           .flags = .{
                .always_check_subject = false,
                .never_check_subject = false,
                .no_wildcards = false,
                .no_partial_wildcards = true,
                .multi_label_wildcards = true,
                .single_label_subdomains = false,
                .accept_subdomains = false,
           },
       },
    });
    defer conn.deinit();
}
