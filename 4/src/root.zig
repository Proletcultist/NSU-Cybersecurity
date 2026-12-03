const std = @import("std");
const ssl = @import("ssl");

const Certificate = ssl.Certificate;
const Bundle = ssl.Certificate.Bundle;
const PrivateKey = ssl.PrivateKey;

const SslClientContext = ssl.SslClientContext;
const SslDiagnostic = ssl.Diagnostic;
const TlsVersion = ssl.TlsVersion;

const bios = ssl.bios;

fn printAllSslDiagnostics() void {
    var buf: [256]u8 = undefined;

    while (SslDiagnostic.getNext()) |diag| {
        const msg = diag.getMessage(&buf);
        std.debug.print("{s}\n", .{msg});
    }
}

pub fn test_ssl(io: std.Io) !void {
    const file = try std.Io.Dir.cwd().openFile(io, "mapem.pem", .{ .mode = .read_only });
    defer file.close(io);

    var buffer: [4096]u8 = undefined;
    var reader = file.reader(io, &buffer);

    const bio_meth = try bios.ReaderBIOMethod.init();
    defer bio_meth.deinit();
    const reader_bio = try bio_meth.createReaderBIO(&reader.interface);
    defer reader_bio.deinit();

    const cert = Certificate.fromPEM(reader_bio, null, null) catch |err| {
        printAllSslDiagnostics();
        return err;
    };
    defer cert.deinit();

    const pk_file = try std.Io.Dir.cwd().openFile(io, "pkey.pem", .{ .mode = .read_only });
    defer pk_file.close(io);
    var pk_reader = pk_file.reader(io, &buffer);
    const pk_reader_bio = try bio_meth.createReaderBIO(&pk_reader.interface);
    defer pk_reader_bio.deinit();

    const pkey = PrivateKey.fromPEM(pk_reader_bio, null, null) catch |err| {
        printAllSslDiagnostics();
        return err;
    };
    defer pkey.deinit();

    // Get system certificates
    var bundle = try Bundle.init();
    defer bundle.deinit();
    try bundle.loadOsDefaults();

    const ctx = ssl.client.ClientContext.init(.{
        .method = .{
            .TLS = TlsVersion.v1_3,
        },
        .cert_verification = .{
            .bundle = bundle,
        },
        .credentials = null,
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

    std.debug.print("Connected!!\n", .{});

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
