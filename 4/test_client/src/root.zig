const std = @import("std");
const ztls = @import("ztls");

const ROOT_CERTIFICATE_DER: []const u8 = @embedFile("root_certificate.der");

pub fn connect(io: std.Io, allocator: std.mem.Allocator) !void {
    const PROTOCOL_VERSION_NAME = "noname/1.0";

    const ROOT_CERTIFICATE = try ztls.crypto.x509.Certificate.parseDer(ROOT_CERTIFICATE_DER);

    var trust = try ztls.TrustStore.init();
    defer trust.deinit();
    try trust.addCertificate(&ROOT_CERTIFICATE);

    var pair = try ztls.CertKeyPair.fromFilePath(allocator, io, .cwd(), "chain.pem", "key.pem");
    defer pair.deinit(allocator);

    const server = try std.Io.net.IpAddress.parse("127.0.0.1", 13370);
    const stream = try server.connect(io, .{
        .mode = .stream
    });
    defer stream.close(io);

    var input_buffer: [ztls.input_buffer_len]u8 = undefined;
    var output_buffer: [ztls.output_buffer_len]u8 = undefined;
    var input = stream.reader(io, &input_buffer);
    var output = stream.writer(io, &output_buffer);

    var conn = try ztls.client(&input.interface, &output.interface, .{
        .io = io,
        .gpa = allocator,
        .host = "server.mysupadupaiotcompany.com",
        .root_ca = &trust,
        .auth = &pair,
        .alpn_protocols = &.{ PROTOCOL_VERSION_NAME },
    });
    defer conn.deinit();

    var read_buffer: [16 * 1024]u8 = undefined;
    var write_buffer: [16 * 1024]u8 = undefined;
    var reader = conn.reader(&read_buffer);
    var writer = conn.writer(&write_buffer);

    while (try reader.interface.takeDelimiter('\n')) |line| {
        try writer.interface.print("echo: {s}\n", .{line});
        try writer.interface.flush();
    }
    try writer.close();
}
