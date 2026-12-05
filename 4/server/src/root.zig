const std = @import("std");
const builtin = @import("builtin");
const zio = @import("zio");
const ztls = @import("ztls");
const server = @import("server.zig");

const IotServer = server.IotServer;

const ROOT_CERTIFICATE_DER: []const u8 = @embedFile("root_certificate.der");

pub fn test_ssl(allocator: std.mem.Allocator) !void {
    const rt = try zio.Runtime.init(allocator, .{});
    defer rt.deinit();
    const io = rt.io();

    const ROOT_CERTIFICATE = try ztls.crypto.x509.Certificate.parseDer(ROOT_CERTIFICATE_DER);

    var trust = try ztls.TrustStore.init();
    defer trust.deinit();
    try trust.addCertificate(&ROOT_CERTIFICATE);

    var pair = try ztls.CertKeyPair.fromFilePath(allocator, io, .cwd(), "chain.pem", "key.pem");
    defer pair.deinit(allocator);

    var iot_server: IotServer = .init(
        try std.Io.net.IpAddress.parse("127.0.0.1", 13370),
        &pair,
        &trust,
    );

    // Limit connections in release, use debug allocator in debug
    switch (builtin.mode) {
        .Debug => { 
            var connections_pool: std.heap.MemoryPool(IotServer.ConnectionsPoolNode) = .empty;
            defer connections_pool.deinit(allocator);

            try iot_server.run(io, allocator, allocator, &connections_pool);
        },
        .ReleaseFast, .ReleaseSmall, .ReleaseSafe => { 
            const pool_size: usize = 128;

            var connections_buffer: [@sizeOf(std.heap.MemoryPool(IotServer.ConnectionsPoolNode).item_size) * pool_size]u8 = undefined;
            var connections_alloc: std.heap.FixedBufferAllocator = .init(connections_buffer[0..]);
            const alloc = connections_alloc.allocator();

            var connections_pool: std.heap.MemoryPool(IotServer.ConnectionsPoolNode) = try .initCapacity(alloc, pool_size);
            defer connections_pool.deinit(alloc);

            try iot_server.run(io, allocator, alloc, &connections_pool);
        },
    }
}
