const std = @import("std");

pub fn connect(io: std.Io) !void {
    const server = try std.Io.net.IpAddress.parse("127.0.0.1", 13370);
    const stream = try server.connect(io, .{
        .mode = .stream
    });
    defer stream.close(io);
}
