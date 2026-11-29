const std = @import("std");
const Io = std.Io;

const iot_server = @import("iot_server");

pub fn main() !void {
    try iot_server.test_ssl();
}

