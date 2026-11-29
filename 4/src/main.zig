const std = @import("std");
const Io = std.Io;

const iot_server = @import("iot_server");

pub fn main(init: std.process.Init) !void {

    try iot_server.test_ssl(init.gpa, init.io);
}

