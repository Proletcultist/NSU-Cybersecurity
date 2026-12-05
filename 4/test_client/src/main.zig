const std = @import("std");

const test_client = @import("test_client");

pub fn main(init: std.process.Init) !void {
    try test_client.connect(init.io, init.gpa);
}
