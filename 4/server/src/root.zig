const std = @import("std");
const zio = @import("zio");
const ztls = @import("ztls");

pub fn test_ssl(allocator: std.mem.Allocator) !void {
    const rt = try zio.Runtime.init(allocator, .{});
    defer rt.deinit();
    const io = rt.io();

    var trust = try ztls.TrustStore.init();
    defer trust.deinit();
    try trust.addSystemBundle(allocator, io); // or addPem(gpa, ca_pem)
    
    
}
