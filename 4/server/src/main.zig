const std = @import("std");
const posix = std.posix;
const builtin = @import("builtin");
const zio = @import("zio");
const server = @import("iot_server");
const ztls = server.ztls;

const IotServer = server.IotServer;

const ROOT_CERTIFICATE_DER: []const u8 = @embedFile("root_certificate.der");
const MAX_AUTHRIZED_IDS_AMOUNT: usize = 1024;

const AuthorizedIDsReadDiagnostic = struct {
    line: usize = 0,
};

// Allocates buffer with allocator and reads ids into it
fn readAuthorizedIDs(
    io: std.Io,
    allocator: std.mem.Allocator,
    file: std.Io.File,
    maybe_diag: ?*AuthorizedIDsReadDiagnostic,
) ![]const u32 {
    var ret: std.ArrayList(u32) = .empty;
    errdefer ret.deinit(allocator);

    // 16 bytes must be enough for any valud u32 value
    // without leading zeroes
    var buffer: [16]u8 = undefined;
    var reader = file.reader(io, &buffer);

    var line_num: usize = 1;
    errdefer if (maybe_diag) |diag| {
        diag.*.line = line_num;
    };

    while (true) : (line_num += 1) {
        const maybe_line = reader.interface.takeDelimiter('\n') catch |err| switch (err) {
            error.StreamTooLong => return error.InvalidID,
            error.ReadFailed => return error.ReadFailed,
        };
        if (maybe_line) |raw_line| {
            const line = std.mem.trimStart(u8, raw_line, " \t");

            if (line.len == 0) {
                continue;
            } else if (line[0] < '0' or line[0] > '9') {
                return error.InvalidID;
            } else if (line.len > 1 and line[0] == '0') {
                return error.InvalidID;
            } else {
                if (ret.items.len >= MAX_AUTHRIZED_IDS_AMOUNT) {
                    return error.TooMuchAuthorizedIDs;
                }

                const id = std.fmt.parseInt(u32, line, 10) catch return error.InvalidID;
                try ret.append(allocator, id);
            }
        } else {
            break;
        }
    }

    return try ret.toOwnedSlice(allocator);
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    const allocator = init.gpa;

    const rt = try zio.Runtime.init(allocator, .{});
    defer rt.deinit();
    const io = rt.io();

    var stdin_file = std.Io.File.stdin();
    var stderr_file = std.Io.File.stderr();

    // Enable raw mode
    if (!(stdin_file.isTty(io) catch return)) {
        return error.ExpectedStdinToBeTerminal;
    }
    const old_settings = try posix.tcgetattr(stdin_file.handle);
    var new_settings = old_settings;
    new_settings.lflag.ICANON = false;
    new_settings.lflag.ECHO = false;
    new_settings.cc[@intFromEnum(std.posix.V.MIN)] = 1;
    new_settings.cc[@intFromEnum(std.posix.V.TIME)] = 0;
    try std.posix.tcsetattr(stdin_file.handle, .FLUSH, new_settings);
    defer std.posix.tcsetattr(stdin_file.handle, .FLUSH, old_settings) catch {};

    var stderr_buffer: [1024]u8 = undefined;
    var stderr_writer = stderr_file.writer(io, &stderr_buffer);
    var stderr = &stderr_writer.interface;

    var stdin_buffer: [1024]u8 = undefined;
    var stdin_reader = stdin_file.reader(io, &stdin_buffer);
    const stdin = &stdin_reader.interface;

    if (args.len != 2) {
        try stderr.print("Wrong amount of arguments, expected: 1, found: {}\n", .{args.len - 1});
        return error.WrongAmountOfArguments;
    }

    const addr = try std.Io.net.IpAddress.parse(args[1], 13370);

    const ROOT_CERTIFICATE = ztls.crypto.x509.Certificate.parseDer(ROOT_CERTIFICATE_DER) catch |err| {
        try stderr.print("Failed to parse root certificate\n", .{});
        try stderr.flush();
        return err;
    };

    var trust = try ztls.TrustStore.init();
    defer trust.deinit();
    try trust.addCertificate(&ROOT_CERTIFICATE);

    var pair = ztls.CertKeyPair.fromFilePath(allocator, io, .cwd(), "chain.pem", "key.pem") catch |err| {
        try stderr.print("Failed to get server cert and private key from chain.pem and key.pem\n", .{});
        try stderr.flush();
        return err;
    };
    defer pair.deinit(allocator);

    const authorized_ids = auth_ids_blk: {
        var authorized_ids_file = std.Io.Dir.openFile(.cwd(), io, "authorized_ids", .{ .mode = .read_only }) catch |err|{
            try stderr.print("Failed to open \"authorized_ids\" file\n", .{});
            try stderr.flush();
            return err;
        };
        defer authorized_ids_file.close(io);

        var diag: AuthorizedIDsReadDiagnostic = .{};
        break :auth_ids_blk readAuthorizedIDs(io, allocator, authorized_ids_file, &diag) catch |err| {
            try stderr.print("Failed to parse id. Line: {}\n", .{diag.line});
            try stderr.flush();
            return err;
        };
    };
    defer allocator.free(authorized_ids);

    var iot_server: IotServer = .init(
        addr,
        &pair,
        &trust,
        authorized_ids,
    );

    // Limit connections in release, use debug allocator in debug
    switch (builtin.mode) {
        .Debug => { 
            var connections_pool: std.heap.MemoryPool(IotServer.ConnectionsPoolNode) = .empty;
            defer connections_pool.deinit(allocator);

            try iot_server.run(
                io, allocator, allocator,
                &connections_pool, 
                stderr, stdin,
            );
        },
        .ReleaseFast, .ReleaseSmall, .ReleaseSafe => { 
            const Pool = std.heap.MemoryPool(IotServer.ConnectionsPoolNode);
            const pool_size: usize = 128;

            var connections_buffer: [Pool.item_size * pool_size + Pool.item_alignment.toByteUnits()]u8 = undefined;
            var connections_alloc: std.heap.FixedBufferAllocator = .init(&connections_buffer);
            const alloc = connections_alloc.allocator();

            var connections_pool: Pool = try .initCapacity(alloc, pool_size);
            defer connections_pool.deinit(alloc);

            try iot_server.run(
                io, allocator, alloc, 
                &connections_pool,
                stderr, stdin,
            );
        },
    }
}

