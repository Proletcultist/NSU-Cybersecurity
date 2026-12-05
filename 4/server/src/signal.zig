const std = @import("std");

pub fn SignalHandler(comptime sig: std.posix.SIG, function: anytype) type {
    const Args = std.meta.ArgsTuple(@TypeOf(function));

    return struct {
        var event: std.Io.Event = .unset;
        var saved_io: ?std.Io = null;

        fn handler(_: std.posix.SIG) callconv(.c) void {
            if (saved_io) |io| {
                event.set(io);
            }
        }

        pub fn run(io: std.Io, args: Args) void {
            saved_io = io;
            const act = std.posix.Sigaction {
                .handler = .{
                    .handler = handler,
                },
                .mask = @splat(0),
                .flags = 0,
            };
            var oact: std.posix.Sigaction = undefined;
            std.posix.sigaction(sig, &act, &oact);

            while (true) {
                event.wait(io) catch break;
                event.reset();
                _ = @call(.auto, function, args);
            }

            std.posix.sigaction(sig, &oact, null);
            saved_io = null;
        }
    };
}
