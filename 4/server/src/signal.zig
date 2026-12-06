const std = @import("std");
const posix = std.posix;

pub fn SignalHandler(comptime sig: posix.SIG, function: anytype) type {
    const Args = std.meta.ArgsTuple(@TypeOf(function));

    return struct {
        var event: std.Io.Event = .unset;
        var saved_io: ?std.Io = null;

        fn handler(_: posix.SIG) callconv(.c) void {
            if (saved_io) |io| {
                event.set(io);
            }
        }

        pub fn run(io: std.Io, args: Args) void {
            saved_io = io;
            const act = posix.Sigaction {
                .handler = .{
                    .handler = handler,
                },
                .mask = @splat(0),
                .flags = 0,
            };
            var oact: posix.Sigaction = undefined;
            posix.sigaction(sig, &act, &oact);

            while (true) {
                event.wait(io) catch break;
                event.reset();
                _ = @call(.auto, function, args);
            }

            posix.sigaction(sig, &oact, null);
            saved_io = null;
        }
    };
}
