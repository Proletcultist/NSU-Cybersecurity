const std = @import("std");

fn deadline(io: std.Io, duration: std.Io.Duration) void {
    io.sleep(duration, .awake) catch {};
}

pub fn runWithTimeout(
    io: std.Io,
    timeout: std.Io.Duration,
    comptime work_fn: anytype,
    work_args: anytype,
) !@typeInfo(@TypeOf(work_fn)).@"fn".return_type.? {
    const WorkResult = @typeInfo(@TypeOf(work_fn)).@"fn".return_type.?;
    const Result = union(enum) {
        work: WorkResult,
        timeout: void,
    };

    var slots: [2]Result = undefined;
    var select: std.Io.Select(Result) = .init(io, &slots);
    defer select.cancelDiscard();

    try select.concurrent(.work, work_fn, work_args);
    try select.concurrent(.timeout, deadline, .{ io, timeout });

    return switch (try select.await()) {
        .work => |res| res,
        .timeout => error.Timeout,
    };
}

