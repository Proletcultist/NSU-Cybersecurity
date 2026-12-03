const std = @import("std");
const c = @import("c");

pub const ReaderBIOMethod = struct {
    meth: *c.BIO_METHOD,

    const METHOD_NAME: [:0]const u8 = "zig_reader_bio";

    pub const ReaderBIO = struct {
        bio: *c.BIO,

        pub fn deinit(self: *const ReaderBIO) void {
            _ = c.BIO_free(self.bio);
        }
    };

    pub fn init() !ReaderBIOMethod {
        const new_meth = c.BIO_meth_new(c.BIO_TYPE_SOURCE_SINK, ReaderBIOMethod.METHOD_NAME)
            orelse return error.MethInitError;
        errdefer c.BIO_meth_free(new_meth);

        if (c.BIO_meth_set_read_ex(new_meth, read_ex_impl) != 1) {
            return error.MethInitError;
        }
        if (c.BIO_meth_set_ctrl(new_meth, ctrl_impl) != 1) {
            return error.MethInitError;
        }
        if (c.BIO_meth_set_gets(new_meth, gets_impl) != 1) {
            return error.MethInitError;
        }

        return ReaderBIOMethod {
            .meth = new_meth,
        };
    }

    fn read_ex_impl(bio_raw: ?*c.BIO, out_buf_raw: [*c]u8, out_len: usize, was_read_raw: [*c]usize) callconv(.c) c_int {
        const bio = bio_raw orelse return 0;
        c.BIO_clear_retry_flags(bio);

        const out_buf = out_buf_raw orelse return 0;
        const was_read = was_read_raw orelse return 0;
        const raw_data: *anyopaque = c.BIO_get_data(bio) orelse return 0;

        const reader: *std.Io.Reader = @ptrCast(@alignCast(raw_data));
        const out_slice: []u8 = out_buf[0..out_len];


        const n = reader.readSliceShort(out_slice) catch {
            was_read.* = 0;
            return 0;
        };

        was_read.* = n;

        return if (n == 0) 0 else 1;
    }

    fn gets_impl(bio_raw: ?*c.BIO, out_buf_raw: [*c]u8, buf_size_raw: c_int) callconv(.c) c_int {
        const bio = bio_raw orelse return -1;
        c.BIO_clear_retry_flags(bio);

        const out_buf = out_buf_raw orelse return -1;
        if (buf_size_raw < 0) return 0;
        const buf_size: usize = @intCast(buf_size_raw); 
        const raw_data: *anyopaque = c.BIO_get_data(bio) orelse return -1;

        const reader: *std.Io.Reader = @ptrCast(@alignCast(raw_data));
        const out_slice: []u8 = out_buf[0..buf_size];

        switch (out_slice.len) {
            0 => {
                return 0;
            },
            1 => {
                out_slice[0] = 0;
                return 0;
            },
            else => {
                var writer = std.Io.Writer.fixed(out_slice);
                // Leave two slots for \n and \0
                _ = reader.streamDelimiterLimit(&writer, '\n', std.Io.Limit.limited(buf_size-2)) catch |err| switch (err) {
                    // The buffer was fullfilled
                    std.Io.Reader.StreamDelimiterLimitError.WriteFailed,
                    std.Io.Reader.StreamDelimiterLimitError.StreamTooLong => {},
                    // Read failed
                    std.Io.Reader.StreamDelimiterLimitError.ReadFailed => return -1,
                };

                // Stream the delimeter itself or just any next byte
                reader.streamExact(&writer, 1) catch |err| switch (err) {
                    // The buffer was fullfiled or there is no more input
                    std.Io.Reader.StreamError.EndOfStream,
                    std.Io.Reader.StreamError.WriteFailed => {},
                    // Read failed
                    std.Io.Reader.StreamError.ReadFailed => return -1,
                };

                // Add \0
                writer.writeByte(0) catch unreachable;

                return @intCast(writer.buffered().len - 1);
            },
        }
    }

    fn ctrl_impl(bio_raw: ?*c.BIO, cmd: c_int, larg: c_long, parg: ?*anyopaque) callconv(.c) c_long {

        _ = larg;
        _ = parg;

        const bio = bio_raw orelse return 0;
        const raw_data: *anyopaque = c.BIO_get_data(bio) orelse return 0;

        const reader: *std.Io.Reader = @ptrCast(@alignCast(raw_data));

        return switch (cmd) {
            c.BIO_C_FILE_SEEK, c.BIO_C_FILE_TELL => -1,
            c.BIO_CTRL_EOF => if (reader.peekByte()) |_| 0 else |_| 1,
            c.BIO_CTRL_PENDING => @intCast(reader.end - reader.seek),
            c.BIO_CTRL_FLUSH => 1,
            c.BIO_CTRL_RESET => 0,
            c.BIO_CTRL_SET_CLOSE => 0,
            c.BIO_CTRL_GET_CLOSE => 0,
            c.BIO_CTRL_WPENDING => 0,
            c.BIO_CTRL_GET_KTLS_SEND => 0,
            c.BIO_CTRL_GET_KTLS_RECV => 0,
            c.BIO_C_GET_CONNECT => 0,
            c.BIO_C_SET_CONNECT_MODE => 0,
            c.BIO_C_SET_TFO => 0,
            else => 0,
        };
    }

    // Created BIO must not overlive the Reader
    pub fn createReaderBIO(self: *const ReaderBIOMethod, reader: *std.Io.Reader) !ReaderBIO {
        const bio = c.BIO_new(self.meth) orelse return error.BioNewError;
        c.BIO_set_data(bio, reader);
        c.BIO_set_init(bio, 1);

        return ReaderBIO {
            .bio = bio,
        };
    }

    pub fn deinit(self: *const ReaderBIOMethod) void {
        c.BIO_meth_free(self.meth);
    }
};

