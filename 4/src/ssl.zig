const std = @import("std");
const c = @import("c");

pub const SslDiagnostic = struct {
    err: c_ulong,

    fn init(err: c_ulong) SslDiagnostic {
        return SslDiagnostic{
            .err = err,
        };
    }

    pub fn getNext() ?SslDiagnostic {
        const err: c_ulong = c.ERR_get_error();

        return if (err == 0) null else SslDiagnostic.init(err);
    }

    pub fn isFatal(self: *const SslDiagnostic) bool {
        const is_fatal: c_int = c.ERR_FATAL_ERROR(self.err);

        return if (is_fatal != 0) true else false;
    }

    // Returns a slice backed by buf with error message
    pub fn getMessage(self: *const SslDiagnostic, buf: []u8) []const u8 {
        c.ERR_error_string_n(self.err, buf.ptr, buf.len);

        // SAFETY: OpenSSL must make buf be a null-terminated string even if error doesn't fit to buf
        const len = std.mem.findScalar(u8, buf, 0) orelse unreachable;
        return buf[0..len];
    }
};

// See SSL_CTX_NEW(3ssl)
// Only TLS for now
const SslMethod = enum {
    TLS,
};

pub const SslServerContext = struct {
    ctx: *c.SSL_CTX,

    pub const Method = SslMethod;

    pub const Verification = packed struct {
        verify_fail_if_no_peer_cert: bool,
        verify_client_once: bool,
        verify_post_handshake: bool,
    };

    pub const Options = struct {
        method: Method,
        verification: ?Verification,
    };

    pub fn init(options: Options) !SslServerContext {
        const ctx: *c.SSL_CTX = switch (options.method) {
            Method.TLS => c.SSL_CTX_new(c.TLS_server_method()),
        } orelse return error.SslContextInitError;

        const mode: c_int = if (options.verification) |verification| mode_label: {
            var mode: c_int = c.SSL_VERIFY_PEER;
            if (verification.verify_fail_if_no_peer_cert) {
                mode |= c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
            }
            if (verification.verify_client_once) {
                mode |= c.SSL_VERIFY_CLIENT_ONCE;
            }
            if (verification.verify_post_handshake) {
                mode |= c.SSL_VERIFY_POST_HANDSHAKE;
            }

            break :mode_label mode;
        } else c.SSL_VERIFY_NONE;
        c.SSL_CTX_set_verify(ctx, mode, null);

        return SslServerContext{
            .ctx = ctx,
        };
    }

    pub fn deinit(self: *const SslServerContext) void {
        c.SSL_CTX_free(self.ctx);
    }
};

pub const SslClientContext = struct {
    ctx: *c.SSL_CTX,

    pub const Method = SslMethod;

    pub const Verification = struct {};

    pub const Options = struct {
        method: Method,
        verification: ?Verification,
    };

    pub fn init(options: Options) !SslClientContext {
        const ctx: *c.SSL_CTX = switch (options.method) {
            Method.TLS => c.SSL_CTX_new(c.TLS_client_method()),
        } orelse return error.SslContextInitError;

        const mode: c_int = if (options.verification) |_| c.SSL_VERIFY_PEER else c.SSL_VERIFY_NONE;
        c.SSL_CTX_set_verify(ctx, mode, null);

        return SslClientContext{
            .ctx = ctx,
        };
    }

    pub fn deinit(self: *const SslClientContext) void {
        c.SSL_CTX_free(self.ctx);
    }
};
