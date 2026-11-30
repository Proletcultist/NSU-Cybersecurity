const std = @import("std");
const c = @import("c");

const Bundle = std.crypto.Certificate.Bundle;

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
        c.ERR_error_string_n(self.err, buf.ptr, @intCast(buf.len));

        // SAFETY: OpenSSL must make buf be a null-terminated string even if error doesn't fit to buf
        const len = std.mem.findScalar(u8, buf, 0) orelse unreachable;
        return buf[0..len];
    }
};

// See SSL_CTX_NEW(3ssl)
// Only TLS for now
const SslMethodProtocol = enum {
    TLS,
};

pub const TlsVersion = enum {
    v1,
    v1_1,
    v1_2,
    v1_3,
};

// The protocol and the minimal version of it to use
pub const SslMethod = union(SslMethodProtocol)  {
    TLS: TlsVersion,
};

pub const x509StoreError = error {
    DERToX509ConversionError,
    StoreFailed,
};

// Doesn't pass ownersip over bundle to store!!
fn loadBundleIntoX509Store(store: *c.X509_STORE, bundle: *const Bundle) x509StoreError!void {
    var it = bundle.map.valueIterator();
    while (it.next()) |offset_ptr| {
        const start_offset: usize = offset_ptr.*;
        // Since we don't know the size of this DER object
        // and it's contained in the DER itself,
        // we just pass this blob to the parse function
        // and it will parse single DER
        const remaining_der = bundle.bytes.items[start_offset..];

        var ptr: [*c]const u8 = remaining_der.ptr;
        const x509: *c.X509 = c.d2i_X509(null, &ptr, @intCast(remaining_der.len)) orelse {
            return x509StoreError.DERToX509ConversionError;
        };
        // Since x509 is ref-counted and
        // the counter will be incremented after we pass it to the store
        // we need to free out reference
        defer c.X509_free(x509);

        if (c.X509_STORE_add_cert(store, x509) != 1) {
            return x509StoreError.StoreFailed;
        }
    }
}

pub const SslContextInitError = x509StoreError || error{SslContextInitError};

pub const SslServerContext = struct {
    ctx: *c.SSL_CTX,

    pub const Method = SslMethod;

    // See SSL_CTX_set_verify(3ssl)
    pub const VerificationMode = packed struct {
        verify_fail_if_no_peer_cert: bool,
        verify_client_once: bool,
        verify_post_handshake: bool,
    };
    // Doesn't take ownership over bundle
    pub const Verification = struct {
        mode: VerificationMode,
        bundle: Bundle,
    };

    pub const Options = struct {
        method: Method,
        verification: ?Verification,
    };

    pub fn init(options: Options) SslContextInitError!SslServerContext {
        const ctx: *c.SSL_CTX = switch (options.method) {
            Method.TLS => |ver| tls_ctx_label: {
                const ctx: *c.SSL_CTX = c.SSL_CTX_new(c.TLS_server_method())
                    orelse return SslContextInitError.SslContextInitError;
                errdefer c.SSL_CTX_free(ctx);

                const c_ver: c_int = switch (ver) {
                    TlsVersion.v1 => c.TLS1_VERSION,
                    TlsVersion.v1_1 => c.TLS1_1_VERSION,
                    TlsVersion.v1_2 => c.TLS1_2_VERSION,
                    TlsVersion.v1_3 => c.TLS1_3_VERSION,
                };

                if (c.SSL_CTX_set_min_proto_version(ctx, c_ver) != 1) {
                    // SAFETY: Since we use valid constants, set must complete successfully
                    unreachable;
                }

                break :tls_ctx_label ctx;
            },
        };
        errdefer c.SSL_CTX_free(ctx);

        if (options.verification) |verification| {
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
            c.SSL_CTX_set_verify(ctx, mode, null);

            // SAFETY: Since ctx was created inside of this function, it must contain valid X509_STORE pointer
            const store: *c.X509_STORE = c.SSL_CTX_get_cert_store(ctx) orelse unreachable;
            try loadBundleIntoX509Store(store, &verification.bundle);
        }
        else {
            c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_NONE, null);
        }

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

    // No verification mode for client, only verify/don't verify
    // See SSL_CTX_set_verify(3ssl)
    // Doesn't take ownership over bundle
    pub const Verification = struct {
        bundle: Bundle,
    };

    pub const Options = struct {
        method: Method,
        verification: ?Verification,
    };

    pub fn init(options: Options) SslContextInitError!SslClientContext {
        const ctx: *c.SSL_CTX = switch (options.method) {
            Method.TLS => |ver| tls_ctx_label: {
                const ctx: *c.SSL_CTX = c.SSL_CTX_new(c.TLS_client_method())
                    orelse return SslContextInitError.SslContextInitError;
                errdefer c.SSL_CTX_free(ctx);

                const c_ver: c_int = switch (ver) {
                    TlsVersion.v1 => c.TLS1_VERSION,
                    TlsVersion.v1_1 => c.TLS1_1_VERSION,
                    TlsVersion.v1_2 => c.TLS1_2_VERSION,
                    TlsVersion.v1_3 => c.TLS1_3_VERSION,
                };

                if (c.SSL_CTX_set_min_proto_version(ctx, c_ver) != 1) {
                    // SAFETY: Since we use valid constants, set must complete successfully
                    unreachable;
                }

                break :tls_ctx_label ctx;
            },
        };
        errdefer c.SSL_CTX_free(ctx);

        if (options.verification) |verification| {
            c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER, null);

            // SAFETY: Since ctx was created inside of this function, it must contain valid X509_STORE pointer
            const store: *c.X509_STORE = c.SSL_CTX_get_cert_store(ctx) orelse unreachable;
            try loadBundleIntoX509Store(store, &verification.bundle);
        }
        else {
            c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_NONE, null);
        }

        return SslClientContext{
            .ctx = ctx,
        };
    }

    pub fn deinit(self: *const SslClientContext) void {
        c.SSL_CTX_free(self.ctx);
    }
};

pub const SslClientStream = struct {
    io: std.Io,
    stream: std.Io.net.Stream,
    ssl: *c.SSL,
    rbio: *c.BIO,
    wbio: *c.BIO,

    pub const X509HostVerificationFlags = SslX509HostVerificationFlags;

    // TODO: Add option to override options from ctx
    // Upgrade the tcp connection to ssl connection
    pub fn init(
        io: std.Io,
        stream: std.Io.net.Stream,
        ctx: *const SslClientContext,
    ) !SslClientStream {
        const ssl: *c.SSL = c.SSL_new(ctx) orelse return error.SslStreamInitError;
        errdefer c.SSL_free(ssl);

        var owning_rbio: bool = true;
        const rbio: *c.BIO = c.BIO_new(c.BIO_s_mem()) orelse error.BioInitError;
        errdefer if (owning_rbio) c.BIO_free(rbio);

        var owning_wbio: bool = true;
        const wbio: *c.BIO = c.BIO_new(c.BIO_s_mem()) orelse error.BioInitError;
        errdefer if (owning_wbio) c.BIO_free(wbio);

        // BIO_read must return -1 if it is empty (which indicates, that input isn't exceeded,
        // but SSL will demand new data to be fed
        if (c.BIO_set_mem_eof_return(rbio, -1) != 1) {
            // SAFETY: This function fails only if rbio is datagram mem BIO
            unreachable;
        }
        // Just in case :)
        if (c.BIO_set_mem_eof_return(wbio, -1) != 1) {
            // SAFETY: This function fails only if wbio is datagram mem BIO
            unreachable;
        }

        // This function takes ownership over rbio and wbio
        c.SSL_set_bio(ssl, rbio, wbio);
        owning_rbio = false;
        owning_wbio = false;

        // TODO: Set verification flags and hostname
        // TODO: Do handshake
        return SslClientStream{
            .io = io,
            .stream = stream,
            .ssl = ssl,
            .rbio = rbio,
            .wbio = wbio,
        };
    }

    pub fn deinit(self: *const SslClientStream) void {
        c.SSL_free(self.ssl);
    }
};

pub const SslServerStream = struct {
    ssl: *c.SSL,

    // TODO: Implement
};
