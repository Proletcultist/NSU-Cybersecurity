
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


pub const SslServerStream = struct {
    ssl: *c.SSL,

    // TODO: Implement
};
