const std = @import("std");
const c = @import("c");
const ssl = @import("root.zig");

const Certificate = std.crypto.Certificate;
const Bundle = Certificate.Bundle;

pub const ClientContext = struct {
    ctx: *c.SSL_CTX,

    pub const TlsVersion = ssl.TlsVersion;
    pub const Method = ssl.Method;

    pub const ContextInitError = ssl.ContextInitError;

    // No verification mode for client, only verify/don't verify
    // See SSL_CTX_set_verify(3ssl)
    // Doesn't take ownership over bundle
    pub const CertVerification = struct {
        bundle: Bundle,
    };

    pub const Options = struct {
        method: Method,
        cert_verification: ?CertVerification,
        certificate: ?Certificate,
        extra_certificates: ?[]const Certificate,
    };

    pub fn init(options: Options) ContextInitError!ClientContext {
        const ctx: *c.SSL_CTX = switch (options.method) {
            Method.TLS => |ver| tls_ctx_label: {
                const ctx: *c.SSL_CTX = c.SSL_CTX_new(c.TLS_client_method())
                    orelse return ContextInitError.CtxNewError;
                errdefer c.SSL_CTX_free(ctx);

                const c_ver: c_int = switch (ver) {
                    TlsVersion.any => 0,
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

        if (options.cert_verification) |verification| {
            c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER, null);

            const store: *c.X509_STORE = c.SSL_CTX_get_cert_store(ctx) orelse unreachable;
            try ssl.loadBundleIntoX509Store(store, &verification.bundle);
        }
        else {
            c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_NONE, null);
        }

        // TODO: Also load private key and verify it
        if (options.certificate) |cert| {
            var ptr: [*c]const u8 = cert.buffer.ptr;
            const x509: *c.X509 = c.d2i_X509(null, &ptr, @intCast(cert.buffer.len)) 
                orelse return ContextInitError.DERToX509ConversionError;
            defer c.X509_free(x509);

            if (c.SSL_CTX_use_certificate(ctx, x509) != 1) {
                return ContextInitError.AddCertError;
            }
        }

        if (options.extra_certificates) |extra_certs| {
            for (extra_certs) |cert| {
                var ptr: [*c]const u8 = cert.buffer.ptr;
                const x509: *c.X509 = c.d2i_X509(null, &ptr, @intCast(cert.buffer.len)) 
                    orelse return ContextInitError.DERToX509ConversionError;
                // The add_extra_chain_cert will take ownership over certificate (wtf)
                // So, free the cert only on error
                errdefer c.X509_free(x509);

                if (c.SSL_CTX_add_extra_chain_cert(ctx, x509) != 1) {
                    return ContextInitError.AddCertError;
                }
            }
        }

        return ClientContext{
            .ctx = ctx,
        };
    }

    pub fn deinit(self: *const ClientContext) void {
        c.SSL_CTX_free(self.ctx);
    }
};

pub const ClientStream = struct {
    io: std.Io,
    stream: std.Io.net.Stream,
    ssl: *c.SSL,
    rbio: *c.BIO,
    wbio: *c.BIO,

    pub const StreamInitError = error {
        SslNewError,
        BioInitError,
        SniSetError,
        HostnameSetError,
    };

    pub const HostVerification = ssl.HostVerification;

    pub const Options = struct {
        sni: std.Io.net.HostName,
        host_verification: ?HostVerification,
    };

    // Upgrade the tcp connection to ssl connection
    pub fn init(
        io: std.Io,
        stream: std.Io.net.Stream,
        ctx: *const ClientContext,
        options: Options,
    ) StreamInitError!ClientStream {
        const ssl_obj: *c.SSL = c.SSL_new(ctx.ctx) 
            orelse return StreamInitError.SslNewError;
        errdefer c.SSL_free(ssl_obj);

        var owning_rbio: bool = true;
        const rbio: *c.BIO = c.BIO_new(c.BIO_s_mem()) 
            orelse return StreamInitError.BioInitError;
        errdefer if (owning_rbio) { _ = c.BIO_free(rbio); };

        var owning_wbio: bool = true;
        const wbio: *c.BIO = c.BIO_new(c.BIO_s_mem()) 
            orelse return StreamInitError.BioInitError;
        errdefer if (owning_wbio) { _ = c.BIO_free(wbio); };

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
        c.SSL_set_bio(ssl_obj, rbio, wbio);
        owning_rbio = false;
        owning_wbio = false;

        // +2 since later on we will need to add \0 and .
        var domains_buffer: [std.Io.net.HostName.max_len + 2]u8 = undefined; 

        // Ensure, that sni is null terminated
        @memcpy(domains_buffer[0..options.sni.bytes.len], options.sni.bytes);
        domains_buffer[options.sni.bytes.len] = 0;
        const c_sni: [:0]const u8 = domains_buffer[0..options.sni.bytes.len :0];

        // Set SNI
        if (c.SSL_set_tlsext_host_name(ssl_obj, c_sni.ptr) != 1) {
            return StreamInitError.SniSetError;
        }

        if (options.host_verification) |host_verification| {
            var hostflags: c_uint = 0;
            if (host_verification.flags.always_check_subject) {
                hostflags |= c.X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT;
            }
            if (host_verification.flags.never_check_subject) {
                hostflags |= c.X509_CHECK_FLAG_NEVER_CHECK_SUBJECT;
            }
            if (host_verification.flags.no_wildcards) {
                hostflags |= c.X509_CHECK_FLAG_NO_WILDCARDS;
            }
            if (host_verification.flags.no_partial_wildcards) {
                hostflags |= c.X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;
            }
            if (host_verification.flags.multi_label_wildcards) {
                hostflags |= c.X509_CHECK_FLAG_MULTI_LABEL_WILDCARDS;
            }
            if (host_verification.flags.single_label_subdomains) {
                hostflags |= c.X509_CHECK_FLAG_SINGLE_LABEL_SUBDOMAINS;
            }

            c.SSL_set_hostflags(ssl_obj, hostflags);

            const hostname = host_verification.hostname.bytes;
            const c_hostname: [:0]const u8 = if (host_verification.flags.accept_subdomains) if_label: { 
                domains_buffer[0] = '.';
                @memcpy(domains_buffer[1..hostname.len+1], hostname);
                domains_buffer[hostname.len+1] = 0;
                break :if_label domains_buffer[0..hostname.len+1 :0];
            } else else_label: {
                @memcpy(domains_buffer[0..hostname.len], hostname);
                domains_buffer[hostname.len] = 0;
                break :else_label domains_buffer[0..hostname.len :0];
            };

            if (c.SSL_set1_dnsname(ssl_obj, c_hostname.ptr) != 1) {
                return StreamInitError.HostnameSetError;
            }
        }
        else {
            if (c.SSL_set1_dnsname(ssl_obj, null) != 1) {
                return StreamInitError.HostnameSetError;
            }
        }

        // TODO: Do handshake
        return ClientStream{
            .io = io,
            .stream = stream,
            .ssl = ssl_obj,
            .rbio = rbio,
            .wbio = wbio,
        };
    }

    pub fn deinit(self: *const ClientStream) void {
        c.SSL_free(self.ssl);
    }
};
