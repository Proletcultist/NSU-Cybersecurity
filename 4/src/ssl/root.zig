const std = @import("std");
const c = @import("c");
pub const bios = @import("bio.zig");

// See SSL_CTX_NEW(3ssl)
// Only TLS for now
const MethodProtocol = enum {
    TLS,
};
pub const TlsVersion = enum {
    any,
    v1,
    v1_1,
    v1_2,
    v1_3,
};
// The protocol and the minimal version of it to use
pub const Method = union(MethodProtocol)  {
    TLS: TlsVersion,
};

pub const HostVerificationFlags = packed struct {
    // See X509_check_host(3ssl)
    always_check_subject: bool,
    never_check_subject: bool,
    no_wildcards: bool,
    no_partial_wildcards: bool,
    multi_label_wildcards: bool,
    single_label_subdomains: bool,
    // Will add dot at the start of domain passed to checker
    // See X509_check_host(3ss)
    accept_subdomains: bool,
};

// Options passed to every SslStream created from context
pub const HostVerification = struct {
    flags: HostVerificationFlags,
    hostname: std.Io.net.HostName,
};

pub const ContextInitError = error {
    CtxNewError,
    UpRefError,
    AddCertError,
    UsePrivateKeyError,
};

pub const client = @import("client.zig");

// rwflag is set if writing and not set if reading
const PasswordCb = *const fn(buffer: []u8, rwflag: bool, userdata: ?*anyopaque) anyerror!usize;
const PasswordCbData = struct {
    userdata: ?*anyopaque,
    backing_cb: PasswordCb,
};

fn password_cb_impl(buf_ptr_raw: [*c]u8, size: c_int, rwflag_raw: c_int, userdata_raw: ?*anyopaque) callconv(.c) c_int {
    const buf_ptr = buf_ptr_raw orelse return -1;
    const userdata = userdata_raw orelse return -1;
    const rwflag = if (rwflag_raw == 0) false else true;

    const password_cb_data: *PasswordCbData = @ptrCast(@alignCast(userdata));
    const buf = buf_ptr[0..@intCast(size)];

    const res = password_cb_data.backing_cb(buf, rwflag, password_cb_data.userdata)
        catch return -1;

    return @intCast(res);
}

// Ref counter private RSA key
pub const PrivateKey = struct {
    key: *c.EVP_PKEY,

    pub fn fromPEM(readerBIO: bios.ReaderBIOMethod.ReaderBIO, password_cb: ?PasswordCb, userdata: ?*anyopaque) !PrivateKey {
        const res = if (password_cb) |pcb| blk: {
            var udata = PasswordCbData {
                .userdata = userdata,
                .backing_cb = pcb,
            };

            break :blk c.PEM_read_bio_PrivateKey(
                       readerBIO.bio, null,
                       password_cb_impl, &udata,
            );
        } else c.PEM_read_bio_PrivateKey(readerBIO.bio, null, null, null);

        return if (res) |ptr| .{ .key = ptr } 
               else error.PEMReadingError;
    }

    pub fn upRef(self: PrivateKey) !PrivateKey {
        if (c.EVP_PKEY_up_ref(self.key) != 1) {
            return error.UpRefError;
        }
        return PrivateKey {
            .key = self.key,
        };
    }

    pub fn deinit(self: PrivateKey) void {
        c.EVP_PKEY_free(self.key);
    }
};

// Ref counted X509 certificate
pub const Certificate = struct {
    cert: *c.X509,

    // Ref counted Bundle, containing several Certificates
    pub const Bundle = struct {
        store: *c.X509_STORE,

        pub fn init() !Bundle {
            const new_store: *c.X509_STORE = c.X509_STORE_new() 
                orelse return error.StoreNewError;
            return Bundle {
                .store = new_store,
            };
        }

        pub fn upRef(self: Bundle) !Bundle {
            if (c.X509_STORE_up_ref(self.store) != 1) {
                return error.UpRefError;
            }
            return Bundle {
                .store = self.store,
            };
        }

        pub fn addCert(self: Bundle, cert: Certificate) !void {
            if (c.X509_STORE_add_cert(self.store, cert.cert) != 1) {
                return error.AddCertError;
            }
        }

        pub fn loadOsDefaults(self: Bundle) !void {
            if (c.X509_STORE_set_default_paths(self.store) != 1) {
                return error.DefaultsLoadError;
            }
        }

        pub fn deinit(self: Bundle) void {
            c.X509_STORE_free(self.store);
        }
    };

    pub fn fromPEM(readerBIO: bios.ReaderBIOMethod.ReaderBIO, password_cb: ?PasswordCb, userdata: ?*anyopaque) !Certificate {
        const res = if (password_cb) |pcb| blk: {
            var udata = PasswordCbData {
                .userdata = userdata,
                .backing_cb = pcb,
            };

            break :blk c.PEM_read_bio_X509(
                       readerBIO.bio, null,
                       password_cb_impl, &udata,
            );
        } else c.PEM_read_bio_X509(readerBIO.bio, null, null, null);

        return if (res) |ptr| .{ .cert = ptr } 
               else error.PEMReadingError;
    }

    pub fn upRef(self: Certificate) !Certificate {
        if (c.X509_up_ref(self.cert) != 1) {
            return error.UpRefError;
        }
        return Certificate {
            .cert = self.cert,
        };
    }

    pub fn deinit(self: Certificate) void {
        c.X509_free(self.cert);
    }
};

pub const Diagnostic = struct {
    err: c_ulong,

    fn init(err: c_ulong) Diagnostic {
        return Diagnostic{
            .err = err,
        };
    }

    pub fn getNext() ?Diagnostic {
        const err: c_ulong = c.ERR_get_error();

        return if (err == 0) null else Diagnostic.init(err);
    }

    pub fn isFatal(self: *const Diagnostic) bool {
        const is_fatal: c_int = c.ERR_FATAL_ERROR(self.err);

        return if (is_fatal != 0) true else false;
    }

    // Returns a slice backed by buf with error message
    pub fn getMessage(self: *const Diagnostic, buf: []u8) []const u8 {
        c.ERR_error_string_n(self.err, buf.ptr, @intCast(buf.len));

        // SAFETY: OpenSSL must make buf be a null-terminated string even if error doesn't fit to buf
        const len = std.mem.findScalar(u8, buf, 0) orelse unreachable;
        return buf[0..len];
    }
};
