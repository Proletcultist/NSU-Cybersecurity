const std = @import("std");
const ztls = @import("ztls");
const signal = @import("signal.zig");
const san_parse = @import("san_parse.zig");

pub const IotServer = struct {
    addr: std.Io.net.IpAddress,
    auth: *ztls.CertKeyPair,
    trust: *ztls.crypto.x509.TrustStore,

    const PROTOCOL_VERSION_NAME = "noname/1.0";
    const EXPECTED_DEVICE_DOMAIN = "device.mysupadupaiotcompany.com";

    const ConnectionError = struct {
        handler: *ConnectionHandler,
        connection_error: anyerror,
    };

    const ConnectionVerified = struct {
        handler: *ConnectionHandler,
        id: u32,
    };

    pub const Msg = union(enum) {
        // From signal handler
        stop: void,

        // From DeviceConnectionHandler
        new_connection: *ConnectionHandler,
        connection_verified: ConnectionVerified,
        connection_error: ConnectionError,
        measurement: ConnectionHandler.Measurement,
    };

    pub const ConnectionsPoolNode = ConnectionsPool.PoolNode;

    const ConnectionHandler = struct {
        stream: std.Io.net.Stream,
        auth: *ztls.CertKeyPair,
        trust: *ztls.crypto.x509.TrustStore,
        target_msg_queue: *std.Io.Queue(Msg),

        pub const Measurement = struct {
            value: f64,
        };

        fn sendMsgToServer(self: *ConnectionHandler, io: std.Io, msg: Msg) std.Io.Cancelable!void {
            self.target_msg_queue.putOne(io, msg) catch |err| switch (err) {
                error.Closed => unreachable, // ConnectionPool must cancel all connections before server will close queue
                error.Canceled => |cancelation| return cancelation,
            };
        }

        fn getDeviceId(conn: *ztls.Connection) !u32 {
            if (conn.peer_certificates.len == 0) {
                // Since we require a certificate from client, 
                // there must be at lest their certificate
                unreachable;
            }
            const peer_cert_raw = conn.peer_certificates[0];
            const cert: std.crypto.Certificate = .{ .buffer = peer_cert_raw, .index = 0 };
            const parsed = try cert.parse();

            const san_bytes = parsed.subjectAltName();
            var iter: san_parse.SanIterator = try .init(san_bytes);

            while (try iter.next()) |san| {
                switch (san) {
                    .uri => |uri| {
                        const prefix = "iot://device/";

                        if (!std.mem.startsWith(u8, uri, prefix)) {
                            return error.InvalidDeviceURI;
                        }

                        return std.fmt.parseInt(u32, uri[prefix.len..], 10) catch return error.MalformedId;
                    },
                    else => continue,
                }
            }

            return error.NoDeviceURI;
        }

        fn run_impl(self: *ConnectionHandler, io: std.Io, alloc: std.mem.Allocator) !void {
            // TODO: Implement
            defer self.stream.close(io);

            try self.sendMsgToServer(io, Msg{ .new_connection = self });

            var input_buffer: [ztls.input_buffer_len]u8 = undefined;
            var output_buffer: [ztls.output_buffer_len]u8 = undefined;
            var input = self.stream.reader(io, &input_buffer);
            var output = self.stream.writer(io, &output_buffer);

            // TODO: Add timeout
            var conn = ztls.server(&input.interface, &output.interface, .{
                .io = io,
                .gpa = alloc,
                .auth = self.auth,
                .client_auth = .{
                    .root_ca = self.trust,
                    .host = EXPECTED_DEVICE_DOMAIN,
                    .auth_type = .require,
                },
                .alpn_protocols = &.{ PROTOCOL_VERSION_NAME },
                .keep_peer_certificates = true,
            }) catch |err| return err;
            defer conn.deinit();

            const id = try getDeviceId(&conn);

            try self.sendMsgToServer(io, Msg{ .connection_verified = .{
                .handler = self,
                .id = id,
            }});

            // TODO: Create two coroutines for reading and writing
            // Since both of them can return only on error or cancellation
            // wait for either one of them to return, cancel another and return
            while (true) {
                try io.sleep(.fromSeconds(60), .awake);
            }
        }

        pub fn run(self: *ConnectionHandler, io: std.Io, alloc: std.mem.Allocator) void {
            self.run_impl(io, alloc) catch |err| switch (err) {
                error.Canceled => return,
                else => |connection_err| {
                    self.sendMsgToServer(io, Msg {
                        .connection_error = .{
                            .handler = self,
                            .connection_error = connection_err,
                        },
                    }) catch return;
                    return;
                },
            };

            // The run_impl must end only because of:
            // - Cancelation from IotServer
            // - Error during client handling
            unreachable;
        }
    };

    const ConnectionsPool = struct {
        alloc: std.mem.Allocator,
        pool: *std.heap.MemoryPool(PoolNode),
        handler_options: HandlerOptions,
        pool_mtx: std.Io.Mutex = .init, // Lock this mutex to work with either pool or active_connections list
        active_connections: std.DoublyLinkedList = .{},

        pub const PoolNode = struct {
            handler: ConnectionHandler,
            future: std.Io.Future(void),
            node: std.DoublyLinkedList.Node = .{},
        };

        pub const HandlerOptions = struct {
            alloc: std.mem.Allocator,
            auth: *ztls.CertKeyPair,
            trust: *ztls.crypto.x509.TrustStore,
            target_msg_queue: *std.Io.Queue(Msg),
        };

        pub const PoolError = std.mem.Allocator.Error || std.Io.Cancelable || std.Io.ConcurrentError;

        pub fn init(
            alloc: std.mem.Allocator,
            pool: *std.heap.MemoryPool(PoolNode),
            handler_options: HandlerOptions,
        ) ConnectionsPool {
            return ConnectionsPool {
                .alloc = alloc,
                .pool = pool,
                .handler_options = handler_options,
            };
        }

        // Pass ownership over stream to newly allocated connection handler
        // And notify target_msg_queue about new pending connection
        pub fn allocateConnectionHandler(self: *ConnectionsPool, io: std.Io, stream: std.Io.net.Stream) PoolError!*ConnectionHandler {
            const new_node = pool_blk: {
                try self.pool_mtx.lock(io);
                defer self.pool_mtx.unlock(io);

                break :pool_blk try self.pool.create(self.alloc);
            };
            errdefer {
                self.pool_mtx.lockUncancelable(io);
                defer self.pool_mtx.unlock(io);

                self.pool.destroy(new_node);
            }

            // TODO Create a message queue for connection
            new_node.*.handler = .{
                .stream = stream,
                .auth = self.handler_options.auth,
                .trust = self.handler_options.trust,
                .target_msg_queue = self.handler_options.target_msg_queue,
            };
            new_node.*.node = .{};
            new_node.*.future = try io.concurrent(ConnectionHandler.run, .{
                &new_node.*.handler, io, self.handler_options.alloc
            });
            errdefer new_node.*.future.cancel(io);


            try self.pool_mtx.lock(io);
            defer self.pool_mtx.unlock(io);
            self.active_connections.prepend(&new_node.*.node);

            return &new_node.*.handler;
        }

        pub fn disposeConnectionHandler(self: *ConnectionsPool, io: std.Io, handler: *ConnectionHandler) std.Io.Cancelable!void {
            var pool_node: *PoolNode = @fieldParentPtr("handler", handler);

            try self.pool_mtx.lock(io);
            self.active_connections.remove(&pool_node.*.node);
            self.pool_mtx.unlock(io);

            pool_node.future.cancel(io);

            self.pool_mtx.lockUncancelable(io);
            self.pool.destroy(pool_node);
            self.pool_mtx.unlock(io);
        }

        fn disposeConnectionHandlerNoLock(self: *ConnectionsPool, io: std.Io, handler: *ConnectionHandler) void {
            var pool_node: *PoolNode = @fieldParentPtr("handler", handler);

            self.active_connections.remove(&pool_node.*.node);
            pool_node.future.cancel(io);
            self.pool.destroy(pool_node);
        }

        // No access to this struct allowed after deinit was called
        pub fn deinit(self: *ConnectionsPool, io: std.Io) void {
            var current = self.active_connections.first;
            while (current) |node| {
                const next = node.next;

                const pool_node: *PoolNode = @fieldParentPtr("node", node);
                self.disposeConnectionHandlerNoLock(io, &pool_node.*.handler);

                current = next;
            }
        }
    };

    const ConnectionListener = struct {
        connections_pool: *ConnectionsPool,

        pub fn init(connections_pool: *ConnectionsPool) ConnectionListener {
            return ConnectionListener {
                .connections_pool = connections_pool,
            };
        }

        pub fn run(self: *ConnectionListener, io: std.Io, server: *std.Io.net.Server) void {
            while (true) {
                // TODO: Maybe send some message to log if error occures
                const stream = server.accept(io) catch |err| switch (err) {
                    error.Canceled => break,
                    else => continue,
                };
                _ = self.connections_pool.allocateConnectionHandler(io, stream) catch |err| {
                    stream.close(io);
                    switch (err) {
                        error.Canceled => break,
                        else => continue,
                    }
                };
            }
        }
    };

    pub fn init(
        addr: std.Io.net.IpAddress,
        auth: *ztls.CertKeyPair,
        trust: *ztls.crypto.x509.TrustStore,
    ) IotServer {
        return IotServer {
            .addr = addr,
            .auth = auth,
            .trust = trust,
        };
    }

    fn send_stop(io: std.Io, queue: *std.Io.Queue(Msg)) void {
        queue.putOne(io, Msg{ .stop = {} }) catch |err| switch (err) {
            error.Closed => unreachable, // Server must cancel all connections before closing queue
            error.Canceled => return,
        };
    }

    pub fn run(
        self: *IotServer, 
        io: std.Io,
        gpa: std.mem.Allocator,
        connections_alloc: std.mem.Allocator,
        connections_pool: *std.heap.MemoryPool(ConnectionsPoolNode),
    ) !void {
        var queue_buf: [64]Msg = undefined;
        var queue: std.Io.Queue(Msg) = .init(&queue_buf);
        defer queue.close(io);

        var sig_fut = try io.concurrent(signal.SignalHandler(.INT, send_stop).run, .{io, .{io, &queue}});
        defer sig_fut.cancel(io);

        var pool: ConnectionsPool = .init(connections_alloc, connections_pool, .{
            .alloc = gpa,
            .auth = self.auth,
            .trust = self.trust,
            .target_msg_queue = &queue, 
        });
        defer pool.deinit(io);

        var server = try self.addr.listen(io, .{});
        defer server.deinit(io);
        var connections_listener: ConnectionListener = .init(&pool);
        var listener_fut = try io.concurrent(ConnectionListener.run, .{
            &connections_listener, io, &server
        });
        defer listener_fut.cancel(io);

        while (true) {
            const msg = try queue.getOne(io);
            switch (msg) {
                .new_connection => std.debug.print("New connection\n", .{}),
                .stop => break,
                .connection_error => |err| {
                    std.debug.print("{any}\n", .{err.connection_error});
                    pool.disposeConnectionHandler(io, err.handler) catch break;
                },
                .connection_verified => |ver| {
                    std.debug.print("Connected {}\n", .{ver.id});
                },
                else => std.debug.print("Idk\n", .{}),
            }
        }
    }
};
