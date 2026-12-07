const std = @import("std");
pub const ztls = @import("ztls");
const time = @import("zig-time");
const signal = @import("signal.zig");
const san_parse = @import("san_parse.zig");
const protocol = @import("protocol.zig");
const timeout = @import("timeout.zig");

pub const IotServer = struct {
    addr: std.Io.net.IpAddress,
    auth: *ztls.CertKeyPair,
    trust: *ztls.TrustStore,
    authorized_ids: []const u32,

    const PROTOCOL_VERSION_NAME = "noname/1.0";
    const EXPECTED_DEVICE_DOMAIN = "device.mysupadupaiotcompany.com";

    const ConnectionError = struct {
        handler: *ConnectionHandler,
        connection_error: anyerror,
    };

    const ConnectionNack = struct {
        handler: *ConnectionHandler,
        command: protocol.Command,
    };

    const DeviceMeasurement = struct {
        handler: *ConnectionHandler,
        measurement: protocol.Measurement,
    };

    pub const Msg = union(enum) {
        // From signal handler
        stop: void,

        // From UserInputHandler
        turn_on_eco: void,
        turn_on_normal: void,
        change_delay: u32,
        user_input_error: anyerror,
        nack: ConnectionNack,

        // From DeviceConnectionHandler
        new_connection: *ConnectionHandler,
        connection_verified: *ConnectionHandler,
        connection_error: ConnectionError,
        measurement: DeviceMeasurement,

        // From ConnectionListener
        listener_error: anyerror,
    };

    pub const ConnectionsPoolNode = ConnectionsPool.PoolNode;

    const ConnectionHandler = struct {
        stream: std.Io.net.Stream,
        auth: *ztls.CertKeyPair,
        trust: *ztls.TrustStore,
        authorized_ids: []const u32,
        target_msg_queue: *std.Io.Queue(Msg),

        id: ?u32 = null,
        ready: std.atomic.Value(bool) = .init(false),
        connection_msg_queue_buffer: [64]protocol.Command = undefined,
        connection_msg_queue: std.Io.Queue(protocol.Command),
        ack_sync: PendingAck = .{},

        // Default timeout is 10 seconds, will be changed if device change its' delay
        read_timeout: std.Io.Duration = .fromSeconds(10),

        const COMMAND_ACK_TIMEOUT: std.Io.Timeout = .{
            .duration = .{
                .raw = .fromSeconds(2),
                .clock = .awake,
            },
        };
        const HANDSHAKE_TIMEOUT: std.Io.Duration = .fromSeconds(1);
        const WRITE_TIMEOUT: std.Io.Duration = .fromSeconds(2);
        const READ_TIMEOUT_PADDING: u32 = 1000; // 1000 ms

        const PendingAck = struct {
            mtx: std.Io.Mutex = .init,
            cond: std.Io.Condition = .init,
            expected_command: ?protocol.Command = null,
        };

        const WorkerResult = union(enum) {
            reader: anyerror,
            writer: anyerror,
        };

        fn writeFlush(msg: protocol.Message, writer: *std.Io.Writer) !void {
            try msg.write(writer);
            try writer.flush();
        }

        fn writeLoop(
            self: *ConnectionHandler,
            io: std.Io,
            tls_writer: *ztls.Connection.Writer,
        ) anyerror!noreturn {
            const writer = &tls_writer.interface;
            while (true) {
                const cmd = try self.connection_msg_queue.getOne(io);

                {
                    try self.ack_sync.mtx.lock(io);
                    defer self.ack_sync.mtx.unlock(io);

                    self.ack_sync.expected_command = cmd;
                }

                const msg = protocol.Message {
                    .command = cmd,
                };

                try try timeout.runWithTimeout(io, WRITE_TIMEOUT, writeFlush, .{msg, writer});

                try self.ack_sync.mtx.lock(io);
                defer self.ack_sync.mtx.unlock(io);

                while (self.ack_sync.expected_command != null) {
                    self.ack_sync.cond.waitTimeout(io, &self.ack_sync.mtx, COMMAND_ACK_TIMEOUT) catch |err| switch (err) {
                        error.Timeout => return error.CommandAckTimeout,
                        error.Canceled => return error.Canceled,
                    };
                }
            }
        }

        fn readLoop(
            self: *ConnectionHandler,
            io: std.Io,
            tls_reader: *ztls.Connection.Reader,
        ) anyerror!noreturn {
            const reader = &tls_reader.interface;
            while (true) {
                const msg = (try timeout.runWithTimeout(io, self.read_timeout, protocol.Message.read, .{reader})) catch |err| switch (err) {
                    error.EndOfStream => return error.ConnectionClosed,
                    error.MalformedMessage => return error.MalformedMessage,
                    error.ReadFailed => return tls_reader.err.?,
                };

                switch (msg) {
                    .measurement => |m| {
                        try sendMsg(io, self.target_msg_queue, Msg{
                            .measurement = .{
                                .handler = self,
                                .measurement = m,
                            }
                        });
                    },
                    .command_ack => |ack| {
                        try self.ack_sync.mtx.lock(io);
                        defer self.ack_sync.mtx.unlock(io);

                        const expected = self.ack_sync.expected_command orelse
                            return error.UnexpectedCommandAck;

                        if (!std.meta.eql(ack.command, expected)) {
                            return error.MismatchedCommandAck;
                        }
                        switch (ack.command) {
                            .set_measurement_delay => |ms| {
                                self.read_timeout = .fromMilliseconds(ms +| READ_TIMEOUT_PADDING);
                            },
                            else => {}
                        }

                        self.ack_sync.expected_command = null;
                        self.ack_sync.cond.signal(io);
                    },
                    .command_nack => |nack| {
                        {
                            try self.ack_sync.mtx.lock(io);
                            defer self.ack_sync.mtx.unlock(io);

                            const expected = self.ack_sync.expected_command orelse
                                return error.UnexpectedCommandNack;

                            if (!std.meta.eql(nack.command, expected)) {
                                return error.MismatchedCommandNack;
                            }

                            self.ack_sync.expected_command = null;
                            self.ack_sync.cond.signal(io);
                        }
                        try sendMsg(io, self.target_msg_queue, Msg{
                            .nack = .{
                                .handler = self,
                                .command = nack.command,
                            }
                        });
                    },
                    .command => return error.UnexpectedCommandFromDevice,
                }
            }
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
                            continue;
                        }

                        return std.fmt.parseInt(u32, uri[prefix.len..], 10) catch continue;
                    },
                    else => continue,
                }
            }

            return error.NoValidDeviceURI;
        }

        fn readLoopWrapper(self: *ConnectionHandler, io: std.Io, tls_reader: *ztls.Connection.Reader) anyerror {
            readLoop(self, io, tls_reader) catch |err| return err;
        }

        fn writeLoopWrapper(self: *ConnectionHandler, io: std.Io, tls_writer: *ztls.Connection.Writer) anyerror {
            writeLoop(self, io, tls_writer) catch |err| return err;
        }

        fn handshake(
            self: *ConnectionHandler,
            io: std.Io, 
            alloc: std.mem.Allocator,
            input: *std.Io.Reader,
            output: *std.Io.Writer,
        ) !ztls.Connection {
            return ztls.server(input, output, .{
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
        }

        // The run_impl must end only because of:
        // - Cancelation from IotServer
        // - Error during client handling
        fn run_impl(self: *ConnectionHandler, io: std.Io, alloc: std.mem.Allocator) !noreturn {
            defer self.connection_msg_queue.close(io); 

            var input_buffer: [ztls.input_buffer_len]u8 = undefined;
            var output_buffer: [ztls.output_buffer_len]u8 = undefined;
            var input = self.stream.reader(io, &input_buffer);
            var output = self.stream.writer(io, &output_buffer);

            var conn = try try timeout.runWithTimeout(io, HANDSHAKE_TIMEOUT, handshake, .{
                self, io, alloc,
                &input.interface, &output.interface,
            });
            defer conn.deinit();

            var read_buffer: [16 * 1024]u8 = undefined;
            var write_buffer: [16 * 1024]u8 = undefined;
            var reader = conn.reader(&read_buffer);
            var writer = conn.writer(&write_buffer);

            self.id = try getDeviceId(&conn);
            if (std.mem.indexOfScalar(u32, self.authorized_ids, self.id.?) == null) {
                return error.UnauthorizedDeviceID;
            }

            try sendMsg(io, self.target_msg_queue, Msg{ .connection_verified =  self });

            self.ready.store(true, .release);

            var select_buf: [2]WorkerResult = undefined;
            var sel: std.Io.Select(WorkerResult) = .init(io, &select_buf);
            defer sel.cancelDiscard();

            try sel.concurrent(.reader, readLoopWrapper, .{ self, io, &reader });
            try sel.concurrent(.writer, writeLoopWrapper, .{ self, io, &writer });

            const first = try sel.await();
            return switch (first) {
                .reader => |err| err,
                .writer => |err| err,
            };
        }

        pub fn run(self: *ConnectionHandler, io: std.Io, alloc: std.mem.Allocator) void {
            self.run_impl(io, alloc) catch |err| switch (err) {
                error.Canceled, error.Closed => return,
                else => |connection_err| {
                    sendMsg(io, self.target_msg_queue, Msg {
                        .connection_error = .{
                            .handler = self,
                            .connection_error = connection_err,
                        },
                    }) catch return;
                    return;
                },
            };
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
            future: ?std.Io.Future(void) = null,
            node: std.DoublyLinkedList.Node = .{},
        };

        pub const HandlerOptions = struct {
            auth: *ztls.CertKeyPair,
            trust: *ztls.TrustStore,
            authorized_ids: []const u32,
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
            try self.pool_mtx.lock(io);
            defer self.pool_mtx.unlock(io);

            const new_node = try self.pool.create(self.alloc);
            new_node.* = .{
                .handler = .{
                    .stream = stream,
                    .auth = self.handler_options.auth,
                    .trust = self.handler_options.trust,
                    .authorized_ids = self.handler_options.authorized_ids,
                    .target_msg_queue = self.handler_options.target_msg_queue,
                    .connection_msg_queue = .init(&new_node.*.handler.connection_msg_queue_buffer),
                },
            };

            self.active_connections.prepend(&new_node.*.node);

            return &new_node.*.handler;
        }

        pub fn runConnectionHandler(self: *ConnectionsPool, io: std.Io, gpa: std.mem.Allocator, handler: *ConnectionHandler) std.Io.ConcurrentError!void {
            _ = self;
            const pool_node: *ConnectionsPoolNode = @fieldParentPtr("handler", handler);

            pool_node.*.future = try io.concurrent(ConnectionHandler.run, .{
                handler, io, gpa,
            });
        }

        pub fn disposeConnectionHandler(self: *ConnectionsPool, io: std.Io, handler: *ConnectionHandler) std.Io.Cancelable!void {
            const pool_node: *PoolNode = @fieldParentPtr("handler", handler);

            if (pool_node.future) |*future| {
                future.cancel(io);
            }

            handler.stream.close(io);
            try self.pool_mtx.lock(io);
            defer self.pool_mtx.unlock(io);

            self.active_connections.remove(&pool_node.*.node);
            self.pool.destroy(pool_node);
        }

        fn disposeConnectionHandlerNoLock(self: *ConnectionsPool, io: std.Io, handler: *ConnectionHandler) void {
            const pool_node: *PoolNode = @fieldParentPtr("handler", handler);

            if (pool_node.future) |*future| {
                future.cancel(io);
            }

            handler.stream.close(io);
            self.active_connections.remove(&pool_node.*.node);
            self.pool.destroy(pool_node);
        }

        // No access to this struct allowed after deinit was called
        pub fn deinit(self: *ConnectionsPool, io: std.Io) void {
            var current = self.active_connections.first;
            while (current) |node| {
                const next = node.next;

                const pool_node: *PoolNode = @alignCast(@fieldParentPtr("node", node));
                self.disposeConnectionHandlerNoLock(io, &pool_node.*.handler);

                current = next;
            }
        }
    };

    const ConnectionListener = struct {
        connections_pool: *ConnectionsPool,
        target_msg_queue: *std.Io.Queue(Msg),

        pub fn init(connections_pool: *ConnectionsPool, target_msg_queue: *std.Io.Queue(Msg)) ConnectionListener {
            return ConnectionListener {
                .connections_pool = connections_pool,
                .target_msg_queue = target_msg_queue,
            };
        }

        pub fn run(self: *ConnectionListener, io: std.Io, server: *std.Io.net.Server) void {
            while (true) {
                const stream = server.accept(io) catch |err| switch (err) {
                    error.Canceled => break,
                    error.NetworkDown, error.Unexpected => |fatal_err| {
                        sendMsg(io, self.target_msg_queue, Msg{ .listener_error = fatal_err }) catch break;
                        break;
                    },
                    error.SocketNotListening => unreachable,
                    else => continue,
                };
                const new_connection = self.connections_pool.allocateConnectionHandler(io, stream) catch |err| {
                    stream.close(io);
                    switch (err) {
                        error.Canceled => break,
                        else => continue,
                    }
                };
                sendMsg(io, self.target_msg_queue, Msg{ .new_connection = new_connection }) catch break;
            }
        }
    };

    const UserInputHandler = struct {
        target_msg_queue: *std.Io.Queue(Msg),

        pub fn init(target_msg_queue: *std.Io.Queue(Msg)) UserInputHandler {
            return UserInputHandler {
                .target_msg_queue = target_msg_queue,
            };
        }

        pub fn run(self: *UserInputHandler, io: std.Io, reader: *std.Io.Reader) void {
            var delay_acc: ?u32 = null;
            var skip_digits = false;

            while (true) {
                const byte = reader.takeByte() catch |err| switch (err) {
                    error.EndOfStream => {
                        sendMsg(io, self.target_msg_queue, Msg{ .stop = {} }) catch break;
                        break;
                    },
                    error.ReadFailed => {
                        sendMsg(io, self.target_msg_queue, Msg{ .user_input_error = error.ReadFailed }) catch break;
                        break;
                    },
                };

                switch (byte) {
                    '0'...'9' => {
                        if (!skip_digits) {
                            const digit: u32 = byte - '0';
                            const current = delay_acc orelse 0;

                            const mul = @mulWithOverflow(current, 10);
                            const add = @addWithOverflow(mul[0], digit);
                            if (mul[1] != 0 or add[1] != 0) {
                                delay_acc = null;
                                skip_digits = true;
                            } else {
                                delay_acc = add[0];
                            }
                        }
                    },
                    'd' => {
                        skip_digits = false;
                        if (delay_acc) |delay| {
                            delay_acc = null;
                            sendMsg(io, self.target_msg_queue, Msg{ .change_delay = delay }) catch break;
                        }
                    },
                    'e' => {
                        skip_digits = false;
                        delay_acc = null;
                        sendMsg(io, self.target_msg_queue, Msg{ .turn_on_eco = {} }) catch break;
                    },
                    'n' => {
                        skip_digits = false;
                        delay_acc = null;
                        sendMsg(io, self.target_msg_queue, Msg{ .turn_on_normal = {} }) catch break;
                    },
                    else => {
                        skip_digits = false;
                        delay_acc = null;
                    },
                }
            }
        }
    };

    pub fn init(
        addr: std.Io.net.IpAddress,
        auth: *ztls.CertKeyPair,
        trust: *ztls.TrustStore,
        authorized_ids: []const u32,
    ) IotServer {
        return IotServer {
            .addr = addr,
            .auth = auth,
            .trust = trust,
            .authorized_ids = authorized_ids,
        };
    }

    fn sendMsg(io: std.Io, queue: *std.Io.Queue(Msg), msg: Msg) (std.Io.Cancelable || std.Io.QueueClosedError)!void {
        try queue.putOne(io, msg);
    }

    fn sigintHandler(io: std.Io, queue: *std.Io.Queue(Msg)) void {
        sendMsg(io, queue, Msg{ .stop = {} }) catch {};
    }

    fn broadcastCommandToDevices(io: std.Io, connections_pool: *ConnectionsPool, cmd: protocol.Command) std.Io.Cancelable!void {
        var targets = get_targets_blk: {
            try connections_pool.pool_mtx.lock(io);
            defer connections_pool.pool_mtx.unlock(io);

            const ret = connections_pool.active_connections;
            connections_pool.active_connections = .{};

            break :get_targets_blk ret;
        };
        defer {
            connections_pool.pool_mtx.lockUncancelable(io);
            defer connections_pool.pool_mtx.unlock(io);

            connections_pool.active_connections.concatByMoving(&targets);
        }

        var current = targets.first;
        while (current) |node| : (current = node.next) {
            const pool_node: *ConnectionsPoolNode = @alignCast(@fieldParentPtr("node", node));
            if (pool_node.handler.ready.load(.acquire)) {
                pool_node.handler.connection_msg_queue.putOne(io, cmd) catch |err| switch (err) {
                    error.Closed => continue,
                    error.Canceled => return error.Canceled,
                };
            }
        }
    }

    pub fn run(
        self: *IotServer, 
        io: std.Io,
        gpa: std.mem.Allocator,
        connections_alloc: std.mem.Allocator,
        connections_pool: *std.heap.MemoryPool(ConnectionsPoolNode),
        log_writer: *std.Io.Writer,
        user_input_reader: *std.Io.Reader,
    ) !void {
        var queue_buf: [64]Msg = undefined;
        var queue: std.Io.Queue(Msg) = .init(&queue_buf);

        var sig_fut = try io.concurrent(signal.SignalHandler(.INT, sigintHandler).run, .{io, .{io, &queue}});
        defer sig_fut.cancel(io);

        var user_input_handler: UserInputHandler = .init(&queue);
        var user_input_fut = try io.concurrent(UserInputHandler.run, .{
            &user_input_handler, io, user_input_reader,
        });
        defer user_input_fut.cancel(io);

        var pool: ConnectionsPool = .init(connections_alloc, connections_pool, .{
            .auth = self.auth,
            .trust = self.trust,
            .authorized_ids = self.authorized_ids,
            .target_msg_queue = &queue, 
        });
        defer pool.deinit(io);

        var server = try self.addr.listen(io, .{});
        defer server.deinit(io);
        var connections_listener: ConnectionListener = .init(&pool, &queue);
        var listener_fut = try io.concurrent(ConnectionListener.run, .{
            &connections_listener, io, &server
        });
        defer listener_fut.cancel(io);

        defer queue.close(io);

        try log_writer.print("Listening for connections\n", .{});
        try log_writer.flush();

        while (true) {
            const msg = try queue.getOne(io);
            switch (msg) {
                .stop => {
                    try log_writer.print("Stopping server...\n", .{});
                    try log_writer.flush();
                    break;
                },
                .new_connection => |handler| {
                    try log_writer.print("[{f} id {?}] New connection\n", .{
                        handler.stream.socket.address,
                        handler.id,
                    });
                    try log_writer.flush();
                    try pool.runConnectionHandler(io, gpa, handler);
                },
                .connection_error => |err| {
                    try log_writer.print("[{f} id {?}]: Connection error {s}\n", .{
                        err.handler.stream.socket.address,
                        err.handler.id,
                        @errorName(err.connection_error),
                    });
                    try log_writer.flush();
                    pool.disposeConnectionHandler(io, err.handler) catch break;
                },
                .connection_verified => |handler| {
                    try log_writer.print("[{f} id {?}] Connection verified\n", .{
                        handler.stream.socket.address,
                        handler.id,
                    });
                    try log_writer.flush();
                },
                .turn_on_eco => {
                    try log_writer.print("Switching devices to eco mode...\n", .{});
                    try log_writer.flush();
                    broadcastCommandToDevices(io, &pool, protocol.Command { 
                        .switch_to_eco = {},
                    }) catch break;
                    try log_writer.print("Successful\n", .{});
                    try log_writer.flush();
                },
                .turn_on_normal => {
                    try log_writer.print("Switching devices to normal mode...\n", .{});
                    try log_writer.flush();
                    broadcastCommandToDevices(io, &pool, protocol.Command {
                        .switch_to_normal = {},
                    }) catch break;
                    try log_writer.print("Successful\n", .{});
                    try log_writer.flush();
                },
                .change_delay => |delay| {
                    try log_writer.print("Changing delay to {}...\n", .{delay});
                    try log_writer.flush();
                    broadcastCommandToDevices(io, &pool, protocol.Command { 
                        .set_measurement_delay = delay,
                    }) catch break;
                    try log_writer.print("Successful\n", .{});
                    try log_writer.flush();
                },
                .user_input_error => |err| {
                    try log_writer.print("Fatal user input error: {s}\n", .{@errorName(err)});
                    try log_writer.flush();
                    break;
                },
                .nack => |nack| {
                    try log_writer.print("[{f} id {?}] Device rejected command {f}]\n", .{
                        nack.handler.stream.socket.address,
                        nack.handler.id,
                        nack.command,
                    });
                    try log_writer.flush();
                },
                .listener_error => |err| {
                    try log_writer.print("Fatal listener error: {s}\n", .{@errorName(err)});
                    try log_writer.flush();
                    break;
                },
                .measurement => |measurement| {
                    try log_writer.print("[{f} id {?}] {f}: Measurement {?s}: {}\n", .{
                        measurement.handler.stream.socket.address,
                        measurement.handler.id,
                        time.Time.fromTimestamp(measurement.measurement.timestamp).setLoc(time.UTC),
                        std.enums.tagName(protocol.SensorType, measurement.measurement.sensor_type),
                        measurement.measurement.value,
                    });
                    try log_writer.flush();
                },
            }
        }
    }
};
