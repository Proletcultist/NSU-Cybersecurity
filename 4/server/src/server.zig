const std = @import("std");
const ztls = @import("ztls");
const signal = @import("signal.zig");

pub const IotServer = struct {
    addr: std.Io.net.IpAddress,
    auth: *ztls.CertKeyPair,
    trust: *ztls.crypto.x509.TrustStore,

    pub const Msg = union(enum) {
        // From signal handler
        stop: void,

        // From DeviceConnectionHandler
        new_connection: *ConnectionHandler,
        disconnected: *ConnectionHandler,
        measurement: ConnectionHandler.Measurement,
    };

    pub const ConnectionsPoolNode = ConnectionsPool.PoolNode;

    const ConnectionHandler = struct {
        stream: std.Io.net.Stream,
        auth: *ztls.CertKeyPair,
        trust: *ztls.crypto.x509.TrustStore,
        target_msg_queue: *std.Io.Queue(Msg),

        pub const Options = struct {
            auth: *ztls.CertKeyPair,
            trust: *ztls.crypto.x509.TrustStore,
            target_msg_queue: *std.Io.Queue(Msg),
        };

        pub const Measurement = struct {
            value: f64,
        };

        pub fn run(self: *ConnectionHandler, io: std.Io) void {
            // TODO: Implement
            _ = self.target_msg_queue.putOne(io, Msg{ .new_connection = self }) catch |err| switch (err) {
                std.Io.QueueClosedError.Closed => unreachable, // ConnectionPool must cancel all connections before server will close queue
                std.Io.Cancelable.Canceled => return,
            };
        }
    };

    const ConnectionsPool = struct {
        io: std.Io,
        alloc: std.mem.Allocator,
        pool: *std.heap.MemoryPool(PoolNode),
        handler_options: ConnectionHandler.Options,
        pool_mtx: std.Io.Mutex = .init,
        active_connections: std.DoublyLinkedList = .{},
        connection_futures: std.Io.Group = .init,

        pub const PoolNode = struct {
            handler: ConnectionHandler,
            future: std.Io.Future(void),
            node: std.DoublyLinkedList.Node = .{},
        };

        pub const PoolError = std.mem.Allocator.Error || std.Io.Cancelable || std.Io.ConcurrentError;

        pub fn init(
            io: std.Io,
            alloc: std.mem.Allocator,
            pool: *std.heap.MemoryPool(PoolNode),
            handler_options: ConnectionHandler.Options,
        ) ConnectionsPool {
            return ConnectionsPool {
                .io = io,
                .alloc = alloc,
                .pool = pool,
                .handler_options = handler_options,
            };
        }

        // Pass ownership over stream to newly allocated connection handler
        // And notify target_msg_queue about new pending connection
        pub fn allocateConnectionHandler(self: *ConnectionsPool, stream: std.Io.net.Stream) PoolError!*ConnectionHandler {
            try self.pool_mtx.lock(self.io);
            defer self.pool_mtx.unlock(self.io);

            const new_node = try self.pool.create(self.alloc);
            errdefer self.pool.destroy(new_node);

            // TODO Create a message queue for connection
            new_node.*.handler = .{
                .stream = stream,
                .auth = self.handler_options.auth,
                .trust = self.handler_options.trust,
                .target_msg_queue = self.handler_options.target_msg_queue,
            };
            new_node.*.node = .{};
            new_node.*.future = try self.io.concurrent(ConnectionHandler.run, .{&new_node.*.handler, self.io});
            errdefer new_node.*.future.cancel(self.io);

            self.active_connections.prepend(&new_node.*.node);
            errdefer self.active_connections.remove(&new_node.*.node);

            return &new_node.*.handler;
        }

        pub fn disposeConnectionHandler(self: *ConnectionsPool, handler: *ConnectionHandler) std.Io.Cancelable!void {
            try self.pool_mtx.lock(self.io);
            defer self.pool_mtx.unlock(self.io);

            var pool_node: *PoolNode = @fieldParentPtr("handler", handler);

            self.active_connections.remove(&pool_node.*.node);
            pool_node.future.cancel(self.io);
            self.pool.destroy(pool_node);
        }

        fn disposeConnectionHandlerNoLock(self: *ConnectionsPool, handler: *ConnectionHandler) void {
            var pool_node: *PoolNode = @fieldParentPtr("handler", handler);

            self.active_connections.remove(&pool_node.*.node);
            pool_node.future.cancel(self.io);
            self.pool.destroy(pool_node);
        }

        // No access to this struct allowed after deinit was called
        pub fn deinit(self: *ConnectionsPool) void {
            var current = self.active_connections.first;
            while (current) |node| {
                const next = node.next;

                const pool_node: *PoolNode = @fieldParentPtr("node", node);
                self.disposeConnectionHandlerNoLock(&pool_node.*.handler);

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
                _ = try_blk: {
                    const stream = server.accept(io) 
                        catch |err| break :try_blk err;
                    errdefer stream.close(io);

                    _ = self.connections_pool.allocateConnectionHandler(stream)
                        catch |err| break :try_blk err;
                } catch |err| switch (err) {
                    std.Io.Cancelable.Canceled => break,
                    else => continue, // TODO: Maybe send messahe to log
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
            std.Io.QueueClosedError.Closed => unreachable, // Server must cancel all connections before closing queue
            std.Io.Cancelable.Canceled => return,
        };
    }

    pub fn run(
        self: *IotServer, 
        io: std.Io,
        connections_alloc: std.mem.Allocator,
        connections_pool: *std.heap.MemoryPool(ConnectionsPoolNode),
    ) !void {
        var queue_buf: [64]Msg = undefined;
        var queue: std.Io.Queue(Msg) = .init(&queue_buf);
        defer queue.close(io);

        var sig_fut = try io.concurrent(signal.SignalHandler(.INT, send_stop).run, .{io, .{io, &queue}});
        defer sig_fut.cancel(io);

        var pool: ConnectionsPool = .init(io, connections_alloc, connections_pool, .{
            .auth = self.auth,
            .trust = self.trust,
            .target_msg_queue = &queue, 
        });
        defer pool.deinit();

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
                else => std.debug.print("Idk\n", .{}),
            }
        }
    }
};
