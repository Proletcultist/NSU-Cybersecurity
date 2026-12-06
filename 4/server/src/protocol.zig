const std = @import("std");

pub const Tag = enum(u8) {
    measurement = 1,
    command = 2,
    command_ack = 3,
};

pub const SensorType = enum(u8) {
    temperature = 1,
    air_pressure = 2,
};

pub const Measurement = struct {
    sensor_type: SensorType,
    value: f64,
};

pub const CommandType = enum(u8) {
    switch_to_eco = 1,
    switch_to_normal = 2,
    set_measurement_delay = 3,
};

pub const Command = union(CommandType) {
    switch_to_eco: void,
    switch_to_normal: void,
    set_measurement_delay: u32,
};

pub const CommandAck = struct {
    command: Command,
};

pub const Message = union(Tag) {
    measurement: Measurement,
    command: Command,
    command_ack: CommandAck,

    pub const ReadError = std.Io.Reader.Error || error{
        MalformedMessage,
    };

    pub fn write(self: Message, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeByte(@intFromEnum(self));

        switch (self) {
            .measurement => |m| {
                try writer.writeByte(@intFromEnum(m.sensor_type));
                try writer.writeInt(u64, @bitCast(m.value), .big);
            },
            .command => |c| {
                try writer.writeByte(@intFromEnum(c));

                switch (c) {
                    .switch_to_eco, .switch_to_normal => {},
                    .set_measurement_delay => |delay| {
                        try writer.writeInt(u32, delay, .big);
                    },
                }
            },
            .command_ack => |ack| {
                const c = ack.command;
                try writer.writeByte(@intFromEnum(c));

                switch (c) {
                    .switch_to_eco, .switch_to_normal => {},
                    .set_measurement_delay => |delay| {
                        try writer.writeInt(u32, delay, .big);
                    },
                }
            },
        }
    }

    pub fn read(reader: *std.Io.Reader) ReadError!Message {
        const raw_tag = try reader.takeByte();
        const tag = std.enums.fromInt(Tag, raw_tag)
            orelse return error.MalformedMessage;

        switch (tag) {
            .measurement => {
                const raw_sensor_type = try reader.takeByte();
                const sensor_type = std.enums.fromInt(SensorType, raw_sensor_type) 
                    orelse return error.MalformedMessage;
                const raw_value = try reader.takeInt(u64, .big);
                const value: f64 = @bitCast(raw_value);

                return .{ .measurement = .{
                        .sensor_type = sensor_type,
                        .value = value,
                } };
            },
            .command => {
                const raw_command_type = try reader.takeByte();
                const command_type = std.enums.fromInt(CommandType, raw_command_type)
                    orelse return error.MalformedMessage;

                switch (command_type) {
                    .switch_to_eco => {
                        return .{ .command = .{
                            .switch_to_eco = {},
                        } };
                    },
                    .switch_to_normal => {
                        return .{ .command = .{
                            .switch_to_normal = {},
                        } };
                    },
                    .set_measurement_delay => {
                        const delay = try reader.takeInt(u32, .big);

                        return .{ .command = .{
                            .set_measurement_delay = delay,
                        } };
                    },
                }
            },
            .command_ack => {
                const raw_command_type = try reader.takeByte();
                const command_type = std.enums.fromInt(CommandType, raw_command_type)
                    orelse return error.MalformedMessage;

                switch (command_type) {
                    .switch_to_eco => {
                        return .{ .command_ack =  .{
                            .command = .{
                                .switch_to_eco = {},
                            },
                        } };
                    },
                    .switch_to_normal => {
                        return .{ .command_ack = .{
                            .command = .{
                                .switch_to_normal = {},
                            },
                        } };
                    },
                    .set_measurement_delay => {
                        const delay = try reader.takeInt(u32, .big);

                        return .{ .command_ack = .{
                            .command = .{
                                .set_measurement_delay = delay,
                            },
                        } };
                    },
                }
            },
        }
    }
};
