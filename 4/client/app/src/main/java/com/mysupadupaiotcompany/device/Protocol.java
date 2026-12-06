package com.mysupadupaiotcompany.device;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;

public final class Protocol {

    public static final int TAG_MEASUREMENT = 1;
    public static final int TAG_COMMAND = 2;
    public static final int TAG_COMMAND_ACK = 3;

    public enum SensorType {
        TEMPERATURE(1),
        AIR_PRESSURE(2);

        public final int id;
        SensorType(int id) { this.id = id; }

        public static SensorType fromId(int id) throws IOException {
            for (SensorType t : values()) {
                if (t.id == id) return t;
            }
            throw new IOException("MalformedMessage: unknown SensorType " + id);
        }
    }

    public enum CommandType {
        SWITCH_TO_ECO(1),
        SWITCH_TO_NORMAL(2),
        SET_MEASUREMENT_DELAY(3);

        public final int id;
        CommandType(int id) { this.id = id; }

        public static CommandType fromId(int id) throws IOException {
            for (CommandType t : values()) {
                if (t.id == id) return t;
            }
            throw new IOException("MalformedMessage: unknown CommandType " + id);
        }
    }

    public static final class Command {
        public final CommandType type;
        public final int delay; // unsigned u32, valid when type == SET_MEASUREMENT_DELAY

        public Command(CommandType type, int delay) {
            this.type = type;
            this.delay = delay;
        }
    }

    public static final class Measurement {
        public final SensorType sensorType;
        public final double value;

        public Measurement(SensorType sensorType, double value) {
            this.sensorType = sensorType;
            this.value = value;
        }
    }

    public static final class Message {
        public final int tag;
        public final Measurement measurement;
        public final Command command;

        private Message(int tag, Measurement measurement, Command command) {
            this.tag = tag;
            this.measurement = measurement;
            this.command = command;
        }

        public static Message ofMeasurement(SensorType type, double value) {
            return new Message(TAG_MEASUREMENT, new Measurement(type, value), null);
        }

        public static Message ofCommandAck(Command cmd) {
            return new Message(TAG_COMMAND_ACK, null, cmd);
        }

        public void write(DataOutputStream out) throws IOException {
            out.writeByte(tag);
            switch (tag) {
                case TAG_MEASUREMENT:
                    out.writeByte(measurement.sensorType.id);
                    out.writeDouble(measurement.value); // big-endian IEEE 754 f64
                    break;
                case TAG_COMMAND:
                case TAG_COMMAND_ACK:
                    out.writeByte(command.type.id);
                    if (command.type == CommandType.SET_MEASUREMENT_DELAY) {
                        out.writeInt(command.delay); // big-endian u32
                    }
                    break;
                default:
                    throw new IOException("Unknown tag: " + tag);
            }
            out.flush();
        }

        public static Message read(DataInputStream in) throws IOException {
            int tag = in.readUnsignedByte();
            switch (tag) {
                case TAG_MEASUREMENT: {
                    SensorType sensor = SensorType.fromId(in.readUnsignedByte());
                    double value = in.readDouble();
                    return new Message(TAG_MEASUREMENT, new Measurement(sensor, value), null);
                }
                case TAG_COMMAND:
                case TAG_COMMAND_ACK: {
                    CommandType cmdType = CommandType.fromId(in.readUnsignedByte());
                    int delay = 0;
                    if (cmdType == CommandType.SET_MEASUREMENT_DELAY) {
                        delay = in.readInt();
                    }
                    return new Message(tag, null, new Command(cmdType, delay));
                }
                default:
                    throw new IOException("MalformedMessage: unknown tag " + tag);
            }
        }
    }
}
