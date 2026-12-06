package com.mysupadupaiotcompany.device;

import java.io.IOException;

public interface Message {
    MessageType getMessageType();

    public enum MessageType {
        MEASUREMENT((byte) 1),
        COMMAND((byte) 2),
        COMMAND_ACK((byte) 3);

        private final byte code;
        MessageType(byte code) { this.code = code; }

        public byte getCode() {
            return code;
        }

        public static MessageType fromCode(byte code) throws IOException {
            for (MessageType t : values()) {
                if (t.getCode() == code) {
                    return t;
                }
            }
            throw new IOException("MalformedMessage: unknown tag " + code);
        }
    }

    public class Measurement implements Message {
        private final SensorType sensorType;
        private final double value;

        @Override
        public MessageType getMessageType() {
            return MessageType.MEASUREMENT;
        }

        public SensorType getSensorType() {
            return sensorType;
        }

        public double getValue() {
            return value;
        }

        public Measurement(SensorType sensorType, double value) {
            this.sensorType = sensorType;
            this.value = value;
        }

        public enum SensorType {
            TEMPERATURE(1),
            AIR_PRESSURE(2);

            private final byte code;
            SensorType(byte code) { this.code = code; }

            public byte getCode() {
                return code;
            }

            public static SensorType fromCode(byte code) throws IOException {
                for (SensorType t : values()) {
                    if (t.getCode() == code) {
                        return t;
                    }
                }
                throw new IOException("MalformedMessage: unknown SensorType " + code);
            }
        }
    }

    public abstract class Command extends Message {
        public abstract CommandType getCommandType();

        @Override
        public MessageType getMessageType() {
            return MessageType.COMMAND;
        }

        public class SetMeasurementDelay extends Command {
            private final int delay;

            public SetMeasurementDelay(int delay) {
                this.delay = delay;
            }

            @Override
            public CommandType getCommandType() {
                return CommandType.SET_MEASUREMENT_DELAY;
            }

            public int getDelay() {
                return delay;
            }
        }

        public class SwitchToEco extends Command {
            @Override
            public CommandType getCommandType() {
                return CommandType.SWITCH_TO_ECO;
            }
        }

        public class SwitchToNormal extends Command {
            @Override
            public CommandType getCommandType() {
                return CommandType.SWITCH_TO_NORMAL;
            }
        }

        public enum CommandType {
            SWITCH_TO_ECO((byte) 1),
            SWITCH_TO_NORMAL((byte) 2),
            SET_MEASUREMENT_DELAY((byte) 3);

            private final byte code;
            CommandType(byte code) { this.code = code; }

            public static CommandType fromCode(byte code) throws IOException {
                for (CommandType t : values()) {
                    if (t.getCode() == code) {
                        return t;
                    }
                }
                throw new IOException("MalformedMessage: unknown CommandType " + code);
            }
        }
    }

    public class CommandAck implements Message {
        private final Command command;

        public CommandAck(Command command) {
            this.command = command;
        }

        @Override
        public MessageType getMessageType() {
            return MessageType.COMMAND_ACK;
        }

        public Command getCommand() {
            return command;
        }
    }

    public static final class Message {
        private final MessageType type;
        private final Measurement measurement;
        private final Command command;

        public MessageType getType() {
            return type;
        }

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

    }
}
