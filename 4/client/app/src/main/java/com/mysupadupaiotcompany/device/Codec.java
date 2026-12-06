package com.mysupadupaiotcompany.device;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;

public class Codec {
    public static void write(Message msg, DataOutputStream out) throws IOException {
        out.writeByte(msg.getMessageType().getCode());
        switch (msg.getMessageType()) {
            case Message.MessageType.MEASUREMENT:
                Message.Measurement measurement = (Message.Measurement) msg;

                out.writeByte(measurement.getSensorType.getCode());
                out.writeDouble(measurement.getValue());
                break;
            case Message.MessageType.COMMAND:
                Message.Command cmd = (Message.Command) msg;
                out.writeByte(cmd.getCommandType().getCode());
                switch (cmd.getCommandType()) {
                    case Message.Command.CommandType.SWITCH_TO_ECO:
                    case Message.Command.CommandType.SWITCH_TO_NORMAL:
                        break;
                    case Message.Command.CommandType.SET_MEASUREMENT_DELAY:
                        Message.Command.SetMeasurementDelay smd = (Message.Command.SetMeasurementDelay) cmd;

                        out.writeInt(smd.getDelay());
                }
            case Message.MessageType.COMMAND_ACK:
                Message.CommandAck cmd_ack = (Message.CommandAck) msg;

                Message.Command cmd = cmd_ack.getCommand();
                out.writeByte(cmd.getCommandType().getCode());
                switch (cmd.getCommandType()) {
                    case Message.Command.CommandType.SWITCH_TO_ECO:
                    case Message.Command.CommandType.SWITCH_TO_NORMAL:
                        break;
                    case Message.Command.CommandType.SET_MEASUREMENT_DELAY:
                        Message.Command.SetMeasurementDelay smd = (Message.Command.SetMeasurementDelay) cmd;

                        out.writeInt(smd.getDelay());
                }
                break;
        }
        out.flush();
    }

    public static Message read(DataInputStream in) throws IOException {
        Message.MessageType tag = Message.MessageType.fromCode(in.readUnsignedByte());

        switch (tag) {
            case Message.MessageType.MEASUREMENT:
                Message.Measurement.SensorType sensor = 
                    Message.Measurement.SensorType.fromCode(in.readUnsignedByte());
                double value = in.readDouble();
                return new Message.Measurement(sensor, value);
            case Message.MessageType.COMMAND:
                Message.Command.CommandType cmd_type = 
                    Message.Command.CommandType.fromCode(in.readUnsignedByte());
                switch (cmd_type) {
                    case Message.Command.CommandType.SWITCH_TO_ECO:
                        return new Message.Command.SwitchToEco();
                    case Message.Command.CommandType.SWITCH_TO_NORMAL:
                        return new Message.Command.SwitchToNormal();
                    case Message.Command.CommandType.SET_MEASUREMENT_DELAY:
                        int delay = in.readInt();
                        return new Message.Command.SetMeasurementDelay(delay);
                }
            case Message.MessageType.COMMAND_ACK:
                Message.Command.CommandType cmd_type = 
                    Message.Command.CommandType.fromCode(in.readUnsignedByte());
                switch (cmd_type) {
                    case Message.Command.CommandType.SWITCH_TO_ECO:
                        return new Message.CommandAck(new Message.Command.SwitchToEco());
                    case Message.Command.CommandType.SWITCH_TO_NORMAL:
                        return new Message.CommandAck(new Message.Command.SwitchToNormal());
                    case Message.Command.CommandType.SET_MEASUREMENT_DELAY:
                        int delay = in.readInt();
                        return new Message.CommandAck(new Message.Command.SetMeasurementDelay(delay));
                }
        }
    }
}
