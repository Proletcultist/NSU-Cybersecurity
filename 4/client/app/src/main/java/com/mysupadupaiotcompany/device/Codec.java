package com.mysupadupaiotcompany.device;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;

public class Codec {
    public static void write(Message msg, DataOutputStream out) throws IOException {
        out.writeByte(msg.getMessageType().getCode());
        switch (msg.getMessageType()) {
            case MEASUREMENT:
                Message.Measurement measurement = (Message.Measurement) msg;

                out.writeByte(measurement.getSensorType().getCode());
                out.writeLong(measurement.getTimestamp());
                out.writeDouble(measurement.getValue());
                break;
            case COMMAND:
                Message.Command cmd = (Message.Command) msg;
                out.writeByte(cmd.getCommandType().getCode());
                switch (cmd.getCommandType()) {
                    case SWITCH_TO_ECO:
                    case SWITCH_TO_NORMAL:
                        break;
                    case SET_MEASUREMENT_DELAY:
                        Message.Command.SetMeasurementDelay smd = (Message.Command.SetMeasurementDelay) cmd;

                        out.writeInt(smd.getDelay());
                        break;
                }
                break;
            case COMMAND_ACK:
                Message.CommandAck cmd_ack = (Message.CommandAck) msg;

                Message.Command inner_cmd = cmd_ack.getCommand();
                out.writeByte(inner_cmd.getCommandType().getCode());
                switch (inner_cmd.getCommandType()) {
                    case SWITCH_TO_ECO:
                    case SWITCH_TO_NORMAL:
                        break;
                    case SET_MEASUREMENT_DELAY:
                        Message.Command.SetMeasurementDelay smd = (Message.Command.SetMeasurementDelay) inner_cmd;

                        out.writeInt(smd.getDelay());
                        break;
                }
                break;
            case COMMAND_NACK:
                Message.CommandNack cmd_nack = (Message.CommandNack) msg;

                Message.Command nack_inner_cmd = cmd_nack.getCommand();
                out.writeByte(nack_inner_cmd.getCommandType().getCode());
                switch (nack_inner_cmd.getCommandType()) {
                    case SWITCH_TO_ECO:
                    case SWITCH_TO_NORMAL:
                        break;
                    case SET_MEASUREMENT_DELAY:
                        Message.Command.SetMeasurementDelay smd = (Message.Command.SetMeasurementDelay) nack_inner_cmd;

                        out.writeInt(smd.getDelay());
                        break;
                }
                break;
        }
        out.flush();
    }

    public static Message read(DataInputStream in) throws IOException {
        Message.MessageType tag = Message.MessageType.fromCode(in.readByte());

        switch (tag) {
            case MEASUREMENT:
                Message.Measurement.SensorType sensor = 
                    Message.Measurement.SensorType.fromCode(in.readByte());
                long timestamp = in.readLong();
                double value = in.readDouble();
                return new Message.Measurement(sensor, timestamp, value);
            case COMMAND:
                Message.Command.CommandType cmd_type = 
                    Message.Command.CommandType.fromCode(in.readByte());
                switch (cmd_type) {
                    case SWITCH_TO_ECO:
                        return new Message.Command.SwitchToEco();
                    case SWITCH_TO_NORMAL:
                        return new Message.Command.SwitchToNormal();
                    case SET_MEASUREMENT_DELAY:
                        int delay = in.readInt();
                        return new Message.Command.SetMeasurementDelay(delay);
                }
            case COMMAND_ACK:
                Message.Command.CommandType inner_cmd_type =
                    Message.Command.CommandType.fromCode(in.readByte());
                switch (inner_cmd_type) {
                    case SWITCH_TO_ECO:
                        return new Message.CommandAck(new Message.Command.SwitchToEco());
                    case SWITCH_TO_NORMAL:
                        return new Message.CommandAck(new Message.Command.SwitchToNormal());
                    case SET_MEASUREMENT_DELAY:
                        int delay = in.readInt();
                        return new Message.CommandAck(new Message.Command.SetMeasurementDelay(delay));
                }
            case COMMAND_NACK:
                Message.Command.CommandType nack_inner_cmd_type =
                    Message.Command.CommandType.fromCode(in.readByte());
                switch (nack_inner_cmd_type) {
                    case SWITCH_TO_ECO:
                        return new Message.CommandNack(new Message.Command.SwitchToEco());
                    case SWITCH_TO_NORMAL:
                        return new Message.CommandNack(new Message.Command.SwitchToNormal());
                    case SET_MEASUREMENT_DELAY:
                        int delay = in.readInt();
                        return new Message.CommandNack(new Message.Command.SetMeasurementDelay(delay));
                }
            default:
                return null;
        }
    }
}
