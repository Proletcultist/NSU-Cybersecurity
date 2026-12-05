const std = @import("std");
const Certificate = std.crypto.Certificate;
const der = Certificate.der;

pub const SubjectAltName = union(enum) {
    rfc822_name: []const u8,
    dns_name: []const u8,
    uri: []const u8,
    ip_address: []const u8,
    other: struct {
        tag: u5,
        bytes: []const u8,
    },
};

pub const SanIterator = struct {
    bytes: []const u8,
    index: u32,

    pub fn init(san_ext_bytes: []const u8) !SanIterator {
        const seq = try der.Element.parse(san_ext_bytes, 0);
        if (seq.identifier.tag != .sequence) return error.InvalidSubjectAltName;

        return .{
            .bytes = san_ext_bytes[seq.slice.start..seq.slice.end],
            .index = 0,
        };
    }

    pub fn next(self: *SanIterator) !?SubjectAltName {
        if (self.index >= self.bytes.len) return null;

        const elem = try der.Element.parse(self.bytes, self.index);
        self.index = elem.slice.end;

        if (elem.identifier.class != .context_specific) {
            return error.InvalidSubjectAltName;
        }

        const value = self.bytes[elem.slice.start..elem.slice.end];
        return switch (@intFromEnum(elem.identifier.tag)) {
            1 => .{ .rfc822_name = value },
            2 => .{ .dns_name = value },
            6 => .{ .uri = value },
            7 => .{ .ip_address = value },
            else => |tag_num| .{
                .other = .{
                    .tag = tag_num,
                    .bytes = value,
                },
            },
        };
    }
};
