const std = @import("std");
const Aes = std.crypto.core.aes.Aes256;

/// Minecraft used AES-256-CFB8 before 1.16.220 and AES-256-CTR since. The checksum is the same in both.
pub const Cipher = enum { ctr, cfb8 };

pub const SessionCrypto = struct {
    key: [32]u8,
    cipher: Cipher = .ctr,
    aes: Ctx,
    inbound: Stream = .{},
    outbound: Stream = .{},
    recv_counter: u64 = 0,
    send_counter: u64 = 0,
    closed: bool = false,

    pub fn init(key: [32]u8) SessionCrypto {
        return .initCipher(key, .ctr);
    }

    pub fn initCipher(key: [32]u8, cipher: Cipher) SessionCrypto {
        const stream: Stream = switch (cipher) {
            .ctr => .{},
            .cfb8 => .{ .block = key[0..16].* },
        };
        return .{ .key = key, .cipher = cipher, .aes = Aes.initEnc(key), .inbound = stream, .outbound = stream };
    }

    pub fn deinit(self: *SessionCrypto) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        self.closed = true;
    }

    pub fn seal(self: *SessionCrypto, storage: []u8, payload_len: usize) ![]u8 {
        if (self.closed) return error.SessionClosed;
        if (payload_len > storage.len or storage.len - payload_len < 8) return error.NoSpaceLeft;
        if (self.send_counter == std.math.maxInt(u64)) return error.CounterExhausted;

        const bytes = storage[0 .. payload_len + 8];
        if (self.cipher == .ctr) try self.outbound.check(bytes.len);

        @memcpy(bytes[payload_len..], &self.checksum(self.send_counter, bytes[0..payload_len]));
        self.encrypt(&self.outbound, bytes);
        self.send_counter += 1;

        return bytes;
    }

    /// Any failure closes the context and a bad MAC also restores the ciphertext.
    pub fn open(self: *SessionCrypto, bytes: []u8) ![]u8 {
        if (self.closed) return error.SessionClosed;
        errdefer self.closed = true;
        if (bytes.len < 8) return error.MalformedBatch;
        if (self.recv_counter == std.math.maxInt(u64)) return error.CounterExhausted;
        if (self.cipher == .ctr) try self.inbound.check(bytes.len);

        var original = self.inbound;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&original));

        self.decrypt(bytes, bytes);

        const payload = bytes[0 .. bytes.len - 8];
        const actual: [8]u8 = bytes[bytes.len - 8 ..][0..8].*;
        const expected = self.checksum(self.recv_counter, payload);

        if (!std.crypto.timing_safe.eql([8]u8, actual, expected)) {
            self.encrypt(&original, bytes);
            return error.ChecksumMismatch;
        }

        self.recv_counter += 1;
        return payload;
    }

    /// A bad MAC wipes `dest`.
    pub fn openFrom(self: *SessionCrypto, dest: []u8, source: []const u8) ![]u8 {
        if (self.closed) return error.SessionClosed;
        errdefer self.closed = true;
        if (source.len < 8) return error.MalformedBatch;
        if (dest.len < source.len) return error.NoSpaceLeft;
        if (self.recv_counter == std.math.maxInt(u64)) return error.CounterExhausted;
        if (self.cipher == .ctr) try self.inbound.check(source.len);

        const bytes = dest[0..source.len];
        self.decrypt(bytes, source);

        const payload = bytes[0 .. bytes.len - 8];
        const actual: [8]u8 = bytes[bytes.len - 8 ..][0..8].*;
        if (!std.crypto.timing_safe.eql([8]u8, actual, self.checksum(self.recv_counter, payload))) {
            std.crypto.secureZero(u8, bytes);
            return error.ChecksumMismatch;
        }

        self.recv_counter += 1;
        return payload;
    }

    fn encrypt(self: *const SessionCrypto, stream: *Stream, bytes: []u8) void {
        switch (self.cipher) {
            .ctr => stream.xor(self.aes, self.key[0..12].*, bytes, bytes),
            .cfb8 => stream.encryptCfb8(self.aes, bytes),
        }
    }

    fn decrypt(self: *SessionCrypto, dest: []u8, source: []const u8) void {
        switch (self.cipher) {
            .ctr => self.inbound.xor(self.aes, self.key[0..12].*, dest, source),
            .cfb8 => self.inbound.decryptCfb8(self.aes, dest, source),
        }
    }

    fn checksum(self: *const SessionCrypto, counter: u64, payload: []const u8) [8]u8 {
        var encoded: [8]u8 = undefined;
        std.mem.writeInt(u64, &encoded, counter, .little);

        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        hash.update(&encoded);
        hash.update(payload);
        hash.update(&self.key);
        return hash.finalResult()[0..8].*;
    }
};

const Ctx = std.crypto.core.aes.AesEncryptCtx(Aes);

const Stream = struct {
    counter: u64 = 2,
    /// The keystream block for CTR, and the last 16 bytes of ciphertext for CFB8.
    block: [16]u8 = undefined,
    position: usize = 16,

    fn check(self: *const Stream, len: usize) !void {
        const remaining = 16 - self.position;
        const needed = len -| remaining;
        const blocks = needed / 16 + @intFromBool(needed % 16 != 0);
        if (blocks > (@as(u64, 1) << 32) - self.counter) return error.CounterExhausted;
    }

    fn xor(self: *Stream, aes: Ctx, nonce: [12]u8, dest: []u8, source: []const u8) void {
        var out = dest;
        var in = source;
        if (self.position != 16) {
            const count = @min(in.len, 16 - self.position);
            xorInto(out[0..count], in[0..count], self.block[self.position..][0..count]);
            self.position += count;
            out = out[count..];
            in = in[count..];
        }

        const whole = in.len & ~@as(usize, 15);
        if (whole != 0) {
            std.crypto.core.modes.ctrSlice(Ctx, aes, out[0..whole], in[0..whole], self.iv(nonce), .big, 12, 4);
            self.counter += whole / 16;
            out = out[whole..];
            in = in[whole..];
        }

        if (in.len != 0) {
            aes.encrypt(&self.block, &self.iv(nonce));
            self.counter += 1;
            xorInto(out[0..in.len], in, self.block[0..in.len]);
            self.position = in.len;
        }
    }

    fn encryptCfb8(self: *Stream, aes: Ctx, bytes: []u8) void {
        for (bytes) |*byte| {
            var output: [16]u8 = undefined;
            aes.encrypt(&output, &self.block);
            byte.* ^= output[0];
            self.shift(byte.*);
        }
    }

    // Each keystream byte depends only on earlier ciphertext, so blocks decrypt side by side
    fn decryptCfb8(self: *Stream, aes: Ctx, dest: []u8, source: []const u8) void {
        const lanes = 8;
        const whole = source.len - source.len % lanes;
        var at: usize = 0;
        while (at != whole) : (at += lanes) {
            var window: [16 + lanes]u8 = undefined;
            window[0..16].* = self.block;
            window[16..].* = source[at..][0..lanes].*;
            var blocks: [16 * lanes]u8 = undefined;
            for (0..lanes) |lane| blocks[16 * lane ..][0..16].* = window[lane..][0..16].*;
            aes.encryptWide(lanes, &blocks, &blocks);
            for (0..lanes) |lane| dest[at + lane] = window[16 + lane] ^ blocks[16 * lane];
            self.block = window[lanes..].*;
        }
        for (dest[whole..], source[whole..]) |*byte, input| {
            var output: [16]u8 = undefined;
            aes.encrypt(&output, &self.block);
            byte.* = input ^ output[0];
            self.shift(input);
        }
    }

    fn shift(self: *Stream, byte: u8) void {
        const last: [15]u8 = self.block[1..].*;
        self.block = last ++ .{byte};
    }

    fn iv(self: *const Stream, nonce: [12]u8) [16]u8 {
        var block: [16]u8 = undefined;
        block[0..12].* = nonce;
        std.mem.writeInt(u32, block[12..16], @intCast(self.counter), .big);
        return block;
    }
};

fn xorInto(dest: []u8, source: []const u8, keystream: []const u8) void {
    for (dest, source, keystream) |*byte, input, key_byte| byte.* = input ^ key_byte;
}
