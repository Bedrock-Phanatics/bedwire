const std = @import("std");
const bedwire = @import("bedwire");
const support = @import("../support.zig");

const testing = std.testing;
const SessionCrypto = bedwire.crypto.SessionCrypto;

fn encrypted(allocator: std.mem.Allocator, key: [32]u8) !support.PairFor(support.modern) {
    var pair = try support.Pair.init(allocator, support.modern);
    errdefer pair.deinit();

    try pair.server.compression.negotiate(.snappy, 0);
    try pair.client.compression.negotiate(.snappy, 0);
    pair.server.crypto = SessionCrypto.init(key);
    pair.client.crypto = SessionCrypto.init(key);
    pair.server.state = .in_game;
    pair.client.state = .in_game;

    return pair;
}

test "an encrypted session stays in step over many batches" {
    var pair = try encrypted(testing.allocator, @splat(0x42));
    defer pair.deinit();

    var storage: [256]u8 = undefined;

    for (0..64) |i| {
        const packet = support.packet(&storage, support.opaque_packet_id, &[_]u8{@intCast(i % 251)});

        var packets = try pair.clientToServer(&.{packet});
        defer packets.deinit();
        try testing.expectEqualSlices(u8, packet, packets.next().?.bytes);
    }

    try testing.expectEqual(@as(u64, 64), pair.client.crypto.?.send_counter);
    try testing.expectEqual(@as(u64, 64), pair.server.crypto.?.recv_counter);
}

test "tampering with any byte of an encrypted frame is detected" {
    var storage: [64]u8 = undefined;

    for (1..20) |index| {
        var pair = try encrypted(testing.allocator, @splat(0x42));
        defer pair.deinit();

        const frame = try pair.client.encode(&.{support.packet(&storage, support.opaque_packet_id, "tamper")});
        defer frame.release();
        @memcpy(pair.relay[0..frame.bytes.len], frame.bytes);
        const captured = pair.relay[0..frame.bytes.len];
        if (index >= captured.len) continue;

        captured[index] ^= 0x01;
        try testing.expectError(error.ChecksumMismatch, pair.server.ingest(captured));
        try testing.expectEqual(bedwire.State.disconnected, pair.server.state);
    }
}

test "a wrong session key never decrypts" {
    var pair = try support.Pair.init(testing.allocator, support.modern);
    defer pair.deinit();

    try pair.server.compression.negotiate(.snappy, 0);
    try pair.client.compression.negotiate(.snappy, 0);
    pair.client.crypto = SessionCrypto.init(@splat(0x42));
    pair.server.crypto = SessionCrypto.init(@splat(0x43));
    pair.client.state = .in_game;
    pair.server.state = .in_game;

    var storage: [64]u8 = undefined;
    try testing.expectError(error.ChecksumMismatch, pair.clientToServer(&.{support.packet(&storage, support.opaque_packet_id, "x")}));
}

test "a frame shorter than the checksum is refused" {
    var pair = try encrypted(testing.allocator, @splat(0x42));
    defer pair.deinit();

    try testing.expectError(error.MalformedBatch, pair.server.ingest(&.{ 0xfe, 1, 2, 3 }));
    try testing.expectEqual(bedwire.State.disconnected, pair.server.state);
}

test "a failed open closes the session permanently" {
    var crypto = SessionCrypto.init(@splat(0x42));
    defer crypto.deinit();

    var bytes = @as([16]u8, @splat(0));
    try testing.expectError(error.ChecksumMismatch, crypto.open(&bytes));
    try testing.expectError(error.SessionClosed, crypto.open(&bytes));
    try testing.expectError(error.SessionClosed, crypto.seal(&bytes, 4));
}

test "a rejected frame is restored so nothing observes plaintext" {
    var sender = SessionCrypto.init(@splat(0x42));
    defer sender.deinit();
    var receiver = SessionCrypto.init(@splat(0x42));
    defer receiver.deinit();

    var storage = @as([32]u8, @splat(0));
    @memcpy(storage[0..5], "hello");
    const sealed = try sender.seal(&storage, 5);

    var corrupted: [32]u8 = undefined;
    @memcpy(corrupted[0..sealed.len], sealed);
    corrupted[0] ^= 0xff;

    try testing.expectError(error.ChecksumMismatch, receiver.open(corrupted[0..sealed.len]));
    try testing.expectEqual(corrupted[0], sealed[0] ^ 0xff);
    try testing.expectEqual(@as(u64, 0), receiver.recv_counter);
}

test "seal leaves counters untouched when it cannot fit the checksum" {
    var crypto = SessionCrypto.init(@splat(7));
    defer crypto.deinit();

    var storage = @as([8]u8, @splat(0));
    try testing.expectError(error.NoSpaceLeft, crypto.seal(&storage, 4));
    try testing.expectEqual(@as(u64, 0), crypto.send_counter);
    try testing.expectEqual(@as([8]u8, @splat(0)), storage);
}

test "the counters refuse to wrap" {
    var crypto = SessionCrypto.init(@splat(1));
    defer crypto.deinit();
    crypto.send_counter = std.math.maxInt(u64);
    crypto.recv_counter = std.math.maxInt(u64);

    var storage = @as([32]u8, @splat(0));
    try testing.expectError(error.CounterExhausted, crypto.seal(&storage, 8));
    try testing.expectError(error.CounterExhausted, crypto.open(&storage));
}

test "the keystream refuses to reuse a block counter" {
    var crypto = SessionCrypto.init(@splat(1));
    defer crypto.deinit();

    var storage = @as([64]u8, @splat(0));
    crypto.outbound.counter = (@as(u64, 1) << 32) - 1;
    try testing.expectError(error.CounterExhausted, crypto.seal(&storage, 56));
}

test "deriving a session key matches on both sides and depends on the salt" {
    const server = try support.deterministicKey(11);
    const client = try support.deterministicKey(12);

    const salt: [16]u8 = @splat(3);
    const server_view = try bedwire.crypto.ecdh.derive(server.secret_key, client.public_key, salt);
    const client_view = try bedwire.crypto.ecdh.derive(client.secret_key, server.public_key, salt);
    try testing.expectEqualSlices(u8, &server_view, &client_view);

    const other_salt: [16]u8 = @splat(4);
    const different = try bedwire.crypto.ecdh.derive(server.secret_key, client.public_key, other_salt);
    try testing.expect(!std.mem.eql(u8, &server_view, &different));
}

test "handshake tokens carry a 16-byte salt and reject malformed ones" {
    const allocator = testing.allocator;
    const key = try support.deterministicKey(6);

    const token = try bedwire.auth.login.serverHandshake(allocator, key, @splat(7), support.limits);
    defer allocator.free(token);

    const handshake = try bedwire.auth.login.Handshake.verify(allocator, token, support.limits);
    try testing.expectEqual(@as([16]u8, @splat(7)), handshake.salt);

    const header = try std.fmt.allocPrint(allocator, "{{\"alg\":\"ES384\",\"x5u\":\"{s}\"}}", .{support.encodedKey(key.public_key)});
    defer allocator.free(header);

    const salts = [_][]const u8{
        "CQkJCQkJCQkJCQkJCQkJCQ",
        "CQkJCQkJCQkJCQkJCQkJCQ==",
        "CQkJCQkJCQkJCQkJCQkJCQ=",
        "CQkJCQkJCQkJCQkJCQkJC!",
        "CQkJ",
    };

    for (salts, 0..) |salt, i| {
        const payload = try std.fmt.allocPrint(allocator, "{{\"salt\":\"{s}\"}}", .{salt});
        defer allocator.free(payload);

        const signed = try support.signToken(allocator, key, header, payload);
        defer allocator.free(signed);

        if (i < 2) {
            const parsed = try bedwire.auth.login.Handshake.verify(allocator, signed, support.limits);
            try testing.expectEqual(@as([16]u8, @splat(9)), parsed.salt);
        } else {
            try testing.expectError(error.InvalidSalt, bedwire.auth.login.Handshake.verify(allocator, signed, support.limits));
        }
    }
}

test "a handshake token signed by another key is refused" {
    const allocator = testing.allocator;
    const key = try support.deterministicKey(6);
    const impostor = try support.deterministicKey(8);

    const header = try std.fmt.allocPrint(allocator, "{{\"alg\":\"ES384\",\"x5u\":\"{s}\"}}", .{support.encodedKey(key.public_key)});
    defer allocator.free(header);

    const forged = try support.signToken(allocator, impostor, header, "{\"salt\":\"CQkJCQkJCQkJCQkJCQkJCQ==\"}");
    defer allocator.free(forged);

    try testing.expectError(error.InvalidSignature, bedwire.auth.login.Handshake.verify(allocator, forged, support.limits));
}

fn acceptHandshakeWithAllocationFailure(allocator: std.mem.Allocator, token: []const u8, secret: support.Ecdsa.SecretKey) !void {
    var pool = try bedwire.BufferPool.init(allocator, support.limits, .{ .rx_slots = 1, .tx_slots = 1 });
    defer pool.deinit();
    var client = try support.open(.client, .{ .pool = &pool });
    defer client.deinit();
    client.state = .authenticating;
    client.received.insert(.server_to_client_handshake);
    client.acceptServerHandshake(allocator, token, secret) catch |err| {
        try testing.expectEqual(bedwire.State.disconnected, client.state);
        try testing.expect(client.crypto == null);
        try testing.expect(client.peer_key == null);
        try testing.expect(pool.isIdle());
        return err;
    };
    try testing.expectEqual(bedwire.State.encrypted_handshake, client.state);
    try testing.expect(client.encrypted());
}

test "crypto installation unwinds every handshake allocation failure" {
    const server = try support.deterministicKey(6);
    const client = try support.deterministicKey(8);
    const token = try bedwire.auth.login.serverHandshake(testing.allocator, server, @splat(7), support.limits);
    defer testing.allocator.free(token);
    try testing.checkAllAllocationFailures(testing.allocator, acceptHandshakeWithAllocationFailure, .{ token, client.secret_key });
}

test "the keystream and checksum match the pinned wire format across chunk sizes" {
    var key: [32]u8 = undefined;
    for (&key, 0..) |*byte, i| byte.* = @intCast(i * 7 + 3);
    var sender = SessionCrypto.init(key);
    defer sender.deinit();
    var receiver = SessionCrypto.init(key);
    defer receiver.deinit();

    var digest = std.crypto.hash.sha2.Sha256.init(.{});
    var storage: [1200]u8 = undefined;
    for ([_]usize{ 1, 7, 8, 9, 15, 16, 17, 31, 127, 128, 129, 300, 1000 }) |len| {
        for (storage[0..len], 0..) |*byte, i| byte.* = @truncate(i *% 31 +% len);
        const sealed = try sender.seal(&storage, len);
        digest.update(sealed);
        const opened = try receiver.open(sealed);
        for (opened, 0..) |byte, i| try testing.expectEqual(@as(u8, @truncate(i *% 31 +% len)), byte);
    }
    const hex = std.fmt.bytesToHex(digest.finalResult(), .lower);
    try testing.expectEqualStrings("daa00ef99bc884ab72ffda77f5a752ad2352c616b8dfab44388d5e6fb587b59d", &hex);
}

test "decrypting from a separate buffer matches decrypting in place" {
    var sender = SessionCrypto.init(@splat(0x42));
    var in_place = SessionCrypto.init(@splat(0x42));
    var separate = SessionCrypto.init(@splat(0x42));

    var prng = std.Random.DefaultPrng.init(0x0b5);
    for ([_]usize{ 1, 15, 16, 17, 100, 1500, 4096 }) |len| {
        var storage: [4200]u8 = undefined;
        prng.random().bytes(storage[0..len]);
        var original: [4200]u8 = undefined;
        @memcpy(original[0..len], storage[0..len]);
        const sealed = try sender.seal(storage[0 .. len + 8], len);

        var copy: [4208]u8 = undefined;
        @memcpy(copy[0..sealed.len], sealed);
        var dest: [4208]u8 = undefined;
        const expected = try in_place.open(copy[0..sealed.len]);
        const actual = try separate.openFrom(&dest, sealed);
        try testing.expectEqualSlices(u8, original[0..len], expected);
        try testing.expectEqualSlices(u8, expected, actual);
    }
}

test "a bad checksum from a separate buffer wipes the output and closes" {
    var sender = SessionCrypto.init(@splat(0x42));
    var receiver = SessionCrypto.init(@splat(0x42));
    var storage: [40]u8 = @splat(0x61);
    var sealed = try sender.seal(storage[0..40], 32);
    sealed[3] ^= 1;
    const before = sealed[0..40].*;

    var dest: [40]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, receiver.openFrom(dest[0..39], sealed));
    try testing.expectError(error.SessionClosed, receiver.openFrom(&dest, sealed));

    var fresh = SessionCrypto.init(@splat(0x42));
    try testing.expectError(error.ChecksumMismatch, fresh.openFrom(&dest, sealed));
    try testing.expect(std.mem.allEqual(u8, &dest, 0));
    try testing.expectEqualSlices(u8, &before, sealed);
    try testing.expectError(error.SessionClosed, fresh.openFrom(&dest, sealed));
}

test "CFB8 matches OpenSSL over frames of uneven length" {
    // openssl enc -aes-256-cfb8 over three frames with their checksums, key 00..1f and the key's first half as the IV
    const expected = "5ba5fbeae5732168d30933a0054aa9c27faec577e985f3888ea8befe4a590ed7cd07ff665054671f50a4502ac1d0374693bf95e405337fa555baeb43ed8927ce3be53468fb57705d";
    var key: [32]u8 = undefined;
    for (&key, 0..) |*byte, i| byte.* = @intCast(i);
    var sender = SessionCrypto.initCipher(key, .cfb8);
    defer sender.deinit();
    var in_place = SessionCrypto.initCipher(key, .cfb8);
    defer in_place.deinit();
    var separate = SessionCrypto.initCipher(key, .cfb8);
    defer separate.deinit();

    var offset: usize = 0;
    for ([_][2]usize{ .{ 5, 1 }, .{ 40, 2 }, .{ 3, 3 } }) |frame| {
        var storage: [64]u8 = undefined;
        var plain: [64]u8 = undefined;
        for (plain[0..frame[0]], 0..) |*byte, i| byte.* = @truncate(i * 7 + frame[1]);
        @memcpy(storage[0..frame[0]], plain[0..frame[0]]);
        const sealed = try sender.seal(&storage, frame[0]);
        var wanted: [64]u8 = undefined;
        const bytes = try std.fmt.hexToBytes(&wanted, expected[offset * 2 ..][0 .. sealed.len * 2]);
        try testing.expectEqualSlices(u8, bytes, sealed);
        offset += sealed.len;

        var copy: [64]u8 = undefined;
        try testing.expectEqualSlices(u8, plain[0..frame[0]], try separate.openFrom(&copy, sealed));
        try testing.expectEqualSlices(u8, plain[0..frame[0]], try in_place.open(sealed));
    }
    try testing.expectEqual(expected.len / 2, offset);
}

test "a rejected CFB8 frame is restored" {
    var receiver = SessionCrypto.initCipher(@splat(0x42), .cfb8);
    defer receiver.deinit();
    var bytes: [37]u8 = undefined;
    for (&bytes, 0..) |*byte, i| byte.* = @truncate(i * 13);
    const original = bytes;
    try testing.expectError(error.ChecksumMismatch, receiver.open(&bytes));
    try testing.expectEqualSlices(u8, &original, &bytes);
}

test "a legacy session encrypts with CFB8 and reads the fixed pack response" {
    const allocator = testing.allocator;
    const profile = comptime blk: {
        var profile = support.legacy;
        profile.features.cipher = .cfb8;
        profile.features.resource_pack_response = .fixed;
        break :blk profile;
    };
    var pair = try support.Pair.init(allocator, profile);
    defer pair.deinit();
    const key: [32]u8 = @splat(0x42);
    for ([_]*bedwire.Session{ &pair.client, &pair.server }) |session| {
        session.crypto = SessionCrypto.initCipher(key, .cfb8);
        session.state = .resource_packs;
    }

    const control = bedwire.control;
    var storage: [64]u8 = undefined;
    for ([_]bedwire.PacketKind{ .resource_packs_info, .resource_pack_stack }) |kind| {
        var packets = try pair.serverToClient(&.{support.packet(&storage, kind.id(), &.{0})});
        packets.deinit();
    }
    var packets = try pair.clientToServer(&.{try control.encode(&storage, control.FixedResourcePackClientResponse{ .status = .resource_pack_stack_finished })});
    packets.deinit();
    try testing.expect(pair.server.startup.packs_completed);
    try testing.expectError(error.InvalidEnum, pair.clientToServer(&.{&.{ 8, 0, 0, 0 }}));
}
