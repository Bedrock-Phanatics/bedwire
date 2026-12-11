const std = @import("std");
const bedwire = @import("bedwire");
const support = @import("../support.zig");
const testing = std.testing;

fn plain(dest: []u8, packet: []const u8) ![]const u8 {
    dest[0] = bedwire.framing.batch.header;
    var writer = bedwire.framing.batch.Writer.init(dest[1..], support.limits);
    try writer.append(packet);
    return dest[0 .. 1 + writer.written().len];
}

fn compressed(dest: []u8, packet: []const u8, algorithm: bedwire.compression.Algorithm, threshold: u16) ![]const u8 {
    var raw: [support.limits.max_batch_bytes]u8 = undefined;
    var writer = bedwire.framing.batch.Writer.init(&raw, support.limits);
    try writer.append(packet);
    var codec = bedwire.compression.Compression.init(support.modern.features);
    try codec.negotiate(algorithm, threshold);
    var scratch: bedwire.compression.Scratch = undefined;
    const framed = try codec.encode(writer.written(), dest[2..], &scratch);
    dest[0] = bedwire.framing.batch.header;
    dest[1] = @backingInt(framed.algorithm);
    return dest[0 .. 2 + framed.bytes.len];
}

test "tap observes both directions, preserves forwarding bytes, and stops at encryption" {
    var pool = try bedwire.BufferPool.init(testing.allocator, support.limits, bedwire.PoolConfig.observer());
    defer pool.deinit();
    try testing.expectEqual(@as(usize, 0), pool.tx_storage.len);
    var tap = try bedwire.Tap.init(.{ .features = support.modern.features, .protocol_version = support.modern.protocol_version, .pool = &pool });
    defer tap.deinit();
    var other = try bedwire.Tap.init(.{ .features = support.modern.features, .protocol_version = support.modern.protocol_version, .pool = &pool });
    defer other.deinit();
    var builder: support.Builder = .{};
    var storage: [support.limits.max_frame_bytes]u8 = undefined;

    const request = try plain(&storage, builder.make(support.modern, .request_network_settings));
    const original = try testing.allocator.dupe(u8, request);
    defer testing.allocator.free(original);
    var packets = try tap.observe(.client_to_server, request);
    try testing.expectEqual(bedwire.PacketKind.request_network_settings, packets.next().?.kind);
    try testing.expectEqual(bedwire.TapPhase.awaiting_settings, tap.phase());
    try testing.expectEqualSlices(u8, original, request);
    try testing.expectError(error.InvalidState, tap.observe(.client_to_server, request));
    try testing.expectError(error.PoolExhausted, other.observe(.client_to_server, request));
    var copy = packets;
    packets.deinit();
    try testing.expect(copy.next() == null);
    copy.deinit();
    try testing.expect(pool.isIdle());
    var reused = try other.observe(.client_to_server, request);
    reused.deinit();

    const settings = try plain(&storage, builder.make(support.modern, .network_settings));
    var settings_packets = try tap.observe(.server_to_client, settings);
    try testing.expectEqual(bedwire.PacketKind.network_settings, settings_packets.next().?.kind);
    settings_packets.deinit();
    try testing.expectEqual(bedwire.TapPhase.awaiting_login, tap.phase());

    const login = try compressed(&storage, builder.make(support.modern, .login), .snappy, 0);
    var login_packets = try tap.observe(.client_to_server, login);
    try testing.expectEqual(bedwire.PacketKind.login, login_packets.next().?.kind);
    login_packets.deinit();
    try testing.expectEqual(bedwire.TapPhase.awaiting_handshake, tap.phase());

    const handshake = try compressed(&storage, builder.make(support.modern, .server_to_client_handshake), .snappy, 0);
    var handshake_packets = try tap.observe(.server_to_client, handshake);
    try testing.expectEqual(bedwire.PacketKind.server_to_client_handshake, handshake_packets.next().?.kind);
    try testing.expectEqual(bedwire.TapPhase.encrypted, tap.phase());
    handshake_packets.deinit();
    try testing.expectError(error.Opaque, tap.observe(.client_to_server, &.{ 0xfe, 0xde, 0xad }));
    try testing.expect(pool.isIdle());
}

test "tap rejects wrong direction, order and malformed input without losing pool slots" {
    var pool = try bedwire.BufferPool.init(testing.allocator, support.limits, .{ .rx_slots = 1, .tx_slots = 1 });
    defer pool.deinit();
    var tap = try bedwire.Tap.init(.{ .features = support.modern.features, .protocol_version = support.modern.protocol_version, .pool = &pool });
    defer tap.deinit();
    var builder: support.Builder = .{};
    var storage: [support.limits.max_frame_bytes]u8 = undefined;

    const login = try plain(&storage, builder.make(support.modern, .login));
    try testing.expectError(error.InvalidState, tap.observe(.client_to_server, login));
    const unknown = try plain(&storage, builder.makeId(1020));
    var ignored = try tap.observe(.client_to_server, unknown);
    ignored.deinit();
    const request = try plain(&storage, builder.make(support.modern, .request_network_settings));
    try testing.expectError(error.InvalidState, tap.observe(.server_to_client, request));
    try testing.expectError(error.MalformedBatch, tap.observe(.client_to_server, &.{ 0xfe, 0 }));
    try testing.expectEqual(bedwire.TapPhase.awaiting_request, tap.phase());
    try testing.expect(pool.isIdle());

    var packets = try tap.observe(.client_to_server, request);
    packets.deinit();
    const settings = try plain(&storage, builder.make(support.modern, .network_settings));
    try testing.expectError(error.InvalidState, tap.observe(.client_to_server, settings));
    packets = try tap.observe(.server_to_client, settings);
    packets.deinit();
    const handshake = try compressed(&storage, builder.make(support.modern, .server_to_client_handshake), .snappy, 0);
    try testing.expectError(error.InvalidState, tap.observe(.server_to_client, handshake));
    try testing.expectError(error.UnsupportedCompression, tap.observe(.client_to_server, &.{ 0xfe, 2, 0 }));
    try testing.expectError(error.MalformedCompressedData, tap.observe(.client_to_server, &.{ 0xfe, 1, 0x80 }));
    try testing.expect(pool.isIdle());
}

test "tap authenticates an observed Login" {
    const allocator = testing.allocator;
    var pool = try bedwire.BufferPool.init(allocator, support.limits, .{ .rx_slots = 1, .tx_slots = 1 });
    defer pool.deinit();
    var tap = try bedwire.Tap.init(.{ .features = support.modern.features, .protocol_version = support.modern.protocol_version, .pool = &pool });
    defer tap.deinit();
    var builder: support.Builder = .{};
    var storage: [support.limits.max_frame_bytes]u8 = undefined;

    var packets = try tap.observe(.client_to_server, try plain(&storage, builder.make(support.modern, .request_network_settings)));
    packets.deinit();
    packets = try tap.observe(.server_to_client, try plain(&storage, builder.make(support.modern, .network_settings)));
    packets.deinit();

    const keys = [3]support.Ecdsa.KeyPair{ try support.deterministicKey(1), try support.deterministicKey(2), try support.deterministicKey(3) };
    const chain = try support.buildChain(allocator, keys);
    defer allocator.free(chain);
    const client_data = try support.buildClientData(allocator, keys[0]);
    defer allocator.free(client_data);
    const envelope = try support.buildEnvelope(allocator, 0, chain, null);
    defer allocator.free(envelope);
    const request = try support.buildConnectionRequest(allocator, envelope, client_data);
    defer allocator.free(request);

    var packet_storage: [support.limits.max_packet_bytes]u8 = undefined;
    const login_packet = support.encode(&packet_storage, bedwire.control.Login{ .protocol_version = @intCast(support.modern.protocol_version), .connection_request = request });
    const login = try compressed(&storage, login_packet, .snappy, 0);
    packets = try tap.observe(.client_to_server, login);
    const observed = packets.next().?;
    var identity = try tap.authenticateLoginPacket(allocator, observed, .{ .certificate_chain = .{ .now = 100, .root = keys[1].public_key } });
    defer identity.deinit();
    try testing.expectEqualStrings("Steve", identity.display_name);
    packets.deinit();
    try testing.expectError(error.InvalidState, tap.authenticateLoginPacket(allocator, observed, .{ .certificate_chain = .{ .now = 100, .root = keys[1].public_key } }));
    try testing.expect(pool.isIdle());
}

test "legacy Tap starts at Login with implicit DEFLATE" {
    var pair = try support.Pair.init(testing.allocator, support.legacy);
    defer pair.deinit();
    var tap = try bedwire.Tap.init(.{
        .features = support.legacy.features,
        .protocol_version = support.legacy.protocol_version,
        .pool = pair.pool,
        .limits = support.limits,
        .policy = .{ .connection_request_format = .legacy_chain },
    });
    defer tap.deinit();
    try testing.expectEqual(bedwire.TapPhase.awaiting_login, tap.phase());
    var builder: support.Builder = .{};
    const frame = try pair.client.encodeOne(builder.make(support.legacy, .login));
    defer frame.release();
    var packets = try tap.observe(.client_to_server, frame.bytes);
    defer packets.deinit();
    try testing.expectEqual(bedwire.PacketKind.login, packets.next().?.kind);
    try testing.expectEqual(bedwire.TapPhase.awaiting_handshake, tap.phase());
}

test "tap follows DEFLATE and marked uncompressed negotiation" {
    var pool = try bedwire.BufferPool.init(testing.allocator, support.limits, bedwire.PoolConfig.observer());
    defer pool.deinit();
    const NetworkSettings = bedwire.control.NetworkSettings;
    const cases: []const struct {
        settings: NetworkSettings,
        algorithm: bedwire.compression.Algorithm,
        version: u32 = support.modern.protocol_version,
    } = &.{
        .{ .settings = .{ .compression_algorithm = .zlib, .compression_threshold = 1 }, .algorithm = .deflate },
        .{ .settings = .{ .compression_algorithm = .snappy, .compression_threshold = 512 }, .algorithm = .snappy },
        .{ .settings = .{ .compression_algorithm = .none, .compression_threshold = 0 }, .algorithm = .none },
        .{
            .settings = .{ .compression_algorithm = .zlib, .compression_threshold = 0, .recovery_profile = .fast },
            .algorithm = .none,
            .version = 2259,
        },
    };
    inline for (cases) |case| {
        const profile: support.Profile = .{ .protocol_version = case.version, .features = support.modern.features };
        var tap = try bedwire.Tap.init(.{ .features = profile.features, .protocol_version = profile.protocol_version, .pool = &pool });
        defer tap.deinit();
        var builder: support.Builder = .{};
        var storage: [support.limits.max_frame_bytes]u8 = undefined;
        var packets = try tap.observe(.client_to_server, try plain(&storage, builder.make(profile, .request_network_settings)));
        packets.deinit();

        var settings_storage: [128]u8 = undefined;
        const settings = support.encode(&settings_storage, case.settings);
        packets = try tap.observe(.server_to_client, try plain(&storage, settings));
        packets.deinit();

        try testing.expectEqual(case.algorithm, tap.compression.algorithm);
        const login = try compressed(&storage, builder.make(profile, .login), case.algorithm, case.settings.compression_threshold);
        packets = try tap.observe(.client_to_server, login);
        try testing.expectEqual(bedwire.PacketKind.login, packets.next().?.kind);
        packets.deinit();
        const handshake = try compressed(&storage, builder.make(profile, .server_to_client_handshake), case.algorithm, case.settings.compression_threshold);
        packets = try tap.observe(.server_to_client, handshake);
        try testing.expectEqual(bedwire.PacketKind.server_to_client_handshake, packets.next().?.kind);
        packets.deinit();
        try testing.expectEqual(bedwire.TapPhase.encrypted, tap.phase());
        try testing.expect(pool.isIdle());
    }
}

test "tap deinit releases a held packet lease" {
    var pool = try bedwire.BufferPool.init(testing.allocator, support.limits, bedwire.PoolConfig.observer());
    defer pool.deinit();
    var tap = try bedwire.Tap.init(.{ .features = support.modern.features, .protocol_version = support.modern.protocol_version, .pool = &pool });
    var builder: support.Builder = .{};
    var storage: [128]u8 = undefined;
    _ = try tap.observe(.client_to_server, try plain(&storage, builder.make(support.modern, .request_network_settings)));
    try testing.expect(!pool.isIdle());
    tap.deinit();
    try testing.expect(pool.isIdle());
}

test "mutated compressed Login leaves Tap state and pool reusable" {
    var pool = try bedwire.BufferPool.init(testing.allocator, support.limits, bedwire.PoolConfig.observer());
    defer pool.deinit();
    var builder: support.Builder = .{};
    var storage: [support.limits.max_frame_bytes]u8 = undefined;
    const login = try compressed(&storage, builder.make(support.modern, .login), .snappy, 0);
    var valid: [support.limits.max_frame_bytes]u8 = undefined;
    @memcpy(valid[0..login.len], login);

    var prng = std.Random.DefaultPrng.init(0x7a91);
    const random = prng.random();
    const cases = @max(64, @import("build_options").fuzz_iterations / 40);
    for (0..cases) |i| {
        var tap = try bedwire.Tap.init(.{ .features = support.modern.features, .protocol_version = support.modern.protocol_version, .pool = &pool });
        var packets = try tap.observe(.client_to_server, try plain(&storage, builder.make(support.modern, .request_network_settings)));
        packets.deinit();
        packets = try tap.observe(.server_to_client, try plain(&storage, builder.make(support.modern, .network_settings)));
        packets.deinit();

        var mutated = valid;
        const cut = if (i % 3 == 0) random.uintLessThan(usize, login.len + 1) else login.len;
        if (i % 3 != 0) mutated[random.uintLessThan(usize, login.len)] ^= @as(u8, 1) << @intCast(random.uintLessThan(u8, 8));
        if (tap.observe(.client_to_server, mutated[0..cut])) |admitted| {
            packets = admitted;
            while (packets.next()) |packet| try testing.expect(packet.bytes.len <= support.limits.max_packet_bytes);
            packets.deinit();
        } else |_| {
            try testing.expectEqual(bedwire.TapPhase.awaiting_login, tap.phase());
        }
        try testing.expect(pool.isIdle());
        tap.deinit();
    }
}

test "without Bedrock encryption the tap follows the login into plaintext traffic" {
    var pool = try bedwire.BufferPool.init(testing.allocator, support.limits, bedwire.PoolConfig.observer());
    defer pool.deinit();
    var tap = try bedwire.Tap.init(.{ .features = support.modern.features, .protocol_version = support.modern.protocol_version, .pool = &pool, .policy = .{ .encryption = .disabled, .batch_header = false } });
    defer tap.deinit();
    var builder: support.Builder = .{};
    var other: support.Builder = .{};
    var storage: [support.limits.max_frame_bytes]u8 = undefined;

    for ([_]struct { direction: bedwire.TapDirection, kind: bedwire.PacketKind, phase: bedwire.TapPhase }{
        .{ .direction = .client_to_server, .kind = .request_network_settings, .phase = .awaiting_settings },
        .{ .direction = .server_to_client, .kind = .network_settings, .phase = .awaiting_login },
    }) |step| {
        var packets = try tap.observe(step.direction, (try plain(&storage, builder.make(support.modern, step.kind)))[1..]);
        packets.deinit();
        try testing.expectEqual(step.phase, tap.phase());
    }
    var login = try tap.observe(.client_to_server, (try compressed(&storage, builder.make(support.modern, .login), .snappy, 0))[1..]);
    login.deinit();
    try testing.expectEqual(bedwire.TapPhase.awaiting_handshake, tap.phase());

    var raw: [256]u8 = undefined;
    var writer = bedwire.framing.batch.Writer.init(&raw, support.limits);
    try writer.append(builder.make(support.modern, .server_to_client_handshake));
    var frame: [300]u8 = undefined;
    frame[0] = 0xff;
    @memcpy(frame[1..][0..writer.written().len], writer.written());
    try testing.expectError(error.InvalidState, tap.observe(.server_to_client, frame[0 .. 1 + writer.written().len]));
    try testing.expectEqual(bedwire.TapPhase.awaiting_handshake, tap.phase());

    writer = bedwire.framing.batch.Writer.init(&raw, support.limits);
    try writer.append(builder.make(support.modern, .play_status));
    try writer.append(other.make(support.modern, .resource_packs_info));
    @memcpy(frame[1..][0..writer.written().len], writer.written());
    var done = try tap.observe(.server_to_client, frame[0 .. 1 + writer.written().len]);
    try testing.expectEqual(bedwire.PacketKind.play_status, done.next().?.kind);
    try testing.expectEqual(bedwire.PacketKind.resource_packs_info, done.next().?.kind);
    done.deinit();
    try testing.expectEqual(bedwire.TapPhase.established, tap.phase());

    writer = bedwire.framing.batch.Writer.init(&raw, support.limits);
    try writer.append(builder.makeId(support.opaque_packet_id));
    try writer.append(other.makeId(support.opaque_packet_id_2));
    @memcpy(frame[1..][0..writer.written().len], writer.written());
    var gameplay = try tap.observe(.client_to_server, frame[0 .. 1 + writer.written().len]);
    var count: usize = 0;
    while (gameplay.next()) |_| count += 1;
    gameplay.deinit();
    try testing.expectEqual(@as(usize, 2), count);
    try testing.expect(pool.isIdle());
}

test "tap refuses a client announcing another protocol version" {
    var pool = try bedwire.BufferPool.init(testing.allocator, support.limits, bedwire.PoolConfig.observer());
    defer pool.deinit();
    var tap = try bedwire.Tap.init(.{ .pool = &pool, .features = support.modern.features, .protocol_version = support.modern.protocol_version + 1 });
    defer tap.deinit();
    var builder: support.Builder = .{};
    var storage: [128]u8 = undefined;
    try testing.expectError(error.UnsupportedProtocol, tap.observe(.client_to_server, try plain(&storage, builder.make(support.modern, .request_network_settings))));
    try testing.expectEqual(bedwire.TapPhase.awaiting_request, tap.phase());
    try testing.expect(pool.isIdle());

    const broken: bedwire.SessionFeatures = .{ .supports_deflate = false, .supports_snappy = false };
    try testing.expectError(error.UnsupportedProtocol, bedwire.Tap.init(.{ .pool = &pool, .features = broken, .protocol_version = 1 }));
}

test "a tap that allows encryption follows a server that skips it" {
    var pool = try bedwire.BufferPool.init(testing.allocator, support.limits, bedwire.PoolConfig.observer());
    defer pool.deinit();
    var tap = try bedwire.Tap.init(.{ .features = support.modern.features, .protocol_version = support.modern.protocol_version, .pool = &pool, .policy = .{ .encryption = .optional } });
    defer tap.deinit();
    var builder: support.Builder = .{};
    var storage: [support.limits.max_frame_bytes]u8 = undefined;

    var request = try tap.observe(.client_to_server, try plain(&storage, builder.make(support.modern, .request_network_settings)));
    request.deinit();
    var settings = try tap.observe(.server_to_client, try plain(&storage, builder.make(support.modern, .network_settings)));
    settings.deinit();
    var login = try tap.observe(.client_to_server, try compressed(&storage, builder.make(support.modern, .login), .snappy, 0));
    login.deinit();
    var status = try tap.observe(.server_to_client, try compressed(&storage, builder.make(support.modern, .play_status), .snappy, 0));
    status.deinit();
    try testing.expectEqual(bedwire.TapPhase.established, tap.phase());
}

test "a client still logging in is held to the handshake frame size behind a tap" {
    var limits = support.limits;
    limits.max_handshake_frame_bytes = 8;
    var pool = try bedwire.BufferPool.init(testing.allocator, support.limits, bedwire.PoolConfig.observer());
    defer pool.deinit();
    var tap = try bedwire.Tap.init(.{ .features = support.modern.features, .protocol_version = support.modern.protocol_version, .pool = &pool, .limits = limits });
    defer tap.deinit();
    var builder: support.Builder = .{};
    var storage: [256]u8 = undefined;

    var request = try tap.observe(.client_to_server, try plain(&storage, builder.make(support.modern, .request_network_settings)));
    request.deinit();
    const settings_frame = try plain(&storage, builder.make(support.modern, .network_settings));
    try testing.expect(settings_frame.len > 8);
    var settings = try tap.observe(.server_to_client, settings_frame);
    settings.deinit();
    try testing.expectError(error.LimitExceeded, tap.observe(.client_to_server, try compressed(&storage, builder.make(support.modern, .login), .snappy, 0)));
    try testing.expectEqual(bedwire.TapPhase.awaiting_login, tap.phase());
    try testing.expect(pool.isIdle());
}
