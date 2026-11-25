const std = @import("std");
const Aegis128X2 = @import("aegis128x.zig").Aegis128X2;
const Aegis256X2 = @import("aegis256x.zig").Aegis256X2;
const Aegis128X4 = @import("aegis128x.zig").Aegis128X4_256;
const Aegis256X4 = @import("aegis256x.zig").Aegis256X4_256;

const fmt = std.fmt;
const debug = std.debug;
const testing = std.testing;

test "128X2 test vector 1" {
    std.debug.print("\n* 128X2 test vector 1\n", .{});
    const key = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    const nonce = [_]u8{ 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31 };
    const ad = [_]u8{};
    const msg = [_]u8{};
    var ct = @as([msg.len]u8, @splat(0));
    const tag = Aegis128X2.encrypt(&ct, &msg, &ad, key, nonce);
    std.debug.print("Key: {s}\n", .{std.fmt.bytesToHex(key, .lower)});
    std.debug.print("IV: {s}\n", .{std.fmt.bytesToHex(nonce, .lower)});
    std.debug.print("AD: {s}\n", .{std.fmt.bytesToHex(ad, .lower)});
    std.debug.print("Plaintext: {s}\n", .{std.fmt.bytesToHex(msg, .lower)});
    std.debug.print("Ciphertext: {s}\n", .{std.fmt.bytesToHex(ct, .lower)});
    std.debug.print("128-bit tag: {s}\n", .{std.fmt.bytesToHex(tag, .lower)});
    var msg2 = @as([msg.len]u8, @splat(0));
    try Aegis128X2.decrypt(&msg2, &ct, tag, &ad, key, nonce);
    try std.testing.expectEqualSlices(u8, &msg, &msg2);
}

test "128X2 test vector 2" {
    std.debug.print("\n* 128X2 test vector 2\n", .{});
    const key = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    const nonce = [_]u8{ 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31 };
    const ad = [_]u8{ 1, 2, 3, 4, 1, 2, 3, 4 };
    const msg = [_]u8{ 5, 6, 7, 8, 5, 6, 7, 8, 5, 6, 7, 8 };
    var ct = @as([msg.len]u8, @splat(0));
    const tag = Aegis128X2.encrypt(&ct, &msg, &ad, key, nonce);
    std.debug.print("Key: {s}\n", .{std.fmt.bytesToHex(key, .lower)});
    std.debug.print("IV: {s}\n", .{std.fmt.bytesToHex(nonce, .lower)});
    std.debug.print("AD: {s}\n", .{std.fmt.bytesToHex(ad, .lower)});
    std.debug.print("Plaintext: {s}\n", .{std.fmt.bytesToHex(msg, .lower)});
    std.debug.print("Ciphertext: {s}\n", .{std.fmt.bytesToHex(ct, .lower)});
    std.debug.print("128-bit tag: {s}\n", .{std.fmt.bytesToHex(tag, .lower)});
    var msg2 = @as([msg.len]u8, @splat(0));
    try Aegis128X2.decrypt(&msg2, &ct, tag, &ad, key, nonce);
    try std.testing.expectEqualSlices(u8, &msg, &msg2);
}

test "256X2 test vector 1" {
    std.debug.print("\n* 256X2 test vector 1\n", .{});
    const key = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31 };
    const nonce = [_]u8{ 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47 };
    const ad = [_]u8{};
    const msg = [_]u8{};
    var ct = @as([msg.len]u8, @splat(0));
    const tag = Aegis256X2.encrypt(&ct, &msg, &ad, key, nonce);
    std.debug.print("Key: {s}\n", .{std.fmt.bytesToHex(key, .lower)});
    std.debug.print("IV: {s}\n", .{std.fmt.bytesToHex(nonce, .lower)});
    std.debug.print("AD: {s}\n", .{std.fmt.bytesToHex(ad, .lower)});
    std.debug.print("Plaintext: {s}\n", .{std.fmt.bytesToHex(msg, .lower)});
    std.debug.print("Ciphertext: {s}\n", .{std.fmt.bytesToHex(ct, .lower)});
    std.debug.print("128-bit tag: {s}\n", .{std.fmt.bytesToHex(tag, .lower)});
    var msg2 = @as([msg.len]u8, @splat(0));
    try Aegis256X2.decrypt(&msg2, &ct, tag, &ad, key, nonce);
    try std.testing.expectEqualSlices(u8, &msg, &msg2);
}

test "256X2 test vector 2" {
    std.debug.print("\n* 256X2 test vector 2\n", .{});
    const key = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31 };
    const nonce = [_]u8{ 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47 };
    const ad = [_]u8{ 1, 2, 3, 4, 1, 2, 3, 4 };
    const msg = [_]u8{ 5, 6, 7, 8, 5, 6, 7, 8, 5, 6, 7, 8 };
    var ct = @as([msg.len]u8, @splat(0));
    const tag = Aegis256X2.encrypt(&ct, &msg, &ad, key, nonce);
    std.debug.print("Key: {s}\n", .{std.fmt.bytesToHex(key, .lower)});
    std.debug.print("IV: {s}\n", .{std.fmt.bytesToHex(nonce, .lower)});
    std.debug.print("AD: {s}\n", .{std.fmt.bytesToHex(ad, .lower)});
    std.debug.print("Plaintext: {s}\n", .{std.fmt.bytesToHex(msg, .lower)});
    std.debug.print("Ciphertext: {s}\n", .{std.fmt.bytesToHex(ct, .lower)});
    std.debug.print("128-bit tag: {s}\n", .{std.fmt.bytesToHex(tag, .lower)});
    var msg2 = @as([msg.len]u8, @splat(0));
    try Aegis256X2.decrypt(&msg2, &ct, tag, &ad, key, nonce);
    try std.testing.expectEqualSlices(u8, &msg, &msg2);
}

//

test "128X4 test vector 1" {
    std.debug.print("\n* 128X4 test vector 1\n", .{});
    const key = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    const nonce = [_]u8{ 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31 };
    const ad = [_]u8{};
    const msg = [_]u8{};
    var ct = @as([msg.len]u8, @splat(0));
    const tag = Aegis128X4.encrypt(&ct, &msg, &ad, key, nonce);
    std.debug.print("Key: {s}\n", .{std.fmt.bytesToHex(key, .lower)});
    std.debug.print("IV: {s}\n", .{std.fmt.bytesToHex(nonce, .lower)});
    std.debug.print("AD: {s}\n", .{std.fmt.bytesToHex(ad, .lower)});
    std.debug.print("Plaintext: {s}\n", .{std.fmt.bytesToHex(msg, .lower)});
    std.debug.print("Ciphertext: {s}\n", .{std.fmt.bytesToHex(ct, .lower)});
    std.debug.print("256-bit tag: {s}\n", .{std.fmt.bytesToHex(tag, .lower)});
    var msg2 = @as([msg.len]u8, @splat(0));
    try Aegis128X4.decrypt(&msg2, &ct, tag, &ad, key, nonce);
    try std.testing.expectEqualSlices(u8, &msg, &msg2);
}

test "128X4 test vector 2" {
    std.debug.print("\n* 128X4 test vector 2\n", .{});
    const key = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    const nonce = [_]u8{ 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31 };
    const ad = [_]u8{ 1, 2, 3, 4, 1, 2, 3, 4 };
    const msg = [_]u8{ 5, 6, 7, 8, 5, 6, 7, 8, 5, 6, 7, 8 };
    var ct = @as([msg.len]u8, @splat(0));
    const tag = Aegis128X4.encrypt(&ct, &msg, &ad, key, nonce);
    std.debug.print("Key: {s}\n", .{std.fmt.bytesToHex(key, .lower)});
    std.debug.print("IV: {s}\n", .{std.fmt.bytesToHex(nonce, .lower)});
    std.debug.print("AD: {s}\n", .{std.fmt.bytesToHex(ad, .lower)});
    std.debug.print("Plaintext: {s}\n", .{std.fmt.bytesToHex(msg, .lower)});
    std.debug.print("Ciphertext: {s}\n", .{std.fmt.bytesToHex(ct, .lower)});
    std.debug.print("256-bit tag: {s}\n", .{std.fmt.bytesToHex(tag, .lower)});
    var msg2 = @as([msg.len]u8, @splat(0));
    try Aegis128X4.decrypt(&msg2, &ct, tag, &ad, key, nonce);
    try std.testing.expectEqualSlices(u8, &msg, &msg2);
}

test "256X4 test vector 1" {
    std.debug.print("\n* 256X4 test vector 1\n", .{});
    const key = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31 };
    const nonce = [_]u8{ 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47 };
    const ad = [_]u8{};
    const msg = [_]u8{};
    var ct = @as([msg.len]u8, @splat(0));
    const tag = Aegis256X4.encrypt(&ct, &msg, &ad, key, nonce);
    std.debug.print("Key: {s}\n", .{std.fmt.bytesToHex(key, .lower)});
    std.debug.print("IV: {s}\n", .{std.fmt.bytesToHex(nonce, .lower)});
    std.debug.print("AD: {s}\n", .{std.fmt.bytesToHex(ad, .lower)});
    std.debug.print("Plaintext: {s}\n", .{std.fmt.bytesToHex(msg, .lower)});
    std.debug.print("Ciphertext: {s}\n", .{std.fmt.bytesToHex(ct, .lower)});
    std.debug.print("256-bit tag: {s}\n", .{std.fmt.bytesToHex(tag, .lower)});
    var msg2 = @as([msg.len]u8, @splat(0));
    try Aegis256X4.decrypt(&msg2, &ct, tag, &ad, key, nonce);
    try std.testing.expectEqualSlices(u8, &msg, &msg2);
}

test "256X4 test vector 2" {
    std.debug.print("\n* 256X4 test vector 2\n", .{});
    const key = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31 };
    const nonce = [_]u8{ 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47 };
    const ad = [_]u8{ 1, 2, 3, 4, 1, 2, 3, 4 };
    const msg = [_]u8{ 5, 6, 7, 8, 5, 6, 7, 8, 5, 6, 7, 8 };
    var ct = @as([msg.len]u8, @splat(0));
    const tag = Aegis256X4.encrypt(&ct, &msg, &ad, key, nonce);
    std.debug.print("Key: {s}\n", .{std.fmt.bytesToHex(key, .lower)});
    std.debug.print("IV: {s}\n", .{std.fmt.bytesToHex(nonce, .lower)});
    std.debug.print("AD: {s}\n", .{std.fmt.bytesToHex(ad, .lower)});
    std.debug.print("Plaintext: {s}\n", .{std.fmt.bytesToHex(msg, .lower)});
    std.debug.print("Ciphertext: {s}\n", .{std.fmt.bytesToHex(ct, .lower)});
    std.debug.print("256-bit tag: {s}\n", .{std.fmt.bytesToHex(tag, .lower)});
    var msg2 = @as([msg.len]u8, @splat(0));
    try Aegis256X4.decrypt(&msg2, &ct, tag, &ad, key, nonce);
    try std.testing.expectEqualSlices(u8, &msg, &msg2);
}
