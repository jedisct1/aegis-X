const std = @import("std");
const assert = std.debug.assert;
const crypto = std.crypto;
const mem = std.mem;
const AesBlockMulti = @import("aes_block_multi.zig").AesBlockMulti;
const AuthenticationError = std.crypto.errors.AuthenticationError;

pub const Aegis256X2 = Aegis256_(2, 128);
pub const Aegis256X2_256 = Aegis256_(2, 256);
pub const Aegis256X4 = Aegis256_(4, 128);
pub const Aegis256X4_256 = Aegis256_(4, 256);

// Let S = { s0, s1, s2, s3, s4, s5 } represent a regular AEGIS-256L state.
//
// An AEGIS-128X2 state uses two AEGIS-256 states { S0, S1 } represented as:
// { { S0_s0, S1_s0 }, { S0_s1, S1_s1 }, { S0_s2, S1_s2 },
//   { S0_s3, S1_s3 }, { S0_s4, S1_s4 }, { S0_s5, S1_s5 } }
//
// This is the native representation when using VAES instructions with 256 bit vectors.
// That can be generalized to other degrees.
//
// The following AEGIS-256X implementation is pretty much identical to the AEGIS-256
// one, the main difference being that `AesBlock` (a single AES block) is replaced with
// `AesBlockX` (a vector of `degree` AES blocks).

fn Aegis256_(comptime degree: u7, comptime tag_bits: u9) type {
    assert(tag_bits == 128 or tag_bits == 256); // tag bits must be 128 or 256
    assert(degree > 0); // degree can't be 0

    return struct {
        const Self = @This();

        pub const key_length = 32;
        pub const nonce_length = 32;
        pub const tag_length: comptime_int = tag_bits / 8;
        pub const ad_max_length = 1 << 61;
        pub const msg_max_length = 1 << 61;
        pub const ct_max_length = msg_max_length + tag_length;

        const AesBlockX = AesBlockMulti(degree);
        const blockx_length = AesBlockX.block_length;

        fn repeatBlock(block: *const [16]u8) AesBlockX {
            var bytes: [blockx_length]u8 = undefined;
            inline for (0..degree) |i| {
                @memcpy(bytes[i * 16 ..][0..16], block);
            }
            return AesBlockX.fromBytes(&bytes);
        }
        const rate = blockx_length;

        const State = [6]AesBlockX;

        s: State,

        inline fn aesround(in: AesBlockX, rk: AesBlockX) AesBlockX {
            return in.encrypt(rk);
        }

        fn update(self: *Self, m: AesBlockX) void {
            const s = self.s;
            self.s = State{
                aesround(s[5], s[0].xorBlocks(m)),
                aesround(s[0], s[1]),
                aesround(s[1], s[2]),
                aesround(s[2], s[3]),
                aesround(s[3], s[4]),
                aesround(s[4], s[5]),
            };
        }

        fn init(key: [key_length]u8, nonce: [nonce_length]u8) Self {
            const c0_v = repeatBlock(&.{ 0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62 });
            const c1_v = repeatBlock(&.{ 0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd });
            const k0_v = repeatBlock(key[0..16]);
            const k1_v = repeatBlock(key[16..32]);
            const k0n0_v = k0_v.xorBlocks(repeatBlock(nonce[0..16]));
            const k1n1_v = k1_v.xorBlocks(repeatBlock(nonce[16..32]));
            const ctx_v = ctx_v: {
                var contexts_bytes = @as([blockx_length]u8, @splat(0));
                for (0..degree) |i| {
                    contexts_bytes[i * 16] = @intCast(i);
                    contexts_bytes[i * 16 + 1] = @intCast(degree - 1);
                }
                break :ctx_v AesBlockX.fromBytes(&contexts_bytes);
            };
            var self = Self{ .s = State{
                k0n0_v,
                k1n1_v,
                c1_v,
                c0_v,
                k0_v.xorBlocks(c0_v),
                k1_v.xorBlocks(c1_v),
            } };
            for (0..4) |_| {
                self.s[3] = self.s[3].xorBlocks(ctx_v);
                self.s[5] = self.s[5].xorBlocks(ctx_v);
                self.update(k0_v);
                self.s[3] = self.s[3].xorBlocks(ctx_v);
                self.s[5] = self.s[5].xorBlocks(ctx_v);
                self.update(k1_v);
                self.s[3] = self.s[3].xorBlocks(ctx_v);
                self.s[5] = self.s[5].xorBlocks(ctx_v);
                self.update(k0n0_v);
                self.s[3] = self.s[3].xorBlocks(ctx_v);
                self.s[5] = self.s[5].xorBlocks(ctx_v);
                self.update(k1n1_v);
            }
            return self;
        }

        fn absorb(self: *Self, ai: *const [rate]u8) void {
            const t = AesBlockX.fromBytes(ai);
            self.update(t);
        }

        fn enc(self: *Self, xi: *const [rate]u8) [rate]u8 {
            const s = self.s;
            const z = s[1].xorBlocks(s[4]).xorBlocks(s[5]).xorBlocks(s[2].andBlocks(s[3]));
            const t = AesBlockX.fromBytes(xi);
            const ci = t.xorBlocks(z);
            self.update(t);
            return ci.toBytes();
        }

        fn dec(self: *Self, ci: *const [rate]u8) [rate]u8 {
            const s = self.s;
            const z = s[1].xorBlocks(s[4]).xorBlocks(s[5]).xorBlocks(s[2].andBlocks(s[3]));
            const t = AesBlockX.fromBytes(ci);
            const xi = t.xorBlocks(z);
            self.update(xi);
            return xi.toBytes();
        }

        fn decLast(self: *Self, xn: []u8, cn: []const u8) void {
            const s = self.s;
            const z = s[1].xorBlocks(s[4]).xorBlocks(s[5]).xorBlocks(s[2].andBlocks(s[3]));
            var pad = @as([rate]u8, @splat(0));
            @memcpy(pad[0..cn.len], cn);
            const t = AesBlockX.fromBytes(&pad);
            const out = t.xorBlocks(z);
            @memcpy(&pad, &out.toBytes());
            @memcpy(xn, pad[0..cn.len]);
            @memset(pad[cn.len..], 0);
            const v = AesBlockX.fromBytes(&pad);
            self.update(v);
        }

        fn finalize(self: *Self, ad_len: usize, msg_len: usize) [tag_length]u8 {
            var s = &self.s;
            var b: [blockx_length]u8 = undefined;
            mem.writeInt(u64, b[0..8], @as(u64, ad_len) * 8, .little);
            mem.writeInt(u64, b[8..16], @as(u64, msg_len) * 8, .little);
            for (1..degree) |i| {
                @memcpy(b[i * 16 ..][0..16], b[0..16]);
            }
            const t = s[3].xorBlocks(AesBlockX.fromBytes(&b));
            for (0..7) |_| {
                self.update(t);
            }
            var tag: [tag_length]u8 = undefined;
            if (tag_length == 16) {
                var tag_multi = s[0].xorBlocks(s[1]).xorBlocks(s[2]).xorBlocks(s[3]).xorBlocks(s[4]).xorBlocks(s[5]).toBytes();
                @memcpy(tag[0..], tag_multi[0..16]);
                for (1..degree) |d| {
                    for (0..16) |i| {
                        tag[i] ^= tag_multi[d * 16 + i];
                    }
                }
            } else {
                var tag_multi_0 = s[0].xorBlocks(s[1]).xorBlocks(s[2]).toBytes();
                var tag_multi_1 = s[3].xorBlocks(s[4]).xorBlocks(s[5]).toBytes();
                @memcpy(tag[0..16], tag_multi_0[0..16]);
                @memcpy(tag[16..32], tag_multi_1[0..16]);
                for (1..degree) |d| {
                    for (0..16) |i| {
                        tag[i] ^= tag_multi_0[d * 16 + i];
                        tag[i + 16] ^= tag_multi_1[d * 16 + i];
                    }
                }
            }
            return tag;
        }

        pub fn encrypt(
            ct: []u8,
            msg: []const u8,
            ad: []const u8,
            key: [key_length]u8,
            nonce: [nonce_length]u8,
        ) [tag_length]u8 {
            assert(msg.len <= msg_max_length);
            assert(ad.len <= ad_max_length);
            assert(ct.len == msg.len);
            var aegis = init(key, nonce);

            var i: usize = 0;
            while (i + rate <= ad.len) : (i += rate) {
                aegis.absorb(ad[i..][0..rate]);
            }
            if (ad.len % rate != 0) {
                var pad = @as([rate]u8, @splat(0));
                @memcpy(pad[0 .. ad.len % rate], ad[i..]);
                aegis.absorb(&pad);
            }

            i = 0;
            while (i + rate <= msg.len) : (i += rate) {
                @memcpy(ct[i..][0..rate], &aegis.enc(msg[i..][0..rate]));
            }
            if (msg.len % rate != 0) {
                var pad = @as([rate]u8, @splat(0));
                @memcpy(pad[0 .. msg.len % rate], msg[i..]);
                @memcpy(ct[i..], aegis.enc(&pad)[0 .. msg.len % rate]);
            }

            return aegis.finalize(ad.len, msg.len);
        }

        pub fn decrypt(
            msg: []u8,
            ct: []const u8,
            tag: [tag_length]u8,
            ad: []const u8,
            key: [key_length]u8,
            nonce: [nonce_length]u8,
        ) AuthenticationError!void {
            assert(ct.len <= ct_max_length);
            assert(ad.len <= ad_max_length);
            assert(ct.len == msg.len);
            var aegis = init(key, nonce);

            var i: usize = 0;
            while (i + rate <= ad.len) : (i += rate) {
                aegis.absorb(ad[i..][0..rate]);
            }
            if (ad.len % rate != 0) {
                var pad = @as([rate]u8, @splat(0));
                @memcpy(pad[0 .. ad.len % rate], ad[i..]);
                aegis.absorb(&pad);
            }

            i = 0;
            while (i + rate <= ct.len) : (i += rate) {
                @memcpy(msg[i..][0..rate], &aegis.dec(ct[i..][0..rate]));
            }
            if (ct.len % rate != 0) {
                aegis.decLast(msg[i..], ct[i..]);
            }

            const expected_tag = aegis.finalize(ad.len, msg.len);
            if (!crypto.timing_safe.eql([expected_tag.len]u8, expected_tag, tag)) {
                crypto.secureZero(u8, msg);
                return error.AuthenticationFailed;
            }
        }

        pub fn stream(
            out: []u8,
            key: [key_length]u8,
            nonce: ?[nonce_length]u8,
        ) void {
            assert(out.len <= msg_max_length);
            var aegis = init(key, nonce orelse @as([nonce_length]u8, @splat(0)));

            const zero = @as([rate]u8, @splat(0));

            var i: usize = 0;
            while (i + rate <= out.len) : (i += rate) {
                @memcpy(out[i..][0..rate], &aegis.enc(&zero));
            }
            if (out.len % rate != 0) {
                @memcpy(out[i..], aegis.enc(&zero)[0 .. out.len % rate]);
            }
        }
    };
}
