package net.mappleproject.mappleauth.paper.security;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelOutboundHandlerAdapter;
import io.netty.channel.ChannelPromise;
import io.netty.channel.embedded.EmbeddedChannel;
import net.mappleproject.mappleauth.common.security.ProxyGuardPolicy;
import net.mappleproject.mappleauth.common.security.ProxyGuardPolicy.ProxyGuardMode;
import net.mappleproject.mappleauth.common.security.ProxyGuardPolicy.StatusPingMode;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ProxyGuardNettyTest {

    private static EmbeddedChannel createMockPaperChannel(
            ProxyGuardPolicy policy,
            String remoteIp,
            boolean bungeeOnly,
            List<String> blockLogs
    ) {
        EmbeddedChannel channel = new EmbeddedChannel();
        channel.pipeline().addLast("legacy_query", new io.netty.channel.ChannelInboundHandlerAdapter());
        channel.pipeline().addLast("splitter", new io.netty.channel.ChannelInboundHandlerAdapter());
        channel.pipeline().addLast("prepender", new ChannelOutboundHandlerAdapter() {
            @Override
            public void write(ChannelHandlerContext ctx, Object msg, ChannelPromise promise) throws Exception {
                // Pass framed ByteBuf directly out
                super.write(ctx, msg, promise);
            }
        });
        channel.pipeline().addLast("encoder", new ChannelOutboundHandlerAdapter());
        channel.pipeline().addLast("decoder", new io.netty.channel.ChannelInboundHandlerAdapter());

        ProxyGuardService.installPipelineGuards(
                channel,
                remoteIp,
                () -> policy,
                bungeeOnly,
                (ip, label, detail) -> blockLogs.add(label + ":" + detail)
        );
        return channel;
    }

    private static ByteBuf encodeHandshakeFrame(int nextState, String host) {
        ByteBuf buf = Unpooled.buffer();
        writeVarInt(buf, 0x00); // Handshake packet id
        writeVarInt(buf, 777);  // Protocol version
        writeVarString(buf, host);
        buf.writeShort(25566);
        writeVarInt(buf, nextState);
        return buf;
    }

    private static ByteBuf encodeLoginDisconnectFrame(String jsonComponent) {
        ByteBuf buf = Unpooled.buffer();
        writeVarInt(buf, 0x00); // ClientboundLoginDisconnectPacket
        writeVarString(buf, jsonComponent);
        return buf;
    }

    private static void writeVarInt(ByteBuf buf, int value) {
        int v = value;
        while ((v & ~0x7F) != 0) {
            buf.writeByte((v & 0x7F) | 0x80);
            v >>>= 7;
        }
        buf.writeByte(v);
    }

    private static void writeVarString(ByteBuf buf, String s) {
        byte[] bytes = s.getBytes(StandardCharsets.UTF_8);
        writeVarInt(buf, bytes.length);
        buf.writeBytes(bytes);
    }

    private static int readVarInt(ByteBuf buf) {
        int numRead = 0;
        int result = 0;
        byte read;
        do {
            read = buf.readByte();
            result |= (read & 0x7F) << (7 * numRead);
            numRead++;
        } while ((read & 0x80) != 0);
        return result;
    }

    private static String readVarString(ByteBuf buf) {
        int len = readVarInt(buf);
        byte[] b = new byte[len];
        buf.readBytes(b);
        return new String(b, StandardCharsets.UTF_8);
    }

    @Test
    void blockAllStatusPingClosesEvenFromTrustedLocalhost() {
        List<String> logs = new ArrayList<>();
        ProxyGuardPolicy policy = new ProxyGuardPolicy(
                true, ProxyGuardMode.DISCONNECT, List.of("127.0.0.1"),
                StatusPingMode.BLOCK_ALL, true, "<red>Use Proxy</red>"
        );
        EmbeddedChannel ch = createMockPaperChannel(policy, "127.0.0.1", false, logs);

        ch.writeInbound(encodeHandshakeFrame(1, "127.0.0.1"));
        assertFalse(ch.isOpen(), "BLOCK_ALL must close status ping channel even from 127.0.0.1");
        assertNull(ch.readInbound(), "Blocked status ping must never reach Vanilla decoder");
        assertTrue(logs.stream().anyMatch(s -> s.startsWith("STATUS_PING:")));
    }

    @Test
    void legacy0xFePingIsClosedWhenBlocked() {
        List<String> logs = new ArrayList<>();
        ProxyGuardPolicy policy = new ProxyGuardPolicy(
                true, ProxyGuardMode.DROP, List.of("127.0.0.1"),
                StatusPingMode.BLOCK_ALL, true, "<red>Use Proxy</red>"
        );
        EmbeddedChannel ch = createMockPaperChannel(policy, "127.0.0.1", false, logs);

        ByteBuf legacyPing = Unpooled.buffer();
        legacyPing.writeByte(0xFE);
        legacyPing.writeByte(0x01);
        ch.writeInbound(legacyPing);
        assertFalse(ch.isOpen());
        assertNull(ch.readInbound());
        assertTrue(logs.stream().anyMatch(s -> s.startsWith("LEGACY_PING:")));
    }

    @Test
    void untrustedIpLoginInDisconnectModeReceivesCustomProxyGuardMessageBeforeVelocityCheck() {
        List<String> logs = new ArrayList<>();
        ProxyGuardPolicy policy = new ProxyGuardPolicy(
                true, ProxyGuardMode.DISCONNECT, List.of("10.0.0.5"),
                StatusPingMode.BLOCK_ALL, true, "<red>Please connect via Main Proxy</red>"
        );
        EmbeddedChannel ch = createMockPaperChannel(policy, "203.0.113.99", false, logs);

        ch.writeInbound(encodeHandshakeFrame(2, "203.0.113.99"));
        assertNull(ch.readInbound(), "Direct login from untrusted IP must not reach Paper login handler");

        ByteBuf out = ch.readOutbound();
        assertNotNull(out, "DISCONNECT mode must send ClientboundLoginDisconnectPacket directly");
        assertEquals(0x00, readVarInt(out));
        String json = readVarString(out);
        assertTrue(json.contains("Please connect via Main Proxy"), "Expected custom ProxyGuard message JSON, got: " + json);
        out.release();
        assertFalse(ch.isOpen());
        assertTrue(logs.stream().anyMatch(s -> s.startsWith("DIRECT_CONNECT:")));
    }

    @Test
    void sameHostDirectConnectInDropModeInterceptsVelocityRejectionSilently() {
        List<String> logs = new ArrayList<>();
        ProxyGuardPolicy policy = new ProxyGuardPolicy(
                true, ProxyGuardMode.DROP, List.of("127.0.0.1"),
                StatusPingMode.BLOCK_ALL, true, "<red>Use Proxy</red>"
        );
        EmbeddedChannel ch = createMockPaperChannel(policy, "127.0.0.1", false, logs);

        // 127.0.0.1 handshake passes initial IP check, then Paper rejects missing Velocity payload:
        ch.writeInbound(encodeHandshakeFrame(2, "127.0.0.1"));
        ByteBuf inbound = ch.readInbound();
        assertNotNull(inbound);
        inbound.release();

        ch.writeOutbound(encodeLoginDisconnectFrame("{\"text\":\"This server requires you to connect with Velocity.\"}"));
        assertNull(ch.readOutbound(), "DROP mode must suppress Paper's Velocity error message completely");
        assertFalse(ch.isOpen(), "DROP mode must close channel on forwarding rejection");
        assertTrue(logs.stream().anyMatch(s -> s.startsWith("FORWARDING_REJECT:")));
    }

    @Test
    void sameHostDirectConnectInDisconnectModeReplacesVelocityMessageWithProxyGuardMessage() {
        List<String> logs = new ArrayList<>();
        ProxyGuardPolicy policy = new ProxyGuardPolicy(
                true, ProxyGuardMode.DISCONNECT, List.of("127.0.0.1"),
                StatusPingMode.BLOCK_ALL, true, "<red>Direct connections forbidden</red>"
        );
        EmbeddedChannel ch = createMockPaperChannel(policy, "127.0.0.1", false, logs);

        ch.writeInbound(encodeHandshakeFrame(2, "127.0.0.1"));
        ByteBuf inbound = ch.readInbound();
        assertNotNull(inbound);
        inbound.release();

        ch.writeOutbound(encodeLoginDisconnectFrame("{\"text\":\"This server requires you to connect with Velocity.\"}"));
        ByteBuf out = ch.readOutbound();
        assertNotNull(out, "DISCONNECT mode must replace Velocity message with ProxyGuard message");
        assertEquals(0x00, readVarInt(out));
        String json = readVarString(out);
        assertTrue(json.contains("Direct connections forbidden"), "Expected ProxyGuard message, got: " + json);
        assertFalse(json.contains("Velocity"), "Must not expose Velocity wording, got: " + json);
        out.release();
        assertTrue(logs.stream().anyMatch(s -> s.startsWith("FORWARDING_REJECT:")));
    }

    @Test
    void loginFinishedPacketDetachesOutboundGuardWithZeroGameplayOverhead() {
        List<String> logs = new ArrayList<>();
        ProxyGuardPolicy policy = new ProxyGuardPolicy(
                true, ProxyGuardMode.DROP, List.of("127.0.0.1"),
                StatusPingMode.BLOCK_ALL, true, "<red>Use Proxy</red>"
        );
        EmbeddedChannel ch = createMockPaperChannel(policy, "127.0.0.1", false, logs);

        assertNotNull(ch.pipeline().get(ProxyGuardService.NETTY_OUTBOUND_HANDLER));
        ByteBuf loginFinished = Unpooled.buffer();
        writeVarInt(loginFinished, 0x02); // ClientboundLoginFinishedPacket
        ch.writeOutbound(loginFinished);
        ByteBuf out = ch.readOutbound();
        assertNotNull(out);
        out.release();

        assertNull(ch.pipeline().get(ProxyGuardService.NETTY_OUTBOUND_HANDLER),
                "Outbound guard must self-remove once LoginFinished completes forwarding");
    }
}
