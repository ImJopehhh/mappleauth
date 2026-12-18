package net.mappleproject.mappleauth.paper.security;

import com.destroystokyo.paper.event.server.PaperServerListPingEvent;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelOutboundHandlerAdapter;
import io.netty.channel.ChannelPromise;
import io.netty.util.ReferenceCountUtil;
import net.kyori.adventure.key.Key;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.text.serializer.gson.GsonComponentSerializer;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.common.security.ProxyGuardPolicy;
import net.mappleproject.mappleauth.common.security.ProxyGuardPolicy.ProxyGuardMode;
import net.mappleproject.mappleauth.common.security.ProxyGuardPolicy.StatusPingMode;
import net.mappleproject.mappleauth.model.ActivityEventType;
import org.bukkit.Bukkit;
import org.bukkit.configuration.file.FileConfiguration;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.HandlerList;
import org.bukkit.event.Listener;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

/**
 * 3-layer backend network firewall preventing direct connections, unforwarded same-host bypasses,
 * and unauthorized server list pings before Paper processes Velocity/Bungee login or creates profiles.
 */
public class ProxyGuardService implements Listener {

    private static final MiniMessage MM = MiniMessage.miniMessage();
    private static final GsonComponentSerializer GSON = GsonComponentSerializer.gson();
    private static final Key CHANNEL_LISTENER_KEY = Key.key("mappleauth", "proxyguard");

    static final String NETTY_ACCEPTOR_HANDLER = "mappleauth_proxyguard_acceptor";
    static final String NETTY_LEGACY_PING_HANDLER = "mappleauth_proxyguard_legacy_ping";
    static final String NETTY_HANDSHAKE_HANDLER = "mappleauth_proxyguard_hs";
    static final String NETTY_OUTBOUND_HANDLER = "mappleauth_proxyguard_out";
    private static final long LOG_RATE_LIMIT_MS = 10_000L;

    @FunctionalInterface
    interface BlockedCallback {
        void onBlocked(String ip, String label, String detail);
    }

    private final MappleAuth plugin;
    private final boolean bungeeForwardingOnly;
    private volatile ProxyGuardPolicy policy;
    private final Map<String, Long> lastBlockedLogAt = new ConcurrentHashMap<>();
    private volatile boolean registered = false;
    private volatile boolean paperChannelHookRegistered = false;

    public ProxyGuardService(MappleAuth plugin, boolean bungeeForwardingOnly) {
        this.plugin = plugin;
        this.bungeeForwardingOnly = bungeeForwardingOnly;
        reload();
    }

    public void reload() {
        FileConfiguration cfg = plugin.getConfig();
        boolean enabled = cfg.getBoolean("proxy.proxy-guard.enabled", false);
        ProxyGuardMode mode = ProxyGuardMode.fromConfig(cfg.getString("proxy.proxy-guard.mode", "disconnect"));
        List<String> trusted = cfg.getStringList("proxy.proxy-guard.trusted-proxies");
        if (trusted.isEmpty()) {
            trusted = List.of("127.0.0.1", "::1");
        }
        boolean legacyProtectPing = cfg.getBoolean("proxy.proxy-guard.protect-status-ping", true);
        StatusPingMode statusPingMode = StatusPingMode.fromConfig(
                cfg.getString("proxy.proxy-guard.status-ping-mode", null),
                legacyProtectPing
        );
        boolean enforceForwardingOnTrusted = cfg.getBoolean("proxy.proxy-guard.enforce-forwarding-on-trusted", true);
        boolean logBlockedPings = cfg.getBoolean("proxy.proxy-guard.log-blocked-pings", false);
        boolean logBlockedConnections = cfg.getBoolean("proxy.proxy-guard.log-blocked-connections", true);
        String msg = cfg.getString("proxy.proxy-guard.disconnect-message", ProxyGuardPolicy.DEFAULT_DISCONNECT_MESSAGE);
        this.policy = new ProxyGuardPolicy(
                enabled,
                mode,
                trusted,
                statusPingMode,
                enforceForwardingOnTrusted,
                logBlockedPings,
                logBlockedConnections,
                msg
        );
    }

    public ProxyGuardPolicy getPolicy() {
        return policy;
    }

    public void register() {
        if (registered) {
            return;
        }
        registered = true;
        Bukkit.getPluginManager().registerEvents(this, plugin);
        this.paperChannelHookRegistered = attachPaperChannelInitializeHook();
        if (!this.paperChannelHookRegistered) {
            attachNettyAcceptorHooks();
        }
    }

    public void shutdown() {
        if (!registered) {
            return;
        }
        registered = false;
        HandlerList.unregisterAll(this);
        if (paperChannelHookRegistered) {
            detachPaperChannelInitializeHook();
            paperChannelHookRegistered = false;
        }
        detachNettyAcceptorHooks();
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onServerListPing(PaperServerListPingEvent event) {
        ProxyGuardPolicy current = this.policy;
        if (current == null || !current.isEnabled()) {
            return;
        }
        InetSocketAddress addr = event.getClient().getAddress();
        String rawIp = (addr != null && addr.getAddress() != null) ? addr.getAddress().getHostAddress() : null;
        if (current.shouldBlockStatusPing(rawIp)) {
            event.setCancelled(true);
            logBlocked(rawIp, "STATUS_PING", "Blocked unauthorized status ping (" + current.getStatusPingMode() + ")");
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPreLogin(AsyncPlayerPreLoginEvent event) {
        ProxyGuardPolicy current = this.policy;
        if (current == null || !current.isEnabled()) {
            return;
        }
        InetAddress rawAddr = event.getRawAddress();
        if (rawAddr == null) {
            rawAddr = event.getAddress();
        }
        String rawIp = rawAddr != null ? rawAddr.getHostAddress() : null;

        if (!current.isTrustedProxy(rawIp)) {
            logBlocked(rawIp, event.getName(), "Blocked direct connect (" + current.getMode() + ")");
            if (current.getMode() == ProxyGuardMode.DROP) {
                event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, Component.empty());
            } else {
                event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, MM.deserialize(current.getDisconnectMessage()));
            }
        }
    }

    private boolean attachPaperChannelInitializeHook() {
        try {
            Class<?> holderClass = Class.forName("io.papermc.paper.network.ChannelInitializeListenerHolder");
            Class<?> listenerClass = Class.forName("io.papermc.paper.network.ChannelInitializeListener");
            Object proxyListener = Proxy.newProxyInstance(
                    listenerClass.getClassLoader(),
                    new Class<?>[]{listenerClass},
                    (proxy, method, args) -> {
                        if ("afterInitChannel".equals(method.getName()) && args != null && args.length == 1 && args[0] instanceof Channel ch) {
                            attachChildConnectionGuard(ch);
                        }
                        return null;
                    }
            );
            Method addListener = holderClass.getMethod("addListener", Key.class, listenerClass);
            addListener.invoke(null, CHANNEL_LISTENER_KEY, proxyListener);
            return true;
        } catch (Throwable t) {
            plugin.debug("ProxyGuard", "Paper ChannelInitializeListenerHolder unavailable, falling back to ServerConnection channels: " + t.getMessage());
            return false;
        }
    }

    private void detachPaperChannelInitializeHook() {
        try {
            Class<?> holderClass = Class.forName("io.papermc.paper.network.ChannelInitializeListenerHolder");
            Method removeListener = holderClass.getMethod("removeListener", Key.class);
            removeListener.invoke(null, CHANNEL_LISTENER_KEY);
        } catch (Throwable ignored) {
        }
    }

    private void attachNettyAcceptorHooks() {
        List<ChannelFuture> channels = resolveServerChannels();
        if (channels == null) {
            return;
        }
        for (ChannelFuture future : channels) {
            Channel serverChannel = future.channel();
            if (serverChannel == null || !serverChannel.isOpen()) {
                continue;
            }
            if (serverChannel.pipeline().get(NETTY_ACCEPTOR_HANDLER) == null) {
                serverChannel.pipeline().addFirst(NETTY_ACCEPTOR_HANDLER, new ChannelInboundHandlerAdapter() {
                    @Override
                    public void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
                        super.channelRead(ctx, msg);
                        if (msg instanceof Channel child) {
                            child.eventLoop().execute(() -> attachChildConnectionGuard(child));
                        }
                    }
                });
            }
        }
    }

    private void detachNettyAcceptorHooks() {
        List<ChannelFuture> channels = resolveServerChannels();
        if (channels == null) {
            return;
        }
        for (ChannelFuture future : channels) {
            Channel serverChannel = future.channel();
            if (serverChannel != null && serverChannel.pipeline().get(NETTY_ACCEPTOR_HANDLER) != null) {
                try {
                    serverChannel.pipeline().remove(NETTY_ACCEPTOR_HANDLER);
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private void attachChildConnectionGuard(Channel child) {
        if (!child.isOpen()) {
            return;
        }
        String remoteIp = extractIp(child.remoteAddress());
        installPipelineGuards(child, remoteIp, () -> this.policy, bungeeForwardingOnly, this::logBlocked);
    }

    static void installPipelineGuards(
            Channel child,
            String remoteIp,
            Supplier<ProxyGuardPolicy> policySupplier,
            boolean bungeeForwardingOnly,
            BlockedCallback blockedCallback
    ) {
        ProxyGuardPolicy current = policySupplier.get();
        if (current == null || !current.isEnabled() || !child.isOpen()) {
            return;
        }
        boolean trusted = current.isTrustedProxy(remoteIp);

        // Layer 1: Immediate TCP drop for untrusted callers when pings are also blocked
        if (!trusted && current.getMode() == ProxyGuardMode.DROP && current.getStatusPingMode() != StatusPingMode.ALLOW_ALL) {
            blockedCallback.onBlocked(remoteIp, "TCP", "Silently dropped non-proxy connection");
            child.close();
            return;
        }

        // Layer 1b: Block legacy 0xFE server list pings before Paper's legacy_query handler responds
        if (child.pipeline().get(NETTY_LEGACY_PING_HANDLER) == null) {
            ChannelInboundHandlerAdapter legacyGuard = new ChannelInboundHandlerAdapter() {
                @Override
                public void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
                    ProxyGuardPolicy active = policySupplier.get();
                    if (active != null && active.isEnabled() && msg instanceof ByteBuf buf && buf.isReadable()) {
                        int firstByte = buf.getUnsignedByte(buf.readerIndex());
                        if (firstByte == 0xFE) {
                            if (active.shouldBlockStatusPing(remoteIp)) {
                                blockedCallback.onBlocked(remoteIp, "LEGACY_PING", "Blocked legacy status ping (" + active.getStatusPingMode() + ")");
                                ReferenceCountUtil.release(msg);
                                ctx.close();
                                return;
                            }
                        }
                    }
                    if (ctx.pipeline().get(NETTY_LEGACY_PING_HANDLER) != null) {
                        ctx.pipeline().remove(this);
                    }
                    super.channelRead(ctx, msg);
                }
            };
            if (child.pipeline().get("legacy_query") != null) {
                child.pipeline().addBefore("legacy_query", NETTY_LEGACY_PING_HANDLER, legacyGuard);
            } else if (child.pipeline().get("splitter") != null) {
                child.pipeline().addBefore("splitter", NETTY_LEGACY_PING_HANDLER, legacyGuard);
            }
        }

        // Layer 2: Framed Handshake guard (modern ping + untrusted login + Bungee handshake validation)
        if (child.pipeline().get(NETTY_HANDSHAKE_HANDLER) == null && child.pipeline().get("splitter") != null) {
            ChannelInboundHandlerAdapter handshakeGuard = new ChannelInboundHandlerAdapter() {
                @Override
                public void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
                    ProxyGuardPolicy active = policySupplier.get();
                    if (active != null && active.isEnabled() && msg instanceof ByteBuf buf && buf.isReadable()) {
                        HandshakeInfo info = peekHandshake(buf);
                        if (info != null) {
                            if (info.nextState == 1) {
                                if (active.shouldBlockStatusPing(remoteIp)) {
                                    blockedCallback.onBlocked(remoteIp, "STATUS_PING", "Blocked status ping (" + active.getStatusPingMode() + ")");
                                    ReferenceCountUtil.release(msg);
                                    ctx.close();
                                    return;
                                }
                                removeGuardQuietly(ctx, this);
                                removeHandlerByNameQuietly(ctx, NETTY_OUTBOUND_HANDLER);
                                super.channelRead(ctx, msg);
                                return;
                            }

                            if (info.nextState == 2 || info.nextState == 3) {
                                boolean invalidBungee = bungeeForwardingOnly && !ProxyGuardPolicy.isValidBungeeHandshake(info.serverAddress);
                                if (!trusted || invalidBungee) {
                                    String label = !trusted ? "DIRECT_CONNECT" : "HANDSHAKE";
                                    String reason = !trusted
                                            ? "Blocked direct login from untrusted IP (" + active.getMode() + ")"
                                            : "Invalid BungeeCord forwarding handshake (" + active.getMode() + ")";
                                    blockedCallback.onBlocked(remoteIp, label, reason);
                                    ReferenceCountUtil.release(msg);
                                    if (active.getMode() == ProxyGuardMode.DROP) {
                                        ctx.close();
                                    } else {
                                        sendLoginDisconnectAndClose(ctx, active.getDisconnectMessage());
                                    }
                                    return;
                                }
                            }
                            removeGuardQuietly(ctx, this);
                        }
                    }
                    super.channelRead(ctx, msg);
                }
            };
            child.pipeline().addAfter("splitter", NETTY_HANDSHAKE_HANDLER, handshakeGuard);
        }

        // Layer 3: Outbound Login Disconnect interceptor (catches same-host/127.0.0.1 Velocity/Bungee forwarding failures)
        if (child.pipeline().get(NETTY_OUTBOUND_HANDLER) == null && child.pipeline().get("prepender") != null) {
            ChannelOutboundHandlerAdapter outboundGuard = new ChannelOutboundHandlerAdapter() {
                @Override
                public void write(ChannelHandlerContext ctx, Object msg, ChannelPromise promise) throws Exception {
                    ProxyGuardPolicy active = policySupplier.get();
                    if (active == null || !active.isEnabled()) {
                        removeGuardQuietly(ctx, this);
                        super.write(ctx, msg, promise);
                        return;
                    }
                    if (msg instanceof ByteBuf buf && buf.isReadable()) {
                        Integer packetId = peekLeadingVarInt(buf);
                        if (packetId != null) {
                            if (packetId == 0x02 || packetId == 0x03) {
                                // LoginFinished (0x02) or LoginCompression (0x03): forwarding verified; zero gameplay overhead from here.
                                removeGuardQuietly(ctx, this);
                                super.write(ctx, msg, promise);
                                return;
                            }
                            if (packetId == 0x00 && (!trusted || active.isEnforceForwardingOnTrusted())) {
                                String disconnectPayload = readLoginDisconnectText(buf);
                                if (ProxyGuardPolicy.isForwardingRejectionMessage(disconnectPayload)) {
                                    blockedCallback.onBlocked(remoteIp, "FORWARDING_REJECT",
                                            "Blocked unforwarded direct client (" + active.getMode() + ")");
                                    ReferenceCountUtil.release(msg);
                                    if (active.getMode() == ProxyGuardMode.DROP) {
                                        promise.setSuccess();
                                        ctx.close();
                                    } else {
                                        ByteBuf replacement = encodeLoginDisconnectBody(active.getDisconnectMessage());
                                        ctx.writeAndFlush(replacement, promise).addListener(ChannelFutureListener.CLOSE);
                                    }
                                    return;
                                }
                            }
                        }
                    }
                    super.write(ctx, msg, promise);
                }
            };
            child.pipeline().addAfter("prepender", NETTY_OUTBOUND_HANDLER, outboundGuard);
        }
    }

    private static void sendLoginDisconnectAndClose(ChannelHandlerContext ctx, String miniMessage) {
        ByteBuf body = encodeLoginDisconnectBody(miniMessage);
        ChannelHandlerContext prependerCtx = ctx.pipeline().context("prepender");
        if (prependerCtx != null) {
            prependerCtx.writeAndFlush(body).addListener(ChannelFutureListener.CLOSE);
        } else {
            ByteBuf framed = Unpooled.buffer(5 + body.readableBytes());
            writeVarInt(framed, body.readableBytes());
            framed.writeBytes(body);
            body.release();
            ctx.channel().writeAndFlush(framed).addListener(ChannelFutureListener.CLOSE);
        }
    }

    static ByteBuf encodeLoginDisconnectBody(String miniMessage) {
        String safe = (miniMessage == null || miniMessage.isBlank())
                ? ProxyGuardPolicy.DEFAULT_DISCONNECT_MESSAGE
                : miniMessage;
        String json = GSON.serialize(MM.deserialize(safe));
        byte[] jsonBytes = json.getBytes(StandardCharsets.UTF_8);
        ByteBuf buf = Unpooled.buffer(6 + jsonBytes.length);
        writeVarInt(buf, 0x00); // ClientboundLoginDisconnectPacket ID
        writeVarInt(buf, jsonBytes.length);
        buf.writeBytes(jsonBytes);
        return buf;
    }

    private static Integer peekLeadingVarInt(ByteBuf source) {
        ByteBuf dup = source.duplicate();
        try {
            return readVarInt(dup);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static String readLoginDisconnectText(ByteBuf source) {
        ByteBuf dup = source.duplicate();
        try {
            int packetId = readVarInt(dup);
            if (packetId != 0x00) {
                return null;
            }
            return readVarString(dup, 262144);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static void removeGuardQuietly(ChannelHandlerContext ctx, io.netty.channel.ChannelHandler handler) {
        try {
            if (ctx.pipeline().context(handler) != null) {
                ctx.pipeline().remove(handler);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void removeHandlerByNameQuietly(ChannelHandlerContext ctx, String name) {
        try {
            if (ctx.pipeline().get(name) != null) {
                ctx.pipeline().remove(name);
            }
        } catch (Throwable ignored) {
        }
    }

    private record HandshakeInfo(int nextState, String serverAddress) {}

    private static HandshakeInfo peekHandshake(ByteBuf source) {
        ByteBuf buf = source.duplicate();
        try {
            int packetId = readVarInt(buf);
            if (packetId != 0) {
                return null;
            }
            readVarInt(buf); // protocolVersion
            String serverAddress = readVarString(buf, 32767);
            if (buf.readableBytes() < 2) {
                return null;
            }
            buf.readUnsignedShort(); // port
            int nextState = readVarInt(buf);
            return new HandshakeInfo(nextState, serverAddress);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static int readVarInt(ByteBuf buf) {
        int numRead = 0;
        int result = 0;
        byte read;
        do {
            if (!buf.isReadable()) {
                throw new IllegalStateException("Truncated VarInt");
            }
            read = buf.readByte();
            int value = (read & 0b01111111);
            result |= (value << (7 * numRead));
            numRead++;
            if (numRead > 5) {
                throw new IllegalStateException("VarInt too big");
            }
        } while ((read & 0b10000000) != 0);
        return result;
    }

    private static void writeVarInt(ByteBuf buf, int value) {
        int v = value;
        while ((v & ~0x7F) != 0) {
            buf.writeByte((v & 0x7F) | 0x80);
            v >>>= 7;
        }
        buf.writeByte(v);
    }

    private static String readVarString(ByteBuf buf, int maxLen) {
        int len = readVarInt(buf);
        if (len < 0 || len > maxLen || buf.readableBytes() < len) {
            throw new IllegalStateException("Invalid string length: " + len);
        }
        byte[] bytes = new byte[len];
        buf.readBytes(bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    @SuppressWarnings("unchecked")
    private List<ChannelFuture> resolveServerChannels() {
        try {
            Method getServer = Bukkit.getServer().getClass().getMethod("getServer");
            Object mcServer = getServer.invoke(Bukkit.getServer());
            if (mcServer == null) {
                return null;
            }
            Object connListener = findConnectionListener(mcServer);
            if (connListener == null) {
                return null;
            }
            for (Field field : connListener.getClass().getDeclaredFields()) {
                if (List.class.isAssignableFrom(field.getType())) {
                    field.setAccessible(true);
                    Object val = field.get(connListener);
                    if (val instanceof List<?> list && !list.isEmpty() && list.get(0) instanceof ChannelFuture) {
                        return (List<ChannelFuture>) list;
                    }
                }
            }
        } catch (Throwable t) {
            plugin.debug("ProxyGuard", "Netty channel hook fallback to Paper events: " + t.getMessage());
        }
        return null;
    }

    private static Object findConnectionListener(Object mcServer) {
        try {
            Method getConnection = mcServer.getClass().getMethod("getConnection");
            return getConnection.invoke(mcServer);
        } catch (NoSuchMethodException ignored) {
        } catch (Throwable ignored) {
            return null;
        }
        Class<?> cls = mcServer.getClass();
        while (cls != null) {
            for (Field f : cls.getDeclaredFields()) {
                String name = f.getType().getSimpleName();
                if ("ServerConnectionListener".equals(name) || "ServerConnection".equals(name)) {
                    try {
                        f.setAccessible(true);
                        return f.get(mcServer);
                    } catch (Throwable ignored) {
                    }
                }
            }
            cls = cls.getSuperclass();
        }
        return null;
    }

    private void logBlocked(String rawIp, String label, String detail) {
        ProxyGuardPolicy current = this.policy;
        if (current != null && !current.shouldLog(label)) {
            return;
        }
        String key = rawIp != null ? rawIp : "unknown";
        long now = System.currentTimeMillis();
        if (lastBlockedLogAt.size() > 2000) {
            lastBlockedLogAt.entrySet().removeIf(e -> (now - e.getValue()) > LOG_RATE_LIMIT_MS * 3);
        }
        Long prev = lastBlockedLogAt.get(key);
        if (prev == null || (now - prev) >= LOG_RATE_LIMIT_MS) {
            lastBlockedLogAt.put(key, now);
            plugin.getLogger().warning("[ProxyGuard] " + detail + " from " + key + " (" + label + ")");
        }
        if (plugin.getActivityLogService() != null) {
            plugin.getActivityLogService().log(
                    ActivityEventType.PROXY_GUARD_BLOCK,
                    null,
                    label != null ? label : "DIRECT",
                    null,
                    null,
                    key,
                    detail
            );
        }
    }

    private static String extractIp(SocketAddress addr) {
        if (addr instanceof InetSocketAddress inet && inet.getAddress() != null) {
            return inet.getAddress().getHostAddress();
        }
        return addr != null ? addr.toString() : null;
    }
}
