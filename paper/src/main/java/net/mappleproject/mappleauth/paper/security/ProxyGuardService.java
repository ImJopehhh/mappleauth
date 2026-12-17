package net.mappleproject.mappleauth.paper.security;

import com.destroystokyo.paper.event.server.PaperServerListPingEvent;
import io.netty.buffer.ByteBuf;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.util.ReferenceCountUtil;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.common.security.ProxyGuardPolicy;
import net.mappleproject.mappleauth.common.security.ProxyGuardPolicy.ProxyGuardMode;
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
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Backend network firewall preventing direct connections and unauthorized server list pings
 * before Paper creates player profiles or data files. Works with zero ProtocolLib dependency.
 */
public class ProxyGuardService implements Listener {

    private static final MiniMessage MM = MiniMessage.miniMessage();
    private static final String NETTY_ACCEPTOR_HANDLER = "mappleauth_proxyguard_acceptor";
    private static final String NETTY_HANDSHAKE_HANDLER = "mappleauth_proxyguard_hs";
    private static final long LOG_RATE_LIMIT_MS = 10_000L;

    private final MappleAuth plugin;
    private final boolean bungeeForwardingOnly;
    private volatile ProxyGuardPolicy policy;
    private final Map<String, Long> lastBlockedLogAt = new ConcurrentHashMap<>();
    private volatile boolean registered = false;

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
        boolean protectPing = cfg.getBoolean("proxy.proxy-guard.protect-status-ping", true);
        String msg = cfg.getString("proxy.proxy-guard.disconnect-message", ProxyGuardPolicy.DEFAULT_DISCONNECT_MESSAGE);
        this.policy = new ProxyGuardPolicy(enabled, mode, trusted, protectPing, msg);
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
        attachNettyAcceptorHooks();
    }

    public void shutdown() {
        if (!registered) {
            return;
        }
        registered = false;
        HandlerList.unregisterAll(this);
        detachNettyAcceptorHooks();
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onServerListPing(PaperServerListPingEvent event) {
        ProxyGuardPolicy current = this.policy;
        if (current == null || !current.isEnabled() || !current.isProtectStatusPing()) {
            return;
        }
        InetSocketAddress addr = event.getClient().getAddress();
        String rawIp = (addr != null && addr.getAddress() != null) ? addr.getAddress().getHostAddress() : null;
        if (!current.isTrustedProxy(rawIp)) {
            event.setCancelled(true);
            logBlocked(rawIp, "STATUS_PING", "Blocked unauthorized status ping (" + current.getMode() + ")");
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
        ProxyGuardPolicy current = this.policy;
        if (current == null || !current.isEnabled() || !child.isOpen()) {
            return;
        }
        String remoteIp = extractIp(child.remoteAddress());
        boolean trusted = current.isTrustedProxy(remoteIp);

        if (!trusted && current.getMode() == ProxyGuardMode.DROP) {
            logBlocked(remoteIp, "TCP", "Silently dropped non-proxy connection");
            child.close();
            return;
        }

        if (child.pipeline().get(NETTY_HANDSHAKE_HANDLER) != null) {
            return;
        }

        ChannelInboundHandlerAdapter handshakeGuard = new ChannelInboundHandlerAdapter() {
            @Override
            public void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
                ProxyGuardPolicy active = ProxyGuardService.this.policy;
                if (active != null && active.isEnabled() && msg instanceof ByteBuf buf && buf.isReadable()) {
                    try {
                        HandshakeInfo info = peekHandshake(buf);
                        if (info != null) {
                            if (!trusted && info.nextState == 1 && active.isProtectStatusPing()) {
                                ReferenceCountUtil.release(msg);
                                ctx.close();
                                return;
                            }
                            if ((info.nextState == 2 || info.nextState == 3)
                                    && bungeeForwardingOnly
                                    && !ProxyGuardPolicy.isValidBungeeHandshake(info.serverAddress)) {
                                logBlocked(remoteIp, "HANDSHAKE", "Invalid BungeeCord forwarding handshake (" + active.getMode() + ")");
                                if (active.getMode() == ProxyGuardMode.DROP) {
                                    ReferenceCountUtil.release(msg);
                                    ctx.close();
                                    return;
                                }
                            }
                        }
                    } finally {
                        if (ctx.pipeline().get(NETTY_HANDSHAKE_HANDLER) != null) {
                            ctx.pipeline().remove(this);
                        }
                    }
                }
                super.channelRead(ctx, msg);
            }
        };

        if (child.pipeline().get("splitter") != null) {
            child.pipeline().addAfter("splitter", NETTY_HANDSHAKE_HANDLER, handshakeGuard);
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
