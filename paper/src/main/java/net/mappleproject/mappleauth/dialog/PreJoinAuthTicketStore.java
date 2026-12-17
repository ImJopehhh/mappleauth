package net.mappleproject.mappleauth.dialog;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Short-lived, single-use handoff tickets issued when a Cracked Java client passes
 * Configuration Phase dialog authentication before {@code PlayerJoinEvent} fires.
 */
public class PreJoinAuthTicketStore {

    public static final long DEFAULT_TTL_MILLIS = 30_000L;
    private static final int MAX_ENTRIES = 4096;

    public enum AuthAction {
        REGISTER,
        LOGIN
    }

    private record Ticket(String ip, AuthAction action, long expiresAtMillis) {
    }

    private final long ttlMillis;
    private final LongSupplier clock;
    private final Map<UUID, Ticket> tickets = new ConcurrentHashMap<>();

    public PreJoinAuthTicketStore() {
        this(DEFAULT_TTL_MILLIS, System::currentTimeMillis);
    }

    public PreJoinAuthTicketStore(long ttlMillis, LongSupplier clock) {
        this.ttlMillis = Math.max(1_000L, ttlMillis);
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public void issue(UUID uuid, String ip, AuthAction action) {
        if (uuid == null || action == null) {
            return;
        }
        long now = clock.getAsLong();
        if (tickets.size() >= MAX_ENTRIES) {
            tickets.entrySet().removeIf(e -> now > e.getValue().expiresAtMillis());
        }
        String normalizedIp = ip != null ? ip.trim() : "127.0.0.1";
        tickets.put(uuid, new Ticket(normalizedIp, action, now + ttlMillis));
    }

    public Optional<AuthAction> consume(UUID uuid, String ip) {
        if (uuid == null) {
            return Optional.empty();
        }
        Ticket ticket = tickets.get(uuid);
        if (ticket == null) {
            return Optional.empty();
        }
        long now = clock.getAsLong();
        if (now > ticket.expiresAtMillis()) {
            tickets.remove(uuid, ticket);
            return Optional.empty();
        }
        String normalizedIp = ip != null ? ip.trim() : "127.0.0.1";
        if (!ticket.ip().equals(normalizedIp)) {
            return Optional.empty();
        }
        if (tickets.remove(uuid, ticket)) {
            return Optional.of(ticket.action());
        }
        return Optional.empty();
    }

    public void invalidate(UUID uuid) {
        if (uuid != null) {
            tickets.remove(uuid);
        }
    }
}
