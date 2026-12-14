package net.mappleproject.mappleauth.bungee;

import net.mappleproject.mappleauth.util.SensitiveCommandLogFilter;

import java.text.MessageFormat;
import java.util.logging.Filter;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * JUL log filter for BungeeCord/Waterfall that suppresses password-bearing auth commands
 * when proxy command logging is enabled.
 */
public final class BungeeSensitiveCommandFilter implements Filter {

    private final Filter previousFilter;
    private volatile boolean active = true;

    private BungeeSensitiveCommandFilter(Filter previousFilter) {
        this.previousFilter = previousFilter;
    }

    public static BungeeSensitiveCommandFilter install(Logger proxyLogger) {
        if (proxyLogger == null) {
            return null;
        }
        Filter prev = proxyLogger.getFilter();
        BungeeSensitiveCommandFilter filter = new BungeeSensitiveCommandFilter(prev);
        proxyLogger.setFilter(filter);
        return filter;
    }

    public void uninstall(Logger proxyLogger) {
        this.active = false;
        if (proxyLogger != null && proxyLogger.getFilter() == this) {
            proxyLogger.setFilter(previousFilter);
        }
    }

    @Override
    public boolean isLoggable(LogRecord record) {
        if (active && record != null && record.getMessage() != null) {
            String msg = record.getMessage();
            Object[] params = record.getParameters();
            if (params != null && params.length > 0) {
                try {
                    msg = MessageFormat.format(msg, params);
                } catch (IllegalArgumentException ignored) {
                }
            }
            if (SensitiveCommandLogFilter.shouldSuppressLogMessage(msg)) {
                return false;
            }
        }
        return previousFilter == null || previousFilter.isLoggable(record);
    }
}
