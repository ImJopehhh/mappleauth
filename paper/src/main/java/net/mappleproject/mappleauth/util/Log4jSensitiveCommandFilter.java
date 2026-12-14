package net.mappleproject.mappleauth.util;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.Logger;
import org.apache.logging.log4j.core.filter.AbstractFilter;
import org.apache.logging.log4j.message.Message;
import org.apache.logging.log4j.message.ParameterizedMessage;

/**
 * Log4j2 root filter for Paper/Purpur/Folia that prevents password-bearing auth commands
 * (e.g. {@code MYVICE issued server command: /l arjuna123}) from reaching console or log files.
 */
public final class Log4jSensitiveCommandFilter extends AbstractFilter {

    private volatile boolean active = true;

    public static Log4jSensitiveCommandFilter install() {
        try {
            org.apache.logging.log4j.Logger root = LogManager.getRootLogger();
            if (root instanceof Logger coreRoot) {
                Log4jSensitiveCommandFilter filter = new Log4jSensitiveCommandFilter();
                coreRoot.addFilter(filter);
                return filter;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    public void deactivate() {
        this.active = false;
    }

    private Result evaluate(String formattedMessage) {
        if (!active) {
            return Result.NEUTRAL;
        }
        return SensitiveCommandLogFilter.shouldSuppressLogMessage(formattedMessage)
                ? Result.DENY
                : Result.NEUTRAL;
    }

    @Override
    public Result filter(LogEvent event) {
        if (event == null || event.getMessage() == null) {
            return Result.NEUTRAL;
        }
        return evaluate(event.getMessage().getFormattedMessage());
    }

    @Override
    public Result filter(Logger logger, Level level, Marker marker, Message msg, Throwable t) {
        return msg != null ? evaluate(msg.getFormattedMessage()) : Result.NEUTRAL;
    }

    @Override
    public Result filter(Logger logger, Level level, Marker marker, Object msg, Throwable t) {
        return msg != null ? evaluate(String.valueOf(msg)) : Result.NEUTRAL;
    }

    @Override
    public Result filter(Logger logger, Level level, Marker marker, String msg, Object... params) {
        if (msg == null) {
            return Result.NEUTRAL;
        }
        return evaluate(params != null && params.length > 0 ? ParameterizedMessage.format(msg, params) : msg);
    }

    @Override
    public Result filter(Logger logger, Level level, Marker marker, String msg, Object p0) {
        return msg != null ? evaluate(ParameterizedMessage.format(msg, new Object[]{p0})) : Result.NEUTRAL;
    }

    @Override
    public Result filter(Logger logger, Level level, Marker marker, String msg, Object p0, Object p1) {
        return msg != null ? evaluate(ParameterizedMessage.format(msg, new Object[]{p0, p1})) : Result.NEUTRAL;
    }
}
