package net.mappleproject.mappleauth.velocity;

import org.slf4j.Logger;

import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;

/**
 * Bridges {@code java.util.logging.Logger} used by shared services to Velocity's SLF4J logger.
 */
final class VelocityLoggerBridge extends java.util.logging.Logger {

    VelocityLoggerBridge(Logger slf4jLogger) {
        super("MappleAuth", null);
        setUseParentHandlers(false);
        setLevel(Level.ALL);
        addHandler(new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (record == null || record.getMessage() == null) {
                    return;
                }
                String msg = record.getMessage();
                Throwable thrown = record.getThrown();
                Level level = record.getLevel();
                if (level.intValue() >= Level.SEVERE.intValue()) {
                    if (thrown != null) {
                        slf4jLogger.error(msg, thrown);
                    } else {
                        slf4jLogger.error(msg);
                    }
                } else if (level.intValue() >= Level.WARNING.intValue()) {
                    if (thrown != null) {
                        slf4jLogger.warn(msg, thrown);
                    } else {
                        slf4jLogger.warn(msg);
                    }
                } else {
                    if (thrown != null) {
                        slf4jLogger.info(msg, thrown);
                    } else {
                        slf4jLogger.info(msg);
                    }
                }
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        });
    }
}
