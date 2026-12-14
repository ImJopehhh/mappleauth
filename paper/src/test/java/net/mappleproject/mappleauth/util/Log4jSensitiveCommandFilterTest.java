package net.mappleproject.mappleauth.util;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.core.Filter;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.impl.Log4jLogEvent;
import org.apache.logging.log4j.message.SimpleMessage;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class Log4jSensitiveCommandFilterTest {

    @Test
    void deniesSensitiveCommandLogEventsAndPassesNormalOnes() {
        Log4jSensitiveCommandFilter filter = new Log4jSensitiveCommandFilter();

        LogEvent sensitiveEvent = Log4jLogEvent.newBuilder()
                .setLevel(Level.INFO)
                .setMessage(new SimpleMessage("MYVICE issued server command: /l arjuna123"))
                .build();
        assertEquals(Filter.Result.DENY, filter.filter(sensitiveEvent));

        assertEquals(Filter.Result.DENY,
                filter.filter(null, Level.INFO, null, "{} issued server command: {}", "MYVICE", "/register pass1 pass1"));

        LogEvent normalEvent = Log4jLogEvent.newBuilder()
                .setLevel(Level.INFO)
                .setMessage(new SimpleMessage("MYVICE issued server command: /gamemode creative"))
                .build();
        assertEquals(Filter.Result.NEUTRAL, filter.filter(normalEvent));

        filter.deactivate();
        assertEquals(Filter.Result.NEUTRAL, filter.filter(sensitiveEvent));
    }
}
