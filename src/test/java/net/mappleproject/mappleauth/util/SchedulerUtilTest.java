package net.mappleproject.mappleauth.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SchedulerUtilTest {

    @Test
    void clampTicksEnforcesMinimumOneTickForFoliaSchedulers() {
        assertEquals(1L, SchedulerUtil.clampTicks(-5L));
        assertEquals(1L, SchedulerUtil.clampTicks(0L));
        assertEquals(1L, SchedulerUtil.clampTicks(1L));
        assertEquals(200L, SchedulerUtil.clampTicks(200L));
    }
}
