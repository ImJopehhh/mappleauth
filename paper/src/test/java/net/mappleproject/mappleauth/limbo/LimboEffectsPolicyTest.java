package net.mappleproject.mappleauth.limbo;

import org.bukkit.potion.PotionEffect;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class LimboEffectsPolicyTest {

    @Test
    void detectsOnlyInfiniteLimboBlindnessAndSlownessEffects() {
        assertTrue(AuthLimboManager.isStaleLimboEffect("blindness", PotionEffect.INFINITE_DURATION));
        assertTrue(AuthLimboManager.isStaleLimboEffect("slowness", PotionEffect.INFINITE_DURATION));
        assertTrue(AuthLimboManager.isStaleLimboEffect("minecraft:blindness", PotionEffect.INFINITE_DURATION));
        assertTrue(AuthLimboManager.isStaleLimboEffect("minecraft:slowness", PotionEffect.INFINITE_DURATION));

        assertFalse(AuthLimboManager.isStaleLimboEffect("blindness", 200));
        assertFalse(AuthLimboManager.isStaleLimboEffect("slowness", 600));
        assertFalse(AuthLimboManager.isStaleLimboEffect("night_vision", PotionEffect.INFINITE_DURATION));
        assertFalse(AuthLimboManager.isStaleLimboEffect((String) null, PotionEffect.INFINITE_DURATION));
        assertFalse(AuthLimboManager.isStaleLimboEffect(null));
    }
}
