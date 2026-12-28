package com.shell.launcher;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Thread-safe per-IP authentication failure tracker with temporary lockout.
 */
public final class AuthThrottle {

    public static final int DEFAULT_MAX_FAILURES = 5;
    public static final Duration DEFAULT_WINDOW = Duration.ofMinutes(10);
    public static final Duration DEFAULT_LOCKOUT = Duration.ofMinutes(15);

    private static final int CLEANUP_THRESHOLD = 10_000;
    private static final Logger audit = LoggerFactory.getLogger("com.shell.launcher.audit");

    private final int maxFailures;
    private final long windowMillis;
    private final long lockoutMillis;
    private final LongSupplier clockMillis;
    private final ConcurrentHashMap<String, State> states = new ConcurrentHashMap<>();

    public AuthThrottle(int maxFailures, Duration window, Duration lockout) {
        this(maxFailures, window, lockout, System::currentTimeMillis);
    }

    public AuthThrottle(int maxFailures, Duration window, Duration lockout, LongSupplier clockMillis) {
        this.maxFailures = maxFailures;
        this.windowMillis = Math.max(0L, window != null ? window.toMillis() : 0L);
        this.lockoutMillis = Math.max(0L, lockout != null ? lockout.toMillis() : 0L);
        this.clockMillis = clockMillis;
    }

    public boolean isBlocked(String ip) {
        if (maxFailures <= 0 || lockoutMillis <= 0 || ip == null) {
            return false;
        }
        State state = states.get(ip);
        if (state == null) {
            return false;
        }
        long now = clockMillis.getAsLong();
        synchronized (state) {
            if (state.lockedUntil > now) {
                return true;
            }
            if (state.lockedUntil > 0 && state.lockedUntil <= now) {
                states.remove(ip, state);
            }
            return false;
        }
    }

    public void recordFailure(String ip) {
        if (maxFailures <= 0 || lockoutMillis <= 0 || ip == null) {
            return;
        }
        long now = clockMillis.getAsLong();
        if (states.size() > CLEANUP_THRESHOLD) {
            cleanupExpired(now);
        }

        State state = states.computeIfAbsent(ip, ignored -> new State());
        boolean newlyLocked = false;
        synchronized (state) {
            if (state.lockedUntil > now) {
                return;
            }
            if (state.firstFailureAt == 0 || (now - state.firstFailureAt) > windowMillis) {
                state.failures = 0;
                state.firstFailureAt = now;
                state.lockedUntil = 0;
            }
            state.failures++;
            if (state.failures >= maxFailures) {
                state.lockedUntil = now + lockoutMillis;
                newlyLocked = true;
            }
        }

        if (newlyLocked) {
            long minutes = Math.max(1L, Math.round(lockoutMillis / 60_000.0));
            audit.warn("auth.lockout ip={} minutes={}", ip, minutes);
        }
    }

    public void recordSuccess(String ip) {
        if (ip != null) {
            states.remove(ip);
        }
    }

    private void cleanupExpired(long now) {
        states.entrySet().removeIf(entry -> {
            State state = entry.getValue();
            synchronized (state) {
                boolean lockoutExpired = state.lockedUntil > 0 && state.lockedUntil <= now;
                boolean windowExpired = state.lockedUntil == 0
                        && state.firstFailureAt > 0
                        && (now - state.firstFailureAt) > windowMillis;
                return lockoutExpired || windowExpired;
            }
        });
    }

    private static final class State {
        int failures;
        long firstFailureAt;
        long lockedUntil;
    }
}
