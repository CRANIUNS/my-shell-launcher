package com.shell;

import com.shell.launcher.AuthThrottle;
import junit.framework.TestCase;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;

public class AuthThrottleTest extends TestCase {

    public void testLocksOutAndUnlocksAfterDuration() {
        AtomicLong now = new AtomicLong(1_000L);
        AuthThrottle throttle = new AuthThrottle(3, Duration.ofMinutes(10), Duration.ofMinutes(15), now::get);

        throttle.recordFailure("1.2.3.4");
        throttle.recordFailure("1.2.3.4");
        assertFalse(throttle.isBlocked("1.2.3.4"));

        throttle.recordFailure("1.2.3.4");
        assertTrue(throttle.isBlocked("1.2.3.4"));

        now.addAndGet(Duration.ofMinutes(15).toMillis() + 1);
        assertFalse(throttle.isBlocked("1.2.3.4"));
    }

    public void testSuccessResetsFailureCount() {
        AtomicLong now = new AtomicLong(1_000L);
        AuthThrottle throttle = new AuthThrottle(3, Duration.ofMinutes(10), Duration.ofMinutes(15), now::get);

        throttle.recordFailure("1.2.3.4");
        throttle.recordFailure("1.2.3.4");
        throttle.recordSuccess("1.2.3.4");

        throttle.recordFailure("1.2.3.4");
        throttle.recordFailure("1.2.3.4");
        assertFalse(throttle.isBlocked("1.2.3.4"));
    }

    public void testFailuresOutsideWindowDoNotLockOut() {
        AtomicLong now = new AtomicLong(1_000L);
        AuthThrottle throttle = new AuthThrottle(3, Duration.ofMinutes(5), Duration.ofMinutes(15), now::get);

        throttle.recordFailure("1.2.3.4");
        throttle.recordFailure("1.2.3.4");
        now.addAndGet(Duration.ofMinutes(5).toMillis() + 1);
        throttle.recordFailure("1.2.3.4");

        assertFalse(throttle.isBlocked("1.2.3.4"));
    }

    public void testDisabledWhenMaxFailuresIsZero() {
        AtomicLong now = new AtomicLong(1_000L);
        AuthThrottle throttle = new AuthThrottle(0, Duration.ofMinutes(5), Duration.ofMinutes(15), now::get);

        for (int i = 0; i < 10; i++) {
            throttle.recordFailure("1.2.3.4");
        }
        assertFalse(throttle.isBlocked("1.2.3.4"));
    }
}
