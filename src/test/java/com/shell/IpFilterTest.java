package com.shell;

import com.shell.launcher.IpFilter;
import junit.framework.TestCase;

import java.net.InetAddress;
import java.util.List;

public class IpFilterTest extends TestCase {

    public void testIpv4CidrAndSingleIp() throws Exception {
        IpFilter cidr = IpFilter.parse(List.of("10.0.0.0/8"));
        assertFalse(cidr.allowsAll());
        assertTrue(cidr.isAllowed(InetAddress.getByName("10.1.2.3")));
        assertFalse(cidr.isAllowed(InetAddress.getByName("11.0.0.1")));

        IpFilter single = IpFilter.parse(List.of("192.168.1.5"));
        assertTrue(single.isAllowed(InetAddress.getByName("192.168.1.5")));
        assertFalse(single.isAllowed(InetAddress.getByName("192.168.1.6")));
    }

    public void testIpv6AndIpv4Mapped() throws Exception {
        IpFilter ipv6 = IpFilter.parse(List.of("::1"));
        assertTrue(ipv6.isAllowed(InetAddress.getByName("::1")));
        assertFalse(ipv6.isAllowed(InetAddress.getByName("::2")));

        IpFilter ipv4Cidr = IpFilter.parse(List.of("10.0.0.0/8"));
        byte[] mapped = new byte[]{
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xff, (byte) 0xff,
                10, 0, 0, 1
        };
        assertTrue(ipv4Cidr.isAllowed(InetAddress.getByAddress(mapped)));
    }

    public void testEmptyAllowsAll() throws Exception {
        IpFilter empty = IpFilter.parse(List.of());
        assertTrue(empty.allowsAll());
        assertTrue(empty.isAllowed(InetAddress.getByName("203.0.113.1")));

        IpFilter nullList = IpFilter.parse(null);
        assertTrue(nullList.allowsAll());
    }

    public void testInvalidSpecsThrow() {
        try {
            IpFilter.parse(List.of("abc"));
            fail("Expected IllegalArgumentException for 'abc'");
        } catch (IllegalArgumentException expected) {
            // expected
        }

        try {
            IpFilter.parse(List.of("10.0.0.0/33"));
            fail("Expected IllegalArgumentException for '10.0.0.0/33'");
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }
}
