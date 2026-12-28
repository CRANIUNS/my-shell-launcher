package com.shell.launcher;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * IP/CIDR allowlist filter supporting IPv4, IPv6, and IPv4-mapped IPv6 addresses without DNS lookups.
 */
public final class IpFilter {

    private static final Pattern IP_LITERAL = Pattern.compile("^[0-9a-fA-F:.]+$");
    private static final IpFilter ALLOW_ALL = new IpFilter(List.of());

    private final List<NetworkRange> ranges;

    private IpFilter(List<NetworkRange> ranges) {
        this.ranges = List.copyOf(ranges);
    }

    public static IpFilter parse(List<String> specs) {
        if (specs == null || specs.isEmpty()) {
            return ALLOW_ALL;
        }
        List<NetworkRange> parsed = new ArrayList<>();
        for (String raw : specs) {
            if (raw == null) {
                continue;
            }
            String spec = raw.trim();
            if (spec.isEmpty()) {
                continue;
            }
            parsed.add(parseSingle(spec));
        }
        return parsed.isEmpty() ? ALLOW_ALL : new IpFilter(parsed);
    }

    public boolean allowsAll() {
        return ranges.isEmpty();
    }

    public boolean isAllowed(InetAddress address) {
        if (allowsAll()) {
            return true;
        }
        if (address == null) {
            return false;
        }
        byte[] target = normalize(address.getAddress());
        for (NetworkRange range : ranges) {
            if (range.matches(target)) {
                return true;
            }
        }
        return false;
    }

    private static NetworkRange parseSingle(String spec) {
        String ipPart;
        Integer explicitPrefix = null;

        int slash = spec.indexOf('/');
        if (slash >= 0) {
            if (spec.indexOf('/', slash + 1) >= 0) {
                throw new IllegalArgumentException("CIDR inválido: " + spec);
            }
            ipPart = spec.substring(0, slash).trim();
            String prefixStr = spec.substring(slash + 1).trim();
            try {
                explicitPrefix = Integer.parseInt(prefixStr);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Prefixo CIDR inválido em '" + spec + "'", e);
            }
        } else {
            ipPart = spec;
        }

        if (ipPart.isEmpty() || !IP_LITERAL.matcher(ipPart).matches()) {
            throw new IllegalArgumentException("Endereço IP inválido: " + spec);
        }

        InetAddress parsed;
        try {
            parsed = InetAddress.getByName(ipPart);
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("Endereço IP inválido: " + spec, e);
        }

        byte[] rawBytes = parsed.getAddress();
        int maxRawBits = rawBytes.length * 8;
        int rawPrefix = explicitPrefix != null ? explicitPrefix : maxRawBits;
        if (rawPrefix < 0 || rawPrefix > maxRawBits) {
            throw new IllegalArgumentException("Prefixo CIDR fora da faixa em '" + spec + "' (0.." + maxRawBits + ")");
        }

        byte[] normalized = normalize(rawBytes);
        int normalizedPrefix = rawPrefix;
        if (rawBytes.length == 16 && normalized.length == 4) {
            if (rawPrefix < 96) {
                throw new IllegalArgumentException("Prefixo CIDR inválido para IPv4 mapeado em '" + spec + "'");
            }
            normalizedPrefix = rawPrefix - 96;
        }

        return new NetworkRange(normalized, normalizedPrefix);
    }

    private static byte[] normalize(byte[] bytes) {
        if (bytes.length == 16 && isIpv4Mapped(bytes)) {
            return new byte[]{bytes[12], bytes[13], bytes[14], bytes[15]};
        }
        return bytes;
    }

    private static boolean isIpv4Mapped(byte[] bytes) {
        for (int i = 0; i < 10; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return (bytes[10] & 0xFF) == 0xFF && (bytes[11] & 0xFF) == 0xFF;
    }

    private record NetworkRange(byte[] network, int prefixBits) {
        boolean matches(byte[] candidate) {
            if (candidate.length != network.length) {
                return false;
            }
            int fullBytes = prefixBits / 8;
            int remainingBits = prefixBits % 8;

            for (int i = 0; i < fullBytes; i++) {
                if (candidate[i] != network[i]) {
                    return false;
                }
            }
            if (remainingBits > 0) {
                int mask = (0xFF << (8 - remainingBits)) & 0xFF;
                return (candidate[fullBytes] & mask) == (network[fullBytes] & mask);
            }
            return true;
        }
    }
}
