package com.novibe.common.data_sources;

import com.novibe.common.base_structures.HostsLine;
import org.springframework.stereotype.Service;

import java.util.function.Predicate;

import static java.util.Objects.nonNull;

@Service
public class HostsBlockListsLoader extends ListLoader<String> {

    private static final String[] BLOCK_IPS = {"0.0.0.0", "127.0.0.1", "::1"};
    private static final String[] LOCALHOST_NAME = {"localhost", "ip6-localhost"};

    @Override
    protected String listType() {
        return "Block";
    }

    /**
     * A hosts line may contain an IP without a domain (for example a bare {@code 0.0.0.0});
     * such a line has nothing to block and must not reach the API clients.
     */
    @Override
    protected Predicate<HostsLine> filterRelatedLines() {
        return line -> nonNull(line.domain())
                && !isLocalhost(line.domain())
                && (line.hasDomainOnly() || isBlockIp(line.ip()));
    }

    @Override
    protected String toObject(HostsLine line) {
        return line.domain();
    }

    static boolean isBlockIp(String ip) {
        for (String blockIp : BLOCK_IPS) {
            if (blockIp.equals(ip)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isLocalhost(String domain) {
        for (String localhost : LOCALHOST_NAME) {
            if (localhost.equals(domain))
                return true;
        }
        return false;
    }

}
