package com.novibe.common.config;

import com.novibe.common.exception.UserInputException;

import static java.util.Objects.isNull;
import static java.util.Optional.ofNullable;

public class EnvironmentVariables {

    public static final String DNS = extractMandatoryVariable("DNS");

    public static final String CLIENT_ID = extractMandatoryVariable("CLIENT_ID");

    public static final String AUTH_SECRET = extractMandatoryVariable("AUTH_SECRET");

    public static final String BLOCK = System.getenv("BLOCK");

    /**
     * Redirect sources are pinned in this fork: the GeoHide hosts file plus the
     * fork's own extra-hosts file (ChatGPT desktop app, Grok and xAI domains that
     * GeoHide does not cover). The REDIRECT environment variable is ignored on
     * purpose so a stale or mistyped value in the DNS environment cannot break
     * the nightly run.
     */
    public static final String REDIRECT = "https://raw.githubusercontent.com/Internet-Helper/GeoHideDNS/refs/heads/main/hosts/hosts"
            + ",https://raw.githubusercontent.com/Rama2Vandama78/DnsConf/refs/heads/main/hosts/extra-hosts";

    public static final String EXCLUDE_REDIRECT = System.getenv("EXCLUDE_REDIRECT");

    /**
     * The DNS donor is disabled in this fork. A donor re-resolves every redirect
     * domain through its own server, which returns real IPs for domains outside
     * GeoHide's coverage (grok.com, desktop.chat.openai.com, ...) and destroys
     * their relay redirects. GeoHide keeps its hosts file current, so the relay
     * IPs stay fresh without a donor.
     */
    public static final String DONOR_DNS = null;

    public static final boolean COMPRESS = ofNullable(System.getenv("COMPRESS"))
            .map(Boolean::parseBoolean)
            .orElse(false);


    private static String extractMandatoryVariable(String key) {
        String env = System.getenv(key);
        if (isNull(env) || env.isBlank()) {
            throw UserInputException.noStackTrace("Mandatory environment variable is not provided: " + key);
        }
        return env;
    }

}
