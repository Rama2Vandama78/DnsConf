package com.novibe.dns.next_dns.http.dto.response.deny;

/**
 * A record lets Gson use the canonical constructor instead of mutating final fields,
 * which the JDK is about to forbid.
 */
public record DenyDto(String id, boolean active) {
}
