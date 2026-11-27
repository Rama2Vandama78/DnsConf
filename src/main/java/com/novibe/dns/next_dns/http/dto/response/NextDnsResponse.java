package com.novibe.dns.next_dns.http.dto.response;

import lombok.Getter;
import lombok.Setter;

import java.util.List;

import static java.util.Objects.isNull;


@Setter
@Getter
public class NextDnsResponse<T> {

    private T data;
    private List<NextDnsApiError> errors;
    private Meta meta;

    public record NextDnsApiError(String code) {
    }

    /**
     * NextDNS paginates list endpoints with an opaque cursor. The cursor is {@code null} on the last page.
     */
    public record Meta(Pagination pagination) {
    }

    public record Pagination(String cursor) {
    }

    public String nextCursor() {
        if (isNull(meta) || isNull(meta.pagination())) {
            return null;
        }
        return meta.pagination().cursor();
    }
}
