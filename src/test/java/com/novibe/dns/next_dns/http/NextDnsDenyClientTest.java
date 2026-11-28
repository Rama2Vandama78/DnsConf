package com.novibe.dns.next_dns.http;

import com.google.gson.Gson;
import com.novibe.common.base_structures.DnsProfile;
import com.novibe.dns.next_dns.http.dto.response.deny.DenyDto;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class NextDnsDenyClientTest {

    @Mock
    private HttpClient httpClient;

    @Spy
    private Gson jsonMapper = new Gson();

    @Spy
    private DnsProfile dnsProfile = DnsProfile.builder().clientId("profile").authSecret("api-key").build();

    @Spy
    @InjectMocks
    private NextDnsDenyClient nextDnsDenyClient;

    @Test
    void followsCursorUntilItIsNull() throws IOException, InterruptedException {
        doAnswer(invocation -> {
            HttpRequest request = invocation.getArgument(0);
            String uri = request.uri().toString();
            if (uri.contains("cursor=page-2")) {
                return response(200, """
                        {"data":[{"id":"second.com","active":true}],
                         "meta":{"pagination":{"cursor":null}}}
                        """);
            }
            return response(200, """
                    {"data":[{"id":"first.com","active":true}],
                     "meta":{"pagination":{"cursor":"page-2"}}}
                    """);
        }).when(httpClient).send(any(), any());

        List<DenyDto> denylist = nextDnsDenyClient.fetchDenylist();

        assertEquals(List.of("first.com", "second.com"), denylist.stream().map(DenyDto::id).toList());
        verify(httpClient, times(2)).send(any(), any());
    }

    private HttpResponse<String> response(int statusCode, String body) {
        HttpResponse<String> response = mock();
        lenient().when(response.statusCode()).thenReturn(statusCode);
        lenient().when(response.body()).thenReturn(body);
        lenient().when(response.request())
                .thenReturn(HttpRequest.newBuilder(URI.create("https://api.nextdns.test/denylist")).build());
        return response;
    }
}
