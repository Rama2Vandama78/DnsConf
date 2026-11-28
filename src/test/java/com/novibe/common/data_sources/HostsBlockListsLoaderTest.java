package com.novibe.common.data_sources;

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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class HostsBlockListsLoaderTest {

    private static final String HOSTS_URL = "https://hosts.test/hosts";

    @Mock
    private HttpClient httpClient;

    @Spy
    @InjectMocks
    private HostsBlockListsLoader loader;

    @Test
    void ignoresLinesWithBlockIpButNoDomain() throws IOException, InterruptedException {
        doReturn(response(200, """
                0.0.0.0
                127.0.0.1
                ::1
                0.0.0.0 example.com
                0.0.0.0 localhost
                """)).when(httpClient).send(any(), any());

        List<String> blocks = assertDoesNotThrow(() -> loader.fetchWebsites(List.of(HOSTS_URL)));

        assertEquals(List.of("example.com"), blocks);
        verify(httpClient, times(1)).send(any(), any());
    }

    @Test
    void keepsDomainOnlyLinesAndSkipsLocalhost() throws IOException, InterruptedException {
        doReturn(response(200, """
                domain.only
                localhost
                127.0.0.1 ip6-localhost
                127.0.0.1 blocked.example
                """)).when(httpClient).send(any(), any());

        List<String> blocks = loader.fetchWebsites(List.of(HOSTS_URL));

        assertEquals(List.of("domain.only", "blocked.example"), blocks);
    }

    private HttpResponse<String> response(int statusCode, String body) {
        HttpResponse<String> response = mock();
        lenient().when(response.statusCode()).thenReturn(statusCode);
        lenient().when(response.body()).thenReturn(body);
        lenient().when(response.request())
                .thenReturn(HttpRequest.newBuilder(URI.create(HOSTS_URL)).build());
        return response;
    }
}
