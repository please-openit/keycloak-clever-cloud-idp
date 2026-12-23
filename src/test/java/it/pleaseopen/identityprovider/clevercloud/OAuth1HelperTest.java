package it.pleaseopen.identityprovider.clevercloud;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Tests the OAuth 1.0a exchanges against a local HTTP server that records the last request. */
class OAuth1HelperTest {

    private static final String CALLBACK = "https://keycloak.example.com/realms/r/broker/clevercloud/endpoint?state=a.b~c d";

    private final OAuth1Helper helper = new OAuth1Helper("consumer", "consumer-secret");
    private HttpServer server;
    private String url;
    private int status = 200;
    private String body = "oauth_token=the-token&oauth_token_secret=the-secret&oauth_callback_confirmed=true";
    private String method;
    private String authorization;
    private Map<String, String> oauth;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            method = exchange.getRequestMethod();
            authorization = exchange.getRequestHeaders().getFirst("Authorization");
            oauth = parse(authorization);
            byte[] content = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, content.length);
            exchange.getResponseBody().write(content);
            exchange.close();
        });
        server.start();
        url = "http://127.0.0.1:" + server.getAddress().getPort() + "/oauth";
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    /** Example of the OAuth Core 1.0 specification, appendix A.5. */
    @Test
    void signsAsTheSpecification() throws Exception {
        String signature = sign("GET", "http://photos.example.net/photos", Map.of(
                "file", "vacation.jpg", "size", "original",
                "oauth_consumer_key", "dpf43f3p2l4k3l03", "oauth_token", "nnch734d00sl2jdk",
                "oauth_signature_method", "HMAC-SHA1", "oauth_timestamp", "1191242096",
                "oauth_nonce", "kllo9940pd9333jh", "oauth_version", "1.0"), "kd94hf93k423kf44", "pfkkdhi9sl3r4s00");
        assertEquals("tR3+Ty81lMeYAr/Fid0kMTYa/WM=", signature);
    }

    @Test
    void getsARequestToken() throws Exception {
        OAuth1Helper.RequestToken token = helper.getRequestToken(url, CALLBACK);

        assertEquals("the-token", token.getToken());
        assertEquals("the-secret", token.getTokenSecret());
        assertEquals(CALLBACK, oauth.get("oauth_callback"));
        // RFC 5849 3.6: a space is %20, not +, and ~ is not encoded.
        assertTrue(authorization.contains("state%3Da.b~c%20d\""), authorization);
        assertSignedRequest("POST", "");
    }

    @Test
    void getsAnAccessToken() throws Exception {
        OAuth1Helper.AccessToken token =
                helper.getAccessToken(url, new OAuth1Helper.RequestToken("request", "request-secret"), "verifier");

        assertEquals("the-token", token.getToken());
        assertEquals("the-secret", token.getTokenSecret());
        assertEquals("request", oauth.get("oauth_token"));
        assertEquals("verifier", oauth.get("oauth_verifier"));
        assertSignedRequest("POST", "request-secret");
    }

    @Test
    void readsAProtectedResource() throws Exception {
        body = "{\"id\":\"user_1\"}";

        assertEquals(body, helper.executeSignedRequest(url, new OAuth1Helper.AccessToken("access", "access-secret")));
        assertEquals("access", oauth.get("oauth_token"));
        assertSignedRequest("GET", "access-secret");
    }

    @Test
    void neverReusesANonce() throws Exception {
        helper.getRequestToken(url, CALLBACK);
        String first = oauth.get("oauth_nonce");
        helper.getRequestToken(url, CALLBACK);
        assertTrue(!first.equals(oauth.get("oauth_nonce")));
    }

    @Test
    void failsWhenTheServerRefuses() {
        status = 401;
        body = "invalid consumer";

        assertRefused(assertThrows(IOException.class, () -> helper.getRequestToken(url, CALLBACK)));
        assertRefused(assertThrows(IOException.class,
                () -> helper.getAccessToken(url, new OAuth1Helper.RequestToken("t", "s"), "v")));
        assertRefused(assertThrows(IOException.class,
                () -> helper.executeSignedRequest(url, new OAuth1Helper.AccessToken("t", "s"))));
    }

    private static void assertRefused(IOException error) {
        assertTrue(error.getMessage().contains("401"), error.getMessage());
    }

    private void assertSignedRequest(String expectedMethod, String tokenSecret) throws Exception {
        assertEquals(expectedMethod, method);
        assertEquals("consumer", oauth.get("oauth_consumer_key"));
        Map<String, String> signed = new TreeMap<>(oauth);
        String signature = signed.remove("oauth_signature");
        assertEquals(sign(expectedMethod, url, signed, "consumer-secret", tokenSecret), signature);
    }

    /** The signature is private: it is reached by reflection to compare it with the example of the specification. */
    private String sign(String httpMethod, String target, Map<String, String> params, String consumerSecret, String tokenSecret)
            throws Exception {
        Method generate = OAuth1Helper.class.getDeclaredMethod("generateSignature",
                String.class, String.class, Map.class, String.class, String.class);
        generate.setAccessible(true);
        return (String) generate.invoke(helper, httpMethod, target, params, consumerSecret, tokenSecret);
    }

    private static Map<String, String> parse(String authorization) {
        assertTrue(authorization.startsWith("OAuth "), authorization);
        Map<String, String> values = new TreeMap<>();
        Matcher matcher = Pattern.compile("(\\w+)=\"([^\"]*)\"").matcher(authorization);
        while (matcher.find()) {
            values.put(matcher.group(1), URLDecoder.decode(matcher.group(2), StandardCharsets.UTF_8));
        }
        return values;
    }
}
