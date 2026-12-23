package it.pleaseopen.identityprovider.clevercloud;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.List;
import java.util.ServiceLoader;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.OAuth2Constants;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.IdentityProviderFactory;
import org.keycloak.broker.provider.UserAuthenticationIdentityProvider;
import org.keycloak.broker.provider.util.IdentityBrokerState;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.ClientModel;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.representations.AccessTokenResponse;
import org.keycloak.services.managers.ClientSessionCode;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;

class CleverCloudIdentityProviderTest {

    private static final String STORED_TOKEN = "{\"oauth_token\":\"access\",\"oauth_token_secret\":\"access-secret\",\"user_id\":\"user_1\"}";

    private final KeycloakSession session = mock(KeycloakSession.class, RETURNS_DEEP_STUBS);
    private final CleverCloudIdentityProviderFactory factory = new CleverCloudIdentityProviderFactory();
    private final IdentityProviderModel model = new IdentityProviderModel();
    private CleverCloudIdentityProvider provider;

    @BeforeEach
    void setUp() {
        model.setAlias("clevercloud");
        model.setEnabled(true);
        model.setStoreToken(false);
        model.getConfig().put("clientId", "consumer");
        model.getConfig().put("clientSecret", "consumer-secret");
        provider = factory.create(session, model);
    }

    @Test
    void mapsTheProfileOfTheUser() throws Exception {
        BrokeredIdentityContext identity = login("""
                {"id": "user_1", "email": "ada@example.com", "name": "Ada Lovelace", "admin": false, "preferredMFA": "TOTP"}""");

        assertEquals("user_1", identity.getId());
        assertEquals("ada@example.com", identity.getEmail());
        assertEquals("ada@example.com", identity.getUsername());
        assertEquals("Ada", identity.getFirstName());
        assertEquals("Lovelace", identity.getLastName());
        assertEquals("user_1", identity.getUserAttribute("clevercloud.userId"));
        assertEquals("false", identity.getUserAttribute("clevercloud.admin"));
        assertEquals("TOTP", identity.getUserAttribute("clevercloud.preferredMFA"));
        assertEquals(provider, identity.getIdp());
    }

    @Test
    void acceptsAProfileWithoutOptionalFields() throws Exception {
        BrokeredIdentityContext identity = login("""
                {"id": "user_1", "email": "ada@example.com"}""");

        assertEquals("ada@example.com", identity.getUsername());
        assertNull(identity.getFirstName());
        assertNull(identity.getLastName());
        assertNull(identity.getUserAttribute("clevercloud.admin"));
    }

    @Test
    void storesTheTokenOnlyWhenConfigured() throws Exception {
        String profile = "{\"id\": \"user_1\", \"email\": \"ada@example.com\"}";

        BrokeredIdentityContext identity = login(profile);
        assertNull(identity.getToken());
        assertEquals(STORED_TOKEN, identity.getContextData().get(UserAuthenticationIdentityProvider.FEDERATED_ACCESS_TOKEN));

        provider.getConfig().setStoreToken(true);
        assertEquals(STORED_TOKEN, login(profile).getToken());
    }

    @Test
    void keepsTheTokenInTheUserSession() {
        BrokeredIdentityContext identity = new BrokeredIdentityContext("user_1", provider.getConfig());
        identity.getContextData().put(UserAuthenticationIdentityProvider.FEDERATED_ACCESS_TOKEN, STORED_TOKEN);
        AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);

        provider.authenticationFinished(authSession, identity);

        verify(authSession).setUserSessionNote(UserAuthenticationIdentityProvider.FEDERATED_ACCESS_TOKEN, STORED_TOKEN);
    }

    @Test
    void exchangesTheTokenOfTheSession() {
        try (Response response = exchange("clever-cloud")) {
            assertEquals(200, response.getStatus());
            AccessTokenResponse token = (AccessTokenResponse) response.getEntity();
            assertEquals(STORED_TOKEN, token.getToken());
            assertEquals("clever-cloud", token.getOtherClaims().get(OAuth2Constants.ISSUED_TOKEN_TYPE));
        }
    }

    @Test
    void exchangesTheStoredToken() {
        provider.getConfig().setStoreToken(true);
        when(session.users().getFederatedIdentity(any(), any(), eq("clevercloud")))
                .thenReturn(new FederatedIdentityModel("clevercloud", "user_1", "ada@example.com", STORED_TOKEN));

        try (Response response = exchange("clever-cloud")) {
            assertEquals(200, response.getStatus());
            assertEquals(STORED_TOKEN, ((AccessTokenResponse) response.getEntity()).getToken());
        }
    }

    /** Case of a user who has not logged in since "Store tokens" was enabled. */
    @Test
    void refusesToExchangeATokenThatIsNotStored() {
        provider.getConfig().setStoreToken(true);
        when(session.users().getFederatedIdentity(any(), any(), eq("clevercloud")))
                .thenReturn(new FederatedIdentityModel("clevercloud", "user_1", "ada@example.com"));

        try (Response response = exchange("clever-cloud")) {
            assertEquals(400, response.getStatus());
        }
    }

    @Test
    void refusesToExchangeAnotherTokenType() {
        try (Response response = exchange("urn:ietf:params:oauth:token-type:jwt")) {
            assertEquals(400, response.getStatus());
        }
    }

    @Test
    void isRegistered() {
        assertEquals("clevercloud", factory.getId());
        assertInstanceOf(CleverCloudIdentityProviderConfig.class, factory.createConfig());
        assertTrue(ServiceLoader.load(IdentityProviderFactory.class).stream()
                .anyMatch(registered -> registered.type().equals(CleverCloudIdentityProviderFactory.class)));
    }

    /**
     * Reflection is used because the compiler does not catch an API change when Maven reuses
     * classes compiled against another Keycloak version.
     */
    @Test
    void implementsEveryAbstractMethod() {
        for (Class<?> type : List.of(CleverCloudIdentityProvider.class, CleverCloudIdentityProviderFactory.class)) {
            for (Method method : type.getMethods()) {
                assertFalse(Modifier.isAbstract(method.getModifiers()), () -> "Not implemented: " + method);
            }
        }
    }

    /** Returns the identity given to Keycloak when Clever Cloud answers with this profile. */
    private BrokeredIdentityContext login(String profile) throws Exception {
        IdentityBrokerState state = mock(IdentityBrokerState.class);
        when(state.getClientId()).thenReturn("app");
        when(state.getTabId()).thenReturn("tab");
        AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);
        UserAuthenticationIdentityProvider.AuthenticationCallback callback =
                mock(UserAuthenticationIdentityProvider.AuthenticationCallback.class);
        EventBuilder event = mock(EventBuilder.class);

        try (MockedStatic<IdentityBrokerState> states = mockStatic(IdentityBrokerState.class);
             MockedStatic<ClientSessionCode> codes = mockStatic(ClientSessionCode.class);
             MockedConstruction<OAuth1Helper> helpers = mockConstruction(OAuth1Helper.class, (helper, context) -> {
                 assertEquals(List.of("consumer", "consumer-secret"), context.arguments());
                 when(helper.getAccessToken(eq(CleverCloudApi.ACCESS_TOKEN_URL), any(), eq("verifier")))
                         .thenReturn(new OAuth1Helper.AccessToken("access", "access-secret"));
                 when(helper.executeSignedRequest(eq(CleverCloudApi.USER_INFO_URL), any())).thenReturn(profile);
             })) {
            states.when(() -> IdentityBrokerState.encoded(any(), any())).thenReturn(state);
            codes.when(() -> ClientSessionCode.getClientSession(any(), any(), any(), any(), any(), any(), any()))
                    .thenReturn(authSession);
            new CleverCloudIdentityProvider.Endpoint(session, callback, event, provider)
                    .authResponse("state", null, "request", "user_1", "verifier");
        }
        ArgumentCaptor<BrokeredIdentityContext> identity = ArgumentCaptor.forClass(BrokeredIdentityContext.class);
        verify(callback).authenticated(identity.capture());
        return identity.getValue();
    }

    /** Exchanges the token of a user who logged in with Clever Cloud. */
    private Response exchange(String requestedType) {
        UserSessionModel userSession = mock(UserSessionModel.class);
        when(userSession.getNote(Details.IDENTITY_PROVIDER)).thenReturn("clevercloud");
        when(userSession.getNote(UserAuthenticationIdentityProvider.FEDERATED_ACCESS_TOKEN)).thenReturn(STORED_TOKEN);
        CleverCloudIdentityProvider exchanger = new CleverCloudIdentityProvider(session, provider.getConfig()) {
            @Override
            protected String getLinkingUrl(UriInfo uriInfo, ClientModel client, UserSessionModel userSession) {
                return "https://keycloak.example.com/link";
            }
        };
        MultivaluedMap<String, String> params = new MultivaluedHashMap<>();
        params.putSingle(OAuth2Constants.REQUESTED_TOKEN_TYPE, requestedType);
        return exchanger.exchangeFromToken(mock(UriInfo.class), mock(EventBuilder.class), mock(ClientModel.class),
                userSession, mock(UserModel.class), params);
    }
}
