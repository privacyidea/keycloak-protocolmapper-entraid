/**
 * (c) NetKnights GmbH 2025,  https://netknights.it
 * <p>
 * This code is free software; you can redistribute it and/or
 * modify it under the terms of the GNU AFFERO GENERAL PUBLIC LICENSE
 * as published by the Free Software Foundation; either
 * version 3 of the License, or any later version.
 * This code is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU AFFERO GENERAL PUBLIC LICENSE for more details.
 * <p>
 * You should have received a copy of the GNU Affero General Public
 * License along with this program.  If not, see <http://www.gnu.org/licenses/>.
 * <p>
 * SPDX-FileCopyrightText: 2025 Nils Behlen <nils.behlen@netknights.it>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 */
package org.privacyidea.protocolmapper;

import com.fasterxml.jackson.databind.JsonNode;
import org.jboss.logging.Logger;
import org.keycloak.http.HttpRequest;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.jose.jws.JWSInputException;
import org.keycloak.models.*;
import org.keycloak.protocol.oidc.mappers.*;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.IDToken;
import org.keycloak.util.JsonSerialization;

import java.util.ArrayList;
import java.util.List;

public class EntraIDMapper extends AbstractOIDCProtocolMapper implements OIDCAccessTokenMapper, OIDCIDTokenMapper, UserInfoTokenMapper
{

    private static final Logger logger = Logger.getLogger(EntraIDMapper.class);

    public static final String PROVIDER_ID = "privacyidea-entraid-mapper";

    private static final String DISPLAY_TYPE = "Entra ID EAM Subject Override";
    private static final String HELP_TEXT = "Overrides the 'sub' claim in the ID Token with the 'sub' from the " +
                                            "incoming 'id_token_hint' as required for the Entra ID External Authentication Method (EAM) flow.";

    private static final String CLIENT_NOTE_ID_TOKEN_HINT = "client_request_param_id_token_hint";
    private static final String CLIENT_NOTE_CLAIMS = "claims";
    private static final String USER_NOTE_AUTH_METHOD = "privacyidea_authentication_method";
    private static final String CLAIM_AMR = "amr";
    private static final String CLAIM_ID_TOKEN = "id_token";
    private static final String CLAIM_VALUES = "values";
    private static final String AMR_FIDO = "fido";
    private static final String AMR_OTP = "otp";
    private static final String AUTH_METHOD_FIDO2 = "fido2";

    private static final List<ProviderConfigProperty> configProperties = new ArrayList<>();

    static
    {
        OIDCAttributeMapperHelper.addIncludeInTokensConfig(configProperties, EntraIDMapper.class);
    }

    @Override
    public String getDisplayCategory()
    {
        return "Token Mapper";
    }

    @Override
    public String getDisplayType()
    {
        return DISPLAY_TYPE;
    }

    @Override
    public String getHelpText()
    {
        return HELP_TEXT;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties()
    {
        return configProperties;
    }

    @Override
    public String getId()
    {
        return PROVIDER_ID;
    }

    @Override
    protected void setClaim(IDToken token, ProtocolMapperModel mappingModel, UserSessionModel userSession, KeycloakSession keycloakSession,
                            ClientSessionContext clientSessionCtx)
    {
        logger.debugf("Executing for client %s.", clientSessionCtx.getClientSession().getClient().getClientId());

        // First, try the standard location in the client session notes.
        AuthenticatedClientSessionModel session = clientSessionCtx.getClientSession();
        if (session == null)
        {
            logger.error("Unable to get session. Can not continue.");
            return;
        }

        logContext(clientSessionCtx, keycloakSession, userSession);

        String idTokenHint = session.getNote(CLIENT_NOTE_ID_TOKEN_HINT);

        if (idTokenHint == null || idTokenHint.isEmpty())
        {
            logger.warnf("No 'id_token_hint' found in client session notes or request parameters. Default Keycloak 'sub' will be used.");
            logToken(token);
            return;
        }

        try
        {
            // Decode the incoming ID Token Hint JWT
            JWSInput jwsInput = new JWSInput(idTokenHint);
            JsonNode hintClaims = jwsInput.readJsonContent(JsonNode.class);

            if (logger.isDebugEnabled())
            {
                logger.debugf("--- All claims from id_token_hint before mapping ---");
                if (hintClaims.isObject())
                {
                    hintClaims.fields().forEachRemaining(entry -> logger.debugf("Claim '%s': %s", entry.getKey(), entry.getValue()));
                }
                logger.debugf("------------------------------------");
            }

            // Extract the original 'sub' claim from the hint
            String originalSub = hintClaims.has(IDToken.SUBJECT) ? hintClaims.get(IDToken.SUBJECT).asText() : null;

            if (originalSub == null || originalSub.isEmpty())
            {
                logger.warnf("'id_token_hint' was found but 'sub' claim was missing or empty. Default Keycloak 'sub' will be used.");
                logToken(token);
                return;
            }

            // Override the 'sub' claim in the token Keycloak is issuing
            logger.debugf("'sub' claim before override: %s", token.getSubject());
            logger.debugf("Overriding 'sub' claim with value from the 'id_token_hint'");
            token.setSubject(originalSub);

            // Add the 'amr' (Authentication Method Reference) claim
            String authMethod = userSession.getNote(USER_NOTE_AUTH_METHOD);
            String amrToSet = getAmrValue(authMethod);

            String claimsNote = session.getNote(CLIENT_NOTE_CLAIMS);
            if (isAmrAllowed(claimsNote, amrToSet))
            {
                logger.debugf("Setting amr claim to %s", amrToSet);
                token.setOtherClaims(CLAIM_AMR, List.of(amrToSet));
            }
            else
            {
                logger.warnf("Not setting amr claim '%s' because it was not requested in the 'claims' parameter.", amrToSet);
            }

        }
        catch (JWSInputException e)
        {
            logger.errorf(e, "Failed to parse 'id_token_hint'. It might be malformed. Default Keycloak 'sub' will be used.");
        }

        logToken(token);
    }

    /**
     * Logs the current context (ClientSession notes, HTTP parameters, UserSession notes) if debug logging is enabled.
     */
    private void logContext(ClientSessionContext clientSessionCtx, KeycloakSession keycloakSession, UserSessionModel userSession)
    {
        if (!logger.isDebugEnabled()) return;

        // Log ClientSession Notes
        logger.debug("--- ClientSession Notes ---");
        clientSessionCtx.getClientSession().getNotes().forEach((key, value) -> logger.debugf("  %s: %s", key, value));
        logger.debug("---------------------------");

        // Log HTTP Request Parameters
        HttpRequest request = keycloakSession.getContext().getHttpRequest();
        logger.debug("--- HTTP Request Parameters ---");
        request.getDecodedFormParameters().forEach((key, values) -> logger.debugf("  %s: %s", key, values));
        logger.debug("-----------------------------");

        // Log UserSession Notes
        logger.debug("--- UserSession Notes ---");
        userSession.getNotes().forEach((key, value) -> logger.debugf("  %s: %s", key, value));
        logger.debug("-------------------------");
    }

    /**
     * Determines the AMR value to set based on the authentication method stored in the user session.
     *
     * @param authMethod The authentication method from the user session note.
     * @return "fido" if the method is "fido2", otherwise "otp".
     */
    private String getAmrValue(String authMethod)
    {
        if (AUTH_METHOD_FIDO2.equals(authMethod))
        {
            return AMR_FIDO;
        }
        return AMR_OTP;
    }

    /**
     * Checks if the requested AMR value is allowed by the 'claims' parameter in the client session notes.
     * <p>
     * This method implements a fail-open logic: if the 'claims' parameter is missing, empty, or cannot be parsed,
     * the AMR value is considered allowed. It only returns false if the 'claims' parameter explicitly restricts
     * the 'amr' values and the requested value is not present in that list.
     *
     * @param claimsNote The 'claims' JSON string from the client session note.
     * @param amrToSet   The AMR value that we intend to set.
     * @return true if the AMR value is allowed or if no restriction could be determined; false otherwise.
     */
    private boolean isAmrAllowed(String claimsNote, String amrToSet)
    {
        if (claimsNote == null || claimsNote.isEmpty())
        {
            return true;
        }

        try
        {
            JsonNode claimsReq = JsonSerialization.readValue(claimsNote, JsonNode.class);
            if (claimsReq != null && claimsReq.has(CLAIM_ID_TOKEN))
            {
                JsonNode idTokenReq = claimsReq.get(CLAIM_ID_TOKEN);
                if (idTokenReq.has(CLAIM_AMR))
                {
                    JsonNode amrReq = idTokenReq.get(CLAIM_AMR);
                    if (amrReq.has(CLAIM_VALUES))
                    {
                        JsonNode valuesNode = amrReq.get(CLAIM_VALUES);
                        if (valuesNode.isArray())
                        {
                            for (JsonNode value : valuesNode)
                            {
                                if (amrToSet.equals(value.asText()))
                                {
                                    return true;
                                }
                            }
                            logger.warnf("Requested amr value '%s' is not in the allowed values: %s", amrToSet, valuesNode);
                            return false;
                        }
                    }
                }
            }
        }
        catch (Exception e)
        {
            logger.warn("Failed to parse claims parameter from client session note", e);
        }
        return true;
    }

    /**
     * Logs the serialized IDToken if debug logging is enabled.
     */
    private void logToken(IDToken token)
    {
        if (logger.isDebugEnabled())
        {
            try
            {
                logger.debugf("Final Token Claims: %s", JsonSerialization.writeValueAsString(token));
            }
            catch (Exception e)
            {
                logger.error("Failed to serialize token", e);
            }
        }
    }
}
