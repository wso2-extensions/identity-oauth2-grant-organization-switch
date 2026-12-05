/*
 * Copyright (c) 2022-2024, WSO2 LLC. (http://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.oauth2.grant.organizationswitch;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.apache.commons.lang.ArrayUtils;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.CarbonConstants;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.application.common.IdentityApplicationManagementException;
import org.wso2.carbon.identity.application.common.model.ApplicationBasicInfo;
import org.wso2.carbon.identity.application.mgt.ApplicationManagementService;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.event.IdentityEventException;
import org.wso2.carbon.identity.event.event.Event;
import org.wso2.carbon.identity.oauth.common.OAuth2ErrorCodes;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2ClientException;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2ServerException;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenRespDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2ClientApplicationDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2TokenValidationRequestDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2TokenValidationResponseDTO;
import org.wso2.carbon.identity.oauth2.grant.organizationswitch.exception.OrganizationSwitchGrantException;
import org.wso2.carbon.identity.oauth2.grant.organizationswitch.internal.OrganizationSwitchGrantDataHolder;
import org.wso2.carbon.identity.oauth2.grant.organizationswitch.util.OrganizationSwitchGrantConstants;
import org.wso2.carbon.identity.oauth2.grant.organizationswitch.util.OrganizationSwitchGrantUtil;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.model.RequestParameter;
import org.wso2.carbon.identity.oauth2.token.OAuthTokenReqMessageContext;
import org.wso2.carbon.identity.oauth2.token.bindings.TokenBinding;
import org.wso2.carbon.identity.oauth2.token.handlers.grant.AbstractAuthorizationGrantHandler;
import org.wso2.carbon.identity.oauth2.util.AuthzUtil;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.carbon.identity.organization.management.application.OrgApplicationManager;
import org.wso2.carbon.identity.organization.management.service.OrganizationManager;
import org.wso2.carbon.identity.organization.management.service.exception.OrganizationManagementException;
import org.wso2.carbon.identity.organization.management.service.exception.OrganizationManagementServerException;
import org.wso2.carbon.user.api.UserStoreException;
import org.wso2.carbon.user.core.tenant.TenantManager;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

import static org.wso2.carbon.identity.oauth.common.OAuthConstants.GrantTypes.ORGANIZATION_SWITCH;

import static org.wso2.carbon.identity.organization.management.service.constant.OrganizationManagementConstants.ErrorMessages.ERROR_CODE_ERROR_RESOLVING_TENANT_DOMAIN_FROM_ORGANIZATION_DOMAIN;
import static org.wso2.carbon.identity.oauth2.grant.organizationswitch.util.OrganizationSwitchGrantConstants.ACT;
import static org.wso2.carbon.identity.oauth2.grant.organizationswitch.util.OrganizationSwitchGrantConstants.IMPERSONATED_SUBJECT;
import static org.wso2.carbon.identity.oauth2.grant.organizationswitch.util.OrganizationSwitchGrantConstants.IMPERSONATING_ACTOR;
import static org.wso2.carbon.identity.oauth2.grant.organizationswitch.util.OrganizationSwitchGrantConstants.SUB;
import static org.wso2.carbon.identity.oauth2.grant.organizationswitch.util.OrganizationSwitchGrantUtil.getClaimSet;
import static org.wso2.carbon.identity.oauth2.grant.organizationswitch.util.OrganizationSwitchGrantUtil.getSignedJWT;
import static org.wso2.carbon.identity.organization.management.service.constant.OrganizationManagementConstants.ErrorMessages.ERROR_CODE_ORGANIZATION_NOT_FOUND_FOR_TENANT;

import static java.util.Objects.nonNull;

/**
 * Implements the AuthorizationGrantHandler for the OrganizationSwitch grant type.
 */
public class OrganizationSwitchGrant extends AbstractAuthorizationGrantHandler {

    private static final Log LOG = LogFactory.getLog(OrganizationSwitchGrant.class);
    private static final String TOKEN_BINDING_REFERENCE = "tokenBindingReference";
    private static final String OAUTH_APP_PROPERTY = "OAuthAppDO";
    private static final String EVENT_PROP_AUTHENTICATED_USER = "AUTHENTICATED_USER";
    private static final String EVENT_PROP_APPLICATION_NAME = "APPLICATION_NAME";
    private static final String EVENT_PROP_APPLICATION_TENANT_DOMAIN = "APPLICATION_TENANT_DOMAIN";
    private static final String EVENT_PROP_TENANT_DOMAIN = "TENANT_DOMAIN";
    private static final String POST_ORGANIZATION_SWITCH_EVENT = "POST_ORGANIZATION_SWITCH_EVENT";
    private static final String ERROR_CODE = "ERROR_CODE";

    @Override
    public boolean validateGrant(OAuthTokenReqMessageContext tokReqMsgCtx) throws IdentityOAuth2Exception {

        super.validateGrant(tokReqMsgCtx);

        String token = extractParameter(OrganizationSwitchGrantConstants.Params.TOKEN_PARAM, tokReqMsgCtx);
        String accessingOrgId = extractParameter(OrganizationSwitchGrantConstants.Params.ORG_PARAM, tokReqMsgCtx);
        boolean isActiveOrg = isActiveOrganization(accessingOrgId);
        if (!isActiveOrg) {
            throw new IdentityOAuth2ClientException(OAuth2ErrorCodes.INVALID_REQUEST,
                    "The switching organization is in deactivated state.");
        }
        OAuth2TokenValidationResponseDTO validationResponseDTO = validateToken(token);
        if (!validationResponseDTO.isValid()) {
            LOG.debug("Access token validation failed.");

            throw new IdentityOAuth2Exception("Invalid token received.");
        }

        LOG.debug("Access token validation success.");

        AccessTokenDO tokenDO = OAuth2Util.findAccessToken(token, false);
        if (isImpersonationFlow(token, tokReqMsgCtx)) {
            tokReqMsgCtx.setImpersonationRequest(true);
        }
        AuthenticatedUser authorizedUser = nonNull(tokenDO) ? tokenDO.getAuthzUser() :
                AuthenticatedUser.createLocalAuthenticatedUserFromSubjectIdentifier(
                        validationResponseDTO.getAuthorizedUser());

        OAuthAppDO oAuthAppDO = (OAuthAppDO) tokReqMsgCtx.getProperty(OAUTH_APP_PROPERTY);
        String appResidentTenantDomain = OAuth2Util.getTenantDomainOfOauthApp(oAuthAppDO);
        String appResideOrgId = getOrganizationIdFromTenantDomain(appResidentTenantDomain);
        String appName = oAuthAppDO.getApplicationName();
        try {
            // Check whether the organization is allowed to switch.
            if (isInSameBranch(appResideOrgId, accessingOrgId)) {
                isAppShared(appName, appResidentTenantDomain, appResideOrgId, accessingOrgId);
            }
        } catch (OrganizationManagementException e) {
            throw new IdentityOAuth2ServerException("Error while checking organizations allowed to switch.", e);
        }
        AuthenticatedUser authenticatedUser = new AuthenticatedUser(authorizedUser);
        // When accessing the root org, the accessing org is set to null.
        if (StringUtils.equals(appResideOrgId, accessingOrgId)) {
            authenticatedUser.setAccessingOrganization(null);
        } else {
            // Update the accessing organization.
            authenticatedUser.setAccessingOrganization(accessingOrgId);
        }

        // Update the user resident organization if not set already.
        if (StringUtils.isEmpty(authenticatedUser.getUserResidentOrganization())) {
            authenticatedUser.setUserResidentOrganization(appResideOrgId);
        }

        if (OAuthConstants.UserType.APPLICATION_USER.equals(tokenDO.getTokenType()) &&
                !StringUtils.equals(authenticatedUser.getUserResidentOrganization(), accessingOrgId)) {
            AuthzUtil.getUserIdOfAssociatedUser(authenticatedUser);
        }

        /* Remove user organization from the authenticated user when switching to the app reside organization in order
        to preserve the associative nature of the authenticated user object */
        if (appResideOrgId.equals(accessingOrgId) &&
                appResideOrgId.equals(authenticatedUser.getUserResidentOrganization())) {
            authenticatedUser.setUserResidentOrganization(null);
        }
        tokReqMsgCtx.setAuthorizedUser(authenticatedUser);

        String[] allowedScopes = tokReqMsgCtx.getOauth2AccessTokenReqDTO().getScope();
        if (OAuthConstants.UserType.APPLICATION.equals(tokenDO.getTokenType())) {
            allowedScopes = (String[]) ArrayUtils.removeElement(allowedScopes, OAuthConstants.Scope.OPENID);
        }
        tokReqMsgCtx.setScope(allowedScopes);
        if (tokenDO.getTokenBinding() != null) {
            tokReqMsgCtx.addProperty(TOKEN_BINDING_REFERENCE, tokenDO.getTokenBinding());
        }

        tokReqMsgCtx.addProperty(OAuthConstants.UserType.USER_TYPE, tokenDO.getTokenType());
        if (LOG.isDebugEnabled()) {
            LOG.debug("Issuing an access token for user: " + authenticatedUser + " with scopes: " +
                    Arrays.toString(tokReqMsgCtx.getScope()));
        }
        return true;
    }

    @Override
    public boolean issueRefreshToken(String tokenType) throws IdentityOAuth2Exception {

        String issueRefreshTokenAllowedProp = OAuthServerConfiguration.getInstance().
                getValueForIsRefreshTokenAllowed(ORGANIZATION_SWITCH, null);
        if (StringUtils.isBlank(issueRefreshTokenAllowedProp)) {
            return super.issueRefreshToken() && OAuthConstants.UserType.APPLICATION_USER.equals(tokenType);
        }
        return Boolean.parseBoolean(issueRefreshTokenAllowedProp);
    }

    @Override
    public boolean isOfTypeApplicationUser(OAuthTokenReqMessageContext tokReqMsgCtx) {

        return OAuthConstants.UserType.APPLICATION_USER
                .equals(tokReqMsgCtx.getProperty(OAuthConstants.UserType.USER_TYPE));
    }

    private boolean isActiveOrganization(String organizationId) throws IdentityOAuth2Exception {

        try {
            boolean organizationExistById = OrganizationSwitchGrantDataHolder.getInstance().getOrganizationManager()
                    .isOrganizationExistById(organizationId);
            if (!organizationExistById) {
                throw new IdentityOAuth2Exception(OAuth2ErrorCodes.INVALID_REQUEST,
                        "Invalid organization id: " + organizationId);
            }
            String tenantDomain = getTenantDomainFromOrgId(organizationId);
            TenantManager tenantManager =
                    OrganizationSwitchGrantDataHolder.getInstance().getRealmService().getTenantManager();
            return tenantManager.isTenantActive(IdentityTenantUtil.getTenantId(tenantDomain));
        } catch (OrganizationManagementException e) {
            throw new IdentityOAuth2Exception("Error while checking organization exist with ID: " + organizationId , e);
        } catch (UserStoreException e) {
            throw new IdentityOAuth2Exception("Error while validating whether the organization is active.", e);
        }
    }

    private boolean isInSameBranch(String currentOrgId, String switchOrgId) throws IdentityOAuth2ClientException,
            OrganizationManagementServerException {

        if (StringUtils.equals(currentOrgId, switchOrgId)) {
            return false;
        }
        if (getOrganizationManager()
                .getRelativeDepthBetweenOrganizationsInSameBranch(currentOrgId, switchOrgId) < 0) {
            throw new IdentityOAuth2ClientException("Organization switch is only allowed for the organizations " +
                    "in the same branch.");
        }
        return true;
    }

    private void isAppShared(String appName, String tenantDomain, String currentOrgId, String switchOrgId)
            throws IdentityOAuth2Exception, OrganizationManagementException {

        if (!CarbonConstants.ENABLE_LEGACY_AUTHZ_RUNTIME) {
            String appID = getAppID(appName, tenantDomain);
            // Organization switching is allowed only for the organizations that have shared the application.
            if (!OrganizationSwitchGrantConstants.CONSOLE_APP_NAME.equals(appName) &&
                    !getOrgApplicationManager().isApplicationSharedWithGivenOrganization(appID, currentOrgId,
                            switchOrgId)) {
                throw new IdentityOAuth2ClientException("Organization switching is not allowed for organizations " +
                        "that have not shared the application");
            }
        }
    }

    @Override
    public OAuth2AccessTokenRespDTO issue(OAuthTokenReqMessageContext tokReqMsgCtx) throws IdentityOAuth2Exception {

        if (tokReqMsgCtx.getProperty(TOKEN_BINDING_REFERENCE) != null) {
            tokReqMsgCtx.setTokenBinding((TokenBinding) tokReqMsgCtx.getProperty(TOKEN_BINDING_REFERENCE));
        }
        OAuth2AccessTokenRespDTO oAuth2AccessTokenRespDTO = super.issue(tokReqMsgCtx);
        publishOrgSwitchEvent(tokReqMsgCtx, oAuth2AccessTokenRespDTO.getErrorCode());
        return oAuth2AccessTokenRespDTO;
    }

    public static void publishOrgSwitchEvent(OAuthTokenReqMessageContext context, String errorCode) {

        Event event = buildEvent(context, errorCode);
        try {
            OrganizationSwitchGrantDataHolder.getInstance().getIdentityEventService().handleEvent(event);
        } catch (IdentityEventException e) {
            LOG.error("Error while publishing events for organization switch", e);
        }
    }

    private static Event buildEvent(OAuthTokenReqMessageContext context, String errorCode) {

        HashMap<String, Object> properties = new HashMap<>();
        properties.put(EVENT_PROP_AUTHENTICATED_USER, context.getAuthorizedUser());
        OAuthAppDO oAuthAppDO = (OAuthAppDO) context.getProperty(OAUTH_APP_PROPERTY);
        if (oAuthAppDO != null) {
            String appTenantDomain = OAuth2Util.getTenantDomainOfOauthApp(
                    (OAuthAppDO) context.getProperty(OAUTH_APP_PROPERTY));
            properties.put(EVENT_PROP_APPLICATION_TENANT_DOMAIN, appTenantDomain);
            properties.put(EVENT_PROP_APPLICATION_NAME, oAuthAppDO.getApplicationName());

        }
        properties.put(EVENT_PROP_TENANT_DOMAIN,
                PrivilegedCarbonContext.getThreadLocalCarbonContext().getTenantDomain());
        properties.put(ERROR_CODE, errorCode);
        return new Event(POST_ORGANIZATION_SWITCH_EVENT, properties);
    }

    private String extractParameter(String param, OAuthTokenReqMessageContext tokReqMsgCtx) {

        RequestParameter[] parameters = tokReqMsgCtx.getOauth2AccessTokenReqDTO().getRequestParameters();

        if (parameters != null) {
            for (RequestParameter parameter : parameters) {
                if (param.equals(parameter.getKey())) {
                    if (ArrayUtils.isNotEmpty(parameter.getValue())) {
                        return parameter.getValue()[0];
                    }
                }
            }
        }

        return null;
    }

    /**
     * Validate access token.
     *
     * @param accessToken
     * @return OAuth2TokenValidationResponseDTO of the validated token
     */
    private OAuth2TokenValidationResponseDTO validateToken(String accessToken) {

        OAuth2TokenValidationRequestDTO requestDTO = new OAuth2TokenValidationRequestDTO();
        OAuth2TokenValidationRequestDTO.OAuth2AccessToken token = requestDTO.new OAuth2AccessToken();

        token.setIdentifier(accessToken);
        token.setTokenType("bearer");
        requestDTO.setAccessToken(token);

        OAuth2TokenValidationRequestDTO.TokenValidationContextParam contextParam = requestDTO.new
                TokenValidationContextParam();

        OAuth2TokenValidationRequestDTO.TokenValidationContextParam[] contextParams = {contextParam};
        requestDTO.setContext(contextParams);

        OAuth2ClientApplicationDTO clientApplicationDTO = OrganizationSwitchGrantDataHolder.getInstance()
                .getOAuth2TokenValidationService().findOAuthConsumerIfTokenIsValid(requestDTO);
        return clientApplicationDTO.getAccessTokenValidationResponse();
    }

    private String getOrganizationIdFromTenantDomain(String tenantDomain) throws OrganizationSwitchGrantException {

        try {
            return OrganizationSwitchGrantDataHolder.getInstance().getOrganizationManager()
                    .resolveOrganizationId(tenantDomain);
        } catch (OrganizationManagementException e) {
            throw OrganizationSwitchGrantUtil.handleServerException(ERROR_CODE_ORGANIZATION_NOT_FOUND_FOR_TENANT, e);
        }
    }

    private String getTenantDomainFromOrgId(String organizationId) throws OrganizationSwitchGrantException {

        try {
            return OrganizationSwitchGrantDataHolder.getInstance().getOrganizationManager()
                    .resolveTenantDomain(organizationId);
        } catch (OrganizationManagementException e) {
            throw OrganizationSwitchGrantUtil.handleServerException(
                    ERROR_CODE_ERROR_RESOLVING_TENANT_DOMAIN_FROM_ORGANIZATION_DOMAIN, e);
        }
    }

    private OrganizationManager getOrganizationManager() {

        return OrganizationSwitchGrantDataHolder.getInstance().getOrganizationManager();
    }

    private OrgApplicationManager getOrgApplicationManager() {

        return OrganizationSwitchGrantDataHolder.getInstance().getOrgApplicationManager();
    }

    private ApplicationManagementService getApplicationManagementService() {

        return OrganizationSwitchGrantDataHolder.getInstance().getApplicationManagementService();
    }

    private String getAppID(String appName, String tenantDomain) throws IdentityOAuth2Exception {

        try {
            ApplicationBasicInfo applicationBasicInfo = getApplicationManagementService().
                    getApplicationBasicInfoByName(appName, tenantDomain);
            if (applicationBasicInfo.getApplicationResourceId() != null) {
                return applicationBasicInfo.getApplicationResourceId();
            } else {
                throw new IdentityOAuth2Exception("Application not found for the name: " + appName);
            }
        } catch (IdentityApplicationManagementException e) {
            throw new IdentityOAuth2Exception("Error while getting application basic info.", e);
        }
    }

    /**
     * Validates the subject token provided in the token exchange request.
     * Checks if the subject token is signed by the Authorization Server (AS),
     * validates the token claims, and ensures it's intended for the correct audience and issuer.
     *
     * @return true if the subject token is valid, false otherwise.
     */
    private boolean isImpersonationFlow(String token, OAuthTokenReqMessageContext tokReqMsgCtx)
            throws IdentityOAuth2Exception {

        // Retrieve the signed JWT object from the request parameters
        SignedJWT signedJWT = getSignedJWT(token);
        if (signedJWT == null) {
            return false;
        }

        // Extract claims from the JWT
        JWTClaimsSet claimsSet = getClaimSet(signedJWT);
        if (claimsSet == null) {
            return false;
        }

        // Validate mandatory claims
        String subject = resolveSubject(claimsSet);
        String impersonator = resolveImpersonator(claimsSet);
        if (StringUtils.isBlank(impersonator) ||StringUtils.isBlank(subject) ) {
            return false;
        }

        String jwtIssuer = claimsSet.getIssuer();
        if (!validateTokenIssuer(jwtIssuer, tokReqMsgCtx.getOauth2AccessTokenReqDTO().getTenantDomain())) {
            return false;
        }

        tokReqMsgCtx.addProperty(IMPERSONATING_ACTOR, impersonator);
        tokReqMsgCtx.addProperty(IMPERSONATED_SUBJECT, subject);
        return true;
    }

    private boolean validateTokenIssuer(String jwtIssuer, String tenantDomain) throws IdentityOAuth2Exception {

        String expectedIssuer = OAuth2Util.getIdTokenIssuer(tenantDomain);
        return StringUtils.equals(expectedIssuer, jwtIssuer);
    }

    private String resolveSubject(JWTClaimsSet claimsSet) {

        return claimsSet.getSubject();
    }

    private String resolveImpersonator(JWTClaimsSet claimsSet) {

        if (claimsSet.getClaim(ACT) != null) {

            Map<String, String> mayActClaimSet = (Map) claimsSet.getClaim(ACT);
            return mayActClaimSet.get(SUB);
        }
        return null;
    }
}
