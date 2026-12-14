/*
 * This code is to be used exclusively in connection with Ping Identity Corporation software or services.
 * Ping Identity Corporation only offers such software or services to legal entities who have entered into
 * a binding license agreement with Ping Identity Corporation.
 *
 * Copyright 2024 Ping Identity Corporation. All Rights Reserved
 */
package org.forgerock.am.marketplace.pingoneauthorize;

import static org.forgerock.json.JsonValue.json;
import static org.forgerock.json.JsonValue.object;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.net.URI;

import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.inject.Singleton;

import org.forgerock.http.header.MalformedHeaderException;
import org.forgerock.http.header.authorization.BearerToken;
import org.forgerock.http.header.AuthorizationHeader;
import org.forgerock.http.protocol.Response;
import org.forgerock.http.protocol.Request;
import org.forgerock.http.protocol.Status;
import org.forgerock.http.Handler;
import org.forgerock.json.JsonValue;
import org.forgerock.openam.integration.pingone.api.PingOneWorkerException;
import org.forgerock.openam.integration.pingone.api.PingOneWorkerService;
import org.forgerock.services.context.RootContext;

/**
 * Service to integrate with PingOne Authorize APIs.
 */
@Singleton
public class PingOnAuthorizeService {

    private static final String ENVIRONMENTS_PATH = "/environments/";
    private static final String DECISION_ENDPOINTS_PATH = "/decisionEndpoints/";

    private final Handler handler;
    private final PingOneWorkerService pingOneWorkerService;

    /**
     * Creates a new instance that will close the underlying HTTP client upon shutdown.
     */
    @Inject
    public PingOnAuthorizeService(@Named("CloseableHttpClientHandler") org.forgerock.http.Handler handler,
            PingOneWorkerService pingOneWorkerService) {
        this.handler = handler;
        this.pingOneWorkerService = pingOneWorkerService;
    }

    /**
     * the POST {{apiPath}}/environments/{{envID}}/decisionEndpoints/{{decisionEndpointID}} executes
     * a decision request against the decision endpoint specified by its ID in the request URL.
     *
     * @param worker                The worker {@link PingOneWorkerService}
     * @param decisionEndpointID    The Decision Endpoint ID
     * @param decisionData          The data for the Parameters object
     * @return Json containing the response from the operation
     * @throws PingOneAuthorizeServiceException When API response != 201
     */
    public JsonValue p1AZEvaluateDecisionRequest(
        PingOneWorkerService.Worker worker,
        String decisionEndpointID,
        JsonValue decisionData) throws PingOneAuthorizeServiceException {

        // Create the request url
        Request request;

        URI uri = URI.create(
            worker.apiUrl().orElseThrow() +
            ENVIRONMENTS_PATH + worker.environmentId().orElseThrow() +
            DECISION_ENDPOINTS_PATH + decisionEndpointID);

        // Create the request body
        JsonValue parameters = json(object(1));
        parameters.put("parameters", decisionData);

        try {
            request = new Request().setUri(uri).setMethod("POST");
            request.getEntity().setJson(parameters);
            addAuthorizationHeader(request, worker);
            Response response = handler.handle(new RootContext(), request).getOrThrow();
            if (response.getStatus() == Status.CREATED || response.getStatus() == Status.OK) {
                return json(response.getEntity().getJson());
            } else {
                throw new PingOneAuthorizeServiceException("PingOne Authorize API response with error."
                                                        + response.getStatus()
                                                        + "-" + response.getEntity().getString());
            }
        } catch (MalformedHeaderException | InterruptedException | IOException e) {
            throw new PingOneAuthorizeServiceException("Failed to process client authorization" + e);
        } catch (PingOneWorkerException e) {
            throw new PingOneAuthorizeServiceException("Failed to retrieve PingOne Worker access token" + e);
        }
    }

    /**
     * Add the Authorization header to the request.
     *
     * @param request       The request to add the header
     * @param worker        The worker to get the access token for
     * @throws MalformedHeaderException When failed to add the header
     * @throws PingOneWorkerException When failed to get an access token for the worker
     */
    private void addAuthorizationHeader(Request request, PingOneWorkerService.Worker worker)
            throws MalformedHeaderException, PingOneWorkerException {
        AuthorizationHeader header = new AuthorizationHeader();
        String accessToken = getAccessTokenId(worker);
        BearerToken bearerToken = new BearerToken(accessToken);
        header.setRawValue(BearerToken.NAME + " " + bearerToken.getToken());
        request.addHeaders(header);
    }

    private String getAccessTokenId(PingOneWorkerService.Worker worker) throws PingOneWorkerException {
        try {
            return (String) pingOneWorkerService.getClass()
                    .getMethod("getAccessTokenId", PingOneWorkerService.Worker.class)
                    .invoke(pingOneWorkerService, worker);
        } catch (InvocationTargetException e) {
            if (e.getCause() instanceof PingOneWorkerException pingOneWorkerException) {
                throw pingOneWorkerException;
            }
            throw new PingOneWorkerException("Failed to retrieve PingOne Worker access token", e.getCause());
        } catch (ReflectiveOperationException e) {
            throw new PingOneWorkerException("PingOne Worker access token provider is unavailable", e);
        }
    }
}
