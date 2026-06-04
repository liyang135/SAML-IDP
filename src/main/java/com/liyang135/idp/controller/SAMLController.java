package com.liyang135.idp.controller;

import com.liyang135.idp.config.IdpProperties;
import com.liyang135.idp.model.IdpUser;
import com.liyang135.idp.saml.SAMLHelper;
import com.liyang135.idp.saml.SpMetadataRegistry;
import com.liyang135.idp.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.Marshaller;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.NameIDType;
import org.opensaml.saml.saml2.metadata.*;
import org.opensaml.saml.saml2.metadata.impl.*;
import org.opensaml.security.credential.UsageType;
import org.opensaml.xmlsec.signature.KeyInfo;
import org.opensaml.xmlsec.signature.X509Certificate;
import org.opensaml.xmlsec.signature.X509Data;
import org.opensaml.xmlsec.signature.impl.KeyInfoBuilder;
import org.opensaml.xmlsec.signature.impl.X509CertificateBuilder;
import org.opensaml.xmlsec.signature.impl.X509DataBuilder;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;

@Controller
public class SAMLController {
    private final IdpProperties idpProperties;
    private final SAMLHelper samlHelper;
    private final UserService userService;
    private final SpMetadataRegistry spRegistry;

    public SAMLController(IdpProperties idpProperties,UserService userService, SAMLHelper samlHelper,
                          SpMetadataRegistry spRegistry) {
        this.idpProperties = idpProperties;
        this.samlHelper = samlHelper;
        this.userService = userService;
        this.spRegistry = spRegistry;
    }

    @GetMapping(value = "/metadata/{productCode}.xml", produces = MediaType.APPLICATION_XML_VALUE)
    @ResponseBody
    public ResponseEntity<String> getMetadata(@PathVariable("productCode") String productCode) throws Exception {
        EntityDescriptorBuilder edBuilder = new EntityDescriptorBuilder();
        EntityDescriptor entityDescriptor = edBuilder.buildObject();
        entityDescriptor.setEntityID(idpProperties.getEntityId());

        IDPSSODescriptorBuilder idpBuilder = new IDPSSODescriptorBuilder();
        IDPSSODescriptor idpDescriptor = idpBuilder.buildObject();
        idpDescriptor.addSupportedProtocol(SAMLConstants.SAML20P_NS);

        // NameIDFormat
        NameIDFormatBuilder nameIDFormatBuilder = new NameIDFormatBuilder();
        NameIDFormat nameIDFormat = nameIDFormatBuilder.buildObject();
        nameIDFormat.setURI(NameIDType.UNSPECIFIED);
        idpDescriptor.getNameIDFormats().add(nameIDFormat);

        NameIDFormat emailFormat = nameIDFormatBuilder.buildObject();
        emailFormat.setURI(NameIDType.EMAIL);
        idpDescriptor.getNameIDFormats().add(emailFormat);

        // SingleSignOnService - HTTP-POST
        SingleSignOnServiceBuilder ssoBuilder = new SingleSignOnServiceBuilder();
        SingleSignOnService ssoPost = ssoBuilder.buildObject();
        ssoPost.setBinding(SAMLConstants.SAML2_POST_BINDING_URI);
        ssoPost.setLocation(idpProperties.getBaseUrl() + "/saml/sso/" + productCode);
        idpDescriptor.getSingleSignOnServices().add(ssoPost);

        // SingleSignOnService - HTTP-Redirect
        SingleSignOnService ssoRedirect = ssoBuilder.buildObject();
        ssoRedirect.setBinding(SAMLConstants.SAML2_REDIRECT_BINDING_URI);
        ssoRedirect.setLocation(idpProperties.getBaseUrl() + "/saml/sso/"+ productCode);
        idpDescriptor.getSingleSignOnServices().add(ssoRedirect);

        // KeyDescriptor (signing)
        KeyDescriptorBuilder kdBuilder = new KeyDescriptorBuilder();
        KeyDescriptor keyDescriptor = kdBuilder.buildObject();
        keyDescriptor.setUse(UsageType.SIGNING);

        KeyInfo keyInfo = new KeyInfoBuilder().buildObject();
        X509Data x509Data = new X509DataBuilder().buildObject();
        X509Certificate x509Cert = new X509CertificateBuilder().buildObject();
        byte[] certBytes = samlHelper.getIdpCertificate().getEncoded();
        x509Cert.setValue(Base64.getEncoder().encodeToString(certBytes));
        x509Data.getX509Certificates().add(x509Cert);
        keyInfo.getX509Datas().add(x509Data);
        keyDescriptor.setKeyInfo(keyInfo);
        idpDescriptor.getKeyDescriptors().add(keyDescriptor);

        // SingleLogoutService - HTTP-POST
        SingleLogoutServiceBuilder sloBuilder = new SingleLogoutServiceBuilder();
        SingleLogoutService sloPost = sloBuilder.buildObject();
        sloPost.setBinding(SAMLConstants.SAML2_POST_BINDING_URI);
        sloPost.setLocation(idpProperties.getBaseUrl() + "/saml/slo");
        idpDescriptor.getSingleLogoutServices().add(sloPost);

        // SingleLogoutService - HTTP-Redirect
        SingleLogoutService sloRedirect = sloBuilder.buildObject();
        sloRedirect.setBinding(SAMLConstants.SAML2_REDIRECT_BINDING_URI);
        sloRedirect.setLocation(idpProperties.getBaseUrl() + "/saml/slo");
        idpDescriptor.getSingleLogoutServices().add(sloRedirect);

        entityDescriptor.getRoleDescriptors().add(idpDescriptor);

        // Organization
        OrganizationBuilder orgBuilder = new OrganizationBuilder();
        Organization organization = orgBuilder.buildObject();

        OrganizationNameBuilder orgNameBuilder = new OrganizationNameBuilder();
        OrganizationName orgName = orgNameBuilder.buildObject();
        orgName.setValue("liyang135");
        orgName.setXMLLang("en");
        organization.getOrganizationNames().add(orgName);

        OrganizationDisplayNameBuilder orgDisplayBuilder = new OrganizationDisplayNameBuilder();
        OrganizationDisplayName orgDisplayName = orgDisplayBuilder.buildObject();
        orgDisplayName.setValue("liyang135");
        orgDisplayName.setXMLLang("en");
        organization.getDisplayNames().add(orgDisplayName);

        OrganizationURLBuilder orgUrlBuilder = new OrganizationURLBuilder();
        OrganizationURL orgUrl = orgUrlBuilder.buildObject();
        orgUrl.setURI(idpProperties.getBaseUrl());
        orgUrl.setXMLLang("en");
        organization.getURLs().add(orgUrl);

        entityDescriptor.setOrganization(organization);

        // Marshall to XML string
        Marshaller marshaller = XMLObjectProviderRegistrySupport.getMarshallerFactory()
                .getMarshaller(entityDescriptor);
        org.w3c.dom.Element element = marshaller.marshall(entityDescriptor);
        String xml = net.shibboleth.utilities.java.support.xml.SerializeSupport.nodeToString(element);

        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_XML)
                .body(xml);
    }

    /**
     * HTTP-Redirect 绑定入口：SP 将 AuthnRequest 作为 query param 发来
     * GET /saml/sso?SAMLRequest=...&RelayState=...
     */
    @GetMapping("/saml/sso/{productCode}")
    public String handleRedirectSSO(
            @RequestParam("SAMLRequest") String samlRequest,
            @RequestParam(value = "RelayState", required = false) String relayState,
            @PathVariable("productCode") String productCode,
            HttpServletRequest request,
            Model model) throws Exception {

        HttpSession session = request.getSession(true);
        AuthnRequest authnRequest = samlHelper.parseRedirectAuthnRequest(samlRequest);

        // 保存 SAML 请求信息到 session
        storeRequestInfo(session, authnRequest, relayState);

        // 若已认证，直接构建 Response
        IdpUser user = (IdpUser) session.getAttribute("AUTHENTICATED_USER");
        if (user != null) {
            return sendSamlResponse(session, user, model);
        }

        return "redirect:/login.html";
    }

    /**
     * HTTP-POST 绑定入口：SP 将 AuthnRequest 作为 form param 发来
     * POST /saml/sso  SAMLRequest=...&RelayState=...
     */
    @PostMapping("/saml/sso/{productCode}")
    public String handlePostSSO(
            @RequestParam("SAMLRequest") String samlRequestBase64,
            @RequestParam(value = "RelayState", required = false) String relayState,
            @PathVariable("productCode") String productCode,
            HttpServletRequest request,
            Model model) throws Exception {

        HttpSession session = request.getSession(true);
        AuthnRequest authnRequest = samlHelper.parsePostAuthnRequest(samlRequestBase64);

        storeRequestInfo(session, authnRequest, relayState);

        // 若已认证，直接构建 Response
        IdpUser user = (IdpUser) session.getAttribute("AUTHENTICATED_USER");
        if (user != null) {
            return sendSamlResponse(session, user, model);
        }

        return "redirect:/login.html";
    }

    /**
     * 登录表单提交
     */
    @PostMapping("/saml/login")
    public String handleLogin(
            @RequestParam("username") String username,
            @RequestParam("password") String password,
            HttpServletRequest request,
            Model model) throws Exception {

        HttpSession session = request.getSession(false);
        if (session == null) {
            return "redirect:/login.html?error=" + java.net.URLEncoder.encode("会话已过期，请重新发起登录", StandardCharsets.UTF_8);
        }

        IdpUser user = userService.authenticate(username, password);
        if (user == null) {
            return "redirect:/login.html?error=" + java.net.URLEncoder.encode("用户名或密码错误", StandardCharsets.UTF_8);
        }

        session.setAttribute("AUTHENTICATED_USER", user);

        String acsUrl = (String) session.getAttribute("ACS_URL");
        String requestId = (String) session.getAttribute("SAML_REQUEST_ID");
        if (acsUrl == null || requestId == null) {
            return "redirect:/";
        }

        return sendSamlResponse(session, user, model);
    }

    private void storeRequestInfo(HttpSession session, AuthnRequest authnRequest, String relayState) {
        // 若注册表中有 SP，校验 issuer 是否在白名单内
        String spEntityId = authnRequest.getIssuer().getValue();
        if (spRegistry.size() > 0 && !spRegistry.isRegistered(spEntityId)) {
            throw new IllegalArgumentException("未授权的 SP: " + spEntityId);
        }

        // 确定 ACS URL：优先使用 AuthnRequest 中指定的，但必须与 SP 元数据声明一致
        String requestedAcsUrl = authnRequest.getAssertionConsumerServiceURL();
        SpMetadataRegistry.SpInfo spInfo = spRegistry.lookup(spEntityId);
        if (spInfo != null && requestedAcsUrl != null) {
            // 校验 AuthnRequest 中的 ACS URL 是否与 SP 元数据声明匹配
            if (!requestedAcsUrl.equals(spInfo.getAcsUrl())) {
                throw new IllegalArgumentException(
                        "ACS URL 不匹配: AuthnRequest=" + requestedAcsUrl + ", 元数据=" + spInfo.getAcsUrl());
            }
        }
        // 若 AuthnRequest 未指定 ACS URL，回退到 SP 元数据中的声明
        String acsUrl = requestedAcsUrl != null ? requestedAcsUrl
                : (spInfo != null ? spInfo.getAcsUrl() : null);

        session.setAttribute("SAML_REQUEST_ID", authnRequest.getID());
        session.setAttribute("ACS_URL", acsUrl);
        session.setAttribute("SP_ENTITY_ID", spEntityId);
        session.setAttribute("RELAY_STATE", relayState);
    }

    private String sendSamlResponse(HttpSession session, IdpUser user, Model model) throws Exception {
        String acsUrl = (String) session.getAttribute("ACS_URL");
        String requestId = (String) session.getAttribute("SAML_REQUEST_ID");
        String spEntityId = (String) session.getAttribute("SP_ENTITY_ID");
        String relayState = (String) session.getAttribute("RELAY_STATE");

        String responseXml = samlHelper.buildResponse(
                requestId, acsUrl, spEntityId,
                user.getUsername());
        String base64Response = Base64.getEncoder().encodeToString(responseXml.getBytes(StandardCharsets.UTF_8));

        String redirectUrl = "/post-binding.html?acsUrl="
                + java.net.URLEncoder.encode(acsUrl, StandardCharsets.UTF_8)
                + "&samlResponse=" + java.net.URLEncoder.encode(base64Response, StandardCharsets.UTF_8)
                + "&relayState=" + java.net.URLEncoder.encode(relayState != null ? relayState : "", StandardCharsets.UTF_8);
        return "redirect:" + redirectUrl;
    }

    /**
     * HTTP-Redirect 绑定的 LogoutRequest
     */
    @GetMapping("/saml/slo")
    public String handleRedirectLogout(
            @RequestParam(value = "SAMLRequest", required = false) String samlRequest,
            @RequestParam(value = "RelayState", required = false) String relayState,
            HttpServletRequest request,
            Model model) {

        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }

        // 没有 SAMLRequest 说明是本地登出，直接重定向
        if (samlRequest == null) {
            return "redirect:/";
        }

        // 构建 LogoutResponse 并通过 POST 绑定返回 SP
        String logoutResponseBase64 = buildLogoutResponseBase64();
        // 使用 post-binding 模板自动提交给 SP的 SLO 端点
        String sloResponseUrl = getSloResponseUrl();
        if (sloResponseUrl != null) {
            String redirectUrl = "/post-binding.html?acsUrl="
                    + java.net.URLEncoder.encode(sloResponseUrl, StandardCharsets.UTF_8)
                    + "&samlResponse=" + java.net.URLEncoder.encode(logoutResponseBase64, StandardCharsets.UTF_8)
                    + "&relayState=" + java.net.URLEncoder.encode(relayState != null ? relayState : "", StandardCharsets.UTF_8);
            return "redirect:" + redirectUrl;
        }

        return "redirect:/";
    }

    /**
     * HTTP-POST 绑定的 LogoutRequest
     */
    @PostMapping("/saml/slo")
    public String handlePostLogout(
            @RequestParam(value = "SAMLRequest", required = false) String samlRequest,
            @RequestParam(value = "RelayState", required = false) String relayState,
            HttpServletRequest request,
            Model model) {

        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }

        if (samlRequest == null) {
            return "redirect:/";
        }

        // 构建 LogoutResponse 并通过 POST 绑定返回 SP
        String logoutResponseBase64 = buildLogoutResponseBase64();
        String sloResponseUrl = getSloResponseUrl();
        if (sloResponseUrl != null) {
            String redirectUrl = "/post-binding.html?acsUrl="
                    + java.net.URLEncoder.encode(sloResponseUrl, StandardCharsets.UTF_8)
                    + "&samlResponse=" + java.net.URLEncoder.encode(logoutResponseBase64, StandardCharsets.UTF_8)
                    + "&relayState=" + java.net.URLEncoder.encode(relayState != null ? relayState : "", StandardCharsets.UTF_8);
            return "redirect:" + redirectUrl;
        }

        return "redirect:/";
    }

    /**
     * 获取第一个注册 SP 的 LogoutService URL
     */
    private String getSloResponseUrl() {
        return spRegistry.all().stream()
                .map(SpMetadataRegistry.SpInfo::getLogoutUrl)
                .filter(url -> url != null && !url.isEmpty())
                .findFirst()
                .orElse(null);
    }

    private String buildLogoutResponseBase64() {
        String responseId = "_" + UUID.randomUUID();
        String xml = String.format(
                "<samlp:LogoutResponse xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
                        "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" " +
                        "ID=\"%s\" Version=\"2.0\" IssueInstant=\"%s\">" +
                        "<saml:Issuer>%s</saml:Issuer>" +
                        "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/>" +
                        "</samlp:Status></samlp:LogoutResponse>",
                responseId, java.time.Instant.now(), idpProperties.getEntityId()
        );
        return Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8));
    }
}
