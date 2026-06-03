package com.liyang135.idp.controller;

import com.liyang135.idp.model.IdpUser;
import com.liyang135.idp.saml.SAMLHelper;
import com.liyang135.idp.saml.SpMetadataRegistry;
import com.liyang135.idp.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

import java.util.Base64;

@Controller
public class SSOController {

    private final UserService userService;
    private final SAMLHelper samlHelper;
    private final SpMetadataRegistry spRegistry;

    public SSOController(UserService userService, SAMLHelper samlHelper,
                         SpMetadataRegistry spRegistry) {
        this.userService = userService;
        this.samlHelper = samlHelper;
        this.spRegistry = spRegistry;
    }

    /**
     * HTTP-Redirect 绑定入口：SP 将 AuthnRequest 作为 query param 发来
     * GET /saml/sso?SAMLRequest=...&RelayState=...
     */
    @GetMapping("/saml/sso")
    public String handleRedirectSSO(
            @RequestParam("SAMLRequest") String samlRequest,
            @RequestParam(value = "RelayState", required = false) String relayState,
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

        model.addAttribute("error", "");
        return "login";
    }

    /**
     * HTTP-POST 绑定入口：SP 将 AuthnRequest 作为 form param 发来
     * POST /saml/sso  SAMLRequest=...&RelayState=...
     */
    @PostMapping("/saml/sso")
    public String handlePostSSO(
            @RequestParam("SAMLRequest") String samlRequestBase64,
            @RequestParam(value = "RelayState", required = false) String relayState,
            HttpServletRequest request,
            Model model) throws Exception {

        HttpSession session = request.getSession(true);
        AuthnRequest authnRequest = samlHelper.parsePostAuthnRequest(samlRequestBase64);

        storeRequestInfo(session, authnRequest, relayState);
        model.addAttribute("error", "");
        return "login";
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
            model.addAttribute("error", "会话已过期，请重新发起登录");
            return "login";
        }

        IdpUser user = userService.authenticate(username, password);
        if (user == null) {
            model.addAttribute("error", "用户名或密码错误");
            return "login";
        }

        session.setAttribute("AUTHENTICATED_USER", user);

        String acsUrl = (String) session.getAttribute("ACS_URL");
        String requestId = (String) session.getAttribute("SAML_REQUEST_ID");
        if (acsUrl == null || requestId == null) {
            return "redirect:/";
        }

        return sendSamlResponse(session, user, model);
    }

    // ---- 私有辅助方法 ----

    /**
     * 调试端点：预览生成的 SAML Response XML（不需要真实 AuthnRequest）
     * GET /saml/debug-response
     */
    @GetMapping(value = "/saml/debug-response", produces = "application/xml")
    @ResponseBody
    public String debugResponse() throws Exception {
        return samlHelper.buildResponse(
                "_test-request-id",
                "http://sp.example.com/saml/acs",
                "http://sp.example.com",
                "admin", "admin@example.com", "Administrator");
    }

    private void storeRequestInfo(HttpSession session, AuthnRequest authnRequest, String relayState) {
        // 若注册表中有 SP，校验 issuer 是否在白名单内
        String spEntityId = authnRequest.getIssuer().getValue();
        if (spRegistry.size() > 0 && !spRegistry.isRegistered(spEntityId)) {
            throw new IllegalArgumentException("未授权的 SP: " + spEntityId);
        }

        session.setAttribute("SAML_REQUEST_ID", authnRequest.getID());
        session.setAttribute("ACS_URL", authnRequest.getAssertionConsumerServiceURL());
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
                user.getUsername(), user.getEmail(), user.getDisplayName());
        String base64Response = Base64.getEncoder().encodeToString(responseXml.getBytes());

        model.addAttribute("acsUrl", acsUrl);
        model.addAttribute("samlResponse", base64Response);
        model.addAttribute("relayState", relayState != null ? relayState : "");
        return "post-binding";
    }
}
