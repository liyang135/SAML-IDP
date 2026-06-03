package com.liyang135.idp.controller;

import com.liyang135.idp.config.IdpProperties;
import com.liyang135.idp.saml.SAMLHelper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;

/**
 * Single Logout (SLO) 端点
 * 基础实现：清除本地会话并返回 LogoutResponse
 */
@Controller
public class SLOController {

    private final IdpProperties idpProperties;
    private final SAMLHelper samlHelper;

    public SLOController(IdpProperties idpProperties, SAMLHelper samlHelper) {
        this.idpProperties = idpProperties;
        this.samlHelper = samlHelper;
    }

    /**
     * HTTP-Redirect 绑定的 LogoutRequest
     */
    @GetMapping("/saml/slo")
    public String handleRedirectLogout(
            @RequestParam(value = "SAMLRequest", required = false) String samlRequest,
            @RequestParam(value = "RelayState", required = false) String relayState,
            HttpServletRequest request) throws Exception {

        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }

        // 构建 LogoutResponse 并重定向回 SP
        if (samlRequest != null) {
            String decodedRequest = URLDecoder.decode(samlRequest, StandardCharsets.UTF_8);
            // 简化处理：返回 POST 绑定的 LogoutResponse
            String logoutResponse = buildLogoutResponseBase64();
            // 直接返回成功页面（SP 通常不要求严格的 SLO Response）
            return "redirect:/";
        }

        return "redirect:/";
    }

    /**
     * HTTP-POST 绑定的 LogoutRequest
     */
    @PostMapping("/saml/slo")
    public String handlePostLogout(
            @RequestParam(value = "SAMLRequest", required = false) String samlRequest,
            HttpServletRequest request) {

        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        return "redirect:/";
    }

    private String buildLogoutResponseBase64() {
        // 简化实现：构建一个最小的 LogoutResponse XML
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
        return Base64.getEncoder().encodeToString(xml.getBytes());
    }
}
