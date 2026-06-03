package com.liyang135.idp.saml;

import com.liyang135.idp.config.IdpProperties;
import net.shibboleth.utilities.java.support.xml.SerializeSupport;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.Marshaller;
import org.opensaml.core.xml.io.MarshallerFactory;
import org.opensaml.core.xml.io.UnmarshallerFactory;
import org.opensaml.core.xml.schema.XSString;
import org.opensaml.core.xml.schema.impl.XSStringBuilder;
import org.opensaml.saml.common.SAMLVersion;
import org.opensaml.saml.saml2.core.*;
import org.opensaml.saml.saml2.core.impl.*;
import org.opensaml.security.credential.Credential;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.signature.KeyInfo;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.X509Data;
import org.opensaml.xmlsec.signature.impl.KeyInfoBuilder;
import org.opensaml.xmlsec.signature.impl.X509CertificateBuilder;
import org.opensaml.xmlsec.signature.impl.X509DataBuilder;
import org.opensaml.xmlsec.signature.impl.SignatureBuilder;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.opensaml.xmlsec.signature.support.SignatureSupport;
import org.opensaml.xmlsec.SignatureSigningParameters;
import org.opensaml.xmlsec.keyinfo.KeyInfoGenerator;
import org.opensaml.xmlsec.keyinfo.impl.X509KeyInfoGeneratorFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.w3c.dom.Element;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import java.util.zip.Inflater;

@Component
public class SAMLHelper {

    private static final Logger LOG = LoggerFactory.getLogger(SAMLHelper.class);

    private final Credential credential;
    private final IdpProperties idpProperties;
    private final MarshallerFactory marshallerFactory;
    private final UnmarshallerFactory unmarshallerFactory;

    public SAMLHelper(Credential credential, IdpProperties idpProperties) {
        this.credential = credential;
        this.idpProperties = idpProperties;
        this.marshallerFactory = XMLObjectProviderRegistrySupport.getMarshallerFactory();
        this.unmarshallerFactory = XMLObjectProviderRegistrySupport.getUnmarshallerFactory();
    }

    // ---- AuthnRequest 解析 ----

    public AuthnRequest parsePostAuthnRequest(String samlRequestBase64) throws Exception {
        byte[] decoded = Base64.getDecoder().decode(samlRequestBase64);
        return unmarshalAuthnRequest(decoded);
    }

    public AuthnRequest parseRedirectAuthnRequest(String encodedRequest) throws Exception {
        byte[] decoded = Base64.getDecoder().decode(encodedRequest);
        Inflater inflater = new Inflater(true);
        inflater.setInput(decoded);
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[1024];
        while (!inflater.finished()) {
            int count = inflater.inflate(buf);
            bos.write(buf, 0, count);
        }
        inflater.end();
        return unmarshalAuthnRequest(bos.toByteArray());
    }

    private AuthnRequest unmarshalAuthnRequest(byte[] xmlBytes) throws Exception {
        javax.xml.parsers.DocumentBuilderFactory dbf = javax.xml.parsers.DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        org.w3c.dom.Document doc = dbf.newDocumentBuilder().parse(new ByteArrayInputStream(xmlBytes));
        org.opensaml.core.xml.io.Unmarshaller unmarshaller = unmarshallerFactory.getUnmarshaller(doc.getDocumentElement());
        return (AuthnRequest) unmarshaller.unmarshall(doc.getDocumentElement());
    }

    // ---- SAML Response 构建 ----

    public String buildResponse(String requestId, String acsUrl, String spEntityId,
                                String username, String email, String displayName)
            throws Exception {

        Issuer issuer = buildIssuer();
        Status status = buildSuccessStatus();
        Assertion assertion = buildAssertion(requestId, acsUrl, spEntityId,
                username, email, displayName);

        // ===== 对 Assertion 签名（腾讯云要求 WantAssertionsSigned=true）=====
        Signature assertionSignature = new SignatureBuilder().buildObject();
        assertion.setSignature(assertionSignature);

        // 显式创建 X509KeyInfoGenerator，确保 KeyInfo 包含证书
        X509KeyInfoGeneratorFactory keyInfoGeneratorFactory = new X509KeyInfoGeneratorFactory();
        KeyInfoGenerator keyInfoGenerator = keyInfoGeneratorFactory.newInstance();

        SignatureSigningParameters signingParams = new SignatureSigningParameters();
        signingParams.setSigningCredential(credential);
        // 签名算法   ALGO_ID_SIGNATURE_RSA_SHA384  ALGO_ID_SIGNATURE_RSA_SHA512  ALGO_ID_SIGNATURE_RSA_SHA256
        signingParams.setSignatureAlgorithm(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA384);
        signingParams.setSignatureCanonicalizationAlgorithm(
                SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        // 摘要算法  ALGO_ID_DIGEST_SHA512   ALGO_ID_DIGEST_SHA384   ALGO_ID_DIGEST_SHA256
        signingParams.setSignatureReferenceDigestMethod(SignatureConstants.ALGO_ID_DIGEST_SHA384);
        signingParams.setKeyInfoGenerator(keyInfoGenerator);

        // 签名 Assertion（内部会 marshall + 计算签名值）
        SignatureSupport.signObject(assertion, signingParams);

        // 构建 Response（注意：Assertion 已签名，不可再修改）
        Response response = new ResponseBuilder().buildObject();
        response.setID(generateId());
        response.setVersion(SAMLVersion.VERSION_20);
        response.setIssueInstant(Instant.now());
        response.setDestination(acsUrl);
        response.setInResponseTo(requestId);   // 关键：对应 AuthnRequest ID
        response.setIssuer(issuer);
        response.setStatus(status);
        response.getAssertions().add(assertion);

        // 编组 Response（Assertion 内部 DOM 已含签名，会被保留）
        Marshaller marshaller = marshallerFactory.getMarshaller(response);
        Element element = marshaller.marshall(response);
        String xml = SerializeSupport.nodeToString(element);
        LOG.debug("SAML Response XML:\n{}", xml);
        return xml;
    }

    // ---- 内部构建方法 ----

    private Issuer buildIssuer() {
        Issuer issuer = new IssuerBuilder().buildObject(
                "urn:oasis:names:tc:SAML:2.0:assertion", "Issuer", "saml");
        issuer.setValue(idpProperties.getEntityId());
        return issuer;
    }

    private Status buildSuccessStatus() {
        StatusCode code = new StatusCodeBuilder().buildObject();
        code.setValue(StatusCode.SUCCESS);
        Status status = new StatusBuilder().buildObject();
        status.setStatusCode(code);
        return status;
    }

    private Assertion buildAssertion(String requestId, String acsUrl, String spEntityId,
                                     String username, String email2, String displayName2) {
        Instant now = Instant.now();

        // Subject
        NameID nameID = new NameIDBuilder().buildObject();
        nameID.setValue(username);
        nameID.setFormat(NameIDType.UNSPECIFIED);

        SubjectConfirmationData scd = new SubjectConfirmationDataBuilder().buildObject();
        scd.setRecipient(acsUrl);
        scd.setNotOnOrAfter(now.plusSeconds(300));
        scd.setInResponseTo(requestId);

        SubjectConfirmation sc = new SubjectConfirmationBuilder().buildObject();
        sc.setMethod(SubjectConfirmation.METHOD_BEARER);
        sc.setSubjectConfirmationData(scd);

        Subject subject = new SubjectBuilder().buildObject();
        subject.setNameID(nameID);
        subject.getSubjectConfirmations().add(sc);

        // Conditions
        Audience audience = new AudienceBuilder().buildObject();
        audience.setURI(spEntityId);

        AudienceRestriction ar = new AudienceRestrictionBuilder().buildObject();
        ar.getAudiences().add(audience);

        Conditions conditions = new ConditionsBuilder().buildObject();
        conditions.setNotBefore(now.minusSeconds(60));
        conditions.setNotOnOrAfter(now.plusSeconds(300));
        conditions.getAudienceRestrictions().add(ar);

        // AuthnStatement
        AuthnContextClassRef accr = new AuthnContextClassRefBuilder().buildObject();
        accr.setURI(AuthnContext.PASSWORD_AUTHN_CTX);

        AuthnContext authnContext = new AuthnContextBuilder().buildObject();
        authnContext.setAuthnContextClassRef(accr);

        AuthnStatement authnStatement = new AuthnStatementBuilder().buildObject();
        authnStatement.setAuthnInstant(now);
        authnStatement.setSessionIndex(generateId());
        authnStatement.setAuthnContext(authnContext);

        // AttributeStatement（无属性则不添加，避免空节点导致解析失败）
        // addAttribute(attrStatement, "email", email);
        // addAttribute(attrStatement, "displayName", displayName);

        // 组装 Assertion
        Assertion assertion = new AssertionBuilder().buildObject();
        assertion.setID(generateId());
        assertion.setVersion(SAMLVersion.VERSION_20);
        assertion.setIssueInstant(now);
        assertion.setIssuer(buildIssuer());
        assertion.setSubject(subject);
        assertion.setConditions(conditions);
        assertion.getAuthnStatements().add(authnStatement);

        return assertion;
    }

    private void addAttribute(AttributeStatement attrStatement, String name, String value) {
        XSString attrValue = new XSStringBuilder().buildObject(
                AttributeValue.DEFAULT_ELEMENT_NAME, XSString.TYPE_NAME);
        attrValue.setValue(value);

        Attribute attr = new AttributeBuilder().buildObject();
        attr.setName(name);
        attr.setNameFormat(Attribute.URI_REFERENCE);
        attr.getAttributeValues().add(attrValue);
        attrStatement.getAttributes().add(attr);
    }

    // ---- 工具方法 ----

    /**
     * 手动构建 ds:KeyInfo，将 IDP 的 X.509 证书嵌入签名
     * 腾讯云等 SP 需要 KeyInfo 中的证书来验证签名
     */
    private KeyInfo buildKeyInfo() {
        try {
            String certBase64 = Base64.getEncoder()
                    .encodeToString(getIdpCertificate().getEncoded());

            org.opensaml.xmlsec.signature.X509Certificate xmlCert =
                    new X509CertificateBuilder().buildObject();
            xmlCert.setValue(certBase64);

            X509Data x509Data = new X509DataBuilder().buildObject();
            x509Data.getX509Certificates().add(xmlCert);

            KeyInfo keyInfo = new KeyInfoBuilder().buildObject();
            keyInfo.getX509Datas().add(x509Data);
            return keyInfo;
        } catch (Exception e) {
            throw new RuntimeException("构建 KeyInfo 失败", e);
        }
    }

    public X509Certificate getIdpCertificate() {
        if (credential instanceof BasicX509Credential x509Cred) {
            return x509Cred.getEntityCertificate();
        }
        throw new IllegalStateException("Credential is not a BasicX509Credential");
    }

    public String generateId() {
        return "_" + UUID.randomUUID().toString();
    }
}
