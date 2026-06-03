package com.liyang135.idp.controller;

import com.liyang135.idp.config.IdpProperties;
import com.liyang135.idp.saml.SAMLHelper;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.Marshaller;
import org.opensaml.saml.saml2.core.NameIDType;
import org.opensaml.saml.common.xml.SAMLConstants;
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
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.security.cert.CertificateEncodingException;
import java.util.Base64;

@RestController
public class MetadataController {

    private final IdpProperties idpProperties;
    private final SAMLHelper samlHelper;

    public MetadataController(IdpProperties idpProperties, SAMLHelper samlHelper) {
        this.idpProperties = idpProperties;
        this.samlHelper = samlHelper;
    }

    @GetMapping(value = "/metadata", produces = MediaType.APPLICATION_XML_VALUE)
    public ResponseEntity<String> getMetadata() throws Exception {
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
        ssoPost.setLocation(idpProperties.getBaseUrl() + "/saml/sso");
        idpDescriptor.getSingleSignOnServices().add(ssoPost);

        // SingleSignOnService - HTTP-Redirect
        SingleSignOnService ssoRedirect = ssoBuilder.buildObject();
        ssoRedirect.setBinding(SAMLConstants.SAML2_REDIRECT_BINDING_URI);
        ssoRedirect.setLocation(idpProperties.getBaseUrl() + "/saml/sso");
        idpDescriptor.getSingleSignOnServices().add(ssoRedirect);

        // KeyDescriptor (signing)
        KeyDescriptorBuilder kdBuilder = new KeyDescriptorBuilder();
        KeyDescriptor keyDescriptor = kdBuilder.buildObject();
        keyDescriptor.setUse(UsageType.SIGNING);

        KeyInfo keyInfo = new KeyInfoBuilder().buildObject();
        X509Data x509Data = new X509DataBuilder().buildObject();
        X509Certificate x509Cert = new X509CertificateBuilder().buildObject();
        x509Cert.setValue(getCertBase64());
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

        // ManageNameIDService - HTTP-POST
        ManageNameIDServiceBuilder mnidBuilder = new ManageNameIDServiceBuilder();
        ManageNameIDService mnidPost = mnidBuilder.buildObject();
        mnidPost.setBinding(SAMLConstants.SAML2_POST_BINDING_URI);
        mnidPost.setLocation(idpProperties.getBaseUrl() + "/saml/nameid");
        idpDescriptor.getManageNameIDServices().add(mnidPost);

        // ManageNameIDService - HTTP-Redirect
        ManageNameIDService mnidRedirect = mnidBuilder.buildObject();
        mnidRedirect.setBinding(SAMLConstants.SAML2_REDIRECT_BINDING_URI);
        mnidRedirect.setLocation(idpProperties.getBaseUrl() + "/saml/nameid");
        idpDescriptor.getManageNameIDServices().add(mnidRedirect);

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

    private String getCertBase64() throws CertificateEncodingException {
        byte[] certBytes = samlHelper.getIdpCertificate().getEncoded();
        return Base64.getEncoder().encodeToString(certBytes);
    }
}
