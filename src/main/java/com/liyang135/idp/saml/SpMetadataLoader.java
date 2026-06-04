package com.liyang135.idp.saml;

import com.liyang135.idp.saml.SpMetadataRegistry.SpInfo;
import jakarta.annotation.PostConstruct;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.Unmarshaller;
import org.opensaml.saml.saml2.metadata.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.stereotype.Component;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;

/**
 * 启动时扫描 classpath:metadata/sp/*.xml
 * 解析 SP 元数据并注册到 SpMetadataRegistry
 */
@Component
public class SpMetadataLoader {

    private static final Logger LOG = LoggerFactory.getLogger(SpMetadataLoader.class);

    private final SpMetadataRegistry registry;

    /**
     * SP 元数据文件扫描路径，支持 classpath 通配符
     * 默认：classpath:metadata/sp/*.xml
     */
    @Value("${idp.sp-metadata-location:classpath:metadata/sp/*.xml}")
    private String metadataLocationPattern;

    public SpMetadataLoader(SpMetadataRegistry registry) {
        this.registry = registry;
    }

    @PostConstruct
    public void loadAll() {
        PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();
        try {
            Resource[] resources = resolver.getResources(metadataLocationPattern);
            LOG.info("扫描 SP 元数据: pattern={}, 发现 {} 个文件", metadataLocationPattern, resources.length);

            for (Resource resource : resources) {
                try (InputStream is = resource.getInputStream()) {
                    parseAndRegister(is, resource.getFilename());
                } catch (Exception e) {
                    LOG.error("解析 SP 元数据失败: {}", resource.getFilename(), e);
                }
            }

            LOG.info("已注册 SP 数量: {}", registry.size());
            registry.all().forEach(sp ->
                    LOG.info("  SP: entityId={}, acsUrl={}, logoutUrl={}",
                            sp.getEntityId(), sp.getAcsUrl(), sp.getLogoutUrl()));

        } catch (Exception e) {
            LOG.warn("扫描 SP 元数据目录失败 (pattern={}): {}", metadataLocationPattern, e.getMessage());
            LOG.info("IDP 将以开放模式运行（不限制 SP）");
        }
    }

    private void parseAndRegister(InputStream is, String filename) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        // XXE 防护
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        dbf.setXIncludeAware(false);
        dbf.setExpandEntityReferences(false);
        org.w3c.dom.Document doc = dbf.newDocumentBuilder().parse(is);

        // 用 OpenSAML 解组
        Unmarshaller unmarshaller = XMLObjectProviderRegistrySupport
                .getUnmarshallerFactory()
                .getUnmarshaller(doc.getDocumentElement());
        EntityDescriptor entityDescriptor = (EntityDescriptor) unmarshaller.unmarshall(doc.getDocumentElement());

        String entityId = entityDescriptor.getEntityID();

        // 获取 SPSSODescriptor
        SPSSODescriptor spDescriptor = entityDescriptor.getSPSSODescriptor(
                org.opensaml.saml.common.xml.SAMLConstants.SAML20P_NS);
        if (spDescriptor == null) {
            LOG.warn("元数据 {} 中未找到 SPSSODescriptor，跳过", filename);
            return;
        }

        // 提取 ACS URL（优先取 HTTP-POST 绑定）
        String acsUrl = null;
        for (AssertionConsumerService acs : spDescriptor.getAssertionConsumerServices()) {
            if (acs.isDefault() != null && acs.isDefault()) {
                acsUrl = acs.getLocation();
                break;
            }
            if (acsUrl == null) {
                acsUrl = acs.getLocation();
            }
        }
        if (acsUrl == null) {
            LOG.warn("元数据 {} 中未找到 AssertionConsumerService，跳过", filename);
            return;
        }

        SpInfo spInfo = new SpInfo(entityId, acsUrl);

        // 提取 SingleLogoutService URL
        for (SingleLogoutService slo : spDescriptor.getSingleLogoutServices()) {
            spInfo.setLogoutUrl(slo.getLocation());
            break;
        }

        // 提取 SP 签名证书（用于验证 AuthnRequest 签名）
        for (KeyDescriptor kd : spDescriptor.getKeyDescriptors()) {
            if (kd.getUse() == org.opensaml.security.credential.UsageType.SIGNING
                    || kd.getUse() == org.opensaml.security.credential.UsageType.UNSPECIFIED) {
                X509Certificate cert = extractCertificate(kd);
                if (cert != null) {
                    spInfo.setCertificate(cert);
                    break;
                }
            }
        }

        // 提取 Organization 信息
        Organization org = entityDescriptor.getOrganization();
        if (org != null) {
            if (org.getOrganizationNames() != null && !org.getOrganizationNames().isEmpty()) {
                spInfo.setOrganizationName(org.getOrganizationNames().get(0).getValue());
            }
            if (org.getDisplayNames() != null && !org.getDisplayNames().isEmpty()) {
                spInfo.setOrganizationDisplayName(org.getDisplayNames().get(0).getValue());
            }
            if (org.getURLs() != null && !org.getURLs().isEmpty()) {
                spInfo.setOrganizationUrl(org.getURLs().get(0).getURI());
            }
        }

        registry.register(spInfo);
        LOG.info("已注册 SP: {} (ACS: {}, Org: {})", entityId, acsUrl, spInfo.getOrganizationName());
    }

    /**
     * 从 KeyDescriptor 中提取 X509Certificate
     */
    private X509Certificate extractCertificate(KeyDescriptor keyDescriptor) {
        try {
            if (keyDescriptor.getKeyInfo() == null) return null;
            for (org.opensaml.xmlsec.signature.X509Data x509Data :
                    keyDescriptor.getKeyInfo().getX509Datas()) {
                for (org.opensaml.xmlsec.signature.X509Certificate certElem :
                        x509Data.getX509Certificates()) {
                    String base64 = certElem.getValue().replaceAll("\\s+", "");
                    byte[] certBytes = Base64.getDecoder().decode(base64);
                    CertificateFactory cf = CertificateFactory.getInstance("X.509");
                    return (X509Certificate) cf.generateCertificate(
                            new java.io.ByteArrayInputStream(certBytes));
                }
            }
        } catch (Exception e) {
            LOG.warn("解析 SP 证书失败: {}", e.getMessage());
        }
        return null;
    }
}
