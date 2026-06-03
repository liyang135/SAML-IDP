package com.liyang135.idp.config;

import jakarta.annotation.PostConstruct;
import net.shibboleth.utilities.java.support.xml.BasicParserPool;
import net.shibboleth.utilities.java.support.xml.ParserPool;
import org.opensaml.core.config.ConfigurationService;
import org.opensaml.core.config.InitializationException;
import org.opensaml.core.config.InitializationService;
import org.opensaml.core.xml.config.XMLObjectProviderRegistry;
import org.opensaml.security.credential.Credential;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.SecurityConfigurationSupport;
import org.opensaml.xmlsec.SignatureSigningConfiguration;
import org.opensaml.xmlsec.impl.BasicSignatureSigningConfiguration;
import org.opensaml.xmlsec.keyinfo.NamedKeyInfoGeneratorManager;
import org.opensaml.xmlsec.keyinfo.impl.X509KeyInfoGeneratorFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ResourceLoader;

import java.io.InputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;

@Configuration
public class OpenSAMLConfig {

    private static final Logger LOG = LoggerFactory.getLogger(OpenSAMLConfig.class);

    private final IdpProperties idpProperties;
    private final ResourceLoader resourceLoader;

    public OpenSAMLConfig(IdpProperties idpProperties, ResourceLoader resourceLoader) {
        this.idpProperties = idpProperties;
        this.resourceLoader = resourceLoader;
    }

    @PostConstruct
    public void init() throws InitializationException {
        XMLObjectProviderRegistry registry = new XMLObjectProviderRegistry();
        ConfigurationService.register(XMLObjectProviderRegistry.class, registry);
        InitializationService.initialize();

        // 获取 SPI 初始化后的全局签名配置，注入 X509 KeyInfoGenerator
        SignatureSigningConfiguration signingConfig =
                SecurityConfigurationSupport.getGlobalSignatureSigningConfiguration();
        if (signingConfig instanceof BasicSignatureSigningConfiguration basic) {
            NamedKeyInfoGeneratorManager namedManager = basic.getKeyInfoGeneratorManager();
            if (namedManager == null) {
                namedManager = new NamedKeyInfoGeneratorManager();
                basic.setKeyInfoGeneratorManager(namedManager);
            }
            namedManager.registerDefaultFactory(new X509KeyInfoGeneratorFactory());
            LOG.info("已注册 X509KeyInfoGeneratorFactory 到全局签名配置");
        } else {
            LOG.warn("全局签名配置类型不匹配: {}", signingConfig != null ? signingConfig.getClass() : "null");
        }
    }

    @Bean
    public Credential idpSigningCredential() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream is = resourceLoader.getResource(idpProperties.getKeystorePath()).getInputStream()) {
            keyStore.load(is, idpProperties.getKeystorePassword().toCharArray());
        }
        String alias = idpProperties.getKeystoreAlias();
        PrivateKey privateKey = (PrivateKey) keyStore.getKey(alias, idpProperties.getKeystorePassword().toCharArray());
        X509Certificate certificate = (X509Certificate) keyStore.getCertificate(alias);
        return new BasicX509Credential(certificate, privateKey);
    }

    @Bean
    public ParserPool parserPool() throws Exception {
        BasicParserPool pool = new BasicParserPool();
        pool.setMaxPoolSize(100);
        pool.initialize();
        // Register parser pool with OpenSAML registry
        XMLObjectProviderRegistry registry = ConfigurationService.get(XMLObjectProviderRegistry.class);
        registry.setParserPool(pool);
        return pool;
    }
}
