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
        LOG.info("OpenSAML 初始化完成");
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
