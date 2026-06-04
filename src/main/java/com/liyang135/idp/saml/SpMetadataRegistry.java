package com.liyang135.idp.saml;

import org.springframework.stereotype.Component;

import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * SP 元数据注册表
 * 存储所有已注册的 SP 信息，用于校验 AuthnRequest 来源
 */
@Component
public class SpMetadataRegistry {

    private final Map<String, SpInfo> registry = new ConcurrentHashMap<>();

    public void register(SpInfo info) {
        registry.put(info.getEntityId(), info);
    }

    public SpInfo lookup(String entityId) {
        return registry.get(entityId);
    }

    public boolean isRegistered(String entityId) {
        return registry.containsKey(entityId);
    }

    public Collection<SpInfo> all() {
        return registry.values();
    }

    public int size() {
        return registry.size();
    }

    /**
     * SP 元数据信息
     */
    public static class SpInfo {
        private final String entityId;
        private final String acsUrl;
        private String logoutUrl;
        private X509Certificate certificate;
        private String organizationName;
        private String organizationDisplayName;
        private String organizationUrl;

        public SpInfo(String entityId, String acsUrl) {
            this.entityId = entityId;
            this.acsUrl = acsUrl;
        }

        public String getEntityId() { return entityId; }
        public String getAcsUrl() { return acsUrl; }
        public String getLogoutUrl() { return logoutUrl; }
        public void setLogoutUrl(String logoutUrl) { this.logoutUrl = logoutUrl; }
        public X509Certificate getCertificate() { return certificate; }
        public void setCertificate(X509Certificate certificate) { this.certificate = certificate; }
        public String getOrganizationName() { return organizationName; }
        public void setOrganizationName(String organizationName) { this.organizationName = organizationName; }
        public String getOrganizationDisplayName() { return organizationDisplayName; }
        public void setOrganizationDisplayName(String organizationDisplayName) { this.organizationDisplayName = organizationDisplayName; }
        public String getOrganizationUrl() { return organizationUrl; }
        public void setOrganizationUrl(String organizationUrl) { this.organizationUrl = organizationUrl; }
    }
}
