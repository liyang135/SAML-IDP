package com.liyang135.idp.service;

import com.liyang135.idp.config.IdpProperties;
import com.liyang135.idp.model.IdpUser;
import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.Map;

@Service
public class UserService {

    private final IdpProperties idpProperties;
    private final Map<String, IdpUser> users = new HashMap<>();

    public UserService(IdpProperties idpProperties) {
        this.idpProperties = idpProperties;
    }

    @PostConstruct
    public void init() {
        if (idpProperties.getUsers() != null) {
            for (IdpProperties.UserConfig config : idpProperties.getUsers()) {
                IdpUser user = new IdpUser(
                        config.getUsername(),
                        config.getPassword(),
                        config.getEmail(),
                        config.getDisplayName()
                );
                users.put(user.getUsername(), user);
            }
        }
    }

    public IdpUser authenticate(String username, String password) {
        IdpUser user = users.get(username);
        if (user != null && user.getPassword().equals(password)) {
            return user;
        }
        return null;
    }
}
