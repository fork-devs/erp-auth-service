package com.erp.auth.infrastructure.security.crypto;

import com.erp.auth.domain.port.PasswordEncoderPort;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class BCryptPasswordEncoderAdapter implements PasswordEncoderPort {

    private final PasswordEncoder passwordEncoder;

    /**
     * BCrypt cost factor is configurable, defaulting to 12.
     * Higher cost factors slow down verification, increasing defense against brute force.
     */
    public BCryptPasswordEncoderAdapter(
            @Value("${erp.security.password.bcrypt-cost:12}") int bcryptCost) {
        if (bcryptCost < 4 || bcryptCost > 31) {
            throw new IllegalStateException(
                    "BCrypt cost factor must be between 4 and 31, but configured value is " + bcryptCost + ".");
        }
        this.passwordEncoder = new BCryptPasswordEncoder(bcryptCost);
    }

    @Override
    public String encode(CharSequence rawPassword) {
        return passwordEncoder.encode(rawPassword);
    }

    @Override
    public boolean matches(CharSequence rawPassword, String encodedPassword) {
        return passwordEncoder.matches(rawPassword, encodedPassword);
    }
}
