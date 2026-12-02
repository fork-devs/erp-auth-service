package com.erp.auth.interfaces.rest.controller;

import com.erp.auth.application.usecase.AuthenticateUserUseCase;
import com.erp.auth.application.usecase.PasswordResetUseCase;
import com.erp.auth.application.usecase.RefreshTokenUseCase;
import com.erp.auth.application.usecase.RevokeAccessTokenUseCase;
import com.erp.auth.application.usecase.RevokeTokenUseCase;
import com.erp.auth.infrastructure.config.I18nConfig;
import com.erp.auth.interfaces.rest.advice.GlobalRestExceptionHandler;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.MessageSource;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.validation.beanvalidation.LocalValidatorFactoryBean;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@ExtendWith(MockitoExtension.class)
class I18nValidationTest {

    private MockMvc mockMvc;

    @Mock
    private AuthenticateUserUseCase authenticateUserUseCase;
    @Mock
    private RefreshTokenUseCase refreshTokenUseCase;
    @Mock
    private RevokeAccessTokenUseCase revokeAccessTokenUseCase;
    @Mock
    private RevokeTokenUseCase revokeTokenUseCase;
    @Mock
    private PasswordResetUseCase passwordResetUseCase;

    @BeforeEach
    void setUp() {
        I18nConfig config = new I18nConfig();
        MessageSource messageSource = config.messageSource();
        LocalValidatorFactoryBean validator = config.getValidator(messageSource);
        validator.afterPropertiesSet();

        AuthController controller = new AuthController(
                authenticateUserUseCase,
                refreshTokenUseCase,
                revokeAccessTokenUseCase,
                revokeTokenUseCase,
                passwordResetUseCase
        );

        mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setValidator(validator)
                .setLocaleResolver(config.localeResolver())
                .setControllerAdvice(new GlobalRestExceptionHandler(messageSource))
                .build();
    }

    @Test
    @DisplayName("Accept-Language: es should return validation messages in Spanish")
    void shouldReturnValidationErrorsInSpanish() throws Exception {
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .header("Accept-Language", "es")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Solicitud Inválida"))
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.invalidParams['refreshToken']").value("El token de actualización es obligatorio."))
                .andExpect(jsonPath("$.invalidParams['tenantId']").value("El identificador de taller es obligatorio."));
    }

    @Test
    @DisplayName("Accept-Language: en should return validation messages in English")
    void shouldReturnValidationErrorsInEnglish() throws Exception {
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .header("Accept-Language", "en")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Validation Error"))
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.invalidParams['refreshToken']").value("Refresh token is required."))
                .andExpect(jsonPath("$.invalidParams['tenantId']").value("Tenant identifier is required."));
    }

    @Test
    @DisplayName("Missing Accept-Language header should fall back to default locale (es)")
    void shouldFallbackToDefaultLocaleWhenHeaderMissing() throws Exception {
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Solicitud Inválida"))
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.invalidParams['refreshToken']").value("El token de actualización es obligatorio."));
    }

    @Test
    @DisplayName("IllegalArgumentException should return ProblemDetail with errorCode INVALID_ARGUMENT")
    void shouldHandleIllegalArgumentExceptionWithCanonicalErrorCode() throws Exception {
        when(refreshTokenUseCase.refreshToken(any()))
                .thenThrow(new IllegalArgumentException("Custom invalid argument"));

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .header("Accept-Language", "en")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"dummy-token\",\"tenantId\":\"1fdde303-e5db-4710-88aa-f4caca55ac53\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Invalid Argument"))
                .andExpect(jsonPath("$.errorCode").value("INVALID_ARGUMENT"))
                .andExpect(jsonPath("$.type").value("https://errors.erp-automotriz.com/auth/invalid-argument"));
    }

    @Test
    @DisplayName("Unhandled Exception should return ProblemDetail with errorCode INTERNAL_SERVER_ERROR")
    void shouldHandleGeneralExceptionWithCanonicalErrorCode() throws Exception {
        when(authenticateUserUseCase.authenticate(any()))
                .thenThrow(new RuntimeException("Simulated unexpected failure"));

        mockMvc.perform(post("/api/v1/auth/login")
                        .header("Accept-Language", "es")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"user@example.com\",\"password\":\"validPassword123\",\"tenantId\":\"1fdde303-e5db-4710-88aa-f4caca55ac53\"}"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.title").value("Error Interno"))
                .andExpect(jsonPath("$.errorCode").value("INTERNAL_SERVER_ERROR"))
                .andExpect(jsonPath("$.type").value("https://errors.erp-automotriz.com/auth/internal-error"));
    }
}
