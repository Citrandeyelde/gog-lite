package com.idat.jwtdemo.config;

import java.io.IOException;
import java.io.Serializable;

import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Component
public class JwtAuthenticationEntryPoint implements AuthenticationEntryPoint, Serializable {

    private static final long serialVersionUID = -7858869558953243875L;

    // Este método se activa cuando un usuario intenta acceder
    // a un recurso protegido sin estar autenticado o con un token inválido.
    // Forma parte del flujo de manejo de excepciones de Spring Security.
    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException authException) throws IOException {

        // Envía una respuesta HTTP con el código 401 (Unauthorized),
        // indicando que la solicitud no está autorizada.
        // Este mensaje se devuelve al cliente cuando el token JWT no es válido,
        // ha expirado o no se ha proporcionado.
        response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Unauthorized");
    }
}



