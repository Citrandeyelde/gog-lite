package com.idat.jwtdemo.controller;

import java.util.Objects;

import com.idat.jwtdemo.config.JwtTokenUtil;
import com.idat.jwtdemo.model.JwtRequest;
import com.idat.jwtdemo.model.JwtResponse;
import com.idat.jwtdemo.service.JWTUserDetailsService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.*;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

@RestController
@CrossOrigin
public class JwtAuthenticationController {

    @Autowired
    private AuthenticationManager authenticationManager;

    @Autowired
    private JwtTokenUtil jwtTokenUtil;

    @Autowired
    private JWTUserDetailsService userDetailsService;

    // Endpoint para autenticar al usuario y generar el token JWT
    @RequestMapping(value = "/authenticate", method = RequestMethod.POST)
    public ResponseEntity<?> createAuthenticationToken(@RequestBody JwtRequest authenticationRequest)
            throws Exception {

        System.out.println("--- INTENTO DE LOGIN RECIBIDO ---");
        System.out.println("Usuario: " + authenticationRequest.getUsername());

        // 1. Validar las credenciales (usuario y contraseña)
        authenticate(authenticationRequest.getUsername(), authenticationRequest.getPassword());

        // 2. Si es válido, cargar los detalles del usuario
        final UserDetails userDetails = userDetailsService
                .loadUserByUsername(authenticationRequest.getUsername());

        // 3. Generar el token usando la utilidad de JWT
        final String token = jwtTokenUtil.generateToken(userDetails);

        // 4. Retornar el token en el cuerpo de la respuesta
        return ResponseEntity.ok(new JwtResponse(token));
    }

    // Método privado para realizar la autenticación mediante el AuthenticationManager
    private void authenticate(String username, String password) throws Exception {
        try {
            authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(username, password));
        } catch (DisabledException e) {
            throw new Exception("USER_DISABLED", e);
        } catch (BadCredentialsException e) {
            throw new Exception("INVALID_CREDENTIALS", e);
        }
    }

    // Endpoint de prueba para verificar que la seguridad funciona
    @RequestMapping("/hello")
    public String saludar() {
        return "Hello world";
    }
}
