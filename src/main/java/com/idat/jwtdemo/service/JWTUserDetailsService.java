package com.idat.jwtdemo.service;


import java.util.ArrayList;

import com.idat.jwtdemo.model.Usuario;
import com.idat.jwtdemo.repository.UsuarioRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

// Indica a Spring que esta clase es un componente de servicio (bean de tipo Service).
// Permite que sea detectada automáticamente mediante el escaneo de componentes.
@Service
public class JWTUserDetailsService implements UserDetailsService {

    @Autowired
    private UsuarioRepository usuarioRepository;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        Usuario usuario = usuarioRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("No existe"));

        // Retorna el usuario con el password HASH de la BD ($2a$10...)
        return new User(usuario.getUsername(), usuario.getPassword(), new ArrayList<>());
    }

}
