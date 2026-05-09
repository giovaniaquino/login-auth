package com.projeto.login_auth.infra.security;

import com.projeto.login_auth.entity.Usuario;
import com.projeto.login_auth.repository.UsuarioRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Component;

import java.util.ArrayList;

@Component
// Classe que o Spring Security usa pra consultar usuarios
public class CustomUserDetailsService implements UserDetailsService {

    @Autowired
    private UsuarioRepository usuarioRepository;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        Usuario usuario = this.usuarioRepository.findByEmail(username).orElseThrow(() -> new UsernameNotFoundException("Usuário não encontrado"));
        // Retorna uma UserDetails do Spring Security
        return new org.springframework.security.core.userdetails.User(usuario.getEmail(), usuario.getSenha(),new ArrayList<>());
    }
}
