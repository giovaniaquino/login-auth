package com.projeto.login_auth.controller;

import com.projeto.login_auth.dto.request.LoginRequestDto;
import com.projeto.login_auth.dto.request.RegistroRequestDto;
import com.projeto.login_auth.dto.response.ResponseDto;
import com.projeto.login_auth.entity.Usuario;
import com.projeto.login_auth.infra.security.TokenService;
import com.projeto.login_auth.repository.UsuarioRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Optional;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final UsuarioRepository usuarioRepository;
    private final PasswordEncoder passwordEncoder;
    private final TokenService tokenService;

    @PostMapping("/login")
    public ResponseEntity login(@RequestBody LoginRequestDto requestDto){
        Usuario usuario = this.usuarioRepository.findByEmail(requestDto.email()).orElseThrow(() -> new RuntimeException("Usuário não encontrado"));
        // Verifica se senhas correspondem
        if (passwordEncoder.matches(usuario.getSenha(), requestDto.senha())){
            // Gera token para o login bem-sucedido
            String token = this.tokenService.geradorToken(usuario);
            return ResponseEntity.ok(new ResponseDto(usuario.getNome(), token));
        }
        return ResponseEntity.badRequest().build();
    }

    @PostMapping("/registrar")
    public ResponseEntity registrar(@RequestBody RegistroRequestDto requestDto){
        // Verifica se usuário existe
        Optional<Usuario> usuario = this.usuarioRepository.findByEmail(requestDto.email());
        if (usuario.isEmpty()){
            // Gera novo usuario
            Usuario novoUsuario = new Usuario();
            novoUsuario.setSenha(passwordEncoder.encode(requestDto.senha()));
            novoUsuario.setEmail(requestDto.email());
            novoUsuario.setNome(requestDto.nome());
            this.usuarioRepository.save(novoUsuario);
            // Gera token para novo usuário
            String token = this.tokenService.geradorToken(novoUsuario);
            return ResponseEntity.ok(new ResponseDto(novoUsuario.getNome(), token));
        }

        return ResponseEntity.badRequest().build();
    }
}
